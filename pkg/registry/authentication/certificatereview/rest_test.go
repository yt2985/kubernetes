/*
Copyright The Kubernetes Authors.

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

    http://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
See the License for the specific language governing permissions and
limitations under the License.
*/

package certificatereview

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"math/big"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/apiserver/pkg/authentication/request/serviceaccountcert"
	sacert "k8s.io/apiserver/pkg/authentication/serviceaccount/certificate"
	genericapirequest "k8s.io/apiserver/pkg/endpoints/request"
	"k8s.io/kubernetes/pkg/apis/authentication"
)

const (
	trustDomain = "cluster-a.example.com"
	namespace   = "monitoring"
	saName      = "metrics-agent"
	saUID       = types.UID("sa-uid")
	podName     = "metrics-agent-6d8f7"
	podUID      = types.UID("pod-uid")
	nodeName    = "node-42"
	nodeUID     = types.UID("node-uid")
)

func TestCreate(t *testing.T) {
	ca := newTestCA(t)
	otherCA := newTestCA(t)
	storage := NewREST(serviceaccountcert.New(trustDomain, ca.verifyOptions, &fakeGetter{}))

	now := time.Now()
	valid := ca.issue(t, trustDomain, podIdentity(podName), now.Add(-time.Hour), now.Add(time.Hour))
	deletedPod := podIdentity("deleted-pod")
	fingerprint := sha256.Sum256(firstCertificate(t, valid))

	for _, tc := range []struct {
		name  string
		chain string
		want  authentication.CertificateReviewStatus
		// wantError is a substring of the status error.
		wantError string
	}{
		{
			name:  "valid certificate",
			chain: valid,
			want: authentication.CertificateReviewStatus{
				Authenticated: true,
				User: authentication.UserInfo{
					Username: "system:serviceaccount:" + namespace + ":" + saName,
					UID:      string(saUID),
					Groups:   []string{"system:serviceaccounts", "system:serviceaccounts:" + namespace, "system:authenticated"},
					Extra: map[string]authentication.ExtraValue{
						"authentication.kubernetes.io/credential-id": {"X509SHA256=" + hex.EncodeToString(fingerprint[:])},
						"authentication.kubernetes.io/node-name":     {nodeName},
						"authentication.kubernetes.io/node-uid":      {string(nodeUID)},
						"authentication.kubernetes.io/pod-name":      {podName},
						"authentication.kubernetes.io/pod-uid":       {string(podUID)},
					},
				},
			},
		},
		{
			name:      "untrusted certificate",
			chain:     otherCA.issue(t, trustDomain, podIdentity(podName), now.Add(-time.Hour), now.Add(time.Hour)),
			wantError: "verifying service account certificate failed",
		},
		{
			name:      "expired certificate",
			chain:     ca.issue(t, trustDomain, podIdentity(podName), now.Add(-2*time.Hour), now.Add(-time.Hour)),
			wantError: "certificate has expired",
		},
		{
			name:      "certificate of another trust domain",
			chain:     ca.issue(t, "cluster-b.example.com", podIdentity(podName), now.Add(-time.Hour), now.Add(time.Hour)),
			wantError: errNotServiceAccountCertificate,
		},
		{
			name:      "certificate of a deleted pod",
			chain:     ca.issue(t, trustDomain, deletedPod, now.Add(-time.Hour), now.Add(time.Hour)),
			wantError: "service account certificate has been invalidated",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			obj, err := storage.Create(context.Background(), &authentication.CertificateReview{
				Spec: authentication.CertificateReviewSpec{CertificateChain: tc.chain},
			}, nil, &metav1.CreateOptions{})
			if err != nil {
				t.Fatalf("Unexpected error: %v", err)
			}
			got := obj.(*authentication.CertificateReview).Status
			if len(tc.wantError) != 0 {
				if got.Authenticated || !strings.Contains(got.Error, tc.wantError) {
					t.Errorf("Expected an unauthenticated review with an error containing %q, got: %+v", tc.wantError, got)
				}
				if diff := cmp.Diff(authentication.UserInfo{}, got.User); diff != "" {
					t.Errorf("Expected an empty user on failure (-want +got):\n%s", diff)
				}
				return
			}
			if diff := cmp.Diff(tc.want, got); diff != "" {
				t.Errorf("Unexpected status (-want +got):\n%s", diff)
			}
		})
	}
}

func TestCreateClearsCallerStatus(t *testing.T) {
	ca := newTestCA(t)
	otherCA := newTestCA(t)
	storage := NewREST(serviceaccountcert.New(trustDomain, ca.verifyOptions, &fakeGetter{}))

	now := time.Now()
	callerStatus := authentication.CertificateReviewStatus{
		Authenticated: true,
		User:          authentication.UserInfo{Username: "system:admin", Groups: []string{"system:masters"}},
		Error:         "caller-supplied error",
	}

	for _, tc := range []struct {
		name              string
		chain             string
		wantAuthenticated bool
		wantUsername      string
		wantError         string
	}{
		{
			name:              "valid certificate clears stale error and user",
			chain:             ca.issue(t, trustDomain, podIdentity(podName), now.Add(-time.Hour), now.Add(time.Hour)),
			wantAuthenticated: true,
			wantUsername:      "system:serviceaccount:" + namespace + ":" + saName,
		},
		{
			name:      "untrusted certificate clears caller status",
			chain:     otherCA.issue(t, trustDomain, podIdentity(podName), now.Add(-time.Hour), now.Add(time.Hour)),
			wantError: "verifying service account certificate failed",
		},
		{
			name:      "other trust domain clears caller status",
			chain:     ca.issue(t, "cluster-b.example.com", podIdentity(podName), now.Add(-time.Hour), now.Add(time.Hour)),
			wantError: errNotServiceAccountCertificate,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var validatedStatus authentication.CertificateReviewStatus
			validate := func(_ context.Context, obj runtime.Object) error {
				validatedStatus = obj.(*authentication.CertificateReview).Status
				return nil
			}
			obj, err := storage.Create(context.Background(), &authentication.CertificateReview{
				Spec:   authentication.CertificateReviewSpec{CertificateChain: tc.chain},
				Status: *callerStatus.DeepCopy(),
			}, validate, &metav1.CreateOptions{})
			if err != nil {
				t.Fatalf("Unexpected error: %v", err)
			}
			if diff := cmp.Diff(authentication.CertificateReviewStatus{}, validatedStatus); diff != "" {
				t.Errorf("Expected createValidation to see empty status (-want +got):\n%s", diff)
			}
			got := obj.(*authentication.CertificateReview).Status
			if got.Authenticated != tc.wantAuthenticated {
				t.Errorf("Expected Authenticated=%v, got %+v", tc.wantAuthenticated, got)
			}
			if got.User.Username != tc.wantUsername {
				t.Errorf("Expected username %q, got %+v", tc.wantUsername, got)
			}
			if len(tc.wantError) == 0 {
				if got.Error != "" {
					t.Errorf("Expected empty error, got %q", got.Error)
				}
				return
			}
			if !strings.Contains(got.Error, tc.wantError) {
				t.Errorf("Expected error containing %q, got %q", tc.wantError, got.Error)
			}
			if diff := cmp.Diff(authentication.UserInfo{}, got.User); diff != "" {
				t.Errorf("Expected empty user on failure (-want +got):\n%s", diff)
			}
		})
	}
}

func TestCreateRejectsInvalidRequests(t *testing.T) {
	ca := newTestCA(t)
	storage := NewREST(serviceaccountcert.New(trustDomain, ca.verifyOptions, &fakeGetter{}))
	now := time.Now()
	valid := ca.issue(t, trustDomain, podIdentity(podName), now.Add(-time.Hour), now.Add(time.Hour))
	errValidation := errors.New("rejected by admission")

	for _, tc := range []struct {
		name             string
		ctx              context.Context
		obj              runtime.Object
		createValidation func(context.Context, runtime.Object) error
		wantErr          func(error) bool
	}{
		{
			name:    "wrong object type",
			ctx:     context.Background(),
			obj:     &authentication.TokenReview{},
			wantErr: apierrors.IsBadRequest,
		},
		{
			name:    "namespace",
			ctx:     genericapirequest.WithNamespace(context.Background(), "default"),
			obj:     &authentication.CertificateReview{Spec: authentication.CertificateReviewSpec{CertificateChain: valid}},
			wantErr: apierrors.IsBadRequest,
		},
		{
			name:    "missing certificate chain",
			ctx:     context.Background(),
			obj:     &authentication.CertificateReview{},
			wantErr: apierrors.IsInvalid,
		},
		{
			name: "rejected by admission",
			ctx:  context.Background(),
			obj:  &authentication.CertificateReview{Spec: authentication.CertificateReviewSpec{CertificateChain: valid}},
			createValidation: func(context.Context, runtime.Object) error {
				return errValidation
			},
			wantErr: func(err error) bool { return errors.Is(err, errValidation) },
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := storage.Create(tc.ctx, tc.obj, tc.createValidation, &metav1.CreateOptions{})
			if !tc.wantErr(err) {
				t.Errorf("Unexpected error: %v", err)
			}
		})
	}
}

// testCA is a certificate authority for service account certificates.
type testCA struct {
	cert *x509.Certificate
	key  *ecdsa.PrivateKey
}

func newTestCA(t *testing.T) *testCA {
	t.Helper()
	key := generateKey(t)
	now := time.Now()
	template := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "service-account-ca"},
		NotBefore:             now.Add(-24 * time.Hour),
		NotAfter:              now.Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, key.Public(), key)
	if err != nil {
		t.Fatalf("Failed to create the CA certificate: %v", err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("Failed to parse the CA certificate: %v", err)
	}
	return &testCA{cert: cert, key: key}
}

func (ca *testCA) verifyOptions() (x509.VerifyOptions, bool) {
	pool := x509.NewCertPool()
	pool.AddCert(ca.cert)
	return x509.VerifyOptions{Roots: pool}, true
}

// issue issues a service account certificate for the pod identity, and returns
// the PEM-encoded chain.
func (ca *testCA) issue(t *testing.T, trustDomain string, identity *sacert.PodIdentity, notBefore, notAfter time.Time) string {
	t.Helper()
	spiffeID, err := sacert.SPIFFEID{TrustDomain: trustDomain, Namespace: identity.Namespace, ServiceAccountName: identity.ServiceAccountName}.URL()
	if err != nil {
		t.Fatalf("Failed to build the SPIFFE ID: %v", err)
	}
	extension, err := identity.Extension()
	if err != nil {
		t.Fatalf("Failed to build the PodIdentity extension: %v", err)
	}
	key := generateKey(t)
	template := &x509.Certificate{
		SerialNumber:    big.NewInt(2),
		NotBefore:       notBefore,
		NotAfter:        notAfter,
		URIs:            []*url.URL{spiffeID},
		KeyUsage:        x509.KeyUsageDigitalSignature,
		ExtKeyUsage:     []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		ExtraExtensions: []pkix.Extension{extension},
	}
	der, err := x509.CreateCertificate(rand.Reader, template, ca.cert, key.Public(), ca.key)
	if err != nil {
		t.Fatalf("Failed to issue the certificate: %v", err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})) +
		string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: ca.cert.Raw}))
}

func podIdentity(podName string) *sacert.PodIdentity {
	return &sacert.PodIdentity{
		Namespace:          namespace,
		ServiceAccountName: saName,
		ServiceAccountUID:  saUID,
		PodName:            podName,
		PodUID:             podUID,
		NodeName:           nodeName,
		NodeUID:            nodeUID,
	}
}

func firstCertificate(t *testing.T, chain string) []byte {
	t.Helper()
	block, _ := pem.Decode([]byte(chain))
	if block == nil {
		t.Fatal("The chain has no PEM block")
	}
	return block.Bytes
}

func generateKey(t *testing.T) *ecdsa.PrivateKey {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("Failed to generate a key: %v", err)
	}
	return key
}

// fakeGetter holds the test service account and the test pod.
type fakeGetter struct{}

func (fakeGetter) GetServiceAccount(_ context.Context, ns, name string) (*corev1.ServiceAccount, error) {
	if ns != namespace || name != saName {
		return nil, apierrors.NewNotFound(schema.GroupResource{Resource: "serviceaccounts"}, name)
	}
	return &corev1.ServiceAccount{ObjectMeta: metav1.ObjectMeta{Namespace: ns, Name: name, UID: saUID}}, nil
}

func (fakeGetter) GetPod(_ context.Context, ns, name string) (*corev1.Pod, error) {
	if ns != namespace || name != podName {
		return nil, apierrors.NewNotFound(schema.GroupResource{Resource: "pods"}, name)
	}
	return &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{Namespace: ns, Name: name, UID: podUID},
		Spec:       corev1.PodSpec{ServiceAccountName: saName, NodeName: nodeName},
	}, nil
}

func TestCreateReturnsServiceUnavailableWhenNotSynced(t *testing.T) {
	ca := newTestCA(t)
	now := time.Now()
	valid := ca.issue(t, trustDomain, podIdentity(podName), now.Add(-time.Hour), now.Add(time.Hour))

	noAnchors := func() (x509.VerifyOptions, bool) { return x509.VerifyOptions{}, false }
	authn := serviceaccountcert.New(trustDomain, noAnchors, &fakeGetter{}).WithTrustAnchorsSynced(func() bool { return false })
	storage := NewREST(authn)

	_, err := storage.Create(context.Background(), &authentication.CertificateReview{
		Spec: authentication.CertificateReviewSpec{CertificateChain: valid},
	}, nil, &metav1.CreateOptions{})
	if !apierrors.IsServiceUnavailable(err) {
		t.Fatalf("Expected 503 ServiceUnavailable when trust anchors have not synced, got: %v", err)
	}
	if delay, ok := apierrors.SuggestsClientDelay(err); !ok || delay <= 0 {
		t.Errorf("Expected Retry-After delay on 503 response, got delay=%d ok=%v", delay, ok)
	}
}
