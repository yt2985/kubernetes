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

package serviceaccountcert

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"fmt"
	"math/big"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	sacert "k8s.io/apiserver/pkg/authentication/serviceaccount/certificate"
	"k8s.io/apiserver/pkg/authentication/user"
	"k8s.io/component-base/metrics/testutil"
	testingclock "k8s.io/utils/clock/testing"
)

const (
	testTrustDomain = "cluster-a.example.com"
	testNamespace   = "shop"
	testSAName      = "checkout"
	testSAUID       = types.UID("sa-uid")
	testPodName     = "checkout-7d9c8-x2k4q"
	testPodUID      = types.UID("pod-uid")
	testNodeName    = "node-17"
	testNodeUID     = types.UID("node-uid")
)

var testNow = time.Date(2026, time.December, 22, 10, 0, 0, 0, time.UTC)

// testCA is a certificate authority for tests.
type testCA struct {
	cert *x509.Certificate
	key  crypto.Signer
}

func newTestCA(t *testing.T, commonName string, parent *testCA) *testCA {
	t.Helper()
	key := generateKey(t)
	template := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: commonName},
		NotBefore:             testNow.Add(-24 * time.Hour),
		NotAfter:              testNow.Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	issuer, issuerKey := template, crypto.Signer(key)
	if parent != nil {
		issuer, issuerKey = parent.cert, parent.key
	}
	der, err := x509.CreateCertificate(rand.Reader, template, issuer, key.Public(), issuerKey)
	if err != nil {
		t.Fatalf("failed to create CA certificate %q: %v", commonName, err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("failed to parse CA certificate %q: %v", commonName, err)
	}
	return &testCA{cert: cert, key: key}
}

func (ca *testCA) pem() []byte {
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: ca.cert.Raw})
}

func (ca *testCA) verifyOptions() (x509.VerifyOptions, bool) {
	pool := x509.NewCertPool()
	pool.AddCert(ca.cert)
	return x509.VerifyOptions{Roots: pool}, true
}

func generateKey(t *testing.T) *ecdsa.PrivateKey {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("failed to generate a key: %v", err)
	}
	return key
}

func testPodIdentity() *sacert.PodIdentity {
	return &sacert.PodIdentity{
		Namespace:          testNamespace,
		ServiceAccountName: testSAName,
		ServiceAccountUID:  testSAUID,
		PodName:            testPodName,
		PodUID:             testPodUID,
		NodeName:           testNodeName,
		NodeUID:            testNodeUID,
	}
}

// leafOptions describes a leaf certificate. The zero value is a valid service
// account certificate for the test pod.
type leafOptions struct {
	uris        []string
	noURIs      bool
	podIdentity *sacert.PodIdentity
	noIdentity  bool
	extKeyUsage []x509.ExtKeyUsage
	notAfter    time.Time
	commonName  string
}

func newLeaf(t *testing.T, issuer *testCA, opts leafOptions) *x509.Certificate {
	t.Helper()
	template := &x509.Certificate{
		SerialNumber:          big.NewInt(2),
		Subject:               pkix.Name{CommonName: opts.commonName},
		NotBefore:             testNow.Add(-2 * time.Minute),
		NotAfter:              testNow.Add(time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth},
		BasicConstraintsValid: true,
	}
	if !opts.notAfter.IsZero() {
		template.NotAfter = opts.notAfter
	}
	if opts.extKeyUsage != nil {
		template.ExtKeyUsage = opts.extKeyUsage
	}
	uris := opts.uris
	if uris == nil && !opts.noURIs {
		uris = []string{fmt.Sprintf("spiffe://%s/serviceaccount/%s/%s", testTrustDomain, testNamespace, testSAName)}
	}
	for _, raw := range uris {
		u, err := url.Parse(raw)
		if err != nil {
			t.Fatalf("url.Parse(%q) unexpected error: %v", raw, err)
		}
		template.URIs = append(template.URIs, u)
	}
	if !opts.noIdentity {
		podIdentity := opts.podIdentity
		if podIdentity == nil {
			podIdentity = testPodIdentity()
		}
		ext, err := podIdentity.Extension()
		if err != nil {
			t.Fatalf("failed to build the PodIdentity extension: %v", err)
		}
		template.ExtraExtensions = []pkix.Extension{ext}
	}
	key := generateKey(t)
	der, err := x509.CreateCertificate(rand.Reader, template, issuer.cert, key.Public(), issuer.key)
	if err != nil {
		t.Fatalf("failed to create the leaf certificate: %v", err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("failed to parse the leaf certificate: %v", err)
	}
	return cert
}

// fakeGetter returns the service accounts and pods that it holds.
type fakeGetter struct {
	serviceAccounts map[string]*corev1.ServiceAccount
	pods            map[string]*corev1.Pod
}

func (g *fakeGetter) GetServiceAccount(_ context.Context, namespace, name string) (*corev1.ServiceAccount, error) {
	if sa, ok := g.serviceAccounts[namespace+"/"+name]; ok {
		return sa, nil
	}
	return nil, apierrors.NewNotFound(schema.GroupResource{Resource: "serviceaccounts"}, name)
}

func (g *fakeGetter) GetPod(_ context.Context, namespace, name string) (*corev1.Pod, error) {
	if pod, ok := g.pods[namespace+"/"+name]; ok {
		return pod, nil
	}
	return nil, apierrors.NewNotFound(schema.GroupResource{Resource: "pods"}, name)
}

func newFakeGetter(sa *corev1.ServiceAccount, pod *corev1.Pod) *fakeGetter {
	g := &fakeGetter{serviceAccounts: map[string]*corev1.ServiceAccount{}, pods: map[string]*corev1.Pod{}}
	if sa != nil {
		g.serviceAccounts[sa.Namespace+"/"+sa.Name] = sa
	}
	if pod != nil {
		g.pods[pod.Namespace+"/"+pod.Name] = pod
	}
	return g
}

func testServiceAccount() *corev1.ServiceAccount {
	return &corev1.ServiceAccount{ObjectMeta: metav1.ObjectMeta{Namespace: testNamespace, Name: testSAName, UID: testSAUID}}
}

func testPod() *corev1.Pod {
	return &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{Namespace: testNamespace, Name: testPodName, UID: testPodUID},
		Spec:       corev1.PodSpec{ServiceAccountName: testSAName, NodeName: testNodeName},
	}
}

func deletedAt(d time.Duration) *metav1.Time {
	return &metav1.Time{Time: testNow.Add(-d)}
}

func TestAuthenticateChain(t *testing.T) {
	ca := newTestCA(t, "service-account-ca", nil)
	intermediate := newTestCA(t, "service-account-intermediate", ca)
	otherCA := newTestCA(t, "other-ca", nil)

	for _, tc := range []struct {
		name string
		// chain builds the chain to authenticate.
		chain func(t *testing.T) []*x509.Certificate
		// noTrustAnchors simulates a trust source without anchors.
		noTrustAnchors bool
		sa             *corev1.ServiceAccount
		pod            *corev1.Pod
		noSA, noPod    bool

		wantSelected bool
		wantErr      string
	}{
		{
			name:         "valid certificate",
			chain:        func(t *testing.T) []*x509.Certificate { return []*x509.Certificate{newLeaf(t, ca, leafOptions{})} },
			wantSelected: true,
		},
		{
			name: "valid certificate with an intermediate",
			chain: func(t *testing.T) []*x509.Certificate {
				return []*x509.Certificate{newLeaf(t, intermediate, leafOptions{}), intermediate.cert}
			},
			wantSelected: true,
		},
		{
			name: "certificate without a SPIFFE ID is left to other authenticators",
			chain: func(t *testing.T) []*x509.Certificate {
				return []*x509.Certificate{newLeaf(t, otherCA, leafOptions{noURIs: true, noIdentity: true, commonName: "admin"})}
			},
		},
		{
			name: "certificate for another trust domain is left to other authenticators",
			chain: func(t *testing.T) []*x509.Certificate {
				return []*x509.Certificate{newLeaf(t, ca, leafOptions{uris: []string{"spiffe://cluster-b.example.com/serviceaccount/shop/checkout"}})}
			},
		},
		{
			name:           "no trust anchors loaded",
			chain:          func(t *testing.T) []*x509.Certificate { return []*x509.Certificate{newLeaf(t, ca, leafOptions{})} },
			noTrustAnchors: true,
			wantErr:        "no trust anchors are loaded",
		},
		{
			name:    "untrusted CA",
			chain:   func(t *testing.T) []*x509.Certificate { return []*x509.Certificate{newLeaf(t, otherCA, leafOptions{})} },
			wantErr: "certificate signed by unknown authority",
		},
		{
			name: "intermediate missing from the chain",
			chain: func(t *testing.T) []*x509.Certificate {
				return []*x509.Certificate{newLeaf(t, intermediate, leafOptions{})}
			},
			wantErr: "certificate signed by unknown authority",
		},
		{
			name: "expired certificate",
			chain: func(t *testing.T) []*x509.Certificate {
				return []*x509.Certificate{newLeaf(t, ca, leafOptions{notAfter: testNow.Add(-time.Minute)})}
			},
			wantErr: "certificate has expired",
		},
		{
			name: "certificate without clientAuth",
			chain: func(t *testing.T) []*x509.Certificate {
				return []*x509.Certificate{newLeaf(t, ca, leafOptions{extKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}})}
			},
			wantErr: "incompatible key usage",
		},
		{
			name: "two URI subject alternative names",
			chain: func(t *testing.T) []*x509.Certificate {
				return []*x509.Certificate{newLeaf(t, ca, leafOptions{uris: []string{
					"spiffe://cluster-a.example.com/serviceaccount/shop/checkout",
					"spiffe://cluster-a.example.com/serviceaccount/shop/payments",
				}})}
			},
			wantErr: "exactly one URI subject alternative name",
		},
		{
			name: "SPIFFE ID with another path",
			chain: func(t *testing.T) []*x509.Certificate {
				return []*x509.Certificate{newLeaf(t, ca, leafOptions{uris: []string{"spiffe://cluster-a.example.com/ns/shop/sa/checkout"}})}
			},
			wantErr: "must have a path of the form /serviceaccount/<namespace>/<name>",
		},
		{
			name: "no PodIdentity extension",
			chain: func(t *testing.T) []*x509.Certificate {
				return []*x509.Certificate{newLeaf(t, ca, leafOptions{noIdentity: true})}
			},
			wantErr: "certificate has no PodIdentity extension",
		},
		{
			name: "PodIdentity names another service account",
			chain: func(t *testing.T) []*x509.Certificate {
				podIdentity := testPodIdentity()
				podIdentity.ServiceAccountName = "payments"
				return []*x509.Certificate{newLeaf(t, ca, leafOptions{podIdentity: podIdentity})}
			},
			wantErr: "PodIdentity names service account shop/payments, but the SPIFFE ID names shop/checkout",
		},
		{
			name:    "service account doesn't exist",
			chain:   func(t *testing.T) []*x509.Certificate { return []*x509.Certificate{newLeaf(t, ca, leafOptions{})} },
			noSA:    true,
			wantErr: "service account certificate has been invalidated",
		},
		{
			name:  "service account was recreated",
			chain: func(t *testing.T) []*x509.Certificate { return []*x509.Certificate{newLeaf(t, ca, leafOptions{})} },
			sa: func() *corev1.ServiceAccount {
				sa := testServiceAccount()
				sa.UID = "new-sa-uid"
				return sa
			}(),
			wantErr: "service account UID (new-sa-uid) does not match the certificate (sa-uid)",
		},
		{
			name:  "service account deleted more than a minute ago",
			chain: func(t *testing.T) []*x509.Certificate { return []*x509.Certificate{newLeaf(t, ca, leafOptions{})} },
			sa: func() *corev1.ServiceAccount {
				sa := testServiceAccount()
				sa.DeletionTimestamp = deletedAt(2 * time.Minute)
				return sa
			}(),
			wantErr: "service account certificate has been invalidated",
		},
		{
			name:  "service account deleted less than a minute ago",
			chain: func(t *testing.T) []*x509.Certificate { return []*x509.Certificate{newLeaf(t, ca, leafOptions{})} },
			sa: func() *corev1.ServiceAccount {
				sa := testServiceAccount()
				sa.DeletionTimestamp = deletedAt(30 * time.Second)
				return sa
			}(),
			wantSelected: true,
		},
		{
			name:    "pod doesn't exist",
			chain:   func(t *testing.T) []*x509.Certificate { return []*x509.Certificate{newLeaf(t, ca, leafOptions{})} },
			noPod:   true,
			wantErr: "service account certificate has been invalidated",
		},
		{
			name:  "pod was recreated",
			chain: func(t *testing.T) []*x509.Certificate { return []*x509.Certificate{newLeaf(t, ca, leafOptions{})} },
			pod: func() *corev1.Pod {
				pod := testPod()
				pod.UID = "new-pod-uid"
				return pod
			}(),
			wantErr: "pod UID (new-pod-uid) does not match the certificate (pod-uid)",
		},
		{
			name:  "pod runs on another node",
			chain: func(t *testing.T) []*x509.Certificate { return []*x509.Certificate{newLeaf(t, ca, leafOptions{})} },
			pod: func() *corev1.Pod {
				pod := testPod()
				pod.Spec.NodeName = "other-node"
				return pod
			}(),
			wantErr: `pod runs on node "other-node", but the certificate names node "` + testNodeName + `"`,
		},
		{
			name:  "pod deleted more than a minute ago",
			chain: func(t *testing.T) []*x509.Certificate { return []*x509.Certificate{newLeaf(t, ca, leafOptions{})} },
			pod: func() *corev1.Pod {
				pod := testPod()
				pod.DeletionTimestamp = deletedAt(2 * time.Minute)
				return pod
			}(),
			wantErr: "service account certificate has been invalidated",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			sa, pod := tc.sa, tc.pod
			if sa == nil && !tc.noSA {
				sa = testServiceAccount()
			}
			if pod == nil && !tc.noPod {
				pod = testPod()
			}
			verifyOptions := ca.verifyOptions
			if tc.noTrustAnchors {
				verifyOptions = func() (x509.VerifyOptions, bool) { return x509.VerifyOptions{}, false }
			}
			a := New(testTrustDomain, verifyOptions, newFakeGetter(sa, pod))
			a.clock = testingclock.NewFakePassiveClock(testNow)

			chain := tc.chain(t)
			resp, ok, err := a.AuthenticateChain(context.Background(), chain, SourceTLS)
			if tc.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
					t.Fatalf("AuthenticateChain() error = %v, want an error containing %q", err, tc.wantErr)
				}
				if ok || resp != nil {
					t.Errorf("AuthenticateChain() = %v, %t with an error, want nil, false", resp, ok)
				}
				return
			}
			if err != nil {
				t.Fatalf("AuthenticateChain() unexpected error: %v", err)
			}
			if ok != tc.wantSelected {
				t.Fatalf("AuthenticateChain() authenticated = %t, want %t", ok, tc.wantSelected)
			}
			if !ok {
				return
			}

			fingerprint := sha256.Sum256(chain[0].Raw)
			want := &user.DefaultInfo{
				Name:   "system:serviceaccount:shop:checkout",
				UID:    string(testSAUID),
				Groups: []string{"system:serviceaccounts", "system:serviceaccounts:shop"},
				Extra: map[string][]string{
					"authentication.kubernetes.io/pod-name":      {testPodName},
					"authentication.kubernetes.io/pod-uid":       {string(testPodUID)},
					"authentication.kubernetes.io/node-name":     {testNodeName},
					"authentication.kubernetes.io/node-uid":      {string(testNodeUID)},
					"authentication.kubernetes.io/credential-id": {"X509SHA256=" + hex.EncodeToString(fingerprint[:])},
				},
			}
			if diff := cmp.Diff(want, resp.User); diff != "" {
				t.Errorf("AuthenticateChain() user mismatch (-want +got):\n%s", diff)
			}
		})
	}
}

func TestAuthenticateRequest(t *testing.T) {
	ca := newTestCA(t, "service-account-ca", nil)
	a := New(testTrustDomain, ca.verifyOptions, newFakeGetter(testServiceAccount(), testPod()))
	a.clock = testingclock.NewFakePassiveClock(testNow)

	for _, tc := range []struct {
		name   string
		req    *http.Request
		wantOK bool
	}{
		{name: "plain HTTP", req: &http.Request{}},
		{name: "no client certificate", req: &http.Request{TLS: &tls.ConnectionState{}}},
		{
			name:   "service account certificate",
			req:    &http.Request{TLS: &tls.ConnectionState{PeerCertificates: []*x509.Certificate{newLeaf(t, ca, leafOptions{})}}},
			wantOK: true,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			resp, ok, err := a.AuthenticateRequest(tc.req)
			if err != nil {
				t.Fatalf("AuthenticateRequest() unexpected error: %v", err)
			}
			if ok != tc.wantOK {
				t.Fatalf("AuthenticateRequest() authenticated = %t, want %t", ok, tc.wantOK)
			}
			if ok && resp.User.GetName() != "system:serviceaccount:shop:checkout" {
				t.Errorf("AuthenticateRequest() user = %q, want the service account", resp.User.GetName())
			}
		})
	}
}

func TestAuthenticateChainCountsOtherTrustDomains(t *testing.T) {
	ca := newTestCA(t, "service-account-ca", nil)
	a := New(testTrustDomain, ca.verifyOptions, newFakeGetter(testServiceAccount(), testPod()))
	a.clock = testingclock.NewFakePassiveClock(testNow)
	counter := attemptsCounter.WithLabelValues(resultOtherTrustDomain, string(SourceTLS))

	for _, tc := range []struct {
		name      string
		leaf      func(t *testing.T) *x509.Certificate
		wantCount float64
	}{
		{
			name: "certificate for another trust domain",
			leaf: func(t *testing.T) *x509.Certificate {
				return newLeaf(t, ca, leafOptions{uris: []string{"spiffe://cluster-b.example.com/serviceaccount/shop/checkout"}})
			},
			wantCount: 1,
		},
		{
			name: "certificate without a SPIFFE ID",
			leaf: func(t *testing.T) *x509.Certificate {
				return newLeaf(t, ca, leafOptions{noURIs: true, noIdentity: true, commonName: "admin"})
			},
		},
		{
			name: "certificate for the trust domain",
			leaf: func(t *testing.T) *x509.Certificate { return newLeaf(t, ca, leafOptions{}) },
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			before, err := testutil.GetCounterMetricValue(counter)
			if err != nil {
				t.Fatalf("Failed to read the attempts counter: %v", err)
			}
			if _, _, err := a.AuthenticateChain(context.Background(), []*x509.Certificate{tc.leaf(t)}, SourceTLS); err != nil {
				t.Fatalf("AuthenticateChain() unexpected error: %v", err)
			}
			after, err := testutil.GetCounterMetricValue(counter)
			if err != nil {
				t.Fatalf("Failed to read the attempts counter: %v", err)
			}
			if got := after - before; got != tc.wantCount {
				t.Errorf("attempts with result %q increased by %v, want %v", resultOtherTrustDomain, got, tc.wantCount)
			}
		})
	}
}

func TestAuthenticateChainPodServiceAccountMismatch(t *testing.T) {
	ca := newTestCA(t, "service-account-ca", nil)
	pod := testPod()
	pod.Spec.ServiceAccountName = "different-sa"
	a := New(testTrustDomain, ca.verifyOptions, newFakeGetter(testServiceAccount(), pod))
	a.clock = testingclock.NewFakePassiveClock(testNow)

	leaf := newLeaf(t, ca, leafOptions{})
	if resp, ok, err := a.AuthenticateChain(context.Background(), []*x509.Certificate{leaf}, SourceTLS); ok || resp != nil || err == nil || !strings.Contains(err.Error(), "pod runs as service account") {
		t.Fatalf("Expected pod service account mismatch error, got resp=%v ok=%v err=%v", resp, ok, err)
	}
}

func TestAuthenticateChainRejectsOversizedRSAKey(t *testing.T) {
	ca := newTestCA(t, "service-account-ca", nil)
	leaf := newLeaf(t, ca, leafOptions{})

	nBytes := make([]byte, (MaxRSAModulusBits+64)/8)
	if _, err := rand.Read(nBytes); err != nil {
		t.Fatalf("rand.Read: %v", err)
	}
	nBytes[0] |= 0x80
	nBytes[len(nBytes)-1] |= 1
	bigKey := &rsa.PublicKey{N: new(big.Int).SetBytes(nBytes), E: 65537}
	signer := generateKey(t)
	interTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(99), Subject: pkix.Name{CommonName: "big-rsa"},
		NotBefore: testNow.Add(-time.Hour), NotAfter: testNow.Add(time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
	}
	interDER, err := x509.CreateCertificate(rand.Reader, interTmpl, interTmpl, bigKey, signer)
	if err != nil {
		t.Fatalf("CreateCertificate: %v", err)
	}
	bigInter, err := x509.ParseCertificate(interDER)
	if err != nil {
		t.Fatalf("ParseCertificate: %v", err)
	}

	a := New(testTrustDomain, ca.verifyOptions, newFakeGetter(testServiceAccount(), testPod()))
	a.clock = testingclock.NewFakePassiveClock(testNow)
	if resp, ok, err := a.AuthenticateChain(context.Background(), []*x509.Certificate{leaf, bigInter}, SourceTLS); ok || resp != nil || err == nil || !strings.Contains(err.Error(), "exceeding maximum") {
		t.Fatalf("Expected oversized RSA key rejection, got resp=%v ok=%v err=%v", resp, ok, err)
	}
}

func TestAuthenticateChainNotSynced(t *testing.T) {
	ca := newTestCA(t, "service-account-ca", nil)
	leaf := newLeaf(t, ca, leafOptions{})
	noAnchors := func() (x509.VerifyOptions, bool) { return x509.VerifyOptions{}, false }

	a := New(testTrustDomain, noAnchors, newFakeGetter(testServiceAccount(), testPod())).
		WithTrustAnchorsSynced(func() bool { return false })
	a.clock = testingclock.NewFakePassiveClock(testNow)

	_, ok, err := a.AuthenticateChain(context.Background(), []*x509.Certificate{leaf}, SourceTLS)
	if ok || !strings.Contains(err.Error(), ErrTrustAnchorsNotSynced.Error()) {
		t.Fatalf("Expected ErrTrustAnchorsNotSynced, got ok=%v err=%v", ok, err)
	}
}
