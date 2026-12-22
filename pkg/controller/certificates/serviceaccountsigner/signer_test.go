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

package serviceaccountsigner

import (
	"context"
	"crypto"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/pem"
	"errors"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"

	certv1 "k8s.io/api/certificates/v1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/apimachinery/pkg/util/wait"
	sacert "k8s.io/apiserver/pkg/authentication/serviceaccount/certificate"
	"k8s.io/client-go/informers"
	"k8s.io/client-go/kubernetes/fake"
	clienttesting "k8s.io/client-go/testing"
	certutil "k8s.io/client-go/util/cert"
	"k8s.io/component-base/metrics/testutil"
	"k8s.io/ktesting"
	"k8s.io/kubernetes/pkg/controller/certificates/podcertssigner"
	"k8s.io/utils/clock"
	testingclock "k8s.io/utils/clock/testing"
	"k8s.io/utils/ptr"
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

var testNow = time.Date(2026, time.December, 17, 10, 0, 0, 0, time.UTC)

func TestNewTemplateMapperInvalidTrustDomain(t *testing.T) {
	client := fake.NewClientset()
	serviceAccounts := informers.NewSharedInformerFactory(client, 0).Core().V1().ServiceAccounts()
	if _, err := NewTemplateMapper("Cluster.Local", client.CoreV1(), serviceAccounts, clock.RealClock{}); err == nil {
		t.Error("NewTemplateMapper() succeeded with an invalid trust domain, want an error")
	}
}

func TestTrustBundleLabels(t *testing.T) {
	want := map[string]string{
		"certificates.k8s.io/workload-trust-domain": testTrustDomain,
		"certificates.k8s.io/peer-trust-domain":     testTrustDomain,
	}
	if diff := cmp.Diff(want, TrustBundleLabels(testTrustDomain)); diff != "" {
		t.Errorf("TrustBundleLabels() mismatch (-want +got):\n%s", diff)
	}
}

func TestMapPodCertRequestToX509Template(t *testing.T) {
	ecdsaKey := generateECDSAKey(t)
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("failed to generate an RSA key: %v", err)
	}
	_, ed25519Key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("failed to generate an Ed25519 key: %v", err)
	}
	mldsaKey, err := mldsa.GenerateKey(mldsa.MLDSA44())
	if err != nil {
		t.Fatalf("failed to generate an ML-DSA key: %v", err)
	}

	for _, tc := range []struct {
		name string
		// pcr is the request. It defaults to a valid request with an ECDSA key.
		pcr *certv1.PodCertificateRequest
		// pod is the requesting pod. It defaults to testPod().
		pod *corev1.Pod
		// cachedSA and liveSA are the service account in the informer cache and
		// in the API server. Both default to the request's service account.
		cachedSA, liveSA *corev1.ServiceAccount
		noCachedSA       bool
		noLiveSA         bool
		liveGetErr       error

		wantKeyUsage     x509.KeyUsage
		wantLifetime     time.Duration
		wantDeniedReason string
		wantRetriableErr string
	}{
		{
			name:         "ECDSA key",
			wantKeyUsage: x509.KeyUsageDigitalSignature,
			wantLifetime: time.Hour,
		},
		{
			name:         "RSA key adds key encipherment",
			pcr:          newTestPCR(t, rsaKey),
			wantKeyUsage: x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
			wantLifetime: time.Hour,
		},
		{
			name:         "Ed25519 key",
			pcr:          newTestPCR(t, ed25519Key),
			wantKeyUsage: x509.KeyUsageDigitalSignature,
			wantLifetime: time.Hour,
		},
		{
			name:         "ML-DSA key",
			pcr:          newTestPCR(t, mldsaKey),
			wantKeyUsage: x509.KeyUsageDigitalSignature,
			wantLifetime: time.Hour,
		},
		{
			name: "lifetime follows maxExpirationSeconds",
			pcr: withPCR(newTestPCR(t, ecdsaKey), func(pcr *certv1.PodCertificateRequest) {
				pcr.Spec.MaxExpirationSeconds = ptr.To[int32](6 * 60 * 60)
			}),
			wantKeyUsage: x509.KeyUsageDigitalSignature,
			wantLifetime: 6 * time.Hour,
		},
		{
			name: "lifetime is capped at 24 hours",
			pcr: withPCR(newTestPCR(t, ecdsaKey), func(pcr *certv1.PodCertificateRequest) {
				pcr.Spec.MaxExpirationSeconds = ptr.To[int32](48 * 60 * 60)
			}),
			wantKeyUsage: x509.KeyUsageDigitalSignature,
			wantLifetime: 24 * time.Hour,
		},
		{
			name:         "service account missing from the informer cache",
			noCachedSA:   true,
			wantKeyUsage: x509.KeyUsageDigitalSignature,
			wantLifetime: time.Hour,
		},
		{
			name:         "informer cache holds an older service account",
			cachedSA:     withSA(testServiceAccount(), func(sa *corev1.ServiceAccount) { sa.UID = "old-sa-uid" }),
			wantKeyUsage: x509.KeyUsageDigitalSignature,
			wantLifetime: time.Hour,
		},
		{
			name: "malformed stub request",
			pcr: withPCR(newTestPCR(t, ecdsaKey), func(pcr *certv1.PodCertificateRequest) {
				pcr.Spec.StubPKCS10Request = []byte("not a PKCS#10 request")
			}),
			wantDeniedReason: "InvalidStubPKCS10Request",
		},
		{
			name: "stub request with a subject",
			pcr: withPCR(newTestPCR(t, ecdsaKey), func(pcr *certv1.PodCertificateRequest) {
				pcr.Spec.StubPKCS10Request = stubCSR(t, ecdsaKey, &x509.CertificateRequest{Subject: pkix.Name{CommonName: "admin"}})
			}),
			wantDeniedReason: "InvalidStubPKCS10Request",
		},
		{
			name: "stub request with a subject alternative name",
			pcr: withPCR(newTestPCR(t, ecdsaKey), func(pcr *certv1.PodCertificateRequest) {
				pcr.Spec.StubPKCS10Request = stubCSR(t, ecdsaKey, &x509.CertificateRequest{DNSNames: []string{"kubernetes.default.svc"}})
			}),
			wantDeniedReason: "InvalidStubPKCS10Request",
		},
		{
			name: "stub request with non-extension attribute",
			pcr: withPCR(newTestPCR(t, ecdsaKey), func(pcr *certv1.PodCertificateRequest) {
				//nolint:staticcheck // Deliberately testing rejection of legacy PKCS#10 attributes.
				pcr.Spec.StubPKCS10Request = stubCSR(t, ecdsaKey, &x509.CertificateRequest{
					Attributes: []pkix.AttributeTypeAndValueSET{{
						Type:  asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 7},
						Value: [][]pkix.AttributeTypeAndValue{{{Type: asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 7}, Value: "secret"}}},
					}},
				})
			}),
			wantDeniedReason: "InvalidStubPKCS10Request",
		},
		{
			name: "pod runs as a different service account",
			pod: func() *corev1.Pod {
				p := testPod()
				p.Spec.ServiceAccountName = "other-sa"
				return p
			}(),
			wantDeniedReason: "PodServiceAccountMismatch",
		},
		{
			name: "pod runs on a different node",
			pod: func() *corev1.Pod {
				p := testPod()
				p.Spec.NodeName = "other-node"
				return p
			}(),
			wantDeniedReason: "PodNodeMismatch",
		},
		{
			name: "non-positive maxExpirationSeconds",
			pcr: withPCR(newTestPCR(t, ecdsaKey), func(pcr *certv1.PodCertificateRequest) {
				pcr.Spec.MaxExpirationSeconds = ptr.To[int32](0)
			}),
			wantDeniedReason: "InvalidMaxExpirationSeconds",
		},
		{
			name: "unverified user annotations",
			pcr: withPCR(newTestPCR(t, ecdsaKey), func(pcr *certv1.PodCertificateRequest) {
				pcr.Spec.UnverifiedUserAnnotations = map[string]string{"kubernetes.io/service-names": "checkout"}
			}),
			wantDeniedReason: "InvalidUnverifiedUserAnnotations",
		},
		{
			name:             "service account was recreated",
			cachedSA:         withSA(testServiceAccount(), func(sa *corev1.ServiceAccount) { sa.UID = "new-sa-uid" }),
			liveSA:           withSA(testServiceAccount(), func(sa *corev1.ServiceAccount) { sa.UID = "new-sa-uid" }),
			wantDeniedReason: "ServiceAccountUIDMismatch",
		},
		{
			name:             "service account doesn't exist",
			noCachedSA:       true,
			noLiveSA:         true,
			wantRetriableErr: `failed to get service account shop/checkout: serviceaccounts "checkout" not found`,
		},
		{
			name:             "live read fails",
			noCachedSA:       true,
			liveGetErr:       errors.New("connection refused"),
			wantRetriableErr: "failed to get service account shop/checkout: connection refused",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			pcr := tc.pcr
			if pcr == nil {
				pcr = newTestPCR(t, ecdsaKey)
			}

			var liveObjects []runtime.Object
			if !tc.noLiveSA {
				liveObjects = append(liveObjects, firstNonNil(tc.liveSA, testServiceAccount()))
			}
			client := fake.NewClientset(liveObjects...)
			if tc.liveGetErr != nil {
				client.PrependReactor("get", "serviceaccounts", func(clienttesting.Action) (bool, runtime.Object, error) {
					return true, nil, tc.liveGetErr
				})
			}
			serviceAccounts := informers.NewSharedInformerFactory(client, 0).Core().V1().ServiceAccounts()
			if !tc.noCachedSA {
				if err := serviceAccounts.Informer().GetIndexer().Add(firstNonNil(tc.cachedSA, testServiceAccount())); err != nil {
					t.Fatalf("failed to add the service account to the informer cache: %v", err)
				}
			}

			mapper, err := NewTemplateMapper(testTrustDomain, client.CoreV1(), serviceAccounts, testingclock.NewFakePassiveClock(testNow))
			if err != nil {
				t.Fatalf("NewTemplateMapper() unexpected error: %v", err)
			}
			pod := tc.pod
			if pod == nil {
				pod = testPod()
			}
			template, event, err := mapper.MapPodCertRequestToX509Template(ktesting.Init(t), pcr, pod)
			if event != nil {
				t.Errorf("MapPodCertRequestToX509Template() returned an unexpected event: %+v", event)
			}

			denied, isDenied := errors.AsType[*podcertssigner.TemplateMapperDeniedError](err)
			switch {
			case tc.wantDeniedReason != "":
				if !isDenied {
					t.Fatalf("MapPodCertRequestToX509Template() error = %v, want a denial with reason %q", err, tc.wantDeniedReason)
				}
				if denied.Reason() != tc.wantDeniedReason {
					t.Errorf("denial reason = %q, want %q", denied.Reason(), tc.wantDeniedReason)
				}
				return
			case tc.wantRetriableErr != "":
				if err == nil || isDenied {
					t.Fatalf("MapPodCertRequestToX509Template() error = %v, want a retriable error", err)
				}
				if err.Error() != tc.wantRetriableErr {
					t.Errorf("MapPodCertRequestToX509Template() error = %q, want %q", err, tc.wantRetriableErr)
				}
				return
			case err != nil:
				t.Fatalf("MapPodCertRequestToX509Template() unexpected error: %v", err)
			}

			if template.KeyUsage != tc.wantKeyUsage {
				t.Errorf("KeyUsage = %v, want %v", template.KeyUsage, tc.wantKeyUsage)
			}
			if got := template.NotAfter.Sub(template.NotBefore); got != tc.wantLifetime {
				t.Errorf("lifetime = %v, want %v", got, tc.wantLifetime)
			}
			if want := testNow.Add(-backdate); !template.NotBefore.Equal(want) {
				t.Errorf("NotBefore = %v, want %v", template.NotBefore, want)
			}
		})
	}
}

func TestIssuedCertificateProfile(t *testing.T) {
	caCert, caKey, _, _ := newTestCA(t)
	key := generateECDSAKey(t)
	pcr := newTestPCR(t, key)

	client := fake.NewClientset(testServiceAccount())
	serviceAccounts := informers.NewSharedInformerFactory(client, 0).Core().V1().ServiceAccounts()
	mapper, err := NewTemplateMapper(testTrustDomain, client.CoreV1(), serviceAccounts, testingclock.NewFakePassiveClock(testNow))
	if err != nil {
		t.Fatalf("NewTemplateMapper() unexpected error: %v", err)
	}
	template, _, err := mapper.MapPodCertRequestToX509Template(ktesting.Init(t), pcr, testPod())
	if err != nil {
		t.Fatalf("MapPodCertRequestToX509Template() unexpected error: %v", err)
	}

	// Sign the template the same way the PodCertsSignerController does.
	der, err := x509.CreateCertificate(rand.Reader, template, caCert, template.PublicKey, caKey)
	if err != nil {
		t.Fatalf("failed to sign the certificate: %v", err)
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("failed to parse the issued certificate: %v", err)
	}

	if leaf.Version != 3 {
		t.Errorf("Version = %d, want 3", leaf.Version)
	}
	if leaf.SerialNumber.Sign() <= 0 {
		t.Errorf("SerialNumber = %v, want a positive number", leaf.SerialNumber)
	}
	if string(leaf.RawSubject) != string(emptyASN1Subject) {
		t.Errorf("Subject = %q, want an empty subject", leaf.Subject)
	}
	if len(leaf.DNSNames) != 0 || len(leaf.IPAddresses) != 0 || len(leaf.EmailAddresses) != 0 {
		t.Errorf("got DNS names %q, IP addresses %v, and email addresses %q, want none", leaf.DNSNames, leaf.IPAddresses, leaf.EmailAddresses)
	}
	var gotURIs []string
	for _, uri := range leaf.URIs {
		gotURIs = append(gotURIs, uri.String())
	}
	if diff := cmp.Diff([]string{"spiffe://cluster-a.example.com/serviceaccount/shop/checkout"}, gotURIs); diff != "" {
		t.Errorf("URIs mismatch (-want +got):\n%s", diff)
	}
	if leaf.KeyUsage != x509.KeyUsageDigitalSignature {
		t.Errorf("KeyUsage = %v, want %v", leaf.KeyUsage, x509.KeyUsageDigitalSignature)
	}
	if diff := cmp.Diff([]x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth}, leaf.ExtKeyUsage); diff != "" {
		t.Errorf("ExtKeyUsage mismatch (-want +got):\n%s", diff)
	}
	if !leaf.BasicConstraintsValid || leaf.IsCA {
		t.Errorf("BasicConstraintsValid = %t and IsCA = %t, want true and false", leaf.BasicConstraintsValid, leaf.IsCA)
	}
	publicKeyBytes, err := leaf.PublicKey.(*ecdsa.PublicKey).Bytes()
	if err != nil {
		t.Fatalf("failed to encode the public key: %v", err)
	}
	wantSubjectKeyID := sha256.Sum256(publicKeyBytes)
	if diff := cmp.Diff(wantSubjectKeyID[:20], leaf.SubjectKeyId); diff != "" {
		t.Errorf("SubjectKeyId mismatch (-want +got):\n%s", diff)
	}
	if diff := cmp.Diff(caCert.SubjectKeyId, leaf.AuthorityKeyId); diff != "" {
		t.Errorf("AuthorityKeyId mismatch (-want +got):\n%s", diff)
	}
	if want := testNow.Add(-backdate); !leaf.NotBefore.Equal(want) {
		t.Errorf("NotBefore = %v, want %v", leaf.NotBefore, want)
	}
	if got := leaf.NotAfter.Sub(leaf.NotBefore); got != time.Hour {
		t.Errorf("lifetime = %v, want %v", got, time.Hour)
	}

	// The subject alternative name extension must be critical because the
	// subject is empty. The PodIdentity extension must not be critical, so that
	// generic SPIFFE verifiers accept the certificate.
	wantCritical := map[string]bool{
		"2.5.29.14":           false, // subject key identifier
		"2.5.29.15":           true,  // key usage
		"2.5.29.17":           true,  // subject alternative name
		"2.5.29.19":           true,  // basic constraints
		"2.5.29.35":           false, // authority key identifier
		"2.5.29.37":           false, // extended key usage
		"1.3.6.1.4.1.57683.3": false, // PodIdentity
	}
	gotCritical := map[string]bool{}
	for _, ext := range leaf.Extensions {
		gotCritical[ext.Id.String()] = ext.Critical
	}
	if diff := cmp.Diff(wantCritical, gotCritical); diff != "" {
		t.Errorf("extensions and their criticality mismatch (-want +got):\n%s", diff)
	}

	podIdentity, err := sacert.PodIdentityFromCertificate(leaf)
	if err != nil {
		t.Fatalf("PodIdentityFromCertificate() unexpected error: %v", err)
	}
	wantPodIdentity := &sacert.PodIdentity{
		Namespace:          testNamespace,
		ServiceAccountName: testSAName,
		ServiceAccountUID:  testSAUID,
		PodName:            testPodName,
		PodUID:             testPodUID,
		NodeName:           testNodeName,
		NodeUID:            testNodeUID,
	}
	if diff := cmp.Diff(wantPodIdentity, podIdentity); diff != "" {
		t.Errorf("PodIdentity mismatch (-want +got):\n%s", diff)
	}

	roots := x509.NewCertPool()
	roots.AddCert(caCert)
	for _, usage := range []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth, x509.ExtKeyUsageServerAuth} {
		if _, err := leaf.Verify(x509.VerifyOptions{Roots: roots, CurrentTime: testNow, KeyUsages: []x509.ExtKeyUsage{usage}}); err != nil {
			t.Errorf("failed to verify the certificate for extended key usage %v: %v", usage, err)
		}
	}
}

func TestSignerIssuesCertificate(t *testing.T) {
	tCtx := ktesting.Init(t)
	caCert, _, caCertPath, caKeyPath := newTestCA(t)
	pcr := newTestPCR(t, generateECDSAKey(t))
	client := fake.NewClientset(pcr, testPod(), testServiceAccount())

	updates := make(chan *certv1.PodCertificateRequest, 1)
	client.PrependReactor("update", "podcertificaterequests", func(action clienttesting.Action) (bool, runtime.Object, error) {
		if action.GetSubresource() != "status" {
			return false, nil, nil
		}
		updated := action.(clienttesting.UpdateAction).GetObject().(*certv1.PodCertificateRequest)
		select {
		case updates <- updated.DeepCopy():
		default:
		}
		return true, updated, nil
	})

	factory := informers.NewSharedInformerFactory(client, 0)
	mapper, err := NewTemplateMapper(testTrustDomain, client.CoreV1(), factory.Core().V1().ServiceAccounts(), clock.RealClock{})
	if err != nil {
		t.Fatalf("NewTemplateMapper() unexpected error: %v", err)
	}
	signer, err := podcertssigner.NewPodCertificatesSigner(tCtx, sacert.SignerName, caCertPath, caKeyPath, mapper, client, factory.Core().V1().Pods())
	if err != nil {
		t.Fatalf("NewPodCertificatesSigner() unexpected error: %v", err)
	}
	signer.SetMetrics(Metrics())
	beforeIssued, err := testutil.GetCounterMetricValue(requestsTotal.WithLabelValues(podcertssigner.ResultIssued))
	if err != nil {
		t.Fatalf("GetCounterMetricValue: %v", err)
	}
	factory.Start(tCtx.Done())
	go signer.Run(tCtx, 1)

	var issued *certv1.PodCertificateRequest
	select {
	case issued = <-updates:
	case <-time.After(wait.ForeverTestTimeout):
		t.Fatal("timed out waiting for the signer to update the PodCertificateRequest status")
	}

	if len(issued.Status.Conditions) != 1 || issued.Status.Conditions[0].Type != certv1.PodCertificateRequestConditionTypeIssued {
		t.Fatalf("got conditions %+v, want a single Issued condition", issued.Status.Conditions)
	}
	if err := wait.PollUntilContextTimeout(tCtx, 10*time.Millisecond, wait.ForeverTestTimeout, true, func(context.Context) (bool, error) {
		afterIssued, err := testutil.GetCounterMetricValue(requestsTotal.WithLabelValues(podcertssigner.ResultIssued))
		if err != nil {
			return false, err
		}
		return afterIssued-beforeIssued >= 1, nil
	}); err != nil {
		t.Errorf("expected requests_total{result=%q} to increment: %v", podcertssigner.ResultIssued, err)
	}
	if gotExpiry, err := testutil.GetGaugeMetricValue(caExpirationTimestamp); err != nil {
		t.Errorf("GetGaugeMetricValue(caExpirationTimestamp): %v", err)
	} else if wantExpiry := float64(caCert.NotAfter.Unix()); gotExpiry != wantExpiry {
		t.Errorf("ca_expiration_timestamp_seconds = %v, want %v", gotExpiry, wantExpiry)
	}
	chain, err := certutil.ParseCertsPEM([]byte(issued.Status.CertificateChain))
	if err != nil {
		t.Fatalf("failed to parse the certificate chain: %v", err)
	}
	if len(chain) != 2 || !chain[1].Equal(caCert) {
		t.Fatalf("got a chain of %d certificates, want the leaf followed by the signing CA", len(chain))
	}
	roots := x509.NewCertPool()
	roots.AddCert(caCert)
	if _, err := chain[0].Verify(x509.VerifyOptions{Roots: roots, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}); err != nil {
		t.Errorf("failed to verify the issued certificate: %v", err)
	}
	if len(chain[0].URIs) != 1 || chain[0].URIs[0].String() != "spiffe://cluster-a.example.com/serviceaccount/shop/checkout" {
		t.Errorf("URIs = %v, want the service account's SPIFFE ID", chain[0].URIs)
	}
	if !issued.Status.NotBefore.Time.Equal(chain[0].NotBefore) || !issued.Status.NotAfter.Time.Equal(chain[0].NotAfter) {
		t.Errorf("status validity [%v, %v] doesn't match the certificate validity [%v, %v]",
			issued.Status.NotBefore, issued.Status.NotAfter, chain[0].NotBefore, chain[0].NotAfter)
	}
}

func TestCheckKeyType(t *testing.T) {
	x25519Key, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("failed to generate an X25519 key: %v", err)
	}
	for _, tc := range []struct {
		name      string
		publicKey any
	}{
		{name: "X25519", publicKey: x25519Key.PublicKey()},
		{name: "unknown algorithm", publicKey: nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := checkKeyType(tc.publicKey)
			if err == nil {
				t.Fatal("checkKeyType() succeeded, want an error")
			}
			if want := "use an RSA, ECDSA, Ed25519, or ML-DSA key"; !strings.Contains(err.Error(), want) {
				t.Errorf("checkKeyType() error = %q, want an error that suggests supported key types", err)
			}
		})
	}
}

func TestSerialNumber(t *testing.T) {
	limit := new(big.Int).Lsh(big.NewInt(1), 128)
	seen := map[string]bool{}
	for range 100 {
		serial, err := serialNumber()
		if err != nil {
			t.Fatalf("serialNumber() unexpected error: %v", err)
		}
		if serial.Sign() <= 0 || serial.Cmp(limit) > 0 {
			t.Fatalf("serialNumber() = %v, want a value in [1, 2^128]", serial)
		}
		if seen[serial.String()] {
			t.Fatalf("serialNumber() returned %v twice", serial)
		}
		seen[serial.String()] = true
	}
}

func TestSubjectKeyIDMalformed(t *testing.T) {
	if _, err := subjectKeyID([]byte("not a subject public key info")); err == nil {
		t.Error("subjectKeyID() succeeded with malformed input, want an error")
	}
}

func generateECDSAKey(t *testing.T) *ecdsa.PrivateKey {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("failed to generate an ECDSA key: %v", err)
	}
	return key
}

// newTestCA returns a self-signed CA, and the paths of PEM files that contain
// its certificate and key. The CA is valid both at testNow and at the current
// time.
func newTestCA(t *testing.T) (*x509.Certificate, crypto.Signer, string, string) {
	t.Helper()
	key := generateECDSAKey(t)
	now := time.Now()
	notBefore, notAfter := now, now
	if testNow.Before(notBefore) {
		notBefore = testNow
	}
	if testNow.After(notAfter) {
		notAfter = testNow
	}
	template := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "service-account-identity-ca"},
		NotBefore:             notBefore.Add(-24 * time.Hour),
		NotAfter:              notAfter.Add(365 * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, key.Public(), key)
	if err != nil {
		t.Fatalf("failed to create the CA certificate: %v", err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("failed to parse the CA certificate: %v", err)
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatalf("failed to marshal the CA key: %v", err)
	}

	dir := t.TempDir()
	certPath := filepath.Join(dir, "ca.crt")
	keyPath := filepath.Join(dir, "ca.key")
	if err := os.WriteFile(certPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600); err != nil {
		t.Fatalf("failed to write the CA certificate: %v", err)
	}
	if err := os.WriteFile(keyPath, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}), 0o600); err != nil {
		t.Fatalf("failed to write the CA key: %v", err)
	}
	return cert, key, certPath, keyPath
}

func stubCSR(t *testing.T, key crypto.Signer, template *x509.CertificateRequest) []byte {
	t.Helper()
	der, err := x509.CreateCertificateRequest(rand.Reader, template, key)
	if err != nil {
		t.Fatalf("failed to create a PKCS#10 request: %v", err)
	}
	return der
}

func newTestPCR(t *testing.T, key crypto.Signer) *certv1.PodCertificateRequest {
	t.Helper()
	return &certv1.PodCertificateRequest{
		ObjectMeta: metav1.ObjectMeta{Namespace: testNamespace, Name: "pcr"},
		Spec: certv1.PodCertificateRequestSpec{
			SignerName:           sacert.SignerName,
			PodName:              testPodName,
			PodUID:               testPodUID,
			ServiceAccountName:   testSAName,
			ServiceAccountUID:    testSAUID,
			NodeName:             testNodeName,
			NodeUID:              testNodeUID,
			MaxExpirationSeconds: ptr.To[int32](60 * 60),
			StubPKCS10Request:    stubCSR(t, key, &x509.CertificateRequest{}),
		},
	}
}

func withPCR(pcr *certv1.PodCertificateRequest, mutate func(*certv1.PodCertificateRequest)) *certv1.PodCertificateRequest {
	mutate(pcr)
	return pcr
}

func testPod() *corev1.Pod {
	return &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{Namespace: testNamespace, Name: testPodName, UID: testPodUID},
		Spec:       corev1.PodSpec{ServiceAccountName: testSAName, NodeName: testNodeName},
	}
}

func testServiceAccount() *corev1.ServiceAccount {
	return &corev1.ServiceAccount{
		ObjectMeta: metav1.ObjectMeta{Namespace: testNamespace, Name: testSAName, UID: testSAUID},
	}
}

func withSA(sa *corev1.ServiceAccount, mutate func(*corev1.ServiceAccount)) *corev1.ServiceAccount {
	mutate(sa)
	return sa
}

// firstNonNil returns the first argument that is not nil.
func firstNonNil[T any](values ...*T) *T {
	for _, v := range values {
		if v != nil {
			return v
		}
	}
	return nil
}
