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

package authenticatorfactory

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"

	authenticationv1 "k8s.io/api/authentication/v1"
	authenticationv1alpha1 "k8s.io/api/authentication/v1alpha1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/util/wait"
	"k8s.io/apiserver/pkg/authentication/user"
	"k8s.io/apiserver/pkg/server/dynamiccertificates"
)

const testTrustDomain = "cluster-a.example.com"

// fakeReviewer authenticates every CertificateReview as the reviewer's user.
type fakeReviewer struct {
	user authenticationv1.UserInfo
}

func (r *fakeReviewer) Create(_ context.Context, review *authenticationv1alpha1.CertificateReview, _ metav1.CreateOptions) (*authenticationv1alpha1.CertificateReview, error) {
	result := review.DeepCopy()
	result.Status = authenticationv1alpha1.CertificateReviewStatus{Authenticated: true, User: r.user}
	return result, nil
}

func TestDelegatingServiceAccountCertificateAuthentication(t *testing.T) {
	caCert, caKey := newCA(t)
	caProvider, err := dynamiccertificates.NewStaticCAContent("service-account-certificates", pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caCert.Raw}))
	if err != nil {
		t.Fatalf("Failed to create the CA provider: %v", err)
	}
	reviewer := &fakeReviewer{user: authenticationv1.UserInfo{
		Username: "system:serviceaccount:shop:checkout",
		Groups:   []string{"system:serviceaccounts", "system:serviceaccounts:shop"},
	}}
	backoff := wait.Backoff{Duration: time.Millisecond, Factor: 1, Steps: 1}

	for _, tc := range []struct {
		name    string
		config  DelegatingAuthenticatorConfig
		wantErr string
	}{
		{
			name: "service account certificates",
			config: DelegatingAuthenticatorConfig{
				CertificateReviewClient:                    reviewer,
				ServiceAccountCertificateCAContentProvider: caProvider,
				ServiceAccountSPIFFETrustDomain:            testTrustDomain,
				CertificateReviewCacheTTL:                  time.Minute,
				WebhookRetryBackoff:                        &backoff,
			},
		},
		{
			name: "no trust anchors",
			config: DelegatingAuthenticatorConfig{
				CertificateReviewClient:         reviewer,
				ServiceAccountSPIFFETrustDomain: testTrustDomain,
				WebhookRetryBackoff:             &backoff,
			},
			wantErr: "requires the trust anchors of service account certificates",
		},
		{
			name: "no retry backoff",
			config: DelegatingAuthenticatorConfig{
				CertificateReviewClient:                    reviewer,
				ServiceAccountCertificateCAContentProvider: caProvider,
				ServiceAccountSPIFFETrustDomain:            testTrustDomain,
			},
			wantErr: "retry backoff parameters",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			authn, _, err := tc.config.New()
			if len(tc.wantErr) != 0 {
				if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
					t.Fatalf("Expected an error containing %q, got: %v", tc.wantErr, err)
				}
				return
			}
			if err != nil {
				t.Fatalf("Unexpected error: %v", err)
			}

			leaf := newLeaf(t, caCert, caKey)
			resp, ok, err := authn.AuthenticateRequest(&http.Request{TLS: &tls.ConnectionState{PeerCertificates: []*x509.Certificate{leaf}}})
			if err != nil || !ok {
				t.Fatalf("Expected the certificate to be authenticated, got ok=%v, err=%v", ok, err)
			}
			want := &user.DefaultInfo{
				Name:   "system:serviceaccount:shop:checkout",
				Groups: []string{"system:serviceaccounts", "system:serviceaccounts:shop", user.AllAuthenticated},
				Extra:  map[string][]string{},
			}
			if diff := cmp.Diff(want, resp.User); diff != "" {
				t.Errorf("Unexpected user (-want +got):\n%s", diff)
			}
		})
	}
}

func newCA(t *testing.T) (*x509.Certificate, *ecdsa.PrivateKey) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("Failed to generate a key: %v", err)
	}
	template := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "service-account-ca"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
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
	return cert, key
}

// newLeaf issues a client certificate with a SPIFFE ID in the test trust
// domain. kube-apiserver checks the rest of the certificate in the
// CertificateReview.
func newLeaf(t *testing.T, caCert *x509.Certificate, caKey *ecdsa.PrivateKey) *x509.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("Failed to generate a key: %v", err)
	}
	spiffeID, err := url.Parse("spiffe://" + testTrustDomain + "/serviceaccount/shop/checkout")
	if err != nil {
		t.Fatalf("Failed to parse the SPIFFE ID: %v", err)
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(2),
		NotBefore:    time.Now().Add(-time.Minute),
		NotAfter:     time.Now().Add(time.Hour),
		URIs:         []*url.URL{spiffeID},
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, template, caCert, key.Public(), caKey)
	if err != nil {
		t.Fatalf("Failed to issue the certificate: %v", err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("Failed to parse the certificate: %v", err)
	}
	return cert
}

type countingCAProvider struct {
	dynamiccertificates.CAContentProvider
	verifyCalls int
}

func (p *countingCAProvider) VerifyOptions() (x509.VerifyOptions, bool) {
	p.verifyCalls++
	return p.CAContentProvider.VerifyOptions()
}

func TestDelegatingServiceAccountCertificateBeforeClientCA(t *testing.T) {
	saCA, saCAKey := newCA(t)
	saCAProvider, err := dynamiccertificates.NewStaticCAContent("service-account-certificates", pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: saCA.Raw}))
	if err != nil {
		t.Fatalf("Failed to create the SA CA provider: %v", err)
	}
	clientCA, clientCAKey := newCA(t)
	staticClientCA, err := dynamiccertificates.NewStaticCAContent("client-ca", pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: clientCA.Raw}))
	if err != nil {
		t.Fatalf("Failed to create the client CA provider: %v", err)
	}
	reviewer := &fakeReviewer{user: authenticationv1.UserInfo{
		Username: "system:serviceaccount:shop:checkout",
		Groups:   []string{"system:serviceaccounts", "system:serviceaccounts:shop"},
	}}
	backoff := wait.Backoff{Duration: time.Millisecond, Factor: 1, Steps: 1}

	clientCAProvider := &countingCAProvider{CAContentProvider: staticClientCA}
	authn, _, err := (DelegatingAuthenticatorConfig{
		ClientCertificateCAContentProvider:         clientCAProvider,
		CertificateReviewClient:                    reviewer,
		ServiceAccountCertificateCAContentProvider: saCAProvider,
		ServiceAccountSPIFFETrustDomain:            testTrustDomain,
		CertificateReviewCacheTTL:                  time.Minute,
		WebhookRetryBackoff:                        &backoff,
	}).New()
	if err != nil {
		t.Fatalf("DelegatingAuthenticatorConfig.New() unexpected error: %v", err)
	}

	// A valid service account certificate authenticates without invoking the
	// client CA authenticator.
	resp, ok, err := authn.AuthenticateRequest(&http.Request{TLS: &tls.ConnectionState{PeerCertificates: []*x509.Certificate{newLeaf(t, saCA, saCAKey)}}})
	if err != nil || !ok {
		t.Fatalf("Expected service account certificate to authenticate, got ok=%v, err=%v", ok, err)
	}
	if got := resp.User.GetName(); got != "system:serviceaccount:shop:checkout" {
		t.Errorf("Expected user %q, got %q", "system:serviceaccount:shop:checkout", got)
	}
	if clientCAProvider.verifyCalls != 0 {
		t.Errorf("Expected 0 client CA VerifyOptions calls for a valid service account cert, got %d", clientCAProvider.verifyCalls)
	}

	// A regular client certificate (no SPIFFE ID) still falls through to the
	// client CA authenticator.
	clientKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("Failed to generate a key: %v", err)
	}
	der, err := x509.CreateCertificate(rand.Reader, &x509.Certificate{
		SerialNumber: big.NewInt(3),
		Subject:      pkix.Name{CommonName: "alice"},
		NotBefore:    time.Now().Add(-time.Minute),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}, clientCA, clientKey.Public(), clientCAKey)
	if err != nil {
		t.Fatalf("Failed to issue client certificate: %v", err)
	}
	clientLeaf, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("Failed to parse client certificate: %v", err)
	}
	resp, ok, err = authn.AuthenticateRequest(&http.Request{TLS: &tls.ConnectionState{PeerCertificates: []*x509.Certificate{clientLeaf}}})
	if err != nil || !ok {
		t.Fatalf("Expected client certificate to authenticate, got ok=%v, err=%v", ok, err)
	}
	if got := resp.User.GetName(); got != "alice" {
		t.Errorf("Expected user %q, got %q", "alice", got)
	}
	if clientCAProvider.verifyCalls != 1 {
		t.Errorf("Expected 1 client CA VerifyOptions call for a regular client cert, got %d", clientCAProvider.verifyCalls)
	}
}
