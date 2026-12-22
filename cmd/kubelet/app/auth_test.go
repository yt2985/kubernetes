/*
Copyright 2025 The Kubernetes Authors.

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

package app

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	authenticationv1 "k8s.io/api/authentication/v1"
	authenticationv1alpha1 "k8s.io/api/authentication/v1alpha1"
	certificatesv1 "k8s.io/api/certificates/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/util/wait"
	"k8s.io/apiserver/pkg/authorization/authorizer"
	clientset "k8s.io/client-go/kubernetes"
	"k8s.io/client-go/kubernetes/fake"
	authorizationv1client "k8s.io/client-go/kubernetes/typed/authorization/v1"
	"k8s.io/client-go/rest"
	clienttesting "k8s.io/client-go/testing"
	kubeletconfig "k8s.io/kubernetes/pkg/kubelet/apis/config"
)

func TestAuthzWebhookRequestEncoding(t *testing.T) {
	testCases := []struct {
		name                    string
		ContentType             string
		ExpectContentType       string
		ExpectRequestBodyPrefix []byte
	}{
		{
			name:                    "json",
			ContentType:             "application/json",
			ExpectContentType:       "application/json",
			ExpectRequestBodyPrefix: []byte(`{`),
		},
		{
			name:                    "empty",
			ContentType:             "",
			ExpectContentType:       "application/json",
			ExpectRequestBodyPrefix: []byte(`{`),
		},
		{
			name:                    "protobuf",
			ContentType:             "application/vnd.kubernetes.protobuf",
			ExpectContentType:       "application/vnd.kubernetes.protobuf",
			ExpectRequestBodyPrefix: []byte("\x6b\x38\x73\x00"), // k8s protobuf magic number
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			handlerInvoked := make(chan struct{})
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				defer close(handlerInvoked)

				if got := r.Header.Get("Content-Type"); got != tc.ExpectContentType {
					t.Errorf("unexpected Content-Type: got %q, want %q", got, tc.ExpectContentType)
				}

				body, err := io.ReadAll(r.Body)
				if err != nil {
					t.Fatalf("failed to read request body: %v", err)
				}
				if !bytes.HasPrefix(body, tc.ExpectRequestBodyPrefix) {
					t.Errorf("request body should have prefix %q, but got %q", tc.ExpectRequestBodyPrefix, body)
				}

				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(http.StatusOK)
				if _, err := w.Write([]byte(`{"kind":"SubjectAccessReview","apiVersion":"authorization.k8s.io/v1","status":{"allowed":true}}`)); err != nil {
					t.Fatalf("unexpected response write failure: %v", err)
				}
			}))
			defer server.Close()

			cfg := &rest.Config{
				Host: server.URL,
				ContentConfig: rest.ContentConfig{
					ContentType: tc.ContentType,
				},
			}

			authzClient, err := authorizationv1client.NewForConfigAndClient(cfg, server.Client())
			if err != nil {
				t.Fatalf("failed to create authorization client: %v", err)
			}

			authz, err := BuildAuthz(authzClient, kubeletconfig.KubeletAuthorization{Mode: kubeletconfig.KubeletAuthorizationModeWebhook})
			if err != nil {
				t.Fatalf("failed to build authorizer: %v", err)
			}

			if _, _, err := authz.Authorize(context.Background(), &authorizer.AttributesRecord{}); err != nil {
				t.Fatalf("Authorize failed: %v", err)
			}

			select {
			case <-handlerInvoked:
			default:
				t.Fatal("webhook handler not invoked")
			}
		})
	}
}

func TestAuthnWebhookRequestEncoding(t *testing.T) {
	testCases := []struct {
		name                    string
		ContentType             string
		ExpectContentType       string
		ExpectRequestBodyPrefix []byte
	}{
		{
			name:                    "json",
			ContentType:             "application/json",
			ExpectContentType:       "application/json",
			ExpectRequestBodyPrefix: []byte(`{`),
		},
		{
			name:                    "empty",
			ContentType:             "",
			ExpectContentType:       "application/json",
			ExpectRequestBodyPrefix: []byte(`{`),
		},
		{
			name:                    "protobuf",
			ContentType:             "application/vnd.kubernetes.protobuf",
			ExpectContentType:       "application/vnd.kubernetes.protobuf",
			ExpectRequestBodyPrefix: []byte("\x6b\x38\x73\x00"), // k8s protobuf magic number
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			handlerInvoked := make(chan struct{})
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				defer close(handlerInvoked)

				if got := r.Header.Get("Content-Type"); got != tc.ExpectContentType {
					t.Errorf("unexpected Content-Type: got %q, want %q", got, tc.ExpectContentType)
				}

				body, err := io.ReadAll(r.Body)
				if err != nil {
					t.Fatalf("failed to read request body: %v", err)
				}
				if !bytes.HasPrefix(body, tc.ExpectRequestBodyPrefix) {
					t.Errorf("request body should have prefix %q, but got %q", tc.ExpectRequestBodyPrefix, body)
				}

				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(http.StatusOK)
				if _, err := w.Write([]byte(`{"kind":"TokenReview","apiVersion":"authentication.k8s.io/v1","status":{"authenticated":true}}`)); err != nil {
					t.Fatalf("unexpected response write failure: %v", err)
				}
			}))
			defer server.Close()

			cfg := &rest.Config{
				Host: server.URL,
				ContentConfig: rest.ContentConfig{
					ContentType: tc.ContentType,
				},
			}

			authnClient, err := clientset.NewForConfigAndClient(cfg, server.Client())
			if err != nil {
				t.Fatalf("failed to create authentication client: %v", err)
			}

			authn, _, _, err := BuildAuthn(authnClient, kubeletconfig.KubeletAuthentication{
				Webhook: kubeletconfig.KubeletWebhookAuthentication{
					Enabled: true,
				},
			})
			if err != nil {
				t.Fatalf("failed to build authenticator: %v", err)
			}

			request, err := http.NewRequestWithContext(context.TODO(), http.MethodGet, "/fooz", nil)
			if err != nil {
				t.Fatalf("failed to build test request: %v", err)
			}
			request.Header.Set("Authorization", "Bearer foo")

			if _, _, err := authn.AuthenticateRequest(request); err != nil {
				t.Fatalf("AuthenticateToken failed: %v", err)
			}

			select {
			case <-handlerInvoked:
			default:
				t.Fatal("webhook handler not invoked")
			}
		})
	}
}

func TestBuildAuthnServiceAccountCertificates(t *testing.T) {
	const trustDomain = "cluster-a.example.com"
	caCert, caKey := newTestCA(t)
	caPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caCert.Raw})
	authn := kubeletconfig.KubeletAuthentication{
		ServiceAccountCertificate: kubeletconfig.KubeletServiceAccountCertificateAuthentication{
			Enabled:     true,
			TrustDomain: trustDomain,
			CacheTTL:    metav1.Duration{Duration: 2 * time.Minute},
		},
	}

	t.Run("requires a client", func(t *testing.T) {
		if _, _, _, err := BuildAuthn(nil, authn); err == nil || !strings.Contains(err.Error(), "cannot use service account certificate authentication") {
			t.Errorf("Expected an error about the missing client, got: %v", err)
		}
	})

	t.Run("authenticates with CertificateReviews", func(t *testing.T) {
		bundle := &certificatesv1.ClusterTrustBundle{
			ObjectMeta: metav1.ObjectMeta{
				Name: "kubernetes.io:service-account-identity:test",
				Labels: map[string]string{
					"certificates.k8s.io/workload-trust-domain": trustDomain,
					"certificates.k8s.io/peer-trust-domain":     trustDomain,
				},
			},
			Spec: certificatesv1.ClusterTrustBundleSpec{
				SignerName:  "kubernetes.io/service-account-identity",
				TrustBundle: string(caPEM),
			},
		}
		client := fake.NewClientset(bundle)
		var reviews int
		client.PrependReactor("create", "certificatereviews", func(action clienttesting.Action) (bool, runtime.Object, error) {
			reviews++
			review := action.(clienttesting.CreateAction).GetObject().(*authenticationv1alpha1.CertificateReview).DeepCopy()
			review.Status = authenticationv1alpha1.CertificateReviewStatus{
				Authenticated: true,
				User:          authenticationv1.UserInfo{Username: "system:serviceaccount:monitoring:metrics-agent"},
			}
			return true, review, nil
		})

		authenticator, run, clientCAs, err := BuildAuthn(client, authn)
		if err != nil {
			t.Fatalf("Failed to build the authenticator: %v", err)
		}
		stopCh := make(chan struct{})
		defer close(stopCh)
		run(stopCh)

		// kubelet advertises the trust anchors once it loads them.
		if err := wait.PollUntilContextTimeout(context.Background(), 10*time.Millisecond, wait.ForeverTestTimeout, true, func(context.Context) (bool, error) {
			return bytes.Contains(clientCAs.CurrentCABundleContent(), bytes.TrimSpace(caPEM)), nil
		}); err != nil {
			t.Fatalf("The service account trust anchors were never advertised: %v", err)
		}

		request, err := http.NewRequestWithContext(context.Background(), http.MethodGet, "/metrics", nil)
		if err != nil {
			t.Fatalf("Failed to build the request: %v", err)
		}
		request.TLS = &tls.ConnectionState{PeerCertificates: []*x509.Certificate{newTestLeaf(t, caCert, caKey, "spiffe://"+trustDomain+"/serviceaccount/monitoring/metrics-agent")}}
		resp, ok, err := authenticator.AuthenticateRequest(request)
		if err != nil || !ok {
			t.Fatalf("Expected the certificate to be authenticated, got ok=%v, err=%v", ok, err)
		}
		if got, want := resp.User.GetName(), "system:serviceaccount:monitoring:metrics-agent"; got != want {
			t.Errorf("Expected user %q, got %q", want, got)
		}
		if reviews != 1 {
			t.Errorf("Expected one CertificateReview, got %d", reviews)
		}

		// kubelet's dedicated ClusterTrustBundle watch restricts results to the
		// service account certificate signer on the server side.
		var sawSignerFieldSelector bool
		for _, action := range client.Actions() {
			listAction, ok := action.(clienttesting.ListAction)
			if !ok || listAction.GetResource().Resource != "clustertrustbundles" {
				continue
			}
			if got, want := listAction.GetListRestrictions().Fields.String(), "spec.signerName=kubernetes.io/service-account-identity"; got == want {
				sawSignerFieldSelector = true
			}
		}
		if !sawSignerFieldSelector {
			t.Errorf("Expected kubelet's ClusterTrustBundle list to filter by spec.signerName=kubernetes.io/service-account-identity")
		}
	})
}

func newTestCA(t *testing.T) (*x509.Certificate, *ecdsa.PrivateKey) {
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

func newTestLeaf(t *testing.T, caCert *x509.Certificate, caKey *ecdsa.PrivateKey, spiffeID string) *x509.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("Failed to generate a key: %v", err)
	}
	uri, err := url.Parse(spiffeID)
	if err != nil {
		t.Fatalf("Failed to parse the SPIFFE ID: %v", err)
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(2),
		NotBefore:    time.Now().Add(-time.Minute),
		NotAfter:     time.Now().Add(time.Hour),
		URIs:         []*url.URL{uri},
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
