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

package authenticator

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"net/http"
	"testing"
	"time"

	"k8s.io/apiserver/pkg/authentication/authenticator"
	"k8s.io/apiserver/pkg/authentication/authenticatorfactory"
	"k8s.io/apiserver/pkg/authentication/request/headerrequest"
	"k8s.io/apiserver/pkg/authentication/user"
	"k8s.io/apiserver/pkg/server/dynamiccertificates"
)

type countingCAProvider struct {
	dynamiccertificates.CAContentProvider
	verifyCalls int
}

func (p *countingCAProvider) VerifyOptions() (x509.VerifyOptions, bool) {
	p.verifyCalls++
	return p.CAContentProvider.VerifyOptions()
}

func TestServiceAccountCertificateAuthenticatorOrder(t *testing.T) {
	clientCA, clientCAKey, clientCAPEM := newTestCA(t, "client-ca")
	clientLeaf := newTestClientCert(t, clientCA, clientCAKey, "alice")
	proxyCA, proxyCAKey, proxyCAPEM := newTestCA(t, "front-proxy-ca")
	proxyLeaf := newTestClientCert(t, proxyCA, proxyCAKey, "front-proxy")

	for _, tc := range []struct {
		name            string
		leaf            *x509.Certificate
		headers         http.Header
		saAuth          authenticator.Request
		wantUser        string
		wantClientCalls int
		wantSACalls     int
	}{
		{
			name: "runs before client CA so valid service account certs skip it",
			leaf: clientLeaf,
			saAuth: authenticator.RequestFunc(func(*http.Request) (*authenticator.Response, bool, error) {
				return &authenticator.Response{User: &user.DefaultInfo{Name: "system:serviceaccount:shop:checkout"}}, true, nil
			}),
			wantUser:        "system:serviceaccount:shop:checkout",
			wantClientCalls: 0,
			wantSACalls:     1,
		},
		{
			name: "unselected certificate falls through to client CA",
			leaf: clientLeaf,
			saAuth: authenticator.RequestFunc(func(*http.Request) (*authenticator.Response, bool, error) {
				return nil, false, nil
			}),
			wantUser:        "alice",
			wantClientCalls: 1,
			wantSACalls:     1,
		},
		{
			name:    "front proxy still runs before service account authenticator",
			leaf:    proxyLeaf,
			headers: http.Header{"X-Remote-User": {"bob"}},
			saAuth: authenticator.RequestFunc(func(*http.Request) (*authenticator.Response, bool, error) {
				return &authenticator.Response{User: &user.DefaultInfo{Name: "system:serviceaccount:shop:checkout"}}, true, nil
			}),
			wantUser:        "bob",
			wantClientCalls: 0,
			wantSACalls:     0,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			staticClientCA, err := dynamiccertificates.NewStaticCAContent("client-ca", clientCAPEM)
			if err != nil {
				t.Fatalf("Failed to create client CA provider: %v", err)
			}
			clientCAProvider := &countingCAProvider{CAContentProvider: staticClientCA}

			staticProxyCA, err := dynamiccertificates.NewStaticCAContent("front-proxy-ca", proxyCAPEM)
			if err != nil {
				t.Fatalf("Failed to create front proxy CA provider: %v", err)
			}

			saCalls := 0
			cfg := Config{
				ClientCAContentProvider: clientCAProvider,
				RequestHeaderConfig: &authenticatorfactory.RequestHeaderConfig{
					CAContentProvider:   staticProxyCA,
					AllowedClientNames:  headerrequest.StaticStringSlice{"front-proxy"},
					UsernameHeaders:     headerrequest.StaticStringSlice{"X-Remote-User"},
					UIDHeaders:          headerrequest.StaticStringSlice{"X-Remote-Uid"},
					GroupHeaders:        headerrequest.StaticStringSlice{"X-Remote-Group"},
					ExtraHeaderPrefixes: headerrequest.StaticStringSlice{"X-Remote-Extra-"},
				},
				ServiceAccountCertificateAuthenticator: authenticator.RequestFunc(func(req *http.Request) (*authenticator.Response, bool, error) {
					saCalls++
					return tc.saAuth.AuthenticateRequest(req)
				}),
			}
			authn, _, _, _, err := cfg.New(t.Context())
			if err != nil {
				t.Fatalf("Config.New() unexpected error: %v", err)
			}

			req := &http.Request{
				Header: tc.headers,
				TLS:    &tls.ConnectionState{PeerCertificates: []*x509.Certificate{tc.leaf}},
			}
			if req.Header == nil {
				req.Header = http.Header{}
			}
			resp, ok, err := authn.AuthenticateRequest(req)
			if err != nil || !ok {
				t.Fatalf("Expected authentication to succeed, got ok=%v, err=%v", ok, err)
			}
			if got := resp.User.GetName(); got != tc.wantUser {
				t.Errorf("Expected user %q, got %q", tc.wantUser, got)
			}
			if clientCAProvider.verifyCalls != tc.wantClientCalls {
				t.Errorf("Expected %d client CA VerifyOptions calls, got %d", tc.wantClientCalls, clientCAProvider.verifyCalls)
			}
			if saCalls != tc.wantSACalls {
				t.Errorf("Expected %d service account authenticator calls, got %d", tc.wantSACalls, saCalls)
			}
		})
	}
}

func newTestCA(t *testing.T, cn string) (*x509.Certificate, *ecdsa.PrivateKey, []byte) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("Failed to generate a key: %v", err)
	}
	template := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: cn},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		KeyUsage:              x509.KeyUsageCertSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, key.Public(), key)
	if err != nil {
		t.Fatalf("Failed to create CA certificate: %v", err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("Failed to parse CA certificate: %v", err)
	}
	return cert, key, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}

func newTestClientCert(t *testing.T, ca *x509.Certificate, caKey *ecdsa.PrivateKey, cn string) *x509.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("Failed to generate a key: %v", err)
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(2),
		Subject:      pkix.Name{CommonName: cn},
		NotBefore:    time.Now().Add(-time.Minute),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, template, ca, key.Public(), caKey)
	if err != nil {
		t.Fatalf("Failed to create client certificate: %v", err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("Failed to parse client certificate: %v", err)
	}
	return cert
}
