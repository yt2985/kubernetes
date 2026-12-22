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

package validation

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"strings"
	"testing"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/kubernetes/pkg/apis/authentication"
)

func TestValidateTokenRequestAttestations(t *testing.T) {
	validExpiration := int64(MinTokenAgeSec + 1)

	webhookRef := &authentication.BoundObjectReference{
		Kind:       "ValidatingWebhookConfiguration",
		APIVersion: "admissionregistration.k8s.io/v1",
		Name:       "my-webhook",
		UID:        "uid-123",
	}

	tests := []struct {
		name    string
		tr      *authentication.TokenRequest
		wantErr string
	}{
		{
			name: "valid: no attestations, no bound object",
			tr: &authentication.TokenRequest{
				Spec: authentication.TokenRequestSpec{
					ExpirationSeconds: &validExpiration,
				},
			},
		},
		{
			name: "valid: correct admissionReviewAPIGroups with webhook bound object ref",
			tr: &authentication.TokenRequest{
				Spec: authentication.TokenRequestSpec{
					ExpirationSeconds: &validExpiration,
					Audiences:         []string{"https://example.com"},
					BoundObjectRef:    webhookRef,
					Attestations: map[string]authentication.AttestationValue{
						authentication.AttestationAdmissionReviewAPIGroups: {"apps"},
					},
				},
			},
		},
		{
			name: "invalid: empty attestation value",
			tr: &authentication.TokenRequest{
				Spec: authentication.TokenRequestSpec{
					ExpirationSeconds: &validExpiration,
					Audiences:         []string{"https://example.com"},
					BoundObjectRef:    webhookRef,
					Attestations: map[string]authentication.AttestationValue{
						authentication.AttestationAdmissionReviewAPIGroups: {},
					},
				},
			},
			wantErr: `spec.attestations[admissionReviewAPIGroups]: Invalid value: []: must specify a single value`,
		},
		{
			name: "invalid: unknown key",
			tr: &authentication.TokenRequest{
				Spec: authentication.TokenRequestSpec{
					ExpirationSeconds: &validExpiration,
					Audiences:         []string{"https://example.com"},
					BoundObjectRef:    webhookRef,
					Attestations: map[string]authentication.AttestationValue{
						authentication.AttestationAdmissionReviewAPIGroups: {"apps"},
						"unknownKey": {"value"},
					},
				},
			},
			wantErr: `spec.attestations: Invalid value: {"admissionReviewAPIGroups":["apps"],"unknownKey":["value"]}: webhook bound requests require exactly one admissionReviewAPIGroups attestation`,
		},
		{
			name: "invalid: multiple values for admissionReviewAPIGroups",
			tr: &authentication.TokenRequest{
				Spec: authentication.TokenRequestSpec{
					ExpirationSeconds: &validExpiration,
					Audiences:         []string{"https://example.com"},
					BoundObjectRef: &authentication.BoundObjectReference{
						Kind:       "MutatingWebhookConfiguration",
						APIVersion: "admissionregistration.k8s.io/v1",
						Name:       "my-webhook",
						UID:        "uid-123",
					},
					Attestations: map[string]authentication.AttestationValue{
						authentication.AttestationAdmissionReviewAPIGroups: {"apps", "extensions"},
					},
				},
			},
			wantErr: `spec.attestations[admissionReviewAPIGroups]: Invalid value: ["apps","extensions"]: must specify a single value`,
		},
		{
			name: "invalid: empty string value",
			tr: &authentication.TokenRequest{
				Spec: authentication.TokenRequestSpec{
					ExpirationSeconds: &validExpiration,
					Audiences:         []string{"https://example.com"},
					BoundObjectRef:    webhookRef,
					Attestations: map[string]authentication.AttestationValue{
						authentication.AttestationAdmissionReviewAPIGroups: {""},
					},
				},
			},
			wantErr: `spec.attestations[admissionReviewAPIGroups][0]: Invalid value: "": may not be an empty string`,
		},
		{
			name: "invalid: attestations with Pod bound object",
			tr: &authentication.TokenRequest{
				ObjectMeta: metav1.ObjectMeta{},
				Spec: authentication.TokenRequestSpec{
					ExpirationSeconds: &validExpiration,
					BoundObjectRef: &authentication.BoundObjectReference{
						Kind:       "Pod",
						APIVersion: "v1",
						Name:       "my-pod",
						UID:        "uid-123",
					},
					Attestations: map[string]authentication.AttestationValue{
						authentication.AttestationAdmissionReviewAPIGroups: {"apps"},
					},
				},
			},
			wantErr: `spec.attestations: Invalid value: {"admissionReviewAPIGroups":["apps"]}: attestations may only be specified with a webhook bound object reference`,
		},
		{
			name: "invalid: attestations without bound object ref",
			tr: &authentication.TokenRequest{
				Spec: authentication.TokenRequestSpec{
					ExpirationSeconds: &validExpiration,
					Attestations: map[string]authentication.AttestationValue{
						authentication.AttestationAdmissionReviewAPIGroups: {"apps"},
					},
				},
			},
			wantErr: `spec.attestations: Invalid value: {"admissionReviewAPIGroups":["apps"]}: attestations may only be specified with a webhook bound object reference`,
		},
		{
			name: "invalid: webhook bound object with no attestations",
			tr: &authentication.TokenRequest{
				Spec: authentication.TokenRequestSpec{
					ExpirationSeconds: &validExpiration,
					Audiences:         []string{"https://example.com"},
					BoundObjectRef:    webhookRef,
				},
			},
			wantErr: `spec.attestations: Invalid value: null: webhook bound requests require exactly one admissionReviewAPIGroups attestation`,
		},
		{
			name: "invalid: webhook bound object missing admissionReviewAPIGroups",
			tr: &authentication.TokenRequest{
				Spec: authentication.TokenRequestSpec{
					ExpirationSeconds: &validExpiration,
					Audiences:         []string{"https://example.com"},
					BoundObjectRef:    webhookRef,
					Attestations: map[string]authentication.AttestationValue{
						"unknownKey": {"value"},
					},
				},
			},
			wantErr: `spec.attestations[unknownKey]: Unsupported value: "unknownKey": supported values: "admissionReviewAPIGroups"`,
		},
		{
			name: "invalid: multiple audiences with webhook bound object",
			tr: &authentication.TokenRequest{
				Spec: authentication.TokenRequestSpec{
					ExpirationSeconds: &validExpiration,
					Audiences:         []string{"https://a.com", "https://b.com"},
					BoundObjectRef:    webhookRef,
					Attestations: map[string]authentication.AttestationValue{
						authentication.AttestationAdmissionReviewAPIGroups: {"apps"},
					},
				},
			},
			wantErr: `spec.audiences: Invalid value: ["https://a.com","https://b.com"]: must be length 1 when bound to a webhook config`,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			errs := ValidateTokenRequest(tt.tr)
			if tt.wantErr != "" {
				if len(errs) == 0 {
					t.Fatalf("expected error %q, got none", tt.wantErr)
				}
				if got := errs.ToAggregate().Error(); got != tt.wantErr {
					t.Errorf("expected error:\n\t%s\ngot:\n\t%s", tt.wantErr, got)
				}
			} else if len(errs) > 0 {
				t.Errorf("unexpected errors: %v", errs)
			}
		})
	}
}

func TestValidateCertificateReview(t *testing.T) {
	certPEM := newCertificatePEM(t)
	for _, tc := range []struct {
		name    string
		chain   string
		wantErr string
	}{
		{
			name:  "one certificate",
			chain: certPEM,
		},
		{
			name:  "chain of two certificates",
			chain: certPEM + certPEM,
		},
		{
			name:  "maximum number of certificates",
			chain: strings.Repeat(certPEM, MaxCertificateReviewChainCertificates),
		},
		{
			name:    "empty chain",
			wantErr: "spec.certificateChain: Required value",
		},
		{
			name:    "too long",
			chain:   strings.Repeat("a", MaxCertificateReviewChainLength+1),
			wantErr: "spec.certificateChain: Too long: may not be more than 65536 bytes",
		},
		{
			name:    "too many certificates",
			chain:   strings.Repeat(certPEM, MaxCertificateReviewChainCertificates+1),
			wantErr: "spec.certificateChain: Too many: 11: must have at most 10 items",
		},
		{
			name:    "no PEM blocks",
			chain:   "not a certificate",
			wantErr: "must contain only PEM-encoded CERTIFICATE blocks",
		},
		{
			name:    "whitespace only",
			chain:   " \n\t ",
			wantErr: "must contain at least one PEM-encoded certificate",
		},
		{
			name:    "leading non-PEM text",
			chain:   "leading text\n" + certPEM,
			wantErr: "must contain only PEM-encoded CERTIFICATE blocks",
		},
		{
			name:    "text between PEM blocks",
			chain:   certPEM + "between\n" + certPEM,
			wantErr: "must contain only PEM-encoded CERTIFICATE blocks",
		},
		{
			name:    "trailing non-PEM text",
			chain:   certPEM + "trailing text\n",
			wantErr: "must contain only PEM-encoded CERTIFICATE blocks",
		},
		{
			name:    "malformed PEM block after valid block",
			chain:   certPEM + "-----BEGIN CERTIFICATE-----\n!!not base64!!\n-----END CERTIFICATE-----\n",
			wantErr: "contains a malformed PEM block",
		},
		{
			name:    "malformed PEM block before valid block",
			chain:   "-----BEGIN CERTIFICATE-----\n!!not base64!!\n-----END CERTIFICATE-----\n" + certPEM,
			wantErr: "contains a malformed PEM block",
		},
		{
			name:    "oversized RSA key",
			chain:   newOversizedRSACertificatePEM(t, MaxCertificateReviewRSAModulusBits+64),
			wantErr: "exceeding maximum 8192 bits",
		},
		{
			name:    "wrong block type",
			chain:   certPEM + string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: []byte("key")})),
			wantErr: "entry 1 has bad block type: PRIVATE KEY",
		},
		{
			name:    "PEM block headers",
			chain:   string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Headers: map[string]string{"key": "value"}, Bytes: []byte("cert")})),
			wantErr: "entry 0 has PEM block headers",
		},
		{
			name:    "malformed certificate",
			chain:   string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: []byte("cert")})),
			wantErr: "entry 0 does not parse as X.509",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			errs := ValidateCertificateReview(&authentication.CertificateReview{
				Spec: authentication.CertificateReviewSpec{CertificateChain: tc.chain},
			})
			if len(tc.wantErr) == 0 {
				if len(errs) != 0 {
					t.Errorf("Unexpected errors: %v", errs)
				}
				return
			}
			if !strings.Contains(errs.ToAggregate().Error(), tc.wantErr) {
				t.Errorf("Expected an error containing %q, got: %v", tc.wantErr, errs)
			}
		})
	}
}

// newCertificatePEM returns a PEM-encoded self-signed certificate.
func newCertificatePEM(t *testing.T) string {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("Failed to generate a key: %v", err)
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "test"},
		NotBefore:    time.Now(),
		NotAfter:     time.Now().Add(time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, key.Public(), key)
	if err != nil {
		t.Fatalf("Failed to create a certificate: %v", err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
}

// newOversizedRSACertificatePEM returns a PEM-encoded X.509 certificate
// carrying an RSA public key with the given modulus size in bits.
func newOversizedRSACertificatePEM(t *testing.T, modulusBits int) string {
	t.Helper()
	nBytes := make([]byte, modulusBits/8)
	if _, err := rand.Read(nBytes); err != nil {
		t.Fatalf("Failed to generate modulus bytes: %v", err)
	}
	nBytes[0] |= 0x80
	nBytes[len(nBytes)-1] |= 1
	bigKey := &rsa.PublicKey{N: new(big.Int).SetBytes(nBytes), E: 65537}

	signer, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("Failed to generate signer key: %v", err)
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "oversized-rsa"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, bigKey, signer)
	if err != nil {
		t.Fatalf("Failed to create oversized RSA certificate: %v", err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
}
