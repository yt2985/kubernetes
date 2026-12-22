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

package certificate

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"math/big"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"

	kubeasn1 "k8s.io/apimachinery/pkg/apis/asn1"
)

func TestValidateTrustDomain(t *testing.T) {
	for _, tc := range []struct {
		name        string
		trustDomain string
		wantErrs    int
	}{
		{name: "default", trustDomain: "cluster.local"},
		{name: "DNS name", trustDomain: "cluster-a.example.com"},
		{name: "underscore", trustDomain: "cluster_a"},
		{name: "63 characters", trustDomain: strings.Repeat("a", 63)},
		{name: "empty", trustDomain: "", wantErrs: 1},
		{name: "uppercase", trustDomain: "Cluster.local", wantErrs: 1},
		{name: "port", trustDomain: "cluster.local:443", wantErrs: 2},
		{name: "slash", trustDomain: "cluster/local", wantErrs: 2},
		{name: "64 characters", trustDomain: strings.Repeat("a", 64), wantErrs: 1},
		{name: "leading dash", trustDomain: "-cluster.local", wantErrs: 1},
		{name: "trailing dot", trustDomain: "cluster.local.", wantErrs: 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			errs := ValidateTrustDomain(tc.trustDomain)
			if len(errs) != tc.wantErrs {
				t.Errorf("ValidateTrustDomain(%q) = %q, want %d errors", tc.trustDomain, errs, tc.wantErrs)
			}
		})
	}
}

func TestSPIFFEIDURL(t *testing.T) {
	for _, tc := range []struct {
		name    string
		id      SPIFFEID
		want    string
		wantErr string
	}{
		{
			name: "valid",
			id:   SPIFFEID{TrustDomain: "cluster.local", Namespace: "default", ServiceAccountName: "checkout"},
			want: "spiffe://cluster.local/serviceaccount/default/checkout",
		},
		{
			name: "service account name with dots",
			id:   SPIFFEID{TrustDomain: "cluster-a.example.com", Namespace: "shop", ServiceAccountName: "checkout.v2"},
			want: "spiffe://cluster-a.example.com/serviceaccount/shop/checkout.v2",
		},
		{
			name:    "invalid trust domain",
			id:      SPIFFEID{TrustDomain: "Cluster.local", Namespace: "default", ServiceAccountName: "checkout"},
			wantErr: `invalid trust domain "Cluster.local"`,
		},
		{
			name:    "invalid namespace",
			id:      SPIFFEID{TrustDomain: "cluster.local", Namespace: "default.ns", ServiceAccountName: "checkout"},
			wantErr: `invalid namespace "default.ns"`,
		},
		{
			name:    "invalid service account name",
			id:      SPIFFEID{TrustDomain: "cluster.local", Namespace: "default", ServiceAccountName: "check/out"},
			wantErr: `invalid service account name "check/out"`,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := tc.id.URL()
			if tc.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
					t.Fatalf("URL() error = %v, want an error containing %q", err, tc.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatalf("URL() unexpected error: %v", err)
			}
			if got.String() != tc.want {
				t.Errorf("URL() = %q, want %q", got, tc.want)
			}

			parsed, err := ParseSPIFFEID(got)
			if err != nil {
				t.Fatalf("ParseSPIFFEID(%q) unexpected error: %v", got, err)
			}
			if diff := cmp.Diff(tc.id, parsed); diff != "" {
				t.Errorf("ParseSPIFFEID(URL()) mismatch (-want +got):\n%s", diff)
			}
		})
	}
}

func TestParseSPIFFEID(t *testing.T) {
	for _, tc := range []struct {
		name    string
		rawURL  string
		want    SPIFFEID
		wantErr string
	}{
		{
			name:   "valid",
			rawURL: "spiffe://cluster.local/serviceaccount/default/checkout",
			want:   SPIFFEID{TrustDomain: "cluster.local", Namespace: "default", ServiceAccountName: "checkout"},
		},
		{
			name:    "wrong scheme",
			rawURL:  "https://cluster.local/serviceaccount/default/checkout",
			wantErr: `must use the "spiffe" scheme`,
		},
		{
			name:    "port",
			rawURL:  "spiffe://cluster.local:443/serviceaccount/default/checkout",
			wantErr: "invalid trust domain",
		},
		{
			name:    "user information",
			rawURL:  "spiffe://user@cluster.local/serviceaccount/default/checkout",
			wantErr: "must contain only a trust domain and a path",
		},
		{
			name:    "query",
			rawURL:  "spiffe://cluster.local/serviceaccount/default/checkout?a=b",
			wantErr: "must contain only a trust domain and a path",
		},
		{
			name:    "empty query",
			rawURL:  "spiffe://cluster.local/serviceaccount/default/checkout?",
			wantErr: "must contain only a trust domain and a path",
		},
		{
			name:    "fragment",
			rawURL:  "spiffe://cluster.local/serviceaccount/default/checkout#a",
			wantErr: "must contain only a trust domain and a path",
		},
		{
			name:    "percent-encoded path",
			rawURL:  "spiffe://cluster.local/serviceaccount/default/check%6Fut",
			wantErr: "must contain only a trust domain and a path",
		},
		{
			name:    "empty trust domain",
			rawURL:  "spiffe:///serviceaccount/default/checkout",
			wantErr: "invalid trust domain",
		},
		{
			name:    "uppercase trust domain",
			rawURL:  "spiffe://Cluster.local/serviceaccount/default/checkout",
			wantErr: "invalid trust domain",
		},
		{
			name:    "other path prefix",
			rawURL:  "spiffe://cluster.local/ns/default/sa/checkout",
			wantErr: "must have a path of the form /serviceaccount/<namespace>/<name>",
		},
		{
			name:    "missing name",
			rawURL:  "spiffe://cluster.local/serviceaccount/default",
			wantErr: "must have a path of the form /serviceaccount/<namespace>/<name>",
		},
		{
			name:    "extra segment",
			rawURL:  "spiffe://cluster.local/serviceaccount/default/checkout/extra",
			wantErr: "must have a path of the form /serviceaccount/<namespace>/<name>",
		},
		{
			name:    "trailing slash",
			rawURL:  "spiffe://cluster.local/serviceaccount/default/checkout/",
			wantErr: "must have a path of the form /serviceaccount/<namespace>/<name>",
		},
		{
			name:    "empty namespace",
			rawURL:  "spiffe://cluster.local/serviceaccount//checkout",
			wantErr: `invalid namespace ""`,
		},
		{
			name:    "dot segment",
			rawURL:  "spiffe://cluster.local/serviceaccount/default/..",
			wantErr: `invalid service account name ".."`,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			u, err := url.Parse(tc.rawURL)
			if err != nil {
				t.Fatalf("url.Parse(%q) unexpected error: %v", tc.rawURL, err)
			}
			got, err := ParseSPIFFEID(u)
			if tc.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
					t.Fatalf("ParseSPIFFEID(%q) error = %v, want an error containing %q", tc.rawURL, err, tc.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatalf("ParseSPIFFEID(%q) unexpected error: %v", tc.rawURL, err)
			}
			if diff := cmp.Diff(tc.want, got); diff != "" {
				t.Errorf("ParseSPIFFEID(%q) mismatch (-want +got):\n%s", tc.rawURL, diff)
			}
		})
	}
}

func TestParseSPIFFEIDNil(t *testing.T) {
	if _, err := ParseSPIFFEID(nil); err == nil {
		t.Error("ParseSPIFFEID(nil) succeeded, want an error")
	}
}

func TestInTrustDomain(t *testing.T) {
	for _, tc := range []struct {
		rawURL string
		want   bool
	}{
		{rawURL: "spiffe://cluster.local/serviceaccount/default/checkout", want: true},
		{rawURL: "spiffe://cluster.local/anything", want: true},
		{rawURL: "spiffe://other.example.com/serviceaccount/default/checkout", want: false},
		{rawURL: "https://cluster.local/serviceaccount/default/checkout", want: false},
		{rawURL: "spiffe://Cluster.local/serviceaccount/default/checkout", want: false},
	} {
		t.Run(tc.rawURL, func(t *testing.T) {
			u, err := url.Parse(tc.rawURL)
			if err != nil {
				t.Fatalf("url.Parse(%q) unexpected error: %v", tc.rawURL, err)
			}
			if got := InTrustDomain(u, "cluster.local"); got != tc.want {
				t.Errorf("InTrustDomain(%q, %q) = %t, want %t", tc.rawURL, "cluster.local", got, tc.want)
			}
		})
	}
	if InTrustDomain(nil, "cluster.local") {
		t.Error("InTrustDomain(nil) = true, want false")
	}
}

func TestTrustDomainOf(t *testing.T) {
	for _, tc := range []struct {
		rawURL string
		want   string
		wantOK bool
	}{
		{rawURL: "spiffe://cluster.local/serviceaccount/default/checkout", want: "cluster.local", wantOK: true},
		{rawURL: "spiffe://other.example.com/anything", want: "other.example.com", wantOK: true},
		{rawURL: "https://cluster.local/serviceaccount/default/checkout"},
	} {
		t.Run(tc.rawURL, func(t *testing.T) {
			u, err := url.Parse(tc.rawURL)
			if err != nil {
				t.Fatalf("url.Parse(%q) unexpected error: %v", tc.rawURL, err)
			}
			if got, ok := TrustDomainOf(u); got != tc.want || ok != tc.wantOK {
				t.Errorf("TrustDomainOf(%q) = %q, %t, want %q, %t", tc.rawURL, got, ok, tc.want, tc.wantOK)
			}
		})
	}
	if _, ok := TrustDomainOf(nil); ok {
		t.Error("TrustDomainOf(nil) returned true, want false")
	}
}

func testPodIdentity() *PodIdentity {
	return &PodIdentity{
		Namespace:          "shop",
		ServiceAccountName: "checkout",
		ServiceAccountUID:  "6f0e4b1e-sa",
		PodName:            "checkout-7d9c8-x2k4q",
		PodUID:             "0b5a6c2d-pod",
		NodeName:           "node-17",
		NodeUID:            "3c1d9e8f-node",
	}
}

func TestPodIdentityRoundTrip(t *testing.T) {
	want := testPodIdentity()
	ext, err := want.Extension()
	if err != nil {
		t.Fatalf("Extension() unexpected error: %v", err)
	}
	if !ext.Id.Equal(kubeasn1.PodIdentity()) {
		t.Errorf("Extension().Id = %v, want %v", ext.Id, kubeasn1.PodIdentity())
	}
	if ext.Critical {
		t.Error("Extension().Critical = true, want false")
	}

	// Issue a real certificate, so that the test covers how crypto/x509 encodes
	// and parses the extension.
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("failed to generate a key: %v", err)
	}
	template := &x509.Certificate{
		SerialNumber:    big.NewInt(1),
		NotBefore:       time.Now(),
		NotAfter:        time.Now().Add(time.Hour),
		ExtraExtensions: []pkix.Extension{ext},
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, key.Public(), key)
	if err != nil {
		t.Fatalf("failed to create a certificate: %v", err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("failed to parse the certificate: %v", err)
	}

	got, err := PodIdentityFromCertificate(cert)
	if err != nil {
		t.Fatalf("PodIdentityFromCertificate() unexpected error: %v", err)
	}
	if diff := cmp.Diff(want, got); diff != "" {
		t.Errorf("PodIdentityFromCertificate() mismatch (-want +got):\n%s", diff)
	}
}

func TestPodIdentityExtensionMissingFields(t *testing.T) {
	p := testPodIdentity()
	p.PodUID = ""
	p.NodeName = ""
	_, err := p.Extension()
	if err == nil {
		t.Fatal("Extension() succeeded, want an error")
	}
	if want := "missing required fields: podUID, nodeName"; !strings.Contains(err.Error(), want) {
		t.Errorf("Extension() error = %v, want an error containing %q", err, want)
	}
}

func TestPodIdentityFromCertificate(t *testing.T) {
	utf8Value := func(t *testing.T, s string) []byte {
		t.Helper()
		value, err := asn1.MarshalWithParams(s, "utf8")
		if err != nil {
			t.Fatalf("failed to encode %q: %v", s, err)
		}
		return value
	}
	const validJSON = `{"namespace":"shop","serviceAccountName":"checkout","serviceAccountUID":"6f0e4b1e-sa",` +
		`"podName":"checkout-7d9c8-x2k4q","podUID":"0b5a6c2d-pod","nodeName":"node-17","nodeUID":"3c1d9e8f-node"`

	for _, tc := range []struct {
		name       string
		extensions func(t *testing.T) []pkix.Extension
		want       *PodIdentity
		wantErr    string
	}{
		{
			name: "valid",
			extensions: func(t *testing.T) []pkix.Extension {
				return []pkix.Extension{{Id: kubeasn1.PodIdentity(), Value: utf8Value(t, validJSON+"}")}}
			},
			want: testPodIdentity(),
		},
		{
			name: "unknown fields are ignored",
			extensions: func(t *testing.T) []pkix.Extension {
				return []pkix.Extension{{Id: kubeasn1.PodIdentity(), Value: utf8Value(t, validJSON+`,"futureField":"x"}`)}}
			},
			want: testPodIdentity(),
		},
		{
			name: "other extensions are skipped",
			extensions: func(t *testing.T) []pkix.Extension {
				return []pkix.Extension{
					{Id: asn1.ObjectIdentifier{1, 2, 3}, Value: []byte{0x05, 0x00}},
					{Id: kubeasn1.PodIdentity(), Value: utf8Value(t, validJSON+"}")},
				}
			},
			want: testPodIdentity(),
		},
		{
			name: "no extension",
			extensions: func(t *testing.T) []pkix.Extension {
				return []pkix.Extension{{Id: asn1.ObjectIdentifier{1, 2, 3}, Value: []byte{0x05, 0x00}}}
			},
			wantErr: "certificate has no PodIdentity extension",
		},
		{
			name: "not a string",
			extensions: func(t *testing.T) []pkix.Extension {
				return []pkix.Extension{{Id: kubeasn1.PodIdentity(), Value: []byte{0x02, 0x01, 0x01}}}
			},
			wantErr: "failed to decode the PodIdentity extension",
		},
		{
			name: "trailing data",
			extensions: func(t *testing.T) []pkix.Extension {
				return []pkix.Extension{{Id: kubeasn1.PodIdentity(), Value: append(utf8Value(t, validJSON+"}"), 0x05, 0x00)}}
			},
			wantErr: "trailing data",
		},
		{
			name: "invalid JSON",
			extensions: func(t *testing.T) []pkix.Extension {
				return []pkix.Extension{{Id: kubeasn1.PodIdentity(), Value: utf8Value(t, validJSON)}}
			},
			wantErr: "failed to decode the PodIdentity extension JSON",
		},
		{
			name: "duplicate field",
			extensions: func(t *testing.T) []pkix.Extension {
				return []pkix.Extension{{Id: kubeasn1.PodIdentity(), Value: utf8Value(t, validJSON+`,"podUID":"other"}`)}}
			},
			wantErr: "duplicate field",
		},
		{
			name: "field names are case-sensitive",
			extensions: func(t *testing.T) []pkix.Extension {
				value := strings.Replace(validJSON, `"podUID"`, `"PodUID"`, 1) + "}"
				return []pkix.Extension{{Id: kubeasn1.PodIdentity(), Value: utf8Value(t, value)}}
			},
			wantErr: "missing required fields: podUID",
		},
		{
			name: "missing field",
			extensions: func(t *testing.T) []pkix.Extension {
				return []pkix.Extension{{Id: kubeasn1.PodIdentity(), Value: utf8Value(t, `{"namespace":"shop"}`)}}
			},
			wantErr: "missing required fields: serviceAccountName, serviceAccountUID, podName, podUID, nodeName, nodeUID",
		},
		{
			name: "non-UTF8String IA5String rejected",
			extensions: func(t *testing.T) []pkix.Extension {
				v, err := asn1.MarshalWithParams(validJSON+"}", "ia5")
				if err != nil {
					t.Fatalf("failed to encode IA5String: %v", err)
				}
				return []pkix.Extension{{Id: kubeasn1.PodIdentity(), Value: v}}
			},
			wantErr: "expected a primitive UTF8String",
		},
		{
			name: "non-UTF8String GeneralString rejected",
			extensions: func(t *testing.T) []pkix.Extension {
				v, err := asn1.Marshal(asn1.RawValue{Class: asn1.ClassUniversal, Tag: asn1.TagGeneralString, Bytes: []byte(validJSON + "}")})
				if err != nil {
					t.Fatalf("failed to encode GeneralString: %v", err)
				}
				return []pkix.Extension{{Id: kubeasn1.PodIdentity(), Value: v}}
			},
			wantErr: "expected a primitive UTF8String",
		},
		{
			name: "invalid UTF-8 bytes rejected",
			extensions: func(t *testing.T) []pkix.Extension {
				v, err := asn1.Marshal(asn1.RawValue{Class: asn1.ClassUniversal, Tag: asn1.TagUTF8String, Bytes: []byte{0xff, 0xfe}})
				if err != nil {
					t.Fatalf("failed to encode raw UTF8String: %v", err)
				}
				return []pkix.Extension{{Id: kubeasn1.PodIdentity(), Value: v}}
			},
			wantErr: "invalid UTF-8",
		},
		{
			name: "multiple PodIdentity extensions rejected",
			extensions: func(t *testing.T) []pkix.Extension {
				val := utf8Value(t, validJSON+"}")
				return []pkix.Extension{
					{Id: kubeasn1.PodIdentity(), Value: val},
					{Id: kubeasn1.PodIdentity(), Value: val},
				}
			},
			wantErr: "multiple PodIdentity extensions",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cert := &x509.Certificate{Extensions: tc.extensions(t)}
			got, err := PodIdentityFromCertificate(cert)
			if tc.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
					t.Fatalf("PodIdentityFromCertificate() error = %v, want an error containing %q", err, tc.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatalf("PodIdentityFromCertificate() unexpected error: %v", err)
			}
			if diff := cmp.Diff(tc.want, got); diff != "" {
				t.Errorf("PodIdentityFromCertificate() mismatch (-want +got):\n%s", diff)
			}
		})
	}
}
