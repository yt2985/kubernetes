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
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"regexp"
	"strings"
	"unicode/utf8"

	"k8s.io/apimachinery/pkg/api/validate/content"
	apimachineryvalidation "k8s.io/apimachinery/pkg/api/validation"
	kubeasn1 "k8s.io/apimachinery/pkg/apis/asn1"
	"k8s.io/apimachinery/pkg/types"
	kjson "sigs.k8s.io/json"
)

const (
	// SignerName is the name of the signer that issues service account
	// certificates to pods through PodCertificateRequests.
	SignerName = "kubernetes.io/service-account-identity"

	// WorkloadTrustDomainLabel is the ClusterTrustBundle label that names the
	// SPIFFE trust domain of the workloads that should consume the bundle.
	WorkloadTrustDomainLabel = "certificates.k8s.io/workload-trust-domain"
	// PeerTrustDomainLabel is the ClusterTrustBundle label that names the SPIFFE
	// trust domain whose certificates the bundle verifies. The bundle for a
	// cluster's own certificates has the same value for WorkloadTrustDomainLabel
	// and PeerTrustDomainLabel.
	PeerTrustDomainLabel = "certificates.k8s.io/peer-trust-domain"

	spiffeScheme              = "spiffe"
	serviceAccountPathSegment = "serviceaccount"
)

// trustDomainRegexp matches the characters that the SPIFFE ID specification
// allows in trust domain names.
var trustDomainRegexp = regexp.MustCompile(`^[a-z0-9._-]+$`)

// ValidateTrustDomain checks that trustDomain can be used as the SPIFFE trust
// domain of service account certificates. A valid trust domain contains only
// lowercase letters, digits, ".", "-", and "_", as the SPIFFE ID specification
// requires. It must also be a valid label value, because it is published in
// ClusterTrustBundle labels. ValidateTrustDomain returns a list of error
// messages, which is empty if trustDomain is valid.
func ValidateTrustDomain(trustDomain string) []string {
	if len(trustDomain) == 0 {
		return []string{"must not be empty"}
	}
	var errs []string
	if !trustDomainRegexp.MatchString(trustDomain) {
		errs = append(errs, "must contain only lowercase letters, digits, '.', '-', and '_'")
	}
	return append(errs, content.IsLabelValue(trustDomain)...)
}

// SPIFFEID identifies a service account in a SPIFFE trust domain.
type SPIFFEID struct {
	// TrustDomain is the SPIFFE trust domain of the cluster that the service
	// account belongs to.
	TrustDomain string
	// Namespace is the namespace of the service account.
	Namespace string
	// ServiceAccountName is the name of the service account.
	ServiceAccountName string
}

// URL returns the SPIFFE ID as a URL of the form
// spiffe://<trust-domain>/serviceaccount/<namespace>/<name>. It returns an
// error if the trust domain, namespace, or service account name is invalid.
func (id SPIFFEID) URL() (*url.URL, error) {
	if err := id.validate(); err != nil {
		return nil, err
	}
	return &url.URL{
		Scheme: spiffeScheme,
		Host:   id.TrustDomain,
		Path:   "/" + serviceAccountPathSegment + "/" + id.Namespace + "/" + id.ServiceAccountName,
	}, nil
}

func (id SPIFFEID) validate() error {
	if errs := ValidateTrustDomain(id.TrustDomain); len(errs) > 0 {
		return fmt.Errorf("invalid trust domain %q: %s", id.TrustDomain, strings.Join(errs, "; "))
	}
	if errs := apimachineryvalidation.ValidateNamespaceName(id.Namespace, false); len(errs) > 0 {
		return fmt.Errorf("invalid namespace %q: %s", id.Namespace, strings.Join(errs, "; "))
	}
	if errs := apimachineryvalidation.ValidateServiceAccountName(id.ServiceAccountName, false); len(errs) > 0 {
		return fmt.Errorf("invalid service account name %q: %s", id.ServiceAccountName, strings.Join(errs, "; "))
	}
	return nil
}

// ParseSPIFFEID parses a service account SPIFFE ID of the form
// spiffe://<trust-domain>/serviceaccount/<namespace>/<name>. It rejects
// anything else, including IDs with a port, user information, a query, a
// fragment, or percent-encoded characters, which the SPIFFE ID specification
// forbids.
func ParseSPIFFEID(u *url.URL) (SPIFFEID, error) {
	if u == nil {
		return SPIFFEID{}, errors.New("SPIFFE ID must not be nil")
	}
	if u.Scheme != spiffeScheme {
		return SPIFFEID{}, fmt.Errorf("SPIFFE ID %q must use the %q scheme", u, spiffeScheme)
	}
	if u.Opaque != "" || u.User != nil || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || u.RawPath != "" {
		return SPIFFEID{}, fmt.Errorf("SPIFFE ID %q must contain only a trust domain and a path", u)
	}
	segments := strings.Split(u.Path, "/")
	if len(segments) != 4 || segments[0] != "" || segments[1] != serviceAccountPathSegment {
		return SPIFFEID{}, fmt.Errorf("SPIFFE ID %q must have a path of the form /%s/<namespace>/<name>", u, serviceAccountPathSegment)
	}
	id := SPIFFEID{
		TrustDomain:        u.Host,
		Namespace:          segments[2],
		ServiceAccountName: segments[3],
	}
	if err := id.validate(); err != nil {
		return SPIFFEID{}, fmt.Errorf("invalid SPIFFE ID %q: %w", u, err)
	}
	return id, nil
}

// InTrustDomain reports whether u is a SPIFFE ID in the given trust domain. It
// doesn't validate the rest of the ID; use ParseSPIFFEID for that.
func InTrustDomain(u *url.URL, trustDomain string) bool {
	return u != nil && u.Scheme == spiffeScheme && u.Host == trustDomain
}

// TrustDomainOf returns the trust domain of u, and false if u is not a SPIFFE
// ID. It doesn't validate the rest of the ID.
func TrustDomainOf(u *url.URL) (string, bool) {
	if u == nil || u.Scheme != spiffeScheme {
		return "", false
	}
	return u.Host, true
}

// PodIdentity is the content of the PodIdentity extension. It binds a
// certificate to one pod instance, in the same way that the private claims of
// a pod-bound service account token bind the token. All fields are required.
type PodIdentity struct {
	// Namespace is the namespace of the pod and its service account.
	Namespace string `json:"namespace"`
	// ServiceAccountName is the name of the pod's service account.
	ServiceAccountName string `json:"serviceAccountName"`
	// ServiceAccountUID is the UID of the pod's service account.
	ServiceAccountUID types.UID `json:"serviceAccountUID"`
	// PodName is the name of the pod.
	PodName string `json:"podName"`
	// PodUID is the UID of the pod.
	PodUID types.UID `json:"podUID"`
	// NodeName is the name of the node that the pod runs on.
	NodeName string `json:"nodeName"`
	// NodeUID is the UID of the node that the pod runs on.
	NodeUID types.UID `json:"nodeUID"`
}

// Extension returns the PodIdentity certificate extension, with the OID
// returned by k8s.io/apimachinery/pkg/apis/asn1.PodIdentity(). The extension
// value is a DER-encoded UTF8String that contains p as a JSON object. The
// extension is not critical, so that verifiers that don't understand it
// ignore it.
func (p *PodIdentity) Extension() (pkix.Extension, error) {
	if err := p.validate(); err != nil {
		return pkix.Extension{}, err
	}
	content, err := json.Marshal(p)
	if err != nil {
		return pkix.Extension{}, fmt.Errorf("failed to encode PodIdentity as JSON: %w", err)
	}
	value, err := asn1.MarshalWithParams(string(content), "utf8")
	if err != nil {
		return pkix.Extension{}, fmt.Errorf("failed to encode the PodIdentity extension: %w", err)
	}
	return pkix.Extension{Id: kubeasn1.PodIdentity(), Value: value}, nil
}

// PodIdentityFromCertificate returns the content of the certificate's
// PodIdentity extension. It returns an error if the certificate has no
// PodIdentity extension, has more than one PodIdentity extension, or if the
// extension is malformed or misses a field. JSON field names are
// case-sensitive, duplicate fields are rejected, and unknown fields are
// ignored, so that fields can be added in the future.
func PodIdentityFromCertificate(cert *x509.Certificate) (*PodIdentity, error) {
	var found *pkix.Extension
	for i := range cert.Extensions {
		if cert.Extensions[i].Id.Equal(kubeasn1.PodIdentity()) {
			if found != nil {
				return nil, errors.New("certificate has multiple PodIdentity extensions")
			}
			found = &cert.Extensions[i]
		}
	}
	if found == nil {
		return nil, errors.New("certificate has no PodIdentity extension")
	}
	return parsePodIdentityExtension(found.Value)
}

func parsePodIdentityExtension(value []byte) (*PodIdentity, error) {
	var raw asn1.RawValue
	rest, err := asn1.Unmarshal(value, &raw)
	if err != nil {
		return nil, fmt.Errorf("failed to decode the PodIdentity extension: %w", err)
	}
	if len(rest) != 0 {
		return nil, errors.New("failed to decode the PodIdentity extension: trailing data after the UTF8String")
	}
	if raw.Class != asn1.ClassUniversal || raw.Tag != asn1.TagUTF8String || raw.IsCompound {
		return nil, fmt.Errorf("failed to decode the PodIdentity extension: expected a primitive UTF8String, got class=%d tag=%d compound=%t", raw.Class, raw.Tag, raw.IsCompound)
	}
	if !utf8.Valid(raw.Bytes) {
		return nil, errors.New("failed to decode the PodIdentity extension: invalid UTF-8")
	}
	p := &PodIdentity{}
	strictErrs, err := kjson.UnmarshalStrict(raw.Bytes, p, kjson.DisallowDuplicateFields)
	if err != nil {
		return nil, fmt.Errorf("failed to decode the PodIdentity extension JSON: %w", err)
	}
	if len(strictErrs) != 0 {
		return nil, fmt.Errorf("failed to decode the PodIdentity extension JSON: %w", errors.Join(strictErrs...))
	}
	if err := p.validate(); err != nil {
		return nil, err
	}
	return p, nil
}

func (p *PodIdentity) validate() error {
	var missing []string
	for _, field := range []struct {
		name  string
		value string
	}{
		{name: "namespace", value: p.Namespace},
		{name: "serviceAccountName", value: p.ServiceAccountName},
		{name: "serviceAccountUID", value: string(p.ServiceAccountUID)},
		{name: "podName", value: p.PodName},
		{name: "podUID", value: string(p.PodUID)},
		{name: "nodeName", value: p.NodeName},
		{name: "nodeUID", value: string(p.NodeUID)},
	} {
		if len(field.value) == 0 {
			missing = append(missing, field.name)
		}
	}
	if len(missing) != 0 {
		return fmt.Errorf("PodIdentity is missing required fields: %s", strings.Join(missing, ", "))
	}
	return nil
}
