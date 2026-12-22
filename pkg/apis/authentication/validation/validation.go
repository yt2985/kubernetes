/*
Copyright 2018 The Kubernetes Authors.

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

// Package validation contains methods to validate kinds in the
// authentication.k8s.io API group.
package validation

import (
	"bytes"
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"fmt"

	"k8s.io/apimachinery/pkg/util/validation"
	"k8s.io/apimachinery/pkg/util/validation/field"
	admissionregistrationv1 "k8s.io/kubernetes/pkg/apis/admissionregistration/v1"
	"k8s.io/kubernetes/pkg/apis/authentication"
	"k8s.io/utils/ptr"
)

const MinTokenAgeSec = 10 * 60 // 10 minutes

// ValidateTokenRequest validates a TokenRequest.
func ValidateTokenRequest(tr *authentication.TokenRequest) field.ErrorList {
	allErrs := field.ErrorList{}
	specPath := field.NewPath("spec")

	exp := ptr.Deref(tr.Spec.ExpirationSeconds, 0)
	if exp < MinTokenAgeSec {
		allErrs = append(allErrs, field.Invalid(specPath.Child("expirationSeconds"), exp, "may not specify a duration less than 10 minutes"))
	}
	if exp > 1<<32 {
		allErrs = append(allErrs, field.Invalid(specPath.Child("expirationSeconds"), exp, "may not specify a duration larger than 2^32 seconds"))
	}

	switch {
	case isWebhookRef(tr.Spec.BoundObjectRef):
		if len(tr.Spec.Audiences) != 1 {
			allErrs = append(allErrs, field.Invalid(specPath.Child("audiences"), tr.Spec.Audiences, "must be length 1 when bound to a webhook config"))
		}
		allErrs = append(allErrs, validateWebhookAttestations(tr.Spec.Attestations, specPath.Child("attestations"))...)
	default:
		if len(tr.Spec.Attestations) != 0 {
			return field.ErrorList{field.Invalid(specPath.Child("attestations"), tr.Spec.Attestations, "attestations may only be specified with a webhook bound object reference")}
		}
	}

	return allErrs
}

func validateWebhookAttestations(attestations map[string]authentication.AttestationValue, attestationsPath *field.Path) field.ErrorList {
	if len(attestations) != 1 {
		return field.ErrorList{field.Invalid(attestationsPath, attestations, "webhook bound requests require exactly one admissionReviewAPIGroups attestation")}
	}

	// Check for incorrect keys and values
	errs := field.ErrorList{}
	for key, values := range attestations {
		errs = append(errs, validateWebhookKeysAndValues(key, values, attestationsPath.Key(key))...)
	}

	return errs
}

func validateWebhookKeysAndValues(key string, values authentication.AttestationValue, path *field.Path) field.ErrorList {
	switch key {
	case authentication.AttestationAdmissionReviewAPIGroups:
		if len(values) != 1 {
			return field.ErrorList{field.Invalid(path, values, "must specify a single value")}
		}
		return validateAdmissionReviewAPIGroupsValue(values[0], path.Index(0))
	default:
		return field.ErrorList{field.NotSupported(path, key, []string{authentication.AttestationAdmissionReviewAPIGroups})}
	}
}

func validateAdmissionReviewAPIGroupsValue(group string, path *field.Path) field.ErrorList {
	var errs field.ErrorList

	// The value "" cannot be allowed for the "admissionReviewAPIGroups"
	// because "" means two different things depending on the context in
	// which it is presented. In the context of a resource name in an
	// authorization request, "" means "all resource names". In the
	// context of an API Group, "" means "the core API group".
	//
	// The only valid requester of an admission review token for the
	// core API group is the Kubernetes API Server itself. Kubernetes
	// API Server will always use "admissionReviewAPIGroups": "*" when
	// it needs a token to authenticate to a webhook, so there is never
	// a need to allow the value "" for this attestation.
	if len(group) == 0 {
		errs = append(errs, field.Invalid(path, group, "may not be an empty string"))
		return errs
	}

	// the * group is valid for kube-apiserver.
	if group == "*" {
		return nil
	}

	// valid subdomain, e.g. "admissionregistration.k8s.io" or "apps"
	for _, reason := range validation.IsDNS1123Subdomain(group) {
		errs = append(errs, field.Invalid(path, group, "must specify a valid API Group: "+reason))
	}

	return errs
}

func isWebhookRef(ref *authentication.BoundObjectReference) bool {
	if ref == nil {
		return false
	}
	switch ref.Kind {
	case "ValidatingWebhookConfiguration", "MutatingWebhookConfiguration":
		return ref.APIVersion == admissionregistrationv1.SchemeGroupVersion.String()
	default:
		return false
	}
}

const (
	// MaxCertificateReviewChainLength is the maximum length, in bytes, of the
	// certificate chain in a CertificateReview.
	MaxCertificateReviewChainLength = 64 * 1024
	// MaxCertificateReviewChainCertificates is the maximum number of
	// certificates in the certificate chain of a CertificateReview.
	MaxCertificateReviewChainCertificates = 10
	// MaxCertificateReviewRSAModulusBits is the largest RSA public key modulus
	// accepted in a CertificateReview chain. It matches Go's crypto/tls limit
	// and prevents oversized untrusted RSA keys from burning CPU during
	// verification.
	MaxCertificateReviewRSAModulusBits = 8192
)

var pemBeginPrefix = []byte("-----BEGIN ")

// ValidateCertificateReview validates a CertificateReview. The certificate
// chain must contain between 1 and 10 PEM blocks of type CERTIFICATE, separated
// only by whitespace, each of which parses as an X.509 certificate with a
// bounded RSA key size.
func ValidateCertificateReview(review *authentication.CertificateReview) field.ErrorList {
	path := field.NewPath("spec", "certificateChain")
	chain := review.Spec.CertificateChain
	if len(chain) == 0 {
		return field.ErrorList{field.Required(path, "")}
	}
	if len(chain) > MaxCertificateReviewChainLength {
		return field.ErrorList{field.TooLong(path, "" /*unused*/, MaxCertificateReviewChainLength)}
	}

	var allErrs field.ErrorList
	count := 0
	rest := []byte(chain)
	for {
		trimmed := bytes.TrimSpace(rest)
		if len(trimmed) == 0 {
			break
		}
		if !bytes.HasPrefix(trimmed, pemBeginPrefix) {
			allErrs = append(allErrs, field.Invalid(path, "<value omitted>", "must contain only PEM-encoded CERTIFICATE blocks"))
			break
		}
		var block *pem.Block
		block, rest = pem.Decode(trimmed)
		if block == nil {
			allErrs = append(allErrs, field.Invalid(path, "<value omitted>", "contains a malformed PEM block"))
			break
		}
		consumed := trimmed[:len(trimmed)-len(rest)]
		if bytes.Contains(consumed[len(pemBeginPrefix):], pemBeginPrefix) {
			allErrs = append(allErrs, field.Invalid(path, "<value omitted>", "contains a malformed PEM block"))
			break
		}
		if count == MaxCertificateReviewChainCertificates {
			return append(allErrs, field.TooMany(path, count+1, MaxCertificateReviewChainCertificates))
		}
		switch {
		case block.Type != "CERTIFICATE":
			allErrs = append(allErrs, field.Invalid(path, "<value omitted>", fmt.Sprintf("entry %d has bad block type: %v", count, block.Type)))
		case len(block.Headers) != 0:
			allErrs = append(allErrs, field.Invalid(path, "<value omitted>", fmt.Sprintf("entry %d has PEM block headers", count)))
		default:
			cert, err := x509.ParseCertificate(block.Bytes)
			if err != nil {
				allErrs = append(allErrs, field.Invalid(path, "<value omitted>", fmt.Sprintf("entry %d does not parse as X.509: %v", count, err)))
			} else if rsaKey, ok := cert.PublicKey.(*rsa.PublicKey); ok && rsaKey.N != nil && rsaKey.N.BitLen() > MaxCertificateReviewRSAModulusBits {
				allErrs = append(allErrs, field.Invalid(path, "<value omitted>", fmt.Sprintf("entry %d has an RSA key of %d bits, exceeding maximum %d bits", count, rsaKey.N.BitLen(), MaxCertificateReviewRSAModulusBits)))
			}
		}
		count++
	}
	if count == 0 && len(allErrs) == 0 {
		allErrs = append(allErrs, field.Invalid(path, "<value omitted>", "must contain at least one PEM-encoded certificate"))
	}
	return allErrs
}
