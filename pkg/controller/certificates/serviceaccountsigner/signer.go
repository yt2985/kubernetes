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

// Package serviceaccountsigner implements the built-in
// kubernetes.io/service-account-identity signer, which issues service account
// certificates to pods through PodCertificateRequests.
package serviceaccountsigner

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"errors"
	"fmt"
	"math/big"
	"net/url"
	"strings"
	"time"

	certv1 "k8s.io/api/certificates/v1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	sacert "k8s.io/apiserver/pkg/authentication/serviceaccount/certificate"
	corev1informers "k8s.io/client-go/informers/core/v1"
	corev1clients "k8s.io/client-go/kubernetes/typed/core/v1"
	corev1listers "k8s.io/client-go/listers/core/v1"
	"k8s.io/client-go/tools/cache"
	"k8s.io/client-go/util/workqueue"
	"k8s.io/kubernetes/pkg/controller/certificates/podcertssigner"
	"k8s.io/utils/clock"
)

const (
	// maxLifetime is the longest lifetime of an issued certificate. The
	// PodCertificateRequest API limits certificates of kubernetes.io signers to
	// 24 hours, and spec.maxExpirationSeconds can shorten the lifetime further.
	maxLifetime = 24 * time.Hour
	// backdate moves notBefore into the past, so that verifiers whose clocks
	// are slightly behind accept a new certificate.
	backdate = 2 * time.Minute

	// reasonInvalidStubPKCS10Request is the reason of the Denied condition for
	// requests whose stub PKCS#10 request can't be parsed or isn't empty.
	reasonInvalidStubPKCS10Request = "InvalidStubPKCS10Request"
	// reasonServiceAccountUIDMismatch is the reason of the Denied condition for
	// requests whose service account was deleted and recreated.
	reasonServiceAccountUIDMismatch = "ServiceAccountUIDMismatch"
	// reasonPodServiceAccountMismatch is the reason of the Denied condition for
	// requests whose service account name does not match the pod's.
	reasonPodServiceAccountMismatch = "PodServiceAccountMismatch"
	// reasonPodNodeMismatch is the reason of the Denied condition for requests
	// whose node name does not match the pod's.
	reasonPodNodeMismatch = "PodNodeMismatch"
	// reasonInvalidMaxExpirationSeconds is the reason of the Denied condition
	// for requests with a non-positive maxExpirationSeconds.
	reasonInvalidMaxExpirationSeconds = "InvalidMaxExpirationSeconds"
)

// emptyASN1Subject is the DER encoding of an empty X.500 distinguished name.
var emptyASN1Subject = []byte{0x30, 0}

// TrustBundleLabels returns the labels of the ClusterTrustBundle that holds the
// trust anchors of a cluster's own service account certificates.
func TrustBundleLabels(trustDomain string) map[string]string {
	return map[string]string{
		sacert.WorkloadTrustDomainLabel: trustDomain,
		sacert.PeerTrustDomainLabel:     trustDomain,
	}
}

// TemplateMapper maps PodCertificateRequests for the
// kubernetes.io/service-account-identity signer to certificate templates. It
// implements podcertssigner.X509TemplateMapper, and the generic
// podcertssigner.PodCertsSignerController signs the templates.
type TemplateMapper struct {
	trustDomain string
	clock       clock.PassiveClock

	serviceAccountClient corev1clients.ServiceAccountsGetter
	serviceAccountLister corev1listers.ServiceAccountLister
	serviceAccountSynced cache.InformerSynced
}

var _ podcertssigner.X509TemplateMapper = &TemplateMapper{}

// NewTemplateMapper returns a TemplateMapper that issues certificates in the
// given SPIFFE trust domain. It reads service accounts from the informer, and
// reads them from the API server when the informer hasn't observed a service
// account yet or holds an older version of it.
func NewTemplateMapper(
	trustDomain string,
	serviceAccountClient corev1clients.ServiceAccountsGetter,
	serviceAccounts corev1informers.ServiceAccountInformer,
	clk clock.PassiveClock,
) (*TemplateMapper, error) {
	if errs := sacert.ValidateTrustDomain(trustDomain); len(errs) != 0 {
		return nil, fmt.Errorf("invalid SPIFFE trust domain %q: %s", trustDomain, strings.Join(errs, "; "))
	}
	return &TemplateMapper{
		trustDomain:          trustDomain,
		clock:                clk,
		serviceAccountClient: serviceAccountClient,
		serviceAccountLister: serviceAccounts.Lister(),
		serviceAccountSynced: serviceAccounts.Informer().HasSynced,
	}, nil
}

// HookEvents does nothing. A request whose service account the informer hasn't
// observed yet falls back to a live read, so requests never wait for informer
// events.
func (m *TemplateMapper) HookEvents(workqueue.TypedRateLimitingInterface[types.NamespacedName]) {}

// WaitUntilReady waits for the service account informer to sync.
func (m *TemplateMapper) WaitUntilReady(ctx context.Context) error {
	if !cache.WaitForNamedCacheSyncWithContext(ctx, m.serviceAccountSynced) {
		return errors.New("failed to wait for the service account informer to sync")
	}
	return nil
}

// MapPodCertRequestToX509Template returns the certificate template for a
// request. The PodCertsSignerController has already checked that the pod exists
// and has the UID that the request names. It returns a
// podcertssigner.TemplateMapperDeniedError for requests that can never be
// issued, and other errors for requests that should be retried.
func (m *TemplateMapper) MapPodCertRequestToX509Template(ctx context.Context, pcr *certv1.PodCertificateRequest, pod *corev1.Pod) (*x509.Certificate, *podcertssigner.SigningErrorEvent, error) {
	if pod.Spec.ServiceAccountName != pcr.Spec.ServiceAccountName {
		return nil, nil, podcertssigner.NewTemplateMapperDeniedError(
			fmt.Errorf("pod %s/%s runs as service account %q, but the request names %q", pod.Namespace, pod.Name, pod.Spec.ServiceAccountName, pcr.Spec.ServiceAccountName),
			reasonPodServiceAccountMismatch,
		)
	}
	if pod.Spec.NodeName != string(pcr.Spec.NodeName) {
		return nil, nil, podcertssigner.NewTemplateMapperDeniedError(
			fmt.Errorf("pod %s/%s runs on node %q, but the request names %q", pod.Namespace, pod.Name, pod.Spec.NodeName, pcr.Spec.NodeName),
			reasonPodNodeMismatch,
		)
	}
	if pcr.Spec.MaxExpirationSeconds != nil && *pcr.Spec.MaxExpirationSeconds <= 0 {
		return nil, nil, podcertssigner.NewTemplateMapperDeniedError(
			fmt.Errorf("spec.maxExpirationSeconds must be positive, got %d", *pcr.Spec.MaxExpirationSeconds),
			reasonInvalidMaxExpirationSeconds,
		)
	}
	csr, err := x509.ParseCertificateRequest(pcr.Spec.StubPKCS10Request)
	if err != nil {
		return nil, nil, podcertssigner.NewTemplateMapperDeniedError(
			fmt.Errorf("failed to parse spec.stubPKCS10Request: %w", err),
			reasonInvalidStubPKCS10Request,
		)
	}
	if err := checkKeyType(csr.PublicKey); err != nil {
		return nil, nil, podcertssigner.NewTemplateMapperDeniedError(err, certv1.PodCertificateRequestConditionUnsupportedKeyType)
	}
	// kubelet always sends an empty stub request. The PodCertificateRequest API
	// asks the signers that Kubernetes ships to deny requests that aren't
	// empty, so that the stub request can carry meaning in the future.
	hasAttrs, err := hasCSRAttributes(csr.RawTBSCertificateRequest)
	if err != nil || !bytes.Equal(csr.RawSubject, emptyASN1Subject) || len(csr.Extensions) != 0 || hasAttrs {
		return nil, nil, podcertssigner.NewTemplateMapperDeniedError(
			errors.New("spec.stubPKCS10Request must have an empty subject and no attributes or extensions"),
			reasonInvalidStubPKCS10Request,
		)
	}
	if len(pcr.Spec.UnverifiedUserAnnotations) != 0 {
		return nil, nil, podcertssigner.NewTemplateMapperDeniedError(
			fmt.Errorf("the %s signer doesn't support spec.unverifiedUserAnnotations", sacert.SignerName),
			certv1.PodCertificateRequestConditionInvalidUserConfig,
		)
	}
	if err := m.checkServiceAccount(ctx, pcr); err != nil {
		return nil, nil, err
	}

	template, err := m.template(pcr, csr)
	if err != nil {
		return nil, nil, err
	}
	return template, nil, nil
}

// checkKeyType checks that the signer supports the requested public key type.
// The signer supports every key type that kube-apiserver accepts in
// PodCertificateRequests.
func checkKeyType(publicKey any) error {
	switch publicKey.(type) {
	case *rsa.PublicKey, *ecdsa.PublicKey, ed25519.PublicKey, *mldsa.PublicKey:
		return nil
	default:
		return fmt.Errorf("unsupported public key type %T, use an RSA, ECDSA, Ed25519, or ML-DSA key", publicKey)
	}
}

// checkServiceAccount checks that the request's service account exists and has
// the UID that the request names. If the service account was deleted and
// recreated, it has a new UID and the request is denied. If the service account
// doesn't exist, checkServiceAccount returns a retriable error, and the
// PodCertificateRequest cleaner eventually deletes the request.
func (m *TemplateMapper) checkServiceAccount(ctx context.Context, pcr *certv1.PodCertificateRequest) error {
	namespace, name := pcr.Namespace, pcr.Spec.ServiceAccountName
	if sa, err := m.serviceAccountLister.ServiceAccounts(namespace).Get(name); err == nil && sa.UID == pcr.Spec.ServiceAccountUID {
		return nil
	}

	// The informer may not have observed the service account yet, or may hold
	// an older version of it, so confirm with a live read before deciding.
	sa, err := m.serviceAccountClient.ServiceAccounts(namespace).Get(ctx, name, metav1.GetOptions{})
	if err != nil {
		return fmt.Errorf("failed to get service account %s/%s: %w", namespace, name, err)
	}
	if sa.UID != pcr.Spec.ServiceAccountUID {
		return podcertssigner.NewTemplateMapperDeniedError(
			fmt.Errorf("service account %s/%s has UID %q, but the request names UID %q", namespace, name, sa.UID, pcr.Spec.ServiceAccountUID),
			reasonServiceAccountUIDMismatch,
		)
	}
	return nil
}

// template builds the certificate template for a validated request.
func (m *TemplateMapper) template(pcr *certv1.PodCertificateRequest, csr *x509.CertificateRequest) (*x509.Certificate, error) {
	spiffeID, err := sacert.SPIFFEID{
		TrustDomain:        m.trustDomain,
		Namespace:          pcr.Namespace,
		ServiceAccountName: pcr.Spec.ServiceAccountName,
	}.URL()
	if err != nil {
		return nil, fmt.Errorf("failed to build the SPIFFE ID: %w", err)
	}
	podIdentity := &sacert.PodIdentity{
		Namespace:          pcr.Namespace,
		ServiceAccountName: pcr.Spec.ServiceAccountName,
		ServiceAccountUID:  pcr.Spec.ServiceAccountUID,
		PodName:            pcr.Spec.PodName,
		PodUID:             pcr.Spec.PodUID,
		NodeName:           string(pcr.Spec.NodeName),
		NodeUID:            pcr.Spec.NodeUID,
	}
	podIdentityExtension, err := podIdentity.Extension()
	if err != nil {
		return nil, fmt.Errorf("failed to build the PodIdentity extension: %w", err)
	}
	serial, err := serialNumber()
	if err != nil {
		return nil, fmt.Errorf("failed to generate a serial number: %w", err)
	}
	keyID, err := subjectKeyID(csr.RawSubjectPublicKeyInfo)
	if err != nil {
		return nil, err
	}

	keyUsage := x509.KeyUsageDigitalSignature
	if _, isRSA := csr.PublicKey.(*rsa.PublicKey); isRSA {
		keyUsage |= x509.KeyUsageKeyEncipherment
	}

	lifetime := maxLifetime
	if pcr.Spec.MaxExpirationSeconds != nil {
		lifetime = min(lifetime, time.Duration(*pcr.Spec.MaxExpirationSeconds)*time.Second)
	}
	// X.509 encodes validity times in whole seconds. Truncate notBefore, so that
	// the times in the PodCertificateRequest status equal the times in the
	// certificate, as the API requires.
	notBefore := m.clock.Now().Add(-backdate).Truncate(time.Second)

	// The subject is empty, so crypto/x509 marks the subject alternative name
	// extension as critical, as RFC 5280 requires. It also marks the key usage
	// and basic constraints extensions as critical.
	return &x509.Certificate{
		SerialNumber:          serial,
		NotBefore:             notBefore,
		NotAfter:              notBefore.Add(lifetime),
		PublicKey:             csr.PublicKey,
		URIs:                  []*url.URL{spiffeID},
		KeyUsage:              keyUsage,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth},
		BasicConstraintsValid: true,
		SubjectKeyId:          keyID,
		ExtraExtensions:       []pkix.Extension{podIdentityExtension},
	}, nil
}

// serialNumber returns a random, positive serial number with 128 bits of
// randomness.
func serialNumber() (*big.Int, error) {
	limit := new(big.Int).Lsh(big.NewInt(1), 128)
	serial, err := rand.Int(rand.Reader, limit)
	if err != nil {
		return nil, err
	}
	// rand.Int returns a value in [0, 2^128). Add 1, because RFC 5280 requires a
	// positive serial number.
	return serial.Add(serial, big.NewInt(1)), nil
}

// subjectKeyID returns the leftmost 160 bits of the SHA-256 hash of the subject
// public key, which is method 1 of RFC 7093, section 2.
func subjectKeyID(rawSubjectPublicKeyInfo []byte) ([]byte, error) {
	var spki struct {
		Algorithm        pkix.AlgorithmIdentifier
		SubjectPublicKey asn1.BitString
	}
	rest, err := asn1.Unmarshal(rawSubjectPublicKeyInfo, &spki)
	if err != nil {
		return nil, fmt.Errorf("failed to parse the subject public key info: %w", err)
	}
	if len(rest) != 0 {
		return nil, errors.New("failed to parse the subject public key info: trailing data")
	}
	sum := sha256.Sum256(spki.SubjectPublicKey.Bytes)
	return sum[:20], nil
}

// hasCSRAttributes reports whether a PKCS#10 CertificationRequestInfo carries
// any attributes (including extension requests or other attributes such as
// challengePassword).
func hasCSRAttributes(rawTBSCertificateRequest []byte) (bool, error) {
	var tbs struct {
		Version       int
		Subject       asn1.RawValue
		PublicKey     asn1.RawValue
		RawAttributes []asn1.RawValue `asn1:"tag:0"`
	}
	rest, err := asn1.Unmarshal(rawTBSCertificateRequest, &tbs)
	if err != nil {
		return false, err
	}
	if len(rest) != 0 {
		return false, errors.New("trailing data in CertificationRequestInfo")
	}
	return len(tbs.RawAttributes) != 0, nil
}
