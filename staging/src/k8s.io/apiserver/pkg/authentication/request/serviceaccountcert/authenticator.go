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
	"bytes"
	"context"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"time"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apiserver/pkg/authentication/authenticator"
	"k8s.io/apiserver/pkg/authentication/serviceaccount"
	sacert "k8s.io/apiserver/pkg/authentication/serviceaccount/certificate"
	"k8s.io/klog/v2"
	"k8s.io/utils/clock"
)

// deletionLeeway is how long a certificate keeps authenticating after its pod
// or service account is marked for deletion. It matches the leeway that
// pod-bound service account tokens get.
const deletionLeeway = time.Minute

// MaxRSAModulusBits is the largest RSA public key modulus accepted in a
// certificate chain. It matches Go's crypto/tls limit and prevents oversized
// untrusted RSA keys in presented chains from consuming excessive CPU during
// verification.
const MaxRSAModulusBits = 8192

// errInvalidated is returned when the pod or service account that a
// certificate names is gone. Like the error for pod-bound tokens, it doesn't
// say which object is gone; the details are logged.
var errInvalidated = errors.New("service account certificate has been invalidated")

// errNoTrustAnchors is returned when verifyOptions reports that no trust
// anchors are loaded.
var errNoTrustAnchors = errors.New("no trust anchors are loaded for service account certificates")

// ErrTrustAnchorsNotSynced is returned when the ClusterTrustBundle informer
// backing the authenticator has not synced yet. Callers such as
// CertificateReview can translate it into a retryable 503 Service Unavailable
// response instead of caching a transient startup rejection.
var ErrTrustAnchorsNotSynced = errors.New("service account certificate trust anchors have not synced yet")

// Source tells where a certificate chain came from. It is used in metrics.
type Source string

const (
	// SourceTLS is a chain that a client presented in the TLS handshake of the
	// request being authenticated.
	SourceTLS Source = "tls"
	// SourceReview is a chain sent in a CertificateReview request.
	SourceReview Source = "review"
)

// Getter reads the objects that a service account certificate is bound to.
// k8s.io/kubernetes/pkg/serviceaccount.ServiceAccountTokenGetter implements it.
type Getter interface {
	GetServiceAccount(ctx context.Context, namespace, name string) (*corev1.ServiceAccount, error)
	GetPod(ctx context.Context, namespace, name string) (*corev1.Pod, error)
}

// Authenticator authenticates the service account certificates of one SPIFFE
// trust domain. It implements authenticator.Request.
type Authenticator struct {
	trustDomain   string
	verifyOptions func() (x509.VerifyOptions, bool)
	hasSynced     func() bool
	getter        Getter
	clock         clock.PassiveClock
}

var _ authenticator.Request = &Authenticator{}

// New returns an Authenticator for the certificates of the given trust domain.
// verifyOptions returns the trust anchors of the trust domain, usually from a
// TrustBundleCAProvider, and false if no trust anchors are loaded. getter
// reads the pods and service accounts that certificates name.
func New(trustDomain string, verifyOptions func() (x509.VerifyOptions, bool), getter Getter) *Authenticator {
	registerMetrics()
	return &Authenticator{
		trustDomain:   trustDomain,
		verifyOptions: verifyOptions,
		getter:        getter,
		clock:         clock.RealClock{},
	}
}

// WithTrustAnchorsSynced configures a readiness check for the trust anchor
// source. When verifyOptions reports no trust anchors and hasSynced returns
// false, AuthenticateChain returns ErrTrustAnchorsNotSynced.
func (a *Authenticator) WithTrustAnchorsSynced(hasSynced func() bool) *Authenticator {
	a.hasSynced = hasSynced
	return a
}

// AuthenticateRequest authenticates the client certificate chain from the
// request's TLS handshake.
func (a *Authenticator) AuthenticateRequest(req *http.Request) (*authenticator.Response, bool, error) {
	if req.TLS == nil || len(req.TLS.PeerCertificates) == 0 {
		return nil, false, nil
	}
	return a.AuthenticateChain(req.Context(), req.TLS.PeerCertificates, SourceTLS)
}

// AuthenticateChain authenticates a certificate chain, leaf certificate first.
// It returns false and no error if the leaf certificate has no SPIFFE ID in the
// trust domain, so that other authenticators can handle it. A leaf certificate
// with a SPIFFE ID in another trust domain is also logged and counted, because
// it usually means that the signer and this component use different trust
// domains.
//
// The caller must have verified that the client holds the private key of the
// leaf certificate, for example in a TLS handshake. AuthenticateChain can't
// check possession, because certificates are not secret.
func (a *Authenticator) AuthenticateChain(ctx context.Context, chain []*x509.Certificate, source Source) (*authenticator.Response, bool, error) {
	if len(chain) == 0 {
		return nil, false, nil
	}
	if !selects(chain[0], a.trustDomain) {
		if trustDomain, ok := otherTrustDomain(chain[0], a.trustDomain); ok {
			klog.FromContext(ctx).V(4).Info("Ignoring a client certificate with a SPIFFE ID in another trust domain", "trustDomain", trustDomain, "expectedTrustDomain", a.trustDomain)
			recordOtherTrustDomain(source)
		}
		return nil, false, nil
	}

	start := a.clock.Now()
	resp, result, err := a.authenticate(ctx, chain)
	recordAttempt(result, source, a.clock.Since(start))
	if err != nil {
		return nil, false, err
	}
	return resp, true, nil
}

// selects reports whether the leaf certificate claims an identity in the trust
// domain.
func selects(leaf *x509.Certificate, trustDomain string) bool {
	for _, uri := range leaf.URIs {
		if sacert.InTrustDomain(uri, trustDomain) {
			return true
		}
	}
	return false
}

// otherTrustDomain returns the trust domain of the leaf certificate's first
// SPIFFE ID that is not in the given trust domain.
func otherTrustDomain(leaf *x509.Certificate, trustDomain string) (string, bool) {
	for _, uri := range leaf.URIs {
		if other, ok := sacert.TrustDomainOf(uri); ok && other != trustDomain {
			return other, true
		}
	}
	return "", false
}

// verifyChain verifies the chain, leaf certificate first, against the trust
// anchors that verifyOptions returns, for client authentication at the given
// time. On success it returns the normalized verified chain (leaf followed by
// only the intermediates used to reach a trust anchor, without the trust anchor
// itself or unrelated certificates).
func verifyChain(chain []*x509.Certificate, verifyOptions func() (x509.VerifyOptions, bool), now time.Time) ([]*x509.Certificate, error) {
	if err := checkChainKeys(chain); err != nil {
		return nil, err
	}
	opts, ok := verifyOptions()
	if !ok {
		return nil, errNoTrustAnchors
	}
	opts.KeyUsages = []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}
	opts.CurrentTime = now
	opts.Intermediates = x509.NewCertPool()
	for _, intermediate := range chain[1:] {
		// Skip self-signed certificates (such as a root CA presented in the
		// chain). Putting a self-signed root in Intermediates cannot help reach
		// a different trust anchor, and forces crypto/x509 to verify the leaf
		// signature twice when the root is also in Roots.
		if isSelfSigned(intermediate) {
			continue
		}
		opts.Intermediates.AddCert(intermediate)
	}
	verifiedChains, err := chain[0].Verify(opts)
	if err != nil {
		return nil, fmt.Errorf("verifying service account certificate failed: %w", err)
	}
	verified := verifiedChains[0]
	if len(verified) > 1 {
		// Omit the trailing trusted root; verifiers already hold it as a trust
		// anchor.
		verified = verified[:len(verified)-1]
	}
	return verified, nil
}

// checkChainKeys rejects chains containing an RSA public key larger than
// MaxRSAModulusBits before crypto/x509 runs signature verification.
func checkChainKeys(chain []*x509.Certificate) error {
	for i, cert := range chain {
		if rsaKey, ok := cert.PublicKey.(*rsa.PublicKey); ok && rsaKey.N != nil && rsaKey.N.BitLen() > MaxRSAModulusBits {
			return fmt.Errorf("certificate %d in chain has an RSA key of %d bits, exceeding maximum %d bits", i, rsaKey.N.BitLen(), MaxRSAModulusBits)
		}
	}
	return nil
}

// isSelfSigned reports whether cert has identical issuer and subject DNs and
// matching authority and subject key identifiers (including both empty).
func isSelfSigned(cert *x509.Certificate) bool {
	return bytes.Equal(cert.RawIssuer, cert.RawSubject) && bytes.Equal(cert.AuthorityKeyId, cert.SubjectKeyId)
}

func (a *Authenticator) authenticate(ctx context.Context, chain []*x509.Certificate) (*authenticator.Response, string, error) {
	leaf := chain[0]

	if _, err := verifyChain(chain, a.verifyOptions, a.clock.Now()); err != nil {
		if errors.Is(err, errNoTrustAnchors) && a.hasSynced != nil && !a.hasSynced() {
			return nil, resultUntrusted, ErrTrustAnchorsNotSynced
		}
		return nil, resultUntrusted, err
	}

	if len(leaf.URIs) != 1 {
		return nil, resultInvalidIdentity, fmt.Errorf("service account certificate must have exactly one URI subject alternative name, but it has %d", len(leaf.URIs))
	}
	id, err := sacert.ParseSPIFFEID(leaf.URIs[0])
	if err != nil {
		return nil, resultInvalidIdentity, err
	}
	podIdentity, err := sacert.PodIdentityFromCertificate(leaf)
	if err != nil {
		return nil, resultInvalidIdentity, err
	}
	if podIdentity.Namespace != id.Namespace || podIdentity.ServiceAccountName != id.ServiceAccountName {
		return nil, resultInvalidIdentity, fmt.Errorf("PodIdentity names service account %s/%s, but the SPIFFE ID names %s/%s",
			podIdentity.Namespace, podIdentity.ServiceAccountName, id.Namespace, id.ServiceAccountName)
	}

	if err := a.checkLiveObjects(ctx, podIdentity); err != nil {
		return nil, resultInvalidated, err
	}

	fingerprint := sha256.Sum256(leaf.Raw)
	info := serviceaccount.ServiceAccountInfo{
		Name:         id.ServiceAccountName,
		Namespace:    id.Namespace,
		UID:          string(podIdentity.ServiceAccountUID),
		PodName:      podIdentity.PodName,
		PodUID:       string(podIdentity.PodUID),
		NodeName:     podIdentity.NodeName,
		NodeUID:      string(podIdentity.NodeUID),
		CredentialID: "X509SHA256=" + hex.EncodeToString(fingerprint[:]),
	}
	return &authenticator.Response{User: info.UserInfo()}, resultSuccess, nil
}

// checkLiveObjects checks that the service account and pod that the
// certificate names still exist with the same UIDs, with the same rules as for
// pod-bound service account tokens. It also checks that the pod runs on the
// node that the certificate names, because unlike a token, which kube-apiserver
// mints from its own lookups, a certificate comes from a signer that operators
// may replace. As for tokens, the node itself is not looked up.
func (a *Authenticator) checkLiveObjects(ctx context.Context, p *sacert.PodIdentity) error {
	logger := klog.FromContext(ctx)
	invalidIfDeletedBefore := a.clock.Now().Add(-deletionLeeway)

	sa, err := a.getter.GetServiceAccount(ctx, p.Namespace, p.ServiceAccountName)
	if err != nil {
		logger.V(4).Info("Could not get the service account of a service account certificate", "serviceAccount", klog.KRef(p.Namespace, p.ServiceAccountName), "err", err)
		return errInvalidated
	}
	if sa.UID != p.ServiceAccountUID {
		return fmt.Errorf("service account UID (%s) does not match the certificate (%s)", sa.UID, p.ServiceAccountUID)
	}
	if sa.DeletionTimestamp != nil && sa.DeletionTimestamp.Time.Before(invalidIfDeletedBefore) {
		logger.V(4).Info("Service account of a service account certificate is deleted", "serviceAccount", klog.KObj(sa))
		return errInvalidated
	}

	pod, err := a.getter.GetPod(ctx, p.Namespace, p.PodName)
	if err != nil {
		logger.V(4).Info("Could not get the pod of a service account certificate", "pod", klog.KRef(p.Namespace, p.PodName), "err", err)
		return errInvalidated
	}
	if pod.UID != p.PodUID {
		return fmt.Errorf("pod UID (%s) does not match the certificate (%s)", pod.UID, p.PodUID)
	}
	if pod.Spec.ServiceAccountName != p.ServiceAccountName {
		return fmt.Errorf("pod runs as service account %q, but the certificate names service account %q", pod.Spec.ServiceAccountName, p.ServiceAccountName)
	}
	if pod.Spec.NodeName != p.NodeName {
		return fmt.Errorf("pod runs on node %q, but the certificate names node %q", pod.Spec.NodeName, p.NodeName)
	}
	if pod.DeletionTimestamp != nil && pod.DeletionTimestamp.Time.Before(invalidIfDeletedBefore) {
		logger.V(4).Info("Pod of a service account certificate is deleted", "pod", klog.KObj(pod))
		return errInvalidated
	}
	return nil
}
