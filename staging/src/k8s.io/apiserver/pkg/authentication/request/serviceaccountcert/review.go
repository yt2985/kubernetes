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
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"time"

	"golang.org/x/sync/singleflight"

	authenticationv1alpha1 "k8s.io/api/authentication/v1alpha1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	utilcache "k8s.io/apimachinery/pkg/util/cache"
	"k8s.io/apimachinery/pkg/util/wait"
	"k8s.io/apiserver/pkg/authentication/authenticator"
	"k8s.io/apiserver/pkg/authentication/user"
	"k8s.io/apiserver/pkg/util/webhook"
	"k8s.io/klog/v2"
	"k8s.io/utils/clock"
)

const (
	// defaultReviewCacheSize bounds the number of CertificateReview results
	// cached in memory by a ReviewAuthenticator.
	defaultReviewCacheSize = 4096
	// defaultReviewTimeout bounds the duration of a CertificateReview RPC
	// (including retries) when ReviewConfig.Timeout is zero. It matches
	// webhook.defaultRequestTimeout.
	defaultReviewTimeout = 30 * time.Second
)

// errNotAuthenticated is returned when a CertificateReview responds with
// authenticated=false and an empty error string, so that a denied review never
// falls through to later authenticators (such as anonymous).
var errNotAuthenticated = errors.New("service account certificate was not authenticated")

// Reviewer creates CertificateReviews.
// k8s.io/client-go/kubernetes/typed/authentication/v1alpha1.CertificateReviewInterface
// implements it.
type Reviewer interface {
	Create(ctx context.Context, review *authenticationv1alpha1.CertificateReview, opts metav1.CreateOptions) (*authenticationv1alpha1.CertificateReview, error)
}

// ReviewMetrics records the CertificateReview requests of a
// ReviewAuthenticator. Both functions are optional.
type ReviewMetrics struct {
	// RecordRequestTotal counts a request, by HTTP status code.
	RecordRequestTotal func(ctx context.Context, code string)
	// RecordRequestLatency records the latency of a request in seconds, by
	// HTTP status code.
	RecordRequestLatency func(ctx context.Context, code string, latency float64)
}

// ReviewConfig configures a ReviewAuthenticator.
type ReviewConfig struct {
	// TrustDomain is the SPIFFE trust domain of service account certificates.
	TrustDomain string
	// VerifyOptions returns the trust anchors of the trust domain, usually
	// from a TrustBundleCAProvider, and false if no trust anchors are loaded.
	VerifyOptions func() (x509.VerifyOptions, bool)
	// Reviewer creates CertificateReviews.
	Reviewer Reviewer
	// CacheTTL is how long the result of a review is cached. A result is never
	// cached past the expiry of the leaf certificate.
	CacheTTL time.Duration
	// MaxCacheEntries bounds the number of review results kept in the LRU
	// cache. If zero or negative, defaultReviewCacheSize is used.
	MaxCacheEntries int
	// RetryBackoff is the backoff for retrying reviews that fail with
	// transient errors.
	RetryBackoff wait.Backoff
	// Timeout limits the time spent on a review, including retries. If zero or
	// negative, defaultReviewTimeout is used.
	Timeout time.Duration
	// Metrics records the reviews.
	Metrics ReviewMetrics
}

// ReviewAuthenticator authenticates the service account certificates of one
// SPIFFE trust domain by creating CertificateReviews in kube-apiserver. Servers
// that can't check the pods and service accounts that certificates name
// themselves, such as kubelet, use it instead of Authenticator. It verifies
// chains against the trust anchors first, so that untrusted certificates never
// reach kube-apiserver, and caches the results of reviews in a bounded LRU
// cache. It implements authenticator.Request.
type ReviewAuthenticator struct {
	config ReviewConfig
	clock  clock.Clock
	cache  *utilcache.LRUExpireCache
	group  singleflight.Group
}

var _ authenticator.Request = &ReviewAuthenticator{}

// reviewResult is the result of a review, which is cached.
type reviewResult struct {
	response *authenticator.Response
	err      error
}

// NewReviewAuthenticator returns a ReviewAuthenticator.
func NewReviewAuthenticator(config ReviewConfig) *ReviewAuthenticator {
	return newReviewAuthenticator(config, clock.RealClock{})
}

func newReviewAuthenticator(config ReviewConfig, clock clock.Clock) *ReviewAuthenticator {
	maxEntries := config.MaxCacheEntries
	if maxEntries <= 0 {
		maxEntries = defaultReviewCacheSize
	}
	if config.Timeout <= 0 {
		config.Timeout = defaultReviewTimeout
	}
	return &ReviewAuthenticator{
		config: config,
		clock:  clock,
		cache:  utilcache.NewLRUExpireCacheWithClock(maxEntries, clock),
	}
}

// AuthenticateRequest authenticates the client certificate chain from the
// request's TLS handshake. It returns false and no error if the leaf
// certificate has no SPIFFE ID in the trust domain, so that other
// authenticators can handle it. It fails closed: if kube-apiserver can't be
// reached, a certificate whose result isn't cached is rejected.
func (a *ReviewAuthenticator) AuthenticateRequest(req *http.Request) (*authenticator.Response, bool, error) {
	if req.TLS == nil || len(req.TLS.PeerCertificates) == 0 {
		return nil, false, nil
	}
	chain := req.TLS.PeerCertificates
	leaf := chain[0]
	if !selects(leaf, a.config.TrustDomain) {
		return nil, false, nil
	}
	verifiedChain, err := verifyChain(chain, a.config.VerifyOptions, a.clock.Now())
	if err != nil {
		return nil, false, err
	}

	key := chainKey(verifiedChain)
	if cached, ok := a.cache.Get(key); ok {
		return resultOf(cached.(*reviewResult))
	}
	if err := req.Context().Err(); err != nil {
		return nil, false, err
	}

	// Deduplicate concurrent reviews for the same verified chain, and detach
	// from the first caller's cancellation so one caller aborting does not
	// fail other waiters sharing the review.
	ch := a.group.DoChan(key, func() (any, error) {
		if cached, ok := a.cache.Get(key); ok {
			return cached.(*reviewResult), nil
		}
		reviewCtx, cancel := context.WithTimeout(context.WithoutCancel(req.Context()), a.config.Timeout)
		defer cancel()
		result, err := a.review(reviewCtx, verifiedChain)
		if err != nil {
			// Failures to reach kube-apiserver aren't cached.
			return nil, err
		}
		if ttl := min(a.config.CacheTTL, leaf.NotAfter.Sub(a.clock.Now())); ttl > 0 {
			a.cache.Add(key, result, ttl)
		}
		return result, nil
	})
	select {
	case <-req.Context().Done():
		return nil, false, req.Context().Err()
	case res := <-ch:
		if res.Err != nil {
			return nil, false, res.Err
		}
		return resultOf(res.Val.(*reviewResult))
	}
}

func resultOf(result *reviewResult) (*authenticator.Response, bool, error) {
	if result.response == nil {
		return nil, false, result.err
	}
	return result.response, true, nil
}

// review creates a CertificateReview of the chain.
func (a *ReviewAuthenticator) review(ctx context.Context, chain []*x509.Certificate) (*reviewResult, error) {
	if a.config.Timeout > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, a.config.Timeout)
		defer cancel()
	}
	request := &authenticationv1alpha1.CertificateReview{
		Spec: authenticationv1alpha1.CertificateReviewSpec{CertificateChain: encodeChain(chain)},
	}
	var review *authenticationv1alpha1.CertificateReview
	if err := webhook.WithExponentialBackoff(ctx, a.config.RetryBackoff, func() error {
		start := a.clock.Now()
		var err error
		review, err = a.config.Reviewer.Create(ctx, request, metav1.CreateOptions{})
		a.recordRequest(ctx, err, a.clock.Since(start))
		return err
	}, webhook.DefaultShouldRetry); err != nil {
		klog.FromContext(ctx).Error(err, "Failed to authenticate a service account certificate with a CertificateReview")
		return nil, fmt.Errorf("CertificateReview failed: %w", err)
	}

	status := review.Status
	if !status.Authenticated {
		err := errNotAuthenticated
		if len(status.Error) != 0 {
			err = errors.New(status.Error)
		}
		return &reviewResult{err: err}, nil
	}
	extra := make(map[string][]string, len(status.User.Extra))
	for k, v := range status.User.Extra {
		extra[k] = v
	}
	return &reviewResult{response: &authenticator.Response{User: &user.DefaultInfo{
		Name:   status.User.Username,
		UID:    status.User.UID,
		Groups: status.User.Groups,
		Extra:  extra,
	}}}, nil
}

func (a *ReviewAuthenticator) recordRequest(ctx context.Context, err error, latency time.Duration) {
	code := "201"
	if err != nil {
		code = "<error>"
		var status apierrors.APIStatus
		if errors.As(err, &status) {
			code = strconv.Itoa(int(status.Status().Code))
		}
	}
	if record := a.config.Metrics.RecordRequestTotal; record != nil {
		record(ctx, code)
	}
	if record := a.config.Metrics.RecordRequestLatency; record != nil {
		record(ctx, code, latency.Seconds())
	}
}

// chainKey identifies a verified certificate chain in the cache and
// singleflight group. DER certificates encode their own length, so their
// concatenation is unambiguous.
func chainKey(chain []*x509.Certificate) string {
	h := sha256.New()
	for _, cert := range chain {
		h.Write(cert.Raw)
	}
	return hex.EncodeToString(h.Sum(nil))
}

// encodeChain returns the PEM encoding of the chain.
func encodeChain(chain []*x509.Certificate) string {
	var encoded []byte
	for _, cert := range chain {
		encoded = append(encoded, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Raw})...)
	}
	return string(encoded)
}
