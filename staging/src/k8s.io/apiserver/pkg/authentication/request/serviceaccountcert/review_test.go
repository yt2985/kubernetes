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
	"crypto/tls"
	"crypto/x509"
	"errors"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"

	authenticationv1 "k8s.io/api/authentication/v1"
	authenticationv1alpha1 "k8s.io/api/authentication/v1alpha1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/util/wait"
	"k8s.io/apiserver/pkg/authentication/request/anonymous"
	unionauth "k8s.io/apiserver/pkg/authentication/request/union"
	"k8s.io/apiserver/pkg/authentication/user"
	testingclock "k8s.io/utils/clock/testing"
)

// fakeReviewer returns a fixed result for every CertificateReview.
type fakeReviewer struct {
	lock   sync.Mutex
	chains []string
	status authenticationv1alpha1.CertificateReviewStatus
	err    error
}

func (r *fakeReviewer) Create(_ context.Context, review *authenticationv1alpha1.CertificateReview, _ metav1.CreateOptions) (*authenticationv1alpha1.CertificateReview, error) {
	r.lock.Lock()
	defer r.lock.Unlock()
	r.chains = append(r.chains, review.Spec.CertificateChain)
	if r.err != nil {
		return nil, r.err
	}
	result := review.DeepCopy()
	result.Status = r.status
	return result, nil
}

func (r *fakeReviewer) calls() int {
	r.lock.Lock()
	defer r.lock.Unlock()
	return len(r.chains)
}

// recordedMetrics records the status codes that a ReviewAuthenticator reports.
type recordedMetrics struct {
	lock            sync.Mutex
	totalCodes      []string
	latencyCodes    []string
	negativeLatency bool
}

func (m *recordedMetrics) reviewMetrics() ReviewMetrics {
	return ReviewMetrics{
		RecordRequestTotal: func(_ context.Context, code string) {
			m.lock.Lock()
			defer m.lock.Unlock()
			m.totalCodes = append(m.totalCodes, code)
		},
		RecordRequestLatency: func(_ context.Context, code string, latency float64) {
			m.lock.Lock()
			defer m.lock.Unlock()
			m.latencyCodes = append(m.latencyCodes, code)
			m.negativeLatency = m.negativeLatency || latency < 0
		},
	}
}

var authenticatedStatus = authenticationv1alpha1.CertificateReviewStatus{
	Authenticated: true,
	User: authenticationv1.UserInfo{
		Username: "system:serviceaccount:" + testNamespace + ":" + testSAName,
		UID:      string(testSAUID),
		Groups:   []string{"system:serviceaccounts", "system:serviceaccounts:" + testNamespace, "system:authenticated"},
		Extra: map[string]authenticationv1.ExtraValue{
			"authentication.kubernetes.io/pod-name": {testPodName},
		},
	},
}

func newTestReviewAuthenticator(ca *testCA, reviewer Reviewer, metrics ReviewMetrics) (*ReviewAuthenticator, *testingclock.FakeClock) {
	clock := testingclock.NewFakeClock(testNow)
	return newReviewAuthenticator(ReviewConfig{
		TrustDomain:   testTrustDomain,
		VerifyOptions: ca.verifyOptions,
		Reviewer:      reviewer,
		CacheTTL:      2 * time.Minute,
		RetryBackoff:  wait.Backoff{Duration: time.Millisecond, Factor: 1, Steps: 3},
		Metrics:       metrics,
	}, clock), clock
}

func requestWithChain(chain ...*x509.Certificate) *http.Request {
	return &http.Request{TLS: &tls.ConnectionState{PeerCertificates: chain}}
}

func TestReviewAuthenticatorAuthenticates(t *testing.T) {
	ca := newTestCA(t, "service-account-ca", nil)
	intermediate := newTestCA(t, "service-account-intermediate", ca)
	leaf := newLeaf(t, intermediate, leafOptions{})
	reviewer := &fakeReviewer{status: authenticatedStatus}
	metrics := &recordedMetrics{}
	a, _ := newTestReviewAuthenticator(ca, reviewer, metrics.reviewMetrics())

	resp, ok, err := a.AuthenticateRequest(requestWithChain(leaf, intermediate.cert))
	if err != nil || !ok {
		t.Fatalf("Expected the certificate to be authenticated, got ok=%v, err=%v", ok, err)
	}
	want := &user.DefaultInfo{
		Name:   authenticatedStatus.User.Username,
		UID:    authenticatedStatus.User.UID,
		Groups: authenticatedStatus.User.Groups,
		Extra:  map[string][]string{"authentication.kubernetes.io/pod-name": {testPodName}},
	}
	if diff := cmp.Diff(want, resp.User); diff != "" {
		t.Errorf("Unexpected user (-want +got):\n%s", diff)
	}
	// kube-apiserver receives the chain that the client presented.
	if diff := cmp.Diff([]string{encodeChain([]*x509.Certificate{leaf, intermediate.cert})}, reviewer.chains); diff != "" {
		t.Errorf("Unexpected reviewed chains (-want +got):\n%s", diff)
	}
	if diff := cmp.Diff([]string{"201"}, metrics.totalCodes); diff != "" {
		t.Errorf("Unexpected request metrics (-want +got):\n%s", diff)
	}
	if diff := cmp.Diff([]string{"201"}, metrics.latencyCodes); diff != "" || metrics.negativeLatency {
		t.Errorf("Unexpected latency metrics (-want +got):\n%s", diff)
	}
}

func TestReviewAuthenticatorChecksLocallyFirst(t *testing.T) {
	ca := newTestCA(t, "service-account-ca", nil)
	otherCA := newTestCA(t, "other-ca", nil)

	for _, tc := range []struct {
		name         string
		request      *http.Request
		wantSelected bool
		wantErr      string
	}{
		{
			name:    "no TLS",
			request: &http.Request{},
		},
		{
			name:    "no client certificate",
			request: requestWithChain(),
		},
		{
			name:    "other trust domain",
			request: requestWithChain(newLeaf(t, ca, leafOptions{uris: []string{"spiffe://cluster-b.example.com/serviceaccount/shop/checkout"}})),
		},
		{
			name:    "no SPIFFE ID",
			request: requestWithChain(newLeaf(t, ca, leafOptions{noURIs: true, commonName: "alice"})),
		},
		{
			name:         "untrusted issuer",
			request:      requestWithChain(newLeaf(t, otherCA, leafOptions{})),
			wantSelected: true,
			wantErr:      "certificate signed by unknown authority",
		},
		{
			name:         "expired",
			request:      requestWithChain(newLeaf(t, ca, leafOptions{notAfter: testNow.Add(-time.Second)})),
			wantSelected: true,
			wantErr:      "certificate has expired or is not yet valid",
		},
		{
			name:         "not for client authentication",
			request:      requestWithChain(newLeaf(t, ca, leafOptions{extKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}})),
			wantSelected: true,
			wantErr:      "incompatible key usage",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			reviewer := &fakeReviewer{status: authenticatedStatus}
			a, _ := newTestReviewAuthenticator(ca, reviewer, ReviewMetrics{})
			resp, ok, err := a.AuthenticateRequest(tc.request)
			if ok || resp != nil {
				t.Errorf("Expected the request not to be authenticated, got %+v", resp)
			}
			if !tc.wantSelected {
				if err != nil {
					t.Errorf("Expected the request to be ignored, got: %v", err)
				}
			} else if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Errorf("Expected an error containing %q, got: %v", tc.wantErr, err)
			}
			if reviewer.calls() != 0 {
				t.Errorf("Expected no CertificateReview, got %d", reviewer.calls())
			}
		})
	}
}

func TestReviewAuthenticatorCachesResults(t *testing.T) {
	ca := newTestCA(t, "service-account-ca", nil)

	for _, tc := range []struct {
		name          string
		status        authenticationv1alpha1.CertificateReviewStatus
		notAfter      time.Time
		wantErr       string
		wantCachedFor time.Duration
	}{
		{
			name:          "authenticated",
			status:        authenticatedStatus,
			wantCachedFor: 2 * time.Minute,
		},
		{
			name:          "not authenticated",
			status:        authenticationv1alpha1.CertificateReviewStatus{Error: "service account certificate has been invalidated"},
			wantErr:       "service account certificate has been invalidated",
			wantCachedFor: 2 * time.Minute,
		},
		{
			name:          "certificate expires before the cache TTL",
			status:        authenticatedStatus,
			notAfter:      testNow.Add(30 * time.Second),
			wantCachedFor: 30 * time.Second,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			leaf := newLeaf(t, ca, leafOptions{notAfter: tc.notAfter})
			reviewer := &fakeReviewer{status: tc.status}
			a, clock := newTestReviewAuthenticator(ca, reviewer, ReviewMetrics{})

			authenticate := func() {
				t.Helper()
				_, ok, err := a.AuthenticateRequest(requestWithChain(leaf))
				if len(tc.wantErr) != 0 {
					if ok || err == nil || !strings.Contains(err.Error(), tc.wantErr) {
						t.Fatalf("Expected an error containing %q, got ok=%v, err=%v", tc.wantErr, ok, err)
					}
					return
				}
				if !ok || err != nil {
					t.Fatalf("Expected the certificate to be authenticated, got ok=%v, err=%v", ok, err)
				}
			}

			authenticate()
			clock.Step(tc.wantCachedFor - time.Second)
			authenticate()
			if got := reviewer.calls(); got != 1 {
				t.Fatalf("Expected the second request to use the cached result, got %d reviews", got)
			}
			clock.Step(2 * time.Second)
			if tc.notAfter.IsZero() {
				authenticate()
				if got := reviewer.calls(); got != 2 {
					t.Errorf("Expected a new review after the cache TTL, got %d reviews", got)
				}
			} else if _, ok, _ := a.AuthenticateRequest(requestWithChain(leaf)); ok {
				t.Errorf("Expected the expired certificate not to be authenticated from the cache")
			}
		})
	}
}

func TestReviewAuthenticatorFailsClosed(t *testing.T) {
	ca := newTestCA(t, "service-account-ca", nil)
	leaf := newLeaf(t, ca, leafOptions{})
	notServed := apierrors.NewNotFound(schema.GroupResource{Group: "authentication.k8s.io", Resource: "certificatereviews"}, "")

	for _, tc := range []struct {
		name      string
		err       error
		wantCalls int
		wantCodes []string
	}{
		{
			name:      "API not served",
			err:       notServed,
			wantCalls: 1,
			wantCodes: []string{"404"},
		},
		{
			name:      "transient errors are retried",
			err:       apierrors.NewInternalError(errors.New("etcd is down")),
			wantCalls: 3,
			wantCodes: []string{"500", "500", "500"},
		},
		{
			name:      "connection errors",
			err:       errors.New("connection refused"),
			wantCalls: 1,
			wantCodes: []string{"<error>"},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			reviewer := &fakeReviewer{err: tc.err}
			metrics := &recordedMetrics{}
			a, _ := newTestReviewAuthenticator(ca, reviewer, metrics.reviewMetrics())

			if _, ok, err := a.AuthenticateRequest(requestWithChain(leaf)); ok || err == nil {
				t.Fatalf("Expected the request to fail, got ok=%v, err=%v", ok, err)
			}
			if got := reviewer.calls(); got != tc.wantCalls {
				t.Errorf("Expected %d reviews, got %d", tc.wantCalls, got)
			}
			if diff := cmp.Diff(tc.wantCodes, metrics.totalCodes); diff != "" {
				t.Errorf("Unexpected request metrics (-want +got):\n%s", diff)
			}

			// Failures aren't cached, so the next request reviews again.
			reviewer.err = nil
			reviewer.status = authenticatedStatus
			if _, ok, err := a.AuthenticateRequest(requestWithChain(leaf)); !ok || err != nil {
				t.Errorf("Expected the request to be authenticated once kube-apiserver answers, got ok=%v, err=%v", ok, err)
			}
		})
	}
}

func TestReviewAuthenticatorNormalizesChainAndDeduplicatesCacheKey(t *testing.T) {
	ca := newTestCA(t, "service-account-ca", nil)
	intermediate := newTestCA(t, "service-account-intermediate", ca)
	leaf := newLeaf(t, intermediate, leafOptions{})
	reviewer := &fakeReviewer{status: authenticatedStatus}
	a, _ := newTestReviewAuthenticator(ca, reviewer, ReviewMetrics{})

	// Present leaf + intermediate + root + 10 unrelated certificates (13 total,
	// exceeding CertificateReview's 10-cert limit). Only [leaf, intermediate]
	// should be sent to CertificateReview, and varying the extra certs must hit
	// the same cache entry.
	for i := range 5 {
		chain := []*x509.Certificate{leaf, intermediate.cert, ca.cert}
		for j := range 10 {
			chain = append(chain, newTestCA(t, "junk-"+strings.Repeat("x", i+j+1), nil).cert)
		}
		if _, ok, err := a.AuthenticateRequest(requestWithChain(chain...)); !ok || err != nil {
			t.Fatalf("attempt %d: expected authentication to succeed, got ok=%v err=%v", i, ok, err)
		}
	}
	if got := reviewer.calls(); got != 1 {
		t.Fatalf("Expected 1 CertificateReview call across 5 requests with different extra certs, got %d", got)
	}
	wantChain := encodeChain([]*x509.Certificate{leaf, intermediate.cert})
	if diff := cmp.Diff([]string{wantChain}, reviewer.chains); diff != "" {
		t.Errorf("Expected normalized chain [leaf, intermediate] (-want +got):\n%s", diff)
	}
}

func TestReviewAuthenticatorBoundedLRUCache(t *testing.T) {
	ca := newTestCA(t, "service-account-ca", nil)
	reviewer := &fakeReviewer{status: authenticatedStatus}
	clk := testingclock.NewFakeClock(testNow)
	a := newReviewAuthenticator(ReviewConfig{
		TrustDomain:     testTrustDomain,
		VerifyOptions:   ca.verifyOptions,
		Reviewer:        reviewer,
		CacheTTL:        2 * time.Minute,
		MaxCacheEntries: 2,
		RetryBackoff:    wait.Backoff{Duration: time.Millisecond, Factor: 1, Steps: 2},
	}, clk)

	leaf1 := newLeaf(t, ca, leafOptions{uris: []string{"spiffe://" + testTrustDomain + "/serviceaccount/shop/sa1"}})
	leaf2 := newLeaf(t, ca, leafOptions{uris: []string{"spiffe://" + testTrustDomain + "/serviceaccount/shop/sa2"}})
	leaf3 := newLeaf(t, ca, leafOptions{uris: []string{"spiffe://" + testTrustDomain + "/serviceaccount/shop/sa3"}})

	for _, leaf := range []*x509.Certificate{leaf1, leaf2, leaf3} {
		if _, ok, err := a.AuthenticateRequest(requestWithChain(leaf)); !ok || err != nil {
			t.Fatalf("AuthenticateRequest failed: ok=%v err=%v", ok, err)
		}
	}
	// leaf1 should have been evicted when leaf3 was inserted.
	if _, ok, err := a.AuthenticateRequest(requestWithChain(leaf1)); !ok || err != nil {
		t.Fatalf("AuthenticateRequest(leaf1) failed: ok=%v err=%v", ok, err)
	}
	if got := reviewer.calls(); got != 4 {
		t.Errorf("Expected 4 reviews after LRU eviction of leaf1, got %d", got)
	}
}

func TestReviewAuthenticatorDeniedWithoutErrorDoesNotFallThroughToAnonymous(t *testing.T) {
	ca := newTestCA(t, "service-account-ca", nil)
	leaf := newLeaf(t, ca, leafOptions{})
	reviewer := &fakeReviewer{status: authenticationv1alpha1.CertificateReviewStatus{Authenticated: false}}
	a, _ := newTestReviewAuthenticator(ca, reviewer, ReviewMetrics{})

	chain := unionauth.NewFailOnError(a, anonymous.NewAuthenticator(nil))
	resp, ok, err := chain.AuthenticateRequest(requestWithChain(leaf))
	if ok || resp != nil || err == nil {
		t.Fatalf("Expected denied CertificateReview with empty error to fail closed instead of falling through to anonymous, got resp=%v ok=%v err=%v", resp, ok, err)
	}
}

type blockingReviewer struct {
	started    chan struct{}
	release    chan struct{}
	lock       sync.Mutex
	calls      int
	sawTimeout bool
}

func (r *blockingReviewer) Create(ctx context.Context, review *authenticationv1alpha1.CertificateReview, _ metav1.CreateOptions) (*authenticationv1alpha1.CertificateReview, error) {
	r.lock.Lock()
	r.calls++
	_, hasDeadline := ctx.Deadline()
	r.sawTimeout = hasDeadline
	first := r.calls == 1
	r.lock.Unlock()
	if first {
		close(r.started)
	}
	select {
	case <-r.release:
		out := review.DeepCopy()
		out.Status = authenticatedStatus
		return out, nil
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

func TestReviewAuthenticatorSingleflightAndDefaultTimeout(t *testing.T) {
	ca := newTestCA(t, "service-account-ca", nil)
	leaf := newLeaf(t, ca, leafOptions{})
	reviewer := &blockingReviewer{
		started: make(chan struct{}),
		release: make(chan struct{}),
	}
	a, _ := newTestReviewAuthenticator(ca, reviewer, ReviewMetrics{})

	ctx1, cancel1 := context.WithCancel(context.Background())
	err1 := make(chan error, 1)
	go func() {
		_, _, err := a.AuthenticateRequest(requestWithChain(leaf).WithContext(ctx1))
		err1 <- err
	}()
	<-reviewer.started

	// Second caller joins the same in-flight review; canceling caller 1 must
	// not fail caller 2.
	ok2 := make(chan bool, 1)
	err2 := make(chan error, 1)
	go func() {
		_, ok, err := a.AuthenticateRequest(requestWithChain(leaf))
		ok2 <- ok
		err2 <- err
	}()
	cancel1()
	if err := <-err1; !errors.Is(err, context.Canceled) {
		t.Errorf("caller 1 expected context.Canceled, got %v", err)
	}

	close(reviewer.release)
	if ok, err := <-ok2, <-err2; !ok || err != nil {
		t.Fatalf("caller 2 expected authentication to succeed after caller 1 canceled, got ok=%v err=%v", ok, err)
	}
	reviewer.lock.Lock()
	defer reviewer.lock.Unlock()
	if reviewer.calls != 1 {
		t.Errorf("Expected singleflight to deduplicate concurrent reviews to 1 call, got %d", reviewer.calls)
	}
	if !reviewer.sawTimeout {
		t.Errorf("Expected default timeout deadline to be set on review context when Timeout == 0")
	}
}
