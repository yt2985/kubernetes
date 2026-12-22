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
	"sync"
	"time"

	"k8s.io/component-base/metrics"
	"k8s.io/component-base/metrics/legacyregistry"
)

// Results of an authentication attempt, used as metric labels.
const (
	resultSuccess         = "success"
	resultUntrusted       = "untrusted"
	resultInvalidIdentity = "invalid_identity"
	resultInvalidated     = "invalidated"
	// resultOtherTrustDomain counts certificates with a SPIFFE ID in another
	// trust domain, which are left to other authenticators. Usually they mean
	// that the signer and this component use different trust domains.
	resultOtherTrustDomain = "other_trust_domain"
)

var (
	attemptsCounter = metrics.NewCounterVec(
		&metrics.CounterOpts{
			Namespace:      "apiserver",
			Subsystem:      "authentication",
			Name:           "serviceaccount_certificate_attempts_total",
			Help:           "Counter of service account certificate authentication attempts, by result and by where the certificate came from.",
			StabilityLevel: metrics.ALPHA,
		},
		[]string{"result", "source"},
	)

	durationHistogram = metrics.NewHistogramVec(
		&metrics.HistogramOpts{
			Namespace:      "apiserver",
			Subsystem:      "authentication",
			Name:           "serviceaccount_certificate_duration_seconds",
			Help:           "Latency of service account certificate authentication attempts, by result.",
			Buckets:        metrics.ExponentialBuckets(0.0001, 2, 15),
			StabilityLevel: metrics.ALPHA,
		},
		[]string{"result"},
	)

	trustAnchorsGauge = metrics.NewGauge(
		&metrics.GaugeOpts{
			Namespace:      "apiserver",
			Subsystem:      "authentication",
			Name:           "serviceaccount_certificate_trust_anchors",
			Help:           "Number of trust anchors loaded for service account certificates of the local trust domain.",
			StabilityLevel: metrics.ALPHA,
		},
	)

	clientCAOverlapGauge = metrics.NewGauge(
		&metrics.GaugeOpts{
			Namespace:      "apiserver",
			Subsystem:      "authentication",
			Name:           "serviceaccount_certificate_client_ca_overlap",
			Help:           "Number of service account certificate trust anchors that are also trusted for client certificate authentication. It must be 0.",
			StabilityLevel: metrics.ALPHA,
		},
	)
)

var registerMetricsOnce sync.Once

func registerMetrics() {
	registerMetricsOnce.Do(func() {
		legacyregistry.MustRegister(attemptsCounter)
		legacyregistry.MustRegister(durationHistogram)
		legacyregistry.MustRegister(trustAnchorsGauge)
		legacyregistry.MustRegister(clientCAOverlapGauge)
	})
}

func recordAttempt(result string, source Source, duration time.Duration) {
	attemptsCounter.WithLabelValues(result, string(source)).Inc()
	durationHistogram.WithLabelValues(result).Observe(duration.Seconds())
}

// recordOtherTrustDomain counts a certificate for another trust domain. It
// records no duration, because the certificate isn't checked.
func recordOtherTrustDomain(source Source) {
	attemptsCounter.WithLabelValues(resultOtherTrustDomain, string(source)).Inc()
}

type trustAnchorsMetricListener func()

func (f trustAnchorsMetricListener) Enqueue() {
	f()
}

// ObserveTrustAnchors registers the apiserver authentication metrics and keeps
// apiserver_authentication_serviceaccount_certificate_trust_anchors updated
// whenever provider reloads its trust anchors. Only kube-apiserver should call
// this; other consumers of TrustBundleCAProvider (such as kubelet) should not
// export apiserver_authentication_* metrics.
func ObserveTrustAnchors(provider *TrustBundleCAProvider) {
	registerMetrics()
	update := func() {
		trustAnchorsGauge.Set(float64(provider.AnchorCount()))
	}
	update()
	provider.AddListener(trustAnchorsMetricListener(update))
}
