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

package serviceaccountsigner

import (
	"sync"
	"time"

	"k8s.io/component-base/metrics"
	"k8s.io/component-base/metrics/legacyregistry"
	"k8s.io/kubernetes/pkg/controller/certificates/podcertssigner"
)

const signerMetricsSubsystem = "serviceaccount_certificate_signer"

var (
	requestsTotal = metrics.NewCounterVec(
		&metrics.CounterOpts{
			Subsystem:      signerMetricsSubsystem,
			Name:           "requests_total",
			Help:           "Total number of PodCertificateRequests handled by the kubernetes.io/service-account-identity signer, by result.",
			StabilityLevel: metrics.ALPHA,
		},
		[]string{"result"},
	)

	issuanceDuration = metrics.NewHistogram(
		&metrics.HistogramOpts{
			Subsystem:      signerMetricsSubsystem,
			Name:           "issuance_duration_seconds",
			Help:           "Latency in seconds of issuing a service account certificate for a PodCertificateRequest.",
			Buckets:        metrics.ExponentialBuckets(0.001, 2, 15),
			StabilityLevel: metrics.ALPHA,
		},
	)

	caExpirationTimestamp = metrics.NewGauge(
		&metrics.GaugeOpts{
			Subsystem:      signerMetricsSubsystem,
			Name:           "ca_expiration_timestamp_seconds",
			Help:           "Unix timestamp in seconds when the active signing CA certificate of the kubernetes.io/service-account-identity signer expires.",
			StabilityLevel: metrics.ALPHA,
		},
	)
)

var registerMetricsOnce sync.Once

func registerMetrics() {
	registerMetricsOnce.Do(func() {
		legacyregistry.MustRegister(requestsTotal)
		legacyregistry.MustRegister(issuanceDuration)
		legacyregistry.MustRegister(caExpirationTimestamp)
	})
}

// Metrics registers the service account certificate signer metrics and returns
// the callbacks for PodCertsSignerController.
func Metrics() podcertssigner.SignerMetrics {
	registerMetrics()
	return podcertssigner.SignerMetrics{
		RecordRequest: func(result string, duration time.Duration) {
			requestsTotal.WithLabelValues(result).Inc()
			if result == podcertssigner.ResultIssued {
				issuanceDuration.Observe(duration.Seconds())
			}
		},
		RecordCAExpiration: func(notAfter time.Time) {
			caExpirationTimestamp.Set(float64(notAfter.Unix()))
		},
	}
}
