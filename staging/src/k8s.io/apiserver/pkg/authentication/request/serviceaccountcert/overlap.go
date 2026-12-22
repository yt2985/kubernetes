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
	"crypto/x509"
	"sync"
	"time"

	"k8s.io/apiserver/pkg/server/dynamiccertificates"
	certutil "k8s.io/client-go/util/cert"
	"k8s.io/klog/v2"
)

// ClientCAOverlapChecker warns when a trust anchor of service account
// certificates is also trusted for client certificate authentication, for
// example through --client-ca-file. Operators must use a dedicated CA for
// service account certificates. The authenticators never share trust, but an
// overlapping CA means that a signer bug could affect both kinds of
// certificates.
type ClientCAOverlapChecker struct {
	clientCA         dynamiccertificates.CAContentProvider
	serviceAccountCA dynamiccertificates.CAContentProvider

	lock    sync.Mutex
	overlap int
}

// NewClientCAOverlapChecker returns a ClientCAOverlapChecker that checks the
// two providers now, and again whenever either of them changes.
func NewClientCAOverlapChecker(clientCA, serviceAccountCA dynamiccertificates.CAContentProvider) *ClientCAOverlapChecker {
	registerMetrics()
	c := &ClientCAOverlapChecker{clientCA: clientCA, serviceAccountCA: serviceAccountCA}
	clientCA.AddListener(c)
	serviceAccountCA.AddListener(c)
	c.Enqueue()
	return c
}

// Enqueue implements dynamiccertificates.Listener. It checks the providers
// again.
func (c *ClientCAOverlapChecker) Enqueue() {
	saBundle := c.serviceAccountCA.CurrentCABundleContent()
	if provider, ok := c.serviceAccountCA.(*TrustBundleCAProvider); ok {
		saBundle = provider.allCABundleContent()
	}
	overlap := countOverlap(c.clientCA.CurrentCABundleContent(), saBundle)

	c.lock.Lock()
	defer c.lock.Unlock()
	clientCAOverlapGauge.Set(float64(overlap))
	if overlap > 0 && overlap != c.overlap {
		klog.InfoS("Warning: service account certificate trust anchors are also trusted for client certificate authentication; use a dedicated CA for service account certificates",
			"overlappingCertificates", overlap, "clientCA", c.clientCA.Name(), "serviceAccountCA", c.serviceAccountCA.Name())
	}
	c.overlap = overlap
}

// countOverlap returns how many certificates of the second bundle (service
// account trust anchors) also appear in, or chain to, the first bundle (client
// certificate CAs). Bundles that can't be parsed count as empty.
func countOverlap(first, second []byte) int {
	if len(first) == 0 || len(second) == 0 {
		return 0
	}
	firstCerts, err := certutil.ParseCertsPEM(first)
	if err != nil {
		return 0
	}
	secondCerts, err := certutil.ParseCertsPEM(second)
	if err != nil {
		return 0
	}
	inFirst := make(map[string]bool, len(firstCerts))
	firstPool := x509.NewCertPool()
	for _, cert := range firstCerts {
		inFirst[string(cert.Raw)] = true
		firstPool.AddCert(cert)
	}
	secondPool := x509.NewCertPool()
	for _, cert := range secondCerts {
		secondPool.AddCert(cert)
	}
	now := time.Now()
	overlap := 0
	for _, cert := range secondCerts {
		if inFirst[string(cert.Raw)] || chainsToPool(cert, firstPool, secondPool, now) {
			overlap++
		}
	}
	return overlap
}

// chainsToPool reports whether cert verifies against roots (using intermediates
// from the same bundle in case of a multi-tier hierarchy).
func chainsToPool(cert *x509.Certificate, roots, intermediates *x509.CertPool, now time.Time) bool {
	opts := x509.VerifyOptions{
		Roots:         roots,
		Intermediates: intermediates,
		KeyUsages:     []x509.ExtKeyUsage{x509.ExtKeyUsageAny},
		CurrentTime:   now,
	}
	if _, err := cert.Verify(opts); err == nil {
		return true
	}
	// Also check at the certificate's NotBefore so staged not-yet-valid
	// intermediate CAs are caught before they become active.
	if cert.NotBefore.After(now) {
		opts.CurrentTime = cert.NotBefore
		if _, err := cert.Verify(opts); err == nil {
			return true
		}
	}
	return false
}
