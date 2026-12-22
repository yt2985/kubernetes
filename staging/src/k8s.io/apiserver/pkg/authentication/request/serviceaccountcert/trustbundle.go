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
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"slices"
	"strings"
	"sync"
	"sync/atomic"

	certv1 "k8s.io/api/certificates/v1"
	"k8s.io/apimachinery/pkg/labels"
	sacert "k8s.io/apiserver/pkg/authentication/serviceaccount/certificate"
	"k8s.io/apiserver/pkg/server/dynamiccertificates"
	certv1informers "k8s.io/client-go/informers/certificates/v1"
	certv1listers "k8s.io/client-go/listers/certificates/v1"
	"k8s.io/client-go/tools/cache"
	certutil "k8s.io/client-go/util/cert"
	"k8s.io/klog/v2"
)

// maxAdvertisedSubjectBytes bounds the total DER-encoded Subject DN bytes
// (including the 2-byte TLS length prefix per entry) that TrustBundleCAProvider
// exposes through CurrentCABundleContent for TLS certificate_authorities
// advertisement. Keeping this well under TLS's 65,535-byte limit (leaving room
// for --client-ca-file and --requestheader-client-ca-file) prevents large or
// numerous ClusterTrustBundles from breaking all TLS handshakes.
const maxAdvertisedSubjectBytes = 32 * 1024

// TrustBundleCAProvider serves the trust anchors of a trust domain's service
// account certificates. It reads them from the ClusterTrustBundles for the
// kubernetes.io/service-account-identity signer whose workload and peer trust
// domain labels both name the trust domain, so that bundles for federated
// trust domains are ignored. It implements
// dynamiccertificates.CAContentProvider.
type TrustBundleCAProvider struct {
	name      string
	selector  labels.Selector
	lister    certv1listers.ClusterTrustBundleLister
	hasSynced cache.InformerSynced

	content atomic.Pointer[trustBundleContent]

	listenersLock sync.Mutex
	listeners     []dynamiccertificates.Listener
}

var _ dynamiccertificates.CAContentProvider = &TrustBundleCAProvider{}

type trustBundleContent struct {
	// advertisedBundle is the PEM encoding of the trust anchors whose Subject
	// DNs fit within maxAdvertisedSubjectBytes, exposed via
	// CurrentCABundleContent for TLS handshakes.
	advertisedBundle []byte
	// fullBundle is the PEM encoding of all unique trust anchors, without
	// truncation, used by ClientCAOverlapChecker.
	fullBundle []byte
	pool       *x509.CertPool
	count      int
}

// NewTrustBundleCAProvider returns a TrustBundleCAProvider for the trust
// domain that watches ClusterTrustBundles with the informer. The trust anchors
// are loaded once the informer syncs, and reloaded whenever a matching bundle
// changes.
func NewTrustBundleCAProvider(trustDomain string, informer certv1informers.ClusterTrustBundleInformer) (*TrustBundleCAProvider, error) {
	p := &TrustBundleCAProvider{
		name:      "service-account-certificate-trust-anchors::" + trustDomain,
		selector:  TrustBundleSelector(trustDomain),
		lister:    informer.Lister(),
		hasSynced: informer.Informer().HasSynced,
	}
	p.content.Store(&trustBundleContent{pool: x509.NewCertPool()})

	if _, err := informer.Informer().AddEventHandler(cache.FilteringResourceEventHandler{
		FilterFunc: p.matches,
		Handler: cache.ResourceEventHandlerFuncs{
			AddFunc:    func(any) { p.sync() },
			UpdateFunc: func(any, any) { p.sync() },
			DeleteFunc: func(any) { p.sync() },
		},
	}); err != nil {
		return nil, fmt.Errorf("failed to watch ClusterTrustBundles: %w", err)
	}
	return p, nil
}

// TrustBundleSelector returns the label selector of the ClusterTrustBundles
// that hold the trust anchors of the trust domain's service account
// certificates. Informers that only feed a TrustBundleCAProvider can use it to
// watch only those bundles.
func TrustBundleSelector(trustDomain string) labels.Selector {
	return labels.SelectorFromSet(labels.Set{
		sacert.WorkloadTrustDomainLabel: trustDomain,
		sacert.PeerTrustDomainLabel:     trustDomain,
	})
}

// Name implements dynamiccertificates.CAContentProvider.
func (p *TrustBundleCAProvider) Name() string {
	return p.name
}

// CurrentCABundleContent implements dynamiccertificates.CAContentProvider.
func (p *TrustBundleCAProvider) CurrentCABundleContent() []byte {
	return p.content.Load().advertisedBundle
}

// allCABundleContent returns the untruncated PEM encoding of all loaded trust
// anchors.
func (p *TrustBundleCAProvider) allCABundleContent() []byte {
	return p.content.Load().fullBundle
}

// AnchorCount returns the number of unique trust anchors currently loaded.
func (p *TrustBundleCAProvider) AnchorCount() int {
	return p.content.Load().count
}

// HasSynced reports whether the underlying ClusterTrustBundle informer has
// synced.
func (p *TrustBundleCAProvider) HasSynced() bool {
	return p.hasSynced()
}

// VerifyOptions implements dynamiccertificates.CAContentProvider. It returns
// false if no trust anchors are loaded.
func (p *TrustBundleCAProvider) VerifyOptions() (x509.VerifyOptions, bool) {
	content := p.content.Load()
	if content.count == 0 {
		return x509.VerifyOptions{}, false
	}
	return x509.VerifyOptions{
		Roots:     content.pool,
		KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}, true
}

// AddListener implements dynamiccertificates.CAContentProvider. Listeners are
// notified when the trust anchors change.
func (p *TrustBundleCAProvider) AddListener(listener dynamiccertificates.Listener) {
	p.listenersLock.Lock()
	defer p.listenersLock.Unlock()
	p.listeners = append(p.listeners, listener)
}

// matches reports whether obj is a ClusterTrustBundle that this provider loads,
// so that unrelated bundles don't trigger a reload.
func (p *TrustBundleCAProvider) matches(obj any) bool {
	if tombstone, ok := obj.(cache.DeletedFinalStateUnknown); ok {
		obj = tombstone.Obj
	}
	bundle, ok := obj.(*certv1.ClusterTrustBundle)
	if !ok {
		return false
	}
	return bundle.Spec.SignerName == sacert.SignerName && p.selector.Matches(labels.Set(bundle.Labels))
}

// sync reloads the trust anchors from the informer cache.
func (p *TrustBundleCAProvider) sync() {
	bundles, err := p.lister.List(p.selector)
	if err != nil {
		klog.ErrorS(err, "Failed to list ClusterTrustBundles for service account certificates", "provider", p.name)
		return
	}
	slices.SortFunc(bundles, func(a, b *certv1.ClusterTrustBundle) int { return strings.Compare(a.Name, b.Name) })

	var fullPEMBundle bytes.Buffer
	var advertisedPEMBundle bytes.Buffer
	advertisedSubjectBytes := 0
	omittedFromAdvertisement := 0
	pool := x509.NewCertPool()
	seen := map[string]bool{}
	for _, bundle := range bundles {
		if bundle.Spec.SignerName != sacert.SignerName {
			continue
		}
		certs, err := certutil.ParseCertsPEM([]byte(bundle.Spec.TrustBundle))
		if err != nil {
			klog.ErrorS(err, "Ignoring a ClusterTrustBundle with an invalid trust bundle", "clusterTrustBundle", bundle.Name)
			continue
		}
		for _, cert := range certs {
			if seen[string(cert.Raw)] {
				continue
			}
			seen[string(cert.Raw)] = true
			pool.AddCert(cert)
			block := &pem.Block{Type: certutil.CertificateBlockType, Bytes: cert.Raw}
			if err := pem.Encode(&fullPEMBundle, block); err != nil {
				klog.ErrorS(err, "Failed to encode a trust anchor", "clusterTrustBundle", bundle.Name)
				return
			}
			// Each entry in TLS certificate_authorities is a 2-byte length
			// prefix followed by the DER-encoded Subject DN.
			entryBytes := 2 + len(cert.RawSubject)
			if advertisedSubjectBytes+entryBytes <= maxAdvertisedSubjectBytes {
				if err := pem.Encode(&advertisedPEMBundle, block); err != nil {
					klog.ErrorS(err, "Failed to encode an advertised trust anchor", "clusterTrustBundle", bundle.Name)
					return
				}
				advertisedSubjectBytes += entryBytes
			} else {
				omittedFromAdvertisement++
			}
		}
	}

	newContent := &trustBundleContent{
		advertisedBundle: advertisedPEMBundle.Bytes(),
		fullBundle:       fullPEMBundle.Bytes(),
		pool:             pool,
		count:            len(seen),
	}
	prev := p.content.Load()
	if bytes.Equal(newContent.fullBundle, prev.fullBundle) && bytes.Equal(newContent.advertisedBundle, prev.advertisedBundle) {
		return
	}
	p.content.Store(newContent)
	if omittedFromAdvertisement > 0 {
		klog.InfoS("Warning: service account certificate trust anchor Subject DNs exceed TLS advertisement limit; omitting excess anchors from TLS certificate_authorities",
			"provider", p.name, "totalAnchors", newContent.count, "omittedAnchors", omittedFromAdvertisement, "limitBytes", maxAdvertisedSubjectBytes)
	}
	klog.InfoS("Loaded service account certificate trust anchors", "provider", p.name, "count", newContent.count)

	p.listenersLock.Lock()
	defer p.listenersLock.Unlock()
	for _, listener := range p.listeners {
		listener.Enqueue()
	}
}
