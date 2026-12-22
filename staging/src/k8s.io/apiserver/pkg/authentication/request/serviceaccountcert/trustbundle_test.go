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
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"math/big"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	certv1 "k8s.io/api/certificates/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/util/wait"
	sacert "k8s.io/apiserver/pkg/authentication/serviceaccount/certificate"
	"k8s.io/apiserver/pkg/server/dynamiccertificates"
	"k8s.io/client-go/informers"
	"k8s.io/client-go/kubernetes/fake"
	"k8s.io/client-go/tools/cache"
	certutil "k8s.io/client-go/util/cert"
	"k8s.io/component-base/metrics/testutil"
)

// countingListener counts how often it is notified.
type countingListener struct {
	count atomic.Int32
}

func (l *countingListener) Enqueue() { l.count.Add(1) }

func newTrustBundle(name, signerName, workloadTrustDomain, peerTrustDomain string, pemBundle []byte) *certv1.ClusterTrustBundle {
	return &certv1.ClusterTrustBundle{
		ObjectMeta: metav1.ObjectMeta{
			Name: name,
			Labels: map[string]string{
				sacert.WorkloadTrustDomainLabel: workloadTrustDomain,
				sacert.PeerTrustDomainLabel:     peerTrustDomain,
			},
		},
		Spec: certv1.ClusterTrustBundleSpec{SignerName: signerName, TrustBundle: string(pemBundle)},
	}
}

func TestTrustBundleCAProvider(t *testing.T) {
	caA := newTestCA(t, "ca-a", nil)
	caB := newTestCA(t, "ca-b", nil)
	peerCA := newTestCA(t, "peer-ca", nil)
	otherSignerCA := newTestCA(t, "other-signer-ca", nil)

	for _, tc := range []struct {
		name    string
		bundles []*certv1.ClusterTrustBundle
		want    []*testCA
	}{
		{
			name: "no bundles",
		},
		{
			name: "one bundle",
			bundles: []*certv1.ClusterTrustBundle{
				newTrustBundle("kubernetes.io:service-account-identity:a", sacert.SignerName, testTrustDomain, testTrustDomain, caA.pem()),
			},
			want: []*testCA{caA},
		},
		{
			name: "bundles are merged, sorted by name, and deduplicated",
			bundles: []*certv1.ClusterTrustBundle{
				newTrustBundle("kubernetes.io:service-account-identity:b", sacert.SignerName, testTrustDomain, testTrustDomain, append(caB.pem(), caA.pem()...)),
				newTrustBundle("kubernetes.io:service-account-identity:a", sacert.SignerName, testTrustDomain, testTrustDomain, caA.pem()),
			},
			want: []*testCA{caA, caB},
		},
		{
			name: "bundles for a peer trust domain are ignored",
			bundles: []*certv1.ClusterTrustBundle{
				newTrustBundle("kubernetes.io:service-account-identity:a", sacert.SignerName, testTrustDomain, testTrustDomain, caA.pem()),
				newTrustBundle("kubernetes.io:service-account-identity:peer", sacert.SignerName, testTrustDomain, "cluster-b.example.com", peerCA.pem()),
			},
			want: []*testCA{caA},
		},
		{
			name: "bundles for another signer are ignored",
			bundles: []*certv1.ClusterTrustBundle{
				newTrustBundle("example.com:other:a", "example.com/other", testTrustDomain, testTrustDomain, otherSignerCA.pem()),
			},
		},
		{
			name: "bundles with invalid content are ignored",
			bundles: []*certv1.ClusterTrustBundle{
				newTrustBundle("kubernetes.io:service-account-identity:a", sacert.SignerName, testTrustDomain, testTrustDomain, caA.pem()),
				newTrustBundle("kubernetes.io:service-account-identity:bad", sacert.SignerName, testTrustDomain, testTrustDomain, []byte("not PEM")),
			},
			want: []*testCA{caA},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			informer := informers.NewSharedInformerFactory(fake.NewClientset(), 0).Certificates().V1().ClusterTrustBundles()
			p, err := NewTrustBundleCAProvider(testTrustDomain, informer)
			if err != nil {
				t.Fatalf("NewTrustBundleCAProvider() unexpected error: %v", err)
			}
			listener := &countingListener{}
			p.AddListener(listener)

			for _, bundle := range tc.bundles {
				if err := informer.Informer().GetIndexer().Add(bundle); err != nil {
					t.Fatalf("failed to add a ClusterTrustBundle to the informer cache: %v", err)
				}
			}
			p.sync()

			var wantBundle []byte
			for _, ca := range tc.want {
				wantBundle = append(wantBundle, ca.pem()...)
			}
			if got := p.CurrentCABundleContent(); !bytes.Equal(got, wantBundle) {
				t.Errorf("CurrentCABundleContent() = %q, want %q", got, wantBundle)
			}

			opts, ok := p.VerifyOptions()
			if ok != (len(tc.want) > 0) {
				t.Fatalf("VerifyOptions() ok = %t, want %t", ok, len(tc.want) > 0)
			}
			// The test CAs are only valid around testNow.
			opts.CurrentTime = testNow
			for _, ca := range tc.want {
				if _, err := ca.cert.Verify(opts); err != nil {
					t.Errorf("trust anchor %q is not in the verify options: %v", ca.cert.Subject.CommonName, err)
				}
			}

			wantNotifications := int32(0)
			if len(tc.want) > 0 {
				wantNotifications = 1
			}
			if got := listener.count.Load(); got != wantNotifications {
				t.Errorf("listener notified %d times, want %d", got, wantNotifications)
			}

			// A sync without changes must not notify listeners again.
			p.sync()
			if got := listener.count.Load(); got != wantNotifications {
				t.Errorf("listener notified %d times after an unchanged sync, want %d", got, wantNotifications)
			}
		})
	}
}

func TestTrustBundleCAProviderFollowsInformer(t *testing.T) {
	ca := newTestCA(t, "ca", nil)
	client := fake.NewClientset()
	factory := informers.NewSharedInformerFactory(client, 0)
	p, err := NewTrustBundleCAProvider(testTrustDomain, factory.Certificates().V1().ClusterTrustBundles())
	if err != nil {
		t.Fatalf("NewTrustBundleCAProvider() unexpected error: %v", err)
	}
	listener := &countingListener{}
	p.AddListener(listener)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	factory.Start(ctx.Done())
	factory.WaitForCacheSync(ctx.Done())

	bundle := newTrustBundle("kubernetes.io:service-account-identity:a", sacert.SignerName, testTrustDomain, testTrustDomain, ca.pem())
	if _, err := client.CertificatesV1().ClusterTrustBundles().Create(ctx, bundle, metav1.CreateOptions{}); err != nil {
		t.Fatalf("failed to create a ClusterTrustBundle: %v", err)
	}
	if err := wait.PollUntilContextTimeout(ctx, 10*time.Millisecond, wait.ForeverTestTimeout, true, func(context.Context) (bool, error) {
		_, ok := p.VerifyOptions()
		return ok, nil
	}); err != nil {
		t.Fatalf("trust anchors were not loaded after the ClusterTrustBundle was created: %v", err)
	}

	if err := client.CertificatesV1().ClusterTrustBundles().Delete(ctx, bundle.Name, metav1.DeleteOptions{}); err != nil {
		t.Fatalf("failed to delete the ClusterTrustBundle: %v", err)
	}
	if err := wait.PollUntilContextTimeout(ctx, 10*time.Millisecond, wait.ForeverTestTimeout, true, func(context.Context) (bool, error) {
		_, ok := p.VerifyOptions()
		return !ok, nil
	}); err != nil {
		t.Fatalf("trust anchors were not removed after the ClusterTrustBundle was deleted: %v", err)
	}
	if got := listener.count.Load(); got != 2 {
		t.Errorf("listener notified %d times, want 2", got)
	}
}

func TestClientCAOverlapChecker(t *testing.T) {
	clientCA := newTestCA(t, "client-ca", nil)
	serviceAccountCA := newTestCA(t, "service-account-ca", nil)

	for _, tc := range []struct {
		name         string
		clientBundle []byte
		saBundle     []byte
		wantOverlap  int
	}{
		{name: "dedicated CAs", clientBundle: clientCA.pem(), saBundle: serviceAccountCA.pem()},
		{name: "shared CA", clientBundle: append(clientCA.pem(), serviceAccountCA.pem()...), saBundle: serviceAccountCA.pem(), wantOverlap: 1},
		{name: "no service account trust anchors", clientBundle: clientCA.pem()},
	} {
		t.Run(tc.name, func(t *testing.T) {
			clientProvider, err := dynamiccertificates.NewStaticCAContent("client-ca", tc.clientBundle)
			if err != nil {
				t.Fatalf("failed to create the client CA provider: %v", err)
			}
			saProvider := &staticProvider{name: "service-account-ca", bundle: tc.saBundle}
			c := NewClientCAOverlapChecker(clientProvider, saProvider)
			if c.overlap != tc.wantOverlap {
				t.Errorf("overlap = %d, want %d", c.overlap, tc.wantOverlap)
			}
		})
	}
}

func TestCountOverlap(t *testing.T) {
	a := newTestCA(t, "a", nil)
	b := newTestCA(t, "b", nil)
	both := append(a.pem(), b.pem()...)

	// Create an active intermediate signed by a root valid around time.Now(),
	// plus a staged not-yet-valid intermediate signed by the same root.
	now := time.Now()
	newLiveCA := func(cn string, parent *x509.Certificate, parentKey any, notBefore, notAfter time.Time) (*x509.Certificate, any, []byte) {
		t.Helper()
		key := generateKey(t)
		tmpl := &x509.Certificate{
			SerialNumber:          big.NewInt(1),
			Subject:               pkix.Name{CommonName: cn},
			NotBefore:             notBefore,
			NotAfter:              notAfter,
			KeyUsage:              x509.KeyUsageCertSign,
			BasicConstraintsValid: true,
			IsCA:                  true,
		}
		issuer, issuerKey := tmpl, any(key)
		if parent != nil {
			issuer, issuerKey = parent, parentKey
		}
		der, err := x509.CreateCertificate(rand.Reader, tmpl, issuer, key.Public(), issuerKey)
		if err != nil {
			t.Fatalf("CreateCertificate(%q): %v", cn, err)
		}
		cert, err := x509.ParseCertificate(der)
		if err != nil {
			t.Fatalf("ParseCertificate(%q): %v", cn, err)
		}
		return cert, key, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	}
	liveRoot, liveRootKey, liveRootPEM := newLiveCA("live-root", nil, nil, now.Add(-time.Hour), now.Add(48*time.Hour))
	_, _, liveInterPEM := newLiveCA("live-inter", liveRoot, liveRootKey, now.Add(-time.Hour), now.Add(24*time.Hour))
	_, _, stagedInterPEM := newLiveCA("staged-inter", liveRoot, liveRootKey, now.Add(time.Hour), now.Add(24*time.Hour))

	for _, tc := range []struct {
		name          string
		first, second []byte
		want          int
	}{
		{name: "empty", want: 0},
		{name: "no overlap", first: a.pem(), second: b.pem(), want: 0},
		{name: "one overlapping certificate", first: both, second: b.pem(), want: 1},
		{name: "all overlapping", first: both, second: both, want: 2},
		{name: "intermediate chained to client CA", first: liveRootPEM, second: liveInterPEM, want: 1},
		{name: "staged not-yet-valid intermediate chained to client CA", first: liveRootPEM, second: stagedInterPEM, want: 1},
		{name: "invalid PEM", first: []byte("not PEM"), second: b.pem(), want: 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := countOverlap(tc.first, tc.second); got != tc.want {
				t.Errorf("countOverlap() = %d, want %d", got, tc.want)
			}
		})
	}
}

func TestTrustBundleCAProviderCapsAdvertisedSubjectBytes(t *testing.T) {
	key := generateKey(t)
	var pemBundle bytes.Buffer
	var allCerts []*x509.Certificate
	for i := range 45 {
		tmpl := &x509.Certificate{
			SerialNumber: big.NewInt(int64(i + 1)),
			Subject: pkix.Name{
				CommonName:         fmt.Sprintf("ca-%d", i),
				OrganizationalUnit: []string{strings.Repeat("x", 2000)},
			},
			NotBefore:             testNow.Add(-time.Hour),
			NotAfter:              testNow.Add(time.Hour),
			IsCA:                  true,
			BasicConstraintsValid: true,
			KeyUsage:              x509.KeyUsageCertSign,
		}
		der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, key.Public(), key)
		if err != nil {
			t.Fatalf("CreateCertificate: %v", err)
		}
		cert, err := x509.ParseCertificate(der)
		if err != nil {
			t.Fatalf("ParseCertificate: %v", err)
		}
		allCerts = append(allCerts, cert)
		pemBundle.Write(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
	}

	informer := informers.NewSharedInformerFactory(fake.NewClientset(), 0).Certificates().V1().ClusterTrustBundles()
	p, err := NewTrustBundleCAProvider(testTrustDomain, informer)
	if err != nil {
		t.Fatalf("NewTrustBundleCAProvider: %v", err)
	}
	bundle := newTrustBundle("kubernetes.io:service-account-identity:big", sacert.SignerName, testTrustDomain, testTrustDomain, pemBundle.Bytes())
	if err := informer.Informer().GetIndexer().Add(bundle); err != nil {
		t.Fatalf("indexer Add: %v", err)
	}
	p.sync()

	if got := p.AnchorCount(); got != len(allCerts) {
		t.Fatalf("AnchorCount() = %d, want %d", got, len(allCerts))
	}
	advertised, err := certutil.ParseCertsPEM(p.CurrentCABundleContent())
	if err != nil {
		t.Fatalf("ParseCertsPEM(advertised): %v", err)
	}
	if len(advertised) == 0 || len(advertised) >= len(allCerts) {
		t.Fatalf("expected advertised bundle to be truncated (0 < %d < %d)", len(advertised), len(allCerts))
	}
	subjectBytes := 0
	for _, c := range advertised {
		subjectBytes += 2 + len(c.RawSubject)
	}
	if subjectBytes > maxAdvertisedSubjectBytes {
		t.Errorf("advertised subject bytes = %d, exceeds limit %d", subjectBytes, maxAdvertisedSubjectBytes)
	}

	// All 45 anchors (including the last omitted one) must still verify and be
	// checked by ClientCAOverlapChecker.
	opts, ok := p.VerifyOptions()
	if !ok {
		t.Fatal("VerifyOptions() ok = false, want true")
	}
	opts.CurrentTime = testNow
	lastCert := allCerts[len(allCerts)-1]
	if _, err := lastCert.Verify(opts); err != nil {
		t.Errorf("omitted anchor failed to verify via VerifyOptions(): %v", err)
	}
	lastPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: lastCert.Raw})
	clientProvider, err := dynamiccertificates.NewStaticCAContent("client-ca", lastPEM)
	if err != nil {
		t.Fatalf("NewStaticCAContent: %v", err)
	}
	checker := NewClientCAOverlapChecker(clientProvider, p)
	if checker.overlap != 1 {
		t.Errorf("ClientCAOverlapChecker missed overlap with truncated anchor: overlap = %d, want 1", checker.overlap)
	}
}

func TestObserveTrustAnchorsMetric(t *testing.T) {
	ca := newTestCA(t, "ca", nil)
	informer := informers.NewSharedInformerFactory(fake.NewClientset(), 0).Certificates().V1().ClusterTrustBundles()
	p, err := NewTrustBundleCAProvider(testTrustDomain, informer)
	if err != nil {
		t.Fatalf("NewTrustBundleCAProvider: %v", err)
	}
	ObserveTrustAnchors(p)
	if got, err := testutil.GetGaugeMetricValue(trustAnchorsGauge); err != nil || got != 0 {
		t.Fatalf("initial trustAnchorsGauge = %v (err=%v), want 0", got, err)
	}
	bundle := newTrustBundle("kubernetes.io:service-account-identity:a", sacert.SignerName, testTrustDomain, testTrustDomain, ca.pem())
	if err := informer.Informer().GetIndexer().Add(bundle); err != nil {
		t.Fatalf("indexer Add: %v", err)
	}
	p.sync()
	if got, err := testutil.GetGaugeMetricValue(trustAnchorsGauge); err != nil || got != 1 {
		t.Fatalf("updated trustAnchorsGauge = %v (err=%v), want 1", got, err)
	}
}

// staticProvider is a CAContentProvider that also accepts an empty bundle.
type staticProvider struct {
	name   string
	bundle []byte
}

func (p *staticProvider) Name() string                             { return p.name }
func (p *staticProvider) CurrentCABundleContent() []byte           { return p.bundle }
func (p *staticProvider) AddListener(dynamiccertificates.Listener) {}
func (p *staticProvider) VerifyOptions() (x509.VerifyOptions, bool) {
	return x509.VerifyOptions{}, false
}

func TestTrustBundleCAProviderMatches(t *testing.T) {
	factory := informers.NewSharedInformerFactory(fake.NewClientset(), 0)
	p, err := NewTrustBundleCAProvider(testTrustDomain, factory.Certificates().V1().ClusterTrustBundles())
	if err != nil {
		t.Fatalf("NewTrustBundleCAProvider() unexpected error: %v", err)
	}
	matching := newTrustBundle("kubernetes.io:service-account-identity:local", sacert.SignerName, testTrustDomain, testTrustDomain, nil)
	otherSigner := newTrustBundle("example.com:other:local", "example.com/other", testTrustDomain, testTrustDomain, nil)

	for _, tc := range []struct {
		name string
		obj  any
		want bool
	}{
		{name: "matching bundle", obj: matching, want: true},
		{name: "matching tombstone", obj: cache.DeletedFinalStateUnknown{Obj: matching}, want: true},
		{name: "different signer", obj: otherSigner, want: false},
		{name: "different signer tombstone", obj: cache.DeletedFinalStateUnknown{Obj: otherSigner}, want: false},
		{name: "federation bundle", obj: newTrustBundle("kubernetes.io:service-account-identity:peer", sacert.SignerName, testTrustDomain, "cluster-b.example.com", nil), want: false},
		{name: "other trust domain", obj: newTrustBundle("kubernetes.io:service-account-identity:other", sacert.SignerName, "cluster-b.example.com", "cluster-b.example.com", nil), want: false},
		{name: "nil tombstone object", obj: cache.DeletedFinalStateUnknown{}, want: false},
		{name: "unexpected object type", obj: "not a bundle", want: false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := p.matches(tc.obj); got != tc.want {
				t.Errorf("matches() = %v, want %v", got, tc.want)
			}
		})
	}
}
