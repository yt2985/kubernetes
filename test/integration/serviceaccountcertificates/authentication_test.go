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

package serviceaccountcertificates

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"fmt"
	"math/big"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"

	authenticationv1 "k8s.io/api/authentication/v1"
	certsv1 "k8s.io/api/certificates/v1"
	corev1 "k8s.io/api/core/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/labels"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/apimachinery/pkg/util/wait"
	sacert "k8s.io/apiserver/pkg/authentication/serviceaccount/certificate"
	"k8s.io/apiserver/pkg/server/dynamiccertificates"
	"k8s.io/client-go/informers"
	clientset "k8s.io/client-go/kubernetes"
	restclient "k8s.io/client-go/rest"
	"k8s.io/client-go/transport"
	certutil "k8s.io/client-go/util/cert"
	"k8s.io/client-go/util/keyutil"
	"k8s.io/ktesting"
	kubeapiservertesting "k8s.io/kubernetes/cmd/kube-apiserver/app/testing"
	ctbpublisher "k8s.io/kubernetes/pkg/controller/certificates/clustertrustbundlepublisher"
	"k8s.io/kubernetes/pkg/controller/certificates/podcertssigner"
	"k8s.io/kubernetes/pkg/controller/certificates/serviceaccountsigner"
	"k8s.io/kubernetes/test/integration/framework"
	"k8s.io/utils/clock"
	"k8s.io/utils/ptr"
)

const (
	trustDomain      = "cluster-a.example.com"
	otherTrustDomain = "cluster-b.example.com"
	namespace        = "default"

	clientCAOverlapMetric = "apiserver_authentication_serviceaccount_certificate_client_ca_overlap"
	trustAnchorsMetric    = "apiserver_authentication_serviceaccount_certificate_trust_anchors"
)

func TestMain(m *testing.M) {
	framework.EtcdMain(m.Run)
}

// TestServiceAccountCertificateAuthentication issues a certificate with the
// kubernetes.io/service-account-identity signer, and checks how kube-apiserver
// authenticates it and other client certificates.
func TestServiceAccountCertificateAuthentication(t *testing.T) {
	tCtx := ktesting.Init(t)

	// The test holds the client CA's key, so that it can issue client
	// certificates.
	clientCA := newTestCA(t, "client-ca")
	clientCAFile := writeTempFile(t, "client-ca.crt", encodeCertificate(clientCA.cert.Raw))
	server := kubeapiservertesting.StartTestServerOrDie(t, kubeapiservertesting.NewDefaultTestServerOptions(), []string{
		"--authorization-mode=Node,RBAC",
		"--client-ca-file=" + clientCAFile,
		"--feature-gates=ServiceAccountCertificateAuthentication=true",
		"--service-account-spiffe-trust-domain=" + trustDomain,
	}, framework.SharedEtcd())
	defer server.TearDownFn()
	adminClient := clientset.NewForConfigOrDie(server.ClientConfig)

	ca := newTestCA(t, "service-account-certificates-ca")
	stopSigner := startSigner(tCtx, t, server.ClientConfig, ca)
	defer stopSigner()

	node := createNode(tCtx, t, adminClient)
	sa := createServiceAccount(tCtx, t, adminClient)
	pod := createPod(tCtx, t, adminClient, "checkout", sa, node)

	t.Run("the signer publishes its trust anchors", func(t *testing.T) {
		selector := labels.SelectorFromSet(serviceaccountsigner.TrustBundleLabels(trustDomain)).String()
		var bundles *certsv1.ClusterTrustBundleList
		if err := wait.PollUntilContextTimeout(tCtx, 100*time.Millisecond, wait.ForeverTestTimeout, true, func(ctx context.Context) (bool, error) {
			var err error
			bundles, err = adminClient.CertificatesV1().ClusterTrustBundles().List(ctx, metav1.ListOptions{LabelSelector: selector})
			return err == nil && len(bundles.Items) != 0, err
		}); err != nil {
			t.Fatalf("The signer never published its ClusterTrustBundle: %v", err)
		}
		if len(bundles.Items) != 1 {
			t.Fatalf("Expected one ClusterTrustBundle with labels %s, got %d", selector, len(bundles.Items))
		}
		bundle := bundles.Items[0]
		if bundle.Spec.SignerName != sacert.SignerName {
			t.Errorf("Expected signer name %q, got %q", sacert.SignerName, bundle.Spec.SignerName)
		}
		certs, err := certutil.ParseCertsPEM([]byte(bundle.Spec.TrustBundle))
		if err != nil {
			t.Fatalf("Failed to parse the trust bundle: %v", err)
		}
		if len(certs) != 1 || !bytes.Equal(certs[0].Raw, ca.cert.Raw) {
			t.Errorf("Expected the trust bundle to contain only the signer's CA certificate, got %d certificates", len(certs))
		}
	})

	t.Run("the signer denies unknown annotations", func(t *testing.T) {
		request := newPodCertificateRequest(t, "checkout-annotated", pod, sa, node, generateKey(t))
		request.Spec.UnverifiedUserAnnotations = map[string]string{"example.com/unknown": "value"}
		createAsNode(tCtx, t, server.ClientConfig, request)
		_, denied := waitForCondition(tCtx, t, adminClient, request.Name, certsv1.PodCertificateRequestConditionTypeDenied)
		if denied.Reason != certsv1.PodCertificateRequestConditionInvalidUserConfig {
			t.Errorf("Expected reason %q, got %q", certsv1.PodCertificateRequestConditionInvalidUserConfig, denied.Reason)
		}
	})

	key := generateKey(t)
	request := newPodCertificateRequest(t, "checkout", pod, sa, node, key)
	createAsNode(tCtx, t, server.ClientConfig, request)
	issued, _ := waitForCondition(tCtx, t, adminClient, request.Name, certsv1.PodCertificateRequestConditionTypeIssued)
	chainPEM := []byte(issued.Status.CertificateChain)
	saClient := clientWithCertificate(t, server.ClientConfig, chainPEM, encodeKey(t, key))

	t.Run("the certificate authenticates as the service account", func(t *testing.T) {
		// kube-apiserver trusts the certificate once it loads the
		// ClusterTrustBundle that the signer publishes.
		var got authenticationv1.UserInfo
		if err := wait.PollUntilContextTimeout(tCtx, 100*time.Millisecond, wait.ForeverTestTimeout, true, func(ctx context.Context) (bool, error) {
			userInfo, err := whoAmI(ctx, saClient)
			if err != nil {
				t.Logf("Service account certificate is not authenticated yet: %v", err)
				return false, nil
			}
			got = userInfo
			return true, nil
		}); err != nil {
			t.Fatalf("Service account certificate was never authenticated: %v", err)
		}

		chain, err := certutil.ParseCertsPEM(chainPEM)
		if err != nil {
			t.Fatalf("Failed to parse the issued certificate chain: %v", err)
		}
		fingerprint := sha256.Sum256(chain[0].Raw)
		want := authenticationv1.UserInfo{
			Username: "system:serviceaccount:" + namespace + ":" + sa.Name,
			UID:      string(sa.UID),
			Groups:   []string{"system:serviceaccounts", "system:serviceaccounts:" + namespace, "system:authenticated"},
			Extra: map[string]authenticationv1.ExtraValue{
				"authentication.kubernetes.io/credential-id": {"X509SHA256=" + hex.EncodeToString(fingerprint[:])},
				"authentication.kubernetes.io/node-name":     {node.Name},
				"authentication.kubernetes.io/node-uid":      {string(node.UID)},
				"authentication.kubernetes.io/pod-name":      {pod.Name},
				"authentication.kubernetes.io/pod-uid":       {string(pod.UID)},
			},
		}
		if diff := cmp.Diff(want, got); diff != "" {
			t.Errorf("Unexpected user info (-want +got):\n%s", diff)
		}
	})

	t.Run("client-go loads the certificate from podCertificate files", func(t *testing.T) {
		// A podCertificate projected volume writes the private key, followed
		// by the certificate chain, to a single credential bundle file, or the
		// key and the chain to separate files. rest.InClusterConfig sets
		// CertFile and KeyFile to the bundle, or to the separate files.
		keyPEM := encodeKey(t, key)
		bundleFile := writeTempFile(t, "credentials.pem", append(keyPEM, chainPEM...))
		for _, tc := range []struct {
			name, certFile, keyFile string
		}{
			{name: "credential bundle", certFile: bundleFile, keyFile: bundleFile},
			{name: "separate files", certFile: writeTempFile(t, "chain.pem", chainPEM), keyFile: writeTempFile(t, "key.pem", keyPEM)},
		} {
			t.Run(tc.name, func(t *testing.T) {
				fileConfig := restclient.AnonymousClientConfig(server.ClientConfig)
				fileConfig.CertFile = tc.certFile
				fileConfig.KeyFile = tc.keyFile
				client, err := clientset.NewForConfig(fileConfig)
				if err != nil {
					t.Fatalf("Failed to create the client: %v", err)
				}
				userInfo, err := whoAmI(tCtx, client)
				if err != nil {
					t.Fatalf("Failed to authenticate with the certificate files: %v", err)
				}
				if want := "system:serviceaccount:" + namespace + ":" + sa.Name; userInfo.Username != want {
					t.Errorf("Expected user %q, got %q", want, userInfo.Username)
				}
			})
		}
	})

	t.Run("client-go reloads rotated podCertificate files", func(t *testing.T) {
		origRefresh := transport.CertCallbackRefreshDuration
		transport.CertCallbackRefreshDuration = time.Second
		defer func() { transport.CertCallbackRefreshDuration = origRefresh }()

		for _, layout := range []string{"credential bundle", "separate files"} {
			t.Run(layout, func(t *testing.T) {
				chain1, key1 := ca.issue(t, serviceAccountTemplate(t, trustDomain, podIdentity(sa, pod, node)))
				chain2, key2 := ca.issue(t, serviceAccountTemplate(t, trustDomain, podIdentity(sa, pod, node)))
				wantID1 := credentialID(t, chain1)
				wantID2 := credentialID(t, chain2)
				if wantID1 == wantID2 {
					t.Fatalf("Expected distinct credential IDs for rotated certificates, got %q", wantID1)
				}

				var certFile, keyFile string
				if layout == "credential bundle" {
					bundleFile := writeTempFile(t, "credentials.pem", slices.Concat(key1, chain1))
					certFile, keyFile = bundleFile, bundleFile
				} else {
					certFile = writeTempFile(t, "chain.pem", chain1)
					keyFile = writeTempFile(t, "key.pem", key1)
				}

				fileConfig := restclient.AnonymousClientConfig(server.ClientConfig)
				fileConfig.CertFile = certFile
				fileConfig.KeyFile = keyFile
				client, err := clientset.NewForConfig(fileConfig)
				if err != nil {
					t.Fatalf("Failed to create the client: %v", err)
				}

				userInfo, err := whoAmI(tCtx, client)
				if err != nil {
					t.Fatalf("Failed to authenticate before rotation: %v", err)
				}
				if diff := cmp.Diff(authenticationv1.ExtraValue{wantID1}, userInfo.Extra["authentication.kubernetes.io/credential-id"]); diff != "" {
					t.Fatalf("Unexpected credential ID before rotation (-want +got):\n%s", diff)
				}

				if layout == "credential bundle" {
					replaceFile(t, certFile, slices.Concat(key2, chain2))
				} else {
					replaceFile(t, certFile, chain2)
					replaceFile(t, keyFile, key2)
				}

				if err := wait.PollUntilContextTimeout(tCtx, 200*time.Millisecond, wait.ForeverTestTimeout, false, func(ctx context.Context) (bool, error) {
					userInfo, err := whoAmI(ctx, client)
					if err != nil {
						t.Logf("Request failed while waiting for client-go to rotate certificate: %v", err)
						return false, nil
					}
					return slices.Equal(userInfo.Extra["authentication.kubernetes.io/credential-id"], authenticationv1.ExtraValue{wantID2}), nil
				}); err != nil {
					t.Fatalf("client-go never switched to the rotated certificate (%s): %v", wantID2, err)
				}
			})
		}
	})

	t.Run("RBAC rules for the service account apply", func(t *testing.T) {
		if _, err := saClient.CoreV1().ConfigMaps(namespace).List(tCtx, metav1.ListOptions{}); !apierrors.IsForbidden(err) {
			t.Fatalf("Expected listing ConfigMaps to be forbidden before the role binding exists, got: %v", err)
		}
		bindServiceAccount(tCtx, t, adminClient, sa)
		if err := wait.PollUntilContextTimeout(tCtx, 100*time.Millisecond, wait.ForeverTestTimeout, true, func(ctx context.Context) (bool, error) {
			_, err := saClient.CoreV1().ConfigMaps(namespace).List(ctx, metav1.ListOptions{})
			return err == nil, nil
		}); err != nil {
			t.Fatalf("Service account was never allowed to list ConfigMaps: %v", err)
		}
	})

	t.Run("the trust anchors are advertised in the TLS handshake", func(t *testing.T) {
		acceptableCAs := acceptableClientCAs(t, server.ClientConfig)
		for _, want := range []*testCA{clientCA, ca} {
			if !containsSubject(acceptableCAs, want.cert.RawSubject) {
				t.Errorf("kube-apiserver doesn't advertise %q as an acceptable client certificate CA", want.cert.Subject)
			}
		}
	})

	t.Run("only service account certificates authenticate as service accounts", func(t *testing.T) {
		identity := podIdentity(sa, pod, node)
		otherCA := newTestCA(t, "other-ca")
		for _, tc := range []struct {
			name     string
			issuer   *testCA
			template *x509.Certificate
			// wantUser is the user that the certificate authenticates as. If
			// it is empty, the certificate must be rejected.
			wantUser string
		}{
			{
				name:     "service account certificate",
				issuer:   ca,
				template: serviceAccountTemplate(t, trustDomain, identity),
				wantUser: "system:serviceaccount:" + namespace + ":" + sa.Name,
			},
			{
				name:     "service account certificate from an untrusted CA",
				issuer:   otherCA,
				template: serviceAccountTemplate(t, trustDomain, identity),
			},
			{
				name:     "service account certificate for another trust domain",
				issuer:   ca,
				template: serviceAccountTemplate(t, otherTrustDomain, identity),
			},
			{
				name:     "service account certificate from the client CA",
				issuer:   clientCA,
				template: serviceAccountTemplate(t, trustDomain, identity),
			},
			{
				name:     "client certificate from the client CA",
				issuer:   clientCA,
				template: &x509.Certificate{Subject: pkix.Name{CommonName: "alice"}},
				wantUser: "alice",
			},
			{
				name:     "client certificate from the service account CA",
				issuer:   ca,
				template: &x509.Certificate{Subject: pkix.Name{CommonName: "alice"}},
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				chainPEM, keyPEM := tc.issuer.issue(t, tc.template)
				userInfo, err := whoAmI(tCtx, clientWithCertificate(t, server.ClientConfig, chainPEM, keyPEM))
				if len(tc.wantUser) == 0 {
					if !apierrors.IsUnauthorized(err) {
						t.Errorf("Expected the certificate to be rejected as unauthorized, got user %q and error: %v", userInfo.Username, err)
					}
					return
				}
				if err != nil {
					t.Fatalf("Expected the certificate to be authenticated, got: %v", err)
				}
				if userInfo.Username != tc.wantUser {
					t.Errorf("Expected user %q, got %q", tc.wantUser, userInfo.Username)
				}
			})
		}
	})

	t.Run("deleting the pod revokes the certificate", func(t *testing.T) {
		if err := adminClient.CoreV1().Pods(namespace).Delete(tCtx, pod.Name, metav1.DeleteOptions{GracePeriodSeconds: ptr.To[int64](0)}); err != nil {
			t.Fatalf("Failed to delete the pod: %v", err)
		}
		waitForUnauthorized(tCtx, t, saClient)
	})

	t.Run("recreating the service account revokes its certificates", func(t *testing.T) {
		otherPod := createPod(tCtx, t, adminClient, "checkout-2", sa, node)
		chainPEM, keyPEM := ca.issue(t, serviceAccountTemplate(t, trustDomain, podIdentity(sa, otherPod, node)))
		client := clientWithCertificate(t, server.ClientConfig, chainPEM, keyPEM)
		if _, err := whoAmI(tCtx, client); err != nil {
			t.Fatalf("Expected the certificate to be authenticated before the service account is recreated, got: %v", err)
		}
		if err := adminClient.CoreV1().ServiceAccounts(namespace).Delete(tCtx, sa.Name, metav1.DeleteOptions{}); err != nil {
			t.Fatalf("Failed to delete the service account: %v", err)
		}
		createServiceAccount(tCtx, t, adminClient)
		waitForUnauthorized(tCtx, t, client)
	})

	t.Run("rotates trust anchors across ClusterTrustBundle updates", func(t *testing.T) {
		// Stop the signer so its publisher doesn't delete the ClusterTrustBundles
		// created below to simulate CA rotation.
		stopSigner()

		rotSA, err := adminClient.CoreV1().ServiceAccounts(namespace).Create(tCtx, &corev1.ServiceAccount{ObjectMeta: metav1.ObjectMeta{Name: "checkout-rotation"}}, metav1.CreateOptions{})
		if err != nil {
			t.Fatalf("Failed to create the rotation service account: %v", err)
		}
		rotPod := createPod(tCtx, t, adminClient, "checkout-rotation", rotSA, node)

		ca2 := newTestCA(t, "service-account-certificates-ca-2")
		chain1, key1 := ca.issue(t, serviceAccountTemplate(t, trustDomain, podIdentity(rotSA, rotPod, node)))
		chain2, key2 := ca2.issue(t, serviceAccountTemplate(t, trustDomain, podIdentity(rotSA, rotPod, node)))
		client1 := clientWithCertificate(t, server.ClientConfig, chain1, key1)
		client2 := clientWithCertificate(t, server.ClientConfig, chain2, key2)

		selector := labels.SelectorFromSet(serviceaccountsigner.TrustBundleLabels(trustDomain)).String()
		initialBundles, err := adminClient.CertificatesV1().ClusterTrustBundles().List(tCtx, metav1.ListOptions{LabelSelector: selector})
		if err != nil {
			t.Fatalf("Failed to list initial ClusterTrustBundles: %v", err)
		}

		// Step 1: only CA1 is trusted and advertised.
		waitForTrustAnchors(tCtx, t, adminClient, server.ClientConfig, []*testCA{ca}, []*testCA{ca2})
		if _, err := whoAmI(tCtx, client1); err != nil {
			t.Fatalf("Expected CA1 certificate to authenticate before rotation: %v", err)
		}
		if _, err := whoAmI(tCtx, client2); !apierrors.IsUnauthorized(err) {
			t.Fatalf("Expected CA2 certificate to be rejected before staging, got: %v", err)
		}

		// Step 2: stage CA2 alongside CA1 (create-before-delete, matching the publisher).
		bothBundle := &certsv1.ClusterTrustBundle{
			ObjectMeta: metav1.ObjectMeta{
				Name:   "kubernetes.io:service-account-identity:rotation-both",
				Labels: serviceaccountsigner.TrustBundleLabels(trustDomain),
			},
			Spec: certsv1.ClusterTrustBundleSpec{
				SignerName:  sacert.SignerName,
				TrustBundle: string(slices.Concat(encodeCertificate(ca.cert.Raw), encodeCertificate(ca2.cert.Raw))),
			},
		}
		if _, err := adminClient.CertificatesV1().ClusterTrustBundles().Create(tCtx, bothBundle, metav1.CreateOptions{}); err != nil {
			t.Fatalf("Failed to create staged ClusterTrustBundle: %v", err)
		}
		for _, old := range initialBundles.Items {
			if err := adminClient.CertificatesV1().ClusterTrustBundles().Delete(tCtx, old.Name, metav1.DeleteOptions{}); err != nil {
				t.Fatalf("Failed to delete initial ClusterTrustBundle %s: %v", old.Name, err)
			}
		}
		waitForTrustAnchors(tCtx, t, adminClient, server.ClientConfig, []*testCA{ca, ca2}, nil)
		if _, err := whoAmI(tCtx, client1); err != nil {
			t.Fatalf("Expected existing CA1 client to keep authenticating while CA2 is staged: %v", err)
		}
		if _, err := whoAmI(tCtx, client2); err != nil {
			t.Fatalf("Expected CA2 certificate to authenticate once staged: %v", err)
		}

		// Step 3: remove CA1 so only CA2 remains trusted and advertised.
		ca2Bundle := &certsv1.ClusterTrustBundle{
			ObjectMeta: metav1.ObjectMeta{
				Name:   "kubernetes.io:service-account-identity:rotation-ca2",
				Labels: serviceaccountsigner.TrustBundleLabels(trustDomain),
			},
			Spec: certsv1.ClusterTrustBundleSpec{
				SignerName:  sacert.SignerName,
				TrustBundle: string(encodeCertificate(ca2.cert.Raw)),
			},
		}
		if _, err := adminClient.CertificatesV1().ClusterTrustBundles().Create(tCtx, ca2Bundle, metav1.CreateOptions{}); err != nil {
			t.Fatalf("Failed to create CA2-only ClusterTrustBundle: %v", err)
		}
		if err := adminClient.CertificatesV1().ClusterTrustBundles().Delete(tCtx, bothBundle.Name, metav1.DeleteOptions{}); err != nil {
			t.Fatalf("Failed to delete staged ClusterTrustBundle: %v", err)
		}
		waitForTrustAnchors(tCtx, t, adminClient, server.ClientConfig, []*testCA{ca2}, []*testCA{ca})
		if _, err := whoAmI(tCtx, client2); err != nil {
			t.Fatalf("Expected CA2 certificate to keep authenticating after CA1 removal: %v", err)
		}
		// Even the already-open CA1 client must be rejected on its next request.
		waitForUnauthorized(tCtx, t, client1)
	})
}

// TestServiceAccountCertificateAuthenticationDisabled checks that kube-apiserver
// neither trusts nor advertises the service account trust anchors when the
// ServiceAccountCertificateAuthentication feature gate is disabled.
func TestServiceAccountCertificateAuthenticationDisabled(t *testing.T) {
	tCtx := ktesting.Init(t)

	server := kubeapiservertesting.StartTestServerOrDie(t, kubeapiservertesting.NewDefaultTestServerOptions(), []string{
		"--feature-gates=ServiceAccountCertificateAuthentication=false",
		"--service-account-spiffe-trust-domain=" + trustDomain,
	}, framework.SharedEtcd())
	defer server.TearDownFn()
	adminClient := clientset.NewForConfigOrDie(server.ClientConfig)

	ca := newTestCA(t, "service-account-certificates-ca")
	createTrustBundle(tCtx, t, adminClient, ca)
	node := createNode(tCtx, t, adminClient)
	sa := createServiceAccount(tCtx, t, adminClient)
	pod := createPod(tCtx, t, adminClient, "checkout", sa, node)

	chainPEM, keyPEM := ca.issue(t, serviceAccountTemplate(t, trustDomain, podIdentity(sa, pod, node)))
	if _, err := whoAmI(tCtx, clientWithCertificate(t, server.ClientConfig, chainPEM, keyPEM)); !apierrors.IsUnauthorized(err) {
		t.Errorf("Expected the certificate to be rejected as unauthorized, got: %v", err)
	}
	if containsSubject(acceptableClientCAs(t, server.ClientConfig), ca.cert.RawSubject) {
		t.Errorf("kube-apiserver advertises %q as an acceptable client certificate CA, but the feature gate is disabled", ca.cert.Subject)
	}
}

// TestServiceAccountCertificateClientCAOverlap checks that kube-apiserver
// reports a service account trust anchor that --client-ca-file also contains.
func TestServiceAccountCertificateClientCAOverlap(t *testing.T) {
	tCtx := ktesting.Init(t)

	ca := newTestCA(t, "service-account-certificates-ca")
	clientCAFile := writeTempFile(t, "client-ca.crt", encodeCertificate(ca.cert.Raw))
	server := kubeapiservertesting.StartTestServerOrDie(t, kubeapiservertesting.NewDefaultTestServerOptions(), []string{
		"--client-ca-file=" + clientCAFile,
		"--feature-gates=ServiceAccountCertificateAuthentication=true",
		"--service-account-spiffe-trust-domain=" + trustDomain,
	}, framework.SharedEtcd())
	defer server.TearDownFn()
	adminClient := clientset.NewForConfigOrDie(server.ClientConfig)

	createTrustBundle(tCtx, t, adminClient, ca)
	if err := wait.PollUntilContextTimeout(tCtx, 100*time.Millisecond, wait.ForeverTestTimeout, true, func(ctx context.Context) (bool, error) {
		value, found, err := metricValue(ctx, adminClient, clientCAOverlapMetric)
		return found && value == 1, err
	}); err != nil {
		t.Fatalf("kube-apiserver never reported the overlapping trust anchor in %s: %v", clientCAOverlapMetric, err)
	}
}

// testCA is a certificate authority for tests.
type testCA struct {
	cert *x509.Certificate
	key  *ecdsa.PrivateKey
}

func newTestCA(t *testing.T, commonName string) *testCA {
	t.Helper()
	key := generateKey(t)
	now := time.Now()
	template := &x509.Certificate{
		SerialNumber:          randomSerialNumber(t),
		Subject:               pkix.Name{CommonName: commonName},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, key.Public(), key)
	if err != nil {
		t.Fatalf("Failed to create the CA certificate: %v", err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("Failed to parse the CA certificate: %v", err)
	}
	return &testCA{cert: cert, key: key}
}

// issue issues a client certificate from the template for a new key. It
// returns the PEM-encoded chain and key.
func (ca *testCA) issue(t *testing.T, template *x509.Certificate) (chainPEM, keyPEM []byte) {
	t.Helper()
	key := generateKey(t)
	now := time.Now()
	template.SerialNumber = randomSerialNumber(t)
	template.NotBefore = now.Add(-time.Minute)
	template.NotAfter = now.Add(time.Hour)
	template.KeyUsage = x509.KeyUsageDigitalSignature
	template.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}
	der, err := x509.CreateCertificate(rand.Reader, template, ca.cert, key.Public(), ca.key)
	if err != nil {
		t.Fatalf("Failed to issue the certificate: %v", err)
	}
	chainPEM = append(encodeCertificate(der), encodeCertificate(ca.cert.Raw)...)
	return chainPEM, encodeKey(t, key)
}

// serviceAccountTemplate returns a template for a service account certificate
// in the trust domain, with the same SPIFFE ID and PodIdentity extension that
// the signer issues.
func serviceAccountTemplate(t *testing.T, trustDomain string, identity *sacert.PodIdentity) *x509.Certificate {
	t.Helper()
	spiffeID, err := sacert.SPIFFEID{
		TrustDomain:        trustDomain,
		Namespace:          identity.Namespace,
		ServiceAccountName: identity.ServiceAccountName,
	}.URL()
	if err != nil {
		t.Fatalf("Failed to build the SPIFFE ID: %v", err)
	}
	extension, err := identity.Extension()
	if err != nil {
		t.Fatalf("Failed to build the PodIdentity extension: %v", err)
	}
	return &x509.Certificate{
		URIs:            []*url.URL{spiffeID},
		ExtraExtensions: []pkix.Extension{extension},
	}
}

func podIdentity(sa *corev1.ServiceAccount, pod *corev1.Pod, node *corev1.Node) *sacert.PodIdentity {
	return &sacert.PodIdentity{
		Namespace:          namespace,
		ServiceAccountName: sa.Name,
		ServiceAccountUID:  sa.UID,
		PodName:            pod.Name,
		PodUID:             pod.UID,
		NodeName:           node.Name,
		NodeUID:            node.UID,
	}
}

// startSigner runs the kubernetes.io/service-account-identity signer and its
// ClusterTrustBundle publisher with the CA, as kube-controller-manager does. It
// returns a function that stops them.
func startSigner(tCtx ktesting.TContext, t *testing.T, config *restclient.Config, ca *testCA) (stop func()) {
	t.Helper()
	certFile := writeTempFile(t, "ca.crt", encodeCertificate(ca.cert.Raw))
	keyFile := writeTempFile(t, "ca.key", encodeKey(t, ca.key))

	client := clientset.NewForConfigOrDie(restclient.AddUserAgent(config, "serviceaccount-certificate-signer-controller"))
	informerFactory := informers.NewSharedInformerFactory(client, 0)
	mapper, err := serviceaccountsigner.NewTemplateMapper(trustDomain, client.CoreV1(), informerFactory.Core().V1().ServiceAccounts(), clock.RealClock{})
	if err != nil {
		t.Fatalf("Failed to create the template mapper: %v", err)
	}
	signer, err := podcertssigner.NewPodCertificatesSigner(tCtx, sacert.SignerName, certFile, keyFile, mapper, client, informerFactory.Core().V1().Pods())
	if err != nil {
		t.Fatalf("Failed to create the signer: %v", err)
	}
	trustBundle, err := dynamiccertificates.NewDynamicCAContentFromFile("service-account-certificate-trust-bundle", certFile)
	if err != nil {
		t.Fatalf("Failed to load the trust bundle: %v", err)
	}
	publisher, err := ctbpublisher.NewGAClusterTrustBundlePublisherWithLabels(tCtx.Logger(), sacert.SignerName, serviceaccountsigner.TrustBundleLabels(trustDomain), trustBundle, client)
	if err != nil {
		t.Fatalf("Failed to create the ClusterTrustBundle publisher: %v", err)
	}

	signerCtx := tCtx.WithCancel()
	informerFactory.Start(signerCtx.Done())
	var wg sync.WaitGroup
	wg.Go(func() { trustBundle.Run(signerCtx, 1) })
	wg.Go(func() { signer.Run(signerCtx, 1) })
	wg.Go(func() { publisher.Run(signerCtx) })
	var stopOnce sync.Once
	return func() {
		stopOnce.Do(func() {
			signerCtx.Cancel("stopping the signer")
			wg.Wait()
			informerFactory.Shutdown()
		})
	}
}

// createTrustBundle publishes the CA as the trust anchor of service account
// certificates, without the signer.
func createTrustBundle(ctx context.Context, t *testing.T, client clientset.Interface, ca *testCA) {
	t.Helper()
	bundle := &certsv1.ClusterTrustBundle{
		ObjectMeta: metav1.ObjectMeta{
			Name:   "kubernetes.io:service-account-identity:test",
			Labels: serviceaccountsigner.TrustBundleLabels(trustDomain),
		},
		Spec: certsv1.ClusterTrustBundleSpec{
			SignerName:  sacert.SignerName,
			TrustBundle: string(encodeCertificate(ca.cert.Raw)),
		},
	}
	if _, err := client.CertificatesV1().ClusterTrustBundles().Create(ctx, bundle, metav1.CreateOptions{}); err != nil {
		t.Fatalf("Failed to create the ClusterTrustBundle: %v", err)
	}
}

func createNode(ctx context.Context, t *testing.T, client clientset.Interface) *corev1.Node {
	t.Helper()
	node, err := client.CoreV1().Nodes().Create(ctx, &corev1.Node{ObjectMeta: metav1.ObjectMeta{Name: "node-1"}}, metav1.CreateOptions{})
	if err != nil {
		t.Fatalf("Failed to create the node: %v", err)
	}
	return node
}

func createServiceAccount(ctx context.Context, t *testing.T, client clientset.Interface) *corev1.ServiceAccount {
	t.Helper()
	sa, err := client.CoreV1().ServiceAccounts(namespace).Create(ctx, &corev1.ServiceAccount{ObjectMeta: metav1.ObjectMeta{Name: "checkout"}}, metav1.CreateOptions{})
	if err != nil {
		t.Fatalf("Failed to create the service account: %v", err)
	}
	return sa
}

// createPod creates a pod of the service account that is bound to the node.
func createPod(ctx context.Context, t *testing.T, client clientset.Interface, name string, sa *corev1.ServiceAccount, node *corev1.Node) *corev1.Pod {
	t.Helper()
	pod, err := client.CoreV1().Pods(namespace).Create(ctx, &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{Name: name},
		Spec: corev1.PodSpec{
			ServiceAccountName: sa.Name,
			NodeName:           node.Name,
			Containers:         []corev1.Container{{Name: "main", Image: "notarealimage"}},
		},
	}, metav1.CreateOptions{})
	if err != nil {
		t.Fatalf("Failed to create the pod: %v", err)
	}
	return pod
}

// newPodCertificateRequest returns a PodCertificateRequest for the key, as
// kubelet creates it for the pod.
func newPodCertificateRequest(t *testing.T, name string, pod *corev1.Pod, sa *corev1.ServiceAccount, node *corev1.Node, key crypto.Signer) *certsv1.PodCertificateRequest {
	t.Helper()
	stub, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{}, key)
	if err != nil {
		t.Fatalf("Failed to create the stub PKCS#10 request: %v", err)
	}
	return &certsv1.PodCertificateRequest{
		ObjectMeta: metav1.ObjectMeta{Namespace: namespace, Name: name},
		Spec: certsv1.PodCertificateRequestSpec{
			SignerName:         sacert.SignerName,
			PodName:            pod.Name,
			PodUID:             pod.UID,
			ServiceAccountName: sa.Name,
			ServiceAccountUID:  sa.UID,
			NodeName:           types.NodeName(node.Name),
			NodeUID:            node.UID,
			StubPKCS10Request:  stub,
		},
	}
}

// createAsNode creates the PodCertificateRequest as the pod's node, as kubelet
// does.
func createAsNode(ctx context.Context, t *testing.T, config *restclient.Config, request *certsv1.PodCertificateRequest) {
	t.Helper()
	nodeConfig := restclient.CopyConfig(config)
	nodeConfig.Impersonate.UserName = "system:node:" + string(request.Spec.NodeName)
	nodeConfig.Impersonate.Groups = []string{"system:nodes", "system:authenticated"}
	nodeClient := clientset.NewForConfigOrDie(nodeConfig)
	// The node authorizer allows the request once it observes the pod.
	if err := wait.PollUntilContextTimeout(ctx, 100*time.Millisecond, wait.ForeverTestTimeout, true, func(ctx context.Context) (bool, error) {
		_, err := nodeClient.CertificatesV1().PodCertificateRequests(request.Namespace).Create(ctx, request, metav1.CreateOptions{})
		if apierrors.IsForbidden(err) {
			return false, nil
		}
		return err == nil, err
	}); err != nil {
		t.Fatalf("Failed to create the PodCertificateRequest: %v", err)
	}
}

// waitForCondition waits until the PodCertificateRequest has a condition of the
// type, and returns the request and the condition.
func waitForCondition(ctx context.Context, t *testing.T, client clientset.Interface, name, conditionType string) (*certsv1.PodCertificateRequest, metav1.Condition) {
	t.Helper()
	var request *certsv1.PodCertificateRequest
	var condition metav1.Condition
	if err := wait.PollUntilContextTimeout(ctx, 100*time.Millisecond, wait.ForeverTestTimeout, true, func(ctx context.Context) (bool, error) {
		var err error
		request, err = client.CertificatesV1().PodCertificateRequests(namespace).Get(ctx, name, metav1.GetOptions{})
		if err != nil {
			return false, err
		}
		for _, c := range request.Status.Conditions {
			if c.Type == conditionType {
				condition = c
				return true, nil
			}
		}
		return false, nil
	}); err != nil {
		t.Fatalf("PodCertificateRequest %s never got the %s condition: %v", name, conditionType, err)
	}
	return request, condition
}

// bindServiceAccount allows the service account to list ConfigMaps in its
// namespace.
func bindServiceAccount(ctx context.Context, t *testing.T, client clientset.Interface, sa *corev1.ServiceAccount) {
	t.Helper()
	role := &rbacv1.Role{
		ObjectMeta: metav1.ObjectMeta{Name: "configmap-reader"},
		Rules:      []rbacv1.PolicyRule{{APIGroups: []string{""}, Resources: []string{"configmaps"}, Verbs: []string{"list"}}},
	}
	if _, err := client.RbacV1().Roles(namespace).Create(ctx, role, metav1.CreateOptions{}); err != nil {
		t.Fatalf("Failed to create the role: %v", err)
	}
	binding := &rbacv1.RoleBinding{
		ObjectMeta: metav1.ObjectMeta{Name: "configmap-reader"},
		RoleRef:    rbacv1.RoleRef{APIGroup: rbacv1.GroupName, Kind: "Role", Name: role.Name},
		Subjects:   []rbacv1.Subject{{Kind: rbacv1.ServiceAccountKind, Namespace: namespace, Name: sa.Name}},
	}
	if _, err := client.RbacV1().RoleBindings(namespace).Create(ctx, binding, metav1.CreateOptions{}); err != nil {
		t.Fatalf("Failed to create the role binding: %v", err)
	}
}

// clientWithCertificate returns a client that authenticates only with the
// client certificate.
func clientWithCertificate(t *testing.T, config *restclient.Config, chainPEM, keyPEM []byte) clientset.Interface {
	t.Helper()
	certConfig := restclient.AnonymousClientConfig(config)
	certConfig.CertData = chainPEM
	certConfig.KeyData = keyPEM
	client, err := clientset.NewForConfig(certConfig)
	if err != nil {
		t.Fatalf("Failed to create the client: %v", err)
	}
	return client
}

// whoAmI returns the user that kube-apiserver authenticates the client as.
func whoAmI(ctx context.Context, client clientset.Interface) (authenticationv1.UserInfo, error) {
	review, err := client.AuthenticationV1().SelfSubjectReviews().Create(ctx, &authenticationv1.SelfSubjectReview{}, metav1.CreateOptions{})
	if err != nil {
		return authenticationv1.UserInfo{}, err
	}
	return review.Status.UserInfo, nil
}

// waitForUnauthorized waits until kube-apiserver stops authenticating the
// client.
func waitForUnauthorized(ctx context.Context, t *testing.T, client clientset.Interface) {
	t.Helper()
	if err := wait.PollUntilContextTimeout(ctx, 100*time.Millisecond, wait.ForeverTestTimeout, true, func(ctx context.Context) (bool, error) {
		_, err := whoAmI(ctx, client)
		return apierrors.IsUnauthorized(err), nil
	}); err != nil {
		t.Fatalf("Certificate was still authenticated: %v", err)
	}
}

// acceptableClientCAs returns the distinguished names of the client
// certificate CAs that kube-apiserver advertises in TLS handshakes.
func acceptableClientCAs(t *testing.T, config *restclient.Config) [][]byte {
	t.Helper()
	host, err := url.Parse(config.Host)
	if err != nil {
		t.Fatalf("Failed to parse the kube-apiserver URL: %v", err)
	}
	tlsConfig, err := restclient.TLSConfigFor(restclient.AnonymousClientConfig(config))
	if err != nil {
		t.Fatalf("Failed to build the TLS configuration: %v", err)
	}
	if tlsConfig == nil {
		t.Fatal("The client configuration has no TLS settings")
	}
	var acceptableCAs [][]byte
	tlsConfig.GetClientCertificate = func(info *tls.CertificateRequestInfo) (*tls.Certificate, error) {
		acceptableCAs = info.AcceptableCAs
		return &tls.Certificate{}, nil
	}
	conn, err := tls.Dial("tcp", host.Host, tlsConfig)
	if err != nil {
		t.Fatalf("Failed to connect to kube-apiserver: %v", err)
	}
	if err := conn.Close(); err != nil {
		t.Errorf("Failed to close the connection: %v", err)
	}
	return acceptableCAs
}

func containsSubject(subjects [][]byte, subject []byte) bool {
	for _, s := range subjects {
		if bytes.Equal(s, subject) {
			return true
		}
	}
	return false
}

// metricValue returns the value of a metric without labels from kube-apiserver's
// /metrics endpoint, and whether the metric was found.
func metricValue(ctx context.Context, client clientset.Interface, name string) (float64, bool, error) {
	data, err := client.CoreV1().RESTClient().Get().AbsPath("/metrics").DoRaw(ctx)
	if err != nil {
		return 0, false, err
	}
	for line := range strings.SplitSeq(string(data), "\n") {
		if value, found := strings.CutPrefix(line, name+" "); found {
			parsed, err := strconv.ParseFloat(value, 64)
			if err != nil {
				return 0, false, fmt.Errorf("failed to parse metric %s: %w", name, err)
			}
			return parsed, true, nil
		}
	}
	return 0, false, nil
}

func writeTempFile(t *testing.T, name string, data []byte) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatalf("Failed to write %s: %v", name, err)
	}
	return path
}

// replaceFile atomically replaces path by writing a sibling file and renaming
// it into place, as kubelet does when rotating a projected volume.
func replaceFile(t *testing.T, path string, data []byte) {
	t.Helper()
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		t.Fatalf("Failed to write %s: %v", tmp, err)
	}
	if err := os.Rename(tmp, path); err != nil {
		t.Fatalf("Failed to replace %s: %v", path, err)
	}
}

func credentialID(t *testing.T, chainPEM []byte) string {
	t.Helper()
	chain, err := certutil.ParseCertsPEM(chainPEM)
	if err != nil || len(chain) == 0 {
		t.Fatalf("Failed to parse certificate chain: %v", err)
	}
	fingerprint := sha256.Sum256(chain[0].Raw)
	return "X509SHA256=" + hex.EncodeToString(fingerprint[:])
}

func waitForTrustAnchors(ctx context.Context, t *testing.T, adminClient clientset.Interface, config *restclient.Config, wantPresent, wantAbsent []*testCA) {
	t.Helper()
	wantCount := float64(len(wantPresent))
	if err := wait.PollUntilContextTimeout(ctx, 100*time.Millisecond, wait.ForeverTestTimeout, true, func(ctx context.Context) (bool, error) {
		count, found, err := metricValue(ctx, adminClient, trustAnchorsMetric)
		if err != nil || !found || count != wantCount {
			return false, nil
		}
		advertised := acceptableClientCAs(t, config)
		for _, ca := range wantPresent {
			if !containsSubject(advertised, ca.cert.RawSubject) {
				return false, nil
			}
		}
		for _, ca := range wantAbsent {
			if containsSubject(advertised, ca.cert.RawSubject) {
				return false, nil
			}
		}
		return true, nil
	}); err != nil {
		t.Fatalf("Timed out waiting for %d trust anchors to be loaded and advertised: %v", len(wantPresent), err)
	}
}

func generateKey(t *testing.T) *ecdsa.PrivateKey {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("Failed to generate a key: %v", err)
	}
	return key
}

func encodeCertificate(der []byte) []byte {
	return pem.EncodeToMemory(&pem.Block{Type: certutil.CertificateBlockType, Bytes: der})
}

func encodeKey(t *testing.T, key *ecdsa.PrivateKey) []byte {
	t.Helper()
	keyPEM, err := keyutil.MarshalPrivateKeyToPEM(key)
	if err != nil {
		t.Fatalf("Failed to encode the key: %v", err)
	}
	return keyPEM
}

func randomSerialNumber(t *testing.T) *big.Int {
	t.Helper()
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		t.Fatalf("Failed to generate a serial number: %v", err)
	}
	return serial
}
