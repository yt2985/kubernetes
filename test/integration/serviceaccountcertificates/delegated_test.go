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
	"context"
	"crypto/tls"
	"crypto/x509"
	"maps"
	"net/http"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"

	certsv1 "k8s.io/api/certificates/v1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/fields"
	"k8s.io/apimachinery/pkg/util/wait"
	"k8s.io/apiserver/pkg/authentication/authenticatorfactory"
	"k8s.io/apiserver/pkg/authentication/request/serviceaccountcert"
	sacert "k8s.io/apiserver/pkg/authentication/serviceaccount/certificate"
	"k8s.io/apiserver/pkg/authentication/user"
	"k8s.io/apiserver/pkg/server/dynamiccertificates"
	"k8s.io/client-go/informers"
	clientset "k8s.io/client-go/kubernetes"
	certutil "k8s.io/client-go/util/cert"
	"k8s.io/ktesting"
	kubeapiservertesting "k8s.io/kubernetes/cmd/kube-apiserver/app/testing"
	"k8s.io/kubernetes/pkg/controller/certificates/serviceaccountsigner"
	"k8s.io/kubernetes/test/integration/framework"
)

// TestDelegatedServiceAccountCertificateAuthentication builds the delegating
// authenticator that kubelet uses, with the credentials of a node, and checks
// that it authenticates service account certificates with CertificateReviews.
func TestDelegatedServiceAccountCertificateAuthentication(t *testing.T) {
	tCtx := ktesting.Init(t)

	server := kubeapiservertesting.StartTestServerOrDie(t, kubeapiservertesting.NewDefaultTestServerOptions(), []string{
		"--authorization-mode=Node,RBAC",
		"--feature-gates=ServiceAccountCertificateAuthentication=true,CertificateReview=true",
		"--runtime-config=authentication.k8s.io/v1alpha1=true",
		"--service-account-spiffe-trust-domain=" + trustDomain,
	}, framework.SharedEtcd())
	defer server.TearDownFn()
	adminClient := clientset.NewForConfigOrDie(server.ClientConfig)

	ca := newTestCA(t, "service-account-certificates-ca")
	createTrustBundle(tCtx, t, adminClient, ca)
	node := createNode(tCtx, t, adminClient)
	sa := createServiceAccount(tCtx, t, adminClient)
	pod := createPod(tCtx, t, adminClient, "checkout", sa, node)

	// Like kubelet, load the trust anchors and review certificates with the
	// node's credentials.
	nodeClient := impersonatingClient(server.ClientConfig, "system:node:"+node.Name, "system:nodes")
	informerFactory := informers.NewSharedInformerFactoryWithOptions(nodeClient, 0, informers.WithTweakListOptions(func(options *metav1.ListOptions) {
		options.FieldSelector = fields.OneTermEqualSelector("spec.signerName", sacert.SignerName).String()
		options.LabelSelector = serviceaccountcert.TrustBundleSelector(trustDomain).String()
	}))
	trustAnchors, err := serviceaccountcert.NewTrustBundleCAProvider(trustDomain, informerFactory.Certificates().V1().ClusterTrustBundles())
	if err != nil {
		t.Fatalf("Failed to create the trust anchor provider: %v", err)
	}
	backoff := wait.Backoff{Duration: 10 * time.Millisecond, Factor: 1, Steps: 3}
	authn, _, err := authenticatorfactory.DelegatingAuthenticatorConfig{
		CertificateReviewClient:                    nodeClient.AuthenticationV1alpha1().CertificateReviews(),
		ServiceAccountCertificateCAContentProvider: trustAnchors,
		ServiceAccountSPIFFETrustDomain:            trustDomain,
		CertificateReviewCacheTTL:                  time.Minute,
		WebhookRetryBackoff:                        &backoff,
	}.New()
	if err != nil {
		t.Fatalf("Failed to create the authenticator: %v", err)
	}
	informerCtx := tCtx.WithCancel()
	defer func() {
		informerCtx.Cancel("test is done")
		informerFactory.Shutdown()
	}()
	informerFactory.Start(informerCtx.Done())

	authenticate := func(ctx context.Context, pod *corev1.Pod) (user.Info, bool, error) {
		chainPEM, _ := ca.issue(t, serviceAccountTemplate(t, trustDomain, podIdentity(sa, pod, node)))
		chain, err := certutil.ParseCertsPEM(chainPEM)
		if err != nil {
			t.Fatalf("Failed to parse the certificate chain: %v", err)
		}
		request := (&http.Request{TLS: &tls.ConnectionState{PeerCertificates: chain}}).WithContext(ctx)
		resp, ok, err := authn.AuthenticateRequest(request)
		if !ok {
			return nil, false, err
		}
		return resp.User, true, err
	}

	t.Run("a valid certificate authenticates as its service account", func(t *testing.T) {
		var got user.Info
		// The authenticator trusts the certificate once it loads the trust
		// anchors.
		if err := wait.PollUntilContextTimeout(tCtx, 100*time.Millisecond, wait.ForeverTestTimeout, true, func(ctx context.Context) (bool, error) {
			info, ok, err := authenticate(ctx, pod)
			if !ok {
				t.Logf("Certificate is not authenticated yet: %v", err)
				return false, nil
			}
			got = info
			return true, nil
		}); err != nil {
			t.Fatalf("The certificate was never authenticated: %v", err)
		}
		if got.GetName() != "system:serviceaccount:"+namespace+":"+sa.Name || got.GetUID() != string(sa.UID) {
			t.Errorf("Unexpected user %q with UID %q", got.GetName(), got.GetUID())
		}
		wantExtra := map[string][]string{
			"authentication.kubernetes.io/node-name": {node.Name},
			"authentication.kubernetes.io/node-uid":  {string(node.UID)},
			"authentication.kubernetes.io/pod-name":  {pod.Name},
			"authentication.kubernetes.io/pod-uid":   {string(pod.UID)},
		}
		gotExtra := maps.Clone(got.GetExtra())
		delete(gotExtra, "authentication.kubernetes.io/credential-id")
		if diff := cmp.Diff(wantExtra, gotExtra); diff != "" {
			t.Errorf("Unexpected extras (-want +got):\n%s", diff)
		}
	})

	t.Run("a certificate of a deleted pod is rejected", func(t *testing.T) {
		deletedPod := &corev1.Pod{ObjectMeta: metav1.ObjectMeta{Name: "deleted", UID: "deleted-uid"}}
		if _, ok, err := authenticate(tCtx, deletedPod); ok || err == nil {
			t.Errorf("Expected the certificate to be rejected with an error, got ok=%v, err=%v", ok, err)
		}
	})

	t.Run("a valid certificate with extra unrelated certificates is normalized and authenticated", func(t *testing.T) {
		chainPEM, _ := ca.issue(t, serviceAccountTemplate(t, trustDomain, podIdentity(sa, pod, node)))
		chain, err := certutil.ParseCertsPEM(chainPEM)
		if err != nil {
			t.Fatalf("Failed to parse the certificate chain: %v", err)
		}
		for range 10 {
			chain = append(chain, newTestCA(t, "unrelated").cert)
		}
		request := (&http.Request{TLS: &tls.ConnectionState{PeerCertificates: chain}}).WithContext(tCtx)
		if resp, ok, err := authn.AuthenticateRequest(request); !ok || err != nil || resp.User.GetName() != "system:serviceaccount:"+namespace+":"+sa.Name {
			t.Errorf("Expected padded valid chain to authenticate, got resp=%v ok=%v err=%v", resp, ok, err)
		}
	})

	t.Run("dynamic TLS controller receives immediate CA updates via AddListener", func(t *testing.T) {
		tlsController := dynamiccertificates.NewDynamicServingCertificateController(
			&tls.Config{ClientAuth: tls.RequestClientCert},
			trustAnchors,
			nil, nil, nil,
		)
		trustAnchors.AddListener(tlsController)
		if err := tlsController.RunOnce(); err != nil {
			t.Fatalf("RunOnce() unexpected error: %v", err)
		}
		ctrlCtx := tCtx.WithCancel()
		defer ctrlCtx.Cancel("subtest done")
		go tlsController.Run(1, ctrlCtx.Done())

		ca2 := newTestCA(t, "service-account-certificates-ca-2")
		if _, err := adminClient.CertificatesV1().ClusterTrustBundles().Create(tCtx, &certsv1.ClusterTrustBundle{
			ObjectMeta: metav1.ObjectMeta{
				Name:   "kubernetes.io:service-account-identity:test-ca2",
				Labels: serviceaccountsigner.TrustBundleLabels(trustDomain),
			},
			Spec: certsv1.ClusterTrustBundleSpec{
				SignerName:  sacert.SignerName,
				TrustBundle: string(encodeCertificate(ca2.cert.Raw)),
			},
		}, metav1.CreateOptions{}); err != nil {
			t.Fatalf("Failed to create the second ClusterTrustBundle: %v", err)
		}

		if err := wait.PollUntilContextTimeout(tCtx, 50*time.Millisecond, 10*time.Second, true, func(context.Context) (bool, error) {
			cfg, err := tlsController.GetConfigForClient(&tls.ClientHelloInfo{ServerName: "kubelet"})
			if err != nil || cfg.ClientCAs == nil {
				return false, nil
			}
			// Verify ca2 is present in the advertised ClientCAs pool.
			_, verifyErr := ca2.cert.Verify(x509.VerifyOptions{Roots: cfg.ClientCAs})
			return verifyErr == nil, nil
		}); err != nil {
			t.Fatalf("DynamicServingCertificateController did not pick up rotated CA promptly via listener: %v", err)
		}
	})
}
