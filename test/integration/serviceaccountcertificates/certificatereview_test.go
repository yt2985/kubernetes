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
	"crypto/sha256"
	"encoding/hex"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"

	authenticationv1 "k8s.io/api/authentication/v1"
	authenticationv1alpha1 "k8s.io/api/authentication/v1alpha1"
	corev1 "k8s.io/api/core/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/util/wait"
	clientset "k8s.io/client-go/kubernetes"
	restclient "k8s.io/client-go/rest"
	certutil "k8s.io/client-go/util/cert"
	"k8s.io/ktesting"
	kubeapiservertesting "k8s.io/kubernetes/cmd/kube-apiserver/app/testing"
	"k8s.io/kubernetes/test/integration/framework"
)

// TestCertificateReview checks that kube-apiserver authenticates the certificate
// chains in CertificateReviews in the same way as the certificates of requests.
func TestCertificateReview(t *testing.T) {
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
	validChain, validKey := ca.issue(t, serviceAccountTemplate(t, trustDomain, podIdentity(sa, pod, node)))

	// A server bound to system:auth-delegator can review certificates.
	binding := &rbacv1.ClusterRoleBinding{
		ObjectMeta: metav1.ObjectMeta{Name: "auth-delegator-reviewer"},
		RoleRef:    rbacv1.RoleRef{APIGroup: rbacv1.GroupName, Kind: "ClusterRole", Name: "system:auth-delegator"},
		Subjects:   []rbacv1.Subject{{Kind: rbacv1.ServiceAccountKind, Namespace: namespace, Name: "auth-delegator"}},
	}
	if _, err := adminClient.RbacV1().ClusterRoleBindings().Create(tCtx, binding, metav1.CreateOptions{}); err != nil {
		t.Fatalf("Failed to create the auth-delegator cluster role binding: %v", err)
	}
	reviewerClient := impersonatingClient(server.ClientConfig, "system:serviceaccount:"+namespace+":auth-delegator", "system:serviceaccounts")

	t.Run("a valid certificate authenticates as its service account", func(t *testing.T) {
		// kube-apiserver authenticates the chain once it loads the trust anchors.
		var status authenticationv1alpha1.CertificateReviewStatus
		if err := wait.PollUntilContextTimeout(tCtx, 100*time.Millisecond, wait.ForeverTestTimeout, true, func(ctx context.Context) (bool, error) {
			var err error
			status, err = review(ctx, reviewerClient, validChain)
			return err == nil && status.Authenticated, err
		}); err != nil {
			t.Fatalf("The certificate was never authenticated, last status %+v: %v", status, err)
		}

		chain, err := certutil.ParseCertsPEM(validChain)
		if err != nil {
			t.Fatalf("Failed to parse the certificate chain: %v", err)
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
		if diff := cmp.Diff(want, status.User); diff != "" {
			t.Errorf("Unexpected user (-want +got):\n%s", diff)
		}

		// A request made with the certificate authenticates as the same user.
		requestUser, err := whoAmI(tCtx, clientWithCertificate(t, server.ClientConfig, validChain, validKey))
		if err != nil {
			t.Fatalf("Failed to authenticate a request with the certificate: %v", err)
		}
		if diff := cmp.Diff(requestUser, status.User); diff != "" {
			t.Errorf("The review and the request returned different users (-request +review):\n%s", diff)
		}
	})

	t.Run("other certificates are not authenticated", func(t *testing.T) {
		deletedPod := &corev1.Pod{ObjectMeta: metav1.ObjectMeta{Name: "deleted", UID: "deleted-uid"}}
		otherCA := newTestCA(t, "other-ca")
		for _, tc := range []struct {
			name   string
			issuer *testCA
			// trustDomain and pod default to the valid certificate's.
			trustDomain string
			pod         *corev1.Pod
		}{
			{name: "untrusted issuer", issuer: otherCA},
			{name: "other trust domain", issuer: ca, trustDomain: otherTrustDomain},
			{name: "deleted pod", issuer: ca, pod: deletedPod},
		} {
			t.Run(tc.name, func(t *testing.T) {
				td, p := trustDomain, pod
				if len(tc.trustDomain) != 0 {
					td = tc.trustDomain
				}
				if tc.pod != nil {
					p = tc.pod
				}
				chain, _ := tc.issuer.issue(t, serviceAccountTemplate(t, td, podIdentity(sa, p, node)))
				status, err := review(tCtx, reviewerClient, chain)
				if err != nil {
					t.Fatalf("Failed to create the CertificateReview: %v", err)
				}
				if status.Authenticated || len(status.Error) == 0 {
					t.Errorf("Expected an unauthenticated review with an error, got: %+v", status)
				}
			})
		}
	})

	t.Run("invalid certificate chains are rejected", func(t *testing.T) {
		if _, err := review(tCtx, reviewerClient, []byte("not a certificate")); !apierrors.IsInvalid(err) {
			t.Errorf("Expected an invalid error, got: %v", err)
		}
	})

	t.Run("reviews require create on certificatereviews", func(t *testing.T) {
		reviewer := impersonatingClient(server.ClientConfig, "system:serviceaccount:"+namespace+":reviewer", "system:serviceaccounts")
		if _, err := review(tCtx, reviewer, validChain); !apierrors.IsForbidden(err) {
			t.Fatalf("Expected the review to be forbidden before the role binding exists, got: %v", err)
		}
		binding := &rbacv1.ClusterRoleBinding{
			ObjectMeta: metav1.ObjectMeta{Name: "reviewer-auth-delegator"},
			RoleRef:    rbacv1.RoleRef{APIGroup: rbacv1.GroupName, Kind: "ClusterRole", Name: "system:auth-delegator"},
			Subjects:   []rbacv1.Subject{{Kind: rbacv1.ServiceAccountKind, Namespace: namespace, Name: "reviewer"}},
		}
		if _, err := adminClient.RbacV1().ClusterRoleBindings().Create(tCtx, binding, metav1.CreateOptions{}); err != nil {
			t.Fatalf("Failed to create the cluster role binding: %v", err)
		}
		if err := wait.PollUntilContextTimeout(tCtx, 100*time.Millisecond, wait.ForeverTestTimeout, true, func(ctx context.Context) (bool, error) {
			_, err := review(ctx, reviewer, validChain)
			return err == nil, nil
		}); err != nil {
			t.Fatalf("system:auth-delegator never allowed the review: %v", err)
		}
	})
}

// TestCertificateReviewDisabled checks that kube-apiserver doesn't serve
// CertificateReview when its feature gate or its API version is disabled.
func TestCertificateReviewDisabled(t *testing.T) {
	for _, tc := range []struct {
		name  string
		flags []string
	}{
		{
			name: "feature gate disabled",
			flags: []string{
				"--feature-gates=ServiceAccountCertificateAuthentication=true,CertificateReview=false",
				"--runtime-config=authentication.k8s.io/v1alpha1=true",
			},
		},
		{
			name: "API version disabled",
			flags: []string{
				"--feature-gates=ServiceAccountCertificateAuthentication=true,CertificateReview=true",
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tCtx := ktesting.Init(t)
			server := kubeapiservertesting.StartTestServerOrDie(t, kubeapiservertesting.NewDefaultTestServerOptions(), tc.flags, framework.SharedEtcd())
			defer server.TearDownFn()

			ca := newTestCA(t, "service-account-certificates-ca")
			chain := encodeCertificate(ca.cert.Raw)
			if _, err := review(tCtx, clientset.NewForConfigOrDie(server.ClientConfig), chain); !apierrors.IsNotFound(err) {
				t.Errorf("Expected CertificateReview not to be served, got: %v", err)
			}
		})
	}
}

// review creates a CertificateReview of the chain, and returns its status.
func review(ctx context.Context, client clientset.Interface, chain []byte) (authenticationv1alpha1.CertificateReviewStatus, error) {
	result, err := client.AuthenticationV1alpha1().CertificateReviews().Create(ctx, &authenticationv1alpha1.CertificateReview{
		Spec: authenticationv1alpha1.CertificateReviewSpec{CertificateChain: string(chain)},
	}, metav1.CreateOptions{})
	if err != nil {
		return authenticationv1alpha1.CertificateReviewStatus{}, err
	}
	return result.Status, nil
}

// impersonatingClient returns a client that impersonates the user.
func impersonatingClient(config *restclient.Config, userName string, groups ...string) clientset.Interface {
	impersonatingConfig := restclient.CopyConfig(config)
	impersonatingConfig.Impersonate.UserName = userName
	impersonatingConfig.Impersonate.Groups = append([]string{"system:authenticated"}, groups...)
	return clientset.NewForConfigOrDie(impersonatingConfig)
}
