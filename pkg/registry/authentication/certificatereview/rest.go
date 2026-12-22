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

// Package certificatereview implements the CertificateReview API, which
// authenticates service account certificates for other servers.
package certificatereview

import (
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"slices"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apiserver/pkg/authentication/authenticator"
	"k8s.io/apiserver/pkg/authentication/request/serviceaccountcert"
	"k8s.io/apiserver/pkg/authentication/user"
	genericapirequest "k8s.io/apiserver/pkg/endpoints/request"
	"k8s.io/apiserver/pkg/registry/rest"
	certutil "k8s.io/client-go/util/cert"
	"k8s.io/kubernetes/pkg/apis/authentication"
	"k8s.io/kubernetes/pkg/apis/authentication/validation"
)

// errNotServiceAccountCertificate is the status error of a review whose leaf
// certificate isn't a service account certificate of the local trust domain.
const errNotServiceAccountCertificate = "the certificate is not a service account certificate of this cluster's trust domain"

// ChainAuthenticator authenticates certificate chains.
// k8s.io/apiserver/pkg/authentication/request/serviceaccountcert.Authenticator
// implements it.
type ChainAuthenticator interface {
	AuthenticateChain(ctx context.Context, chain []*x509.Certificate, source serviceaccountcert.Source) (*authenticator.Response, bool, error)
}

var _ interface {
	rest.Creater
	rest.Scoper
	rest.Storage
	rest.SingularNameProvider
} = &REST{}

// REST implements the RESTStorage of certificatereviews.
type REST struct {
	authenticator ChainAuthenticator
}

// NewREST returns the RESTStorage of certificatereviews, which authenticates
// certificate chains with the authenticator.
func NewREST(authenticator ChainAuthenticator) *REST {
	return &REST{authenticator: authenticator}
}

// NamespaceScoped implements rest.Scoper.
func (r *REST) NamespaceScoped() bool {
	return false
}

// New implements rest.Storage.
func (r *REST) New() runtime.Object {
	return &authentication.CertificateReview{}
}

// Destroy implements rest.Storage.
func (r *REST) Destroy() {
	// Given no underlying store, we don't destroy anything
	// here explicitly.
}

// GetSingularName implements rest.SingularNameProvider.
func (r *REST) GetSingularName() string {
	return "certificatereview"
}

// Create authenticates the certificate chain in the review, and returns the
// review with its status filled in.
func (r *REST) Create(ctx context.Context, obj runtime.Object, createValidation rest.ValidateObjectFunc, options *metav1.CreateOptions) (runtime.Object, error) {
	review, ok := obj.(*authentication.CertificateReview)
	if !ok {
		return nil, apierrors.NewBadRequest(fmt.Sprintf("not a CertificateReview: %#v", obj))
	}
	// Ignore any status sent by the caller so it can't leak into admission or
	// the response.
	review.Status = authentication.CertificateReviewStatus{}
	if namespace := genericapirequest.NamespaceValue(ctx); len(namespace) != 0 {
		return nil, apierrors.NewBadRequest(fmt.Sprintf("namespace is not allowed on this type: %v", namespace))
	}
	if errs := validation.ValidateCertificateReview(review); len(errs) != 0 {
		return nil, apierrors.NewInvalid(authentication.Kind("CertificateReview"), review.Name, errs)
	}
	if createValidation != nil {
		if err := createValidation(ctx, obj.DeepCopyObject()); err != nil {
			return nil, err
		}
	}

	// Validation checked that the chain parses.
	chain, err := certutil.ParseCertsPEM([]byte(review.Spec.CertificateChain))
	if err != nil {
		return nil, apierrors.NewInternalError(fmt.Errorf("failed to parse a validated certificate chain: %w", err))
	}
	resp, authenticated, err := r.authenticator.AuthenticateChain(ctx, chain, serviceaccountcert.SourceReview)
	if errors.Is(err, serviceaccountcert.ErrTrustAnchorsNotSynced) {
		unavailable := apierrors.NewServiceUnavailable(err.Error())
		unavailable.ErrStatus.Details = &metav1.StatusDetails{RetryAfterSeconds: 1}
		return nil, unavailable
	}
	switch {
	case err != nil:
		review.Status.Error = err.Error()
	case !authenticated || resp == nil || resp.User == nil:
		review.Status.Error = errNotServiceAccountCertificate
	default:
		review.Status.Authenticated = true
		review.Status.User = userInfo(resp.User)
	}
	return review, nil
}

// userInfo converts the user to the API representation. Like kube-apiserver's
// request authentication, it adds the system:authenticated group, so that a
// review returns the same user as a request made with the certificate.
func userInfo(u user.Info) authentication.UserInfo {
	info := authentication.UserInfo{
		Username: u.GetName(),
		UID:      u.GetUID(),
		Groups:   u.GetGroups(),
		Extra:    map[string]authentication.ExtraValue{},
	}
	if !slices.Contains(info.Groups, user.AllAuthenticated) {
		info.Groups = append(slices.Clone(info.Groups), user.AllAuthenticated)
	}
	for k, v := range u.GetExtra() {
		info.Extra[k] = authentication.ExtraValue(v)
	}
	return info
}
