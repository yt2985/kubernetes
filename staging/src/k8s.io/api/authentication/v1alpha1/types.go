/*
Copyright 2022 The Kubernetes Authors.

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

package v1alpha1

import (
	v1 "k8s.io/api/authentication/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

// +genclient
// +genclient:nonNamespaced
// +genclient:onlyVerbs=create
// +k8s:deepcopy-gen:interfaces=k8s.io/apimachinery/pkg/runtime.Object
// +k8s:prerelease-lifecycle-gen:introduced=1.26
// +k8s:prerelease-lifecycle-gen:deprecated=1.29
// +k8s:prerelease-lifecycle-gen:removed=1.32
// +k8s:prerelease-lifecycle-gen:replacement=authentication.k8s.io,v1,SelfSubjectReview

// SelfSubjectReview contains the user information that the kube-apiserver has about the user making this request.
// When using impersonation, users will receive the user info of the user being impersonated.  If impersonation or
// request header authentication is used, any extra keys will have their case ignored and returned as lowercase.
// +k8s:supportsSubresource="/status"
type SelfSubjectReview struct {
	metav1.TypeMeta `json:""`
	// metadata is the standard object's metadata.
	// More info: https://git.k8s.io/community/contributors/devel/sig-architecture/api-conventions.md#metadata
	// +optional
	// +k8s:opaqueType
	metav1.ObjectMeta `json:"metadata,omitempty" protobuf:"bytes,1,opt,name=metadata"`
	// status is filled in by the server with the user attributes.
	// +optional
	Status SelfSubjectReviewStatus `json:"status,omitempty" protobuf:"bytes,2,opt,name=status"`
}

// SelfSubjectReviewStatus is filled by the kube-apiserver and sent back to a user.
type SelfSubjectReviewStatus struct {
	// userInfo is a set of attributes belonging to the user making this request.
	// +optional
	UserInfo v1.UserInfo `json:"userInfo,omitempty" protobuf:"bytes,1,opt,name=userInfo"`
}

// +genclient
// +genclient:nonNamespaced
// +genclient:onlyVerbs=create
// +k8s:deepcopy-gen:interfaces=k8s.io/apimachinery/pkg/runtime.Object
// +k8s:prerelease-lifecycle-gen:introduced=1.39

// CertificateReview attempts to authenticate a service account certificate
// chain. A server that receives a service account certificate in a TLS
// handshake can use it to ask kube-apiserver which user the certificate
// authenticates as, in the same way that TokenReview does for tokens.
// kube-apiserver evaluates the review and doesn't store it.
type CertificateReview struct {
	metav1.TypeMeta `json:",inline"`
	// metadata is the standard object's metadata.
	// More info: https://git.k8s.io/community/contributors/devel/sig-architecture/api-conventions.md#metadata
	// +optional
	// +k8s:opaqueType
	metav1.ObjectMeta `json:"metadata,omitempty" protobuf:"bytes,1,opt,name=metadata"`

	// spec holds the certificate chain to authenticate.
	// +required
	Spec CertificateReviewSpec `json:"spec" protobuf:"bytes,2,opt,name=spec"`

	// status is filled in by kube-apiserver, and tells whether the
	// certificate chain was authenticated.
	// +optional
	Status CertificateReviewStatus `json:"status,omitempty" protobuf:"bytes,3,opt,name=status"`
}

// CertificateReviewSpec holds the certificate chain to authenticate.
type CertificateReviewSpec struct {
	// certificateChain is the PEM-encoded certificate chain that a client
	// presented in a TLS handshake: the leaf certificate first, followed by
	// any intermediate certificates. It must contain between 1 and 10 PEM
	// blocks of type CERTIFICATE, and be at most 64 KiB long.
	//
	// The caller must have verified that the client holds the private key
	// of the leaf certificate, for example by completing the TLS handshake.
	// CertificateReview doesn't check possession, because certificates are
	// not secret.
	// +required
	CertificateChain string `json:"certificateChain" protobuf:"bytes,1,opt,name=certificateChain"`
}

// CertificateReviewStatus is the result of a CertificateReview.
type CertificateReviewStatus struct {
	// authenticated is true if the certificate chain was authenticated.
	// +optional
	Authenticated bool `json:"authenticated,omitempty" protobuf:"varint,1,opt,name=authenticated"`

	// user is the user that the certificate chain authenticates as.
	// +optional
	User v1.UserInfo `json:"user,omitempty" protobuf:"bytes,2,opt,name=user"`

	// error explains why the certificate chain was not authenticated.
	// +optional
	Error string `json:"error,omitempty" protobuf:"bytes,3,opt,name=error"`
}
