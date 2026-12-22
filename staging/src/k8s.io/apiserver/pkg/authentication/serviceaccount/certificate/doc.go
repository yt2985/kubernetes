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

// Package certificate implements the certificate profile of the
// kubernetes.io/service-account-identity signer. The built-in signer in
// kube-controller-manager, third-party implementations of the signer, and the
// components that authenticate its certificates share this package, so that
// they all agree on the encoding.
//
// A service account certificate is a SPIFFE X.509-SVID. Its only URI subject
// alternative name is the SPIFFE ID of the service account,
// spiffe://<trust-domain>/serviceaccount/<namespace>/<name>. Its PodIdentity
// extension binds the certificate to the pod that it was issued to.
package certificate
