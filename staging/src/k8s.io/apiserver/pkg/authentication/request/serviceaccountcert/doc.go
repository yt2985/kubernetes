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

// Package serviceaccountcert authenticates service account certificates:
// SPIFFE X.509-SVIDs that the kubernetes.io/service-account-identity signer
// issues to pods.
//
// A certificate authenticates as its service account if its chain leads to a
// trust anchor of the local SPIFFE trust domain, its SPIFFE ID and PodIdentity
// extension are valid and consistent, and the pod and service account that it
// names still exist with the same UIDs. The trust anchors come from the
// ClusterTrustBundles that the signer publishes, so the authenticator works
// with any implementation of the signer.
package serviceaccountcert
