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

package config

// ServiceAccountCertificateSignerConfiguration contains configuration knobs for
// the kubernetes.io/service-account-identity signer controller.
type ServiceAccountCertificateSignerConfiguration struct {
	// SigningCertFile is the path to a PEM file with the CA certificate that
	// signs service account certificates. If the file contains several
	// certificates, the first one is used.
	SigningCertFile string
	// SigningKeyFile is the path to a PEM file with the private key of the
	// signing CA certificate.
	SigningKeyFile string
	// TrustBundleFile is the path to a PEM file with the trust anchors that
	// verify service account certificates. They are published in a
	// ClusterTrustBundle.
	TrustBundleFile string
	// SPIFFETrustDomain is the SPIFFE trust domain of the issued certificates.
	SPIFFETrustDomain string
}
