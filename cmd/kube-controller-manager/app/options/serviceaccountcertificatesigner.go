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

package options

import (
	"fmt"
	"strings"

	"github.com/spf13/pflag"

	sacert "k8s.io/apiserver/pkg/authentication/serviceaccount/certificate"
	serviceaccountsignerconfig "k8s.io/kubernetes/pkg/controller/certificates/serviceaccountsigner/config"
)

// ServiceAccountCertificateSignerOptions holds the options for the
// kubernetes.io/service-account-identity signer.
type ServiceAccountCertificateSignerOptions struct {
	*serviceaccountsignerconfig.ServiceAccountCertificateSignerConfiguration
}

// AddFlags adds flags related to the ServiceAccountCertificateSigner controller
// to the specified FlagSet.
func (o *ServiceAccountCertificateSignerOptions) AddFlags(fs *pflag.FlagSet) {
	if o == nil {
		return
	}

	fs.StringVar(&o.SigningCertFile, "service-account-certificate-signing-cert", o.SigningCertFile, "Path to a PEM file with the CA certificate that signs service account certificates for the kubernetes.io/service-account-identity signer. If the file contains several certificates, the first one is used. Requires the ServiceAccountCertificateSigner feature gate.")
	fs.StringVar(&o.SigningKeyFile, "service-account-certificate-signing-key", o.SigningKeyFile, "Path to a PEM file with the private key of --service-account-certificate-signing-cert. Requires the ServiceAccountCertificateSigner feature gate.")
	fs.StringVar(&o.TrustBundleFile, "service-account-certificate-trust-bundle", o.TrustBundleFile, "Path to a PEM file with the trust anchors that verify service account certificates. They are published in a ClusterTrustBundle for the kubernetes.io/service-account-identity signer. Requires the ServiceAccountCertificateSigner feature gate.")
	fs.StringVar(&o.SPIFFETrustDomain, "service-account-spiffe-trust-domain", o.SPIFFETrustDomain, "The SPIFFE trust domain of service account certificates. It must match kube-apiserver's --service-account-spiffe-trust-domain. Requires the ServiceAccountCertificateSigner feature gate.")
}

// ApplyTo fills up the ServiceAccountCertificateSigner configuration with options.
func (o *ServiceAccountCertificateSignerOptions) ApplyTo(cfg *serviceaccountsignerconfig.ServiceAccountCertificateSignerConfiguration) error {
	if o == nil {
		return nil
	}

	cfg.SigningCertFile = o.SigningCertFile
	cfg.SigningKeyFile = o.SigningKeyFile
	cfg.TrustBundleFile = o.TrustBundleFile
	cfg.SPIFFETrustDomain = o.SPIFFETrustDomain

	return nil
}

// Validate checks the ServiceAccountCertificateSigner options.
func (o *ServiceAccountCertificateSignerOptions) Validate() []error {
	if o == nil {
		return nil
	}

	var errs []error
	certSet := len(o.SigningCertFile) != 0
	keySet := len(o.SigningKeyFile) != 0
	trustBundleSet := len(o.TrustBundleFile) != 0
	// If none of the files is set, the controller doesn't start.
	if certSet != keySet || keySet != trustBundleSet {
		errs = append(errs, fmt.Errorf("--service-account-certificate-signing-cert, --service-account-certificate-signing-key, and --service-account-certificate-trust-bundle must be set together"))
	}
	if certSet && o.SigningCertFile == o.SigningKeyFile {
		errs = append(errs, fmt.Errorf("--service-account-certificate-signing-cert and --service-account-certificate-signing-key must be different files"))
	}
	if msgs := sacert.ValidateTrustDomain(o.SPIFFETrustDomain); len(msgs) != 0 {
		errs = append(errs, fmt.Errorf("--service-account-spiffe-trust-domain %q is invalid: %s", o.SPIFFETrustDomain, strings.Join(msgs, "; ")))
	}

	return errs
}
