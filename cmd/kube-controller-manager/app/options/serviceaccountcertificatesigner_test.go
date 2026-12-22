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
	"strings"
	"testing"

	serviceaccountsignerconfig "k8s.io/kubernetes/pkg/controller/certificates/serviceaccountsigner/config"
)

func TestServiceAccountCertificateSignerOptionsValidate(t *testing.T) {
	valid := func() *serviceaccountsignerconfig.ServiceAccountCertificateSignerConfiguration {
		return &serviceaccountsignerconfig.ServiceAccountCertificateSignerConfiguration{
			SigningCertFile:   "/var/certs/ca.crt",
			SigningKeyFile:    "/var/certs/ca.key",
			TrustBundleFile:   "/var/certs/trust-bundle.pem",
			SPIFFETrustDomain: "cluster.local",
		}
	}

	for _, tc := range []struct {
		name    string
		mutate  func(*serviceaccountsignerconfig.ServiceAccountCertificateSignerConfiguration)
		wantErr []string
	}{
		{
			name:   "all files set",
			mutate: func(*serviceaccountsignerconfig.ServiceAccountCertificateSignerConfiguration) {},
		},
		{
			name: "no files set disables the signer",
			mutate: func(c *serviceaccountsignerconfig.ServiceAccountCertificateSignerConfiguration) {
				c.SigningCertFile, c.SigningKeyFile, c.TrustBundleFile = "", "", ""
			},
		},
		{
			name: "missing key",
			mutate: func(c *serviceaccountsignerconfig.ServiceAccountCertificateSignerConfiguration) {
				c.SigningKeyFile = ""
			},
			wantErr: []string{"must be set together"},
		},
		{
			name: "missing trust bundle",
			mutate: func(c *serviceaccountsignerconfig.ServiceAccountCertificateSignerConfiguration) {
				c.TrustBundleFile = ""
			},
			wantErr: []string{"must be set together"},
		},
		{
			name: "certificate and key in the same file",
			mutate: func(c *serviceaccountsignerconfig.ServiceAccountCertificateSignerConfiguration) {
				c.SigningKeyFile = c.SigningCertFile
			},
			wantErr: []string{"must be different files"},
		},
		{
			name: "empty trust domain",
			mutate: func(c *serviceaccountsignerconfig.ServiceAccountCertificateSignerConfiguration) {
				c.SPIFFETrustDomain = ""
			},
			wantErr: []string{`--service-account-spiffe-trust-domain "" is invalid: must not be empty`},
		},
		{
			name: "trust domain with uppercase letters",
			mutate: func(c *serviceaccountsignerconfig.ServiceAccountCertificateSignerConfiguration) {
				c.SPIFFETrustDomain = "Cluster.Local"
			},
			wantErr: []string{`--service-account-spiffe-trust-domain "Cluster.Local" is invalid`},
		},
		{
			name: "several errors",
			mutate: func(c *serviceaccountsignerconfig.ServiceAccountCertificateSignerConfiguration) {
				c.TrustBundleFile = ""
				c.SPIFFETrustDomain = "-cluster"
			},
			wantErr: []string{"must be set together", `--service-account-spiffe-trust-domain "-cluster" is invalid`},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := valid()
			tc.mutate(cfg)
			errs := (&ServiceAccountCertificateSignerOptions{cfg}).Validate()
			if len(errs) != len(tc.wantErr) {
				t.Fatalf("Validate() = %v, want %d errors", errs, len(tc.wantErr))
			}
			for i, want := range tc.wantErr {
				if !strings.Contains(errs[i].Error(), want) {
					t.Errorf("Validate() error %d = %q, want it to contain %q", i, errs[i], want)
				}
			}
		})
	}
}
