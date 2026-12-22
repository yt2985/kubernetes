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

package asn1

import (
	"encoding/asn1"
	"testing"
)

func TestOIDs(t *testing.T) {
	for _, tc := range []struct {
		name string
		oid  asn1.ObjectIdentifier
		want string
	}{
		{name: "X509UID", oid: X509UID(), want: "1.3.6.1.4.1.57683.2"},
		{name: "PodIdentity", oid: PodIdentity(), want: "1.3.6.1.4.1.57683.3"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := tc.oid.String(); got != tc.want {
				t.Errorf("%s() = %q, want %q", tc.name, got, tc.want)
			}
		})
	}
}
