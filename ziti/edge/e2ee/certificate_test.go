/*
	Copyright NetFoundry Inc.

	Licensed under the Apache License, Version 2.0 (the "License");
	you may not use this file except in compliance with the License.
	You may obtain a copy of the License at

	https://www.apache.org/licenses/LICENSE-2.0

	Unless required by applicable law or agreed to in writing, software
	distributed under the License is distributed on an "AS IS" BASIS,
	WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
	See the License for the specific language governing permissions and
	limitations under the License.
*/

package e2ee

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"net/url"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

var bothUsages = []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth, x509.ExtKeyUsageServerAuth}

// testCa is a certificate authority that signs test certificates.
type testCa struct {
	cert *x509.Certificate
	key  *ecdsa.PrivateKey
}

// newTestCa returns a certificate authority named name. A nil parent makes it self-signed.
func newTestCa(name string, parent *testCa) (*testCa, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}

	template := &x509.Certificate{
		SerialNumber:          big.NewInt(time.Now().UnixNano()),
		Subject:               pkix.Name{CommonName: name},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign,
	}

	signerCert, signerKey := template, key
	if parent != nil {
		signerCert, signerKey = parent.cert, parent.key
	}

	der, err := x509.CreateCertificate(rand.Reader, template, signerCert, &key.PublicKey, signerKey)
	if err != nil {
		return nil, err
	}

	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, err
	}

	return &testCa{cert: cert, key: key}, nil
}

// newLeaf returns a certificate signed by ca that carries uris as URI SANs and usages as its
// extended key usages.
func (ca *testCa) newLeaf(uris []string, usages []x509.ExtKeyUsage) (*x509.Certificate, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}

	template := &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()),
		Subject:      pkix.Name{CommonName: "leaf"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  usages,
	}

	for _, uri := range uris {
		parsed, err := url.Parse(uri)
		if err != nil {
			return nil, err
		}
		template.URIs = append(template.URIs, parsed)
	}

	der, err := x509.CreateCertificate(rand.Reader, template, ca.cert, &key.PublicKey, ca.key)
	if err != nil {
		return nil, err
	}

	return x509.ParseCertificate(der)
}

func Test_CertificateEndpoint(t *testing.T) {
	trustDomains := []string{"network.example.com", "earlier.example.com"}

	accepted := []struct {
		name     string
		uri      string
		endpoint string
	}{
		{"an identity certificate", "spiffe://network.example.com/identity/id1", "identity/id1"},
		{"an API Session Certificate", "spiffe://network.example.com/identity/id1/apiSession/s1/apiSessionCertificate/c1", "identity/id1"},
		{"a router certificate", "spiffe://network.example.com/router/r1", "router/r1"},
		{"a trust domain later in the list", "spiffe://earlier.example.com/identity/id1", "identity/id1"},
	}

	for _, tc := range accepted {
		t.Run("accepts "+tc.name, func(t *testing.T) {
			cert := &x509.Certificate{URIs: []*url.URL{mustParseUrl(t, tc.uri)}}

			endpoint, err := CertificateEndpoint(cert, trustDomains)

			require.NoError(t, err)
			require.Equal(t, tc.endpoint, endpoint)
		})
	}

	rejected := []struct {
		name string
		uris []string
	}{
		{"no SPIFFE ID", nil},
		{"only a URI that is not a SPIFFE ID", []string{"https://network.example.com/identity/id1"}},
		{"two SPIFFE IDs", []string{"spiffe://network.example.com/identity/id1", "spiffe://network.example.com/identity/id2"}},
		{"a trust domain outside the network", []string{"spiffe://other.example.com/identity/id1"}},
		{"a trust domain that only starts with the network's", []string{"spiffe://network.example.com.evil.test/identity/id1"}},
		{"a trust domain in another case", []string{"spiffe://NETWORK.example.com/identity/id1"}},
		{"a trust domain with a port", []string{"spiffe://network.example.com:443/identity/id1"}},
		{"user information", []string{"spiffe://user@network.example.com/identity/id1"}},
		{"a query", []string{"spiffe://network.example.com/identity/id1?x=1"}},
		{"a fragment", []string{"spiffe://network.example.com/identity/id1#x"}},
		{"no path", []string{"spiffe://network.example.com"}},
		{"a kind with no id", []string{"spiffe://network.example.com/identity"}},
		{"an empty id", []string{"spiffe://network.example.com/identity/"}},
		{"an empty segment", []string{"spiffe://network.example.com/identity//id1"}},
		{"an unknown kind", []string{"spiffe://network.example.com/controller/c1"}},
		{"a kind that only starts with identity", []string{"spiffe://network.example.com/identityx/id1"}},
		{"an extra segment after an identity", []string{"spiffe://network.example.com/identity/id1/extra"}},
		{"an extra segment after a router", []string{"spiffe://network.example.com/router/r1/extra"}},
		{"an API Session Certificate path under a router", []string{"spiffe://network.example.com/router/r1/apiSession/s1/apiSessionCertificate/c1"}},
		{"an API Session Certificate path with a wrong segment name", []string{"spiffe://network.example.com/identity/id1/session/s1/apiSessionCertificate/c1"}},
		{"an API Session Certificate path with no certificate id", []string{"spiffe://network.example.com/identity/id1/apiSession/s1/apiSessionCertificate"}},
		{"an escaped slash in the id", []string{"spiffe://network.example.com/identity/id1%2Fextra"}},
	}

	for _, tc := range rejected {
		t.Run("rejects "+tc.name, func(t *testing.T) {
			cert := &x509.Certificate{}
			for _, uri := range tc.uris {
				cert.URIs = append(cert.URIs, mustParseUrl(t, uri))
			}

			endpoint, err := CertificateEndpoint(cert, trustDomains)

			require.Error(t, err)
			require.Empty(t, endpoint)
		})
	}

	t.Run("ignores a URI that is not a SPIFFE ID beside one SPIFFE ID", func(t *testing.T) {
		cert := &x509.Certificate{URIs: []*url.URL{
			mustParseUrl(t, "https://network.example.com/other"),
			mustParseUrl(t, "spiffe://network.example.com/identity/id1"),
		}}

		endpoint, err := CertificateEndpoint(cert, trustDomains)

		require.NoError(t, err)
		require.Equal(t, "identity/id1", endpoint)
	})

	t.Run("rejects every certificate when the network lists no trust domain", func(t *testing.T) {
		cert := &x509.Certificate{URIs: []*url.URL{mustParseUrl(t, "spiffe://network.example.com/identity/id1")}}

		_, err := CertificateEndpoint(cert, nil)

		require.Error(t, err)
	})

	t.Run("rejects a missing certificate", func(t *testing.T) {
		_, err := CertificateEndpoint(nil, trustDomains)

		require.Error(t, err)
	})
}

func mustParseUrl(t *testing.T, raw string) *url.URL {
	t.Helper()
	parsed, err := url.Parse(raw)
	require.NoError(t, err)
	return parsed
}

func Test_CheckUsableCertificate(t *testing.T) {
	trustDomains := []string{"network.example.com"}
	identityUri := []string{"spiffe://network.example.com/identity/id1"}

	t.Run("accepts a certificate issued by the network root", func(t *testing.T) {
		root, err := newTestCa("root", nil)
		require.NoError(t, err)
		leaf, err := root.newLeaf(identityUri, bothUsages)
		require.NoError(t, err)
		roots := x509.NewCertPool()
		roots.AddCert(root.cert)

		err = CheckUsableCertificate([]*x509.Certificate{leaf}, roots, trustDomains, "identity/id1", time.Now())

		require.NoError(t, err)
	})

	t.Run("accepts a certificate issued by an intermediate in the chain", func(t *testing.T) {
		root, err := newTestCa("root", nil)
		require.NoError(t, err)
		intermediate, err := newTestCa("intermediate", root)
		require.NoError(t, err)
		leaf, err := intermediate.newLeaf(identityUri, bothUsages)
		require.NoError(t, err)
		roots := x509.NewCertPool()
		roots.AddCert(root.cert)

		err = CheckUsableCertificate([]*x509.Certificate{leaf, intermediate.cert}, roots, trustDomains, "identity/id1", time.Now())

		require.NoError(t, err)
	})

	t.Run("rejects a certificate whose intermediate is not in the chain", func(t *testing.T) {
		root, err := newTestCa("root", nil)
		require.NoError(t, err)
		intermediate, err := newTestCa("intermediate", root)
		require.NoError(t, err)
		leaf, err := intermediate.newLeaf(identityUri, bothUsages)
		require.NoError(t, err)
		roots := x509.NewCertPool()
		roots.AddCert(root.cert)

		err = CheckUsableCertificate([]*x509.Certificate{leaf}, roots, trustDomains, "identity/id1", time.Now())

		require.ErrorContains(t, err, "does not chain to the network")
	})

	t.Run("rejects a certificate issued by another certificate authority", func(t *testing.T) {
		root, err := newTestCa("root", nil)
		require.NoError(t, err)
		other, err := newTestCa("third party", nil)
		require.NoError(t, err)
		leaf, err := other.newLeaf(identityUri, bothUsages)
		require.NoError(t, err)
		roots := x509.NewCertPool()
		roots.AddCert(root.cert)

		err = CheckUsableCertificate([]*x509.Certificate{leaf}, roots, trustDomains, "identity/id1", time.Now())

		require.ErrorContains(t, err, "does not chain to the network")
	})

	t.Run("rejects an expired certificate", func(t *testing.T) {
		root, err := newTestCa("root", nil)
		require.NoError(t, err)
		leaf, err := root.newLeaf(identityUri, bothUsages)
		require.NoError(t, err)
		roots := x509.NewCertPool()
		roots.AddCert(root.cert)

		err = CheckUsableCertificate([]*x509.Certificate{leaf}, roots, trustDomains, "identity/id1", time.Now().Add(2*time.Hour))

		require.ErrorContains(t, err, "does not chain to the network")
	})

	t.Run("rejects a certificate without serverAuth", func(t *testing.T) {
		root, err := newTestCa("root", nil)
		require.NoError(t, err)
		leaf, err := root.newLeaf(identityUri, []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth})
		require.NoError(t, err)
		roots := x509.NewCertPool()
		roots.AddCert(root.cert)

		err = CheckUsableCertificate([]*x509.Certificate{leaf}, roots, trustDomains, "identity/id1", time.Now())

		require.ErrorContains(t, err, "serverAuth")
	})

	t.Run("rejects a certificate without clientAuth", func(t *testing.T) {
		root, err := newTestCa("root", nil)
		require.NoError(t, err)
		leaf, err := root.newLeaf(identityUri, []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth})
		require.NoError(t, err)
		roots := x509.NewCertPool()
		roots.AddCert(root.cert)

		err = CheckUsableCertificate([]*x509.Certificate{leaf}, roots, trustDomains, "identity/id1", time.Now())

		require.ErrorContains(t, err, "clientAuth")
	})

	t.Run("rejects a certificate with no extended key usage", func(t *testing.T) {
		root, err := newTestCa("root", nil)
		require.NoError(t, err)
		leaf, err := root.newLeaf(identityUri, nil)
		require.NoError(t, err)
		roots := x509.NewCertPool()
		roots.AddCert(root.cert)

		err = CheckUsableCertificate([]*x509.Certificate{leaf}, roots, trustDomains, "identity/id1", time.Now())

		require.ErrorContains(t, err, "extended key usage")
	})

	t.Run("rejects a certificate with no SPIFFE ID", func(t *testing.T) {
		root, err := newTestCa("root", nil)
		require.NoError(t, err)
		leaf, err := root.newLeaf(nil, bothUsages)
		require.NoError(t, err)
		roots := x509.NewCertPool()
		roots.AddCert(root.cert)

		err = CheckUsableCertificate([]*x509.Certificate{leaf}, roots, trustDomains, "identity/id1", time.Now())

		require.ErrorContains(t, err, "no SPIFFE ID")
	})

	t.Run("rejects a certificate that names another identity", func(t *testing.T) {
		root, err := newTestCa("root", nil)
		require.NoError(t, err)
		leaf, err := root.newLeaf([]string{"spiffe://network.example.com/identity/id2"}, bothUsages)
		require.NoError(t, err)
		roots := x509.NewCertPool()
		roots.AddCert(root.cert)

		err = CheckUsableCertificate([]*x509.Certificate{leaf}, roots, trustDomains, "identity/id1", time.Now())

		require.ErrorContains(t, err, "identity/id2")
	})

	t.Run("rejects a router certificate with the identity's id", func(t *testing.T) {
		root, err := newTestCa("root", nil)
		require.NoError(t, err)
		leaf, err := root.newLeaf([]string{"spiffe://network.example.com/router/id1"}, bothUsages)
		require.NoError(t, err)
		roots := x509.NewCertPool()
		roots.AddCert(root.cert)

		err = CheckUsableCertificate([]*x509.Certificate{leaf}, roots, trustDomains, "identity/id1", time.Now())

		require.ErrorContains(t, err, "router/id1")
	})

	t.Run("rejects an empty chain", func(t *testing.T) {
		roots := x509.NewCertPool()

		err := CheckUsableCertificate(nil, roots, trustDomains, "identity/id1", time.Now())

		require.Error(t, err)
	})

	t.Run("rejects a missing root pool", func(t *testing.T) {
		root, err := newTestCa("root", nil)
		require.NoError(t, err)
		leaf, err := root.newLeaf(identityUri, bothUsages)
		require.NoError(t, err)

		err = CheckUsableCertificate([]*x509.Certificate{leaf}, nil, trustDomains, "identity/id1", time.Now())

		require.Error(t, err)
	})
}
