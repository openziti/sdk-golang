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
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"math/big"
	"net/url"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/stretchr/testify/require"
)

const (
	testDialerSpiffeId = "spiffe://network.example.com/identity/dialer1"
	testHostSpiffeId   = "spiffe://network.example.com/identity/host1"
)

// newSigningLeaf returns a certificate for key, signed by ca, that carries uri as its SPIFFE ID
// and usages as its extended key usages.
func (ca *testCa) newSigningLeaf(key crypto.Signer, uri string, usages []x509.ExtKeyUsage) (*tls.Certificate, error) {
	parsed, err := url.Parse(uri)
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
		URIs:         []*url.URL{parsed},
	}

	der, err := x509.CreateCertificate(rand.Reader, template, ca.cert, key.Public(), ca.key)
	if err != nil {
		return nil, err
	}

	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, err
	}

	return &tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key, Leaf: leaf}, nil
}

// peerJwtFixture holds a dialer's certificate, the content of the dialer's peer-signed JWT, and
// a host's check of it. The content and the check agree with each other.
type peerJwtFixture struct {
	ca      *testCa
	key     *ecdsa.PrivateKey
	cert    *tls.Certificate
	content *PeerJwt
	check   *PeerJwtCheck
}

func newPeerJwtFixture() (*peerJwtFixture, error) {
	ca, err := newTestCa("root", nil)
	if err != nil {
		return nil, err
	}

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}

	cert, err := ca.newSigningLeaf(key, testDialerSpiffeId, []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth})
	if err != nil {
		return nil, err
	}

	publicKey := make([]byte, PeerPublicKeyBytes)
	if _, err = rand.Read(publicKey); err != nil {
		return nil, err
	}

	roots := x509.NewCertPool()
	roots.AddCert(ca.cert)
	now := time.Now()

	return &peerJwtFixture{
		ca:   ca,
		key:  key,
		cert: cert,
		content: &PeerJwt{
			Role:      RoleDialer,
			Endpoint:  "identity/dialer1",
			Peer:      "identity/host1",
			Mode:      ModeLibsodium,
			PublicKey: publicKey,
			DialNonce: "nonce-0123456789abcdef",
			CircuitId: "circuit1",
			ServiceId: "service1",
			Now:       now,
		},
		check: &PeerJwtCheck{
			Roots:        roots,
			TrustDomains: []string{"network.example.com"},
			Role:         RoleDialer,
			Peer:         "identity/dialer1",
			Endpoint:     "identity/host1",
			Mode:         ModeLibsodium,
			CircuitId:    "circuit1",
			ServiceId:    "service1",
			DialNonce:    "nonce-0123456789abcdef",
			Now:          now,
		},
	}, nil
}

// asHost turns the fixture into a host's peer-signed JWT and a dialer's check of it.
func (self *peerJwtFixture) asHost() error {
	cert, err := self.ca.newSigningLeaf(self.key, testHostSpiffeId, []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth})
	if err != nil {
		return err
	}

	dialerKey := make([]byte, PeerPublicKeyBytes)
	if _, err = rand.Read(dialerKey); err != nil {
		return err
	}

	self.cert = cert
	self.content.Role = RoleHost
	self.content.Endpoint = "identity/host1"
	self.content.Peer = "identity/dialer1"
	self.content.PeerPublicKey = dialerKey
	self.check.Role = RoleHost
	self.check.Peer = "identity/host1"
	self.check.Endpoint = "identity/dialer1"
	self.check.PublicKey = dialerKey
	return nil
}

// useKey replaces the fixture's certificate with one for key.
func (self *peerJwtFixture) useKey(key crypto.Signer) error {
	cert, err := self.ca.newSigningLeaf(key, testDialerSpiffeId, []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth})
	if err != nil {
		return err
	}
	self.cert = cert
	return nil
}

// signAndVerify signs the fixture's content and verifies the result against the fixture's check.
func (self *peerJwtFixture) signAndVerify() (*PeerClaims, error) {
	token, err := SignPeerJwt(self.cert, self.content)
	if err != nil {
		return nil, err
	}
	return VerifyPeerJwt(token, self.check)
}

// claims returns the claims SignPeerJwt writes for the fixture's content.
func (self *peerJwtFixture) claims() *PeerClaims {
	return &PeerClaims{
		RegisteredClaims: jwt.RegisteredClaims{
			Issuer:    testDialerSpiffeId,
			Subject:   self.content.Endpoint,
			Audience:  jwt.ClaimStrings{self.content.Peer},
			IssuedAt:  jwt.NewNumericDate(self.content.Now),
			ExpiresAt: jwt.NewNumericDate(self.content.Now.Add(PeerJwtDuration)),
		},
		Role:      PeerRoleInitiator,
		Mode:      self.content.Mode,
		PublicKey: base64.RawURLEncoding.EncodeToString(self.content.PublicKey),
		DialNonce: self.content.DialNonce,
		CircuitId: self.content.CircuitId,
		ServiceId: self.content.ServiceId,
	}
}

// chainHeader returns the x5c header value for the fixture's certificate repeated count times.
func (self *peerJwtFixture) chainHeader(count int) []string {
	chain := make([]string, 0, count)
	for i := 0; i < count; i++ {
		chain = append(chain, base64.StdEncoding.EncodeToString(self.cert.Certificate[0]))
	}
	return chain
}

// signToken signs claims with the fixture's key under typ and chain. A nil chain leaves the x5c
// header out.
func (self *peerJwtFixture) signToken(claims *PeerClaims, typ string, chain []string) (string, error) {
	token := jwt.NewWithClaims(jwt.SigningMethodES256, claims)
	token.Header[peerJwtTypeHeader] = typ
	if chain != nil {
		token.Header[peerJwtChainHeader] = chain
	}
	return token.SignedString(self.key)
}

func Test_PeerJwt(t *testing.T) {
	t.Run("a host accepts a dialer's JWT", func(t *testing.T) {
		fixture, err := newPeerJwtFixture()
		require.NoError(t, err)

		claims, err := fixture.signAndVerify()

		require.NoError(t, err)
		publicKey, err := claims.DecodePublicKey()
		require.NoError(t, err)
		require.Equal(t, fixture.content.PublicKey, publicKey)
		require.Equal(t, testDialerSpiffeId, claims.Issuer)
		require.Equal(t, PeerRoleInitiator, claims.Role)
		require.Equal(t, "ES256", claims.Algorithm)
		require.Equal(t, fixture.cert.Leaf.Raw, claims.Leaf.Raw)
		require.Empty(t, claims.PeerPublicKey)
	})

	t.Run("a dialer accepts a host's JWT that returns the dialer's public key", func(t *testing.T) {
		fixture, err := newPeerJwtFixture()
		require.NoError(t, err)
		require.NoError(t, fixture.asHost())

		claims, err := fixture.signAndVerify()

		require.NoError(t, err)
		require.Equal(t, PeerRoleTerminator, claims.Role)
		require.Equal(t, testHostSpiffeId, claims.Issuer)
	})

	t.Run("signs with PS256 for an RSA certificate", func(t *testing.T) {
		fixture, err := newPeerJwtFixture()
		require.NoError(t, err)
		key, err := rsa.GenerateKey(rand.Reader, 2048)
		require.NoError(t, err)
		require.NoError(t, fixture.useKey(key))

		claims, err := fixture.signAndVerify()

		require.NoError(t, err)
		require.Equal(t, "PS256", claims.Algorithm)
	})

	t.Run("signs with ES384 for a P-384 certificate", func(t *testing.T) {
		fixture, err := newPeerJwtFixture()
		require.NoError(t, err)
		key, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
		require.NoError(t, err)
		require.NoError(t, fixture.useKey(key))

		claims, err := fixture.signAndVerify()

		require.NoError(t, err)
		require.Equal(t, "ES384", claims.Algorithm)
	})

	t.Run("signs with ES512 for a P-521 certificate", func(t *testing.T) {
		fixture, err := newPeerJwtFixture()
		require.NoError(t, err)
		key, err := ecdsa.GenerateKey(elliptic.P521(), rand.Reader)
		require.NoError(t, err)
		require.NoError(t, fixture.useKey(key))

		claims, err := fixture.signAndVerify()

		require.NoError(t, err)
		require.Equal(t, "ES512", claims.Algorithm)
	})

	t.Run("carries the certificate chain with the leaf first", func(t *testing.T) {
		fixture, err := newPeerJwtFixture()
		require.NoError(t, err)
		intermediate, err := newTestCa("intermediate", fixture.ca)
		require.NoError(t, err)
		cert, err := intermediate.newSigningLeaf(fixture.key, testDialerSpiffeId, []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth})
		require.NoError(t, err)
		cert.Certificate = append(cert.Certificate, intermediate.cert.Raw)
		fixture.cert = cert

		_, err = fixture.signAndVerify()

		require.NoError(t, err)
	})
}

func Test_SignPeerJwt(t *testing.T) {
	t.Run("refuses a chain of more than eight certificates", func(t *testing.T) {
		fixture, err := newPeerJwtFixture()
		require.NoError(t, err)
		for len(fixture.cert.Certificate) <= MaxChainCertificates {
			fixture.cert.Certificate = append(fixture.cert.Certificate, fixture.ca.cert.Raw)
		}

		_, err = SignPeerJwt(fixture.cert, fixture.content)

		require.Equal(t, LocalCertificateChainTooLarge, NameOf(err))
	})

	t.Run("refuses a chain of more than 32 KiB", func(t *testing.T) {
		fixture, err := newPeerJwtFixture()
		require.NoError(t, err)
		fixture.cert.Certificate = append(fixture.cert.Certificate, make([]byte, MaxChainBytes))

		_, err = SignPeerJwt(fixture.cert, fixture.content)

		require.Equal(t, LocalCertificateChainTooLarge, NameOf(err))
	})

	t.Run("refuses a certificate with no SPIFFE ID", func(t *testing.T) {
		fixture, err := newPeerJwtFixture()
		require.NoError(t, err)
		leaf, err := fixture.ca.newLeaf(nil, bothUsages)
		require.NoError(t, err)
		fixture.cert = &tls.Certificate{Certificate: [][]byte{leaf.Raw}, PrivateKey: fixture.key, Leaf: leaf}

		_, err = SignPeerJwt(fixture.cert, fixture.content)

		require.Equal(t, LocalCryptoProviderError, NameOf(err))
	})
}

func Test_VerifyPeerJwt_Token(t *testing.T) {
	t.Run("names a missing JWT", func(t *testing.T) {
		fixture, err := newPeerJwtFixture()
		require.NoError(t, err)

		_, err = VerifyPeerJwt("", fixture.check)

		require.Equal(t, PeerTokenMissing, NameOf(err))
	})

	t.Run("names data that is not a JWT", func(t *testing.T) {
		fixture, err := newPeerJwtFixture()
		require.NoError(t, err)

		_, err = VerifyPeerJwt("application data", fixture.check)

		require.Equal(t, PeerTokenMissing, NameOf(err))
	})

	t.Run("rejects a JWT of another type", func(t *testing.T) {
		fixture, err := newPeerJwtFixture()
		require.NoError(t, err)
		token, err := fixture.signToken(fixture.claims(), "JWT", fixture.chainHeader(1))
		require.NoError(t, err)

		_, err = VerifyPeerJwt(token, fixture.check)

		require.Equal(t, PeerTokenMissing, NameOf(err))
	})

	t.Run("accepts a JWT built outside SignPeerJwt with the same content", func(t *testing.T) {
		fixture, err := newPeerJwtFixture()
		require.NoError(t, err)
		token, err := fixture.signToken(fixture.claims(), PeerJwtType, fixture.chainHeader(1))
		require.NoError(t, err)

		_, err = VerifyPeerJwt(token, fixture.check)

		require.NoError(t, err)
	})

	t.Run("rejects a signature by a key other than the leaf's", func(t *testing.T) {
		fixture, err := newPeerJwtFixture()
		require.NoError(t, err)
		chain := fixture.chainHeader(1)
		fixture.key, err = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		require.NoError(t, err)
		token, err := fixture.signToken(fixture.claims(), PeerJwtType, chain)
		require.NoError(t, err)

		_, err = VerifyPeerJwt(token, fixture.check)

		require.Equal(t, PeerTokenInvalid, NameOf(err))
	})

	t.Run("rejects a signing method off the list", func(t *testing.T) {
		fixture, err := newPeerJwtFixture()
		require.NoError(t, err)
		unsigned := jwt.NewWithClaims(jwt.SigningMethodHS256, fixture.claims())
		unsigned.Header[peerJwtTypeHeader] = PeerJwtType
		unsigned.Header[peerJwtChainHeader] = fixture.chainHeader(1)
		token, err := unsigned.SignedString(fixture.cert.Certificate[0])
		require.NoError(t, err)

		_, err = VerifyPeerJwt(token, fixture.check)

		require.Equal(t, PeerTokenInvalid, NameOf(err))
	})

	t.Run("rejects a signing method that does not fit the leaf key", func(t *testing.T) {
		fixture, err := newPeerJwtFixture()
		require.NoError(t, err)
		key, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
		require.NoError(t, err)
		require.NoError(t, fixture.useKey(key))
		unsigned := jwt.NewWithClaims(jwt.SigningMethodES256, fixture.claims())
		unsigned.Header[peerJwtTypeHeader] = PeerJwtType
		unsigned.Header[peerJwtChainHeader] = fixture.chainHeader(1)
		token, err := unsigned.SignedString(fixture.key)
		require.NoError(t, err)

		_, err = VerifyPeerJwt(token, fixture.check)

		require.Equal(t, PeerTokenInvalid, NameOf(err))
	})

	t.Run("rejects an expired JWT", func(t *testing.T) {
		fixture, err := newPeerJwtFixture()
		require.NoError(t, err)
		fixture.check.Now = fixture.content.Now.Add(PeerJwtDuration + time.Second)

		_, err = fixture.signAndVerify()

		require.Equal(t, PeerTokenInvalid, NameOf(err))
		require.ErrorIs(t, err, jwt.ErrTokenExpired)
	})

	t.Run("rejects a JWT with no expiry", func(t *testing.T) {
		fixture, err := newPeerJwtFixture()
		require.NoError(t, err)
		claims := fixture.claims()
		claims.ExpiresAt = nil
		token, err := fixture.signToken(claims, PeerJwtType, fixture.chainHeader(1))
		require.NoError(t, err)

		_, err = VerifyPeerJwt(token, fixture.check)

		require.Equal(t, PeerTokenInvalid, NameOf(err))
	})

	t.Run("rejects the role of the endpoint's own side", func(t *testing.T) {
		fixture, err := newPeerJwtFixture()
		require.NoError(t, err)
		fixture.content.Role = RoleHost

		_, err = fixture.signAndVerify()

		require.Equal(t, PeerTokenInvalid, NameOf(err))
	})

	t.Run("rejects another mode", func(t *testing.T) {
		fixture, err := newPeerJwtFixture()
		require.NoError(t, err)
		fixture.content.Mode = "tls13"

		_, err = fixture.signAndVerify()

		require.Equal(t, PeerTokenInvalid, NameOf(err))
	})

	t.Run("rejects a public key of the wrong size", func(t *testing.T) {
		fixture, err := newPeerJwtFixture()
		require.NoError(t, err)
		fixture.content.PublicKey = fixture.content.PublicKey[:16]

		_, err = fixture.signAndVerify()

		require.Equal(t, PeerTokenInvalid, NameOf(err))
	})

	t.Run("a dialer rejects a host's JWT that returns another public key", func(t *testing.T) {
		fixture, err := newPeerJwtFixture()
		require.NoError(t, err)
		require.NoError(t, fixture.asHost())
		fixture.content.PeerPublicKey = fixture.content.PublicKey

		_, err = fixture.signAndVerify()

		require.Equal(t, PeerTokenInvalid, NameOf(err))
	})

	t.Run("a dialer rejects a host's JWT that returns no public key", func(t *testing.T) {
		fixture, err := newPeerJwtFixture()
		require.NoError(t, err)
		require.NoError(t, fixture.asHost())
		fixture.content.PeerPublicKey = nil

		_, err = fixture.signAndVerify()

		require.Equal(t, PeerTokenInvalid, NameOf(err))
	})

	t.Run("a host rejects a dialer's JWT that returns a public key", func(t *testing.T) {
		fixture, err := newPeerJwtFixture()
		require.NoError(t, err)
		fixture.content.PeerPublicKey = fixture.content.PublicKey

		_, err = fixture.signAndVerify()

		require.Equal(t, PeerTokenInvalid, NameOf(err))
	})
}

func Test_VerifyPeerJwt_Certificate(t *testing.T) {
	t.Run("names a JWT with no certificate chain", func(t *testing.T) {
		fixture, err := newPeerJwtFixture()
		require.NoError(t, err)
		token, err := fixture.signToken(fixture.claims(), PeerJwtType, nil)
		require.NoError(t, err)

		_, err = VerifyPeerJwt(token, fixture.check)

		require.Equal(t, PeerCertificateMissing, NameOf(err))
	})

	t.Run("rejects a chain of more than eight certificates", func(t *testing.T) {
		fixture, err := newPeerJwtFixture()
		require.NoError(t, err)
		token, err := fixture.signToken(fixture.claims(), PeerJwtType, fixture.chainHeader(MaxChainCertificates+1))
		require.NoError(t, err)

		_, err = VerifyPeerJwt(token, fixture.check)

		require.Equal(t, PeerCertificateInvalid, NameOf(err))
		require.ErrorContains(t, err, "the limit is 8")
	})

	t.Run("rejects a chain of more than 32 KiB before it parses a certificate", func(t *testing.T) {
		fixture, err := newPeerJwtFixture()
		require.NoError(t, err)
		chain := append(fixture.chainHeader(1), base64.StdEncoding.EncodeToString(make([]byte, MaxChainBytes)))
		token, err := fixture.signToken(fixture.claims(), PeerJwtType, chain)
		require.NoError(t, err)

		_, err = VerifyPeerJwt(token, fixture.check)

		require.Equal(t, PeerCertificateInvalid, NameOf(err))
		require.ErrorContains(t, err, "the limit is 32768")
	})

	t.Run("rejects a chain that is not certificates", func(t *testing.T) {
		fixture, err := newPeerJwtFixture()
		require.NoError(t, err)
		token, err := fixture.signToken(fixture.claims(), PeerJwtType, []string{"bm90IGEgY2VydGlmaWNhdGU="})
		require.NoError(t, err)

		_, err = VerifyPeerJwt(token, fixture.check)

		require.Equal(t, PeerCertificateInvalid, NameOf(err))
	})

	t.Run("rejects a certificate that does not chain to the network", func(t *testing.T) {
		fixture, err := newPeerJwtFixture()
		require.NoError(t, err)
		fixture.ca, err = newTestCa("another root", nil)
		require.NoError(t, err)
		require.NoError(t, fixture.useKey(fixture.key))

		_, err = fixture.signAndVerify()

		require.Equal(t, PeerCertificateInvalid, NameOf(err))
	})

	t.Run("rejects a dialer's certificate without the client usage", func(t *testing.T) {
		fixture, err := newPeerJwtFixture()
		require.NoError(t, err)
		fixture.cert, err = fixture.ca.newSigningLeaf(fixture.key, testDialerSpiffeId, []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth})
		require.NoError(t, err)

		_, err = fixture.signAndVerify()

		require.Equal(t, PeerCertificateInvalid, NameOf(err))
	})

	t.Run("rejects a host's certificate without the server usage", func(t *testing.T) {
		fixture, err := newPeerJwtFixture()
		require.NoError(t, err)
		require.NoError(t, fixture.asHost())
		fixture.cert, err = fixture.ca.newSigningLeaf(fixture.key, testHostSpiffeId, []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth})
		require.NoError(t, err)

		_, err = fixture.signAndVerify()

		require.Equal(t, PeerCertificateInvalid, NameOf(err))
	})

	t.Run("rejects a certificate that names another endpoint", func(t *testing.T) {
		fixture, err := newPeerJwtFixture()
		require.NoError(t, err)
		fixture.cert, err = fixture.ca.newSigningLeaf(fixture.key, "spiffe://network.example.com/identity/mallory", []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth})
		require.NoError(t, err)

		_, err = fixture.signAndVerify()

		require.Equal(t, PeerIdentityMismatch, NameOf(err))
	})

	t.Run("rejects a certificate from a trust domain outside the network", func(t *testing.T) {
		fixture, err := newPeerJwtFixture()
		require.NoError(t, err)
		fixture.check.TrustDomains = []string{"other.example.com"}

		_, err = fixture.signAndVerify()

		require.Equal(t, PeerIdentityMismatch, NameOf(err))
	})

	t.Run("rejects an issuer that is not the SPIFFE ID of the certificate", func(t *testing.T) {
		fixture, err := newPeerJwtFixture()
		require.NoError(t, err)
		claims := fixture.claims()
		claims.Issuer = testHostSpiffeId
		token, err := fixture.signToken(claims, PeerJwtType, fixture.chainHeader(1))
		require.NoError(t, err)

		_, err = VerifyPeerJwt(token, fixture.check)

		require.Equal(t, PeerIdentityMismatch, NameOf(err))
	})
}

func Test_VerifyPeerJwt_Circuit(t *testing.T) {
	t.Run("rejects another subject", func(t *testing.T) {
		fixture, err := newPeerJwtFixture()
		require.NoError(t, err)
		fixture.content.Endpoint = "identity/mallory"

		_, err = fixture.signAndVerify()

		require.Equal(t, PeerNotAuthorized, NameOf(err))
	})

	t.Run("rejects another audience", func(t *testing.T) {
		fixture, err := newPeerJwtFixture()
		require.NoError(t, err)
		fixture.content.Peer = "identity/host2"

		_, err = fixture.signAndVerify()

		require.Equal(t, PeerNotAuthorized, NameOf(err))
	})

	t.Run("rejects another circuit", func(t *testing.T) {
		fixture, err := newPeerJwtFixture()
		require.NoError(t, err)
		fixture.content.CircuitId = "circuit2"

		_, err = fixture.signAndVerify()

		require.Equal(t, PeerNotAuthorized, NameOf(err))
	})

	t.Run("rejects another service", func(t *testing.T) {
		fixture, err := newPeerJwtFixture()
		require.NoError(t, err)
		fixture.content.ServiceId = "service2"

		_, err = fixture.signAndVerify()

		require.Equal(t, PeerNotAuthorized, NameOf(err))
	})

	t.Run("rejects another dial nonce", func(t *testing.T) {
		fixture, err := newPeerJwtFixture()
		require.NoError(t, err)
		fixture.content.DialNonce = "nonce-fedcba9876543210"

		_, err = fixture.signAndVerify()

		require.Equal(t, PeerNotAuthorized, NameOf(err))
	})

	t.Run("rejects a check with no circuit to compare with", func(t *testing.T) {
		fixture, err := newPeerJwtFixture()
		require.NoError(t, err)
		fixture.content.DialNonce = ""
		fixture.check.DialNonce = ""

		_, err = fixture.signAndVerify()

		require.Equal(t, PeerNotAuthorized, NameOf(err))
	})
}
