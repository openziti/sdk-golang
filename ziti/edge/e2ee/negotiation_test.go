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
	"crypto/tls"
	"crypto/x509"
	"errors"
	"regexp"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// newNegotiationFixture returns a dialer's Negotiation that agrees with the claims of a new
// circuitJwtFixture, apart from the dial nonce, which each Offer generates.
func newNegotiationFixture() (*Negotiation, *circuitJwtFixture, error) {
	fixture, err := newCircuitJwtFixture()
	if err != nil {
		return nil, nil, err
	}

	return &Negotiation{
		SupportedModes: []string{"tls13", "libsodium"},
		AllowLegacy:    true,
		Endpoint:       "identity/dialer1",
		ServiceId:      "service1",
		Keyfunc:        fixture.keyFunc,
		Now:            fixedTime(fixture.check.Now),
	}, fixture, nil
}

// fixedTime returns a clock that always returns the given time.
func fixedTime(at time.Time) func() time.Time {
	return func() time.Time { return at }
}

// replyHeaders returns the headers an edge router sends for the fixture's circuit: the mode of
// the claims and the signed Circuit JWT.
func replyHeaders(fixture *circuitJwtFixture) (map[int32][]byte, error) {
	token, err := fixture.sign()
	if err != nil {
		return nil, err
	}

	return map[int32][]byte{
		determinedModeHeader: []byte(fixture.claims.Mode),
		circuitJwtHeader:     []byte(token),
	}, nil
}

// certificateSource returns the certificate and the error it holds.
type certificateSource struct {
	cert *tls.Certificate
	err  error
}

func (self *certificateSource) get() (*tls.Certificate, error) {
	return self.cert, self.err
}

// rootsSource returns the pool it holds.
type rootsSource struct {
	roots *x509.CertPool
}

func (self *rootsSource) get() *x509.CertPool {
	return self.roots
}

func Test_Negotiation_certificate(t *testing.T) {
	t.Run("returns Certificate when GetCertificate is not set", func(t *testing.T) {
		boundWith := &tls.Certificate{}
		negotiation := &Negotiation{Certificate: boundWith}

		result := negotiation.certificate()

		require.Same(t, boundWith, result)
	})

	t.Run("returns the certificate GetCertificate returns at each call", func(t *testing.T) {
		boundWith := &tls.Certificate{}
		extended := &tls.Certificate{}
		source := &certificateSource{cert: boundWith}
		negotiation := &Negotiation{Certificate: boundWith, GetCertificate: source.get}
		first := negotiation.certificate()
		source.cert = extended

		second := negotiation.certificate()

		require.Same(t, boundWith, first)
		require.Same(t, extended, second, "a host must present its current certificate, not the one it bound with")
	})

	t.Run("returns Certificate when GetCertificate fails", func(t *testing.T) {
		boundWith := &tls.Certificate{}
		source := &certificateSource{err: errors.New("no usable certificate")}
		negotiation := &Negotiation{Certificate: boundWith, GetCertificate: source.get}

		result := negotiation.certificate()

		require.Same(t, boundWith, result)
	})

	t.Run("returns Certificate when GetCertificate returns nil", func(t *testing.T) {
		boundWith := &tls.Certificate{}
		source := &certificateSource{}
		negotiation := &Negotiation{Certificate: boundWith, GetCertificate: source.get}

		result := negotiation.certificate()

		require.Same(t, boundWith, result)
	})
}

func Test_Negotiation_roots(t *testing.T) {
	t.Run("returns Roots when GetRoots is not set", func(t *testing.T) {
		boundWith := x509.NewCertPool()
		negotiation := &Negotiation{Roots: boundWith}

		result := negotiation.roots()

		require.Same(t, boundWith, result)
	})

	t.Run("returns the pool GetRoots returns at each call", func(t *testing.T) {
		boundWith := x509.NewCertPool()
		extended := x509.NewCertPool()
		source := &rootsSource{roots: boundWith}
		negotiation := &Negotiation{Roots: boundWith, GetRoots: source.get}
		first := negotiation.roots()
		source.roots = extended

		second := negotiation.roots()

		require.Same(t, boundWith, first)
		require.Same(t, extended, second, "a host must verify a peer against its current CA bundle, not the one it bound with")
	})

	t.Run("returns Roots when GetRoots returns nil", func(t *testing.T) {
		boundWith := x509.NewCertPool()
		source := &rootsSource{}
		negotiation := &Negotiation{Roots: boundWith, GetRoots: source.get}

		result := negotiation.roots()

		require.Same(t, boundWith, result)
	})
}

func Test_NewDialNonce(t *testing.T) {
	t.Run("returns 22 characters the controller accepts", func(t *testing.T) {
		nonce, err := NewDialNonce()

		require.NoError(t, err)
		require.Regexp(t, regexp.MustCompile(`^[A-Za-z0-9_-]{22}$`), nonce)
	})

	t.Run("returns a different value on each call", func(t *testing.T) {
		first, err := NewDialNonce()
		require.NoError(t, err)

		second, err := NewDialNonce()

		require.NoError(t, err)
		require.NotEqual(t, first, second)
	})
}

func Test_Negotiation_NewOffer(t *testing.T) {
	t.Run("a dialer sends its modes and a dial nonce to a capable edge router", func(t *testing.T) {
		negotiation, _, err := newNegotiationFixture()
		require.NoError(t, err)
		headers := map[int32][]byte{}

		offer, err := negotiation.NewOffer(RoleDialer, true)
		require.NoError(t, err)
		offer.ApplyTo(headers)

		require.Equal(t, "tls13,libsodium", string(headers[supportedModesHeader]))
		require.NotEmpty(t, offer.DialNonce())
		require.Equal(t, offer.DialNonce(), string(headers[dialNonceHeader]))
	})

	t.Run("a host sends its modes and no dial nonce", func(t *testing.T) {
		negotiation, _, err := newNegotiationFixture()
		require.NoError(t, err)
		headers := map[int32][]byte{}

		offer, err := negotiation.NewOffer(RoleHost, true)
		require.NoError(t, err)
		offer.ApplyTo(headers)

		require.Equal(t, "tls13,libsodium", string(headers[supportedModesHeader]))
		require.NotContains(t, headers, dialNonceHeader)
	})

	t.Run("two offers carry different dial nonces", func(t *testing.T) {
		negotiation, _, err := newNegotiationFixture()
		require.NoError(t, err)

		first, err := negotiation.NewOffer(RoleDialer, true)
		require.NoError(t, err)
		second, err := negotiation.NewOffer(RoleDialer, true)
		require.NoError(t, err)

		require.NotEqual(t, first.DialNonce(), second.DialNonce())
	})

	t.Run("sends nothing to an edge router that does not implement E2EE", func(t *testing.T) {
		negotiation, _, err := newNegotiationFixture()
		require.NoError(t, err)
		headers := map[int32][]byte{}

		offer, err := negotiation.NewOffer(RoleDialer, false)
		require.NoError(t, err)
		offer.ApplyTo(headers)

		require.Empty(t, headers)
		require.Empty(t, offer.Modes())
	})

	t.Run("sends nothing when the endpoint supports no allowed mode", func(t *testing.T) {
		negotiation, _, err := newNegotiationFixture()
		require.NoError(t, err)
		negotiation.SupportedModes = nil
		headers := map[int32][]byte{}

		offer, err := negotiation.NewOffer(RoleDialer, true)
		require.NoError(t, err)
		offer.ApplyTo(headers)

		require.Empty(t, headers)
	})

	t.Run("fails when the edge router does not implement E2EE and Legacy E2EE is not allowed", func(t *testing.T) {
		negotiation, _, err := newNegotiationFixture()
		require.NoError(t, err)
		negotiation.AllowLegacy = false

		_, err = negotiation.NewOffer(RoleDialer, false)

		require.ErrorIs(t, err, ErrRouterNotCapable)
	})

	t.Run("reports whether the network allows Legacy E2EE", func(t *testing.T) {
		negotiation, _, err := newNegotiationFixture()
		require.NoError(t, err)
		negotiation.AllowLegacy = false

		offer, err := negotiation.NewOffer(RoleDialer, true)

		require.NoError(t, err)
		require.False(t, offer.AllowsLegacy())
	})
}

func Test_Offer_Check(t *testing.T) {
	t.Run("a dialer accepts an offered mode with a Circuit JWT for its dial", func(t *testing.T) {
		negotiation, fixture, err := newNegotiationFixture()
		require.NoError(t, err)
		offer, err := negotiation.NewOffer(RoleDialer, true)
		require.NoError(t, err)
		fixture.claims.DialNonce = offer.DialNonce()
		headers, err := replyHeaders(fixture)
		require.NoError(t, err)

		circuit, err := offer.Check(headers, "circuit1")

		require.NoError(t, err)
		require.Equal(t, "tls13", circuit.Mode)
		require.Equal(t, "circuit1", circuit.Id)
		require.Equal(t, "identity/host1", circuit.Claims.Peer(RoleDialer))
	})

	t.Run("a host accepts an offered mode with a Circuit JWT that names it", func(t *testing.T) {
		negotiation, fixture, err := newNegotiationFixture()
		require.NoError(t, err)
		negotiation.Endpoint = "identity/host1"
		offer, err := negotiation.NewOffer(RoleHost, true)
		require.NoError(t, err)
		headers, err := replyHeaders(fixture)
		require.NoError(t, err)

		circuit, err := offer.Check(headers, "circuit1")

		require.NoError(t, err)
		require.Equal(t, "tls13", circuit.Mode)
		require.Equal(t, "identity/dialer1", circuit.Claims.Peer(RoleHost))
	})

	t.Run("an offer that sent no modes lands on legacy without a Circuit JWT", func(t *testing.T) {
		negotiation, _, err := newNegotiationFixture()
		require.NoError(t, err)
		offer, err := negotiation.NewOffer(RoleDialer, false)
		require.NoError(t, err)

		circuit, err := offer.Check(map[int32][]byte{}, "circuit1")

		require.NoError(t, err)
		require.Equal(t, ModeLegacy, circuit.Mode)
		require.Nil(t, circuit.Claims)
	})

	t.Run("accepts the legacy mode when the network allows Legacy E2EE", func(t *testing.T) {
		negotiation, fixture, err := newNegotiationFixture()
		require.NoError(t, err)
		offer, err := negotiation.NewOffer(RoleDialer, true)
		require.NoError(t, err)
		fixture.claims.DialNonce = offer.DialNonce()
		fixture.claims.Mode = ModeLegacy
		headers, err := replyHeaders(fixture)
		require.NoError(t, err)

		circuit, err := offer.Check(headers, "circuit1")

		require.NoError(t, err)
		require.Equal(t, ModeLegacy, circuit.Mode)
	})

	t.Run("rejects the legacy mode when the network does not allow Legacy E2EE", func(t *testing.T) {
		negotiation, fixture, err := newNegotiationFixture()
		require.NoError(t, err)
		negotiation.AllowLegacy = false
		offer, err := negotiation.NewOffer(RoleDialer, true)
		require.NoError(t, err)
		fixture.claims.DialNonce = offer.DialNonce()
		fixture.claims.Mode = ModeLegacy
		headers, err := replyHeaders(fixture)
		require.NoError(t, err)

		_, err = offer.Check(headers, "circuit1")

		require.ErrorContains(t, err, "does not allow Legacy E2EE")
	})

	t.Run("rejects a reply with no Circuit JWT", func(t *testing.T) {
		negotiation, fixture, err := newNegotiationFixture()
		require.NoError(t, err)
		offer, err := negotiation.NewOffer(RoleDialer, true)
		require.NoError(t, err)
		fixture.claims.DialNonce = offer.DialNonce()
		headers, err := replyHeaders(fixture)
		require.NoError(t, err)
		delete(headers, circuitJwtHeader)

		_, err = offer.Check(headers, "circuit1")

		require.ErrorContains(t, err, "no Circuit JWT")
	})

	t.Run("rejects a reply with no mode", func(t *testing.T) {
		negotiation, fixture, err := newNegotiationFixture()
		require.NoError(t, err)
		offer, err := negotiation.NewOffer(RoleDialer, true)
		require.NoError(t, err)
		fixture.claims.DialNonce = offer.DialNonce()
		headers, err := replyHeaders(fixture)
		require.NoError(t, err)
		delete(headers, determinedModeHeader)

		_, err = offer.Check(headers, "circuit1")

		require.ErrorContains(t, err, "no E2EE mode")
	})

	t.Run("rejects a mode that was not offered", func(t *testing.T) {
		negotiation, fixture, err := newNegotiationFixture()
		require.NoError(t, err)
		negotiation.SupportedModes = []string{"libsodium"}
		offer, err := negotiation.NewOffer(RoleDialer, true)
		require.NoError(t, err)
		fixture.claims.DialNonce = offer.DialNonce()
		headers, err := replyHeaders(fixture)
		require.NoError(t, err)

		_, err = offer.Check(headers, "circuit1")

		require.ErrorContains(t, err, "was not offered")
	})

	t.Run("rejects a mode header that differs from the Circuit JWT", func(t *testing.T) {
		negotiation, fixture, err := newNegotiationFixture()
		require.NoError(t, err)
		offer, err := negotiation.NewOffer(RoleDialer, true)
		require.NoError(t, err)
		fixture.claims.DialNonce = offer.DialNonce()
		headers, err := replyHeaders(fixture)
		require.NoError(t, err)
		headers[determinedModeHeader] = []byte(ModeLegacy)

		_, err = offer.Check(headers, "circuit1")

		require.ErrorContains(t, err, "names mode")
	})

	t.Run("a dialer rejects a Circuit JWT with another dial nonce", func(t *testing.T) {
		negotiation, fixture, err := newNegotiationFixture()
		require.NoError(t, err)
		offer, err := negotiation.NewOffer(RoleDialer, true)
		require.NoError(t, err)
		headers, err := replyHeaders(fixture)
		require.NoError(t, err)

		_, err = offer.Check(headers, "circuit1")

		require.ErrorContains(t, err, "dial nonce")
	})

	t.Run("rejects a Circuit JWT for another circuit", func(t *testing.T) {
		negotiation, fixture, err := newNegotiationFixture()
		require.NoError(t, err)
		offer, err := negotiation.NewOffer(RoleDialer, true)
		require.NoError(t, err)
		fixture.claims.DialNonce = offer.DialNonce()
		headers, err := replyHeaders(fixture)
		require.NoError(t, err)

		_, err = offer.Check(headers, "circuit2")

		require.ErrorContains(t, err, "is for circuit")
	})

	t.Run("rejects a Circuit JWT for another service", func(t *testing.T) {
		negotiation, fixture, err := newNegotiationFixture()
		require.NoError(t, err)
		negotiation.ServiceId = "service2"
		offer, err := negotiation.NewOffer(RoleDialer, true)
		require.NoError(t, err)
		fixture.claims.DialNonce = offer.DialNonce()
		headers, err := replyHeaders(fixture)
		require.NoError(t, err)

		_, err = offer.Check(headers, "circuit1")

		require.ErrorContains(t, err, "is for service")
	})

	t.Run("rejects an expired Circuit JWT", func(t *testing.T) {
		negotiation, fixture, err := newNegotiationFixture()
		require.NoError(t, err)
		negotiation.Now = fixedTime(fixture.check.Now.Add(181 * time.Second))
		offer, err := negotiation.NewOffer(RoleDialer, true)
		require.NoError(t, err)
		fixture.claims.DialNonce = offer.DialNonce()
		headers, err := replyHeaders(fixture)
		require.NoError(t, err)

		_, err = offer.Check(headers, "circuit1")

		require.ErrorContains(t, err, "expired")
	})
}
