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
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/stretchr/testify/require"
)

// circuitJwtFixture holds a signing key with a Circuit JWT's claims and the check a dialer
// applies to them. A test changes one of the two before it signs.
type circuitJwtFixture struct {
	key    *ecdsa.PrivateKey
	claims *CircuitClaims
	check  *CircuitJwtCheck
}

// newCircuitJwtFixture returns claims and a dialer's check that agree with each other.
func newCircuitJwtFixture() (*circuitJwtFixture, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}

	now := time.Now()

	return &circuitJwtFixture{
		key: key,
		claims: &CircuitClaims{
			RegisteredClaims: jwt.RegisteredClaims{
				Issuer:    "https://ctrl.example.com:1280",
				Audience:  jwt.ClaimStrings{"identity/dialer1", "identity/host1"},
				IssuedAt:  jwt.NewNumericDate(now),
				ExpiresAt: jwt.NewNumericDate(now.Add(180 * time.Second)),
			},
			InitiatingIdentity:  "identity/dialer1",
			TerminatingIdentity: "identity/host1",
			ServiceId:           "service1",
			CircuitId:           "circuit1",
			DialNonce:           "nonce-0123456789abcdef",
			Mode:                "tls13",
		},
		check: &CircuitJwtCheck{
			Role:      RoleDialer,
			Endpoint:  "identity/dialer1",
			CircuitId: "circuit1",
			ServiceId: "service1",
			Mode:      "tls13",
			DialNonce: "nonce-0123456789abcdef",
			Now:       now,
		},
	}, nil
}

// sign returns the fixture's claims as a JWT signed with its key.
func (self *circuitJwtFixture) sign() (string, error) {
	return jwt.NewWithClaims(jwt.SigningMethodES256, self.claims).SignedString(self.key)
}

// keyFunc returns the fixture's public key for every JWT.
func (self *circuitJwtFixture) keyFunc(*jwt.Token) (any, error) {
	return &self.key.PublicKey, nil
}

func Test_VerifyCircuitJwt(t *testing.T) {
	t.Run("accepts a dialer's Circuit JWT and names the host as the peer", func(t *testing.T) {
		fixture, err := newCircuitJwtFixture()
		require.NoError(t, err)
		token, err := fixture.sign()
		require.NoError(t, err)

		claims, err := VerifyCircuitJwt(token, fixture.keyFunc, fixture.check)

		require.NoError(t, err)
		require.Equal(t, "identity/host1", claims.Peer(RoleDialer))
	})

	t.Run("accepts a host's Circuit JWT and names the dialer as the peer", func(t *testing.T) {
		fixture, err := newCircuitJwtFixture()
		require.NoError(t, err)
		fixture.check.Role = RoleHost
		fixture.check.Endpoint = "identity/host1"
		fixture.check.DialNonce = ""
		token, err := fixture.sign()
		require.NoError(t, err)

		claims, err := VerifyCircuitJwt(token, fixture.keyFunc, fixture.check)

		require.NoError(t, err)
		require.Equal(t, "identity/dialer1", claims.Peer(RoleHost))
	})

	t.Run("rejects a JWT signed by another key", func(t *testing.T) {
		fixture, err := newCircuitJwtFixture()
		require.NoError(t, err)
		other, err := newCircuitJwtFixture()
		require.NoError(t, err)
		token, err := fixture.sign()
		require.NoError(t, err)

		_, err = VerifyCircuitJwt(token, other.keyFunc, fixture.check)

		require.ErrorIs(t, err, jwt.ErrTokenSignatureInvalid)
	})

	t.Run("rejects a JWT signed with a shared secret", func(t *testing.T) {
		fixture, err := newCircuitJwtFixture()
		require.NoError(t, err)
		token, err := jwt.NewWithClaims(jwt.SigningMethodHS256, fixture.claims).SignedString([]byte("secret"))
		require.NoError(t, err)

		_, err = VerifyCircuitJwt(token, fixture.keyFunc, fixture.check)

		require.ErrorIs(t, err, jwt.ErrTokenSignatureInvalid)
	})

	t.Run("rejects an unsigned JWT", func(t *testing.T) {
		fixture, err := newCircuitJwtFixture()
		require.NoError(t, err)
		token, err := jwt.NewWithClaims(jwt.SigningMethodNone, fixture.claims).SignedString(jwt.UnsafeAllowNoneSignatureType)
		require.NoError(t, err)

		_, err = VerifyCircuitJwt(token, fixture.keyFunc, fixture.check)

		require.Error(t, err)
	})

	t.Run("rejects an expired JWT", func(t *testing.T) {
		fixture, err := newCircuitJwtFixture()
		require.NoError(t, err)
		fixture.check.Now = fixture.check.Now.Add(181 * time.Second)
		token, err := fixture.sign()
		require.NoError(t, err)

		_, err = VerifyCircuitJwt(token, fixture.keyFunc, fixture.check)

		require.ErrorIs(t, err, jwt.ErrTokenExpired)
	})

	t.Run("rejects a JWT with no expiration", func(t *testing.T) {
		fixture, err := newCircuitJwtFixture()
		require.NoError(t, err)
		fixture.claims.ExpiresAt = nil
		token, err := fixture.sign()
		require.NoError(t, err)

		_, err = VerifyCircuitJwt(token, fixture.keyFunc, fixture.check)

		require.ErrorIs(t, err, jwt.ErrTokenRequiredClaimMissing)
	})

	t.Run("rejects a JWT issued in the future", func(t *testing.T) {
		fixture, err := newCircuitJwtFixture()
		require.NoError(t, err)
		fixture.claims.IssuedAt = jwt.NewNumericDate(fixture.check.Now.Add(time.Minute))
		token, err := fixture.sign()
		require.NoError(t, err)

		_, err = VerifyCircuitJwt(token, fixture.keyFunc, fixture.check)

		require.ErrorIs(t, err, jwt.ErrTokenUsedBeforeIssued)
	})

	t.Run("rejects an audience with a third value", func(t *testing.T) {
		fixture, err := newCircuitJwtFixture()
		require.NoError(t, err)
		fixture.claims.Audience = append(fixture.claims.Audience, "identity/other")
		token, err := fixture.sign()
		require.NoError(t, err)

		_, err = VerifyCircuitJwt(token, fixture.keyFunc, fixture.check)

		require.ErrorContains(t, err, "audience")
	})

	t.Run("rejects an audience that names another host", func(t *testing.T) {
		fixture, err := newCircuitJwtFixture()
		require.NoError(t, err)
		fixture.claims.Audience = jwt.ClaimStrings{"identity/dialer1", "identity/other"}
		token, err := fixture.sign()
		require.NoError(t, err)

		_, err = VerifyCircuitJwt(token, fixture.keyFunc, fixture.check)

		require.ErrorContains(t, err, "audience")
	})

	t.Run("rejects a JWT with no host", func(t *testing.T) {
		fixture, err := newCircuitJwtFixture()
		require.NoError(t, err)
		fixture.claims.TerminatingIdentity = ""
		token, err := fixture.sign()
		require.NoError(t, err)

		_, err = VerifyCircuitJwt(token, fixture.keyFunc, fixture.check)

		require.ErrorContains(t, err, "both endpoints")
	})

	t.Run("rejects a dialer whose certificate names another identity", func(t *testing.T) {
		fixture, err := newCircuitJwtFixture()
		require.NoError(t, err)
		fixture.check.Endpoint = "identity/other"
		token, err := fixture.sign()
		require.NoError(t, err)

		_, err = VerifyCircuitJwt(token, fixture.keyFunc, fixture.check)

		require.ErrorContains(t, err, "identity/other")
	})

	t.Run("rejects a host that holds the dialer's Circuit JWT role", func(t *testing.T) {
		fixture, err := newCircuitJwtFixture()
		require.NoError(t, err)
		fixture.check.Role = RoleHost
		token, err := fixture.sign()
		require.NoError(t, err)

		_, err = VerifyCircuitJwt(token, fixture.keyFunc, fixture.check)

		require.ErrorContains(t, err, "identity/host1")
	})

	t.Run("rejects a router endpoint with the identity's id", func(t *testing.T) {
		fixture, err := newCircuitJwtFixture()
		require.NoError(t, err)
		fixture.check.Endpoint = "router/dialer1"
		token, err := fixture.sign()
		require.NoError(t, err)

		_, err = VerifyCircuitJwt(token, fixture.keyFunc, fixture.check)

		require.ErrorContains(t, err, "router/dialer1")
	})

	t.Run("rejects another circuit id", func(t *testing.T) {
		fixture, err := newCircuitJwtFixture()
		require.NoError(t, err)
		fixture.check.CircuitId = "circuit2"
		token, err := fixture.sign()
		require.NoError(t, err)

		_, err = VerifyCircuitJwt(token, fixture.keyFunc, fixture.check)

		require.ErrorContains(t, err, "circuit2")
	})

	t.Run("rejects another service id", func(t *testing.T) {
		fixture, err := newCircuitJwtFixture()
		require.NoError(t, err)
		fixture.check.ServiceId = "service2"
		token, err := fixture.sign()
		require.NoError(t, err)

		_, err = VerifyCircuitJwt(token, fixture.keyFunc, fixture.check)

		require.ErrorContains(t, err, "service2")
	})

	t.Run("rejects a mode other than the one the router reported", func(t *testing.T) {
		fixture, err := newCircuitJwtFixture()
		require.NoError(t, err)
		fixture.check.Mode = "libsodium"
		token, err := fixture.sign()
		require.NoError(t, err)

		_, err = VerifyCircuitJwt(token, fixture.keyFunc, fixture.check)

		require.ErrorContains(t, err, "libsodium")
	})

	t.Run("rejects a dial nonce other than the one the dialer sent", func(t *testing.T) {
		fixture, err := newCircuitJwtFixture()
		require.NoError(t, err)
		fixture.check.DialNonce = "nonce-fedcba9876543210"
		token, err := fixture.sign()
		require.NoError(t, err)

		_, err = VerifyCircuitJwt(token, fixture.keyFunc, fixture.check)

		require.ErrorContains(t, err, "dial nonce")
	})

	t.Run("rejects a dialer's Circuit JWT with no dial nonce", func(t *testing.T) {
		fixture, err := newCircuitJwtFixture()
		require.NoError(t, err)
		fixture.claims.DialNonce = ""
		fixture.check.DialNonce = ""
		token, err := fixture.sign()
		require.NoError(t, err)

		_, err = VerifyCircuitJwt(token, fixture.keyFunc, fixture.check)

		require.ErrorContains(t, err, "dial nonce")
	})

	t.Run("rejects a missing Circuit JWT", func(t *testing.T) {
		fixture, err := newCircuitJwtFixture()
		require.NoError(t, err)

		_, err = VerifyCircuitJwt("", fixture.keyFunc, fixture.check)

		require.Error(t, err)
	})

	t.Run("rejects a check with empty values against claims with empty values", func(t *testing.T) {
		fixture, err := newCircuitJwtFixture()
		require.NoError(t, err)
		fixture.claims.CircuitId = ""
		fixture.check.CircuitId = ""
		token, err := fixture.sign()
		require.NoError(t, err)

		_, err = VerifyCircuitJwt(token, fixture.keyFunc, fixture.check)

		require.Error(t, err)
	})
}
