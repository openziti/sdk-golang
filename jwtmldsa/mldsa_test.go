//go:build go1.27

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

package jwtmldsa

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"

	"github.com/go-jose/go-jose/v4"
	"github.com/golang-jwt/jwt/v5"
	"github.com/stretchr/testify/require"
)

var parameterSets = []struct {
	alg    string
	params mldsa.Parameters
}{
	{AlgMLDSA44, mldsa.MLDSA44()},
	{AlgMLDSA65, mldsa.MLDSA65()},
	{AlgMLDSA87, mldsa.MLDSA87()},
}

func newKey(t *testing.T, params mldsa.Parameters) *mldsa.PrivateKey {
	t.Helper()
	key, err := mldsa.GenerateKey(params)
	require.NoError(t, err)
	return key
}

func sign(t *testing.T, alg string, key *mldsa.PrivateKey) string {
	t.Helper()
	method := jwt.GetSigningMethod(alg)
	require.NotNil(t, method, "%s is not registered", alg)
	token, err := jwt.NewWithClaims(method, jwt.MapClaims{"sub": "test"}).SignedString(key)
	require.NoError(t, err)
	return token
}

func parse(token string, pub any) (*jwt.Token, error) {
	return jwt.Parse(token, func(*jwt.Token) (any, error) { return pub, nil })
}

func TestSignAndVerify(t *testing.T) {
	for _, ps := range parameterSets {
		t.Run(ps.alg, func(t *testing.T) {
			key := newKey(t, ps.params)
			token := sign(t, ps.alg, key)

			parsed, err := parse(token, key.PublicKey())
			require.NoError(t, err)
			require.True(t, parsed.Valid)
			require.Equal(t, ps.alg, parsed.Header["alg"])
			require.Equal(t, ps.alg, parsed.Method.Alg())
		})
	}
}

func TestSigningMethodFor(t *testing.T) {
	for _, ps := range parameterSets {
		t.Run(ps.alg, func(t *testing.T) {
			method := SigningMethodFor(newKey(t, ps.params).PublicKey())
			require.NotNil(t, method)
			require.Equal(t, ps.alg, method.Alg())
		})
	}

	ecKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	require.Nil(t, SigningMethodFor(&ecKey.PublicKey))
	require.Nil(t, SigningMethodFor(nil))
}

func TestVerifyRejectsKeyOfOtherParameterSet(t *testing.T) {
	token := sign(t, AlgMLDSA44, newKey(t, mldsa.MLDSA44()))
	_, err := parse(token, newKey(t, mldsa.MLDSA65()).PublicKey())
	require.ErrorIs(t, err, jwt.ErrInvalidKey)
}

func TestVerifyRejectsOtherKey(t *testing.T) {
	token := sign(t, AlgMLDSA65, newKey(t, mldsa.MLDSA65()))
	_, err := parse(token, newKey(t, mldsa.MLDSA65()).PublicKey())
	require.ErrorIs(t, err, jwt.ErrTokenSignatureInvalid)
	require.ErrorIs(t, err, ErrMLDSAVerification)
}

func TestVerifyRejectsTamperedClaims(t *testing.T) {
	key := newKey(t, mldsa.MLDSA65())
	parts := strings.Split(sign(t, AlgMLDSA65, key), ".")
	forged, err := json.Marshal(map[string]string{"sub": "admin"})
	require.NoError(t, err)
	parts[1] = base64.RawURLEncoding.EncodeToString(forged)
	_, err = parse(strings.Join(parts, "."), key.PublicKey())
	require.ErrorIs(t, err, jwt.ErrTokenSignatureInvalid)
}

func TestVerifyRejectsNonMLDSAKey(t *testing.T) {
	token := sign(t, AlgMLDSA65, newKey(t, mldsa.MLDSA65()))
	ecKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	_, err = parse(token, &ecKey.PublicKey)
	require.ErrorIs(t, err, jwt.ErrInvalidKeyType)
}

func TestSignRejectsWrongKey(t *testing.T) {
	method := jwt.GetSigningMethod(AlgMLDSA65)

	_, err := method.Sign("payload", newKey(t, mldsa.MLDSA44()))
	require.ErrorIs(t, err, jwt.ErrInvalidKey)

	ecKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	_, err = method.Sign("payload", ecKey)
	require.ErrorIs(t, err, jwt.ErrInvalidKey)

	_, err = method.Sign("payload", "not a key")
	require.ErrorIs(t, err, jwt.ErrInvalidKeyType)
}

// TestGoJoseVerifiesOurTokens checks RFC 9964 interop: go-jose, an independent implementation,
// accepts tokens this package signs.
func TestGoJoseVerifiesOurTokens(t *testing.T) {
	for _, ps := range parameterSets {
		t.Run(ps.alg, func(t *testing.T) {
			key := newKey(t, ps.params)
			token := sign(t, ps.alg, key)

			jws, err := jose.ParseSignedCompact(token, []jose.SignatureAlgorithm{jose.SignatureAlgorithm(ps.alg)})
			require.NoError(t, err)
			payload, err := jws.Verify(key.PublicKey())
			require.NoError(t, err)
			require.JSONEq(t, `{"sub":"test"}`, string(payload))
		})
	}
}

// TestWeVerifyGoJoseTokens checks RFC 9964 interop the other way: this package accepts tokens
// go-jose signs.
func TestWeVerifyGoJoseTokens(t *testing.T) {
	for _, ps := range parameterSets {
		t.Run(ps.alg, func(t *testing.T) {
			key := newKey(t, ps.params)
			signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.SignatureAlgorithm(ps.alg), Key: key}, nil)
			require.NoError(t, err)
			jws, err := signer.Sign([]byte(`{"sub":"jose"}`))
			require.NoError(t, err)
			token, err := jws.CompactSerialize()
			require.NoError(t, err)

			parsed, err := parse(token, key.PublicKey())
			require.NoError(t, err)
			sub, err := parsed.Claims.GetSubject()
			require.NoError(t, err)
			require.Equal(t, "jose", sub)
		})
	}
}
