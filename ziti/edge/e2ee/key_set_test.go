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
	"encoding/json"
	"errors"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/golang-jwt/jwt/v5"
	"github.com/stretchr/testify/require"
)

// keySetSource stands in for a controller's key set endpoint. It counts reads.
type keySetSource struct {
	document []byte
	err      error
	reads    int
	time     time.Time
}

// read returns the source's document or error.
func (self *keySetSource) read() ([]byte, error) {
	self.reads++
	return self.document, self.err
}

// now returns the source's time.
func (self *keySetSource) now() time.Time {
	return self.time
}

// setKeys replaces the source's document with a key set that holds one new key per id, and
// returns the private keys by id.
func (self *keySetSource) setKeys(kids ...string) (map[string]*ecdsa.PrivateKey, error) {
	keySet := jose.JSONWebKeySet{}
	result := map[string]*ecdsa.PrivateKey{}

	for _, kid := range kids {
		key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			return nil, err
		}
		result[kid] = key
		keySet.Keys = append(keySet.Keys, jose.JSONWebKey{Key: &key.PublicKey, KeyID: kid, Use: "sig", Algorithm: "ES256"})
	}

	document, err := json.Marshal(keySet)
	if err != nil {
		return nil, err
	}
	self.document = document

	return result, nil
}

// newKeySetFixture returns a KeySet that reads from the returned source at the source's time.
func newKeySetFixture() (*KeySet, *keySetSource) {
	source := &keySetSource{time: time.Now()}
	keySet := NewKeySet(source.read)
	keySet.now = source.now
	return keySet, source
}

func Test_KeySet_Keyfunc(t *testing.T) {
	t.Run("reads the key set on first use and returns the key the JWT names", func(t *testing.T) {
		keySet, source := newKeySetFixture()
		keys, err := source.setKeys("kid1", "kid2")
		require.NoError(t, err)
		token := &jwt.Token{Header: map[string]any{"kid": "kid2"}}

		key, err := keySet.Keyfunc(token)

		require.NoError(t, err)
		require.True(t, keys["kid2"].PublicKey.Equal(key))
		require.Equal(t, 1, source.reads)
	})

	t.Run("keeps the key set between JWTs", func(t *testing.T) {
		keySet, source := newKeySetFixture()
		_, err := source.setKeys("kid1")
		require.NoError(t, err)
		token := &jwt.Token{Header: map[string]any{"kid": "kid1"}}
		_, err = keySet.Keyfunc(token)
		require.NoError(t, err)

		_, err = keySet.Keyfunc(token)

		require.NoError(t, err)
		require.Equal(t, 1, source.reads)
	})

	t.Run("does not read again for an unknown key id inside the read interval", func(t *testing.T) {
		keySet, source := newKeySetFixture()
		_, err := source.setKeys("kid1")
		require.NoError(t, err)
		_, err = keySet.Keyfunc(&jwt.Token{Header: map[string]any{"kid": "kid1"}})
		require.NoError(t, err)
		_, err = source.setKeys("kid1", "kid2")
		require.NoError(t, err)
		source.time = source.time.Add(KeySetReadInterval - time.Second)

		_, err = keySet.Keyfunc(&jwt.Token{Header: map[string]any{"kid": "kid2"}})

		require.ErrorContains(t, err, "kid2")
		require.Equal(t, 1, source.reads)
	})

	t.Run("reads again for an unknown key id after the read interval", func(t *testing.T) {
		keySet, source := newKeySetFixture()
		_, err := source.setKeys("kid1")
		require.NoError(t, err)
		_, err = keySet.Keyfunc(&jwt.Token{Header: map[string]any{"kid": "kid1"}})
		require.NoError(t, err)
		keys, err := source.setKeys("kid1", "kid2")
		require.NoError(t, err)
		source.time = source.time.Add(KeySetReadInterval)

		key, err := keySet.Keyfunc(&jwt.Token{Header: map[string]any{"kid": "kid2"}})

		require.NoError(t, err)
		require.True(t, keys["kid2"].PublicKey.Equal(key))
		require.Equal(t, 2, source.reads)
	})

	t.Run("fails a key id still not found after reading again", func(t *testing.T) {
		keySet, source := newKeySetFixture()
		_, err := source.setKeys("kid1")
		require.NoError(t, err)

		_, err = keySet.Keyfunc(&jwt.Token{Header: map[string]any{"kid": "kid2"}})

		require.ErrorContains(t, err, "kid2")
		require.Equal(t, 1, source.reads)
	})

	t.Run("drops a key the controller no longer lists", func(t *testing.T) {
		keySet, source := newKeySetFixture()
		_, err := source.setKeys("kid1")
		require.NoError(t, err)
		_, err = keySet.Keyfunc(&jwt.Token{Header: map[string]any{"kid": "kid1"}})
		require.NoError(t, err)
		_, err = source.setKeys("kid2")
		require.NoError(t, err)
		source.time = source.time.Add(KeySetReadInterval)
		_, err = keySet.Keyfunc(&jwt.Token{Header: map[string]any{"kid": "kid2"}})
		require.NoError(t, err)
		source.time = source.time.Add(KeySetReadInterval)

		_, err = keySet.Keyfunc(&jwt.Token{Header: map[string]any{"kid": "kid1"}})

		require.ErrorContains(t, err, "kid1")
	})

	t.Run("fails when the key set cannot be read, and waits the read interval before the next read", func(t *testing.T) {
		keySet, source := newKeySetFixture()
		source.err = errors.New("connection refused")
		token := &jwt.Token{Header: map[string]any{"kid": "kid1"}}
		_, err := keySet.Keyfunc(token)
		require.ErrorContains(t, err, "connection refused")

		_, err = keySet.Keyfunc(token)

		require.Error(t, err)
		require.Equal(t, 1, source.reads)
	})

	t.Run("fails a key set that is not JSON", func(t *testing.T) {
		keySet, source := newKeySetFixture()
		source.document = []byte("<html>")

		_, err := keySet.Keyfunc(&jwt.Token{Header: map[string]any{"kid": "kid1"}})

		require.ErrorContains(t, err, "could not parse")
	})

	t.Run("fails a JWT that names no key id", func(t *testing.T) {
		keySet, source := newKeySetFixture()
		_, err := source.setKeys("kid1")
		require.NoError(t, err)

		_, err = keySet.Keyfunc(&jwt.Token{Header: map[string]any{}})

		require.Error(t, err)
		require.Equal(t, 0, source.reads)
	})

	t.Run("ignores a key that is not for signatures", func(t *testing.T) {
		keySet, source := newKeySetFixture()
		key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		require.NoError(t, err)
		document, err := json.Marshal(jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{Key: &key.PublicKey, KeyID: "kid1", Use: "enc"}}})
		require.NoError(t, err)
		source.document = document

		_, err = keySet.Keyfunc(&jwt.Token{Header: map[string]any{"kid": "kid1"}})

		require.ErrorContains(t, err, "kid1")
	})

	t.Run("verifies a Circuit JWT signed by a key in the key set", func(t *testing.T) {
		keySet, source := newKeySetFixture()
		keys, err := source.setKeys("kid1")
		require.NoError(t, err)
		fixture, err := newCircuitJwtFixture()
		require.NoError(t, err)
		unsigned := jwt.NewWithClaims(jwt.SigningMethodES256, fixture.claims)
		unsigned.Header["kid"] = "kid1"
		token, err := unsigned.SignedString(keys["kid1"])
		require.NoError(t, err)

		_, err = VerifyCircuitJwt(token, keySet.Keyfunc, fixture.check)

		require.NoError(t, err)
	})
}
