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
	"encoding/json"
	"errors"
	"fmt"
	"sync"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/golang-jwt/jwt/v5"
)

// KeySetReadInterval is the shortest time between two reads of a controller's key set.
const KeySetReadInterval = 30 * time.Second

// KeySet holds the public keys controllers sign Circuit JWTs with, by key id. It reads them
// when it first needs one and keeps them.
type KeySet struct {
	read func() ([]byte, error)
	now  func() time.Time

	lock     sync.Mutex
	keys     map[string]crypto.PublicKey
	lastRead time.Time
}

// NewKeySet returns a KeySet that gets a controller's JSON Web Key Set document from read.
func NewKeySet(read func() ([]byte, error)) *KeySet {
	return &KeySet{
		read: read,
		now:  time.Now,
	}
}

// Keyfunc returns the public key a JWT names in its kid header. For a key id it does not hold,
// it reads the key set again, unless the last read was less than KeySetReadInterval ago.
func (self *KeySet) Keyfunc(token *jwt.Token) (any, error) {
	kid, _ := token.Header["kid"].(string)
	if kid == "" {
		return nil, errors.New("the JWT names no key id")
	}

	self.lock.Lock()
	defer self.lock.Unlock()

	if key, found := self.keys[kid]; found {
		return key, nil
	}

	now := self.now()
	if !self.lastRead.IsZero() && now.Sub(self.lastRead) < KeySetReadInterval {
		return nil, fmt.Errorf("no controller key with id %q", kid)
	}
	self.lastRead = now

	document, err := self.read()
	if err != nil {
		return nil, fmt.Errorf("could not read the controller key set: %w", err)
	}

	keys, err := parseKeySet(document)
	if err != nil {
		return nil, err
	}
	self.keys = keys

	if key, found := self.keys[kid]; found {
		return key, nil
	}

	return nil, fmt.Errorf("no controller key with id %q", kid)
}

// parseKeySet returns the public signing keys of a JSON Web Key Set document, by key id.
func parseKeySet(document []byte) (map[string]crypto.PublicKey, error) {
	keySet := &jose.JSONWebKeySet{}
	if err := json.Unmarshal(document, keySet); err != nil {
		return nil, fmt.Errorf("could not parse the controller key set: %w", err)
	}

	result := map[string]crypto.PublicKey{}
	for _, key := range keySet.Keys {
		if key.KeyID == "" || !key.Valid() || !key.IsPublic() {
			continue
		}
		if key.Use != "" && key.Use != "sig" {
			continue
		}
		result[key.KeyID] = key.Key
	}

	return result, nil
}
