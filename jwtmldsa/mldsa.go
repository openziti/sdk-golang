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
	"crypto"
	"crypto/mldsa"
	"crypto/rand"
	"fmt"

	"github.com/golang-jwt/jwt/v5"
)

// signingMethod implements jwt.SigningMethod for one ML-DSA parameter set.
type signingMethod struct {
	alg    string
	params mldsa.Parameters
}

var signingMethods = []*signingMethod{
	{alg: AlgMLDSA44, params: mldsa.MLDSA44()},
	{alg: AlgMLDSA65, params: mldsa.MLDSA65()},
	{alg: AlgMLDSA87, params: mldsa.MLDSA87()},
}

func init() {
	for _, m := range signingMethods {
		jwt.RegisterSigningMethod(m.alg, func() jwt.SigningMethod { return m })
	}
}

// SigningMethodFor returns the ML-DSA signing method for the parameter set of pub, or nil when
// pub is not a *mldsa.PublicKey.
func SigningMethodFor(pub crypto.PublicKey) jwt.SigningMethod {
	if mlPub, ok := pub.(*mldsa.PublicKey); ok {
		for _, m := range signingMethods {
			if m.params == mlPub.Parameters() {
				return m
			}
		}
	}
	return nil
}

func (m *signingMethod) Alg() string {
	return m.alg
}

// Verify checks sig over signingString with key, which must be a *mldsa.PublicKey of this
// method's parameter set.
func (m *signingMethod) Verify(signingString string, sig []byte, key any) error {
	pub, ok := key.(*mldsa.PublicKey)
	if !ok {
		return fmt.Errorf("%w: %s verify expects *mldsa.PublicKey, got %T", jwt.ErrInvalidKeyType, m.alg, key)
	}
	if pub.Parameters() != m.params {
		return fmt.Errorf("%w: %s verify got a key of another ML-DSA parameter set", jwt.ErrInvalidKey, m.alg)
	}
	// A nil Options is the empty context string RFC 9964 requires.
	if err := mldsa.Verify(pub, []byte(signingString), sig, nil); err != nil {
		return ErrMLDSAVerification
	}
	return nil
}

// Sign signs signingString with key, which must be a crypto.Signer whose public key is a
// *mldsa.PublicKey of this method's parameter set, such as a *mldsa.PrivateKey.
func (m *signingMethod) Sign(signingString string, key any) ([]byte, error) {
	signer, ok := key.(crypto.Signer)
	if !ok {
		return nil, fmt.Errorf("%w: %s sign expects crypto.Signer, got %T", jwt.ErrInvalidKeyType, m.alg, key)
	}
	pub, ok := signer.Public().(*mldsa.PublicKey)
	if !ok {
		return nil, fmt.Errorf("%w: %s sign expects an ML-DSA key, got %T", jwt.ErrInvalidKey, m.alg, signer.Public())
	}
	if pub.Parameters() != m.params {
		return nil, fmt.Errorf("%w: %s sign got a key of another ML-DSA parameter set", jwt.ErrInvalidKey, m.alg)
	}
	// crypto.Hash(0) signs the message itself (pure ML-DSA) with an empty context.
	return signer.Sign(rand.Reader, []byte(signingString), crypto.Hash(0))
}
