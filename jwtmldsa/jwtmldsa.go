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

// Package jwtmldsa adds the ML-DSA JWS algorithms of RFC 9964 (ML-DSA-44, ML-DSA-65 and
// ML-DSA-87, FIPS 204) to github.com/golang-jwt/jwt/v5. Importing the package registers them,
// so jwt.Parse, jwt.ParseWithClaims and ParseUnverified accept tokens that carry those "alg"
// values, and jwt.GetSigningMethod returns them for signing.
//
// Signatures are pure ML-DSA over the JWS signing input with an empty context string, as
// RFC 9964 requires. Signing takes a crypto.Signer whose public key is a *mldsa.PublicKey,
// such as a *mldsa.PrivateKey; verifying takes a *mldsa.PublicKey. Either key must belong to
// the parameter set the algorithm names.
//
// ML-DSA needs crypto/mldsa from Go 1.27. Built with an older toolchain, the package registers
// nothing and SigningMethodFor always returns nil.
package jwtmldsa

import "errors"

// JWS "alg" values from RFC 9964.
const (
	AlgMLDSA44 = "ML-DSA-44"
	AlgMLDSA65 = "ML-DSA-65"
	AlgMLDSA87 = "ML-DSA-87"
)

// ErrMLDSAVerification is returned when an ML-DSA signature does not verify.
var ErrMLDSAVerification = errors.New("ml-dsa: verification error")
