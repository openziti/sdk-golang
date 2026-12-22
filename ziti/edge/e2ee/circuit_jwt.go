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
	"errors"
	"fmt"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

// Role is the side of a circuit an endpoint is on.
type Role int

const (
	// RoleDialer is the endpoint that dialed the circuit.
	RoleDialer Role = iota

	// RoleHost is the endpoint that hosts the service the circuit reaches.
	RoleHost
)

// circuitJwtSigningMethods are the signing methods a Circuit JWT is accepted with.
var circuitJwtSigningMethods = []string{
	"ES256", "ES384", "ES512",
	"RS256", "RS384", "RS512",
	"PS256", "PS384", "PS512",
	"EdDSA",
}

// CircuitClaims are the claims of a Circuit JWT, which a controller signs when it creates a
// circuit and delivers to both endpoints.
type CircuitClaims struct {
	jwt.RegisteredClaims

	// InitiatingIdentity is the dialer, as identity/<identity id> or router/<router id>.
	InitiatingIdentity string `json:"z_ii"`

	// TerminatingIdentity is the host, in the same form.
	TerminatingIdentity string `json:"z_ti"`

	// ServiceId is the id of the service the circuit was created for.
	ServiceId string `json:"z_sid"`

	// CircuitId is the id of the circuit.
	CircuitId string `json:"z_cid"`

	// DialNonce is the dial nonce the dialer sent.
	DialNonce string `json:"z_dn,omitempty"`

	// Mode is the E2EE mode the controller picked.
	Mode string `json:"z_e2eem"`

	// KeyId is the id of the controller key that signed the JWT. VerifyCircuitJwt sets it.
	KeyId string `json:"-"`
}

// Peer returns the endpoint on the other side of the circuit from role.
func (self *CircuitClaims) Peer(role Role) string {
	if role == RoleDialer {
		return self.TerminatingIdentity
	}
	return self.InitiatingIdentity
}

// CircuitJwtCheck holds what an endpoint knows about a circuit, for VerifyCircuitJwt to compare
// with the claims of the Circuit JWT.
type CircuitJwtCheck struct {
	// Role is the side of the circuit this endpoint is on.
	Role Role

	// Endpoint is the endpoint this endpoint's certificate names, as CertificateEndpoint
	// returns it.
	Endpoint string

	// CircuitId is the id of the circuit.
	CircuitId string

	// ServiceId is the id of the service dialed, for a dialer, or hosted, for a host.
	ServiceId string

	// Mode is the E2EE mode the router reported for the circuit.
	Mode string

	// DialNonce is the dial nonce a dialer sent. A host leaves it empty.
	DialNonce string

	// Now is the time to validate the Circuit JWT at.
	Now time.Time
}

// VerifyCircuitJwt verifies the signature of a Circuit JWT with the key keyFunc returns,
// validates its registered claims, and compares its claims with check. It returns the claims.
func VerifyCircuitJwt(token string, keyFunc jwt.Keyfunc, check *CircuitJwtCheck) (*CircuitClaims, error) {
	if token == "" {
		return nil, errors.New("no Circuit JWT")
	}
	if keyFunc == nil {
		return nil, errors.New("no keys to verify the Circuit JWT with")
	}
	if check == nil {
		return nil, errors.New("no circuit to compare the Circuit JWT with")
	}

	claims := &CircuitClaims{}
	parsed, err := jwt.ParseWithClaims(token, claims, keyFunc,
		jwt.WithValidMethods(circuitJwtSigningMethods),
		jwt.WithExpirationRequired(),
		jwt.WithIssuedAt(),
		jwt.WithTimeFunc(func() time.Time { return check.Now }),
	)
	if err != nil {
		return nil, fmt.Errorf("the Circuit JWT is not valid: %w", err)
	}

	if claims.InitiatingIdentity == "" || claims.TerminatingIdentity == "" {
		return nil, errors.New("the Circuit JWT does not name both endpoints")
	}

	if len(claims.Audience) != 2 || claims.Audience[0] != claims.InitiatingIdentity || claims.Audience[1] != claims.TerminatingIdentity {
		return nil, errors.New("the Circuit JWT audience is not its two endpoints")
	}

	own := claims.InitiatingIdentity
	if check.Role == RoleHost {
		own = claims.TerminatingIdentity
	}
	if check.Endpoint == "" || own != check.Endpoint {
		return nil, fmt.Errorf("the Circuit JWT names %q for this side of the circuit, the certificate names %q", own, check.Endpoint)
	}

	if check.CircuitId == "" || claims.CircuitId != check.CircuitId {
		return nil, fmt.Errorf("the Circuit JWT is for circuit %q, expected %q", claims.CircuitId, check.CircuitId)
	}

	if check.ServiceId == "" || claims.ServiceId != check.ServiceId {
		return nil, fmt.Errorf("the Circuit JWT is for service %q, expected %q", claims.ServiceId, check.ServiceId)
	}

	if check.Mode == "" || claims.Mode != check.Mode {
		return nil, fmt.Errorf("the Circuit JWT names mode %q, the router reported %q", claims.Mode, check.Mode)
	}

	if check.Role == RoleDialer && (check.DialNonce == "" || claims.DialNonce != check.DialNonce) {
		return nil, errors.New("the Circuit JWT dial nonce is not the one sent")
	}

	claims.KeyId, _ = parsed.Header["kid"].(string)

	return claims, nil
}
