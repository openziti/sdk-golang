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
	"crypto/rand"
	"crypto/tls"
	"encoding/base64"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/openziti/sdk-golang/v2/pb/edge_client_pb"
)

// ModeLegacy is the mode name a controller reports for a circuit that runs Legacy E2EE.
const ModeLegacy = "legacy"

const (
	supportedModesHeader = int32(edge_client_pb.HeaderId_E2EESupportedModesHeader)
	determinedModeHeader = int32(edge_client_pb.HeaderId_E2EEDeterminedModeHeader)
	circuitJwtHeader     = int32(edge_client_pb.HeaderId_E2EECircuitJWTHeader)
	dialNonceHeader      = int32(edge_client_pb.HeaderId_E2EEDialNonceHeader)

	dialNonceRandomBytes = 16
)

// ErrRouterNotCapable is returned for a dial or bind over an edge router that does not implement
// E2EE, in a network that does not allow Legacy E2EE.
var ErrRouterNotCapable = errors.New("the edge router does not implement E2EE and the network does not allow Legacy E2EE")

// Negotiation holds what an endpoint offers for the E2EE mode of a circuit and what it checks the
// controller's answer against.
type Negotiation struct {
	// SupportedModes holds the modes the endpoint implements that the network allows. An
	// endpoint with none offers none and lands on Legacy E2EE.
	SupportedModes []string

	// AllowLegacy is the e2ee.allowLegacy network setting.
	AllowLegacy bool

	// Endpoint is the endpoint Certificate names, as CertificateEndpoint returns it.
	Endpoint string

	// ServiceId is the id of the service dialed or hosted.
	ServiceId string

	// Certificate is the certificate the endpoint presents to its peer.
	Certificate *tls.Certificate

	// Keyfunc returns the controller key a Circuit JWT names.
	Keyfunc jwt.Keyfunc

	// Now returns the time to validate a Circuit JWT at. Nil means time.Now.
	Now func() time.Time
}

// Offer is what an endpoint sends on one Connect or one Bind. The endpoint keeps it to check
// what the edge router returns for a circuit.
type Offer struct {
	negotiation *Negotiation
	role        Role
	modes       []string
	dialNonce   string
}

// NewOffer returns the Offer for one Connect, for RoleDialer, or one Bind, for RoleHost. The
// Offer holds no modes when the edge router does not implement E2EE. It returns
// ErrRouterNotCapable when that edge router could only carry Legacy E2EE and the network does
// not allow it.
func (self *Negotiation) NewOffer(role Role, routerCapable bool) (*Offer, error) {
	if !routerCapable && !self.AllowLegacy {
		return nil, ErrRouterNotCapable
	}

	offer := &Offer{
		negotiation: self,
		role:        role,
	}

	if !routerCapable || len(self.SupportedModes) == 0 {
		return offer, nil
	}

	offer.modes = slices.Clone(self.SupportedModes)

	if role == RoleDialer {
		dialNonce, err := NewDialNonce()
		if err != nil {
			return nil, err
		}
		offer.dialNonce = dialNonce
	}

	return offer, nil
}

// NewDialNonce returns a dial nonce: 128 random bits as 22 characters from A-Z a-z 0-9 - _.
func NewDialNonce() (string, error) {
	random := make([]byte, dialNonceRandomBytes)
	if _, err := rand.Read(random); err != nil {
		return "", fmt.Errorf("could not generate a dial nonce: %w", err)
	}
	return base64.RawURLEncoding.EncodeToString(random), nil
}

// Modes returns the modes the Offer sends. It is empty when the Offer sends none.
func (self *Offer) Modes() []string {
	return self.modes
}

// DialNonce returns the dial nonce the Offer sends. It is empty for a host and for an Offer that
// sends no modes.
func (self *Offer) DialNonce() string {
	return self.dialNonce
}

// AllowsLegacy reports whether the network allows Legacy E2EE.
func (self *Offer) AllowsLegacy() bool {
	return self.negotiation.AllowLegacy
}

// ApplyTo writes the supported modes header and, for a dialer, the dial nonce header to the
// headers of a Connect or a Bind. It writes nothing when the Offer sends no modes.
func (self *Offer) ApplyTo(headers map[int32][]byte) {
	if len(self.modes) == 0 {
		return
	}

	headers[supportedModesHeader] = []byte(strings.Join(self.modes, ","))
	if self.dialNonce != "" {
		headers[dialNonceHeader] = []byte(self.dialNonce)
	}
}

// Check reads the determined mode and the Circuit JWT from the headers of a StateConnected, for
// a dialer, or a Dial, for a host, and verifies the Circuit JWT for the circuit. It returns the
// mode and the claims of the Circuit JWT. For an Offer that sent no modes it returns ModeLegacy
// and no claims.
func (self *Offer) Check(headers map[int32][]byte, circuitId string) (string, *CircuitClaims, error) {
	if len(self.modes) == 0 {
		return ModeLegacy, nil, nil
	}

	token := string(headers[circuitJwtHeader])
	if token == "" {
		return "", nil, errors.New("the edge router returned no Circuit JWT")
	}

	mode := string(headers[determinedModeHeader])
	if mode == "" {
		return "", nil, errors.New("the edge router returned no E2EE mode")
	}

	if mode == ModeLegacy {
		if !self.negotiation.AllowLegacy {
			return "", nil, errors.New("the edge router returned the legacy mode and the network does not allow Legacy E2EE")
		}
	} else if !slices.Contains(self.modes, mode) {
		return "", nil, fmt.Errorf("the edge router returned mode %q, which was not offered", mode)
	}

	now := time.Now
	if self.negotiation.Now != nil {
		now = self.negotiation.Now
	}

	claims, err := VerifyCircuitJwt(token, self.negotiation.Keyfunc, &CircuitJwtCheck{
		Role:      self.role,
		Endpoint:  self.negotiation.Endpoint,
		CircuitId: circuitId,
		ServiceId: self.negotiation.ServiceId,
		Mode:      mode,
		DialNonce: self.dialNonce,
		Now:       now(),
	})
	if err != nil {
		return "", nil, err
	}

	return mode, claims, nil
}
