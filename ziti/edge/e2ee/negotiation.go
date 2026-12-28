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
	"crypto/x509"
	"encoding/base64"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/openziti/sdk-golang/v2/pb/edge_client_pb"
)

const (
	// ModeLegacy is the mode name a controller reports for a circuit that runs Legacy E2EE.
	ModeLegacy = "legacy"

	// ModeLibsodium is the name of the libsodium mode.
	ModeLibsodium = "libsodium"

	// DefaultHandshakeTimeout is how long an endpoint waits for its peer during the handshake
	// of a mode when its Negotiation sets no timeout.
	DefaultHandshakeTimeout = 10 * time.Second
)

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

	// Roots holds the network's root certificates, which the peer's certificate must chain to.
	Roots *x509.CertPool

	// TrustDomains holds the network's SPIFFE trust domains.
	TrustDomains []string

	// HandshakeTimeout is how long the endpoint waits for its peer during the handshake of a
	// mode. Zero means DefaultHandshakeTimeout.
	HandshakeTimeout time.Duration

	// IdleTimeout is how long a connection in a mode may read and write no data before the
	// endpoint closes it. Zero means the endpoint does not close an idle connection.
	IdleTimeout time.Duration

	// ShutdownTimeout is how long a close of a tls13 connection waits for the close_notify of
	// the peer. Zero means the close does not wait.
	ShutdownTimeout time.Duration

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
// a dialer, or a Dial, for a host, and verifies the Circuit JWT for the circuit. For an Offer
// that sent no modes it returns a Circuit with ModeLegacy and no claims. A failure is an Error
// named PeerNotAuthorized.
func (self *Offer) Check(headers map[int32][]byte, circuitId string) (*Circuit, error) {
	if len(self.modes) == 0 {
		return &Circuit{offer: self, Id: circuitId, Mode: ModeLegacy}, nil
	}

	token := string(headers[circuitJwtHeader])
	if token == "" {
		return nil, NewError(PeerNotAuthorized, errors.New("the edge router returned no Circuit JWT"))
	}

	mode := string(headers[determinedModeHeader])
	if mode == "" {
		return nil, NewError(PeerNotAuthorized, errors.New("the edge router returned no E2EE mode"))
	}

	if mode == ModeLegacy {
		if !self.negotiation.AllowLegacy {
			return nil, NewError(PeerNotAuthorized, errors.New("the edge router returned the legacy mode and the network does not allow Legacy E2EE"))
		}
	} else if !slices.Contains(self.modes, mode) {
		return nil, newErrorf(PeerNotAuthorized, "the edge router returned mode %q, which was not offered", mode)
	}

	claims, err := VerifyCircuitJwt(token, self.negotiation.Keyfunc, &CircuitJwtCheck{
		Role:      self.role,
		Endpoint:  self.negotiation.Endpoint,
		CircuitId: circuitId,
		ServiceId: self.negotiation.ServiceId,
		Mode:      mode,
		DialNonce: self.dialNonce,
		Now:       self.negotiation.now(),
	})
	if err != nil {
		return nil, NewError(PeerNotAuthorized, err)
	}

	return &Circuit{offer: self, Id: circuitId, Mode: mode, Claims: claims}, nil
}

func (self *Negotiation) now() time.Time {
	if self.Now != nil {
		return self.Now()
	}
	return time.Now()
}

// Circuit is a circuit whose E2EE mode and Circuit JWT an endpoint has checked against its Offer.
type Circuit struct {
	offer *Offer

	// Id is the id of the circuit.
	Id string

	// Mode is the E2EE mode the controller picked for the circuit.
	Mode string

	// Claims are the claims of the Circuit JWT. Nil when the Offer sent no modes.
	Claims *CircuitClaims
}

// HandshakeTimeout returns how long the endpoint waits for its peer during the handshake of the
// circuit's mode.
func (self *Circuit) HandshakeTimeout() time.Duration {
	if self.offer.negotiation.HandshakeTimeout > 0 {
		return self.offer.negotiation.HandshakeTimeout
	}
	return DefaultHandshakeTimeout
}

// IdleTimeout returns how long the connection of the circuit may read and write no data before
// the endpoint closes it. Zero means the endpoint does not close an idle connection.
func (self *Circuit) IdleTimeout() time.Duration {
	return self.offer.negotiation.IdleTimeout
}

// ShutdownTimeout returns how long a close of the circuit's tls13 connection waits for the
// close_notify of the peer. Zero means the close does not wait.
func (self *Circuit) ShutdownTimeout() time.Duration {
	return self.offer.negotiation.ShutdownTimeout
}

// SignPeerJwt returns the peer-signed JWT this endpoint sends on the circuit. publicKey is the
// endpoint's X25519 public key. peerPublicKey is the dialer's, which only a host passes.
func (self *Circuit) SignPeerJwt(publicKey []byte, peerPublicKey []byte) (string, error) {
	if self.Claims == nil {
		return "", NewError(PeerNotAuthorized, errors.New("the circuit has no Circuit JWT"))
	}

	negotiation := self.offer.negotiation

	return SignPeerJwt(negotiation.Certificate, &PeerJwt{
		Role:          self.offer.role,
		Endpoint:      negotiation.Endpoint,
		Peer:          self.Claims.Peer(self.offer.role),
		Mode:          self.Mode,
		PublicKey:     publicKey,
		PeerPublicKey: peerPublicKey,
		DialNonce:     self.Claims.DialNonce,
		CircuitId:     self.Id,
		ServiceId:     self.Claims.ServiceId,
		Now:           negotiation.now(),
	})
}

// VerifyPeerJwt verifies the peer-signed JWT the peer sent on the circuit against the Circuit
// JWT, and that the Circuit JWT has not expired. publicKey is the X25519 public key this endpoint
// sent, which only a dialer passes. It returns the claims of the peer-signed JWT.
func (self *Circuit) VerifyPeerJwt(token string, publicKey []byte) (*PeerClaims, error) {
	if self.Claims == nil {
		return nil, NewError(PeerNotAuthorized, errors.New("the circuit has no Circuit JWT"))
	}

	negotiation := self.offer.negotiation
	now := negotiation.now()

	peerRole := RoleHost
	if self.offer.role == RoleHost {
		peerRole = RoleDialer
	}

	claims, err := VerifyPeerJwt(token, &PeerJwtCheck{
		Roots:        negotiation.Roots,
		TrustDomains: negotiation.TrustDomains,
		Role:         peerRole,
		Peer:         self.Claims.Peer(self.offer.role),
		Endpoint:     negotiation.Endpoint,
		Mode:         self.Mode,
		CircuitId:    self.Id,
		ServiceId:    self.Claims.ServiceId,
		DialNonce:    self.Claims.DialNonce,
		PublicKey:    publicKey,
		Now:          now,
	})
	if err != nil {
		return nil, err
	}

	if self.Claims.ExpiresAt == nil || !self.Claims.ExpiresAt.After(now) {
		return nil, NewError(PeerNotAuthorized, errors.New("the Circuit JWT expired before the peer was verified"))
	}

	return claims, nil
}
