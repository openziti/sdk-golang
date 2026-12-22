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

package network

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"math/big"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/michaelquigley/pfxlog"
	"github.com/openziti/channel/v5"
	"github.com/openziti/edge-api/rest_model"
	"github.com/openziti/sdk-golang/v2/ziti/edge"
	"github.com/openziti/sdk-golang/v2/ziti/edge/e2ee"
	"github.com/stretchr/testify/require"
)

// capabilityTestChannel is a router channel whose hello headers carry a set of router
// capabilities.
type capabilityTestChannel struct {
	NoopTestChannel
	headers map[int32][]byte
}

func (ch *capabilityTestChannel) Headers() map[int32][]byte { return ch.headers }
func (ch *capabilityTestChannel) Id() string                { return "router1" }

// newCapabilityTestRouterConn returns a router conn whose router advertises capabilities.
func newCapabilityTestRouterConn(capabilities ...int) *routerConn {
	mask := &big.Int{}
	for _, capability := range capabilities {
		mask.SetBit(mask, capability, 1)
	}

	return &routerConn{
		routerName: "router one",
		ch: edge.NewSingleSdkChannel(&capabilityTestChannel{
			headers: map[int32][]byte{edge.RouterCapabilitiesHeader: mask.Bytes()},
		}),
	}
}

// e2eeTestCircuit holds a controller signing key and the Negotiation of a host on circuit-1,
// the circuit newXgressDialMsg names.
type e2eeTestCircuit struct {
	key         *ecdsa.PrivateKey
	negotiation *e2ee.Negotiation
}

func newE2EETestCircuit() (*e2eeTestCircuit, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}

	result := &e2eeTestCircuit{key: key}
	result.negotiation = &e2ee.Negotiation{
		SupportedModes: []string{"libsodium"},
		AllowLegacy:    true,
		Endpoint:       "identity/host1",
		ServiceId:      "service1",
		Keyfunc:        result.keyFunc,
	}
	return result, nil
}

func (self *e2eeTestCircuit) keyFunc(*jwt.Token) (any, error) {
	return &self.key.PublicKey, nil
}

// addCircuitHeaders writes mode and a Circuit JWT for mode to the headers of msg.
func (self *e2eeTestCircuit) addCircuitHeaders(msg *channel.Message, mode string) error {
	now := time.Now()
	claims := &e2ee.CircuitClaims{
		RegisteredClaims: jwt.RegisteredClaims{
			Audience:  jwt.ClaimStrings{"identity/dialer1", "identity/host1"},
			IssuedAt:  jwt.NewNumericDate(now),
			ExpiresAt: jwt.NewNumericDate(now.Add(180 * time.Second)),
		},
		InitiatingIdentity:  "identity/dialer1",
		TerminatingIdentity: "identity/host1",
		ServiceId:           "service1",
		CircuitId:           "circuit-1",
		DialNonce:           "nonce-0123456789abcdef",
		Mode:                mode,
	}

	token, err := jwt.NewWithClaims(jwt.SigningMethodES256, claims).SignedString(self.key)
	if err != nil {
		return err
	}

	msg.PutStringHeader(edge.E2EEDeterminedModeHeader, mode)
	msg.PutStringHeader(edge.E2EECircuitJWTHeader, token)
	return nil
}

func Test_RouterConn_newE2EEOffer(t *testing.T) {
	name, id := "svc", "service1"
	service := &rest_model.ServiceDetail{Name: &name}
	service.ID = &id

	t.Run("returns no offer without a negotiation", func(t *testing.T) {
		conn := newCapabilityTestRouterConn(edge.RouterCapabilityE2EE)

		offer, err := conn.newE2EEOffer(nil, e2ee.RoleDialer, service)

		require.NoError(t, err)
		require.Nil(t, offer)
	})

	t.Run("offers the modes to a router that implements E2EE", func(t *testing.T) {
		circuit, err := newE2EETestCircuit()
		require.NoError(t, err)
		conn := newCapabilityTestRouterConn(edge.RouterCapabilityE2EE)

		offer, err := conn.newE2EEOffer(circuit.negotiation, e2ee.RoleHost, service)

		require.NoError(t, err)
		require.Equal(t, []string{"libsodium"}, offer.Modes())
	})

	t.Run("offers no modes to a router that does not implement E2EE", func(t *testing.T) {
		circuit, err := newE2EETestCircuit()
		require.NoError(t, err)
		conn := newCapabilityTestRouterConn(edge.RouterCapabilityConnectV2)

		offer, err := conn.newE2EEOffer(circuit.negotiation, e2ee.RoleHost, service)

		require.NoError(t, err)
		require.Empty(t, offer.Modes())
	})

	t.Run("fails for a router that does not implement E2EE when Legacy E2EE is not allowed", func(t *testing.T) {
		circuit, err := newE2EETestCircuit()
		require.NoError(t, err)
		circuit.negotiation.AllowLegacy = false
		conn := newCapabilityTestRouterConn(edge.RouterCapabilityConnectV2)

		_, err = conn.newE2EEOffer(circuit.negotiation, e2ee.RoleDialer, service)

		require.ErrorIs(t, err, edge.ErrE2eeLegacyNotAllowed)
		require.ErrorIs(t, err, e2ee.ErrRouterNotCapable)
		connErr := &edge.ConnError{}
		require.ErrorAs(t, err, &connErr)
		require.Equal(t, "service1", connErr.ServiceId)
		require.Equal(t, "router1", connErr.RouterId)
	})
}

func Test_sendsLegacyKey(t *testing.T) {
	t.Run("is true without an offer", func(t *testing.T) {
		require.True(t, sendsLegacyKey(nil))
	})

	t.Run("is false when the network does not allow Legacy E2EE", func(t *testing.T) {
		circuit, err := newE2EETestCircuit()
		require.NoError(t, err)
		circuit.negotiation.AllowLegacy = false
		offer, err := circuit.negotiation.NewOffer(e2ee.RoleHost, true)
		require.NoError(t, err)

		require.False(t, sendsLegacyKey(offer))
	})
}

func Test_applyE2EEOffer(t *testing.T) {
	t.Run("writes the supported modes to a bind", func(t *testing.T) {
		circuit, err := newE2EETestCircuit()
		require.NoError(t, err)
		offer, err := circuit.negotiation.NewOffer(e2ee.RoleHost, true)
		require.NoError(t, err)
		msg := edge.NewBindMsg(1, "token", nil, edge.NewListenOptions())

		applyE2EEOffer(offer, msg)

		modes, _ := msg.GetStringHeader(edge.E2EESupportedModesHeader)
		require.Equal(t, "libsodium", modes)
		require.NotContains(t, msg.Headers, edge.E2EEDialNonceHeader)
	})

	t.Run("writes the supported modes and the dial nonce to a connect", func(t *testing.T) {
		circuit, err := newE2EETestCircuit()
		require.NoError(t, err)
		offer, err := circuit.negotiation.NewOffer(e2ee.RoleDialer, true)
		require.NoError(t, err)
		msg := edge.NewConnectV2Msg(1, "service1", edge.ServiceIdentifierById, nil, &edge.DialOptions{})

		applyE2EEOffer(offer, msg)

		modes, _ := msg.GetStringHeader(edge.E2EESupportedModesHeader)
		nonce, _ := msg.GetStringHeader(edge.E2EEDialNonceHeader)
		require.Equal(t, "libsodium", modes)
		require.Equal(t, offer.DialNonce(), nonce)
	})

	t.Run("writes nothing without an offer", func(t *testing.T) {
		msg := edge.NewBindMsg(1, "token", nil, edge.NewListenOptions())

		applyE2EEOffer(nil, msg)

		require.NotContains(t, msg.Headers, edge.E2EESupportedModesHeader)
	})
}

func Test_checkE2EEReply(t *testing.T) {
	t.Run("checks nothing without an offer", func(t *testing.T) {
		err := checkE2EEReply(pfxlog.Logger().Entry,nil, newXgressDialMsg(60), "circuit-1")

		require.NoError(t, err)
	})

	t.Run("accepts the legacy mode with a Circuit JWT for the circuit", func(t *testing.T) {
		circuit, err := newE2EETestCircuit()
		require.NoError(t, err)
		offer, err := circuit.negotiation.NewOffer(e2ee.RoleHost, true)
		require.NoError(t, err)
		msg := newXgressDialMsg(61)
		require.NoError(t, circuit.addCircuitHeaders(msg, e2ee.ModeLegacy))

		err = checkE2EEReply(pfxlog.Logger().Entry,offer, msg, "circuit-1")

		require.NoError(t, err)
	})

	t.Run("rejects a reply with no Circuit JWT", func(t *testing.T) {
		circuit, err := newE2EETestCircuit()
		require.NoError(t, err)
		offer, err := circuit.negotiation.NewOffer(e2ee.RoleHost, true)
		require.NoError(t, err)

		err = checkE2EEReply(pfxlog.Logger().Entry,offer, newXgressDialMsg(62), "circuit-1")

		require.ErrorContains(t, err, "no Circuit JWT")
	})

	t.Run("rejects a Circuit JWT for another circuit", func(t *testing.T) {
		circuit, err := newE2EETestCircuit()
		require.NoError(t, err)
		offer, err := circuit.negotiation.NewOffer(e2ee.RoleHost, true)
		require.NoError(t, err)
		msg := newXgressDialMsg(63)
		require.NoError(t, circuit.addCircuitHeaders(msg, e2ee.ModeLegacy))

		err = checkE2EEReply(pfxlog.Logger().Entry,offer, msg, "circuit-2")

		require.ErrorContains(t, err, "is for circuit")
	})
}

// A host that offered E2EE modes refuses a dial that carries no Circuit JWT.
func Test_HostConn_DialWithoutCircuitJwtIsRefused(t *testing.T) {
	req := require.New(t)
	circuit, err := newE2EETestCircuit()
	req.NoError(err)
	host, ch, mux := newAcceptTestHost(t, true)
	host.e2eeOffer, err = circuit.negotiation.NewOffer(e2ee.RoleHost, true)
	req.NoError(err)

	requireReturnsWithin(t, 5*time.Second, "newChildConnection", func() {
		host.newChildConnection(newXgressDialMsg(64), host.SdkChannel)
	})

	req.Contains(ch.sentTypes(), int32(edge.ContentTypeDialFailed))
	req.Empty(host.acceptC)
	requireMuxHasConn(t, mux, 64, false)
}

// A host that offered E2EE modes accepts a legacy dial that carries a Circuit JWT for its circuit.
func Test_HostConn_LegacyDialWithCircuitJwtIsAccepted(t *testing.T) {
	req := require.New(t)
	circuit, err := newE2EETestCircuit()
	req.NoError(err)
	host, ch, mux := newAcceptTestHost(t, true)
	host.e2eeOffer, err = circuit.negotiation.NewOffer(e2ee.RoleHost, true)
	req.NoError(err)
	msg := newXgressDialMsg(65)
	req.NoError(circuit.addCircuitHeaders(msg, e2ee.ModeLegacy))

	host.newChildConnection(msg, host.SdkChannel)

	conn := <-host.acceptC
	req.NotContains(ch.sentTypes(), int32(edge.ContentTypeDialFailed))
	requireMuxHasConn(t, mux, 65, true)
	_ = conn.Close()
}
