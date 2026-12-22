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
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"time"

	"github.com/michaelquigley/pfxlog"
	"github.com/openziti/channel/v5"
	"github.com/openziti/edge-api/rest_model"
	"github.com/openziti/foundation/v2/stringz"
	"github.com/openziti/sdk-golang/v2/secretstream/kx"
	"github.com/openziti/sdk-golang/v2/xgress"
	"github.com/openziti/sdk-golang/v2/ziti/edge"
	"github.com/openziti/sdk-golang/v2/ziti/edge/e2ee"
	"github.com/sirupsen/logrus"
)

// newE2EEOffer returns the E2EE offer for a dial or a bind of service over this router conn. It
// returns nil when negotiation is nil. It returns a ConnError with CauseE2eeLegacyNotAllowed
// when the edge router does not implement E2EE and the network does not allow Legacy E2EE.
func (conn *routerConn) newE2EEOffer(negotiation *e2ee.Negotiation, role e2ee.Role, service *rest_model.ServiceDetail) (*e2ee.Offer, error) {
	if negotiation == nil {
		return nil, nil
	}

	offer, err := negotiation.NewOffer(role, conn.IsRouterCapable(edge.RouterCapabilityE2EE))
	if err != nil {
		return nil, &edge.ConnError{
			ServiceName: stringz.OrEmpty(service.Name),
			ServiceId:   stringz.OrEmpty(service.ID),
			RouterName:  conn.GetRouterName(),
			RouterId:    conn.GetRouterId(),
			Cause:       edge.CauseE2eeLegacyNotAllowed,
			Err:         err,
		}
	}

	return offer, nil
}

// sendsLegacyKey reports whether a dial or a bind with offer sends its Legacy E2EE public key.
// A nil offer sends it.
func sendsLegacyKey(offer *e2ee.Offer) bool {
	return offer == nil || offer.AllowsLegacy()
}

// applyE2EEOffer writes the headers of offer to a Connect or a Bind. A nil offer writes nothing.
func applyE2EEOffer(offer *e2ee.Offer, msg *channel.Message) {
	if offer != nil {
		offer.ApplyTo(msg.Headers)
	}
}

// checkE2EEReply checks the E2EE mode and the Circuit JWT an edge router sent for a circuit
// against offer. msg is the StateConnected of a dial or the Dial a host received. It returns
// the checked circuit. It returns nil for a nil offer and for an offer that sent no modes: the
// circuit then runs Legacy E2EE unchecked.
func checkE2EEReply(logger *logrus.Entry, offer *e2ee.Offer, msg *channel.Message, circuitId string) (*e2ee.Circuit, error) {
	if offer == nil || len(offer.Modes()) == 0 {
		return nil, nil
	}

	circuit, err := offer.Check(msg.Headers, circuitId)
	if err != nil {
		logger.WithError(err).Error("E2EE negotiation failed")
		return nil, fmt.Errorf("E2EE negotiation failed: %w", err)
	}

	logger.WithField("e2eeMode", circuit.Mode).Info("E2EE mode selected")

	if circuit.Mode != e2ee.ModeLegacy && circuit.Mode != e2ee.ModeLibsodium && circuit.Mode != e2ee.ModeTls13 {
		return nil, fmt.Errorf("E2EE mode %q is not implemented", circuit.Mode)
	}

	return circuit, nil
}

// runsLegacyE2EE reports whether a circuit runs Legacy E2EE. A nil circuit does.
func runsLegacyE2EE(circuit *e2ee.Circuit) bool {
	return circuit == nil || circuit.Mode == e2ee.ModeLegacy
}

// e2eeDialedConn is a dialed conn that E2EE is established on.
type e2eeDialedConn interface {
	establishClientCrypto(keypair *kx.KeyPair, peerKey []byte, method edge.CryptoMethod) error
	establishE2EEClient(circuit *e2ee.Circuit) error
}

// establishDialedE2EE checks the E2EE mode and the Circuit JWT of a dial reply against offer and
// establishes the encryption of that mode on ec. Legacy E2EE is established only when crypto is
// true.
func establishDialedE2EE(logger *logrus.Entry, offer *e2ee.Offer, replyMsg *channel.Message, circuitId string, keyPair *kx.KeyPair, crypto bool, ec e2eeDialedConn) error {
	circuit, err := checkE2EEReply(logger, offer, replyMsg, circuitId)
	if err != nil {
		return err
	}

	if runsLegacyE2EE(circuit) {
		if !crypto {
			return nil
		}
		return establishClientCryptoFromReply(logger, replyMsg, keyPair, ec.establishClientCrypto)
	}

	if err = ec.establishE2EEClient(circuit); err != nil {
		logger.WithError(err).Error("failed to establish E2EE")
		return fmt.Errorf("failed to establish E2EE: %w", err)
	}

	return nil
}

// readPeerJwt reads the peer's first Data message, which holds its peer-signed JWT. It waits up
// to timeout.
func (base *edgeConnBase) readPeerJwt(timeout time.Duration, setReadDeadline func(time.Time) error) (string, error) {
	deadline := time.Now().Add(timeout)
	if err := setReadDeadline(deadline); err != nil {
		return "", e2ee.NewError(e2ee.MeshTransportError, err)
	}

	data, _, err := base.chunkReader.source()
	if err != nil {
		if !time.Now().Before(deadline) {
			return "", e2ee.NewError(e2ee.PeerTokenTimeout, err)
		}
		return "", e2ee.NewError(e2ee.MeshTransportError, err)
	}

	if err = setReadDeadline(time.Time{}); err != nil {
		return "", e2ee.NewError(e2ee.MeshTransportError, err)
	}

	return string(data), nil
}

// establishLibsodiumClient runs the dialer's side of the libsodium mode. It sends the dialer's
// peer-signed JWT, verifies the host's, and sets up the Secretstream with the keys they carry.
// A host that wrote and closed before the dialer sent its stream header leaves a conn that
// reads what the host wrote.
func (base *edgeConnBase) establishLibsodiumClient(circuit *e2ee.Circuit, w io.Writer, setReadDeadline func(time.Time) error) error {
	start := time.Now()

	keyPair, err := kx.NewKeyPair()
	if err != nil {
		return e2ee.NewError(e2ee.LocalCryptoProviderError, err)
	}

	token, err := circuit.SignPeerJwt(keyPair.Public(), nil)
	if err != nil {
		return err
	}

	if _, err = w.Write([]byte(token)); err != nil {
		return e2ee.NewError(e2ee.MeshTransportError, err)
	}

	reply, err := base.readPeerJwt(circuit.HandshakeTimeout(), setReadDeadline)
	if err != nil {
		return err
	}

	peer, err := circuit.VerifyPeerJwt(reply, keyPair.Public())
	if err != nil {
		return err
	}

	peerKey, err := peer.DecodePublicKey()
	if err != nil {
		return e2ee.NewError(e2ee.PeerTokenInvalid, err)
	}

	base.crypto = true
	base.e2eeMode = circuit.Mode
	base.keyPair = keyPair

	if err = base.establishClientCryptoTo(keyPair, peerKey, edge.CryptoMethodLibsodium, w); err != nil {
		if !errors.Is(err, xgress.ErrWriteClosed) {
			return e2ee.NewError(e2ee.LocalCryptoProviderError, err)
		}
		pfxlog.Logger().
			WithField("circuitId", circuit.Id).
			WithField("marker", base.marker).
			Debug("the host closed the circuit before the dialer sent its stream header, the conn only reads")
	}

	base.logLibsodiumEstablished(circuit, peer, start)
	return nil
}

// establishLibsodiumServer runs the host's side of the libsodium mode. It verifies the dialer's
// peer-signed JWT, replies with the host's, and sets up the Secretstream with the keys they
// carry.
func (base *edgeConnBase) establishLibsodiumServer(circuit *e2ee.Circuit, w io.Writer, setReadDeadline func(time.Time) error) error {
	start := time.Now()

	token, err := base.readPeerJwt(circuit.HandshakeTimeout(), setReadDeadline)
	if err != nil {
		return err
	}

	peer, err := circuit.VerifyPeerJwt(token, nil)
	if err != nil {
		return err
	}

	peerKey, err := peer.DecodePublicKey()
	if err != nil {
		return e2ee.NewError(e2ee.PeerTokenInvalid, err)
	}

	keyPair, err := kx.NewKeyPair()
	if err != nil {
		return e2ee.NewError(e2ee.LocalCryptoProviderError, err)
	}

	reply, err := circuit.SignPeerJwt(keyPair.Public(), peerKey)
	if err != nil {
		return err
	}

	if _, err = w.Write([]byte(reply)); err != nil {
		return e2ee.NewError(e2ee.MeshTransportError, err)
	}

	base.crypto = true
	base.e2eeMode = circuit.Mode
	base.keyPair = keyPair

	txHeader, err := base.establishServerCrypto(keyPair, peerKey, edge.CryptoMethodLibsodium)
	if err != nil {
		return e2ee.NewError(e2ee.LocalCryptoProviderError, err)
	}

	if _, err = w.Write(txHeader); err != nil {
		return e2ee.NewError(e2ee.MeshTransportError, err)
	}

	base.logLibsodiumEstablished(circuit, peer, start)
	return nil
}

// logLibsodiumEstablished logs the connection fields of an established libsodium circuit.
func (base *edgeConnBase) logLibsodiumEstablished(circuit *e2ee.Circuit, peer *e2ee.PeerClaims, start time.Time) {
	fingerprint := sha256.Sum256(peer.Leaf.Raw)

	pfxlog.Logger().
		WithField("circuitId", circuit.Id).
		WithField("marker", base.marker).
		WithField("localIdentity", peer.Audience[0]).
		WithField("peerIdentity", peer.Issuer).
		WithField("peerLeafFingerprint", hex.EncodeToString(fingerprint[:])).
		WithField("peerCertificateExpiry", peer.Leaf.NotAfter).
		WithField("peerJwtAlg", peer.Algorithm).
		WithField("handshakeDuration", time.Since(start)).
		WithField("dialNonce", circuit.Claims.DialNonce).
		WithField("circuitJwtKid", circuit.Claims.KeyId).
		Debug("libsodium E2EE established")
}
