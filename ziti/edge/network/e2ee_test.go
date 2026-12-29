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
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"io"
	"math/big"
	"net/url"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/michaelquigley/pfxlog"
	"github.com/openziti/channel/v5"
	"github.com/openziti/edge-api/rest_model"
	"github.com/openziti/sdk-golang/v2/xgress"
	"github.com/openziti/sdk-golang/v2/ziti/edge"
	"github.com/openziti/sdk-golang/v2/ziti/edge/e2ee"
	"github.com/sirupsen/logrus"
	"github.com/stretchr/testify/require"
)

// capabilityTestChannel is a router channel whose hello headers have a set of router
// capabilities.
type capabilityTestChannel struct {
	NoopTestChannel
	headers map[int32][]byte
}

func (ch *capabilityTestChannel) Headers() map[int32][]byte { return ch.headers }
func (ch *capabilityTestChannel) Id() string                { return "router1" }

// newCapabilityTestRouterConn returns a router conn whose router advertises the given
// capabilities.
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

// e2eeTestCircuit holds a controller signing key, a certificate authority, and the
// e2ee.Negotiation of a dialer and of a host on circuit-1, the circuit newXgressDialMsg names.
// negotiation is the host's.
type e2eeTestCircuit struct {
	key         *ecdsa.PrivateKey
	caKey       *ecdsa.PrivateKey
	caCert      *x509.Certificate
	dialNonce   string
	negotiation *e2ee.Negotiation
	dialer      *e2ee.Negotiation
}

func newE2EETestCircuit() (*e2eeTestCircuit, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}

	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}

	caTemplate := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "root"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign,
	}
	caDer, err := x509.CreateCertificate(rand.Reader, caTemplate, caTemplate, &caKey.PublicKey, caKey)
	if err != nil {
		return nil, err
	}
	caCert, err := x509.ParseCertificate(caDer)
	if err != nil {
		return nil, err
	}

	result := &e2eeTestCircuit{key: key, caKey: caKey, caCert: caCert, dialNonce: "nonce-0123456789abcdef"}

	hostCert, err := result.newCertificate("spiffe://network.example.com/identity/host1", x509.ExtKeyUsageServerAuth)
	if err != nil {
		return nil, err
	}
	dialerCert, err := result.newCertificate("spiffe://network.example.com/identity/dialer1", x509.ExtKeyUsageClientAuth)
	if err != nil {
		return nil, err
	}

	roots := x509.NewCertPool()
	roots.AddCert(caCert)

	result.negotiation = &e2ee.Negotiation{
		SupportedModes: []string{"libsodium"},
		AllowLegacy:    true,
		Endpoint:       "identity/host1",
		ServiceId:      "service1",
		Certificate:    hostCert,
		Roots:          roots,
		TrustDomains:   []string{"network.example.com"},
		Keyfunc:        result.keyFunc,
	}
	result.dialer = &e2ee.Negotiation{
		SupportedModes: []string{"libsodium"},
		AllowLegacy:    true,
		Endpoint:       "identity/dialer1",
		ServiceId:      "service1",
		Certificate:    dialerCert,
		Roots:          roots,
		TrustDomains:   []string{"network.example.com"},
		Keyfunc:        result.keyFunc,
	}
	return result, nil
}

// newCertificate returns a certificate signed by the circuit's certificate authority with the
// given SPIFFE ID and extended key usage.
func (self *e2eeTestCircuit) newCertificate(spiffeId string, usage x509.ExtKeyUsage) (*tls.Certificate, error) {
	return self.newCertificateUntil(spiffeId, usage, time.Now().Add(time.Hour))
}

// newCertificateUntil returns a certificate signed by the circuit's certificate authority with
// the given SPIFFE ID and extended key usage that is valid until notAfter.
func (self *e2eeTestCircuit) newCertificateUntil(spiffeId string, usage x509.ExtKeyUsage, notAfter time.Time) (*tls.Certificate, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}

	uri, err := url.Parse(spiffeId)
	if err != nil {
		return nil, err
	}

	template := &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()),
		Subject:      pkix.Name{CommonName: "leaf"},
		NotBefore:    time.Now().Add(-2 * time.Hour),
		NotAfter:     notAfter,
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{usage},
		URIs:         []*url.URL{uri},
	}

	der, err := x509.CreateCertificate(rand.Reader, template, self.caCert, &key.PublicKey, self.caKey)
	if err != nil {
		return nil, err
	}

	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, err
	}

	return &tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key, Leaf: leaf}, nil
}

// newCircuits returns the libsodium e2ee.Circuit of the dialer and of the host.
func (self *e2eeTestCircuit) newCircuits() (*e2ee.Circuit, *e2ee.Circuit, error) {
	return self.newCircuitsOf(e2ee.ModeLibsodium)
}

// newCircuitsOf returns the e2ee.Circuit of the dialer and of the host in the given mode.
func (self *e2eeTestCircuit) newCircuitsOf(mode string) (*e2ee.Circuit, *e2ee.Circuit, error) {
	self.dialer.SupportedModes = []string{mode}
	self.negotiation.SupportedModes = []string{mode}

	dialerOffer, err := self.dialer.NewOffer(e2ee.RoleDialer, true)
	if err != nil {
		return nil, nil, err
	}
	hostOffer, err := self.negotiation.NewOffer(e2ee.RoleHost, true)
	if err != nil {
		return nil, nil, err
	}

	self.dialNonce = dialerOffer.DialNonce()
	msg := newXgressDialMsg(1)
	if err = self.addCircuitHeaders(msg, mode); err != nil {
		return nil, nil, err
	}

	dialerCircuit, err := dialerOffer.Check(msg.Headers, "circuit-1")
	if err != nil {
		return nil, nil, err
	}
	hostCircuit, err := hostOffer.Check(msg.Headers, "circuit-1")
	if err != nil {
		return nil, nil, err
	}

	return dialerCircuit, hostCircuit, nil
}

// e2eeTestLink passes the chunks one end of a circuit writes to the other end.
type e2eeTestLink struct {
	rx       chan []byte
	tx       chan []byte
	deadline time.Time

	// writesLeft is how many writes succeed before the link reports its write side closed.
	// Negative values disable the limit.
	writesLeft int
}

// newE2EETestLinks returns the two ends of a circuit.
func newE2EETestLinks() (*e2eeTestLink, *e2eeTestLink) {
	forward := make(chan []byte, 8)
	backward := make(chan []byte, 8)
	return &e2eeTestLink{rx: backward, tx: forward, writesLeft: -1}, &e2eeTestLink{rx: forward, tx: backward, writesLeft: -1}
}

func (self *e2eeTestLink) Write(data []byte) (int, error) {
	if self.writesLeft == 0 {
		return 0, xgress.ErrWriteClosed
	}
	if self.writesLeft > 0 {
		self.writesLeft--
	}
	self.tx <- append([]byte(nil), data...)
	return len(data), nil
}

func (self *e2eeTestLink) setReadDeadline(deadline time.Time) error {
	self.deadline = deadline
	return nil
}

func (self *e2eeTestLink) setWriteDeadline(time.Time) error {
	return nil
}

// closeWrite ends the chunks the other end of the circuit reads.
func (self *e2eeTestLink) closeWrite() {
	close(self.tx)
}

func (self *e2eeTestLink) source() ([]byte, uint32, error) {
	wait := time.Minute
	if !self.deadline.IsZero() {
		wait = time.Until(self.deadline)
	}

	select {
	case data, ok := <-self.rx:
		if !ok {
			return nil, 0, io.EOF
		}
		return data, 0, nil
	case <-time.After(wait):
		return nil, 0, ReadTimout{}
	}
}

// newBase returns a conn base that reads from the link.
func (self *e2eeTestLink) newBase() *edgeConnBase {
	base := &edgeConnBase{closeNotify: make(chan struct{})}
	base.chunkReader = newEdgeChunkReader(self.source, e2eeTestLogger)
	return base
}

func e2eeTestLogger() *logrus.Entry {
	return pfxlog.Logger().Entry
}

// startLibsodiumServer runs the host's side of the libsodium mode and returns a channel that
// receives its result.
func startLibsodiumServer(base *edgeConnBase, circuit *e2ee.Circuit, link *e2eeTestLink) chan error {
	result := make(chan error, 1)
	go func() {
		result <- base.establishLibsodiumServer(circuit, link, link.setReadDeadline)
	}()
	return result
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
		DialNonce:           self.dialNonce,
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
		circuit, err := checkE2EEReply(pfxlog.Logger().Entry, nil, newXgressDialMsg(60), "circuit-1")

		require.NoError(t, err)
		require.Nil(t, circuit)
		require.True(t, runsLegacyE2EE(circuit))
	})

	t.Run("returns the circuit of the libsodium mode", func(t *testing.T) {
		circuit, err := newE2EETestCircuit()
		require.NoError(t, err)
		offer, err := circuit.negotiation.NewOffer(e2ee.RoleHost, true)
		require.NoError(t, err)
		msg := newXgressDialMsg(66)
		require.NoError(t, circuit.addCircuitHeaders(msg, e2ee.ModeLibsodium))

		checked, err := checkE2EEReply(pfxlog.Logger().Entry, offer, msg, "circuit-1")

		require.NoError(t, err)
		require.Equal(t, e2ee.ModeLibsodium, checked.Mode)
		require.False(t, runsLegacyE2EE(checked))
	})

	t.Run("rejects an offered mode this SDK does not run", func(t *testing.T) {
		circuit, err := newE2EETestCircuit()
		require.NoError(t, err)
		circuit.negotiation.SupportedModes = []string{"custom"}
		offer, err := circuit.negotiation.NewOffer(e2ee.RoleHost, true)
		require.NoError(t, err)
		msg := newXgressDialMsg(67)
		require.NoError(t, circuit.addCircuitHeaders(msg, "custom"))

		_, err = checkE2EEReply(pfxlog.Logger().Entry, offer, msg, "circuit-1")

		require.ErrorContains(t, err, "is not implemented")
	})

	t.Run("accepts the legacy mode with a Circuit JWT for the circuit", func(t *testing.T) {
		circuit, err := newE2EETestCircuit()
		require.NoError(t, err)
		offer, err := circuit.negotiation.NewOffer(e2ee.RoleHost, true)
		require.NoError(t, err)
		msg := newXgressDialMsg(61)
		require.NoError(t, circuit.addCircuitHeaders(msg, e2ee.ModeLegacy))

		checked, err := checkE2EEReply(pfxlog.Logger().Entry, offer, msg, "circuit-1")

		require.NoError(t, err)
		require.True(t, runsLegacyE2EE(checked))
	})

	t.Run("rejects a reply with no Circuit JWT", func(t *testing.T) {
		circuit, err := newE2EETestCircuit()
		require.NoError(t, err)
		offer, err := circuit.negotiation.NewOffer(e2ee.RoleHost, true)
		require.NoError(t, err)

		_, err = checkE2EEReply(pfxlog.Logger().Entry, offer, newXgressDialMsg(62), "circuit-1")

		require.ErrorContains(t, err, "no Circuit JWT")
		require.Equal(t, e2ee.PeerNotAuthorized, e2ee.NameOf(err))
	})

	t.Run("rejects a Circuit JWT for another circuit", func(t *testing.T) {
		circuit, err := newE2EETestCircuit()
		require.NoError(t, err)
		offer, err := circuit.negotiation.NewOffer(e2ee.RoleHost, true)
		require.NoError(t, err)
		msg := newXgressDialMsg(63)
		require.NoError(t, circuit.addCircuitHeaders(msg, e2ee.ModeLegacy))

		_, err = checkE2EEReply(pfxlog.Logger().Entry, offer, msg, "circuit-2")

		require.ErrorContains(t, err, "is for circuit")
	})
}

func Test_Libsodium(t *testing.T) {
	t.Run("both ends exchange peer-signed JWTs and then encrypted data", func(t *testing.T) {
		circuit, err := newE2EETestCircuit()
		require.NoError(t, err)
		dialerCircuit, hostCircuit, err := circuit.newCircuits()
		require.NoError(t, err)
		dialerLink, hostLink := newE2EETestLinks()
		dialer, host := dialerLink.newBase(), hostLink.newBase()
		hostResult := startLibsodiumServer(host, hostCircuit, hostLink)

		err = dialer.establishLibsodiumClient(dialerCircuit, dialerLink, dialerLink.setReadDeadline)

		require.NoError(t, err)
		require.NoError(t, <-hostResult)
		require.True(t, dialer.crypto)
		require.True(t, host.crypto)
		require.Equal(t, e2ee.ModeLibsodium, dialer.baseState()["e2eeMode"])
		require.Equal(t, e2ee.ModeLegacy, dialerLink.newBase().baseState()["e2eeMode"])
		_, err = dialer.writeTo([]byte("to the host"), dialerLink)
		require.NoError(t, err)
		_, err = host.writeTo([]byte("to the dialer"), hostLink)
		require.NoError(t, err)
		buf := make([]byte, 64)
		n, err := host.Read(buf)
		require.NoError(t, err)
		require.Equal(t, "to the host", string(buf[:n]))
		n, err = dialer.Read(buf)
		require.NoError(t, err)
		require.Equal(t, "to the dialer", string(buf[:n]))
	})

	t.Run("the data on the circuit after the JWTs is not the plain text", func(t *testing.T) {
		circuit, err := newE2EETestCircuit()
		require.NoError(t, err)
		dialerCircuit, hostCircuit, err := circuit.newCircuits()
		require.NoError(t, err)
		dialerLink, hostLink := newE2EETestLinks()
		dialer, host := dialerLink.newBase(), hostLink.newBase()
		hostResult := startLibsodiumServer(host, hostCircuit, hostLink)
		require.NoError(t, dialer.establishLibsodiumClient(dialerCircuit, dialerLink, dialerLink.setReadDeadline))
		require.NoError(t, <-hostResult)
		<-hostLink.rx

		_, err = dialer.writeTo([]byte("to the host"), dialerLink)

		require.NoError(t, err)
		require.NotContains(t, string(<-hostLink.rx), "to the host")
	})

	t.Run("a dialer reads what a host wrote before the host closed the circuit", func(t *testing.T) {
		circuit, err := newE2EETestCircuit()
		require.NoError(t, err)
		dialerCircuit, hostCircuit, err := circuit.newCircuits()
		require.NoError(t, err)
		dialerLink, hostLink := newE2EETestLinks()
		dialerLink.writesLeft = 1
		dialer, host := dialerLink.newBase(), hostLink.newBase()
		hostResult := startLibsodiumServer(host, hostCircuit, hostLink)

		err = dialer.establishLibsodiumClient(dialerCircuit, dialerLink, dialerLink.setReadDeadline)

		require.NoError(t, err)
		require.NoError(t, <-hostResult)
		_, err = host.writeTo([]byte("to the dialer"), hostLink)
		require.NoError(t, err)
		buf := make([]byte, 64)
		n, err := dialer.Read(buf)
		require.NoError(t, err)
		require.Equal(t, "to the dialer", string(buf[:n]))
		_, err = dialer.writeTo([]byte("to the host"), dialerLink)
		require.ErrorIs(t, err, xgress.ErrWriteClosed)
	})

	t.Run("a host refuses application data in place of the dialer's JWT", func(t *testing.T) {
		circuit, err := newE2EETestCircuit()
		require.NoError(t, err)
		_, hostCircuit, err := circuit.newCircuits()
		require.NoError(t, err)
		dialerLink, hostLink := newE2EETestLinks()
		host := hostLink.newBase()
		_, err = dialerLink.Write([]byte("GET / HTTP/1.1"))
		require.NoError(t, err)

		err = host.establishLibsodiumServer(hostCircuit, hostLink, hostLink.setReadDeadline)

		require.Equal(t, e2ee.PeerTokenMissing, e2ee.NameOf(err))
		require.Empty(t, dialerLink.rx)
		require.False(t, host.chunkReader.IsEncrypted())
	})

	t.Run("a host gives up when the dialer's JWT does not arrive", func(t *testing.T) {
		circuit, err := newE2EETestCircuit()
		require.NoError(t, err)
		circuit.negotiation.HandshakeTimeout = 50 * time.Millisecond
		_, hostCircuit, err := circuit.newCircuits()
		require.NoError(t, err)
		_, hostLink := newE2EETestLinks()
		host := hostLink.newBase()

		err = host.establishLibsodiumServer(hostCircuit, hostLink, hostLink.setReadDeadline)

		require.Equal(t, e2ee.PeerTokenTimeout, e2ee.NameOf(err))
	})

	t.Run("a dialer gives up when the host's JWT does not arrive", func(t *testing.T) {
		circuit, err := newE2EETestCircuit()
		require.NoError(t, err)
		circuit.dialer.HandshakeTimeout = 50 * time.Millisecond
		dialerCircuit, _, err := circuit.newCircuits()
		require.NoError(t, err)
		dialerLink, _ := newE2EETestLinks()
		dialer := dialerLink.newBase()

		err = dialer.establishLibsodiumClient(dialerCircuit, dialerLink, dialerLink.setReadDeadline)

		require.Equal(t, e2ee.PeerTokenTimeout, e2ee.NameOf(err))
	})

	t.Run("a host refuses a dialer whose certificate names another identity", func(t *testing.T) {
		circuit, err := newE2EETestCircuit()
		require.NoError(t, err)
		circuit.dialer.Certificate, err = circuit.newCertificate("spiffe://network.example.com/identity/mallory", x509.ExtKeyUsageClientAuth)
		require.NoError(t, err)
		dialerCircuit, hostCircuit, err := circuit.newCircuits()
		require.NoError(t, err)
		dialerLink, hostLink := newE2EETestLinks()
		token, err := dialerCircuit.SignPeerJwt(make([]byte, e2ee.PeerPublicKeyBytes), nil)
		require.NoError(t, err)
		_, err = dialerLink.Write([]byte(token))
		require.NoError(t, err)
		host := hostLink.newBase()

		err = host.establishLibsodiumServer(hostCircuit, hostLink, hostLink.setReadDeadline)

		require.Equal(t, e2ee.PeerIdentityMismatch, e2ee.NameOf(err))
		require.Empty(t, dialerLink.rx)
	})

	t.Run("a dialer refuses a host whose JWT returns another public key", func(t *testing.T) {
		circuit, err := newE2EETestCircuit()
		require.NoError(t, err)
		circuit.dialer.HandshakeTimeout = 5 * time.Second
		dialerCircuit, hostCircuit, err := circuit.newCircuits()
		require.NoError(t, err)
		dialerLink, hostLink := newE2EETestLinks()
		dialer := dialerLink.newBase()
		token, err := hostCircuit.SignPeerJwt(make([]byte, e2ee.PeerPublicKeyBytes), make([]byte, e2ee.PeerPublicKeyBytes))
		require.NoError(t, err)
		_, err = hostLink.Write([]byte(token))
		require.NoError(t, err)

		err = dialer.establishLibsodiumClient(dialerCircuit, dialerLink, dialerLink.setReadDeadline)

		require.Equal(t, e2ee.PeerTokenInvalid, e2ee.NameOf(err))
		require.False(t, dialer.chunkReader.IsEncrypted())
	})
}

// Test_HostConn_DialWithoutCircuitJwtIsRefused verifies that a host that sent E2EE modes refuses
// a dial that does not have a Circuit JWT.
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

// Test_HostConn_LegacyDialWithCircuitJwtIsAccepted verifies that a host that sent E2EE modes
// accepts a legacy dial that has a Circuit JWT for its circuit.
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
