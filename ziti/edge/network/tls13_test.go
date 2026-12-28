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
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"io"
	"testing"
	"time"

	"github.com/openziti/sdk-golang/v2/ziti/edge/e2ee"
	"github.com/stretchr/testify/require"
)

// tls13TestPair holds both ends of a circuit in the tls13 mode.
type tls13TestPair struct {
	dialerCircuit *e2ee.Circuit
	hostCircuit   *e2ee.Circuit
	dialerLink    *e2eeTestLink
	hostLink      *e2eeTestLink
	dialer        *edgeConnBase
	host          *edgeConnBase
}

// newTls13TestPair returns both ends of a tls13 circuit before the handshake.
func newTls13TestPair(circuit *e2eeTestCircuit) (*tls13TestPair, error) {
	dialerCircuit, hostCircuit, err := circuit.newCircuitsOf(e2ee.ModeTls13)
	if err != nil {
		return nil, err
	}

	dialerLink, hostLink := newE2EETestLinks()
	return &tls13TestPair{
		dialerCircuit: dialerCircuit,
		hostCircuit:   hostCircuit,
		dialerLink:    dialerLink,
		hostLink:      hostLink,
		dialer:        dialerLink.newBase(),
		host:          hostLink.newBase(),
	}, nil
}

// startHost runs the host's side of the handshake and returns where its result arrives.
func (self *tls13TestPair) startHost() chan error {
	result := make(chan error, 1)
	go func() {
		result <- self.host.establishTls13(self.hostCircuit, self.hostLink, self.hostLink.setReadDeadline, self.hostLink.setWriteDeadline)
	}()
	return result
}

// dial runs the dialer's side of the handshake.
func (self *tls13TestPair) dial() error {
	return self.dialer.establishTls13(self.dialerCircuit, self.dialerLink, self.dialerLink.setReadDeadline, self.dialerLink.setWriteDeadline)
}

// establish runs the handshake of both ends and returns the first failure.
func (self *tls13TestPair) establish() error {
	hostResult := self.startHost()
	if err := self.dial(); err != nil {
		return err
	}
	return <-hostResult
}

// startWrite writes data from base to link and returns where the result arrives.
func startWrite(base *edgeConnBase, link *e2eeTestLink, data []byte) chan error {
	result := make(chan error, 1)
	go func() {
		_, err := base.writeTo(data, link)
		result <- err
	}()
	return result
}

// newEstablishedTls13TestPair returns both ends of a tls13 circuit after the handshake.
func newEstablishedTls13TestPair() (*tls13TestPair, error) {
	circuit, err := newE2EETestCircuit()
	if err != nil {
		return nil, err
	}
	pair, err := newTls13TestPair(circuit)
	if err != nil {
		return nil, err
	}
	return pair, pair.establish()
}

func Test_Tls13(t *testing.T) {
	t.Run("both ends complete the handshake and exchange data", func(t *testing.T) {
		circuit, err := newE2EETestCircuit()
		require.NoError(t, err)
		pair, err := newTls13TestPair(circuit)
		require.NoError(t, err)
		hostResult := pair.startHost()

		err = pair.dial()

		require.NoError(t, err)
		require.NoError(t, <-hostResult)
		require.True(t, pair.dialer.crypto)
		require.True(t, pair.host.crypto)
		require.NotNil(t, pair.dialer.tls)
		require.NotNil(t, pair.host.tls)
		require.Equal(t, e2ee.ModeTls13, pair.dialer.baseState()["e2eeMode"])
		require.Equal(t, true, pair.host.baseState()["encrypted"])
		_, err = pair.dialer.writeTo([]byte("to the host"), pair.dialerLink)
		require.NoError(t, err)
		_, err = pair.host.writeTo([]byte("to the dialer"), pair.hostLink)
		require.NoError(t, err)
		buf := make([]byte, 64)
		n, err := pair.host.Read(buf)
		require.NoError(t, err)
		require.Equal(t, "to the host", string(buf[:n]))
		n, err = pair.dialer.Read(buf)
		require.NoError(t, err)
		require.Equal(t, "to the dialer", string(buf[:n]))
	})

	t.Run("the data on the circuit is not the plain text", func(t *testing.T) {
		pair, err := newEstablishedTls13TestPair()
		require.NoError(t, err)

		_, err = pair.dialer.writeTo([]byte("to the host"), pair.dialerLink)

		require.NoError(t, err)
		require.NotContains(t, string(<-pair.hostLink.rx), "to the host")
	})

	t.Run("a read returns one written chunk", func(t *testing.T) {
		pair, err := newEstablishedTls13TestPair()
		require.NoError(t, err)
		_, err = pair.dialer.writeTo([]byte("first"), pair.dialerLink)
		require.NoError(t, err)
		_, err = pair.dialer.writeTo([]byte{}, pair.dialerLink)
		require.NoError(t, err)
		_, err = pair.dialer.writeTo([]byte("third"), pair.dialerLink)
		require.NoError(t, err)
		buf := make([]byte, 64)

		first, firstErr := pair.host.Read(buf)
		second, secondErr := pair.host.Read(buf[first:])
		third, thirdErr := pair.host.Read(buf[first+second:])

		require.NoError(t, firstErr)
		require.NoError(t, secondErr)
		require.NoError(t, thirdErr)
		require.Equal(t, 5, first)
		require.Equal(t, 0, second)
		require.Equal(t, "firstthird", string(buf[:first+second+third]))
	})

	t.Run("one byte reads return a whole chunk", func(t *testing.T) {
		pair, err := newEstablishedTls13TestPair()
		require.NoError(t, err)
		_, err = pair.dialer.writeTo([]byte("abc"), pair.dialerLink)
		require.NoError(t, err)
		buf := make([]byte, 3)

		_, err = io.ReadFull(pair.host, buf)

		require.NoError(t, err)
		require.Equal(t, "abc", string(buf))
	})

	t.Run("a large transfer arrives whole in both directions", func(t *testing.T) {
		pair, err := newEstablishedTls13TestPair()
		require.NoError(t, err)
		data := bytes.Repeat([]byte("0123456789abcdef"), 16*1024)
		toHost := startWrite(pair.dialer, pair.dialerLink, data)
		toDialer := startWrite(pair.host, pair.hostLink, data)
		atHost := make([]byte, len(data))
		atDialer := make([]byte, len(data))

		_, hostErr := io.ReadFull(pair.host, atHost)
		_, dialerErr := io.ReadFull(pair.dialer, atDialer)

		require.NoError(t, hostErr)
		require.NoError(t, dialerErr)
		require.NoError(t, <-toHost)
		require.NoError(t, <-toDialer)
		require.True(t, bytes.Equal(data, atHost))
		require.True(t, bytes.Equal(data, atDialer))
	})

	t.Run("a read continues after its deadline passed", func(t *testing.T) {
		pair, err := newEstablishedTls13TestPair()
		require.NoError(t, err)
		buf := make([]byte, 64)
		require.NoError(t, pair.hostLink.setReadDeadline(time.Now().Add(20*time.Millisecond)))
		_, timeoutErr := pair.host.Read(buf)
		require.NoError(t, pair.hostLink.setReadDeadline(time.Time{}))
		_, err = pair.dialer.writeTo([]byte("after the deadline"), pair.dialerLink)
		require.NoError(t, err)

		n, err := pair.host.Read(buf)

		require.ErrorAs(t, timeoutErr, new(*circuitTimeout))
		require.NoError(t, err)
		require.Equal(t, "after the deadline", string(buf[:n]))
	})

	t.Run("a close sends close_notify and the peer reads the end of the stream", func(t *testing.T) {
		pair, err := newEstablishedTls13TestPair()
		require.NoError(t, err)

		pair.dialer.closeTls13()

		require.Len(t, pair.hostLink.rx, 1)
		_, err = pair.host.Read(make([]byte, 8))
		require.ErrorIs(t, err, io.EOF)
	})

	t.Run("a close does not wait for the peer without a shutdown timeout", func(t *testing.T) {
		pair, err := newEstablishedTls13TestPair()
		require.NoError(t, err)
		require.NoError(t, pair.dialer.tls.closeNotify())

		err = pair.dialer.tls.awaitPeerClose()

		require.NoError(t, err)
		require.Zero(t, pair.dialer.tls.shutdownTimeout)
	})

	t.Run("a close with a shutdown timeout reads until the close_notify of the peer", func(t *testing.T) {
		circuit, err := newE2EETestCircuit()
		require.NoError(t, err)
		circuit.dialer.ShutdownTimeout = 5 * time.Second
		pair, err := newTls13TestPair(circuit)
		require.NoError(t, err)
		require.NoError(t, pair.establish())
		_, err = pair.host.writeTo([]byte("not read by the dialer"), pair.hostLink)
		require.NoError(t, err)
		require.NoError(t, pair.host.tls.closeNotify())
		require.NoError(t, pair.dialer.tls.closeNotify())

		err = pair.dialer.tls.awaitPeerClose()

		require.NoError(t, err)
		require.Empty(t, pair.dialerLink.rx)
	})

	t.Run("a close with a shutdown timeout gives up when the peer does not close", func(t *testing.T) {
		circuit, err := newE2EETestCircuit()
		require.NoError(t, err)
		circuit.dialer.ShutdownTimeout = 50 * time.Millisecond
		pair, err := newTls13TestPair(circuit)
		require.NoError(t, err)
		require.NoError(t, pair.establish())
		require.NoError(t, pair.dialer.tls.closeNotify())

		err = pair.dialer.tls.awaitPeerClose()

		require.ErrorAs(t, err, new(*circuitTimeout))
	})

	t.Run("a circuit that ends between chunks is the end of the stream", func(t *testing.T) {
		pair, err := newEstablishedTls13TestPair()
		require.NoError(t, err)
		pair.dialerLink.closeWrite()

		_, err = pair.host.Read(make([]byte, 8))

		require.ErrorIs(t, err, io.EOF)
		require.Empty(t, e2ee.NameOf(err))
	})

	t.Run("a circuit that ends inside a record is an unclean shutdown", func(t *testing.T) {
		pair, err := newEstablishedTls13TestPair()
		require.NoError(t, err)
		_, err = pair.dialer.writeTo([]byte("to the host"), pair.dialerLink)
		require.NoError(t, err)
		record := <-pair.hostLink.rx
		pair.hostLink.rx <- record[:len(record)-4]
		pair.dialerLink.closeWrite()

		_, err = pair.host.Read(make([]byte, 64))

		require.Equal(t, e2ee.TlsUncleanShutdown, e2ee.NameOf(err))
	})

	t.Run("a changed record fails its authentication", func(t *testing.T) {
		pair, err := newEstablishedTls13TestPair()
		require.NoError(t, err)
		_, err = pair.dialer.writeTo([]byte("to the host"), pair.dialerLink)
		require.NoError(t, err)
		record := <-pair.hostLink.rx
		record[len(record)-1] ^= 0xFF
		pair.hostLink.rx <- record

		_, err = pair.host.Read(make([]byte, 64))

		require.Equal(t, e2ee.TlsRecordAuthenticationFailed, e2ee.NameOf(err))
	})

	t.Run("a host gives up when the handshake does not finish", func(t *testing.T) {
		circuit, err := newE2EETestCircuit()
		require.NoError(t, err)
		circuit.negotiation.HandshakeTimeout = 50 * time.Millisecond
		pair, err := newTls13TestPair(circuit)
		require.NoError(t, err)

		err = <-pair.startHost()

		require.Equal(t, e2ee.TlsHandshakeTimeout, e2ee.NameOf(err))
		require.Nil(t, pair.host.tls)
	})

	t.Run("a dialer gives up when the handshake does not finish", func(t *testing.T) {
		circuit, err := newE2EETestCircuit()
		require.NoError(t, err)
		circuit.dialer.HandshakeTimeout = 50 * time.Millisecond
		pair, err := newTls13TestPair(circuit)
		require.NoError(t, err)

		err = pair.dial()

		require.Equal(t, e2ee.TlsHandshakeTimeout, e2ee.NameOf(err))
		require.Nil(t, pair.dialer.tls)
	})
}

func Test_Tls13_Peer(t *testing.T) {
	t.Run("a host refuses a dialer whose certificate names another identity", func(t *testing.T) {
		circuit, err := newE2EETestCircuit()
		require.NoError(t, err)
		circuit.dialer.Certificate, err = circuit.newCertificate("spiffe://network.example.com/identity/mallory", x509.ExtKeyUsageClientAuth)
		require.NoError(t, err)
		pair, err := newTls13TestPair(circuit)
		require.NoError(t, err)
		hostResult := pair.startHost()

		_ = pair.dial()

		require.Equal(t, e2ee.PeerIdentityMismatch, e2ee.NameOf(<-hostResult))
		require.Nil(t, pair.host.tls)
	})

	t.Run("a dialer refuses a host whose certificate names another identity", func(t *testing.T) {
		circuit, err := newE2EETestCircuit()
		require.NoError(t, err)
		circuit.negotiation.Certificate, err = circuit.newCertificate("spiffe://network.example.com/identity/mallory", x509.ExtKeyUsageServerAuth)
		require.NoError(t, err)
		pair, err := newTls13TestPair(circuit)
		require.NoError(t, err)
		hostResult := pair.startHost()

		err = pair.dial()

		require.Equal(t, e2ee.PeerIdentityMismatch, e2ee.NameOf(err))
		require.Nil(t, pair.dialer.tls)
		require.Error(t, <-hostResult)
	})

	t.Run("a dialer refuses a host whose certificate lacks serverAuth", func(t *testing.T) {
		circuit, err := newE2EETestCircuit()
		require.NoError(t, err)
		circuit.negotiation.Certificate, err = circuit.newCertificate("spiffe://network.example.com/identity/host1", x509.ExtKeyUsageClientAuth)
		require.NoError(t, err)
		pair, err := newTls13TestPair(circuit)
		require.NoError(t, err)
		hostResult := pair.startHost()

		err = pair.dial()

		require.Equal(t, e2ee.PeerCertificateInvalid, e2ee.NameOf(err))
		require.Error(t, <-hostResult)
	})

	t.Run("a host refuses a dialer whose certificate lacks clientAuth", func(t *testing.T) {
		circuit, err := newE2EETestCircuit()
		require.NoError(t, err)
		circuit.dialer.Certificate, err = circuit.newCertificate("spiffe://network.example.com/identity/dialer1", x509.ExtKeyUsageServerAuth)
		require.NoError(t, err)
		pair, err := newTls13TestPair(circuit)
		require.NoError(t, err)
		hostResult := pair.startHost()

		_ = pair.dial()

		require.Equal(t, e2ee.PeerCertificateInvalid, e2ee.NameOf(<-hostResult))
	})

	t.Run("a host refuses a dialer whose certificate another authority issued", func(t *testing.T) {
		circuit, err := newE2EETestCircuit()
		require.NoError(t, err)
		other, err := newE2EETestCircuit()
		require.NoError(t, err)
		circuit.dialer.Certificate, err = other.newCertificate("spiffe://network.example.com/identity/dialer1", x509.ExtKeyUsageClientAuth)
		require.NoError(t, err)
		pair, err := newTls13TestPair(circuit)
		require.NoError(t, err)
		hostResult := pair.startHost()

		_ = pair.dial()

		require.Equal(t, e2ee.PeerCertificateInvalid, e2ee.NameOf(<-hostResult))
	})

	t.Run("a host refuses a dialer whose certificate expired", func(t *testing.T) {
		circuit, err := newE2EETestCircuit()
		require.NoError(t, err)
		circuit.dialer.Certificate, err = circuit.newCertificateUntil("spiffe://network.example.com/identity/dialer1", x509.ExtKeyUsageClientAuth, time.Now().Add(-time.Hour))
		require.NoError(t, err)
		pair, err := newTls13TestPair(circuit)
		require.NoError(t, err)
		hostResult := pair.startHost()

		_ = pair.dial()

		require.Equal(t, e2ee.PeerCertificateInvalid, e2ee.NameOf(<-hostResult))
	})

	t.Run("a host refuses a dialer that presents no certificate", func(t *testing.T) {
		circuit, err := newE2EETestCircuit()
		require.NoError(t, err)
		pair, err := newTls13TestPair(circuit)
		require.NoError(t, err)
		config, err := pair.dialerCircuit.Tls13Config()
		require.NoError(t, err)
		config.Certificates = nil
		raw := &circuitConn{
			base:             pair.dialer,
			w:                pair.dialerLink,
			setReadDeadline:  pair.dialerLink.setReadDeadline,
			setWriteDeadline: pair.dialerLink.setWriteDeadline,
		}
		hostResult := pair.startHost()

		_ = tls.Client(raw, config).Handshake()

		require.Equal(t, e2ee.PeerCertificateMissing, e2ee.NameOf(<-hostResult))
	})

	t.Run("a host refuses a dialer whose ALPN value carries another dial nonce", func(t *testing.T) {
		circuit, err := newE2EETestCircuit()
		require.NoError(t, err)
		pair, err := newTls13TestPair(circuit)
		require.NoError(t, err)
		pair.dialerCircuit, _, err = circuit.newCircuitsOf(e2ee.ModeTls13)
		require.NoError(t, err)
		hostResult := pair.startHost()

		err = pair.dial()

		require.Equal(t, e2ee.TlsAlpnMismatch, e2ee.NameOf(err))
		require.Equal(t, e2ee.TlsAlpnMismatch, e2ee.NameOf(<-hostResult))
	})

	t.Run("a dialer refuses a host that runs TLS 1.2", func(t *testing.T) {
		circuit, err := newE2EETestCircuit()
		require.NoError(t, err)
		pair, err := newTls13TestPair(circuit)
		require.NoError(t, err)
		config, err := pair.hostCircuit.Tls13Config()
		require.NoError(t, err)
		config.MinVersion = tls.VersionTLS12
		config.MaxVersion = tls.VersionTLS12
		raw := &circuitConn{
			base:             pair.host,
			w:                pair.hostLink,
			setReadDeadline:  pair.hostLink.setReadDeadline,
			setWriteDeadline: pair.hostLink.setWriteDeadline,
		}
		go tls.Server(raw, config).Handshake()

		err = pair.dial()

		require.Equal(t, e2ee.TlsVersionNotSupported, e2ee.NameOf(err))
	})

	t.Run("a dialer with a certificate chain over the limit does not start the handshake", func(t *testing.T) {
		circuit, err := newE2EETestCircuit()
		require.NoError(t, err)
		leaf := circuit.dialer.Certificate.Certificate[0]
		circuit.dialer.Certificate.Certificate = [][]byte{leaf, leaf, leaf, leaf, leaf, leaf, leaf, leaf, leaf}
		pair, err := newTls13TestPair(circuit)
		require.NoError(t, err)

		err = pair.dial()

		require.Equal(t, e2ee.LocalCertificateChainTooLarge, e2ee.NameOf(err))
		require.Empty(t, pair.hostLink.rx)
	})
}

func Test_Circuit_Tls13Alpn(t *testing.T) {
	circuit, err := newE2EETestCircuit()
	require.NoError(t, err)
	dialerCircuit, hostCircuit, err := circuit.newCircuitsOf(e2ee.ModeTls13)
	require.NoError(t, err)

	dialerAlpn, dialerErr := dialerCircuit.Tls13Alpn()
	hostAlpn, hostErr := hostCircuit.Tls13Alpn()

	require.NoError(t, dialerErr)
	require.NoError(t, hostErr)
	require.Equal(t, "ziti-e2ee/1/identity/dialer1/"+circuit.dialNonce, dialerAlpn)
	require.Equal(t, dialerAlpn, hostAlpn)
}
