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
	"crypto/tls"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"io"
	"net"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/michaelquigley/pfxlog"
	"github.com/openziti/sdk-golang/v2/ziti/edge"
	"github.com/openziti/sdk-golang/v2/ziti/edge/e2ee"
)

// maxTls13ChunkSize is the largest application chunk the tls13 mode carries in one frame.
const maxTls13ChunkSize = 0xFFFF

// tls13ChunkOverhead is what the tls13 mode adds to a chunk that fits one TLS record: the 2-byte
// length of the chunk, the 5-byte record header, the 1-byte content type, and the 16-byte
// authentication tag.
const tls13ChunkOverhead = 2 + 5 + 1 + 16

// circuitTimeout is the error a circuitConn read returns when its deadline passes. The TLS
// connection above keeps its state after it, so a later read continues.
type circuitTimeout struct {
	cause error
}

var _ net.Error = (*circuitTimeout)(nil)

func (self *circuitTimeout) Error() string   { return self.cause.Error() }
func (self *circuitTimeout) Unwrap() error   { return self.cause }
func (self *circuitTimeout) Timeout() bool   { return true }
func (self *circuitTimeout) Temporary() bool { return true }

// circuitAddr is the address of either end of a circuitConn.
type circuitAddr struct{}

var _ net.Addr = circuitAddr{}

func (circuitAddr) Network() string { return "ziti-circuit" }
func (circuitAddr) String() string  { return "ziti-circuit" }

// circuitConn presents the Data messages of a circuit as the byte stream TLS runs over. Close
// does nothing: the edge conn that owns the circuit closes it.
type circuitConn struct {
	base             *edgeConnBase
	w                io.Writer
	setReadDeadline  func(time.Time) error
	setWriteDeadline func(time.Time) error
	pending          []byte
}

var _ net.Conn = (*circuitConn)(nil)

// Read returns bytes of the next Data message. It returns io.EOF once the peer has sent its FIN.
func (self *circuitConn) Read(p []byte) (int, error) {
	for len(self.pending) == 0 {
		if self.base.chunkReader.ReadFIN() {
			return 0, io.EOF
		}

		data, flags, err := self.base.chunkReader.source()
		if err != nil {
			if errors.Is(err, io.EOF) || errors.Is(err, ErrClosed) {
				self.base.chunkReader.MarkFIN()
				return 0, io.EOF
			}
			var netErr net.Error
			if errors.Is(err, os.ErrDeadlineExceeded) || (errors.As(err, &netErr) && netErr.Timeout()) {
				return 0, &circuitTimeout{cause: err}
			}
			return 0, err
		}

		if flags&edge.FIN != 0 {
			self.base.chunkReader.MarkFIN()
		}
		self.pending = data
	}

	n := copy(p, self.pending)
	self.pending = self.pending[n:]
	return n, nil
}

// Write sends p as one Data message.
func (self *circuitConn) Write(p []byte) (int, error) {
	buf := make([]byte, len(p))
	copy(buf, p)
	if _, err := self.w.Write(buf); err != nil {
		return 0, err
	}
	return len(p), nil
}

func (self *circuitConn) Close() error         { return nil }
func (self *circuitConn) LocalAddr() net.Addr  { return circuitAddr{} }
func (self *circuitConn) RemoteAddr() net.Addr { return circuitAddr{} }

func (self *circuitConn) SetDeadline(t time.Time) error {
	if err := self.SetReadDeadline(t); err != nil {
		return err
	}
	return self.SetWriteDeadline(t)
}

func (self *circuitConn) SetReadDeadline(t time.Time) error {
	return self.setReadDeadline(t)
}

func (self *circuitConn) SetWriteDeadline(t time.Time) error {
	return self.setWriteDeadline(t)
}

// tls13Stream carries application chunks over the TLS connection of a tls13 circuit. Each chunk
// is framed with a 2-byte little-endian length, so a read returns the chunks a peer wrote.
type tls13Stream struct {
	conn      *tls.Conn
	writeLock sync.Mutex
	readLock  sync.Mutex

	// shutdownTimeout is how long awaitPeerClose waits for the close_notify of the peer.
	shutdownTimeout time.Duration

	// peerEnded is closed once a read returned the end of what the peer sent.
	peerEnded     chan struct{}
	peerEndedOnce sync.Once

	header     [2]byte
	headerRead int
	chunk      []byte
	chunkRead  int
	inHeader   bool
	pending    []byte
}

func newTls13Stream(conn *tls.Conn, shutdownTimeout time.Duration) *tls13Stream {
	return &tls13Stream{
		conn:            conn,
		shutdownTimeout: shutdownTimeout,
		peerEnded:       make(chan struct{}),
		inHeader:        true,
	}
}

// readTls reads from the TLS connection and records the end of what the peer sent.
func (self *tls13Stream) readTls(p []byte) (int, error) {
	n, err := self.conn.Read(p)
	if errors.Is(err, io.EOF) {
		self.peerEndedOnce.Do(self.markPeerEnded)
	}
	return n, err
}

func (self *tls13Stream) markPeerEnded() {
	close(self.peerEnded)
}

// Read returns the next chunk, or the rest of one a smaller p left behind. A read that a
// deadline interrupts keeps the part of the chunk it has, and the next read continues. It
// returns io.EOF when the peer ended the stream between chunks.
func (self *tls13Stream) Read(p []byte) (int, error) {
	self.readLock.Lock()
	defer self.readLock.Unlock()

	if len(self.pending) > 0 {
		n := copy(p, self.pending)
		self.pending = self.pending[n:]
		return n, nil
	}

	for self.inHeader {
		n, err := self.readTls(self.header[self.headerRead:])
		self.headerRead += n
		if self.headerRead == len(self.header) {
			self.chunk = make([]byte, binary.LittleEndian.Uint16(self.header[:]))
			self.chunkRead = 0
			self.headerRead = 0
			self.inHeader = false
			break
		}
		if err != nil {
			if errors.Is(err, io.EOF) && self.headerRead > 0 {
				return 0, e2ee.NewError(e2ee.TlsUncleanShutdown, io.ErrUnexpectedEOF)
			}
			return 0, tls13ReadError(err)
		}
	}

	for self.chunkRead < len(self.chunk) {
		n, err := self.readTls(self.chunk[self.chunkRead:])
		self.chunkRead += n
		if err != nil && self.chunkRead < len(self.chunk) {
			if errors.Is(err, io.EOF) {
				return 0, e2ee.NewError(e2ee.TlsUncleanShutdown, io.ErrUnexpectedEOF)
			}
			return 0, tls13ReadError(err)
		}
	}

	chunk := self.chunk
	self.chunk = nil
	self.inHeader = true

	n := copy(p, chunk)
	self.pending = chunk[n:]
	return n, nil
}

// Write sends data as one chunk. Data over maxTls13ChunkSize is sent as several chunks.
func (self *tls13Stream) Write(data []byte) (int, error) {
	self.writeLock.Lock()
	defer self.writeLock.Unlock()

	written := 0
	for {
		part := data[written:]
		if len(part) > maxTls13ChunkSize {
			part = part[:maxTls13ChunkSize]
		}

		frame := make([]byte, 2+len(part))
		binary.LittleEndian.PutUint16(frame, uint16(len(part)))
		copy(frame[2:], part)

		if _, err := self.conn.Write(frame); err != nil {
			return written, err
		}

		written += len(part)
		if written == len(data) {
			return written, nil
		}
	}
}

// closeNotify tells the peer this end has closed the TLS connection.
func (self *tls13Stream) closeNotify() error {
	return self.conn.Close()
}

// awaitPeerClose waits up to shutdownTimeout for the close_notify of the peer and discards the
// data the peer sends before it. It does nothing when shutdownTimeout is zero. While another
// read is in progress it waits for that read to reach the close_notify instead.
func (self *tls13Stream) awaitPeerClose() error {
	if self.shutdownTimeout <= 0 {
		return nil
	}

	if !self.readLock.TryLock() {
		select {
		case <-self.peerEnded:
			return nil
		case <-time.After(self.shutdownTimeout):
			return &circuitTimeout{cause: os.ErrDeadlineExceeded}
		}
	}
	defer self.readLock.Unlock()

	if err := self.conn.SetReadDeadline(time.Now().Add(self.shutdownTimeout)); err != nil {
		return err
	}

	buf := make([]byte, maxChunkMessageSize)
	for {
		if _, err := self.readTls(buf); err != nil {
			if errors.Is(err, io.EOF) {
				return nil
			}
			return err
		}
	}
}

// tls13ReadError names a failed read of an established TLS connection. A timeout and io.EOF are
// returned as they are.
func tls13ReadError(err error) error {
	var netErr net.Error
	if errors.Is(err, io.EOF) || (errors.As(err, &netErr) && netErr.Timeout()) {
		return err
	}
	if e2ee.NameOf(err) != "" {
		return err
	}
	if errors.Is(err, io.ErrUnexpectedEOF) {
		return e2ee.NewError(e2ee.TlsUncleanShutdown, err)
	}
	if strings.Contains(err.Error(), "bad record MAC") {
		return e2ee.NewError(e2ee.TlsRecordAuthenticationFailed, err)
	}
	return e2ee.NewError(e2ee.TlsProtocolError, err)
}

// tls13HandshakeError names a failed TLS handshake.
func tls13HandshakeError(err error) error {
	if e2ee.NameOf(err) != "" {
		return err
	}

	var netErr net.Error
	if errors.As(err, &netErr) && netErr.Timeout() {
		return e2ee.NewError(e2ee.TlsHandshakeTimeout, err)
	}

	var certErr *tls.CertificateVerificationError
	if errors.As(err, &certErr) {
		return e2ee.NewError(e2ee.PeerCertificateInvalid, err)
	}

	text := err.Error()
	switch {
	case strings.Contains(text, "no application protocol"), strings.Contains(text, "unsupported application protocols"):
		return e2ee.NewError(e2ee.TlsAlpnMismatch, err)
	case strings.Contains(text, "protocol version"), strings.Contains(text, "unsupported versions"):
		return e2ee.NewError(e2ee.TlsVersionNotSupported, err)
	case strings.Contains(text, "no cipher suite"), strings.Contains(text, "handshake failure"):
		return e2ee.NewError(e2ee.TlsCipherNotSupported, err)
	case strings.Contains(text, "bad record MAC"):
		return e2ee.NewError(e2ee.TlsRecordAuthenticationFailed, err)
	case errors.Is(err, io.EOF), errors.Is(err, io.ErrUnexpectedEOF), errors.Is(err, ErrClosed):
		return e2ee.NewError(e2ee.MeshTransportError, err)
	}

	return e2ee.NewError(e2ee.TlsProtocolError, err)
}

// establishTls13 runs this endpoint's side of the tls13 mode: a TLS 1.3 handshake over the
// circuit, as the client for a dialer and as the server for a host. The handshake has verified
// the peer when it returns. Reads and writes of the conn then go through TLS.
func (base *edgeConnBase) establishTls13(circuit *e2ee.Circuit, w io.Writer, setReadDeadline func(time.Time) error, setWriteDeadline func(time.Time) error) error {
	start := time.Now()

	config, err := circuit.Tls13Config()
	if err != nil {
		return err
	}

	raw := &circuitConn{
		base:             base,
		w:                w,
		setReadDeadline:  setReadDeadline,
		setWriteDeadline: setWriteDeadline,
	}

	var conn *tls.Conn
	if circuit.Role() == e2ee.RoleDialer {
		conn = tls.Client(raw, config)
	} else {
		conn = tls.Server(raw, config)
	}

	if err = raw.SetReadDeadline(start.Add(circuit.HandshakeTimeout())); err != nil {
		return e2ee.NewError(e2ee.MeshTransportError, err)
	}

	if err = conn.Handshake(); err != nil {
		return tls13HandshakeError(err)
	}

	if err = raw.SetReadDeadline(time.Time{}); err != nil {
		return e2ee.NewError(e2ee.MeshTransportError, err)
	}

	base.crypto = true
	base.e2eeMode = circuit.Mode
	base.tls = newTls13Stream(conn, circuit.ShutdownTimeout())

	base.logTls13Established(circuit, conn.ConnectionState(), start)
	return nil
}

// closeTls13 sends the TLS close_notify of a tls13 conn the application closes, then waits up to
// the shutdown timeout for the close_notify of the peer. It does nothing on a conn of another
// mode or one that is already closed.
func (base *edgeConnBase) closeTls13() {
	if base.tls == nil || base.flags.IsSet(flagClosed) {
		return
	}

	logger := pfxlog.Logger().WithField("circuitId", base.circuitId).WithField("marker", base.marker)
	if err := base.tls.closeNotify(); err != nil {
		logger.WithError(err).Warn("tls13 E2EE closed without sending close_notify")
		return
	}
	if err := base.tls.awaitPeerClose(); err != nil {
		logger.WithError(err).Debug("tls13 E2EE closed before the close_notify of the peer arrived")
		return
	}
	logger.Debug("tls13 E2EE closed")
}

// logTls13Established logs the connection fields of an established tls13 circuit.
func (base *edgeConnBase) logTls13Established(circuit *e2ee.Circuit, state tls.ConnectionState, start time.Time) {
	logger := pfxlog.Logger().
		WithField("circuitId", circuit.Id).
		WithField("marker", base.marker).
		WithField("tlsVersion", tls.VersionName(state.Version)).
		WithField("cipherSuite", tls.CipherSuiteName(state.CipherSuite)).
		WithField("keyExchangeGroup", state.CurveID.String()).
		WithField("alpn", state.NegotiatedProtocol).
		WithField("localIdentity", circuit.Claims.Peer(peerRoleOf(circuit.Role()))).
		WithField("peerIdentity", circuit.Claims.Peer(circuit.Role())).
		WithField("provider", "go crypto/tls").
		WithField("handshakeDuration", time.Since(start)).
		WithField("dialNonce", circuit.Claims.DialNonce).
		WithField("circuitJwtKid", circuit.Claims.KeyId)

	if len(state.PeerCertificates) > 0 {
		leaf := state.PeerCertificates[0]
		fingerprint := sha256.Sum256(leaf.Raw)
		logger = logger.
			WithField("peerLeafFingerprint", hex.EncodeToString(fingerprint[:])).
			WithField("peerCertificateExpiry", leaf.NotAfter)
	}

	logger.Debug("tls13 E2EE established")
}

// peerRoleOf returns the side of a circuit opposite role.
func peerRoleOf(role e2ee.Role) e2ee.Role {
	if role == e2ee.RoleDialer {
		return e2ee.RoleHost
	}
	return e2ee.RoleDialer
}
