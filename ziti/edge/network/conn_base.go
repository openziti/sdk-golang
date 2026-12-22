/*
	Copyright 2019 NetFoundry Inc.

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
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"github.com/michaelquigley/pfxlog"
	"github.com/openziti/channel/v5"
	"github.com/openziti/foundation/v2/concurrenz"
	"github.com/openziti/sdk-golang/v2/inspect"
	"github.com/openziti/sdk-golang/v2/secretstream"
	"github.com/openziti/sdk-golang/v2/secretstream/kx"
	"github.com/openziti/sdk-golang/v2/ziti/edge"
	"github.com/pkg/errors"
	"github.com/sirupsen/logrus"
)

// RouterSender provides access to the router channel for sending protocol messages.
// This is the interface that becomes pluggable for P2P multi-path.
type RouterSender interface {
	SendPayload(msg *channel.Message, ctx context.Context) error
	TrySendPayload(msg *channel.Message) (bool, error)
	SendAcknowledgement(msg *channel.Message) error
	SendControlMessage(msg *channel.Message) error
	IsClosed() bool
}

type routerSenderImpl struct {
	ch edge.MsgChannel
}

func newRouterSender(ch edge.MsgChannel) *routerSenderImpl {
	return &routerSenderImpl{ch: ch}
}

func (s *routerSenderImpl) SendPayload(msg *channel.Message, ctx context.Context) error {
	return msg.WithContext(ctx).SendAndWaitForWire(s.ch.GetDefaultSender())
}

func (s *routerSenderImpl) TrySendPayload(msg *channel.Message) (bool, error) {
	return s.ch.GetDefaultSender().TrySend(msg)
}

func (s *routerSenderImpl) SendAcknowledgement(msg *channel.Message) error {
	return s.ch.GetDefaultSender().Send(msg)
}

func (s *routerSenderImpl) SendControlMessage(msg *channel.Message) error {
	return s.ch.GetDefaultSender().Send(msg)
}

func (s *routerSenderImpl) IsClosed() bool {
	return s.ch.GetChannel().IsClosed()
}

// edgeConnBase contains the shared fields and delegate-free methods for edge connections.
// Both edgeConnLegacy and edgeConnXgress embed this type.
// Bits of edgeConnBase.flags. flagFinRead and flagStateClosedReceived are used only by
// edgeConnLegacy, to close on whichever of "read side reached EOF" and "StateClosed received"
// comes second; the rest are shared by both conn types.
const (
	flagClosed = iota
	flagSentFIN
	flagFinRead
	flagStateClosedReceived
	// flagClosedByApp is set by the application's Close, before the close wakes waiting reads and
	// writes, so they see it. Reads and writes then fail with net.ErrClosed, where after any other
	// close reads return what is held, then io.EOF.
	flagClosedByApp
)

type edgeConnBase struct {
	flags                 concurrenz.AtomicBitSet
	closeNotify           chan struct{}
	serviceName           string
	sourceIdentity        string
	acceptCompleteHandler *newConnHandler
	marker                string
	circuitId             string
	customState           map[int32][]byte
	crypto                bool
	keyPair               *kx.KeyPair
	sender                secretstream.Encryptor
	chunkReader           *edgeChunkReader
	appData               []byte
	sync.Mutex
	data atomic.Value
}

// GetData retrieves arbitrary connection-specific context data associated with this connection.
func (base *edgeConnBase) GetData() any {
	return base.data.Load()
}

// SetData stores arbitrary connection-specific context data for this connection.
func (base *edgeConnBase) SetData(data any) {
	base.data.Store(data)
}

// IsClosed returns true if this connection has been closed.
func (base *edgeConnBase) IsClosed() bool {
	return base.flags.IsSet(flagClosed)
}

// Network returns the service name for this connection.
func (base *edgeConnBase) Network() string {
	return base.serviceName
}

// SourceIdentifier returns the source identity of this connection.
func (base *edgeConnBase) SourceIdentifier() string {
	return base.sourceIdentity
}

// GetCircuitId returns the circuit ID for this connection.
func (base *edgeConnBase) GetCircuitId() string {
	return base.circuitId
}

// GetStickinessToken returns the stickiness token from the custom state.
func (base *edgeConnBase) GetStickinessToken() []byte {
	return base.customState[edge.StickinessTokenHeader]
}

// GetDialerIdentityId returns the dialer identity ID from the custom state.
func (base *edgeConnBase) GetDialerIdentityId() string {
	return string(base.customState[edge.DialerIdentityId])
}

// GetDialerIdentityName returns the dialer identity name from the custom state.
func (base *edgeConnBase) GetDialerIdentityName() string {
	return string(base.customState[edge.DialerIdentityName])
}

// GetAppData returns the application data sent during connection establishment.
func (base *edgeConnBase) GetAppData() []byte {
	return base.appData
}

// Marker returns the random tracing marker for this connection.
func (base *edgeConnBase) Marker() string {
	return base.marker
}

// setAcceptCompleteHandler installs the deferred-accept handler used for
// manualStart listeners.
func (base *edgeConnBase) setAcceptCompleteHandler(h *newConnHandler) {
	base.acceptCompleteHandler = h
}

// baseState returns the connection state fields that are common to all conn
// types. Type-specific GetState/Inspect implementations start from this map
// and layer their own identifier ("id" for legacy, "connId" for xgress) and
// any extra fields on top. circuitId is already included and serves as the
// primary identifier for xgress conns.
func (base *edgeConnBase) baseState() map[string]any {
	return map[string]any{
		"serviceName":        base.serviceName,
		"closed":             base.flags.IsSet(flagClosed),
		"encryptionRequired": base.crypto,
		"encrypted":          base.chunkReader.IsEncrypted(),
		"readFIN":            base.chunkReader.ReadFIN(),
		"sentFIN":            base.flags.IsSet(flagSentFIN),
		"marker":             base.marker,
		"circuitId":          base.circuitId,
	}
}

// InspectSink returns a VirtualConnDetail for this connection.
func (base *edgeConnBase) InspectSink(connId uint32) *inspect.VirtualConnDetail {
	return &inspect.VirtualConnDetail{
		ConnId:      connId,
		SinkType:    "dial",
		ServiceName: base.serviceName,
		Closed:      base.flags.IsSet(flagClosed),
		CircuitId:   base.circuitId,
	}
}

// HandleConnInspect handles a ContentTypeConnInspectRequest. The wire-level
// connId is used to address the reply; the body is supplied by the caller
// (each conn type owns the content of its own inspect payload).
func (base *edgeConnBase) HandleConnInspect(connId uint32, body string, msg *channel.Message, ch edge.SdkChannel) {
	resp := edge.NewConnInspectResponse(connId, edge.ConnTypeDial, body)
	if err := resp.ReplyTo(msg).Send(ch.GetControlSender()); err != nil {
		logrus.WithFields(edge.GetLoggerFields(msg)).WithError(err).
			Error("failed to send inspect response")
	}
}

// marshalState JSON-encodes a state map. Errors are logged but not returned —
// callers receive a (possibly empty) string and no recovery is meaningful.
func marshalState(state map[string]any) string {
	out, err := json.Marshal(state)
	if err != nil {
		pfxlog.Logger().WithError(err).Error("unable to marshal inspect result")
	}
	return string(out)
}

// sendInspectReply wraps the wire-level reply for ContentTypeInspectResponse.
func sendInspectReply(connId uint32, msg *channel.Message, ch edge.SdkChannel, resp *inspect.SdkInspectResponse) {
	reply, err := edge.NewInspectResponse(connId, resp)
	if err != nil {
		pfxlog.Logger().WithError(err).Error("failed to create inspect response")
		return
	}
	reply.ReplyTo(msg)
	if err = reply.WithTimeout(5 * time.Second).Send(ch.GetControlSender()); err != nil {
		pfxlog.Logger().WithError(err).Error("failed to send inspect response")
	}
}

// CompleteAcceptSuccess completes a manual-start accept handshake successfully.
// closeFunc is the conn's close method — invoked (with notifyCtrl=false) if the
// deferred accept fails and cleanup was not handled by dialSucceeded itself.
func (base *edgeConnBase) CompleteAcceptSuccess(connId uint32, closeFunc func(bool)) error {
	if base.acceptCompleteHandler != nil {
		err, cleanupHandled := base.acceptCompleteHandler.dialSucceeded()

		if err != nil && !cleanupHandled {
			logger := pfxlog.Logger().
				WithField("connId", connId).
				WithField("circuitId", base.circuitId)

			closeFunc(false)

			reply := edge.NewDialFailedMsg(connId, err.Error())
			reply.ReplyTo(base.acceptCompleteHandler.message)
			if sendErr := reply.WithTimeout(5 * time.Second).SendAndWaitForWire(base.acceptCompleteHandler.ctrlSender); sendErr != nil {
				logger.WithError(sendErr).Error("failed to send reply to dial request")
			}
		}

		base.acceptCompleteHandler = nil

		return err
	}
	return nil
}

// CompleteAcceptFailed completes a manual-start accept handshake with a failure.
func (base *edgeConnBase) CompleteAcceptFailed(err error) {
	if base.acceptCompleteHandler != nil {
		base.acceptCompleteHandler.dialFailed(err)
		base.acceptCompleteHandler = nil
	}
}

// establishServerCrypto sets up server-side encryption keys and returns the tx header.
func (base *edgeConnBase) establishServerCrypto(keypair *kx.KeyPair, peerKey []byte, method edge.CryptoMethod) ([]byte, error) {
	var err error
	var rx, tx []byte

	if method != edge.CryptoMethodLibsodium {
		return nil, unsupportedCrypto
	}
	if rx, tx, err = keypair.ServerSessionKeys(peerKey); err != nil {
		return nil, errors.Wrap(err, "failed key exchange")
	}

	var txHeader []byte
	if base.sender, txHeader, err = secretstream.NewEncryptor(tx); err != nil {
		return nil, errors.Wrap(err, "failed to establish crypto stream")
	}

	base.chunkReader.SetRxKey(rx)

	return txHeader, nil
}

// Read reads the conn's data through the chunk reader, which handles buffering, decryption and
// multipart splitting. Once the application has closed the conn, Read returns an error wrapping
// net.ErrClosed and no data, as does a Read waiting when Close is called. After any other close it
// returns what the conn still holds, then io.EOF.
func (base *edgeConnBase) Read(p []byte) (int, error) {
	// A Read that reached an xgress conn's end of stream after Close would send the peer a
	// write-failed, which not every peer handles, so a closed conn skips the reader.
	if base.flags.IsSet(flagClosedByApp) {
		return 0, net.ErrClosed
	}
	n, err := base.chunkReader.Read(p)
	// Checked again so that a Read waiting when Close ran reports the close too.
	if base.flags.IsSet(flagClosedByApp) {
		return 0, net.ErrClosed
	}
	return n, err
}

// closedErr returns the error I/O on a closed conn returns, or nil while the conn is open: net.ErrClosed
// once the application has closed it.
func (base *edgeConnBase) closedErr() error {
	if base.flags.IsSet(flagClosedByApp) {
		return net.ErrClosed
	}
	if base.IsClosed() {
		return errors.New("connection closed")
	}
	return nil
}

// writeTo writes data to the given writer, applying end-to-end encryption via base.sender when
// configured. Mode-specific conn types pass their own writer (msgCh for legacy, xgress writeAdapter
// for xgress). A write the close of the conn ends returns the closed error, not how it was ended.
func (base *edgeConnBase) writeTo(data []byte, w io.Writer) (int, error) {
	if err := base.closedErr(); err != nil {
		return 0, err
	}
	if base.flags.IsSet(flagSentFIN) {
		return 0, errors.New("connection closed for writes")
	}

	n, err := base.write(data, w)
	if err != nil {
		if closedErr := base.closedErr(); closedErr != nil {
			return 0, closedErr
		}
	}
	return n, err
}

func (base *edgeConnBase) write(data []byte, w io.Writer) (int, error) {
	if base.sender != nil {
		base.Lock()
		defer base.Unlock()

		cipherData, err := base.sender.Push(data, secretstream.TagMessage)
		if err != nil {
			return 0, err
		}

		_, err = w.Write(cipherData)
		return len(data), err
	}

	copyBuf := make([]byte, len(data))
	copy(copyBuf, data)
	return w.Write(copyBuf)
}

// beginClose performs the shared first stage of connection close: atomically
// flips the closed flag (returning false if already closed), and propagates
// the end-of-stream signal to readers and writers. Type-specific close logic
// runs after a true return.
func (base *edgeConnBase) beginClose() bool {
	if !base.markClosed() {
		return false
	}
	base.chunkReader.MarkFIN()
	return true
}

// markClosed is beginClose without ending reads: it flips the closed flag, returning false if it was
// already set, and ends writes.
func (base *edgeConnBase) markClosed() bool {
	if base.flags.GetAndSet(flagClosed).IsSet(flagClosed) {
		return false
	}
	close(base.closeNotify)
	base.flags.Set(flagSentFIN, true)
	return true
}

// establishClientCryptoTo sets up client-side encryption and writes the tx
// crypto header to the given writer.
func (base *edgeConnBase) establishClientCryptoTo(keypair *kx.KeyPair, peerKey []byte, method edge.CryptoMethod, w io.Writer) error {
	var err error
	var rx, tx []byte

	if method != edge.CryptoMethodLibsodium {
		return unsupportedCrypto
	}

	if rx, tx, err = keypair.ClientSessionKeys(peerKey); err != nil {
		return errors.Wrap(err, "failed key exchange")
	}

	var txHeader []byte
	if base.sender, txHeader, err = secretstream.NewEncryptor(tx); err != nil {
		return errors.Wrap(err, "failed to establish crypto stream")
	}

	base.chunkReader.SetRxKey(rx)

	if _, err = w.Write(txHeader); err != nil {
		return errors.Wrap(err, "failed to write crypto header")
	}

	return nil
}

// xgressAddr implements net.Addr for xgress mode connections.
type xgressAddr struct {
	connId   uint32
	routerId string
	label    string
}

func (a *xgressAddr) Network() string {
	return "ziti-edge"
}

func (a *xgressAddr) String() string {
	return fmt.Sprintf("ziti-edge-router connId=%v, logical=%v", a.connId, a.label)
}

// newMarker generates a random 8-character base64 string for connection tracing.
func newMarker() string {
	b := make([]byte, 6)
	_, _ = rand.Read(b)
	return base64.URLEncoding.EncodeToString(b)
}
