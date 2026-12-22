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

package edge

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/michaelquigley/pfxlog"
	"github.com/openziti/channel/v5"
	"github.com/openziti/edge-api/rest_model"
	"github.com/openziti/foundation/v2/concurrenz"
	"github.com/openziti/foundation/v2/sequence"
	"github.com/openziti/sdk-golang/v2/inspect"
	"github.com/openziti/sdk-golang/v2/secretstream/kx"
	"github.com/openziti/sdk-golang/v2/xgress"
)

const (
	ConnFlagIdxFirstMsgSent = 0
)

func init() {
	AddAddressParsers()
}

// ServiceSubscriptionHandler receives service change push messages from an edge router.
type ServiceSubscriptionHandler interface {
	HandleServiceChangeSet(conn RouterConn, msg *channel.Message)
	HandlePostureStateChange(conn RouterConn, msg *channel.Message)
}

type RouterClient interface {
	Connect(ctx context.Context, service *rest_model.ServiceDetail, session *rest_model.SessionDetail, options *DialOptions, envF func() xgress.Env) (Conn, error)
	// ConnectV2 performs a sessionless dial. The router authorizes locally via RDM.
	ConnectV2(ctx context.Context, service *rest_model.ServiceDetail, options *DialOptions, envF func() xgress.Env) (Conn, error)
	// SupportsConnectV2 returns true if the router advertises ConnectV2 support.
	SupportsConnectV2() bool
	Listen(service *rest_model.ServiceDetail, session *rest_model.SessionDetail, options *ListenOptions, envF func() xgress.Env) (RouterHostConn, error)

	//UpdateToken will attempt to send token updates to the connected router. A success/failure response is expected
	//within the timeout period.
	UpdateToken(token []byte, timeout time.Duration) error

	SendPosture(creates []rest_model.PostureResponseCreate) error

	// SubscribeToServiceUpdates sends a subscribe request to the router for service change push notifications.
	// index is the SDK's last committed structural index; -1 requests a full snapshot.
	SubscribeToServiceUpdates(index int64) error

	// UnsubscribeFromServiceUpdates sends an unsubscribe request to the router to stop receiving service change push notifications.
	UnsubscribeFromServiceUpdates() error

	// ResyncPostureState asks the router to re-send a full PostureStateChange; used to recover
	// from a posture seq gap without resetting the structural stream.
	ResyncPostureState() error
}

// EdgeRouterInfo contains the name and address of an edge router.
type EdgeRouterInfo struct {
	Name string
	Addr string
}

// RouterHostConn represents a hosting-side connection to an edge router.
type RouterHostConn interface {
	Identifiable
	// GetEdgeRouterInfo returns the name and address of the edge router for this connection.
	GetEdgeRouterInfo() EdgeRouterInfo
}

type RouterConn interface {
	channel.BindHandler
	io.Closer
	RouterClient
	IsClosed() bool
	// GetRouterAddr returns the address used to connect to the edge router.
	GetRouterAddr() string
	GetRouterName() string
	// GetRouterId returns the edge router's identity id (from the router's certificate identity
	// on the established channel).
	GetRouterId() string
	GetBoolHeader(key int32) bool
	// IsRouterCapable reports whether the router advertised the given capability
	// bit in its hello headers (RouterCapabilitiesHeader bitmask).
	IsRouterCapable(capability int) bool
	Inspect() *inspect.RouterConnInspectDetail
	// SetServiceSubscriptionHandler registers a handler for service change push messages.
	SetServiceSubscriptionHandler(h ServiceSubscriptionHandler)
}

type Identifiable interface {
	Id() uint32
}

type Listener interface {
	net.Listener
	Identifiable
	AcceptEdge() (Conn, error)
	IsClosed() bool
	UpdateCost(cost uint16) error
	UpdatePrecedence(precedence Precedence) error
	UpdateCostAndPrecedence(cost uint16, precedence Precedence) error
	SendHealthEvent(pass bool) error

	// SetConnectionChangeHandler registers a handler invoked with the full set of router-hosting
	// connections whenever it changes, so an app can observe which routers currently host the
	// service.
	SetConnectionChangeHandler(func(conn []RouterHostConn))

	// SetErrorEventHandler registers a handler for asynchronous hosting errors (e.g. a router
	// refusing a bind, delivered as a typed ConnError where the router sent a structured denial).
	SetErrorEventHandler(func(error))

	// GetErrorEventHandler returns the currently registered asynchronous error handler, or nil.
	GetErrorEventHandler() func(error)
}

// SessionListener adds legacy service-session visibility to Listener. Service sessions are part
// of the deprecated token-backed dial/bind flow; new code should not depend on this interface.
type SessionListener interface {
	Listener
	GetCurrentSession() *rest_model.SessionDetail
}

type CloseWriter interface {
	CloseWrite() error
}

// DialProtocol identifies which dial protocol a dial attempt used; it is
// reported on the SDK's dial events rather than tracked on connections.
type DialProtocol byte

const (
	// DialProtocolNone is the zero value, for connections that were not dialed
	// (e.g. hosting-side accepted connections).
	DialProtocolNone DialProtocol = iota
	// DialProtocolConnectV1 is the session-token-based V1 dial protocol.
	DialProtocolConnectV1
	// DialProtocolConnectV2 is the sessionless Connect-V2 dial protocol.
	DialProtocolConnectV2
)

// String returns a stable, human-readable protocol name, empty for
// DialProtocolNone.
func (p DialProtocol) String() string {
	switch p {
	case DialProtocolConnectV1:
		return "connect-v1"
	case DialProtocolConnectV2:
		return "connect-v2"
	default:
		return ""
	}
}

// ServiceConn is a connection to a ziti service. It closes as a net.Conn does: once Close is called,
// Read and Write, including any already waiting, fail with an error wrapping net.ErrClosed. When the
// connection is closed any other way, as when the other side closes it, Read returns what the
// connection still holds, then io.EOF, and Write fails. A read or write deadline that passes fails the
// call with an error wrapping os.ErrDeadlineExceeded.
type ServiceConn interface {
	net.Conn
	CloseWriter
	IsClosed() bool
	GetAppData() []byte
	SourceIdentifier() string
	TraceRoute(hops uint32, timeout time.Duration) (*TraceRouteResult, error)
	GetCircuitId() string
	GetStickinessToken() []byte
	GetDialerIdentityId() string
	GetDialerIdentityName() string
}

type Conn interface {
	ServiceConn
	Identifiable
	GetState() string
	CompleteAcceptSuccess() error
	CompleteAcceptFailed(err error)
}

type MsgChannel struct {
	SdkChannel
	id            uint32
	msgIdSeq      *sequence.Sequence
	writeDeadline time.Time
	writeCtx      context.Context
	cancelWrites  context.CancelFunc
	trace         bool
	flags         concurrenz.AtomicBitSet
}

type TraceRouteResult struct {
	Hops    uint32
	Time    time.Duration
	HopType string
	HopId   string
	Error   string
}

func NewEdgeMsgChannel(ch SdkChannel, connId uint32) *MsgChannel {
	traceEnabled := strings.EqualFold("true", os.Getenv("ZITI_TRACE_ENABLED"))
	if traceEnabled {
		pfxlog.Logger().Info("Ziti message tracing ENABLED")
	}

	writeCtx, cancelWrites := context.WithCancel(context.Background())
	return &MsgChannel{
		SdkChannel:   ch,
		id:           connId,
		msgIdSeq:     sequence.NewSequence(),
		writeCtx:     writeCtx,
		cancelWrites: cancelWrites,
		trace:        traceEnabled,
	}
}

// CancelWrites ends the channel's writes: a write waiting to send returns an error, and so does every
// later write. It is safe to call more than once.
func (ec *MsgChannel) CancelWrites() {
	if ec.cancelWrites != nil {
		ec.cancelWrites()
	}
}

func (ec *MsgChannel) Id() uint32 {
	return ec.id
}

func (ec *MsgChannel) NextMsgId() uint32 {
	return ec.msgIdSeq.Next()
}

func (ec *MsgChannel) SetWriteDeadline(t time.Time) error {
	ec.writeDeadline = t
	return nil
}

func (ec *MsgChannel) Write(data []byte) (n int, err error) {
	return ec.WriteTraced(data, nil, nil)
}

func (ec *MsgChannel) WriteTraced(data []byte, msgUUID []byte, hdrs map[int32][]byte) (int, error) {
	msg := NewDataMsg(ec.id, data)
	if msgUUID != nil {
		msg.Headers[UUIDHeader] = msgUUID
	}

	for k, v := range hdrs {
		msg.Headers[k] = v
	}

	// indicate that we can accept multipart messages
	// with the first message
	if ec.flags.CompareAndSet(ConnFlagIdxFirstMsgSent, false, true) {
		flags, _ := msg.GetUint32Header(FlagsHeader)
		flags = flags | MULTIPART
		msg.PutUint32Header(FlagsHeader, flags)
	}
	ec.TraceMsg("write", msg)
	pfxlog.Logger().WithFields(GetLoggerFields(msg)).Tracef("writing %v bytes", len(data))

	// NOTE: We need to wait for the buffer to be on the wire before returning. The Writer contract
	//       states that buffers are not allowed be retained, and if we have it queued asynchronously
	//       it is retained, and we can cause data corruption
	ctx := ec.writeCtx
	if ctx == nil {
		ctx = context.Background()
	}
	if !ec.writeDeadline.IsZero() {
		var cancel context.CancelFunc
		ctx, cancel = context.WithDeadline(ctx, ec.writeDeadline)
		defer cancel()
	}

	if err := msg.WithContext(ctx).SendAndWaitForWire(ec.GetDefaultSender()); err != nil {
		if errors.Is(ctx.Err(), context.DeadlineExceeded) {
			return 0, os.ErrDeadlineExceeded
		}
		return 0, err
	}

	return len(data), nil
}

func (ec *MsgChannel) SendState(msg *channel.Message) error {
	msg.PutUint32Header(SeqHeader, ec.msgIdSeq.Next())
	ec.TraceMsg("SendState", msg)
	return msg.WithTimeout(5 * time.Second).SendAndWaitForWire(ec.GetDefaultSender())
}

func (ec *MsgChannel) TraceMsg(source string, msg *channel.Message) {
	msgUUID, found := msg.Headers[UUIDHeader]
	if ec.trace && !found {
		newUUID, err := uuid.NewRandom()
		if err == nil {
			msgUUID = newUUID[:]
			msg.Headers[UUIDHeader] = msgUUID
		} else {
			pfxlog.Logger().WithField("connId", ec.id).WithError(err).Infof("failed to create trace uuid")
		}
	}

	if msgUUID != nil {
		pfxlog.Logger().WithFields(GetLoggerFields(msg)).WithField("source", source).Debug("tracing message")
	}
}

type ConnOptions interface {
	GetConnectTimeout() time.Duration
}

type DialOptions struct {
	ConnectTimeout  time.Duration
	Identity        string
	CallerId        string
	AppData         []byte
	StickinessToken []byte
	SdkFlowControl  bool
	// ForceConnectV1 skips the ConnectV2 path even if the router advertises support.
	// Intended as an escape hatch; normal callers should leave this false.
	ForceConnectV1 bool
}

func (d DialOptions) GetConnectTimeout() time.Duration {
	return d.ConnectTimeout
}

func NewListenOptions() *ListenOptions {
	return &ListenOptions{}
}

type ListenOptions struct {
	Cost                    uint16
	Precedence              Precedence
	ConnectTimeout          time.Duration
	MaxTerminators          int
	Identity                string
	IdentitySecret          string
	BindUsingEdgeIdentity   bool
	ManualStart             bool
	SdkFlowControl          bool
	DoNotSaveDialerIdentity bool
	ListenerId              string
	KeyPair                 *kx.KeyPair
	// EventHandler receives listener lifecycle notifications. If nil, events are discarded.
	EventHandler ListenerEventHandler
}

func (options *ListenOptions) GetConnectTimeout() time.Duration {
	return options.ConnectTimeout
}

func (options *ListenOptions) String() string {
	return fmt.Sprintf("[ListenOptions cost=%v, max-connections=%v]", options.Cost, options.MaxTerminators)
}

// ListenerEventHandler receives notifications about listener lifecycle events from edge routers.
type ListenerEventHandler interface {
	// NotifyEstablished is called when a bind to an edge router has been confirmed.
	NotifyEstablished()
	// NotifyStartOver is called when the router indicates the listener should restart hosting.
	NotifyStartOver()
	// NotifyNotRetriable is called when the router reports a non-recoverable hosting error.
	NotifyNotRetriable()
}
