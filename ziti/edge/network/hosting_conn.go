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
	"encoding/json"
	"errors"
	"fmt"
	"sync/atomic"
	"time"

	"github.com/michaelquigley/pfxlog"
	"github.com/openziti/channel/v5"
	"github.com/openziti/edge-api/rest_model"
	"github.com/openziti/foundation/v2/concurrenz"
	"github.com/openziti/sdk-golang/v2/inspect"
	"github.com/openziti/sdk-golang/v2/pb/edge_client_pb"
	"github.com/openziti/sdk-golang/v2/secretstream/kx"
	"github.com/openziti/sdk-golang/v2/xgress"
	"github.com/openziti/sdk-golang/v2/ziti/edge"
	"github.com/openziti/sdk-golang/v2/ziti/edge/e2ee"
	"github.com/sirupsen/logrus"
)

const (
	hostConnClosedFlag              = 0
	hostConnDoNotSaveDialerIdentity = 1
)

// edgeHostConn represents a service hosting connection that acts as a "receptionist"
// for incoming client dial requests. It implements edge.MsgSink to handle service-level
// messages and manages multiple client connections through its embedded ConnMux.
//
// Architecture:
//   - Receives dial requests from clients wanting to connect to the hosted service
//   - Creates individual edgeConn instances for each accepted client connection
//   - Routes ongoing client messages directly to their respective edgeConn via msgMux
//   - Manages service lifecycle (bind, unbind, close) with the edge router
//
// Message Flow:
//  1. Client sends dial request → edgeHostConn.AcceptMessage() handles it
//  2. edgeHostConn creates new edgeConn for the client
//  3. edgeConn is added to msgMux for future message routing
//  4. Client's data messages bypass edgeHostConn and go directly to edgeConn.Accept()
//
// Thread Safety: All methods are safe for concurrent use.
type edgeHostConn struct {
	// MsgChannel provides the underlying channel communication capabilities
	// for sending messages back to the edge router (bind requests, state changes, etc.)
	edge.MsgChannel

	// msgMux manages individual client connections created from dial requests.
	// Each accepted client gets an edgeConn that is registered with this mux.
	// Future messages for specific clients are routed directly to their edgeConn.
	msgMux edge.ConnMux[any]

	// serviceName is the name of the service being hosted by this connection.
	// Used for logging and debugging purposes.
	serviceName string

	// marker is a unique identifier for this hosting connection instance.
	// Used for tracing and debugging across the distributed system.
	marker string

	// crypto indicates whether end-to-end encryption is required for client connections.
	// When true, client connections must establish encrypted sessions using keyPair.
	crypto bool

	// keyPair contains the cryptographic keys used for end-to-end encryption
	// when crypto is enabled. Used during client connection handshake.
	keyPair *kx.KeyPair

	// e2eeOffer is the e2ee.Offer this connection sent on its bind. Each dial request is
	// checked against it. It is nil when the bind does not negotiate an E2EE mode.
	e2eeOffer *e2ee.Offer

	// data stores arbitrary service-level context information that can be
	// accessed by the hosting application. This might include service configuration,
	// authentication policies, metrics collectors, or other service-wide state.
	// Unlike client-specific data in edgeConn, this context applies to the entire service.
	data atomic.Value

	flags   concurrenz.AtomicBitSet
	service *rest_model.ServiceDetail
	// acceptC queues accepted dials for multiListener.forward. close refuses whatever is left in it.
	acceptC chan edge.Conn
	// closeNotify is closed by close, so nothing waits on acceptC after this conn has closed.
	closeNotify chan struct{}

	routerInfo   edge.EdgeRouterInfo
	token        string
	manualStart  bool
	established  atomic.Bool
	eventHandler edge.ListenerEventHandler
	envF         func() xgress.Env
	connOptions  RouterConnOptions

	// confirmedHandler, if set, runs on its own goroutine each time the router confirms the bind.
	confirmedHandler concurrenz.AtomicValue[func()]
}

// GetEdgeRouterInfo returns the name and address of the edge router for this hosting connection.
func (conn *edgeHostConn) GetEdgeRouterInfo() edge.EdgeRouterInfo {
	return conn.routerInfo
}

// GetData retrieves arbitrary service-level context data associated with this hosting connection.
// This allows hosting applications to store and retrieve service-wide configuration,
// state, or metadata that applies to all clients of this service.
//
// Returns:
//   - any: the stored service context data, or nil if none has been set
//
// Examples of service-level data:
//   - Service configuration and feature flags
//   - Authentication and authorization policies
//   - Metrics collectors or connection limits
//   - Custom service handlers or middleware
func (conn *edgeHostConn) GetData() any {
	return conn.data.Load()
}

// SetData stores arbitrary service-level context data for this hosting connection.
// This data persists for the lifetime of the service and can be accessed during
// client connection handling or other service operations.
//
// Parameters:
//   - data: arbitrary context data to associate with this service
//
// Thread Safety: This method is safe for concurrent use.
func (conn *edgeHostConn) SetData(data any) {
	conn.data.Store(data)
}

// AcceptMessage implements edge.MsgSink and handles service-level messages for this hosting connection.
// This method acts as the "receptionist" that processes incoming requests and manages
// the service lifecycle. It does NOT handle individual client data messages - those
// are routed directly to the appropriate edgeConn via msgMux.
//
// Handled Message Types:
//   - ContentTypeDial: Creates new client connections for dial requests
//   - ContentTypeStateClosed: Handles service shutdown notifications
//   - ContentTypeBindSuccess: Confirms service binding and notifies listeners
//   - ContentTypeConnInspectRequest: Provides service inspection data
//
// Parameters:
//   - msg: the incoming message to process
//
// Thread Safety: This method is safe for concurrent use.
func (conn *edgeHostConn) AcceptMessage(msg *channel.Message, ch edge.SdkChannel) {
	conn.TraceMsg("AcceptMessage", msg)

	switch msg.ContentType {
	case edge.ContentTypeConnInspectRequest:
		go conn.handleInspect(msg, ch)
	case edge.ContentTypeDial:
		newConnId, _ := msg.GetUint32Header(edge.RouterProvidedConnId)
		circuitId, _ := msg.GetStringHeader(edge.CircuitIdHeader)
		logrus.WithFields(edge.GetLoggerFields(msg)).
			WithField("circuitId", circuitId).
			WithField("newConnId", newConnId).Debug("received dial request")
		go conn.newChildConnection(msg, ch)
	case edge.ContentTypeStateClosed:
		if err := edge.ErrorFromMsg(msg); err != nil {
			log := pfxlog.Logger().WithFields(edge.GetLoggerFields(msg)).
				WithField("retryHint", err.RetryHint.String())
			if errName, ok := edge_client_pb.Error_name[int32(err.Code)]; ok && err.Code > 0 {
				log = log.WithField("errorCode", errName)
			} else {
				log = log.WithField("errorCode", err.Code)
			}

			log.Errorf("router reported hosting error: %s", err.Message)

			if err.Code == edge.ErrorCodeE2eeModeNoLongerAllowed {
				conn.eventHandler.NotifyE2eeModeNoLongerAllowed()
			}

			switch err.RetryHint {
			case edge.RetryStartOver:
				conn.eventHandler.NotifyStartOver()
			case edge.RetryNotRetriable:
				conn.eventHandler.NotifyNotRetriable()
			}
		}

		conn.closeAndLogError(true)
	case edge.ContentTypeBindSuccess:
		conn.established.Store(true)
		if handler := conn.confirmedHandler.Load(); handler != nil {
			go handler()
		}
		conn.eventHandler.NotifyEstablished()
	}
}

func (conn *edgeHostConn) handleInspect(msg *channel.Message, ch edge.SdkChannel) {
	// note, until 1.5 this returned 0 for the connId
	resp := edge.NewConnInspectResponse(conn.Id(), edge.ConnTypeBind, conn.Inspect())
	if err := resp.ReplyTo(msg).Send(ch.GetControlSender()); err != nil {
		logrus.WithFields(edge.GetLoggerFields(msg)).WithError(err).
			Error("failed to send inspect response")
	}
}

func (conn *edgeHostConn) UpdateCost(cost uint16) error {
	return conn.updateCostAndPrecedence(&cost, nil)
}

func (conn *edgeHostConn) UpdatePrecedence(precedence edge.Precedence) error {
	return conn.updateCostAndPrecedence(nil, &precedence)
}

func (conn *edgeHostConn) UpdateCostAndPrecedence(cost uint16, precedence edge.Precedence) error {
	return conn.updateCostAndPrecedence(&cost, &precedence)
}

func (conn *edgeHostConn) updateCostAndPrecedence(cost *uint16, precedence *edge.Precedence) error {
	logger := pfxlog.Logger().
		WithField("connId", conn.Id()).
		WithField("serviceName", conn.serviceName).
		WithField("session", conn.token)

	logger.Debug("sending update bind request to edge router")
	request := edge.NewUpdateBindMsg(conn.Id(), conn.token, cost, precedence)
	conn.TraceMsg("updateCostAndPrecedence", request)
	return request.WithTimeout(5 * time.Second).SendAndWaitForWire(conn.GetControlSender())
}

func (conn *edgeHostConn) SendHealthEvent(pass bool) error {
	logger := pfxlog.Logger().
		WithField("connId", conn.Id()).
		WithField("serviceName", conn.serviceName).
		WithField("session", conn.token).
		WithField("health.status", pass)

	logger.Debug("sending health event to edge router")
	request := edge.NewHealthEventMsg(conn.Id(), conn.token, pass)
	conn.TraceMsg("healthEvent", request)
	return request.WithTimeout(5 * time.Second).SendAndWaitForWire(conn.GetControlSender())
}

func (conn *edgeHostConn) InspectSink() *inspect.VirtualConnDetail {
	return &inspect.VirtualConnDetail{
		ConnId:      conn.Id(),
		SinkType:    "host",
		ServiceName: conn.serviceName,
		Closed:      conn.flags.IsSet(hostConnClosedFlag),
	}
}

func (conn *edgeHostConn) Inspect() string {
	result := map[string]interface{}{}
	result["id"] = conn.Id()
	result["serviceName"] = conn.serviceName
	result["closed"] = conn.flags.IsSet(hostConnClosedFlag)
	result["encryptionRequired"] = conn.crypto

	result["listener"] = map[string]interface{}{
		"closed":      conn.flags.IsSet(hostConnClosedFlag),
		"manualStart": conn.manualStart,
		"serviceId":   *conn.service.ID,
		"serviceName": *conn.service.Name,
	}

	jsonOutput, err := json.Marshal(result)
	if err != nil {
		pfxlog.Logger().WithError(err).Error("unable to marshal inspect result")
	}
	return string(jsonOutput)
}

func (conn *edgeHostConn) newChildConnection(message *channel.Message, ch edge.SdkChannel) {
	token := string(message.Body)
	circuitId, _ := message.GetStringHeader(edge.CircuitIdHeader)
	logger := pfxlog.Logger().WithField("connId", conn.Id())
	if circuitId != "" {
		logger = logger.WithField("circuitId", circuitId)
	}
	logger.WithField("token", token).Debug("logging token")

	logger.Debug("checking token")
	if conn.token != token {
		logger.Warn("invalid token")
		reply := edge.NewDialFailedMsg(conn.Id(), "invalid token")
		reply.ReplyTo(message)
		if err := reply.WithTimeout(5 * time.Second).SendAndWaitForWire(ch.GetControlSender()); err != nil {
			logger.WithError(err).Error("failed to send reply to dial request")
		}
		return
	}

	e2eeCircuit, err := checkE2EEReply(logger, conn.e2eeOffer, message, circuitId)
	if err != nil {
		reply := edge.NewDialFailedMsg(conn.Id(), err.Error())
		reply.ReplyTo(message)
		if err := reply.WithTimeout(5 * time.Second).SendAndWaitForWire(ch.GetControlSender()); err != nil {
			logger.WithError(err).Error("failed to send reply to dial request")
		}
		return
	}

	logger.Debug("listener found. checking for router provided connection id")

	id, routerProvidedConnId := message.GetUint32Header(edge.RouterProvidedConnId)
	if routerProvidedConnId {
		logger.Debugf("using router provided connection id %v", id)
	} else {
		id = conn.msgMux.GetNextId()
		logger.Debugf("listener found. generating id for new connection: %v", id)
	}

	sourceIdentity, _ := message.GetStringHeader(edge.CallerIdHeader)
	marker, _ := message.GetStringHeader(edge.ConnectionMarkerHeader)

	var customState map[int32][]byte
	if !conn.flags.IsSet(hostConnDoNotSaveDialerIdentity) {
		if dialerIdentityId, ok := message.Headers[edge.DialerIdentityId]; ok {
			customState = map[int32][]byte{edge.DialerIdentityId: dialerIdentityId}
		}
		if dialerIdentityName, ok := message.Headers[edge.DialerIdentityName]; ok {
			if customState == nil {
				customState = map[int32][]byte{}
			}
			customState[edge.DialerIdentityName] = dialerIdentityName
		}
	}

	newConnLogger := pfxlog.Logger().
		WithField("marker", marker).
		WithField("connId", id).
		WithField("parentConnId", conn.Id()).
		WithField("token", token).
		WithField("circuitId", circuitId)

	// Build the right conn type for the requested flow-control mode.
	useXg, _ := message.GetBoolHeader(edge.UseXgressToSdkHeader)
	params := childConnParams{
		id:             id,
		sourceIdentity: sourceIdentity,
		marker:         marker,
		circuitId:      circuitId,
		appData:        message.Headers[edge.AppDataHeader],
		crypto:         conn.crypto && runsLegacyE2EE(e2eeCircuit),
		customState:    customState,
	}
	edgeCh, err := conn.buildChildConn(params, useXg, message)
	if err != nil {
		newConnLogger.WithError(err).Error("failed to construct child connection")
		reportDialFailure(logger, ch, conn.Id(), message, "failed to construct child connection", err)
		return
	}

	cleanupAndReportError := func(description string, err error) {
		edgeCh.close(false)
		reportDialFailure(logger, ch, conn.Id(), message, description, err)
	}

	// duplicate errors only happen on the server side, since client controls ids
	if err := conn.msgMux.Add(edgeCh); err != nil {
		newConnLogger.WithError(err).Error("invalid conn id, already in use")
		// edgeCh holds nothing that needs releasing yet, and closing it would tear down the
		// live conn registered under the same id.
		reportDialFailure(logger, ch, conn.Id(), message, "invalid connection id, already in use", err)
		return
	}

	// Start the xgress only after the sink is registered (see C1): inbound
	// payloads from the dialer must have a mux sink the moment the xgress is live.
	if xgConn, ok := edgeCh.(*edgeConnXgress); ok {
		xgConn.start()
	}

	var txHeader []byte
	if conn.crypto && runsLegacyE2EE(e2eeCircuit) {
		newConnLogger.Debug("setting up crypto")
		clientKey := message.Headers[edge.PublicKeyHeader]
		method, _ := message.GetByteHeader(edge.CryptoMethodHeader)

		if clientKey != nil {
			if txHeader, err = edgeCh.establishServerCrypto(conn.keyPair, clientKey, edge.CryptoMethod(method)); err != nil {
				cleanupAndReportError("failed to establish crypto session", err)
				return
			}
		} else {
			newConnLogger.Warnf("client did not send its key. connection is not end-to-end encrypted")
		}
	}

	connHandler := &newConnHandler{
		conn:                 conn,
		edgeCh:               edgeCh,
		message:              message,
		ctrlSender:           ch.GetControlSender(),
		txHeader:             txHeader,
		routerProvidedConnId: routerProvidedConnId,
		circuitId:            circuitId,
		e2eeCircuit:          e2eeCircuit,
	}

	if conn.manualStart {
		edgeCh.setAcceptCompleteHandler(connHandler)
	} else if err, cleanupHandled := connHandler.dialSucceeded(); err != nil {
		if !cleanupHandled {
			cleanupAndReportError("failed to start connection", err)
		}
		return
	}

	newConnLogger.Debug("dial succeeded")

	conn.queueAccepted(edgeCh)
}

// errHostConnClosed is reported for a dial that was accepted but never handed to the application.
var errHostConnClosed = errors.New("hosting connection closed before the dial was accepted")

// queueAccepted hands edgeCh to the listener, or refuses it if this conn closes first. It waits while the
// queue is full, so it must not run on a receive goroutine.
func (conn *edgeHostConn) queueAccepted(edgeCh edge.Conn) {
	select {
	case conn.acceptC <- edgeCh:
		// A close that landed before the send may already have drained the queue.
		if conn.flags.IsSet(hostConnClosedFlag) {
			conn.rejectQueued()
		}
	case <-conn.closeNotify:
		rejectAccepted(edgeCh)
	}
}

// rejectQueued refuses every dial still waiting in the accept queue. Call it only once this conn is closed,
// since a dial refused here never reaches the application.
func (conn *edgeHostConn) rejectQueued() {
	for {
		select {
		case edgeCh := <-conn.acceptC:
			rejectAccepted(edgeCh)
		default:
			return
		}
	}
}

// rejectAccepted refuses a dial that will not reach the application: it fails a pending manual-start accept
// and closes the conn.
func rejectAccepted(edgeCh edge.Conn) {
	edgeCh.CompleteAcceptFailed(errHostConnClosed)
	if err := edgeCh.Close(); err != nil {
		pfxlog.Logger().WithError(err).WithField("connId", edgeCh.Id()).Error("failed to close refused connection")
	}
}

// hostedConn is the subset of edgeConnLegacy/edgeConnXgress that the hosting
// accept path needs. It bundles the mux-sink, data-sink, and crypto-setup
// interfaces into one.
type hostedConn interface {
	edge.Conn
	edge.MsgSink[any]
	acceptableConn
	establishServerCrypto(keypair *kx.KeyPair, peerKey []byte, method edge.CryptoMethod) ([]byte, error)
	setAcceptCompleteHandler(h *newConnHandler)
}

// childConnParams holds the primitive fields needed to build a child conn on
// the hosting side. Extracted to avoid constructing an edgeConnBase value in
// the caller, which would trigger a copylocks vet warning when embedded.
type childConnParams struct {
	id             uint32
	sourceIdentity string
	marker         string
	circuitId      string
	crypto         bool
	appData        []byte
	customState    map[int32][]byte
}

// buildChildConn constructs an edgeConnLegacy or edgeConnXgress for an
// accepted dial, based on whether the dialer requested xgress flow control.
func (conn *edgeHostConn) buildChildConn(p childConnParams, useXg bool, message *channel.Message) (hostedConn, error) {
	closeNotify := make(chan struct{})
	if useXg {
		ec := &edgeConnXgress{
			edgeConnBase: edgeConnBase{
				closeNotify:    closeNotify,
				sourceIdentity: p.sourceIdentity,
				crypto:         p.crypto,
				appData:        p.appData,
				marker:         p.marker,
				circuitId:      p.circuitId,
				customState:    p.customState,
			},
			connId: p.id,
		}
		ec.initChunkReader()
		if err := ec.setupXgressFlowControl(message, xgress.Terminator, conn.envF, conn.SdkChannel, conn.msgMux); err != nil {
			return nil, err
		}
		return ec, nil
	}
	msgCh := edge.NewEdgeMsgChannel(conn.SdkChannel, p.id)
	ec := &edgeConnLegacy{
		edgeConnBase: edgeConnBase{
			closeNotify:    closeNotify,
			sourceIdentity: p.sourceIdentity,
			crypto:         p.crypto,
			appData:        p.appData,
			marker:         p.marker,
			circuitId:      p.circuitId,
			customState:    p.customState,
		},
		msgCh: *msgCh,
		mux:   conn.msgMux,
		readQ: newLegacyReadQ(closeNotify, conn.connOptions.legacyRxBufferSize()),
	}
	ec.initChunkReader()
	return ec, nil
}

// reportDialFailure sends a DialFailed reply to the originating dial request.
func reportDialFailure(logger *logrus.Entry, ch edge.SdkChannel, hostConnId uint32, message *channel.Message, description string, err error) {
	logger.WithError(err).Error(description)
	reply := edge.NewDialFailedMsg(hostConnId, fmt.Sprintf("%s (%s)", description, err.Error()))
	reply.ReplyTo(message)
	if sendErr := reply.WithTimeout(5 * time.Second).SendAndWaitForWire(ch.GetControlSender()); sendErr != nil {
		logger.WithError(sendErr).Error("failed to send reply to dial request")
	}
}

func (conn *edgeHostConn) HandleMuxClose() error {
	return conn.close(true)
}

func (conn *edgeHostConn) Close() error {
	return conn.close(false)
}

func (conn *edgeHostConn) closeAndLogError(closedByRemote bool) {
	if err := conn.close(closedByRemote); err != nil {
		pfxlog.Logger().WithError(err).Error("error closing connection")
	}
}

func (conn *edgeHostConn) close(closedByRemote bool) error {
	// everything in here should be safe to execute concurrently from outside the muxer loop,
	// except the remove from mux call
	if !conn.flags.CompareAndSet(hostConnClosedFlag, false, true) {
		return nil
	}

	close(conn.closeNotify)
	// Refusing a dial can wait on the router, and close can run on the router's receive goroutine.
	go conn.rejectQueued()
	conn.msgMux.Remove(conn)

	log := pfxlog.Logger().
		WithField("connId", conn.Id()).
		WithField("sessionId", conn.token).
		WithField("marker", conn.marker).
		WithField("serviceName", *conn.service.Name)
	log.Debug("removing listener for session")

	log.Debug("close: begin")
	defer log.Debug("close: end")

	var errList []error

	if !closedByRemote {
		unbindRequest := edge.NewUnbindMsg(conn.Id(), conn.token)
		conn.TraceMsg("close", unbindRequest)
		if err := unbindRequest.WithTimeout(5 * time.Second).SendAndWaitForWire(conn.GetControlSender()); err != nil {
			log.WithError(err).Error("unable to unbind session for conn")
			errList = append(errList, err)
		}

		msg := edge.NewStateClosedMsg(conn.Id(), "")
		if err := conn.SendState(msg); err != nil {
			log.WithError(err).Error("failed to send close message")
			errList = append(errList, err)
		}
	}

	return errors.Join(errList...)
}

func (conn *edgeHostConn) listen(session *rest_model.SessionDetail, service *rest_model.ServiceDetail, options *edge.ListenOptions) error {
	logger := pfxlog.ContextLogger(conn.GetChannel().Label()).
		WithField("connId", conn.Id()).
		WithField("serviceName", *service.Name).
		WithField("sessionId", *session.ID)

	success := false
	defer func() {
		if !success {
			logger.Debug("removing listener for session")
			conn.unbind(logger, conn.token)
		}
	}()

	logger.Debug("sending bind request to edge router")
	var pub []byte
	if conn.crypto && sendsLegacyKey(conn.e2eeOffer) {
		pub = conn.keyPair.Public()
	}
	bindRequest := edge.NewBindMsg(conn.Id(), *session.Token, pub, options)
	applyE2EEOffer(conn.e2eeOffer, bindRequest)
	conn.TraceMsg("listen", bindRequest)
	replyMsg, err := bindRequest.WithTimeout(5 * time.Second).SendForReply(conn.GetControlSender())
	if err != nil {
		logger.WithError(err).Error("failed to bind")
		return err
	}

	if replyMsg.ContentType == edge.ContentTypeStateClosed {
		logger.Errorf("bind request resulted in disconnect. msg: (%v)", string(replyMsg.Body))
		return edge.ConnRefusalError(replyMsg, *service.Name, *service.ID, "", conn.GetChannel().Id())
	}

	if replyMsg.ContentType != edge.ContentTypeStateConnected {
		logger.Errorf("unexpected response to connect attempt: %v", replyMsg.ContentType)
		return fmt.Errorf("unexpected response to connect attempt: %v", replyMsg.ContentType)
	}

	success = true
	logger.Debug("connected")

	return nil
}

func (conn *edgeHostConn) unbind(logger *logrus.Entry, token string) {
	logger.Debug("starting unbind")

	unbindRequest := edge.NewUnbindMsg(conn.Id(), token)
	if err := unbindRequest.WithTimeout(5 * time.Second).SendAndWaitForWire(conn.GetControlSender()); err != nil {
		logger.WithError(err).Error("unable to send unbind msg for conn")
	} else {
		logger.Debug("unbind message sent successfully")
	}
}
