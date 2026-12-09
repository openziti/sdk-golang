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

package ziti

import (
	"errors"
	"testing"
	"time"

	"github.com/openziti/edge-api/rest_model"
	"github.com/openziti/sdk-golang/xgress"
	"github.com/openziti/sdk-golang/ziti/edge"
	"github.com/openziti/sdk-golang/ziti/edge/network"
	cmap "github.com/orcaman/concurrent-map/v2"
	"github.com/stretchr/testify/require"
)

const refusingRouterUrl = "tls:router:3022"

// bindRefusingRouterConn is an open router connection that refuses every bind with refusal.
type bindRefusingRouterConn struct {
	edge.RouterConn
	refusal error
	binds   chan struct{}
}

func (s *bindRefusingRouterConn) GetRouterName() string { return "router" }
func (s *bindRefusingRouterConn) GetRouterAddr() string { return refusingRouterUrl }
func (s *bindRefusingRouterConn) IsClosed() bool        { return false }

func (s *bindRefusingRouterConn) Listen(*rest_model.ServiceDetail, *rest_model.SessionDetail, *edge.ListenOptions, func() xgress.Env) (edge.RouterHostConn, error) {
	s.binds <- struct{}{}
	return nil, s.refusal
}

// newBindRefusingManager returns a listener manager for one terminator whose session lists one
// router, reached through routerConn, which is already connected.
func newBindRefusingManager(routerConn *bindRefusingRouterConn) *listenerManager {
	serviceName := "svc"
	routerName := routerConn.GetRouterName()
	service := &rest_model.ServiceDetail{Name: &serviceName}
	options := &edge.ListenOptions{MaxTerminators: 1}
	context := &ContextImpl{
		closeNotify:       make(chan struct{}),
		options:           &Options{},
		routerConnections: cmap.New[edge.RouterConn](),
	}
	context.routerConnections.Set(refusingRouterUrl, routerConn)

	session := &rest_model.SessionDetail{EdgeRouters: []*rest_model.SessionEdgeRouter{{
		CommonEdgeRouterProperties: rest_model.CommonEdgeRouterProperties{
			Name:               &routerName,
			SupportedProtocols: map[string]string{"tls": refusingRouterUrl},
		},
	}}}

	return &listenerManager{
		service:            service,
		context:            context,
		session:            session,
		options:            options,
		pendingListens:     map[string]uint64{},
		connects:           map[string]time.Time{},
		bindRetries:        map[string]*bindRetry{},
		listener:           network.NewMultiListener(service, 0, edge.PrecedenceDefault, func() *rest_model.SessionDetail { return session }),
		connectChan:        make(chan *edgeRouterConnResult, 3),
		eventChan:          make(chan listenerEvent, 3),
		lastSessionRefresh: time.Now(),
	}
}

// requireListenFailed returns the event mgr's refused bind sends to its run loop.
func requireListenFailed(t *testing.T, mgr *listenerManager) *routerConnectionListenFailedEvent {
	t.Helper()
	select {
	case event := <-mgr.eventChan:
		failed, ok := event.(*routerConnectionListenFailedEvent)
		require.True(t, ok, "expected a listen failure, got %T", event)
		return failed
	case <-time.After(5 * time.Second):
		require.FailNow(t, "timed out waiting for the refused bind")
		return nil
	}
}

// A refused bind is not retried on that router until its delay passes; the listener stays open.
func Test_listenerManager_RefusedBindWaitsBeforeRebinding(t *testing.T) {
	req := require.New(t)
	routerConn := &bindRefusingRouterConn{refusal: errors.New("bind refused"), binds: make(chan struct{}, 3)}
	mgr := newBindRefusingManager(routerConn)
	connectResult := &edgeRouterConnResult{routerUrl: refusingRouterUrl, routerName: "router", routerConnection: routerConn}

	mgr.handleRouterConnectResult(connectResult)
	requireListenFailed(t, mgr).handle(mgr)

	req.False(mgr.listener.IsClosed())
	req.Empty(mgr.connects, "no connect is started for a router whose bind was just refused")
	mgr.handleRouterConnectResult(connectResult)
	req.Empty(mgr.pendingListens, "no bind is sent to a router whose bind was just refused")
	req.Len(routerConn.binds, 1)

	mgr.bindRetries["router"].notBefore = time.Now()
	mgr.makeMoreListeners()
	req.Contains(mgr.connects, refusingRouterUrl, "the router is connected to again once the delay passes")
	select {
	case result := <-mgr.connectChan:
		mgr.handleRouterConnectResult(result)
	case <-time.After(5 * time.Second):
		req.FailNow("timed out waiting for the router connect")
	}
	requireListenFailed(t, mgr)
	req.Len(routerConn.binds, 2)
}

// Each consecutive refusal doubles the delay, jittered downward and capped, and a successful bind
// clears it.
func Test_listenerManager_RefusedBindDelayGrowsAndResets(t *testing.T) {
	req := require.New(t)
	mgr := newBindRefusingManager(&bindRefusingRouterConn{})

	for _, nominal := range []time.Duration{1, 2, 4, 8, 16, 30, 30, 30} {
		nominal *= time.Second
		before := time.Now()
		mgr.delayBind("router")
		delay := mgr.bindRetries["router"].notBefore.Sub(before)
		req.GreaterOrEqual(delay, nominal/2)
		req.LessOrEqual(delay, nominal+100*time.Millisecond)
		req.False(mgr.canBind("router"))
	}

	mgr.pendingListens["router"] = 1
	(&listenSuccessEvent{router: "router", attemptId: 1}).handle(mgr)
	req.True(mgr.canBind("router"))

	before := time.Now()
	mgr.delayBind("router")
	req.LessOrEqual(mgr.bindRetries["router"].notBefore.Sub(before), time.Second+100*time.Millisecond)
}

// A success from an earlier attempt, arriving after a newer bind to the router was refused, leaves
// that refusal's delay in place.
func Test_listenerManager_StaleBindSuccessKeepsDelay(t *testing.T) {
	req := require.New(t)
	mgr := newBindRefusingManager(&bindRefusingRouterConn{})

	mgr.pendingListens["router"] = 2
	refused := &routerConnectionListenFailedEvent{router: "router", attemptId: 2, bindErr: errors.New("bind refused")}
	refused.handle(mgr)
	req.False(mgr.canBind("router"))

	(&listenSuccessEvent{router: "router", attemptId: 1}).handle(mgr)
	req.False(mgr.canBind("router"), "a stale success must not clear a newer refusal's delay")
}

// A bind the router refuses as not retriable closes the listener with the refusal.
func Test_listenerManager_NotRetriableBindClosesListener(t *testing.T) {
	req := require.New(t)
	refusal := &edge.Error{Code: edge.ErrorCodeInvalidService, Message: "invalid service", RetryHint: edge.RetryNotRetriable}
	routerConn := &bindRefusingRouterConn{refusal: refusal, binds: make(chan struct{}, 1)}
	mgr := newBindRefusingManager(routerConn)

	mgr.handleRouterConnectResult(&edgeRouterConnResult{routerUrl: refusingRouterUrl, routerName: "router", routerConnection: routerConn})
	requireListenFailed(t, mgr).handle(mgr)

	req.True(mgr.listener.IsClosed())
	req.Empty(mgr.connects)
}

// bindCapturingRouterConn records the options of each Listen and refuses the bind.
type bindCapturingRouterConn struct {
	edge.RouterConn
	options []edge.ListenOptions
}

func (s *bindCapturingRouterConn) GetRouterName() string { return "router" }

func (s *bindCapturingRouterConn) Listen(_ *rest_model.ServiceDetail, _ *rest_model.SessionDetail, options *edge.ListenOptions, _ func() xgress.Env) (edge.RouterHostConn, error) {
	s.options = append(s.options, *options)
	return nil, errors.New("bind refused")
}

// A bind carries the cost and precedence most recently set on the listener, not the ones it was
// created with.
func Test_listenerManager_BindCarriesUpdatedCostAndPrecedence(t *testing.T) {
	req := require.New(t)
	serviceName := "svc"
	service := &rest_model.ServiceDetail{Name: &serviceName}
	options := &edge.ListenOptions{Cost: 3, Precedence: edge.PrecedenceDefault, ListenerId: "listener-id"}
	mgr := &listenerManager{
		service:   service,
		context:   &ContextImpl{closeNotify: make(chan struct{})},
		options:   options,
		listener:  network.NewMultiListener(service, options.Cost, options.Precedence, func() *rest_model.SessionDetail { return nil }),
		eventChan: make(chan listenerEvent, 1),
	}
	req.NoError(mgr.listener.UpdateCostAndPrecedence(7, edge.PrecedenceRequired))

	routerConn := &bindCapturingRouterConn{}
	mgr.createListener(routerConn, &rest_model.SessionDetail{}, 1)

	req.Len(routerConn.options, 1)
	bound := routerConn.options[0]
	req.Equal(uint16(7), bound.Cost)
	req.Equal(edge.PrecedenceRequired, bound.Precedence)
	req.Equal("listener-id", bound.ListenerId)
	req.Equal(uint16(3), options.Cost, "the manager's options are left unmodified")
}
