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

package posture

import (
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/openziti/edge-api/rest_model"
	edge_apis "github.com/openziti/sdk-golang/v2/edge-apis"
	"github.com/openziti/sdk-golang/v2/ziti/edge"
	"github.com/stretchr/testify/require"
)

// signallingConn runs signal on its first send, which happens while an evaluation pass holds the
// cache lock and before that pass commits.
type signallingConn struct {
	*stubPostureConn
	once   sync.Once
	signal func()
}

func (s *signallingConn) SendPosture(creates []rest_model.PostureResponseCreate) error {
	s.once.Do(s.signal)
	return s.stubPostureConn.SendPosture(creates)
}

func mfaOnlyInfo(queryId string) *QueryInfo {
	return &QueryInfo{
		QueryTypes:  map[string]string{string(rest_model.PostureCheckTypeMFA): queryId},
		Processes:   map[string]string{},
		TotpTimeout: TotpPostureCheckNoTimeout,
	}
}

func requireEndpointState(t *testing.T, batch []rest_model.PostureResponseCreate, woken, unlocked bool) {
	t.Helper()
	require.Len(t, batch, 1)
	endpointState, ok := batch[0].(*rest_model.PostureResponseEndpointStateCreate)
	require.True(t, ok, "expected an endpoint state response, got %T", batch[0])
	require.Equal(t, woken, endpointState.Woken)
	require.Equal(t, unlocked, endpointState.Unlocked)
}

// TestEventSignalledMidPassIsReportedNextPass locks in that a wake or unlock signalled while a pass
// is sending is reported by the following pass, rather than lost when that pass commits, and that
// an event a pass has reported is not reported again.
func TestEventSignalledMidPassIsReportedNextPass(t *testing.T) {
	base := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)

	var cache *Cache
	conn := &signallingConn{
		stubPostureConn: &stubPostureConn{name: "router", capable: true},
		signal: func() {
			cache.onWake(WakeEvent{At: base.Add(time.Second)})
			cache.OnUnlock(UnlockEvent{At: base.Add(time.Second)})
		},
	}
	dest := &stubDestinations{
		sessionType: edge_apis.ApiSessionTypeOidc,
		conns:       []edge.RouterConn{conn},
		infos:       map[edge.RouterConn]*QueryInfo{conn: mfaOnlyInfo("mfa-check")},
	}
	cache, _ = newPerRouterTestCache(t, dest)

	cache.onWake(WakeEvent{At: base})
	cache.Evaluate() // reports the first wake; the second, and the unlock, arrive during its send
	cache.Evaluate()
	cache.Evaluate()

	batches := conn.sentBatches()
	require.Len(t, batches, 2, "the third pass has nothing left to report")
	requireEndpointState(t, batches[0], true, false)
	requireEndpointState(t, batches[1], true, true)
}

// mfaDialServices is a service provider with one dial service whose policy requires the MFA check
// queryId.
func mfaDialServices(queryId string) stubServices {
	queryType := rest_model.PostureCheckTypeMFA
	query := &rest_model.PostureQuery{QueryType: &queryType}
	query.ID = &queryId
	return stubServices{dials: []*rest_model.ServiceDetail{{
		PostureQueries: []*rest_model.PostureQueries{{
			PolicyType:     rest_model.DialBindDial,
			PostureQueries: []*rest_model.PostureQuery{query},
		}},
	}}}
}

// TestEventsConcurrentWithEvaluation hammers wake and unlock signals against evaluation passes in
// both submission modes, with an MFA check in the global view so that each mode commits. Run under
// -race it locks in that recording an event is guarded against a pass reading and clearing the
// pending events.
func TestEventsConcurrentWithEvaluation(t *testing.T) {
	for _, sessionType := range []edge_apis.ApiSessionType{edge_apis.ApiSessionTypeOidc, edge_apis.ApiSessionTypeLegacy} {
		t.Run(string(sessionType), func(t *testing.T) {
			conn := &stubPostureConn{name: "router", capable: true}
			dest := &stubDestinations{
				sessionType: sessionType,
				conns:       []edge.RouterConn{conn},
				infos:       map[edge.RouterConn]*QueryInfo{conn: mfaOnlyInfo("mfa-check")},
			}
			cache, _ := newPerRouterTestCache(t, dest)
			cache.serviceProvider = mfaDialServices("mfa-check")

			var wg sync.WaitGroup
			wg.Add(2)
			go func() {
				defer wg.Done()
				for range 200 {
					cache.Evaluate()
				}
			}()
			go func() {
				defer wg.Done()
				for range 200 {
					cache.SimulateWake()
					cache.SimulateUnlock()
				}
			}()
			wg.Wait()
		})
	}
}

// refusingConn fails its first refusals sends, then sends as stubPostureConn does.
type refusingConn struct {
	*stubPostureConn
	refusals int
}

func (c *refusingConn) SendPosture(creates []rest_model.PostureResponseCreate) error {
	if c.refusals > 0 {
		c.refusals--
		return errors.New("send refused")
	}
	return c.stubPostureConn.SendPosture(creates)
}

// TestEventIsRetriedToARouterWhoseSendFailed locks in that a wake and an unlock reported in a pass
// that commits, because another router's send succeeded, still reach a router whose send failed, and
// only once.
func TestEventIsRetriedToARouterWhoseSendFailed(t *testing.T) {
	delivered := &stubPostureConn{name: "delivered", capable: true}
	refused := &refusingConn{stubPostureConn: &stubPostureConn{name: "refused", capable: true}, refusals: 1}
	dest := &stubDestinations{
		sessionType: edge_apis.ApiSessionTypeOidc,
		conns:       []edge.RouterConn{delivered, refused},
		infos: map[edge.RouterConn]*QueryInfo{
			delivered: mfaOnlyInfo("mfa-check"),
			refused:   mfaOnlyInfo("mfa-check"),
		},
	}
	cache, _ := newPerRouterTestCache(t, dest)

	cache.SimulateWake()
	cache.SimulateUnlock()
	cache.Evaluate() // one router is told; the other's send fails, and the pass commits
	cache.Evaluate()
	cache.Evaluate()

	deliveredBatches := delivered.sentBatches()
	require.Len(t, deliveredBatches, 1)
	requireEndpointState(t, deliveredBatches[0], true, true)

	refusedBatches := refused.sentBatches()
	require.Len(t, refusedBatches, 1, "the retry carries both events, and nothing is left to send after it")
	requireEndpointState(t, refusedBatches[0], true, true)
}

// TestEventIsNotSentToARouterThatConnectsAfterItWasReported pins behaviour the fix keeps: a router
// that connects after a wake was reported isn't told of it, since the SDK stamps a wake with the
// time it sends it, so a late one would read as new.
func TestEventIsNotSentToARouterThatConnectsAfterItWasReported(t *testing.T) {
	first := &stubPostureConn{name: "first", capable: true}
	dest := &stubDestinations{
		sessionType: edge_apis.ApiSessionTypeOidc,
		conns:       []edge.RouterConn{first},
		infos:       map[edge.RouterConn]*QueryInfo{first: mfaOnlyInfo("mfa-check")},
	}
	cache, _ := newPerRouterTestCache(t, dest)

	cache.SimulateWake()
	cache.Evaluate()

	late := &stubPostureConn{name: "late", capable: true}
	dest.setInfo(late, mfaOnlyInfo("mfa-check"))
	dest.setConns(first, late)
	cache.Evaluate()

	require.Len(t, first.sentBatches(), 1)
	require.Empty(t, late.sentBatches())
}

// TestHeldEventIsDroppedWhenARouterStopsRequiringMfa locks in that a wake held for a router whose
// send failed is dropped once the router no longer requires an MFA check, rather than reported as
// new when it requires one again.
func TestHeldEventIsDroppedWhenARouterStopsRequiringMfa(t *testing.T) {
	delivered := &stubPostureConn{name: "delivered", capable: true}
	refused := &refusingConn{stubPostureConn: &stubPostureConn{name: "refused", capable: true}, refusals: 1}
	dest := &stubDestinations{
		sessionType: edge_apis.ApiSessionTypeOidc,
		conns:       []edge.RouterConn{delivered, refused},
		infos: map[edge.RouterConn]*QueryInfo{
			delivered: mfaOnlyInfo("mfa-check"),
			refused:   mfaOnlyInfo("mfa-check"),
		},
	}
	cache, _ := newPerRouterTestCache(t, dest)

	cache.SimulateWake()
	cache.Evaluate() // the pass commits on the other router's send; this router's fails, so it holds the wake

	dest.setInfo(refused, &QueryInfo{QueryTypes: map[string]string{}, Processes: map[string]string{}, TotpTimeout: TotpPostureCheckNoTimeout})
	cache.Evaluate() // nothing to send, and the router requires no MFA check

	dest.setInfo(refused, mfaOnlyInfo("mfa-check"))
	cache.Evaluate()

	require.Len(t, delivered.sentBatches(), 1)
	require.Empty(t, refused.sentBatches())
}
