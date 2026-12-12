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
	"sync"
	"testing"
	"time"

	"github.com/openziti/edge-api/rest_model"
	"github.com/stretchr/testify/require"
)

// recordingSubmitter records bulk submissions.
type recordingSubmitter struct {
	mu    sync.Mutex
	bulks [][]rest_model.PostureResponseCreate
}

func (r *recordingSubmitter) SendPostureResponse(response rest_model.PostureResponseCreate) error {
	return r.SendPostureResponseBulk([]rest_model.PostureResponseCreate{response})
}

func (r *recordingSubmitter) SendPostureResponseBulk(responses []rest_model.PostureResponseCreate) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.bulks = append(r.bulks, responses)
	return nil
}

func (r *recordingSubmitter) sentBulks() [][]rest_model.PostureResponseCreate {
	r.mu.Lock()
	defer r.mu.Unlock()
	result := make([][]rest_model.PostureResponseCreate, len(r.bulks))
	copy(result, r.bulks)
	return result
}

// stubServices supplies a fixed set of active dial services.
type stubServices struct {
	dials []*rest_model.ServiceDetail
}

func (s stubServices) GetActiveDialServices() []*rest_model.ServiceDetail { return s.dials }
func (s stubServices) GetActiveBindServices() []*rest_model.ServiceDetail { return nil }

// newEventTestCache builds a cache whose only active check is an MFA check on a dial service, with
// deterministic device data providers.
func newEventTestCache(t *testing.T) (*Cache, *recordingSubmitter) {
	closeNotify := make(chan struct{})
	t.Cleanup(func() { close(closeNotify) })

	queryId := "mfa-check"
	queryType := rest_model.PostureCheckTypeMFA
	query := &rest_model.PostureQuery{QueryType: &queryType}
	query.ID = &queryId

	services := stubServices{dials: []*rest_model.ServiceDetail{{
		PostureQueries: []*rest_model.PostureQueries{{
			PolicyType:     rest_model.DialBindDial,
			PostureQueries: []*rest_model.PostureQuery{query},
		}},
	}}}

	submitter := &recordingSubmitter{}
	cache := NewCache(services, submitter, nil, closeNotify)

	cache.SetMacProviderFunc(func() []string { return []string{"aa:bb:cc:dd:ee:ff"} })
	cache.SetDomainProviderFunc(func() string { return "corp.example" })
	cache.SetOsProviderFunc(func() OsInfo { return OsInfo{Type: "Linux", Version: "6.1"} })

	return cache, submitter
}

// TestEventIsReportedOnce locks in that a pass reports a wake to an MFA check and that the next
// pass does not report it again.
func TestEventIsReportedOnce(t *testing.T) {
	cache, submitter := newEventTestCache(t)

	cache.SimulateWake()
	cache.Evaluate()
	cache.Evaluate()

	bulks := submitter.sentBulks()
	require.Len(t, bulks, 1)
	require.Len(t, bulks[0], 1)
	endpointState, ok := bulks[0][0].(*rest_model.PostureResponseEndpointStateCreate)
	require.True(t, ok, "expected an endpoint state response, got %T", bulks[0][0])
	require.True(t, endpointState.Woken)
	require.False(t, endpointState.Unlocked)
}

// TestCommitClearsOnlyTheEventsThePassReported locks in that committing a pass clears the pending
// wake and unlock it read, and keeps ones recorded after it read them for the next pass.
func TestCommitClearsOnlyTheEventsThePassReported(t *testing.T) {
	cache, _ := newEventTestCache(t)
	base := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)

	cache.onWake(WakeEvent{At: base})
	wake, unlock := cache.pendingWake, cache.pendingUnlock

	cache.onWake(WakeEvent{At: base.Add(time.Second)})
	cache.OnUnlock(UnlockEvent{At: base.Add(time.Second)})

	cache.lock.Lock()
	cache.commit(NewCacheData(), nil, wake, unlock)
	cache.lock.Unlock()

	require.Equal(t, base.Add(time.Second), cache.pendingWake.At)
	require.Equal(t, base.Add(time.Second), cache.pendingUnlock.At)

	wake, unlock = cache.pendingWake, cache.pendingUnlock

	cache.lock.Lock()
	cache.commit(NewCacheData(), nil, wake, unlock)
	cache.lock.Unlock()

	require.True(t, cache.pendingWake.At.IsZero())
	require.True(t, cache.pendingUnlock.At.IsZero())
}

// TestEventsConcurrentWithEvaluation hammers wake and unlock signals against evaluation passes. Run
// under -race it locks in that recording an event is guarded against a pass reading and clearing the
// pending events.
func TestEventsConcurrentWithEvaluation(t *testing.T) {
	cache, _ := newEventTestCache(t)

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
}
