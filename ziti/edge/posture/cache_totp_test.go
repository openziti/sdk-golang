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
	"fmt"
	"sync"
	"testing"
	"time"

	"github.com/go-openapi/strfmt"
	"github.com/openziti/edge-api/rest_model"
	edge_apis "github.com/openziti/sdk-golang/v2/edge-apis"
	"github.com/openziti/sdk-golang/v2/ziti/edge"
	"github.com/stretchr/testify/require"
)

// tokenSource hands out a new TOTP token, issued now, on each request.
type tokenSource struct {
	mu       sync.Mutex
	requests int
}

func (s *tokenSource) request() <-chan edge_apis.TotpTokenResult {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.requests++
	result := make(chan edge_apis.TotpTokenResult, 1)
	result <- edge_apis.TotpTokenResult{Token: fmt.Sprintf("token-%d", s.requests), IssuedAt: time.Now()}
	return result
}

func (s *tokenSource) requestCount() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.requests
}

// newTotpTestCache builds a per-router cache whose one router requires an MFA check with an hour's
// timeout, so a token stays fresh for the length of a test, and whose tokens come from source.
func newTotpTestCache(t *testing.T, source *tokenSource) (*Cache, *stubPostureConn) {
	conn := &stubPostureConn{name: "router", capable: true}
	dest := &stubDestinations{
		sessionType: edge_apis.ApiSessionTypeOidc,
		conns:       []edge.RouterConn{conn},
		infos: map[edge.RouterConn]*QueryInfo{conn: {
			QueryTypes:  map[string]string{string(rest_model.PostureCheckTypeMFA): "mfa-check"},
			Processes:   map[string]string{},
			TotpTimeout: int64(time.Hour.Seconds()),
		}},
	}
	cache, _ := newPerRouterTestCache(t, dest)
	cache.SetTotpProviderFunc(source.request)
	return cache, conn
}

// sentTokens lists the TOTP tokens conn was sent, in order.
func sentTokens(conn *stubPostureConn) []string {
	var result []string
	for _, batch := range conn.sentBatches() {
		for _, response := range batch {
			if totp, ok := response.(*edge.PostureResponseTotp); ok {
				result = append(result, totp.TotpToken)
			}
		}
	}
	return result
}

func totpToken(token string, issuedAt time.Time) *rest_model.TotpToken {
	at := strfmt.DateTime(issuedAt)
	return &rest_model.TotpToken{Token: &token, IssuedAt: &at}
}

func TestTotpTokenIsFetchedAndSentOnceWhileFresh(t *testing.T) {
	source := &tokenSource{}
	cache, conn := newTotpTestCache(t, source)

	for range 4 {
		cache.Evaluate()
	}

	require.Equal(t, 1, source.requestCount())
	require.Equal(t, []string{"token-1"}, sentTokens(conn))
}

func TestSetTotpTokenIsSentOnceAndDefersTheNextFetch(t *testing.T) {
	source := &tokenSource{}
	cache, conn := newTotpTestCache(t, source)
	cache.Evaluate()

	cache.SetTotpToken(totpToken("from-auth", time.Now()))
	for range 3 {
		cache.Evaluate()
	}

	require.Equal(t, 1, source.requestCount())
	require.Equal(t, []string{"token-1", "from-auth"}, sentTokens(conn))
}

func TestSetTotpTokenRenewsTheRefreshWindow(t *testing.T) {
	source := &tokenSource{}
	cache, conn := newTotpTestCache(t, source)
	cache.SetTotpToken(totpToken("aging", time.Now().Add(-59*time.Minute)))

	cache.SetTotpToken(totpToken("from-auth", time.Now()))
	cache.Evaluate()

	require.Equal(t, 0, source.requestCount())
	require.Equal(t, []string{"from-auth"}, sentTokens(conn))
}

func TestSetTotpTokenKeepsTheNewerToken(t *testing.T) {
	source := &tokenSource{}
	cache, conn := newTotpTestCache(t, source)
	cache.Evaluate()

	cache.SetTotpToken(totpToken("stale", time.Now().Add(-time.Minute)))
	cache.Evaluate()

	require.Equal(t, []string{"token-1"}, sentTokens(conn))
}

// TestFetchedTokenRacingARecordedOneSendsTheNewer locks in that when SetTotpToken records a token
// while a pass waits on a fetch, the pass sends whichever of the two was issued later.
func TestFetchedTokenRacingARecordedOneSendsTheNewer(t *testing.T) {
	recordedAt := time.Now()
	for _, tc := range []struct {
		name      string
		fetchedAt time.Time
		want      string
	}{
		{name: "fetched token issued earlier", fetchedAt: recordedAt.Add(-time.Minute), want: "recorded"},
		{name: "fetched token issued later", fetchedAt: recordedAt.Add(time.Minute), want: "fetched"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cache, conn := newTotpTestCache(t, &tokenSource{})
			requested := make(chan struct{})
			fetched := make(chan edge_apis.TotpTokenResult, 1)
			cache.SetTotpProviderFunc(func() <-chan edge_apis.TotpTokenResult {
				close(requested)
				return fetched
			})

			evaluated := make(chan struct{})
			go func() {
				defer close(evaluated)
				cache.Evaluate()
			}()
			select {
			case <-requested:
			case <-time.After(5 * time.Second):
				t.Fatal("the pass did not request a token")
			}

			cache.SetTotpToken(totpToken("recorded", recordedAt))
			fetched <- edge_apis.TotpTokenResult{Token: "fetched", IssuedAt: tc.fetchedAt}
			select {
			case <-evaluated:
			case <-time.After(5 * time.Second):
				t.Fatal("the pass did not finish")
			}

			require.Equal(t, []string{tc.want}, sentTokens(conn))
		})
	}
}

// failingOnceConn fails its first send, then sends as stubPostureConn does.
type failingOnceConn struct {
	*stubPostureConn
	failed bool
}

func (c *failingOnceConn) SendPosture(creates []rest_model.PostureResponseCreate) error {
	if !c.failed {
		c.failed = true
		return errors.New("send failed")
	}
	return c.stubPostureConn.SendPosture(creates)
}

func TestWakePendingWhenATokenSendFailsIsSentNextPass(t *testing.T) {
	source := &tokenSource{}
	cache, conn := newTotpTestCache(t, source)
	failing := &failingOnceConn{stubPostureConn: conn}
	dest := cache.routerConnProvider.(*stubDestinations)
	dest.setInfo(failing, dest.infos[conn])
	dest.setConns(failing)

	cache.SimulateWake()
	cache.Evaluate() // fetches a token, but the send carrying it and the wake fails
	cache.Evaluate()

	batches := conn.sentBatches()
	require.Len(t, batches, 1)
	var woken bool
	for _, response := range batches[0] {
		if endpointState, ok := response.(*rest_model.PostureResponseEndpointStateCreate); ok {
			woken = endpointState.Woken
		}
	}
	require.True(t, woken, "the retried send carries the wake")
	require.Equal(t, []string{"token-1"}, sentTokens(conn))
}

// TestSetTotpTokenConcurrentWithEvaluation, run under -race, locks in that recording a token is
// guarded against a pass reading it.
func TestSetTotpTokenConcurrentWithEvaluation(t *testing.T) {
	cache, _ := newTotpTestCache(t, &tokenSource{})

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
		for i := range 200 {
			cache.SetTotpToken(totpToken(fmt.Sprintf("from-auth-%d", i), time.Now()))
		}
	}()
	wg.Wait()
}
