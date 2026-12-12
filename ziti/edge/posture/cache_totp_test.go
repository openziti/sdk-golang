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
	"fmt"
	"sync"
	"testing"
	"time"

	"github.com/go-openapi/strfmt"
	"github.com/openziti/edge-api/rest_model"
	edge_apis "github.com/openziti/sdk-golang/edge-apis"
	"github.com/openziti/sdk-golang/ziti/edge"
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

// totpSubmitter records the posture responses the cache submits.
type totpSubmitter struct {
	mu    sync.Mutex
	bulks [][]rest_model.PostureResponseCreate
}

func (s *totpSubmitter) SendPostureResponse(response rest_model.PostureResponseCreate) error {
	return s.SendPostureResponseBulk([]rest_model.PostureResponseCreate{response})
}

func (s *totpSubmitter) SendPostureResponseBulk(responses []rest_model.PostureResponseCreate) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.bulks = append(s.bulks, responses)
	return nil
}

// sentTokens lists the TOTP tokens submitted, in order.
func (s *totpSubmitter) sentTokens() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	var result []string
	for _, bulk := range s.bulks {
		for _, response := range bulk {
			if totp, ok := response.(*edge.PostureResponseTotp); ok {
				result = append(result, totp.TotpToken)
			}
		}
	}
	return result
}

// mfaServices is an active service provider with one dial service whose policy requires an MFA check
// with an hour's timeout, so a token stays fresh for the length of a test.
type mfaServices struct{}

func (mfaServices) GetActiveDialServices() []*rest_model.ServiceDetail {
	queryId := "mfa-check"
	queryType := rest_model.PostureCheckTypeMFA
	timeout := int64(time.Hour.Seconds())
	query := &rest_model.PostureQuery{QueryType: &queryType, Timeout: &timeout}
	query.ID = &queryId
	return []*rest_model.ServiceDetail{{
		PostureQueries: []*rest_model.PostureQueries{{
			PolicyType:     rest_model.DialBindDial,
			PostureQueries: []*rest_model.PostureQuery{query},
		}},
	}}
}

func (mfaServices) GetActiveBindServices() []*rest_model.ServiceDetail { return nil }

// newTotpTestCache builds a cache whose only active check is an MFA check with an hour's timeout,
// and whose tokens come from source.
func newTotpTestCache(t *testing.T, source *tokenSource) (*Cache, *totpSubmitter) {
	closeNotify := make(chan struct{})
	t.Cleanup(func() { close(closeNotify) })

	submitter := &totpSubmitter{}
	cache := NewCache(mfaServices{}, submitter, nil, closeNotify)
	cache.SetMacProviderFunc(func() []string { return []string{"aa:bb:cc:dd:ee:ff"} })
	cache.SetDomainProviderFunc(func() string { return "corp.example" })
	cache.SetOsProviderFunc(func() OsInfo { return OsInfo{Type: "Linux", Version: "6.1"} })
	cache.SetTotpProviderFunc(source.request)
	return cache, submitter
}

func totpToken(token string, issuedAt time.Time) *rest_model.TotpToken {
	at := strfmt.DateTime(issuedAt)
	return &rest_model.TotpToken{Token: &token, IssuedAt: &at}
}

func TestTotpTokenIsFetchedAndSentOnceWhileFresh(t *testing.T) {
	source := &tokenSource{}
	cache, submitter := newTotpTestCache(t, source)

	for range 4 {
		cache.Evaluate()
	}

	require.Equal(t, 1, source.requestCount())
	require.Equal(t, []string{"token-1"}, submitter.sentTokens())
}

func TestSetTotpTokenIsSentOnceAndDefersTheNextFetch(t *testing.T) {
	source := &tokenSource{}
	cache, submitter := newTotpTestCache(t, source)
	cache.Evaluate()

	cache.SetTotpToken(totpToken("from-auth", time.Now()))
	for range 3 {
		cache.Evaluate()
	}

	require.Equal(t, 1, source.requestCount())
	require.Equal(t, []string{"token-1", "from-auth"}, submitter.sentTokens())
}

func TestSetTotpTokenRenewsTheRefreshWindow(t *testing.T) {
	source := &tokenSource{}
	cache, submitter := newTotpTestCache(t, source)
	cache.SetTotpToken(totpToken("aging", time.Now().Add(-59*time.Minute)))

	cache.SetTotpToken(totpToken("from-auth", time.Now()))
	cache.Evaluate()

	require.Equal(t, 0, source.requestCount())
	require.Equal(t, []string{"from-auth"}, submitter.sentTokens())
}

func TestSetTotpTokenKeepsTheNewerToken(t *testing.T) {
	source := &tokenSource{}
	cache, submitter := newTotpTestCache(t, source)
	cache.Evaluate()

	cache.SetTotpToken(totpToken("stale", time.Now().Add(-time.Minute)))
	cache.Evaluate()

	require.Equal(t, []string{"token-1"}, submitter.sentTokens())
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
			cache, submitter := newTotpTestCache(t, &tokenSource{})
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

			require.Equal(t, []string{tc.want}, submitter.sentTokens())
		})
	}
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
