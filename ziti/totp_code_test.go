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
	"testing"
	"time"

	"github.com/kataras/go-events"
	"github.com/openziti/edge-api/rest_model"
	apis "github.com/openziti/sdk-golang/v2/edge-apis"
	"github.com/stretchr/testify/require"
)

// totpCodeProvider is one of the context's TOTP code providers, with the endpoint its codes are
// posted to.
type totpCodeProvider struct {
	name     string
	endpoint string
	request  func(*ContextImpl) <-chan apis.TotpCodeResult
}

var totpCodeProviders = []totpCodeProvider{
	{name: "posture", endpoint: EdgeClientTotpTokenEndpoint, request: (*ContextImpl).GetTotpCode},
	{name: "auth", endpoint: EdgeClientTotpAuthEndpoint, request: (*ContextImpl).getAuthTotpCode},
}

// awaitTotpCode asks ctx for a code through request and returns the result its channel delivers,
// failing the test if request doesn't return or its channel delivers nothing within a few seconds.
func awaitTotpCode(t *testing.T, ctx *ContextImpl, request func(*ContextImpl) <-chan apis.TotpCodeResult) apis.TotpCodeResult {
	t.Helper()
	returned := make(chan (<-chan apis.TotpCodeResult), 1)
	go func() { returned <- request(ctx) }()

	timeout := time.After(5 * time.Second)
	select {
	case ch := <-returned:
		select {
		case result := <-ch:
			return result
		case <-timeout:
			t.Fatal("the code request returned, but its channel delivered nothing")
		}
	case <-timeout:
		t.Fatal("the code request did not return")
	}
	return apis.TotpCodeResult{}
}

// startTotpCodeRequest asks ctx for a code through request and returns its channel, failing the test
// if request doesn't return within a few seconds.
func startTotpCodeRequest(t *testing.T, ctx *ContextImpl, request func(*ContextImpl) <-chan apis.TotpCodeResult) <-chan apis.TotpCodeResult {
	t.Helper()
	returned := make(chan (<-chan apis.TotpCodeResult), 1)
	go func() { returned <- request(ctx) }()
	select {
	case codes := <-returned:
		return codes
	case <-time.After(5 * time.Second):
		t.Fatal("the code request did not return")
	}
	return nil
}

// await waits for done to close, failing the test with what if it doesn't within a few seconds.
func await(t *testing.T, done <-chan struct{}, what string) {
	t.Helper()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatalf("timed out waiting for %s", what)
	}
}

// answer calls respond with code on another goroutine and returns its error, failing the test if
// respond doesn't return within a few seconds.
func answer(t *testing.T, respond MfaCodeResponse, code string) error {
	t.Helper()
	answered := make(chan error, 1)
	go func() { answered <- respond(code) }()
	select {
	case err := <-answered:
		return err
	case <-time.After(5 * time.Second):
		t.Fatalf("answering %s did not return", code)
	}
	return nil
}

func TestTotpCodeRequestReportsAMissingListener(t *testing.T) {
	for _, provider := range totpCodeProviders {
		t.Run(provider.name, func(t *testing.T) {
			ctx := &ContextImpl{EventEmmiter: events.New()}

			result := awaitTotpCode(t, ctx, provider.request)

			require.ErrorContains(t, result.Err, "no MFA TOTP code providers")
		})
	}
}

func TestTotpCodeRequestDeliversACodeTheListenerAnswers(t *testing.T) {
	for _, provider := range totpCodeProviders {
		t.Run(provider.name, func(t *testing.T) {
			ctx := &ContextImpl{EventEmmiter: events.New()}
			done := make(chan struct{})
			var query *rest_model.AuthQueryDetail
			var answered error
			ctx.AddMfaTotpCodeListener(func(_ Context, q *rest_model.AuthQueryDetail, respond MfaCodeResponse) {
				defer close(done)
				query = q
				answered = respond("123456")
			})

			result := awaitTotpCode(t, ctx, provider.request)
			await(t, done, "the listener to finish")

			require.NoError(t, answered)
			require.NoError(t, result.Err)
			require.Equal(t, "123456", result.Code)
			require.Equal(t, provider.endpoint, query.HTTPURL)
		})
	}
}

func TestTotpCodeRequestRefusesASecondAnswer(t *testing.T) {
	for _, provider := range totpCodeProviders {
		t.Run(provider.name, func(t *testing.T) {
			ctx := &ContextImpl{EventEmmiter: events.New()}
			done := make(chan struct{})
			var first, second error
			ctx.AddMfaTotpCodeListener(func(_ Context, _ *rest_model.AuthQueryDetail, respond MfaCodeResponse) {
				defer close(done)
				first = respond("123456")
				second = respond("654321")
			})

			codes := startTotpCodeRequest(t, ctx, provider.request)
			await(t, done, "the listener to finish")

			require.NoError(t, first)
			require.Error(t, second)
			select {
			case result := <-codes:
				require.Equal(t, "123456", result.Code)
			default:
				t.Fatal("no result was delivered")
			}
			select {
			case extra := <-codes:
				t.Fatalf("a second result was delivered: %+v", extra)
			default:
			}
		})
	}
}

func TestTotpCodeRequestRefusesAnAnswerAfterTheFirstWasReceived(t *testing.T) {
	for _, provider := range totpCodeProviders {
		t.Run(provider.name, func(t *testing.T) {
			ctx := &ContextImpl{EventEmmiter: events.New()}
			responders := make(chan MfaCodeResponse, 1)
			ctx.AddMfaTotpCodeListener(func(_ Context, _ *rest_model.AuthQueryDetail, respond MfaCodeResponse) {
				responders <- respond
			})
			codes := provider.request(ctx)

			var respond MfaCodeResponse
			select {
			case respond = <-responders:
			case <-time.After(5 * time.Second):
				t.Fatal("the listener was not called")
			}

			require.NoError(t, answer(t, respond, "123456"))
			select {
			case result := <-codes:
				require.Equal(t, "123456", result.Code)
			case <-time.After(5 * time.Second):
				t.Fatal("the first answer was not delivered")
			}

			require.Error(t, answer(t, respond, "654321"))
		})
	}
}

func TestTotpCodeRequestReturnsWhileTheListenerRuns(t *testing.T) {
	for _, provider := range totpCodeProviders {
		t.Run(provider.name, func(t *testing.T) {
			ctx := &ContextImpl{EventEmmiter: events.New()}
			release := make(chan struct{})
			ctx.AddMfaTotpCodeListener(func(_ Context, _ *rest_model.AuthQueryDetail, respond MfaCodeResponse) {
				<-release
				_ = respond("123456")
			})

			returned := make(chan (<-chan apis.TotpCodeResult), 1)
			go func() { returned <- provider.request(ctx) }()

			var codes <-chan apis.TotpCodeResult
			select {
			case codes = <-returned:
			case <-time.After(5 * time.Second):
				close(release)
				t.Fatal("the code request waited for the listener")
			}

			close(release)
			select {
			case result := <-codes:
				require.Equal(t, "123456", result.Code)
			case <-time.After(5 * time.Second):
				t.Fatal("the listener's answer was not delivered")
			}
		})
	}
}

func TestAuthTotpCodeRequestReturnsWhileTheAuthQueryListenerRuns(t *testing.T) {
	ctx := &ContextImpl{EventEmmiter: events.New()}
	release := make(chan struct{})
	ctx.AddAuthQueryListener(func(Context, *rest_model.AuthQueryDetail) {
		<-release
	})
	ctx.AddMfaTotpCodeListener(func(_ Context, _ *rest_model.AuthQueryDetail, respond MfaCodeResponse) {
		_ = respond("123456")
	})

	returned := make(chan (<-chan apis.TotpCodeResult), 1)
	go func() { returned <- ctx.getAuthTotpCode() }()

	var codes <-chan apis.TotpCodeResult
	select {
	case codes = <-returned:
	case <-time.After(5 * time.Second):
		close(release)
		t.Fatal("the code request waited for the auth query listener")
	}

	close(release)
	select {
	case result := <-codes:
		require.Equal(t, "123456", result.Code)
	case <-time.After(5 * time.Second):
		t.Fatal("the code was not delivered")
	}
}

func TestAuthTotpCodeRequestRefusesAProviderOtherThanZiti(t *testing.T) {
	ctx := &ContextImpl{EventEmmiter: events.New()}
	ctx.AddAuthQueryListener(func(_ Context, q *rest_model.AuthQueryDetail) {
		other := rest_model.MfaProviders("other")
		q.Provider = &other
	})
	ctx.AddMfaTotpCodeListener(func(_ Context, _ *rest_model.AuthQueryDetail, respond MfaCodeResponse) {
		_ = respond("123456")
	})

	result := awaitTotpCode(t, ctx, (*ContextImpl).getAuthTotpCode)

	require.ErrorContains(t, result.Err, `unsupported MFA provider: "other"`)
}
