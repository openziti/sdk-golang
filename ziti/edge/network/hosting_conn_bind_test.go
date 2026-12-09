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
	"errors"
	"testing"

	"github.com/openziti/channel/v4"
	"github.com/openziti/edge-api/rest_model"
	"github.com/openziti/sdk-golang/ziti/edge"
	"github.com/stretchr/testify/require"
)

// A bind the router refuses with a structured error returns an error carrying that refusal, whatever
// its retry hint, so the listener manager can act on the hint. A refusal without a structured error,
// or with one that can't be parsed, still fails the bind but carries no router error; those cases
// behave as they did before the refusal was carried, and pin that it isn't invented.
func Test_HostConn_BindRefusalCarriesRouterError(t *testing.T) {
	structured := func(code uint32, hint edge.RetryHint) *channel.Message {
		msg := edge.NewStateClosedMsg(0, "refused")
		edge.Error{Code: code, Message: "refused", RetryHint: hint}.ApplyToMsg(msg)
		return msg
	}
	unparseable := edge.NewStateClosedMsg(0, "refused")
	unparseable.Headers.PutStringHeader(edge.StructuredError, "not json")

	tests := []struct {
		name  string
		reply *channel.Message
		// expected is the router error the bind error should carry, or nil for none.
		expected *edge.Error
	}{
		{
			name:     "not retriable",
			reply:    structured(edge.ErrorCodeInvalidService, edge.RetryNotRetriable),
			expected: &edge.Error{Code: edge.ErrorCodeInvalidService, RetryHint: edge.RetryNotRetriable},
		},
		{
			name:     "default hint",
			reply:    structured(edge.ErrorCodeAccessDenied, edge.RetryDefault),
			expected: &edge.Error{Code: edge.ErrorCodeAccessDenied, RetryHint: edge.RetryDefault},
		},
		{
			name:  "no structured error",
			reply: edge.NewStateClosedMsg(0, "refused"),
		},
		{
			name:  "unparseable structured error",
			reply: unparseable,
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			req := require.New(t)

			ch := newWireTestChannel()
			ch.bindReply = test.reply
			hostConn := newTestHostConnOn(t, ch)

			name, id, token, sessionId := "test-service", "test-service-id", testHostToken, "test-session"
			service := &rest_model.ServiceDetail{Name: &name}
			service.ID = &id
			err := hostConn.listen(&rest_model.SessionDetail{Token: &token, BaseEntity: rest_model.BaseEntity{ID: &sessionId}}, service, &edge.ListenOptions{})
			req.Error(err, "a refused bind must fail")

			var refusal *edge.Error
			if test.expected == nil {
				req.False(errors.As(err, &refusal), "no router error should be carried, got %v", refusal)
				return
			}
			req.ErrorAs(err, &refusal)
			req.Equal(test.expected.Code, refusal.Code)
			req.Equal(test.expected.RetryHint, refusal.RetryHint)
		})
	}
}
