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
	"testing"

	"github.com/openziti/edge-api/rest_model"
	"github.com/openziti/sdk-golang/ziti/edge"
	"github.com/stretchr/testify/require"
)

// A bind the router refuses with a structured error returns an error carrying that refusal, so the
// listener manager can act on its retry hint.
func Test_HostConn_BindRefusalCarriesRouterError(t *testing.T) {
	req := require.New(t)

	ch := newWireTestChannel()
	ch.bindReply = edge.NewStateClosedMsg(0, "service not found")
	edge.Error{Code: edge.ErrorCodeInvalidService, Message: "service not found", RetryHint: edge.RetryNotRetriable}.ApplyToMsg(ch.bindReply)
	hostConn := newTestHostConnOn(t, ch)

	name, id, token, sessionId := "test-service", "test-service-id", testHostToken, "test-session"
	service := &rest_model.ServiceDetail{Name: &name}
	service.ID = &id
	err := hostConn.listen(&rest_model.SessionDetail{Token: &token, BaseEntity: rest_model.BaseEntity{ID: &sessionId}}, service, &edge.ListenOptions{})

	var refusal *edge.Error
	req.ErrorAs(err, &refusal)
	req.Equal(edge.RetryNotRetriable, refusal.RetryHint)
	req.Equal(edge.ErrorCodeInvalidService, refusal.Code)
}
