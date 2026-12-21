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
	"testing"

	"github.com/openziti/channel/v5"
	"github.com/openziti/sdk-golang/v2/pb/edge_client_pb"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"
)

// TestConnError_IsAndAs locks in the two matching idioms on one error value: errors.Is against
// the per-cause sentinels, errors.As for the typed details, and Unwrap pass-through for
// unrelated targets.
func TestConnError_IsAndAs(t *testing.T) {
	req := require.New(t)

	underlying := context.DeadlineExceeded
	var err error = &ConnError{
		ServiceName:   "ssh",
		ServiceId:     "svc-1",
		RouterName:    "er-east",
		RouterId:      "r-1",
		Cause:         CausePostureFailed,
		FailingChecks: []string{"chk-mfa"},
		Err:           underlying,
	}

	req.True(errors.Is(err, ErrPostureFailed), "sentinel must match the cause")
	req.False(errors.Is(err, ErrAccessDenied), "other sentinels must not match")
	req.True(errors.Is(err, context.DeadlineExceeded), "Unwrap must pass unrelated targets through")

	var connErr *ConnError
	req.True(errors.As(err, &connErr))
	req.Equal("svc-1", connErr.ServiceId)
	req.Equal("r-1", connErr.RouterId)
	req.Equal([]string{"chk-mfa"}, connErr.FailingChecks)

	msg := err.Error()
	req.Contains(msg, "posture check failed")
	req.Contains(msg, "svc-1")
	req.Contains(msg, "r-1")
	req.Contains(msg, "chk-mfa")
}

// TestConnRefusalError_ReadsStructuredError locks in the wire mapping: a StateClosed reply
// carrying the router's structured error yields the classified cause and the failing check ids;
// one without yields CauseUnknown with the message text preserved.
func TestConnRefusalError_ReadsStructuredError(t *testing.T) {
	req := require.New(t)

	structured := Error{
		Message:                "posture checks failed",
		Code:                   ErrorCodePostureCheckFailed,
		FailingPostureCheckIds: []string{"chk-1", "chk-2"},
	}
	reply := NewStateClosedMsg(1, structured.Message)
	structured.ApplyToMsg(reply)

	err := ConnRefusalError(reply, "ssh", "svc-1", "er-east", "r-1")
	req.True(errors.Is(err, ErrPostureFailed))
	var connErr *ConnError
	req.True(errors.As(err, &connErr))
	req.Equal([]string{"chk-1", "chk-2"}, connErr.FailingChecks)
	req.Equal("r-1", connErr.RouterId)

	// Access denied maps without check ids.
	denied := Error{Message: "no access", Code: ErrorCodeAccessDenied}
	deniedReply := NewStateClosedMsg(1, denied.Message)
	denied.ApplyToMsg(deniedReply)
	err = ConnRefusalError(deniedReply, "ssh", "svc-1", "er-east", "r-1")
	req.True(errors.Is(err, ErrAccessDenied))

	// An unknown service maps to service-not-available.
	invalidSvc := Error{Message: "service not found", Code: ErrorCodeInvalidService}
	invalidSvcReply := NewStateClosedMsg(1, invalidSvc.Message)
	invalidSvc.ApplyToMsg(invalidSvcReply)
	err = ConnRefusalError(invalidSvcReply, "ssh", "svc-1", "er-east", "r-1")
	req.True(errors.Is(err, ErrServiceNotAvailable))

	// A reply with no structured error stays CauseUnknown but keeps the text.
	bare := channel.NewMessage(ContentTypeStateClosed, []byte("boom"))
	err = ConnRefusalError(bare, "ssh", "svc-1", "er-east", "r-1")
	req.False(errors.Is(err, ErrPostureFailed))
	req.Contains(err.Error(), "boom")
}

// TestConnRefusalError_E2eeCodes locks in the mapping for the E2EE rejections: each wire code
// yields its own cause and matches only its own sentinel.
func TestConnRefusalError_E2eeCodes(t *testing.T) {
	cases := []struct {
		name     string
		code     uint32
		cause    FailureCause
		sentinel error
	}{
		{"E2eeNoCommonMode", ErrorCodeE2eeNoCommonMode, CauseE2eeNoCommonMode, ErrE2eeNoCommonMode},
		{"E2eeLegacyNotAllowed", ErrorCodeE2eeLegacyNotAllowed, CauseE2eeLegacyNotAllowed, ErrE2eeLegacyNotAllowed},
		{"E2eeNoSupportedMode", ErrorCodeE2eeNoSupportedMode, CauseE2eeNoSupportedMode, ErrE2eeNoSupportedMode},
		{"E2eeInvalidDialNonce", ErrorCodeE2eeInvalidDialNonce, CauseE2eeInvalidDialNonce, ErrE2eeInvalidDialNonce},
		{"E2eeHeaderTooLarge", ErrorCodeE2eeHeaderTooLarge, CauseE2eeHeaderTooLarge, ErrE2eeHeaderTooLarge},
		{"E2eeChainTooLarge", ErrorCodeE2eeChainTooLarge, CauseE2eeChainTooLarge, ErrE2eeChainTooLarge},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			req := require.New(t)
			structured := Error{Message: "refused: " + tc.name, Code: tc.code}
			reply := NewStateClosedMsg(1, structured.Message)
			structured.ApplyToMsg(reply)

			err := ConnRefusalError(reply, "ssh", "svc-1", "er-east", "r-1")

			var connErr *ConnError
			req.True(errors.As(err, &connErr))
			req.Equal(tc.cause, connErr.Cause)
			req.NotEqual("unknown", connErr.Cause.String(), "cause %s has no text", tc.name)
			req.Contains(err.Error(), structured.Message)
			for _, other := range cases {
				req.Equal(other.name == tc.name, errors.Is(err, other.sentinel),
					"code %s against sentinel %s", tc.name, other.name)
			}
		})
	}
}

// TestE2eeWireValues locks in the numbers the E2EE design assigns. Routers, controllers, and
// every SDK share them.
func TestE2eeWireValues(t *testing.T) {
	req := require.New(t)

	req.Equal(int32(3000), E2EESupportedModesHeader)
	req.Equal(int32(3001), E2EEDeterminedModeHeader)
	req.Equal(int32(3002), E2EECircuitJWTHeader)
	req.Equal(int32(3003), E2EEDialNonceHeader)
	req.Equal(int32(3004), E2EEFirstMessagesHeader)

	req.Equal(int32(60808), ContentTypeE2eePeerToken)
	req.Equal(7, RouterCapabilityE2EE)

	req.Equal(uint32(16), ErrorCodeE2eeNoCommonMode)
	req.Equal(uint32(17), ErrorCodeE2eeLegacyNotAllowed)
	req.Equal(uint32(18), ErrorCodeE2eeNoSupportedMode)
	req.Equal(uint32(19), ErrorCodeE2eeInvalidDialNonce)
	req.Equal(uint32(20), ErrorCodeE2eeHeaderTooLarge)
	req.Equal(uint32(21), ErrorCodeE2eeChainTooLarge)
}

// TestE2EEFirstMessages_RoundTrip checks that a marshalled E2EEFirstMessages keeps each mode's
// messages in order.
func TestE2EEFirstMessages_RoundTrip(t *testing.T) {
	req := require.New(t)
	hello := &edge_client_pb.E2EEFirstMessages_Message{
		ContentType: ContentTypeData,
		Headers:     map[int32][]byte{FlagsHeader: {1, 0, 0, 0}},
		Body:        []byte("client hello"),
	}
	second := &edge_client_pb.E2EEFirstMessages_Message{ContentType: ContentTypeData, Body: []byte("second")}
	token := &edge_client_pb.E2EEFirstMessages_Message{ContentType: ContentTypeE2eePeerToken, Body: []byte("jwt")}
	sent := &edge_client_pb.E2EEFirstMessages{
		Modes: map[string]*edge_client_pb.E2EEFirstMessages_MessageList{
			"tls13":     {Messages: []*edge_client_pb.E2EEFirstMessages_Message{hello, second}},
			"libsodium": {Messages: []*edge_client_pb.E2EEFirstMessages_Message{token}},
		},
	}

	encoded, err := proto.Marshal(sent)
	req.NoError(err)
	received := &edge_client_pb.E2EEFirstMessages{}
	err = proto.Unmarshal(encoded, received)

	req.NoError(err)
	req.Len(received.Modes, 2)
	tls13 := received.Modes["tls13"].Messages
	req.Len(tls13, 2)
	req.Equal(ContentTypeData, tls13[0].ContentType)
	req.Equal([]byte("client hello"), tls13[0].Body)
	req.Equal([]byte{1, 0, 0, 0}, tls13[0].Headers[FlagsHeader])
	req.Equal([]byte("second"), tls13[1].Body)
	libsodium := received.Modes["libsodium"].Messages
	req.Len(libsodium, 1)
	req.Equal(ContentTypeE2eePeerToken, libsodium[0].ContentType)
}
