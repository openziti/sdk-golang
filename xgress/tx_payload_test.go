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

package xgress

import (
	"maps"
	"testing"

	"github.com/stretchr/testify/require"
)

// On a router forwarding a circuit locally, the payload processTxPayload is given is the one the
// sending xgress created, so these check that the payload is left as it was sent.
func Test_ProcessTxPayload(t *testing.T) {
	t.Run("takes the peer's capabilities from the circuit start payload without changing it", func(t *testing.T) {
		req := require.New(t)

		// arrange
		sender := newTxTestXgress(t)
		receiver := newTxTestXgress(t)
		payload := sender.GetStartCircuit()
		sent := maps.Clone(payload.Headers)

		// act
		data, headers, err := receiver.processTxPayload(payload)

		// assert
		req.NoError(err)
		req.Nil(data, "the circuit start payload is not for the peer")
		req.Nil(headers, "the circuit start payload is not for the peer")
		req.True(receiver.peerSupportsEOF(), "the peer's capabilities must be taken from the header")
		req.Equal(sent, payload.Headers, "the payload's headers must be unchanged, since its sender may still be reading them")
	})

	t.Run("takes the peer's capabilities from the capabilities response without changing it", func(t *testing.T) {
		req := require.New(t)

		// arrange: the response as sendCapabilitiesResponse builds it
		sender := newTxTestXgress(t)
		receiver := newTxTestXgress(t)
		payload := &Payload{
			CircuitId: "circuit1",
			Flags:     SetOriginatorFlag(0, Terminator),
			Sequence:  1,
			Headers:   map[uint8][]byte{HeaderKeyCapabilities: sender.capabilitiesHeader()},
		}
		sent := maps.Clone(payload.Headers)

		// act
		data, headers, err := receiver.processTxPayload(payload)

		// assert
		req.NoError(err)
		req.Nil(data, "the capabilities response is not for the peer")
		req.Nil(headers, "the capabilities response is not for the peer")
		req.True(receiver.peerSupportsEOF(), "the peer's capabilities must be taken from the header")
		req.Equal(sent, payload.Headers, "the payload's headers must be unchanged, since its sender may still be reading them")
	})
}

// newTxTestXgress builds an Xgress far enough to call processTxPayload directly. It has no peer and
// is never started.
func newTxTestXgress(t *testing.T) *Xgress {
	t.Helper()
	xg := NewXgress("circuit1", "ctrl", "test", nil, Initiator, DefaultOptions(), nil)
	t.Cleanup(func() { close(xg.closeNotify) })
	return xg
}
