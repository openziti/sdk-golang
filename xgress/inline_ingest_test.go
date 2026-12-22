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
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// With no payload ingester, a terminator takes in its circuit start on the goroutine calling
// SendPayload. That call returns even when writes queued before the circuit started fill the send
// window, so the capabilities response can't be buffered until acks, taken in on that same goroutine,
// free the window.
func TestCircuitStartWithoutIngesterReturnsWithFullWindow(t *testing.T) {
	for i := range 20 {
		options := DefaultOptions()
		options.TxPortalStartSize = 1024
		conn := &testConn{ch: make(chan uint64, 1), closeNotify: make(chan struct{})}
		x := NewXgress("test", "ctrl", "test", conn, Terminator, options, nil)
		x.dataPlane = noopReceiveHandler{}
		t.Cleanup(x.Close)

		// The send buffer takes these first, as they wait ahead of the response, and they exceed the
		// window between them.
		for range 2 {
			go func() { _ = x.Write(make([]byte, 2048), nil, context.Background()) }()
		}
		require.Eventually(t, func() bool { return x.GetSequence() >= 2 }, 2*time.Second, time.Millisecond,
			"iteration %d: the writes didn't start", i)

		start := &Payload{
			CircuitId: "test",
			Flags:     SetOriginatorFlag(uint32(PayloadFlagCircuitStart), Initiator),
			Headers:   map[uint8][]byte{HeaderKeyCapabilities: x.capabilitiesHeader()},
		}
		returned := make(chan struct{})
		go func() {
			defer close(returned)
			_ = x.SendPayload(start, 0, 0)
		}()
		select {
		case <-returned:
		case <-time.After(2 * time.Second):
			require.FailNow(t, "SendPayload of the circuit start didn't return", "iteration %d", i)
		}
	}
}
