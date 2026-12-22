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
	"sync/atomic"
	"testing"

	"github.com/stretchr/testify/require"
)

// RefreshAckBufferSize gives an ack the receive buffer's current size and records it as the last size
// sent, which decides when an empty ack is due.
func TestRefreshAckBufferSize(t *testing.T) {
	conn := &testConn{ch: make(chan uint64, 1), closeNotify: make(chan struct{})}
	x := NewXgress("test", "ctrl", "test", conn, Terminator, DefaultOptions(), nil)
	atomic.StoreUint32(&x.linkRxBuffer.size, 4096)

	ack := NewAcknowledgement("test", Terminator)
	ack.RecvBufferSize = 100
	x.RefreshAckBufferSize(ack)

	require.Equal(t, uint32(4096), ack.RecvBufferSize)
	require.Equal(t, uint32(4096), x.getLastBufferSizeSent())
}
