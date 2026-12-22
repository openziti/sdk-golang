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
	"sync/atomic"
	"testing"
	"time"

	"github.com/openziti/channel/v5"
	"github.com/openziti/sdk-golang/v2/xgress"
	"github.com/stretchr/testify/require"
)

// ackTestSender records the acks sent through it. Its first send waits for release, as a send does on
// a stalled router channel.
type ackTestSender struct {
	RouterSender
	release chan struct{}
	sent    chan *xgress.Acknowledgement
	calls   atomic.Int32
}

func (s *ackTestSender) SendAcknowledgement(msg *channel.Message) error {
	if s.calls.Add(1) == 1 {
		<-s.release
	}
	ack, err := xgress.UnmarshallAcknowledgement(msg)
	if err != nil {
		return err
	}
	s.sent <- ack
	return nil
}

// ackTestSizer stands in for the xgress: it gives each ack the receive buffer size the test has set.
type ackTestSizer struct {
	size atomic.Uint32
}

func (s *ackTestSizer) RefreshAckBufferSize(ack *xgress.Acknowledgement) {
	ack.RecvBufferSize = s.size.Load()
}

func testAck(recvBufferSize uint32, rtt uint16, sequences ...int32) *xgress.Acknowledgement {
	return &xgress.Acknowledgement{
		CircuitId:      "test-circuit",
		RecvBufferSize: recvBufferSize,
		RTT:            rtt,
		Sequence:       sequences,
	}
}

func requireAckSent(t *testing.T, sent <-chan *xgress.Acknowledgement) *xgress.Acknowledgement {
	t.Helper()
	select {
	case ack := <-sent:
		return ack
	case <-time.After(2 * time.Second):
		require.FailNow(t, "no ack was sent")
		return nil
	}
}

// Acks queued while a send waits go out merged in the next send, with every sequence and the earliest
// nonzero RTT stamp, and an ack queued once the sender has drained is sent on its own.
func Test_AckSender_MergesAcksQueuedWhileASendWaits(t *testing.T) {
	req := require.New(t)
	sender := &ackTestSender{release: make(chan struct{}), sent: make(chan *xgress.Acknowledgement, 10)}
	acks := newAckSender(sender, &ackTestSizer{})

	acks.queue(testAck(100, 11, 1))
	req.Eventually(func() bool { return sender.calls.Load() == 1 }, 2*time.Second, time.Millisecond,
		"the first ack wasn't sent")
	acks.queue(testAck(90, 12, 2))
	acks.queue(testAck(80, 13, 3))
	acks.queue(testAck(70, 0))
	close(sender.release)

	first := requireAckSent(t, sender.sent)
	req.Equal([]int32{1}, first.Sequence)
	req.Equal(uint16(11), first.RTT)

	merged := requireAckSent(t, sender.sent)
	req.Equal([]int32{2, 3}, merged.Sequence)
	req.Equal(uint16(12), merged.RTT)
	req.Equal("test-circuit", merged.CircuitId)

	req.Eventually(func() bool {
		acks.lock.Lock()
		defer acks.lock.Unlock()
		return !acks.sending
	}, 2*time.Second, time.Millisecond, "the sender didn't stop once nothing was queued")
	req.Empty(sender.sent)

	acks.queue(testAck(60, 14, 4))
	later := requireAckSent(t, sender.sent)
	req.Equal([]int32{4}, later.Sequence)
}

// An ack carries the receive buffer size when it is sent, not the size when it was queued, so the
// sender sees reads that happen while an earlier ack's send waits on the channel.
func Test_AckSender_SendsTheBufferSizeCurrentWhenSent(t *testing.T) {
	req := require.New(t)
	sender := &ackTestSender{release: make(chan struct{}), sent: make(chan *xgress.Acknowledgement, 10)}
	sizer := &ackTestSizer{}
	sizer.size.Store(100)
	acks := newAckSender(sender, sizer)

	acks.queue(testAck(100, 11, 1))
	req.Eventually(func() bool { return sender.calls.Load() == 1 }, 2*time.Second, time.Millisecond,
		"the first ack wasn't sent")
	acks.queue(testAck(90, 12, 2))
	sizer.size.Store(40)
	close(sender.release)

	req.Equal(uint32(100), requireAckSent(t, sender.sent).RecvBufferSize)
	req.Equal(uint32(40), requireAckSent(t, sender.sent).RecvBufferSize)
}

// A merged ack echoes the earliest RTT stamp among the acks it merges, whatever order they were queued
// in, treating the 16-bit millisecond stamps as wrapping, and skipping acks that carry no stamp.
func Test_AckSender_MergedAckEchoesTheEarliestRTTStamp(t *testing.T) {
	for _, tc := range []struct {
		name   string
		stamps []uint16
		want   uint16
	}{
		{"in order", []uint16{100, 105, 110}, 100},
		{"out of order", []uint16{110, 100, 105}, 100},
		{"across the wrap", []uint16{3, 65530, 10}, 65530},
		{"unstamped first", []uint16{0, 120, 115}, 115},
	} {
		t.Run(tc.name, func(t *testing.T) {
			sender := &ackTestSender{release: make(chan struct{}), sent: make(chan *xgress.Acknowledgement, 10)}
			acks := newAckSender(sender, &ackTestSizer{})
			acks.queue(testAck(0, 1, 0))
			require.Eventually(t, func() bool { return sender.calls.Load() == 1 }, 2*time.Second, time.Millisecond,
				"the first ack wasn't sent")
			for i, stamp := range tc.stamps {
				acks.queue(testAck(0, stamp, int32(i+1)))
			}
			close(sender.release)

			requireAckSent(t, sender.sent)
			merged := requireAckSent(t, sender.sent)
			require.Equal(t, []int32{1, 2, 3}, merged.Sequence)
			require.Equal(t, tc.want, merged.RTT)
		})
	}
}
