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
	"slices"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// TestLinkSendBufferRunExitsAfterHalfClose covers the send-half close of an xgress with no
// adapters, which is what every router xgress looks like. The run goroutine must exit even
// though the receive half, and so the xgress itself, is still open.
func TestLinkSendBufferRunExitsAfterHalfClose(t *testing.T) {
	closeNotify := make(chan struct{})
	req := require.New(t)

	conn := &testConn{
		ch:          make(chan uint64, 1),
		closeNotify: make(chan struct{}),
	}

	x := NewXgress("test", "ctrl", "test", conn, Initiator, DefaultOptions(), nil)
	x.dataPlane = noopReceiveHandler{
		payloadIngester: NewPayloadIngester(closeNotify),
	}
	defer x.Close()

	go x.payloadBuffer.run()

	x.payloadBuffer.Close()

	select {
	case <-x.payloadBuffer.runExited:
		req.False(x.IsClosed(), "only the send half should be closed")
	case <-time.After(time.Second):
		req.Fail("link send buffer run goroutine did not exit after half-close")
	}
}

// TestInspectAfterRunExited covers inspecting a send buffer whose run loop is gone. Nothing
// is left to service the handoff, so Inspect must read the state directly rather than
// waiting out its timeout and reporting an unsynchronized snapshot.
func TestInspectAfterRunExited(t *testing.T) {
	closeNotify := make(chan struct{})
	req := require.New(t)

	conn := &testConn{
		ch:          make(chan uint64, 1),
		closeNotify: make(chan struct{}),
	}

	x := NewXgress("test", "ctrl", "test", conn, Initiator, DefaultOptions(), nil)
	x.dataPlane = noopReceiveHandler{
		payloadIngester: NewPayloadIngester(closeNotify),
	}
	defer x.Close()

	go x.payloadBuffer.run()

	detail := x.payloadBuffer.Inspect()
	req.True(detail.AcquiredSafely, "inspect should be serviced by a live run loop")
	req.False(detail.Closed)

	x.payloadBuffer.Close()

	select {
	case <-x.payloadBuffer.runExited:
	case <-time.After(time.Second):
		req.Fail("send buffer run loop did not exit after half-close")
	}

	// Repeated so a request left parked in the handoff channel by an earlier call would
	// show up as a timeout on a later one.
	for i := 0; i < 3; i++ {
		start := time.Now()
		detail = x.payloadBuffer.Inspect()
		elapsed := time.Since(start)

		req.True(detail.AcquiredSafely, "inspect %v should be read directly once run has exited", i)
		req.True(detail.Closed, "inspect %v should report the buffer closed", i)
		req.Less(elapsed, 50*time.Millisecond, "inspect %v waited out the handoff timeout (%s)", i, elapsed)
	}
}

// ackTestPayloadSize is the size of each payload in an ack test send buffer.
const ackTestPayloadSize = 100

// newAckTestSendBuffer returns a send buffer holding payloads 0 through count-1, as if each had been
// sent and none acknowledged. Its window starts small, so acks can grow it.
func newAckTestSendBuffer(t *testing.T, count int) *LinkSendBuffer {
	t.Helper()
	opts := DefaultOptions()
	opts.TxPortalStartSize = 16 * 1024
	conn := &testConn{closeNotify: make(chan struct{})}
	x := NewXgress("test", "ctrl", "test", conn, Initiator, opts, nil)
	x.dataPlane = noopReceiveHandler{}
	buf := NewLinkSendBuffer(x)
	for seq := range int32(count) {
		payload := &Payload{CircuitId: "test", Sequence: seq, Data: make([]byte, ackTestPayloadSize)}
		buf.buffer[seq] = &txPayload{payload: payload, x: x, age: time.Now().UnixMilli()}
		buf.linkSendBufferSize += ackTestPayloadSize
	}
	return buf
}

// sendBufferAckState is the part of a send buffer's state that acks change, other than RTT.
type sendBufferAckState struct {
	Unacked            []int32
	LinkSendBufferSize uint32
	LinkRecvBufferSize uint32
	WindowsSize        uint32
	Accumulator        uint32
	SuccessfulAcks     uint32
	DuplicateAcks      uint32
	RetxScale          float64
}

func (buffer *LinkSendBuffer) ackState() sendBufferAckState {
	unacked := make([]int32, 0, len(buffer.buffer))
	for seq := range buffer.buffer {
		unacked = append(unacked, seq)
	}
	slices.Sort(unacked)
	return sendBufferAckState{
		Unacked:            unacked,
		LinkSendBufferSize: buffer.linkSendBufferSize,
		LinkRecvBufferSize: buffer.linkRecvBufferSize,
		WindowsSize:        buffer.windowsSize,
		Accumulator:        buffer.accumulator,
		SuccessfulAcks:     buffer.successfulAcks,
		DuplicateAcks:      buffer.duplicateAcks,
		RetxScale:          buffer.retxScale,
	}
}

// An ack carrying several sequences leaves the send buffer as the same sequences acked one at a time
// would: the same payloads gone, the same bytes freed, the window grown by the same amount, and a
// sequence acked earlier counted as a duplicate while the rest are still acked. RTT is left out,
// since an ack applies its RTT once however many sequences it carries.
func TestLinkSendBufferMultiSequenceAckMatchesSeparateAcks(t *testing.T) {
	req := require.New(t)
	const payloads = 40

	// 30 sequences, past TxPortalIncreaseThresh (28), so the window grows; 3 was acked already.
	acked := make([]int32, 0, 30)
	for seq := range int32(30) {
		acked = append(acked, seq)
	}
	alreadyAcked := &Acknowledgement{CircuitId: "test", Sequence: []int32{3}, RecvBufferSize: 4096}

	merged := newAckTestSendBuffer(t, payloads)
	merged.receiveAcknowledgement(alreadyAcked)
	startWindow := merged.windowsSize
	merged.receiveAcknowledgement(&Acknowledgement{CircuitId: "test", Sequence: acked, RecvBufferSize: 2048})

	separate := newAckTestSendBuffer(t, payloads)
	separate.receiveAcknowledgement(alreadyAcked)
	for _, seq := range acked {
		separate.receiveAcknowledgement(&Acknowledgement{CircuitId: "test", Sequence: []int32{seq}, RecvBufferSize: 2048})
	}

	req.Equal(separate.ackState(), merged.ackState())

	state := merged.ackState()
	req.Len(state.Unacked, payloads-len(acked))
	req.Equal(int32(len(acked)), state.Unacked[0])
	req.Equal(uint32((payloads-len(acked))*ackTestPayloadSize), state.LinkSendBufferSize)
	req.Equal(uint32(2048), state.LinkRecvBufferSize)
	req.Equal(uint32(1), state.DuplicateAcks)
	req.Greater(state.WindowsSize, startWindow)
}
