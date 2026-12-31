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
	"encoding/binary"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// flowStats counts the payloads the receiving xgress drops, the payload bytes the sending
// xgress retransmits, and the empty acks a flowLink discards.
type flowStats struct {
	noopMetrics
	dropped          atomic.Int64
	retransmitted    atomic.Int64
	emptyAcksDropped atomic.Int64
}

func (self *flowStats) MarkPayloadDropped() {
	self.dropped.Add(1)
}

type flowMsg struct {
	deliverAt time.Time
	payload   *Payload
	ack       *Acknowledgement
}

// flowLink carries one direction of a circuit to peer after a fixed delay, in order and without
// loss, so any payload that doesn't arrive was dropped by the receiving xgress. Payloads are
// copied through the wire format so the two ends never share one. Setting dropEmptyAcks
// discards acks that carry only a buffer size.
type flowLink struct {
	peer          *Xgress
	delay         time.Duration
	stats         *flowStats
	ingester      *PayloadIngester
	queue         chan flowMsg
	closeNotify   <-chan struct{}
	dropEmptyAcks atomic.Bool
}

func newFlowLink(peer *Xgress, delay time.Duration, stats *flowStats, closeNotify <-chan struct{}) *flowLink {
	link := &flowLink{
		peer:        peer,
		delay:       delay,
		stats:       stats,
		ingester:    NewPayloadIngester(closeNotify),
		queue:       make(chan flowMsg, 1<<16),
		closeNotify: closeNotify,
	}
	go link.run()
	return link
}

func (self *flowLink) ForwardPayload(payload *Payload, _ *Xgress, _ context.Context) {
	self.send(flowMsg{payload: self.copy(payload)})
}

func (self *flowLink) RetransmitPayload(_ Address, payload *Payload) error {
	self.stats.retransmitted.Add(int64(len(payload.Data)))
	self.send(flowMsg{payload: self.copy(payload)})
	return nil
}

func (self *flowLink) ForwardAcknowledgement(ack *Acknowledgement, _ Address) {
	if len(ack.Sequence) == 0 && self.dropEmptyAcks.Load() {
		self.stats.emptyAcksDropped.Add(1)
		return
	}
	self.send(flowMsg{ack: ack})
}

func (self *flowLink) ForwardControlMessage(*Control, *Xgress) {}

func (self *flowLink) GetPayloadIngester() *PayloadIngester { return self.ingester }

func (self *flowLink) GetMetrics() Metrics { return self.stats }

func (self *flowLink) copy(payload *Payload) *Payload {
	result, err := UnmarshallPayload(payload.Marshall())
	if err != nil {
		panic(err)
	}
	return result
}

func (self *flowLink) send(msg flowMsg) {
	msg.deliverAt = time.Now().Add(self.delay)
	select {
	case self.queue <- msg:
	case <-self.closeNotify:
	}
}

func (self *flowLink) run() {
	for {
		select {
		case msg := <-self.queue:
			if wait := time.Until(msg.deliverAt); wait > 0 {
				select {
				case <-time.After(wait):
				case <-self.closeNotify:
					return
				}
			}
			if msg.payload != nil {
				_ = self.peer.SendPayload(msg.payload, 0, PayloadTypeXg)
			} else {
				_ = self.peer.SendAcknowledgement(msg.ack)
			}
		case <-self.closeNotify:
			return
		}
	}
}

// flowCircuit is a circuit whose src reads blocks from srcConn.rxCh and whose dst hands each
// payload to the test through an unbuffered dstConn.txCh, so the test's read rate is the rate
// at which dst drains its receive buffer. dstLink carries dst's acks to src.
type flowCircuit struct {
	closeNotify chan struct{}
	stats       *flowStats
	src         *Xgress
	srcConn     *e2eConn
	dst         *Xgress
	dstConn     *e2eConn
	dstLink     *flowLink
}

func newFlowCircuit(linkDelay time.Duration, options *Options) *flowCircuit {
	fc := newUnstartedFlowCircuit(linkDelay, options)
	fc.start()
	return fc
}

// newUnstartedFlowCircuit wires a flowCircuit without starting it, so a test can set xgress
// state first. The caller calls start.
func newUnstartedFlowCircuit(linkDelay time.Duration, options *Options) *flowCircuit {
	fc := &flowCircuit{
		closeNotify: make(chan struct{}),
		stats:       &flowStats{},
		srcConn: &e2eConn{
			rxCh:        make(chan rxResult, 1),
			txCh:        make(chan txResult, 16),
			txClosedCh:  make(chan struct{}),
			closeNotify: make(chan struct{}),
		},
		dstConn: &e2eConn{
			txCh:        make(chan txResult),
			txClosedCh:  make(chan struct{}),
			closeNotify: make(chan struct{}),
		},
	}

	fc.src = NewXgress("flow-circuit", "ctrl", "src", fc.srcConn, Initiator, options, nil)
	fc.dst = NewXgress("flow-circuit", "ctrl", "dst", fc.dstConn, Terminator, options, nil)
	fc.dstLink = newFlowLink(fc.src, linkDelay, fc.stats, fc.closeNotify)
	fc.src.dataPlane = newFlowLink(fc.dst, linkDelay, fc.stats, fc.closeNotify)
	fc.dst.dataPlane = fc.dstLink
	return fc
}

func (fc *flowCircuit) start() {
	fc.src.Start()
	fc.dst.Start()
}

func (fc *flowCircuit) cleanup() {
	fc.src.Close()
	fc.dst.Close()
	close(fc.closeNotify)
}

// transfer sends count blocks of blockSize from src to dst and reads them at dst, calling pace
// after each block is read. Each block carries its index so ordering is checked. It returns how
// long the transfer took.
func (fc *flowCircuit) transfer(t *testing.T, count, blockSize int, pace func(read int)) time.Duration {
	t.Helper()
	req := require.New(t)
	start := time.Now()

	go func() {
		for i := range count {
			block := make([]byte, blockSize)
			binary.LittleEndian.PutUint64(block, uint64(i))
			select {
			case fc.srcConn.rxCh <- rxResult{data: block}:
			case <-fc.closeNotify:
				return
			}
		}
	}()

	timeout := time.After(30 * time.Second)
	for i := range count {
		select {
		case result := <-fc.dstConn.txCh:
			req.Len(result.data, blockSize, "block %d", i)
			req.Equal(uint64(i), binary.LittleEndian.Uint64(result.data), "block %d out of order", i)
		case <-timeout:
			req.FailNow("timed out", "read %d of %d blocks", i, count)
		}
		pace(i + 1)
	}
	return time.Since(start)
}

// requireResentAtMost logs what dst dropped and src resent, and fails if src resent more than
// maxBlocks blocks.
func (fc *flowCircuit) requireResentAtMost(t *testing.T, maxBlocks int64, blockSize int) {
	t.Helper()
	resent := fc.stats.retransmitted.Load()
	t.Logf("dst dropped %d payloads, src resent %d KiB", fc.stats.dropped.Load(), resent>>10)
	require.LessOrEqual(t, resent, maxBlocks*int64(blockSize), "resent bytes")
}

// pauseAfter returns a transfer pace that stops reading for pause once read blocks are read.
func pauseAfter(read int, pause time.Duration) func(int) {
	return func(n int) {
		if n == read {
			time.Sleep(pause)
		}
	}
}

// TestSlowReaderDoesNotAmplifyRetransmits checks that a receiver whose reader falls behind
// pushes back on the sender rather than dropping payloads the sender then retransmits.
func TestSlowReaderDoesNotAmplifyRetransmits(t *testing.T) {
	const (
		blockSize = 16 * 1024
		count     = 512 // 8 MiB, twice the default receive buffer
		linkDelay = 10 * time.Millisecond
		pause     = 2 * time.Second
	)

	t.Run("paused reader", func(t *testing.T) {
		fc := newFlowCircuit(linkDelay, DefaultOptions())
		defer fc.cleanup()

		elapsed := fc.transfer(t, count, blockSize, pauseAfter(64, pause))

		// While dst is full, the one payload src lets in is resent with waits doubling from
		// 100ms, about log2(pause/100ms) times, then once more after dst's empty ack.
		fc.requireResentAtMost(t, 8, blockSize)
		require.Less(t, elapsed, pause+500*time.Millisecond, "transfer time")
	})

	t.Run("paused reader, empty acks lost", func(t *testing.T) {
		options := DefaultOptions()
		options.RetxMaxMs = 500
		fc := newFlowCircuit(linkDelay, options)
		defer fc.cleanup()
		fc.dstLink.dropEmptyAcks.Store(true)

		elapsed := fc.transfer(t, count, blockSize, pauseAfter(64, pause))

		// With no empty ack, src learns dst has room again only when its resend of the payload
		// it let in is accepted, at most RetxMaxMs after dst starts reading.
		fc.requireResentAtMost(t, 16, blockSize)
		require.Positive(t, fc.stats.emptyAcksDropped.Load(), "empty acks dropped")
		maxElapsed := pause + time.Duration(options.RetxMaxMs)*time.Millisecond + 500*time.Millisecond
		require.Less(t, elapsed, maxElapsed, "transfer time")
	})

	t.Run("slow reader", func(t *testing.T) {
		fc := newFlowCircuit(linkDelay, DefaultOptions())
		defer fc.cleanup()

		const bytesPerSecond = 4 * 1024 * 1024
		start := time.Now()
		elapsed := fc.transfer(t, count, blockSize, func(read int) {
			due := start.Add(time.Duration(read*blockSize) * time.Second / bytesPerSecond)
			time.Sleep(time.Until(due))
		})

		// At this rate dst frees a block's worth of space before the payload src lets in while
		// blocked arrives, so this normally sees no resends. The bound, one block per 50ms, only
		// absorbs scheduling delays on a loaded machine.
		fc.requireResentAtMost(t, int64(elapsed/(50*time.Millisecond)), blockSize)
	})
}

// TestBriefStallsDropNothing checks that a sender blocked by a receiver that reported itself over
// its limit waits for the receiver's next ack, rather than letting a payload out that the full
// receiver drops. The reader's stalls are shorter than RetxStartMs, so the receiver drains and
// acks before the sender would let one out anyway.
func TestBriefStallsDropNothing(t *testing.T) {
	const (
		blockSize = 16 * 1024
		count     = 1024 // 16 MiB, four times the default receive buffer
		linkDelay = 10 * time.Millisecond
		every     = 128 // blocks, 2 MiB
		pause     = 100 * time.Millisecond
		runs      = 5
	)
	options := DefaultOptions()
	require.Greater(t, time.Duration(options.RetxStartMs)*time.Millisecond, pause)

	var dropped int64
	for range runs {
		fc := newFlowCircuit(linkDelay, options)
		fc.transfer(t, count, blockSize, func(read int) {
			if read%every == 0 {
				time.Sleep(pause)
			}
		})
		dropped += fc.stats.dropped.Load()
		fc.cleanup()
	}
	require.Zero(t, dropped, "payloads the receiver dropped over %d runs", runs)
}
