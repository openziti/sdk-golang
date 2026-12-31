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
	"math"
	"os"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/michaelquigley/pfxlog"
	"github.com/sirupsen/logrus"
)

const (
	// retransmitTick is how often run checks for payloads to resend.
	retransmitTick = 100 * time.Millisecond

	// maxDroppableResendShift caps txPayload.droppableResends, and so how many times its
	// resend wait doubles, for when RetxMaxMs doesn't cap the wait first.
	maxDroppableResendShift = 10
)

// Note: if altering this struct, be sure to account for 64 bit alignment on 32 bit arm arch
// https://pkg.go.dev/sync/atomic#pkg-note-BUG
// https://github.com/golang/go/issues/36606
type LinkSendBuffer struct {
	x                     *Xgress
	buffer                map[int32]*txPayload
	newlyBuffered         chan *txPayload
	newlyReceivedAcks     chan *Acknowledgement
	retxLock              sync.Mutex
	retxHead              *txPayload
	retxTail              *txPayload
	retransmitNotify      chan struct{}
	windowsSize           uint32
	linkSendBufferSize    uint32
	linkRecvBufferSize    uint32
	accumulator           uint32
	successfulAcks        uint32
	duplicateAcks         uint32
	retransmits           uint32
	maxAckedSequence      int32
	closeNotify           chan struct{}
	closed                atomic.Bool
	blockedByLocalWindow  bool
	blockedByRemoteWindow bool
	retxScale             float64
	retxThreshold         uint32
	lastRtt               uint16
	lastRttVar            uint16
	floorAdapt            float64
	lastFloorDecayMs      int64
	lastRetransmitTime    int64
	closeWhenEmpty        atomic.Bool
	inspectRequests       chan *sendBufferInspectEvent
	runExited             chan struct{}
	blockedSince          time.Time
	lastAckTime           time.Time // when the receiver's last ack, and so its buffer size, arrived
	closeStart            time.Time
}

type txPayload struct {
	age        int64
	payload    *Payload
	retxQueued int32
	// droppableResends counts resends made while the receiver would drop this payload. Only
	// run's goroutine touches it.
	droppableResends uint8
	x                *Xgress
	next             *txPayload
	prev             *txPayload
}

func (self *txPayload) markSent() {
	atomic.StoreInt64(&self.age, time.Now().UnixMilli())
}

func (self *txPayload) getAge() int64 {
	return atomic.LoadInt64(&self.age)
}

func (self *txPayload) markQueued() {
	atomic.AddInt32(&self.retxQueued, 1)
}

// markAcked marks the payload and acked and returns true if the payload is queued for retransmission
func (self *txPayload) markAcked() bool {
	return atomic.AddInt32(&self.retxQueued, 2) > 2
}

func (self *txPayload) dequeued() {
	atomic.AddInt32(&self.retxQueued, -1)
}

func (self *txPayload) isAcked() bool {
	return atomic.LoadInt32(&self.retxQueued) > 1
}

func (self *txPayload) isRetransmittable() bool {
	return atomic.LoadInt32(&self.retxQueued) == 0
}

func NewLinkSendBuffer(x *Xgress) *LinkSendBuffer {
	logrus.Debugf("txPortalStartSize = %d, txPortalMinSize = %d",
		x.Options.TxPortalStartSize,
		x.Options.TxPortalMinSize)

	// newlyBuffered should be size 0, otherwise payloads can be sent and acks received before the payload is
	// processed by the LinkSendBuffer
	buffer := &LinkSendBuffer{
		x:                 x,
		buffer:            make(map[int32]*txPayload),
		newlyBuffered:     make(chan *txPayload),
		newlyReceivedAcks: make(chan *Acknowledgement, 4),
		retransmitNotify:  make(chan struct{}, 1),
		closeNotify:       make(chan struct{}),
		windowsSize:       x.Options.TxPortalStartSize,
		retxThreshold:     x.Options.RetxStartMs,
		retxScale:         x.Options.RetxScale,
		lastFloorDecayMs:  time.Now().UnixMilli(),
		maxAckedSequence:  -1,
		inspectRequests:   make(chan *sendBufferInspectEvent, 1),
		runExited:         make(chan struct{}),
	}

	return buffer
}

func (buffer *LinkSendBuffer) CloseWhenEmpty() bool {
	pfxlog.ContextLogger(buffer.x.Label()).Debug("close when empty")
	return buffer.closeWhenEmpty.CompareAndSwap(false, true)
}

func (buffer *LinkSendBuffer) BufferPayload(payload *Payload) (func(), error) {
	txPayload := &txPayload{payload: payload, age: math.MaxInt64, x: buffer.x}

	select {
	case buffer.newlyBuffered <- txPayload:
		pfxlog.ContextLogger(buffer.x.Label()).Tracef("buffered [%d]", payload.GetSequence())
		return txPayload.markSent, nil
	case <-buffer.closeNotify:
		return nil, ErrWriteClosed
	}
}

func (buffer *LinkSendBuffer) BufferPayloadWithDeadline(payload *Payload, ctx context.Context) (func(), error) {
	txPayload := &txPayload{payload: payload, age: math.MaxInt64, x: buffer.x}

	for {
		select {
		case <-ctx.Done():
			return nil, os.ErrDeadlineExceeded
		case buffer.newlyBuffered <- txPayload:
			pfxlog.ContextLogger(buffer.x.Label()).Tracef("buffered [%d]", payload.GetSequence())
			return txPayload.markSent, nil
		case <-buffer.closeNotify:
			return nil, ErrWriteClosed
		}
	}
}

func (buffer *LinkSendBuffer) ReceiveAcknowledgement(ack *Acknowledgement) {
	log := pfxlog.ContextLogger(buffer.x.Label()).WithFields(ack.GetLoggerFields())
	log.Trace("ack received")
	select {
	case buffer.newlyReceivedAcks <- ack:
		log.Trace("ack processed")
	case <-buffer.closeNotify:
		// if end of circuit was received, we've cleanly shutdown and can ignore any trailing acks
		if buffer.x.IsEndOfCircuitReceived() {
			log.Debug("payload buffer closed")
		} else {
			log.Error("payload buffer closed")
		}
	}
}

func (buffer *LinkSendBuffer) metrics() Metrics {
	return buffer.x.dataPlane.GetMetrics()
}

func (buffer *LinkSendBuffer) Close() {
	if buffer.closed.CompareAndSwap(false, true) {
		pfxlog.ContextLogger(buffer.x.Label()).Debugf("[%p] closing", buffer)
		close(buffer.closeNotify)
	}
	buffer.x.closeIfRxAndTxDone()
}

func (buffer *LinkSendBuffer) IsClosed() bool {
	return buffer.closed.Load()
}

// isBlocked reports whether new payloads must wait: when unacked bytes exceed the send window,
// or when the receiver's last reported buffer size plus unacked bytes exceeds TxPortalMaxSize.
// It updates the blocked flags and their metrics as it goes.
func (buffer *LinkSendBuffer) isBlocked() bool {
	wasBlocked := buffer.blockedByLocalWindow || buffer.blockedByRemoteWindow
	blocked := false

	// uint64 because an ack without a buffer size reports math.MaxUint32.
	remoteCommitted := uint64(buffer.linkRecvBufferSize) + uint64(buffer.linkSendBufferSize)
	if uint64(buffer.x.Options.TxPortalMaxSize) < remoteCommitted {
		blocked = true
		if !buffer.blockedByRemoteWindow {
			buffer.blockedByRemoteWindow = true
			buffer.metrics().BufferBlockedByRemoteWindow()
		}
	} else if buffer.blockedByRemoteWindow {
		buffer.blockedByRemoteWindow = false
		buffer.metrics().BufferUnblockedByRemoteWindow()
	}

	if buffer.windowsSize < buffer.linkSendBufferSize {
		blocked = true
		if !buffer.blockedByLocalWindow {
			buffer.blockedByLocalWindow = true
			buffer.metrics().BufferBlockedByLocalWindow()
		}
	} else if buffer.blockedByLocalWindow {
		buffer.blockedByLocalWindow = false
		buffer.metrics().BufferUnblockedByLocalWindow()
	}

	if blocked {
		if !wasBlocked {
			buffer.blockedSince = time.Now()
		}
		pfxlog.ContextLogger(buffer.x.Label()).Tracef("blocked=%v win_size=%v tx_buffer_size=%v rx_buffer_size=%v", blocked, buffer.windowsSize, buffer.linkSendBufferSize, buffer.linkRecvBufferSize)
	} else if wasBlocked {
		buffer.metrics().BufferUnblocked(time.Since(buffer.blockedSince))
	}

	return blocked
}

// acceptingPayloads reports whether run may take a new payload: when it isn't blocked, or while
// closing. Blocked with nothing unacked, it lets one payload out, whose ack brings a current
// buffer size, only once RetxStartMs has passed since the last ack, or always for a receiver that
// doesn't report its buffer size. Until then, a payload sent to a receiver that reported itself
// over its limit would be dropped, and the receiver acks on its own once it has drained.
func (buffer *LinkSendBuffer) acceptingPayloads() bool {
	if !buffer.isBlocked() || buffer.closeWhenEmpty.Load() {
		return true
	}
	if buffer.linkSendBufferSize != 0 {
		return false
	}
	return buffer.linkRecvBufferSize == math.MaxUint32 ||
		time.Since(buffer.lastAckTime) >= time.Duration(buffer.x.Options.RetxStartMs)*time.Millisecond
}

func (buffer *LinkSendBuffer) run() {
	log := pfxlog.ContextLogger(buffer.x.Label())
	// Registered first so it runs last: once this closes, no goroutine mutates the
	// fields Inspect reads.
	defer close(buffer.runExited)
	defer log.Debugf("[%p] exited", buffer)
	log.Debugf("[%p] started", buffer)

	go buffer.retransmitSender()

	var buffered chan *txPayload

	retransmitTicker := time.NewTicker(retransmitTick)
	defer retransmitTicker.Stop()

	for {
		// bias acks, process all pending, since that should not block
		select {
		case ack := <-buffer.newlyReceivedAcks:
			buffer.receiveAcknowledgement(ack)
		case <-buffer.closeNotify:
			buffer.cleanupMetrics()
			return
		default:
		}

		if !buffer.acceptingPayloads() {
			buffered = nil
		} else {
			buffered = buffer.newlyBuffered

			select {
			case txPayload := <-buffered:
				buffer.buffer[txPayload.payload.GetSequence()] = txPayload
				payloadSize := len(txPayload.payload.Data)
				buffer.linkSendBufferSize += uint32(payloadSize)
				buffer.metrics().SendPayloadBuffered(int64(payloadSize))
				log.Tracef("buffering payload %v with size %v. payload buffer size: %v",
					txPayload.payload.Sequence, len(txPayload.payload.Data), buffer.linkSendBufferSize)
				if !buffer.acceptingPayloads() {
					buffered = nil
				}
			case <-buffer.closeNotify:
				buffer.cleanupMetrics()
				return
			default:
			}
		}

		select {
		case inspectEvent := <-buffer.inspectRequests:
			inspectEvent.handle(buffer)

		case ack := <-buffer.newlyReceivedAcks:
			buffer.receiveAcknowledgement(ack)
			buffer.retransmit()
			buffer.checkForClose()

		case txPayload := <-buffered:
			buffer.buffer[txPayload.payload.GetSequence()] = txPayload
			payloadSize := len(txPayload.payload.Data)
			buffer.linkSendBufferSize += uint32(payloadSize)
			buffer.metrics().SendPayloadBuffered(int64(payloadSize))
			log.Tracef("buffering payload %v with size %v. payload buffer size: %v",
				txPayload.payload.Sequence, len(txPayload.payload.Data), buffer.linkSendBufferSize)

		case <-retransmitTicker.C:
			buffer.decayFloorAdapt()
			buffer.retransmit()
			buffer.checkForClose()

		case <-buffer.closeNotify:
			buffer.cleanupMetrics()
			if len(buffer.buffer) > 0 {
				isCircuitEnd := false
				if len(buffer.buffer) == 1 {
					for _, p := range buffer.buffer {
						isCircuitEnd = p.payload.IsCircuitEndFlagSet() || p.payload.IsFlagEOFSet()
					}
				}
				if !isCircuitEnd {
					log.WithField("payloadCount", len(buffer.buffer)).Warn("closing while buffer contains unacked payloads")
				}
			}
			return
		}
	}
}

func (buffer *LinkSendBuffer) checkForClose() {
	if buffer.closeWhenEmpty.Load() {
		if buffer.closeStart.IsZero() {
			buffer.closeStart = time.Now()
		}
		closeDuration := time.Since(buffer.closeStart)

		if (len(buffer.buffer) == 0 && closeDuration > 5*time.Second) || closeDuration > buffer.x.Options.MaxCloseWait {
			buffer.Close()
		} else if len(buffer.buffer) == 1 && closeDuration > 5*time.Second {
			for _, p := range buffer.buffer {
				if p.payload.IsCircuitEndFlagSet() || p.payload.IsFlagEOFSet() {
					buffer.Close()
				}
			}
		}
	}
}

func (buffer *LinkSendBuffer) cleanupMetrics() {
	if buffer.blockedByLocalWindow {
		buffer.metrics().BufferUnblockedByLocalWindow()
	}
	if buffer.blockedByRemoteWindow {
		buffer.metrics().BufferUnblockedByRemoteWindow()
	}
}

func (buffer *LinkSendBuffer) receiveAcknowledgement(ack *Acknowledgement) {
	log := pfxlog.ContextLogger(buffer.x.Label()).WithFields(ack.GetLoggerFields())

	for _, sequence := range ack.Sequence {
		// Sequences wrap, so they're ordered by their int32 difference, never by value.
		if sequence-buffer.maxAckedSequence > 0 {
			buffer.maxAckedSequence = sequence
		}
		if txPayload, found := buffer.buffer[sequence]; found {
			txPayload.markAcked()

			payloadSize := uint32(len(txPayload.payload.Data))
			buffer.accumulator += payloadSize
			buffer.successfulAcks++
			delete(buffer.buffer, sequence)
			buffer.metrics().SendPayloadDelivered(int64(payloadSize))
			buffer.linkSendBufferSize -= payloadSize
			log.Tracef("removing payload %v with size %v. payload buffer size: %v",
				txPayload.payload.Sequence, len(txPayload.payload.Data), buffer.linkSendBufferSize)

			if buffer.successfulAcks >= buffer.growthThreshold() {
				buffer.successfulAcks = 0
				// Each growth adds the bytes acked since the last one, so growth is additive.
				delta := uint32(float64(buffer.accumulator) * buffer.x.Options.TxPortalIncreaseScale)
				buffer.accumulator = 0
				buffer.windowsSize += delta
				if buffer.windowsSize > buffer.x.Options.TxPortalMaxSize {
					buffer.windowsSize = buffer.x.Options.TxPortalMaxSize
				}
				buffer.retxScale -= 0.01
				if buffer.retxScale < buffer.x.Options.RetxScale {
					buffer.retxScale = buffer.x.Options.RetxScale
				}
				buffer.floorAdapt = max(buffer.floorAdapt-buffer.x.Options.RttVarFloorAckDecay, 0)
			}
		} else { // duplicate ack
			buffer.metrics().MarkDuplicateAck()
			buffer.duplicateAcks++
			if buffer.duplicateAcks >= buffer.x.Options.TxPortalDupAckThresh {
				buffer.duplicateAcks = 0
				buffer.retxScale += 0.2
				if buffer.x.Options.RetxMaxScale > 0 {
					buffer.retxScale = min(buffer.retxScale, buffer.x.Options.RetxMaxScale)
				}
				buffer.floorAdapt = min(buffer.floorAdapt+buffer.x.Options.RttVarFloorBoostStep, buffer.x.Options.RttVarFloorBoostMax)
			}
		}
	}

	buffer.linkRecvBufferSize = ack.RecvBufferSize
	buffer.lastAckTime = time.Now()
	if ack.RTT > 0 {
		rtt := uint16(time.Now().UnixMilli()) - ack.RTT

		// Cap RTT growth rate — a single sample can move at most MaxRttScale * lastRtt.
		// MaxRttScale == 0 disables the cap.
		if buffer.lastRtt > 0 && buffer.x.Options.MaxRttScale > 0 {
			maxRtt := buffer.lastRtt * buffer.x.Options.MaxRttScale
			if rtt > maxRtt {
				rtt = maxRtt
			}
		}

		if buffer.lastRtt == 0 {
			buffer.lastRtt = rtt
			buffer.lastRttVar = rtt / 2
		} else {
			deviation := uint32(rtt) - uint32(buffer.lastRtt)
			if rtt < buffer.lastRtt {
				deviation = uint32(buffer.lastRtt) - uint32(rtt)
			}
			// RFC 6298 smoothing: RTTVAR moves 1/4 of the way to each deviation, SRTT 1/8 of the
			// way to each sample.
			buffer.lastRttVar = uint16((3*uint32(buffer.lastRttVar) + deviation) / 4)
			buffer.lastRtt = uint16((7*uint32(buffer.lastRtt) + uint32(rtt)) / 8)
		}

		var threshold uint32
		if buffer.x.Options.RttVarScale > 0 {
			margin := uint32(buffer.lastRttVar) * uint32(buffer.x.Options.RttVarScale)
			if floor := buffer.x.Options.RttVarFloorFraction + buffer.floorAdapt; floor > 0 {
				margin = max(margin, uint32(float64(buffer.lastRtt)*floor))
			}
			threshold = uint32(buffer.lastRtt) + margin
		} else {
			threshold = uint32(float64(buffer.lastRtt) * buffer.retxScale)
		}
		threshold += buffer.x.Options.RetxAddMs
		if buffer.x.Options.RetxMaxMs > 0 && threshold > buffer.x.Options.RetxMaxMs {
			threshold = buffer.x.Options.RetxMaxMs
		}
		buffer.retxThreshold = threshold
	}
}

// growthThreshold returns how many successful acks grow the window: 1 at TxPortalMinSize, rising
// linearly to TxPortalIncreaseThresh at TxPortalMaxSize. With no range between the two, or a
// TxPortalIncreaseThresh of 1 or less, it's TxPortalIncreaseThresh.
func (buffer *LinkSendBuffer) growthThreshold() uint32 {
	options := buffer.x.Options
	if options.TxPortalIncreaseThresh <= 1 || options.TxPortalMaxSize <= options.TxPortalMinSize {
		return options.TxPortalIncreaseThresh
	}
	if buffer.windowsSize <= options.TxPortalMinSize {
		return 1
	}
	aboveFloor := uint64(min(buffer.windowsSize, options.TxPortalMaxSize) - options.TxPortalMinSize)
	windowRange := uint64(options.TxPortalMaxSize - options.TxPortalMinSize)
	return 1 + uint32(uint64(options.TxPortalIncreaseThresh-1)*aboveFloor/windowRange)
}

// decayFloorAdapt takes RttVarFloorTimeDecayPerSec off the threshold floor's boost for each
// second since it last ran.
func (buffer *LinkSendBuffer) decayFloorAdapt() {
	now := time.Now().UnixMilli()
	elapsed := now - buffer.lastFloorDecayMs
	buffer.lastFloorDecayMs = now
	if elapsed > 0 && buffer.floorAdapt > 0 {
		decay := buffer.x.Options.RttVarFloorTimeDecayPerSec * float64(elapsed) / 1000
		buffer.floorAdapt = max(buffer.floorAdapt-decay, 0)
	}
}

func (buffer *LinkSendBuffer) retransmit() {
	now := time.Now().UnixMilli()
	if len(buffer.buffer) > 0 && (now-buffer.lastRetransmitTime) > 64 {
		log := pfxlog.ContextLogger(buffer.x.Label())

		retransmitted := 0
		var rtxList []*txPayload
		for _, v := range buffer.buffer {
			age := v.getAge()
			if age == math.MaxInt64 || !v.isRetransmittable() {
				continue
			}
			threshold := buffer.retxThreshold
			if buffer.droppable(v) {
				threshold = buffer.droppableResendThreshold(v)
			}
			if uint32(now-age) >= threshold {
				rtxList = append(rtxList, v)
			}
		}

		// The int32 difference keeps the order right across the sequence wrap.
		slices.SortFunc(rtxList, func(a, b *txPayload) int {
			return int(a.payload.Sequence - b.payload.Sequence)
		})

		for _, v := range rtxList {
			v.markQueued()
			buffer.retransmitPush(v)
			retransmitted++
			if buffer.droppable(v) {
				// A full receiver drops this however clear the path is, so the resend says
				// nothing about congestion and doesn't shrink the window.
				if v.droppableResends < maxDroppableResendShift {
					v.droppableResends++
				}
			} else {
				buffer.retransmits++
				if buffer.retransmits >= buffer.x.Options.TxPortalRetxThresh {
					buffer.accumulator = 0
					buffer.retransmits = 0
					buffer.scale(buffer.x.Options.TxPortalRetxScale)
				}
			}
		}

		if retransmitted > 0 {
			log.WithField("circuitId", buffer.x.circuitId).Debugf("retransmitted [%d] payloads, [%d] buffered, linkSendBufferSize: %d", retransmitted, len(buffer.buffer), buffer.linkSendBufferSize)
		}
		buffer.lastRetransmitTime = now
	}
}

// droppable reports whether the receiver, as of its last ack, would drop p. A receiver over its
// buffer limit drops any payload newer than every one it has accepted, and accepts the rest.
func (buffer *LinkSendBuffer) droppable(p *txPayload) bool {
	return buffer.linkRecvBufferSize > buffer.x.Options.TxPortalMaxSize &&
		p.payload.Sequence-buffer.maxAckedSequence > 0
}

// droppableResendThreshold returns how many milliseconds a droppable p waits before its next
// resend: the larger of retxThreshold and retransmitTick, doubled for each droppable resend p
// has had, capped at RetxMaxMs when that is set.
func (buffer *LinkSendBuffer) droppableResendThreshold(p *txPayload) uint32 {
	threshold := max(uint64(buffer.retxThreshold), uint64(retransmitTick.Milliseconds())) << p.droppableResends
	if maxMs := uint64(buffer.x.Options.RetxMaxMs); maxMs > 0 {
		threshold = min(threshold, maxMs)
	}
	return uint32(min(threshold, math.MaxUint32))
}

// retransmitPush adds a payload to the retransmit list and notifies the sender goroutine.
// Called from run() via retransmit(). Always succeeds — the list is bounded by the send window.
func (buffer *LinkSendBuffer) retransmitPush(p *txPayload) {
	buffer.retxLock.Lock()
	if buffer.retxHead == nil {
		buffer.retxHead = p
		buffer.retxTail = p
	} else {
		p.next = buffer.retxTail
		buffer.retxTail.prev = p
		buffer.retxTail = p
	}
	buffer.retxLock.Unlock()

	select {
	case buffer.retransmitNotify <- struct{}{}:
	default:
	}
}

// retransmitPop removes and returns the head of the retransmit list, or nil if empty.
func (buffer *LinkSendBuffer) retransmitPop() *txPayload {
	buffer.retxLock.Lock()
	defer buffer.retxLock.Unlock()

	result := buffer.retxHead
	if result == nil {
		return nil
	}

	if result.prev == nil {
		buffer.retxHead = nil
		buffer.retxTail = nil
	} else {
		buffer.retxHead = result.prev
		result.prev.next = nil
	}
	result.prev = nil
	result.next = nil
	return result
}

// retransmitSender processes the retransmit list using blocking sends. Each LinkSendBuffer
// gets its own goroutine so one slow xgress can't stall others.
func (buffer *LinkSendBuffer) retransmitSender() {
	log := pfxlog.ContextLogger(buffer.x.Label())
	for {
		for p := buffer.retransmitPop(); p != nil; p = buffer.retransmitPop() {
			if !p.isAcked() {
				p.payload.MarkAsRetransmit()
				if err := buffer.x.dataPlane.RetransmitPayload(buffer.x.address, p.payload); err != nil {
					if !buffer.IsClosed() {
						log.WithError(err).Errorf("unexpected error while retransmitting payload from [@/%v]", buffer.x.address)
						buffer.metrics().MarkRetransmissionFailure()
					} else {
						log.WithError(err).Tracef("unexpected error while retransmitting payload from [@/%v] (already closed)", buffer.x.address)
					}
				} else {
					p.markSent()
					buffer.metrics().MarkRetransmission()
				}
			}
			p.dequeued()
		}

		select {
		case <-buffer.retransmitNotify:
		case <-buffer.closeNotify:
			return
		}
	}
}

func (buffer *LinkSendBuffer) scale(factor float64) {
	buffer.windowsSize = uint32(float64(buffer.windowsSize) * factor)
	if factor > 1 {
		if buffer.windowsSize > buffer.x.Options.TxPortalMaxSize {
			buffer.windowsSize = buffer.x.Options.TxPortalMaxSize
		}
	} else if buffer.windowsSize < buffer.x.Options.TxPortalMinSize {
		buffer.windowsSize = buffer.x.Options.TxPortalMinSize
	}
}

func (buffer *LinkSendBuffer) inspect() *SendBufferDetail {
	timeSinceLastRetransmit := time.Duration(time.Now().UnixMilli()-buffer.lastRetransmitTime) * time.Millisecond
	result := &SendBufferDetail{
		WindowSize:            buffer.windowsSize,
		QueuedPayloadCount:    len(buffer.buffer),
		LinkSendBufferSize:    buffer.linkSendBufferSize,
		LinkRecvBufferSize:    buffer.linkRecvBufferSize,
		Accumulator:           buffer.accumulator,
		SuccessfulAcks:        buffer.successfulAcks,
		DuplicateAcks:         buffer.duplicateAcks,
		Retransmits:           buffer.retransmits,
		Closed:                buffer.closed.Load(),
		BlockedByLocalWindow:  buffer.blockedByLocalWindow,
		BlockedByRemoteWindow: buffer.blockedByRemoteWindow,
		RetxScale:             buffer.retxScale,
		LastRtt:               buffer.lastRtt,
		LastRttVar:            buffer.lastRttVar,
		FloorAdapt:            buffer.floorAdapt,
		RetxThreshold:         buffer.retxThreshold,
		TimeSinceLastRetx:     timeSinceLastRetransmit.String(),
		CloseWhenEmpty:        buffer.closeWhenEmpty.Load(),
	}
	return result
}

// Inspect returns a snapshot of the send buffer's state. It normally hands the request to
// the run loop so the fields are read from the goroutine that owns them. Once the run loop
// has exited there is nobody to service that request and nobody left to mutate the fields,
// so the snapshot is taken directly.
func (buffer *LinkSendBuffer) Inspect() *SendBufferDetail {
	select {
	case <-buffer.runExited:
		result := buffer.inspect()
		result.AcquiredSafely = true
		return result
	default:
	}

	timeout := time.After(100 * time.Millisecond)
	inspectEvent := &sendBufferInspectEvent{
		notifyComplete: make(chan *SendBufferDetail, 1),
	}

	select {
	case buffer.inspectRequests <- inspectEvent:
		select {
		case result := <-inspectEvent.notifyComplete:
			result.AcquiredSafely = true
			return result
		case <-timeout:
		}
	case <-timeout:
	}

	// The run loop is alive but didn't answer in time, so the snapshot below is read
	// without synchronization and may be inconsistent.
	pfxlog.ContextLogger(buffer.x.Label()).Debug("send buffer inspect timed out, reporting unsynchronized state")

	result := buffer.inspect()
	result.AcquiredSafely = false
	return result
}

type sendBufferInspectEvent struct {
	notifyComplete chan *SendBufferDetail
}

func (self *sendBufferInspectEvent) handle(buffer *LinkSendBuffer) {
	result := buffer.inspect()
	self.notifyComplete <- result
}
