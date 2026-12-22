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
	"fmt"
	"sync"
	"sync/atomic"

	"github.com/emirpasic/gods/trees/btree"
	"github.com/emirpasic/gods/utils"
	"github.com/michaelquigley/pfxlog"
)

// LinkReceiveBuffer holds received payloads until they can be delivered in order. Payloads
// carry 32-bit sequences; the buffer expands each to 64 bits, so ordering survives the wrap.
type LinkReceiveBuffer struct {
	sync.Mutex
	tree        *btree.Tree
	next        uint64
	maxSequence uint64
	size        uint32
	txQueue     chan *Payload
}

func NewLinkReceiveBuffer(txQueueSize int32) *LinkReceiveBuffer {
	return &LinkReceiveBuffer{
		tree:    btree.NewWith(10240, utils.UInt64Comparator),
		txQueue: make(chan *Payload, txQueueSize),
	}
}

func (buffer *LinkReceiveBuffer) Size() uint32 {
	return atomic.LoadUint32(&buffer.size)
}

// ReceiveUnordered adds payload to the buffer and queues the next in-order payload for delivery.
// It returns false if it dropped payload because the buffer holds more than maxSize bytes and
// payload is newer than any it has accepted. Duplicates return true, so they're acked again.
func (buffer *LinkReceiveBuffer) ReceiveUnordered(x *Xgress, payload *Payload, maxSize uint32) bool {
	buffer.Lock()
	defer buffer.Unlock()

	seq := buffer.expand(payload.GetSequence())
	if seq < buffer.next {
		x.dataPlane.GetMetrics().MarkDuplicatePayload()
		return true
	}

	if atomic.LoadUint32(&buffer.size) > maxSize && seq > buffer.maxSequence {
		x.dataPlane.GetMetrics().MarkPayloadDropped()
		return false
	}

	treeSize := buffer.tree.Size()
	buffer.tree.Put(seq, payload)
	if buffer.tree.Size() > treeSize {
		payloadSize := len(payload.Data)
		size := atomic.AddUint32(&buffer.size, uint32(payloadSize))
		pfxlog.Logger().Tracef("Payload %v of size %v added to transmit buffer. New size: %v", seq, payloadSize, size)
		if seq > buffer.maxSequence {
			buffer.maxSequence = seq
		}
	} else {
		x.dataPlane.GetMetrics().MarkDuplicatePayload()
	}

	buffer.queueNext()

	return true
}

// expand returns the 64-bit sequence whose low 32 bits are seq and which is nearest to next.
// It is exact while every sequence that arrives is within 2^31 of next, which holds because
// the sender keeps at most a window of payloads outstanding.
func (buffer *LinkReceiveBuffer) expand(seq int32) uint64 {
	const cycle = 1 << 32
	candidate := buffer.next&^(cycle-1) | uint64(uint32(seq))
	if buffer.next >= cycle/2 && candidate <= buffer.next-cycle/2 {
		return candidate + cycle
	}
	if candidate > buffer.next+cycle/2 && candidate >= cycle {
		return candidate - cycle
	}
	return candidate
}

func (buffer *LinkReceiveBuffer) queueNext() {
	if key := buffer.tree.LeftKey(); key != nil && key.(uint64) == buffer.next {
		select {
		case buffer.txQueue <- buffer.tree.LeftValue().(*Payload):
			buffer.tree.Remove(key)
			buffer.next++
		default:
		}
	}
}

func (buffer *LinkReceiveBuffer) NextPayload(closeNotify <-chan struct{}, deadlineNotify <-chan struct{}) *Payload {
	select {
	case payload := <-buffer.txQueue:
		return payload
	default:
	}

	buffer.Lock()
	buffer.queueNext()
	buffer.Unlock()

	select {
	case payload := <-buffer.txQueue:
		return payload
	case <-closeNotify:
	case <-deadlineNotify:
	}

	// closed or deadline, check if there's anything pending in the queue
	select {
	case payload := <-buffer.txQueue:
		return payload
	default:
		return nil
	}
}

func (buffer *LinkReceiveBuffer) Inspect() *RecvBufferDetail {
	buffer.Lock()
	defer buffer.Unlock()

	nextPayload := "none"
	if key := buffer.tree.LeftKey(); key != nil {
		nextPayload = fmt.Sprintf("%v", key)
	}

	return &RecvBufferDetail{
		Size:           buffer.Size(),
		PayloadCount:   uint32(buffer.tree.Size()),
		Sequence:       int64(buffer.next) - 1,
		MaxSequence:    int64(buffer.maxSequence),
		NextPayload:    nextPayload,
		AcquiredSafely: true,
	}
}
