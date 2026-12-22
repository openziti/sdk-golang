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
	"sync"

	"github.com/michaelquigley/pfxlog"
	"github.com/openziti/sdk-golang/v2/xgress"
)

// ackBufferSizer sets an ack's receive buffer size to the current one. *xgress.Xgress implements it.
type ackBufferSizer interface {
	RefreshAckBufferSize(ack *xgress.Acknowledgement)
}

// ackSender sends one conn's acks from a goroutine of its own, so the goroutine that takes in the
// conn's payloads never waits on the router channel. Acks queued while a send waits go out merged
// in the next send. Each ack carries the receive buffer size at the time it is sent, read from sizer.
type ackSender struct {
	sender  RouterSender
	sizer   ackBufferSizer
	lock    sync.Mutex
	pending *xgress.Acknowledgement
	sending bool
}

func newAckSender(sender RouterSender, sizer ackBufferSizer) *ackSender {
	return &ackSender{sender: sender, sizer: sizer}
}

// queue adds ack to those waiting to be sent, and starts a goroutine to send them if none is
// running. It never blocks on the channel. It takes ownership of ack, which may be merged into an
// earlier one: the merged ack carries every sequence and the earliest nonzero RTT stamp, so the
// sender's RTT sample includes the time the longest-waiting acked payload spent waiting for its ack.
// An ack's receive buffer size is read when it is sent, not taken from what was queued.
func (self *ackSender) queue(ack *xgress.Acknowledgement) {
	self.lock.Lock()
	defer self.lock.Unlock()

	if self.pending == nil {
		self.pending = ack
	} else {
		self.pending.Sequence = append(self.pending.Sequence, ack.Sequence...)
		// RTT stamps are milliseconds that wrap at 16 bits, so earlier means behind by under half the range.
		if ack.RTT != 0 && (self.pending.RTT == 0 || int16(ack.RTT-self.pending.RTT) < 0) {
			self.pending.RTT = ack.RTT
		}
	}

	if !self.sending {
		self.sending = true
		go self.sendPending()
	}
}

// sendPending sends whatever is queued until nothing is.
func (self *ackSender) sendPending() {
	for {
		self.lock.Lock()
		ack := self.pending
		self.pending = nil
		if ack == nil {
			self.sending = false
			self.lock.Unlock()
			return
		}
		self.lock.Unlock()

		self.sizer.RefreshAckBufferSize(ack)
		if err := self.sender.SendAcknowledgement(ack.Marshall()); err != nil {
			pfxlog.Logger().WithError(err).WithField("circuitId", ack.CircuitId).Error("failed to send acknowledgement")
		}
	}
}
