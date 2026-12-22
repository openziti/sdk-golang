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
	"errors"
	"os"
	"sync/atomic"
	"time"
)

// ReadTimeout is returned by ReadAdapter.ReadPayload when the read deadline expires
// before a payload is available. It wraps os.ErrDeadlineExceeded.
type ReadTimeout struct{}

func (ReadTimeout) Error() string   { return "read deadline exceeded" }
func (ReadTimeout) Timeout() bool   { return true }
func (ReadTimeout) Temporary() bool { return true }
func (ReadTimeout) Unwrap() error   { return os.ErrDeadlineExceeded }

// NewReadAdapter creates a ReadAdapter for pull-based payload reading from an Xgress.
func NewReadAdapter(x *Xgress) *ReadAdapter {
	result := &ReadAdapter{
		x: x,
	}
	result.init()
	return result
}

// ReadAdapter provides pull-based reading of payloads from the xgress tx path.
// Instead of the tx() goroutine pushing payloads to the peer via WritePayload,
// consumers pull payloads on demand via ReadPayload.
type ReadAdapter struct {
	deadlineControl
	x         *Xgress
	cleanedUp atomic.Bool
}

// SetReadDeadline sets the deadline for ReadPayload calls.
func (self *ReadAdapter) SetReadDeadline(t time.Time) error {
	return self.SetDeadline(t)
}

// cleanup runs the tx-side teardown once, when the fabric-to-app half is finished.
func (self *ReadAdapter) cleanup() {
	if self.cleanedUp.CompareAndSwap(false, true) {
		self.x.txCleanup()
	}
}

// ReadPayload reads the next complete payload from the xgress receive buffer.
// Returns io.EOF when the circuit ends or the xgress closes.
// Returns *ReadTimeout when the deadline fires before a payload is available.
func (self *ReadAdapter) ReadPayload() ([]byte, map[uint8][]byte, error) {
	data, headers, err := self.x.nextTxPayload(self.Done())
	if err != nil {
		// A deadline is recoverable and the caller may read again, so it must not run
		// the tx-side teardown. Doing so tells the peer this half is finished, which
		// closes the peer's send buffer for good and wedges the circuit.
		var readTimeout *ReadTimeout
		if !errors.As(err, &readTimeout) {
			self.cleanup()
		}
		return nil, nil, err
	}
	return data, headers, nil
}
