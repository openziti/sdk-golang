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
	"fmt"
	"sync"
	"sync/atomic"
	"time"

	"github.com/michaelquigley/pfxlog"
	"github.com/openziti/sdk-golang/v2/ziti/edge/e2ee"
)

// idleTimeout tracks when a conn last read or wrote data, to close it after timeout without
// either.
type idleTimeout struct {
	timeout time.Duration
	start   time.Time

	// lastUsed is how long after start the conn last read or wrote data.
	lastUsed atomic.Int64

	lock    sync.Mutex
	timer   *time.Timer
	expired error
}

// used records that the conn read or wrote data.
func (self *idleTimeout) used() {
	self.lastUsed.Store(int64(time.Since(self.start)))
}

// remaining returns how long the conn may still read and write no data. Zero or less means the
// idle timeout has passed.
func (self *idleTimeout) remaining() time.Duration {
	return self.timeout - (time.Since(self.start) - time.Duration(self.lastUsed.Load()))
}

// stop keeps the idle timeout from closing the conn.
func (self *idleTimeout) stop() {
	self.lock.Lock()
	defer self.lock.Unlock()

	if self.timer != nil {
		self.timer.Stop()
	}
}

// expiredErr returns the idle_timeout error once the idle timeout closed the conn, and nil
// before.
func (self *idleTimeout) expiredErr() error {
	self.lock.Lock()
	defer self.lock.Unlock()

	return self.expired
}

// startIdleTimeout closes the conn with closeFunc once it has read and written no data for
// timeout. A timeout of zero or less does nothing.
func (base *edgeConnBase) startIdleTimeout(timeout time.Duration, closeFunc func(bool)) {
	if timeout <= 0 {
		return
	}

	idle := &idleTimeout{timeout: timeout, start: time.Now()}

	idle.lock.Lock()
	defer idle.lock.Unlock()

	idle.timer = time.AfterFunc(timeout, func() {
		base.checkIdleTimeout(idle, closeFunc)
	})
	base.idle.Store(idle)
}

// checkIdleTimeout closes the conn with closeFunc when idle has no time left, and checks again
// later when it has. Reads and writes of the conn then return an error named idle_timeout.
func (base *edgeConnBase) checkIdleTimeout(idle *idleTimeout, closeFunc func(bool)) {
	idle.lock.Lock()

	if base.flags.IsSet(flagClosed) {
		idle.lock.Unlock()
		return
	}

	if remaining := idle.remaining(); remaining > 0 {
		idle.timer.Reset(remaining)
		idle.lock.Unlock()
		return
	}

	idle.expired = e2ee.NewError(e2ee.IdleTimeout, fmt.Errorf("no data read or written for %v", idle.timeout))
	idle.lock.Unlock()

	pfxlog.Logger().
		WithField("circuitId", base.circuitId).
		WithField("marker", base.marker).
		WithField("idleTimeout", idle.timeout).
		Info("closing idle E2EE conn")

	base.closeTls13()
	closeFunc(true)
}

// idleTimeoutErr returns the idle_timeout error once the idle timeout closed the conn, and nil
// before and for a conn without an idle timeout.
func (base *edgeConnBase) idleTimeoutErr() error {
	if idle := base.idle.Load(); idle != nil {
		return idle.expiredErr()
	}
	return nil
}

// connUsed records a read or a write of data for the idle timeout of the conn.
func (base *edgeConnBase) connUsed() {
	if idle := base.idle.Load(); idle != nil {
		idle.used()
	}
}
