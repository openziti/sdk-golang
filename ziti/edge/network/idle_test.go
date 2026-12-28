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
	"errors"
	"io"
	"testing"
	"time"

	"github.com/openziti/sdk-golang/v2/ziti/edge/e2ee"
	"github.com/stretchr/testify/require"
)

// idleTestCloser closes a conn base the way a conn closes itself and reports that it did.
type idleTestCloser struct {
	base   *edgeConnBase
	closed chan bool
}

func newIdleTestCloser(base *edgeConnBase) *idleTestCloser {
	return &idleTestCloser{base: base, closed: make(chan bool, 1)}
}

func (self *idleTestCloser) close(notifyCtrl bool) {
	self.base.beginClose()
	self.closed <- notifyCtrl
}

// await returns the argument of the close, or an error when no close happens within timeout.
func (self *idleTestCloser) await(timeout time.Duration) (bool, error) {
	select {
	case notifyCtrl := <-self.closed:
		return notifyCtrl, nil
	case <-time.After(timeout):
		return false, errors.New("the conn was not closed")
	}
}

// newPastIdleTimeout returns the idle timeout of a conn whose last read or write was two
// timeouts ago.
func newPastIdleTimeout(timeout time.Duration) *idleTimeout {
	return &idleTimeout{timeout: timeout, start: time.Now().Add(-2 * timeout)}
}

func Test_IdleTimeout(t *testing.T) {
	t.Run("a conn that read and wrote no data for the idle timeout has no time left", func(t *testing.T) {
		idle := newPastIdleTimeout(time.Hour)

		remaining := idle.remaining()

		require.LessOrEqual(t, remaining, time.Duration(0))
	})

	t.Run("a read of data restarts the idle timeout", func(t *testing.T) {
		pair, err := newEstablishedTls13TestPair()
		require.NoError(t, err)
		idle := newPastIdleTimeout(time.Hour)
		pair.host.idle.Store(idle)
		_, err = pair.dialer.writeTo([]byte("to the host"), pair.dialerLink)
		require.NoError(t, err)

		_, err = pair.host.Read(make([]byte, 64))

		require.NoError(t, err)
		require.Greater(t, idle.remaining(), 59*time.Minute)
	})

	t.Run("a write of data restarts the idle timeout", func(t *testing.T) {
		pair, err := newEstablishedTls13TestPair()
		require.NoError(t, err)
		idle := newPastIdleTimeout(time.Hour)
		pair.dialer.idle.Store(idle)

		_, err = pair.dialer.writeTo([]byte("to the host"), pair.dialerLink)

		require.NoError(t, err)
		require.Greater(t, idle.remaining(), 59*time.Minute)
	})

	t.Run("a conn without an idle timeout is not closed", func(t *testing.T) {
		pair, err := newEstablishedTls13TestPair()
		require.NoError(t, err)
		closer := newIdleTestCloser(pair.dialer)

		pair.dialer.startIdleTimeout(0, closer.close)

		require.Nil(t, pair.dialer.idle.Load())
	})

	t.Run("an idle conn is closed and its reads and writes return the idle timeout", func(t *testing.T) {
		pair, err := newEstablishedTls13TestPair()
		require.NoError(t, err)
		closer := newIdleTestCloser(pair.dialer)

		pair.dialer.startIdleTimeout(50*time.Millisecond, closer.close)

		notifyCtrl, err := closer.await(5 * time.Second)
		require.NoError(t, err)
		require.True(t, notifyCtrl)
		_, readErr := pair.dialer.Read(make([]byte, 8))
		require.Equal(t, e2ee.IdleTimeout, e2ee.NameOf(readErr))
		_, writeErr := pair.dialer.writeTo([]byte("too late"), pair.dialerLink)
		require.Equal(t, e2ee.IdleTimeout, e2ee.NameOf(writeErr))
		_, peerErr := pair.host.Read(make([]byte, 8))
		require.ErrorIs(t, peerErr, io.EOF)
	})

	t.Run("a conn the application closed first is not closed again", func(t *testing.T) {
		pair, err := newEstablishedTls13TestPair()
		require.NoError(t, err)
		closer := newIdleTestCloser(pair.dialer)
		pair.dialer.startIdleTimeout(50*time.Millisecond, closer.close)

		pair.dialer.beginClose()

		_, err = closer.await(200 * time.Millisecond)
		require.Error(t, err)
		_, err = pair.dialer.Read(make([]byte, 8))
		require.ErrorIs(t, err, io.EOF)
	})
}
