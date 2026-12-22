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
	"net"
	"os"
	"testing"
	"time"

	"github.com/openziti/sdk-golang/v2/ziti/edge"
	"github.com/stretchr/testify/require"
)

// netConnTest is a conn under test with the router side of it: a way to deliver data to the conn, a way
// to close its circuit, and the channel it sends on.
type netConnTest struct {
	conn interface {
		net.Conn
		IsClosed() bool
	}
	ch          *unackedTestChannel
	deliver     func(data []byte)
	routerClose func()
	// holdWrites makes the conn's writes wait to send: a legacy conn's channel stalls, and an
	// xgress conn's send window fills by itself, since nothing it sends is acknowledged.
	holdWrites func()
}

// writeUntilErr writes to the conn until a Write fails, and returns that error.
func (c *netConnTest) writeUntilErr() error {
	data := make([]byte, 1024*1024)
	for {
		if _, err := c.conn.Write(data); err != nil {
			return err
		}
	}
}

// netConnTypes builds each kind of conn under test; every test runs against both.
var netConnTypes = []struct {
	name string
	new  func(t *testing.T) *netConnTest
}{
	{"legacy", newLegacyNetConnTest},
	{"xgress", newXgressNetConnTest},
}

func newLegacyNetConnTest(t *testing.T) *netConnTest {
	t.Helper()
	ch := newUnackedTestChannel()
	sdkCh := edge.NewSingleSdkChannel(ch)
	conn := newLegacyTestConn(t, edge.NewChannelConnMapMux[any](nil), sdkCh, 1)
	return &netConnTest{
		conn: conn,
		ch:   ch,
		deliver: func(data []byte) {
			conn.AcceptMessage(edge.NewDataMsg(conn.Id(), data), sdkCh)
		},
		routerClose: func() {
			conn.AcceptMessage(edge.NewStateClosedMsg(conn.Id(), "test"), sdkCh)
		},
		holdWrites: ch.stall,
	}
}

func newXgressNetConnTest(t *testing.T) *netConnTest {
	t.Helper()
	ch := newUnackedTestChannel()
	conn, _, sdkCh := newXgressCloseTestConnOn(t, ch)
	var seq int32
	return &netConnTest{
		conn: conn,
		ch:   ch,
		deliver: func(data []byte) {
			conn.AcceptMessage(xgPayloadMsg(seq, 0, data), sdkCh)
			seq++
		},
		routerClose: func() {
			conn.AcceptMessage(edge.NewStateClosedMsg(conn.Id(), "test"), sdkCh)
		},
		holdWrites: func() {},
	}
}

// startWaiting runs op on its own goroutine and returns its error on the channel, after giving it time
// to start waiting. Whether it has started or not, the test's outcome must be the same.
func startWaiting(op func() error) <-chan error {
	errC := make(chan error, 1)
	go func() { errC <- op() }()
	time.Sleep(50 * time.Millisecond)
	return errC
}

func requireErrWithin(t *testing.T, errC <-chan error, d time.Duration, what string) error {
	t.Helper()
	select {
	case err := <-errC:
		return err
	case <-time.After(d):
		require.FailNow(t, what+" did not return", "within %v", d)
		return nil
	}
}

// After the application closes a conn, Read fails with net.ErrClosed and returns no data, though
// the conn still holds the rest of a chunk an earlier Read took part of, and a chunk not read at all.
func Test_Conn_ReadAfterCloseFailsWithErrClosed(t *testing.T) {
	for _, ct := range netConnTypes {
		t.Run(ct.name, func(t *testing.T) {
			c := ct.new(t)
			req := require.New(t)
			c.deliver([]byte("hello"))
			c.deliver([]byte("world"))
			req.NoError(c.conn.SetReadDeadline(time.Now().Add(5 * time.Second)))
			buf := make([]byte, 1)
			n, err := c.conn.Read(buf)
			req.NoError(err)
			req.Equal("h", string(buf[:n]))

			req.NoError(c.conn.Close())
			n, err = c.conn.Read(make([]byte, 16))
			req.Equal(0, n)
			req.ErrorIs(err, net.ErrClosed)
		})
	}
}

// A Read waiting for data when the application closes the conn fails with net.ErrClosed.
func Test_Conn_CloseWakesWaitingRead(t *testing.T) {
	for _, ct := range netConnTypes {
		t.Run(ct.name, func(t *testing.T) {
			c := ct.new(t)
			readErr := startWaiting(func() error {
				_, err := c.conn.Read(make([]byte, 16))
				return err
			})
			require.NoError(t, c.conn.Close())
			require.ErrorIs(t, requireErrWithin(t, readErr, 2*time.Second, "the waiting Read"), net.ErrClosed)
		})
	}
}

// After the application closes a conn, Write fails with net.ErrClosed.
func Test_Conn_WriteAfterCloseFailsWithErrClosed(t *testing.T) {
	for _, ct := range netConnTypes {
		t.Run(ct.name, func(t *testing.T) {
			c := ct.new(t)
			require.NoError(t, c.conn.Close())
			n, err := c.conn.Write([]byte("hello"))
			require.Equal(t, 0, n)
			require.ErrorIs(t, err, net.ErrClosed)
		})
	}
}

// A Write waiting to send when the application closes the conn fails with net.ErrClosed.
func Test_Conn_CloseWakesWaitingWrite(t *testing.T) {
	for _, ct := range netConnTypes {
		t.Run(ct.name, func(t *testing.T) {
			c := ct.new(t)
			c.holdWrites()
			writeErr := startWaiting(c.writeUntilErr)
			closeErr := make(chan error, 1)
			go func() { closeErr <- c.conn.Close() }()

			require.ErrorIs(t, requireErrWithin(t, writeErr, 2*time.Second, "the waiting Write"), net.ErrClosed)

			// Close itself may wait to send what it owes the router; let it finish.
			c.ch.resume()
			c.routerClose()
			require.NoError(t, requireErrWithin(t, closeErr, 5*time.Second, "Close"))
		})
	}
}

// When the router closes the circuit, the reader gets everything the conn holds, then io.EOF, and
// a later Write fails, but not with net.ErrClosed, which reports the application's own close.
func Test_Conn_RouterCloseHandsOverDataThenEOF(t *testing.T) {
	for _, ct := range netConnTypes {
		t.Run(ct.name, func(t *testing.T) {
			c := ct.new(t)
			req := require.New(t)
			c.deliver([]byte("hello"))
			c.deliver([]byte(" world"))
			req.NoError(c.conn.SetReadDeadline(time.Now().Add(5 * time.Second)))
			buf := make([]byte, 1)
			n, err := c.conn.Read(buf)
			req.NoError(err)
			req.Equal("h", string(buf[:n]))

			c.routerClose()
			read, err := io.ReadAll(c.conn)
			req.NoError(err)
			req.Equal("ello world", string(read))

			req.Eventually(c.conn.IsClosed, 5*time.Second, time.Millisecond, "the conn didn't report closed")
			_, err = c.conn.Write([]byte("hello"))
			req.Error(err)
			req.NotErrorIs(err, net.ErrClosed)
		})
	}
}

// A Read whose deadline passes fails with an error that wraps os.ErrDeadlineExceeded and reports a
// timeout.
func Test_Conn_ReadDeadlineErrorIsDeadlineExceeded(t *testing.T) {
	for _, ct := range netConnTypes {
		t.Run(ct.name, func(t *testing.T) {
			c := ct.new(t)
			req := require.New(t)
			req.NoError(c.conn.SetReadDeadline(time.Now().Add(20 * time.Millisecond)))
			_, err := c.conn.Read(make([]byte, 16))
			req.ErrorIs(err, os.ErrDeadlineExceeded)
			var netErr net.Error
			req.True(errors.As(err, &netErr) && netErr.Timeout())
		})
	}
}

// A Write whose deadline passes while it waits to send fails with an error that wraps
// os.ErrDeadlineExceeded and reports a timeout.
func Test_Conn_WriteDeadlineErrorIsDeadlineExceeded(t *testing.T) {
	for _, ct := range netConnTypes {
		t.Run(ct.name, func(t *testing.T) {
			c := ct.new(t)
			req := require.New(t)
			c.holdWrites()
			req.NoError(c.conn.SetWriteDeadline(time.Now().Add(50 * time.Millisecond)))
			writeErr := startWaiting(c.writeUntilErr)
			err := requireErrWithin(t, writeErr, 2*time.Second, "the Write")
			req.ErrorIs(err, os.ErrDeadlineExceeded)
			var netErr net.Error
			req.True(errors.As(err, &netErr) && netErr.Timeout())
		})
	}
}
