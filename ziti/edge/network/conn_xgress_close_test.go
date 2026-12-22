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
	"bytes"
	"io"
	"sync/atomic"
	"testing"
	"time"

	"github.com/openziti/channel/v5"
	"github.com/openziti/metrics"
	"github.com/openziti/sdk-golang/v2/xgress"
	"github.com/openziti/sdk-golang/v2/ziti/edge"
	"github.com/stretchr/testify/require"
)

// unackedTestChannel accepts everything sent on it and never replies, so nothing an xgress sends
// through it is acknowledged.
type unackedTestChannel struct {
	NoopTestChannel
	closeNotify chan struct{}
	stalled     atomic.Bool
}

func newUnackedTestChannel() *unackedTestChannel {
	return &unackedTestChannel{closeNotify: make(chan struct{})}
}

// stall makes every later send wait for queue space that never comes, as on a channel whose peer has
// stopped reading. Nothing sent from then on is written.
func (ch *unackedTestChannel) stall() {
	ch.stalled.Store(true)
}

// Send reports s written, as a channel does once the bytes reach the wire. Once the channel is
// stalled, it waits as on a full queue until s's context ends, and returns that context's error.
func (ch *unackedTestChannel) Send(s channel.Sendable) error {
	if ch.stalled.Load() {
		<-s.Context().Done()
		return s.Context().Err()
	}
	if listener := s.SendListener(); listener != nil {
		listener.NotifyQueued()
		listener.NotifyBeforeWrite()
		listener.NotifyAfterWrite()
	}
	return nil
}

func (ch *unackedTestChannel) TrySend(s channel.Sendable) (bool, error) {
	return true, ch.Send(s)
}

func (ch *unackedTestChannel) Id() string {
	return "test-router"
}

func (ch *unackedTestChannel) LogicalName() string {
	return "test-router"
}

func (ch *unackedTestChannel) ConnectionId() string {
	return "test-connection"
}

func (ch *unackedTestChannel) CloseNotify() <-chan struct{} {
	return ch.closeNotify
}

func (ch *unackedTestChannel) IsClosed() bool {
	return false
}

type testXgressEnv struct {
	metrics xgress.Metrics
}

func (env *testXgressEnv) GetPayloadIngester() *xgress.PayloadIngester {
	return nil
}

func (env *testXgressEnv) GetMetrics() xgress.Metrics {
	return env.metrics
}

// newXgressCloseTestConn builds an xgress conn wired to a mux and an unacknowledging test channel the
// way the dial path does, registers it and starts its xgress.
func newXgressCloseTestConn(t *testing.T) (*edgeConnXgress, edge.ConnMux[any], edge.SdkChannel) {
	t.Helper()
	return newXgressCloseTestConnOn(t, newUnackedTestChannel())
}

// newXgressCloseTestConnOn builds a conn as newXgressCloseTestConn does, on ch.
func newXgressCloseTestConnOn(t *testing.T, ch *unackedTestChannel) (*edgeConnXgress, edge.ConnMux[any], edge.SdkChannel) {
	t.Helper()

	envF := func() xgress.Env {
		return &testXgressEnv{metrics: xgress.NewMetrics(metrics.NewRegistry("test", nil))}
	}

	mux := edge.NewChannelConnMapMux[any](nil)
	testChannel := edge.NewSingleSdkChannel(ch)
	conn := &edgeConnXgress{
		edgeConnBase: edgeConnBase{
			serviceName: "test",
			closeNotify: make(chan struct{}),
			circuitId:   "test-circuit",
		},
		connId: mux.GetNextId(),
	}
	conn.initChunkReader()

	reply := edge.NewStateConnectedMsg(conn.connId)
	reply.PutStringHeader(edge.XgressCtrlIdHeader, "test-ctrl")
	reply.PutStringHeader(edge.XgressAddressHeader, "test-address")

	require.NoError(t, conn.setupXgressFlowControl(reply, xgress.Initiator, envF, testChannel, mux))
	require.NoError(t, mux.Add(conn))
	conn.start()
	return conn, mux, testChannel
}

// A conn closed locally keeps its xgress, and its mux entry, while unacknowledged payloads drain.
// A StateClosed then means routing has gone and nothing can drain, so the xgress tears down and the
// conn leaves the mux instead of retransmitting forever.
func Test_XgressConn_StateClosedAfterLocalCloseTearsDown(t *testing.T) {
	req := require.New(t)
	conn, mux, ch := newXgressCloseTestConn(t)

	_, err := conn.Write([]byte("never acknowledged"))
	req.NoError(err)
	req.NoError(conn.Close())

	req.Never(func() bool {
		_, found := mux.GetSinks()[conn.Id()]
		return !found
	}, 250*time.Millisecond, 10*time.Millisecond, "the conn left the mux with payloads still unacknowledged")

	conn.AcceptMessage(edge.NewStateClosedMsg(conn.Id(), "test"), ch)

	req.Eventually(func() bool {
		_, found := mux.GetSinks()[conn.Id()]
		return !found
	}, 5*time.Second, 10*time.Millisecond, "the conn stayed in the mux after the router closed its circuit")
	req.True(conn.xg.IsClosed())
}

// xgPayloadMsg returns data as the router delivers it to an xgress conn: a payload from the
// terminator with sequence seq, in an XgPayload message.
func xgPayloadMsg(seq int32, flags uint32, data []byte) *channel.Message {
	payload := &xgress.Payload{
		CircuitId: "test-circuit",
		Flags:     xgress.SetOriginatorFlag(flags, xgress.Terminator),
		Sequence:  seq,
		Data:      data,
	}
	msg := payload.Marshall()
	msg.ContentType = edge.ContentTypeXgPayload
	return msg
}

// Payloads the router delivers ahead of its StateClosed reach the reader before the end of the
// stream, however closely the StateClosed follows them.
func Test_XgressConn_PayloadsAheadOfStateClosedReachReader(t *testing.T) {
	for i := range 100 {
		conn, _, ch := newXgressCloseTestConn(t)
		var expected []byte
		for seq := range 5 {
			data := bytes.Repeat([]byte{byte('a' + seq)}, 100)
			expected = append(expected, data...)
			conn.AcceptMessage(xgPayloadMsg(int32(seq), 0, data), ch)
		}
		conn.AcceptMessage(edge.NewStateClosedMsg(conn.Id(), "test"), ch)

		require.NoError(t, conn.SetReadDeadline(time.Now().Add(5*time.Second)))
		read, err := io.ReadAll(conn)
		require.NoError(t, err)
		require.Equal(t, string(expected), string(read), "iteration %d: data lost", i)
	}
}

// Once the router's StateClosed has torn the conn down, it reports closed, and its reader still gets
// every byte the xgress took in before EOF.
func Test_XgressConn_ReaderTakesHeldDataAfterRouterTeardown(t *testing.T) {
	req := require.New(t)
	conn, mux, ch := newXgressCloseTestConn(t)
	conn.AcceptMessage(xgPayloadMsg(0, 0, []byte("hello")), ch)
	conn.AcceptMessage(xgPayloadMsg(1, 0, []byte(" world")), ch)
	conn.AcceptMessage(edge.NewStateClosedMsg(conn.Id(), "test"), ch)

	req.Eventually(conn.IsClosed, 5*time.Second, time.Millisecond, "the conn didn't report closed")
	req.Eventually(func() bool {
		_, found := mux.GetSinks()[conn.Id()]
		return !found
	}, 5*time.Second, time.Millisecond, "the conn stayed in the mux after the xgress closed")

	req.NoError(conn.SetReadDeadline(time.Now().Add(5 * time.Second)))
	read, err := io.ReadAll(conn)
	req.NoError(err)
	req.Equal("hello world", string(read))
}

// Once the application closes the conn, reads end at once, whatever the conn still holds: the rest
// of a chunk an earlier Read took part of, and a chunk not read at all.
func Test_XgressConn_ReadAfterApplicationCloseReturnsEOF(t *testing.T) {
	req := require.New(t)
	conn, _, ch := newXgressCloseTestConn(t)
	conn.AcceptMessage(xgPayloadMsg(0, 0, []byte("hello")), ch)
	conn.AcceptMessage(xgPayloadMsg(1, 0, []byte("world")), ch)
	req.NoError(conn.SetReadDeadline(time.Now().Add(5 * time.Second)))
	buf := make([]byte, 1)
	n, err := conn.Read(buf)
	req.NoError(err)
	req.Equal("h", string(buf[:n]))

	req.NoError(conn.Close())
	n, err = conn.Read(make([]byte, 16))
	req.Equal(0, n)
	req.ErrorIs(err, io.EOF)
}

// Taking in payloads never waits on the router channel, whose receive goroutine delivers them, even
// once the channel has stalled and their acks can't be sent.
func Test_XgressConn_PayloadReceiptDoesNotWaitOnChannel(t *testing.T) {
	ch := newUnackedTestChannel()
	conn, _, sdkCh := newXgressCloseTestConnOn(t, ch)
	ch.stall()

	requireReturnsWithin(t, 2*time.Second, "AcceptMessage for each payload", func() {
		for seq := range 100 {
			conn.AcceptMessage(xgPayloadMsg(int32(seq), 0, []byte("x")), sdkCh)
		}
	})
}
