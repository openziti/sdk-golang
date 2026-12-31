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
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// newTestSendBuffer returns the send buffer of an xgress that is never started, so a test can
// drive receiveAcknowledgement directly.
func newTestSendBuffer(opts *Options) *LinkSendBuffer {
	conn := &testConn{
		ch:          make(chan uint64, 1),
		closeNotify: make(chan struct{}),
	}
	x := NewXgress("test-circuit", "ctrl", "test", conn, Initiator, opts, nil)
	x.dataPlane = noopReceiveHandler{
		payloadIngester: NewPayloadIngester(make(chan struct{})),
	}
	return x.payloadBuffer
}

// dupAck delivers count acks for seq, which the buffer doesn't hold, so each is a duplicate.
func dupAck(buffer *LinkSendBuffer, seq int32, count int) {
	for range count {
		buffer.receiveAcknowledgement(&Acknowledgement{Sequence: []int32{seq}})
	}
}

// deliverRttSample delivers an ack with no sequences whose RTT stamp is sampleMs old.
func deliverRttSample(buffer *LinkSendBuffer, sampleMs uint16) {
	nowMs := uint16(time.Now().UnixMilli())
	buffer.receiveAcknowledgement(&Acknowledgement{RTT: nowMs - sampleMs})
}

func TestRetxMaxScaleCap(t *testing.T) {
	req := require.New(t)
	opts := DefaultOptions()
	opts.TxPortalDupAckThresh = 1
	opts.RetxMaxScale = 2.5
	buffer := newTestSendBuffer(opts)

	dupAck(buffer, 999, 50)

	req.Equal(opts.RetxMaxScale, buffer.retxScale, "retxScale settles at RetxMaxScale")
}

func TestRetxMaxScaleDisabled(t *testing.T) {
	req := require.New(t)
	opts := DefaultOptions()
	opts.TxPortalDupAckThresh = 1
	opts.RetxMaxScale = 0
	buffer := newTestSendBuffer(opts)

	dupAck(buffer, 999, 50)

	// Each duplicate ack adds 0.2.
	req.InDelta(opts.RetxScale+10.0, buffer.retxScale, 0.001, "RetxMaxScale 0 leaves retxScale uncapped")
}

func TestRetxMaxScaleDefault(t *testing.T) {
	req := require.New(t)
	opts := DefaultOptions()
	req.Greater(opts.RetxMaxScale, opts.RetxScale)
	req.LessOrEqual(opts.RetxMaxScale, 5.0)
}

// TestVarianceFirstSample checks RFC 6298's initialization: SRTT is the first sample R and
// RTTVAR is R/2.
func TestVarianceFirstSample(t *testing.T) {
	req := require.New(t)
	opts := DefaultOptions()
	opts.RttVarScale = 4
	opts.RetxAddMs = 0
	opts.RetxMaxMs = 0
	buffer := newTestSendBuffer(opts)

	deliverRttSample(buffer, 50)

	req.Equal(uint16(50), buffer.lastRtt)
	req.Equal(uint16(25), buffer.lastRttVar)
	// 4*25 is above the floor of 1.0*50, so the margin is K*RTTVAR.
	req.Equal(uint32(50+4*25), buffer.retxThreshold)
}

func TestVarianceShrinksOnStableLink(t *testing.T) {
	req := require.New(t)
	opts := DefaultOptions()
	opts.RttVarScale = 4
	opts.RttVarFloorFraction = 0.5
	opts.RetxAddMs = 0
	opts.RetxMaxMs = 0
	buffer := newTestSendBuffer(opts)

	deliverRttSample(buffer, 50)
	initial := buffer.lastRttVar
	for range 20 {
		deliverRttSample(buffer, 50)
	}

	req.Less(buffer.lastRttVar, initial)
	req.Less(buffer.lastRttVar, uint16(2), "RTTVAR approaches zero on a steady link")
	req.Equal(uint32(75), buffer.retxThreshold, "the floor holds the threshold at SRTT*(1+RttVarFloorFraction)")
}

func TestVarianceGrowsOnSpike(t *testing.T) {
	req := require.New(t)
	opts := DefaultOptions()
	opts.RttVarScale = 4
	opts.RetxAddMs = 0
	opts.RetxMaxMs = 0
	opts.MaxRttScale = 0
	buffer := newTestSendBuffer(opts)

	deliverRttSample(buffer, 50)
	for range 20 {
		deliverRttSample(buffer, 50)
	}
	stableVar := buffer.lastRttVar
	stableThreshold := buffer.retxThreshold

	deliverRttSample(buffer, 200)

	req.Greater(buffer.lastRttVar, stableVar)
	req.Greater(buffer.retxThreshold, stableThreshold)
}

func TestVarianceDisabledUsesRetxScale(t *testing.T) {
	req := require.New(t)
	opts := DefaultOptions()
	opts.RttVarScale = 0
	opts.RetxAddMs = 0
	opts.RetxMaxMs = 0
	buffer := newTestSendBuffer(opts)

	deliverRttSample(buffer, 50)

	req.Equal(uint32(75), buffer.retxThreshold, "RttVarScale 0 gives SRTT*RetxScale")
}

func TestVarianceDefaults(t *testing.T) {
	req := require.New(t)
	opts := DefaultOptions()
	req.Equal(uint16(4), opts.RttVarScale, "K matches RFC 6298")
	req.Equal(1.0, opts.RttVarFloorFraction)
}

func TestFloorEngagesWhenVarianceIsSmall(t *testing.T) {
	req := require.New(t)
	opts := DefaultOptions()
	opts.RttVarScale = 4
	opts.RttVarFloorFraction = 0.5
	opts.RetxAddMs = 0
	opts.RetxMaxMs = 0
	buffer := newTestSendBuffer(opts)
	buffer.lastRtt = 100
	buffer.lastRttVar = 0

	deliverRttSample(buffer, 100)

	// The floor is 0.5*100.
	req.Equal(uint32(150), buffer.retxThreshold)
}

func TestFloorDoesNotEngageWhenVarianceIsLarge(t *testing.T) {
	req := require.New(t)
	opts := DefaultOptions()
	opts.RttVarScale = 4
	opts.RttVarFloorFraction = 0.5
	opts.RetxAddMs = 0
	opts.RetxMaxMs = 0
	opts.MaxRttScale = 0
	buffer := newTestSendBuffer(opts)
	buffer.lastRtt = 100
	buffer.lastRttVar = 80

	deliverRttSample(buffer, 100)

	// A zero deviation takes RTTVAR to (3*80+0)/4; 4*60 is above the floor of 0.5*100.
	req.Equal(uint16(60), buffer.lastRttVar)
	req.Equal(uint32(340), buffer.retxThreshold)
}

func TestFloorAdaptBoostsOnDupAcks(t *testing.T) {
	req := require.New(t)
	opts := DefaultOptions()
	opts.TxPortalDupAckThresh = 1
	opts.RttVarFloorBoostStep = 0.1
	opts.RttVarFloorBoostMax = 1.0
	buffer := newTestSendBuffer(opts)
	req.Equal(0.0, buffer.floorAdapt)

	dupAck(buffer, 999, 5)

	req.InDelta(0.5, buffer.floorAdapt, 0.0001, "each duplicate-ack threshold adds RttVarFloorBoostStep")
}

func TestFloorAdaptCapsAtMax(t *testing.T) {
	req := require.New(t)
	opts := DefaultOptions()
	opts.TxPortalDupAckThresh = 1
	opts.RttVarFloorBoostStep = 0.1
	opts.RttVarFloorBoostMax = 1.0
	buffer := newTestSendBuffer(opts)

	dupAck(buffer, 999, 50)

	req.Equal(opts.RttVarFloorBoostMax, buffer.floorAdapt)
}

func TestFloorAdaptDecaysOnSuccessfulAcks(t *testing.T) {
	req := require.New(t)
	opts := DefaultOptions()
	opts.TxPortalIncreaseThresh = 1
	opts.RttVarFloorAckDecay = 0.01
	buffer := newTestSendBuffer(opts)
	buffer.floorAdapt = 0.5

	for seq := int32(0); seq < 10; seq++ {
		buffer.buffer[seq] = &txPayload{
			payload: &Payload{Sequence: seq, Data: make([]byte, 10)},
			x:       buffer.x,
		}
		buffer.linkSendBufferSize += 10
		buffer.receiveAcknowledgement(&Acknowledgement{Sequence: []int32{seq}})
	}

	req.InDelta(0.4, buffer.floorAdapt, 0.0001, "each window growth takes off RttVarFloorAckDecay")
}

func TestFloorAdaptTimeDecays(t *testing.T) {
	req := require.New(t)
	opts := DefaultOptions()
	opts.RttVarFloorTimeDecayPerSec = 0.01
	buffer := newTestSendBuffer(opts)
	buffer.floorAdapt = 0.5
	buffer.lastFloorDecayMs = time.Now().UnixMilli() - 10_000

	buffer.decayFloorAdapt()

	req.InDelta(0.4, buffer.floorAdapt, 0.005, "10s at 0.01/s takes off 0.1")
}

func TestFloorAdaptTimeDecayStopsAtZero(t *testing.T) {
	req := require.New(t)
	opts := DefaultOptions()
	opts.RttVarFloorTimeDecayPerSec = 0.01
	buffer := newTestSendBuffer(opts)
	buffer.floorAdapt = 0.05
	buffer.lastFloorDecayMs = time.Now().UnixMilli() - 3_600_000

	buffer.decayFloorAdapt()

	req.Equal(0.0, buffer.floorAdapt)
}

func TestFloorAdaptWidensThreshold(t *testing.T) {
	req := require.New(t)
	opts := DefaultOptions()
	opts.RttVarScale = 4
	opts.RttVarFloorFraction = 0.5
	opts.RetxAddMs = 0
	opts.RetxMaxMs = 0
	buffer := newTestSendBuffer(opts)
	buffer.lastRtt = 100
	buffer.lastRttVar = 0

	deliverRttSample(buffer, 100)
	req.Equal(uint32(150), buffer.retxThreshold)

	// The floor becomes (0.5+0.5)*100.
	buffer.floorAdapt = 0.5
	deliverRttSample(buffer, 100)
	req.Equal(uint32(200), buffer.retxThreshold)
}

func TestFloorBoostDisabled(t *testing.T) {
	req := require.New(t)
	opts := DefaultOptions()
	opts.TxPortalDupAckThresh = 1
	opts.RttVarFloorBoostStep = 0
	buffer := newTestSendBuffer(opts)

	dupAck(buffer, 999, 50)

	req.Equal(0.0, buffer.floorAdapt)
}

func TestFloorDisabledGivesPureRfc6298(t *testing.T) {
	req := require.New(t)
	opts := DefaultOptions()
	opts.RttVarScale = 4
	opts.RttVarFloorFraction = 0
	opts.RetxAddMs = 0
	opts.RetxMaxMs = 0
	buffer := newTestSendBuffer(opts)

	deliverRttSample(buffer, 50)
	for range 30 {
		deliverRttSample(buffer, 50)
	}

	req.LessOrEqual(buffer.retxThreshold, uint32(53), "with no floor the threshold settles near SRTT")
}

// TestLoadOptionsRetxThresholdKeys checks that each retransmit-threshold key sets its own field,
// that an integer is accepted for a float, and that a malformed value fails the load.
func TestLoadOptionsRetxThresholdKeys(t *testing.T) {
	load := func(t *testing.T, values map[interface{}]interface{}) (*Options, error) {
		t.Helper()
		return LoadOptions(OptionsData{"options": values})
	}

	t.Run("each key sets its field", func(t *testing.T) {
		req := require.New(t)
		options, err := load(t, map[interface{}]interface{}{
			"retxMaxScale":               3.5,
			"rttVarScale":                3,
			"rttVarFloorFraction":        0.25,
			"rttVarFloorBoostStep":       0.2,
			"rttVarFloorBoostMax":        2,
			"rttVarFloorAckDecay":        0.03,
			"rttVarFloorTimeDecayPerSec": 0.04,
		})
		req.NoError(err)
		req.Equal(3.5, options.RetxMaxScale)
		req.Equal(uint16(3), options.RttVarScale)
		req.Equal(0.25, options.RttVarFloorFraction)
		req.Equal(0.2, options.RttVarFloorBoostStep)
		req.Equal(2.0, options.RttVarFloorBoostMax)
		req.Equal(0.03, options.RttVarFloorAckDecay)
		req.Equal(0.04, options.RttVarFloorTimeDecayPerSec)
	})

	for _, c := range []struct {
		name   string
		values map[interface{}]interface{}
	}{
		{"float given a string", map[interface{}]interface{}{"rttVarFloorFraction": "0.5"}},
		{"negative float", map[interface{}]interface{}{"rttVarFloorAckDecay": -0.1}},
		{"uint16 given a float", map[interface{}]interface{}{"rttVarScale": 4.5}},
		{"uint16 out of range", map[interface{}]interface{}{"rttVarScale": 70000}},
		{"retxMaxScale below retxScale", map[interface{}]interface{}{"retxScale": 2.0, "retxMaxScale": 1.5}},
	} {
		t.Run(c.name, func(t *testing.T) {
			_, err := load(t, c.values)
			require.Error(t, err)
		})
	}
}
