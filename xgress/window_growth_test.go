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

	"github.com/stretchr/testify/require"
)

// successAck buffers a payload of dataLen bytes at seq and acks it.
func successAck(buffer *LinkSendBuffer, seq int32, dataLen int) {
	buffer.buffer[seq] = &txPayload{
		x:       buffer.x,
		payload: &Payload{Sequence: seq, Data: make([]byte, dataLen)},
	}
	buffer.receiveAcknowledgement(&Acknowledgement{Sequence: []int32{seq}})
}

func TestWindowGrowsOnOneAckAtFloor(t *testing.T) {
	req := require.New(t)
	opts := DefaultOptions()
	buffer := newTestSendBuffer(opts)
	buffer.windowsSize = opts.TxPortalMinSize

	successAck(buffer, 1, 10000)

	req.Equal(opts.TxPortalMinSize+10000, buffer.windowsSize, "one ack at the floor grows the window by what it acked")
	req.Zero(buffer.successfulAcks)
}

func TestWindowGrowsLinearlyNearFloor(t *testing.T) {
	req := require.New(t)
	opts := DefaultOptions()
	buffer := newTestSendBuffer(opts)
	buffer.windowsSize = opts.TxPortalMinSize

	for i := range int32(5) {
		successAck(buffer, i+1, 10000)
	}

	req.Equal(opts.TxPortalMinSize+5*10000, buffer.windowsSize, "each growth adds only the bytes acked since the last one")
}

func TestWindowGrowthAtCeilingNeedsIncreaseThreshAcks(t *testing.T) {
	req := require.New(t)
	opts := DefaultOptions()
	buffer := newTestSendBuffer(opts)
	buffer.windowsSize = opts.TxPortalMaxSize

	for i := range int32(27) {
		successAck(buffer, i+1, 10000)
	}
	req.Equal(uint32(27), buffer.successfulAcks)

	successAck(buffer, 28, 10000)
	req.Zero(buffer.successfulAcks, "the 28th ack grows the window")
	req.Equal(opts.TxPortalMaxSize, buffer.windowsSize)
}

func TestWindowGrowthMidRange(t *testing.T) {
	req := require.New(t)
	opts := DefaultOptions()
	buffer := newTestSendBuffer(opts)
	buffer.windowsSize = opts.TxPortalMinSize + (opts.TxPortalMaxSize-opts.TxPortalMinSize)/2

	// Halfway up the range the threshold is 1 + 27/2.
	for i := range int32(13) {
		successAck(buffer, i+1, 10000)
	}
	req.Equal(uint32(13), buffer.successfulAcks)

	successAck(buffer, 14, 10000)
	req.Zero(buffer.successfulAcks)
}

func TestWindowGrowthWithNoRange(t *testing.T) {
	req := require.New(t)
	opts := DefaultOptions()
	opts.TxPortalMinSize = 1024 * 1024
	opts.TxPortalMaxSize = 1024 * 1024
	opts.TxPortalStartSize = 1024 * 1024
	buffer := newTestSendBuffer(opts)
	buffer.windowsSize = opts.TxPortalMinSize

	for i := range int32(27) {
		successAck(buffer, i+1, 10000)
	}
	req.Equal(uint32(27), buffer.successfulAcks, "with min equal to max, growth waits for TxPortalIncreaseThresh acks")

	successAck(buffer, 28, 10000)
	req.Zero(buffer.successfulAcks)
}
