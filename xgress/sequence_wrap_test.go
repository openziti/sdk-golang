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
	"math"
	"math/rand/v2"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// TestSequenceWrap checks that a circuit keeps delivering in order as one direction's 32-bit
// sequence turns negative at 2^31 and wraps to zero at 2^32, with payload loss forcing resends
// and out-of-order arrival on both sides of each boundary.
func TestSequenceWrap(t *testing.T) {
	const (
		blocks    = 1000
		blockSize = 1024
		lead      = 100 // payloads sent before the boundary
	)

	for _, boundary := range []uint64{1 << 31, 1 << 32} {
		t.Run(fmt.Sprintf("across %#x", boundary), func(t *testing.T) {
			req := require.New(t)
			options := DefaultOptions()
			options.RandomDrops = true
			options.Drop1InN = 20
			fc := newUnstartedFlowCircuit(10*time.Millisecond, options)
			defer fc.cleanup()

			// Leave both ends where boundary-lead payloads of earlier traffic would have.
			first := boundary - lead
			fc.src.rxSequence = first
			fc.src.payloadBuffer.maxAckedSequence = int32(first - 1)
			fc.dst.linkRxBuffer.next = first
			fc.dst.linkRxBuffer.maxSequence = first - 1
			fc.start()

			fc.transfer(t, blocks, blockSize, func(int) {})

			req.Greater(fc.dst.linkRxBuffer.Inspect().Sequence, int64(boundary), "delivered past the boundary")
		})
	}
}

// TestExpand checks expand on each side of both boundaries, at the edges of the window it is
// exact over, and on a seeded random sample of that window.
func TestExpand(t *testing.T) {
	cases := []struct {
		name string
		next uint64
		seq  int32
		want uint64
	}{
		{"start of circuit", 0, 0, 0},
		{"past the sign flip", 0x7FFFFFFE, -0x7FFFFFFF, 0x80000001},
		{"past the 32-bit wrap", 0xFFFFFFFE, 3, 0x1_00000003},
		{"late duplicate from before the wrap", 0x1_00000002, -1, 0xFFFFFFFF},
		{"a later cycle", 0x5_FFFFFFF0, 2, 0x6_00000002},
		{"furthest ahead", 0x1_00000000, 0x7FFFFFFF, 0x1_7FFFFFFF},
		{"furthest behind", 0x1_00000000, -0x7FFFFFFF, 0x0_80000001},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			buffer := NewLinkReceiveBuffer(1)
			buffer.next = c.next
			require.Equal(t, c.want, buffer.expand(c.seq))
		})
	}

	t.Run("random", func(t *testing.T) {
		rng := rand.New(rand.NewPCG(1, 2))
		buffer := NewLinkReceiveBuffer(1)
		for range 1_000_000 {
			buffer.next = rng.Uint64N(1 << 40)
			want := int64(buffer.next) + rng.Int64N(1<<32-1) - (1<<31 - 1)
			if want < 0 {
				continue
			}
			if got := buffer.expand(int32(uint32(want))); got != uint64(want) {
				t.Fatalf("next %#x: expand(%#x) = %#x, want %#x", buffer.next, uint32(want), got, want)
			}
		}
	})
}

// TestLateDuplicateAcrossWrap checks that a resend of a payload delivered just before the 32-bit
// wrap, arriving after it, is taken as a duplicate and acked rather than buffered.
func TestLateDuplicateAcrossWrap(t *testing.T) {
	req := require.New(t)
	xg := NewXgress("circuit1", "ctrl", "test", nil, Initiator, DefaultOptions(), nil)
	t.Cleanup(func() { close(xg.closeNotify) })
	xg.dataPlane = &circuitAdapter{}
	xg.linkRxBuffer.next = 0x1_00000002

	late := &Payload{CircuitId: "circuit1", Sequence: -1, Data: []byte("late")}
	req.True(xg.linkRxBuffer.ReceiveUnordered(xg, late, math.MaxUint32))
	req.Zero(xg.linkRxBuffer.Inspect().PayloadCount)
	req.Empty(xg.linkRxBuffer.txQueue)
}
