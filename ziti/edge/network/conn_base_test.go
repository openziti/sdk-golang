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
	"testing"

	"github.com/openziti/sdk-golang/v2/secretstream"
	"github.com/stretchr/testify/require"
)

func Test_EdgeConnBase_GetMaxChunkSize(t *testing.T) {
	t.Run("a conn without encryption sends a chunk of the maximum size as one 16384 byte message", func(t *testing.T) {
		link, peerLink := newE2EETestLinks()
		base := link.newBase()

		size := base.GetMaxChunkSize()
		_, err := base.writeTo(make([]byte, size), link)

		require.NoError(t, err)
		require.Equal(t, 16384, size)
		require.Len(t, peerLink.rx, 1)
		require.Len(t, <-peerLink.rx, 16384)
	})

	t.Run("a conn with a Secretstream sends a chunk of the maximum size as one 16384 byte message", func(t *testing.T) {
		link, peerLink := newE2EETestLinks()
		base := link.newBase()
		sender, _, err := secretstream.NewEncryptor(make([]byte, secretstream.StreamKeyBytes))
		require.NoError(t, err)
		base.sender = sender

		size := base.GetMaxChunkSize()
		_, err = base.writeTo(make([]byte, size), link)

		require.NoError(t, err)
		require.Equal(t, 16384-17, size)
		require.Len(t, peerLink.rx, 1)
		require.Len(t, <-peerLink.rx, 16384)
	})

	t.Run("a tls13 conn sends a chunk of the maximum size as one 16384 byte message", func(t *testing.T) {
		pair, err := newEstablishedTls13TestPair()
		require.NoError(t, err)

		size := pair.dialer.GetMaxChunkSize()
		_, err = pair.dialer.writeTo(make([]byte, size), pair.dialerLink)

		require.NoError(t, err)
		require.Equal(t, 16384-24, size)
		require.Len(t, pair.hostLink.rx, 1)
		require.Len(t, <-pair.hostLink.rx, 16384)
	})

	t.Run("a tls13 conn sends a chunk one byte over the maximum size as one 16385 byte message", func(t *testing.T) {
		pair, err := newEstablishedTls13TestPair()
		require.NoError(t, err)

		_, err = pair.dialer.writeTo(make([]byte, pair.dialer.GetMaxChunkSize()+1), pair.dialerLink)

		require.NoError(t, err)
		require.Len(t, pair.hostLink.rx, 1)
		require.Len(t, <-pair.hostLink.rx, 16385)
	})
}
