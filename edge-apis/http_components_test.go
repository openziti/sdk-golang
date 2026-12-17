package edge_apis

import (
	"crypto/tls"
	"testing"

	"github.com/openziti/foundation/v2/tlz"
	"github.com/stretchr/testify/require"
)

func resetTlzConfig() {
	tlz.SetConfig(nil)
}

func Test_NewTlsAwareHttpTransport(t *testing.T) {
	t.Run("the default TLS config carries the built-in tlz values", func(t *testing.T) {
		req := require.New(t)
		defer resetTlzConfig()

		transport := NewTlsAwareHttpTransport(nil)

		tlsConfig := transport.GetTlsClientConfig()
		req.Equal(uint16(tls.VersionTLS12), tlsConfig.MinVersion)
		req.Equal(uint16(tls.VersionTLS13), tlsConfig.MaxVersion)
		req.Nil(tlsConfig.CurvePreferences)
		req.Equal(tlz.GetCipherSuites(), tlsConfig.CipherSuites)
	})

	t.Run("the default TLS config carries the set tlz values", func(t *testing.T) {
		req := require.New(t)
		defer resetTlzConfig()
		tlz.SetConfig(&tlz.Config{
			MinVersion:       tls.VersionTLS13,
			MaxVersion:       tls.VersionTLS13,
			CurvePreferences: []tls.CurveID{tls.CurveP384},
			CipherSuites:     []uint16{tls.TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384},
		})

		transport := NewTlsAwareHttpTransport(nil)

		tlsConfig := transport.GetTlsClientConfig()
		req.Equal(uint16(tls.VersionTLS13), tlsConfig.MinVersion)
		req.Equal(uint16(tls.VersionTLS13), tlsConfig.MaxVersion)
		req.Equal([]tls.CurveID{tls.CurveP384}, tlsConfig.CurvePreferences)
		req.Equal([]uint16{tls.TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384}, tlsConfig.CipherSuites)
	})

	t.Run("a replaced TLS config is left as the caller set it", func(t *testing.T) {
		req := require.New(t)
		defer resetTlzConfig()
		tlz.SetConfig(&tlz.Config{MinVersion: tls.VersionTLS13})
		transport := NewTlsAwareHttpTransport(nil)
		replacement := &tls.Config{MaxVersion: tls.VersionTLS12}

		transport.SetTlsClientConfig(replacement)

		tlsConfig := transport.GetTlsClientConfig()
		req.Same(replacement, tlsConfig)
		req.Zero(tlsConfig.MinVersion)
		req.Equal(uint16(tls.VersionTLS12), tlsConfig.MaxVersion)
		req.Nil(tlsConfig.CipherSuites)
	})
}
