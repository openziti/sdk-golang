package ziti

import (
	"crypto/x509"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func Test_isApiSessionCertificateDue(t *testing.T) {
	t.Run("is false when there is no certificate", func(t *testing.T) {
		now := time.Now()

		due := isApiSessionCertificateDue(nil, 0, now)

		require.False(t, due)
	})

	t.Run("is false before two thirds of the lifetime", func(t *testing.T) {
		notBefore := time.Now()
		certs := []*x509.Certificate{{NotBefore: notBefore, NotAfter: notBefore.Add(12 * time.Hour)}}

		due := isApiSessionCertificateDue(certs, 0, notBefore.Add(8*time.Hour-time.Second))

		require.False(t, due)
	})

	t.Run("is true at two thirds of the lifetime", func(t *testing.T) {
		notBefore := time.Now()
		certs := []*x509.Certificate{{NotBefore: notBefore, NotAfter: notBefore.Add(12 * time.Hour)}}

		due := isApiSessionCertificateDue(certs, 0, notBefore.Add(8*time.Hour))

		require.True(t, due)
	})

	t.Run("is true after NotAfter", func(t *testing.T) {
		notBefore := time.Now()
		certs := []*x509.Certificate{{NotBefore: notBefore, NotAfter: notBefore.Add(12 * time.Hour)}}

		due := isApiSessionCertificateDue(certs, 0, notBefore.Add(13*time.Hour))

		require.True(t, due)
	})

	t.Run("is false before five sixths of the lifetime with full jitter", func(t *testing.T) {
		notBefore := time.Now()
		certs := []*x509.Certificate{{NotBefore: notBefore, NotAfter: notBefore.Add(12 * time.Hour)}}

		due := isApiSessionCertificateDue(certs, 1, notBefore.Add(10*time.Hour-time.Second))

		require.False(t, due)
	})

	t.Run("is true at five sixths of the lifetime with full jitter", func(t *testing.T) {
		notBefore := time.Now()
		certs := []*x509.Certificate{{NotBefore: notBefore, NotAfter: notBefore.Add(12 * time.Hour)}}

		due := isApiSessionCertificateDue(certs, 1, notBefore.Add(10*time.Hour))

		require.True(t, due)
	})

	t.Run("is true at three quarters of the lifetime with half jitter", func(t *testing.T) {
		notBefore := time.Now()
		certs := []*x509.Certificate{{NotBefore: notBefore, NotAfter: notBefore.Add(12 * time.Hour)}}

		due := isApiSessionCertificateDue(certs, 0.5, notBefore.Add(9*time.Hour))

		require.True(t, due)
	})

	t.Run("is true at five sixths of the lifetime with jitter above one", func(t *testing.T) {
		notBefore := time.Now()
		certs := []*x509.Certificate{{NotBefore: notBefore, NotAfter: notBefore.Add(12 * time.Hour)}}

		due := isApiSessionCertificateDue(certs, 2, notBefore.Add(10*time.Hour))

		require.True(t, due)
	})
}

func Test_isApiSessionCertificateExpired(t *testing.T) {
	t.Run("is false when there is no certificate", func(t *testing.T) {
		now := time.Now()

		expired := isApiSessionCertificateExpired(nil, now)

		require.False(t, expired)
	})

	t.Run("is false at NotAfter", func(t *testing.T) {
		notBefore := time.Now()
		certs := []*x509.Certificate{{NotBefore: notBefore, NotAfter: notBefore.Add(12 * time.Hour)}}

		expired := isApiSessionCertificateExpired(certs, notBefore.Add(12*time.Hour))

		require.False(t, expired)
	})

	t.Run("is true after NotAfter", func(t *testing.T) {
		notBefore := time.Now()
		certs := []*x509.Certificate{{NotBefore: notBefore, NotAfter: notBefore.Add(12 * time.Hour)}}

		expired := isApiSessionCertificateExpired(certs, notBefore.Add(12*time.Hour+time.Second))

		require.True(t, expired)
	})
}

func Test_nextApiSessionCertRetryDelay(t *testing.T) {
	t.Run("doubles the previous delay", func(t *testing.T) {
		previous := 30 * time.Second

		next := nextApiSessionCertRetryDelay(previous)

		require.Equal(t, time.Minute, next)
	})

	t.Run("stops at the maximum", func(t *testing.T) {
		previous := 4 * time.Minute

		next := nextApiSessionCertRetryDelay(previous)

		require.Equal(t, apiSessionCertRetryMax, next)
	})
}

func Test_CtrlClient_ensureApiSessionCertificate(t *testing.T) {
	t.Run("returns the stored certificate without a request", func(t *testing.T) {
		now := time.Now()
		stored := []*x509.Certificate{{NotBefore: now, NotAfter: now.Add(12 * time.Hour)}}
		client := &CtrlClient{apiSessionCertificate: stored}

		certs, err := client.ensureApiSessionCertificate()

		require.NoError(t, err)
		require.Len(t, certs, 1)
		require.Same(t, stored[0], certs[0])
	})
}

func Test_CtrlClient_replaceApiSessionCertificate(t *testing.T) {
	t.Run("stores the next certificate when the stored certificate is the replaced one", func(t *testing.T) {
		now := time.Now()
		replaced := []*x509.Certificate{{NotBefore: now.Add(-9 * time.Hour), NotAfter: now.Add(3 * time.Hour)}}
		next := []*x509.Certificate{{NotBefore: now, NotAfter: now.Add(12 * time.Hour)}}
		client := &CtrlClient{apiSessionCertificate: replaced}

		stored := client.replaceApiSessionCertificate(replaced, next)

		require.True(t, stored)
		require.Same(t, next[0], client.apiSessionCertificate[0])
	})

	t.Run("stores nil when the stored certificate is the replaced one", func(t *testing.T) {
		now := time.Now()
		replaced := []*x509.Certificate{{NotBefore: now.Add(-13 * time.Hour), NotAfter: now.Add(-time.Hour)}}
		client := &CtrlClient{apiSessionCertificate: replaced}

		stored := client.replaceApiSessionCertificate(replaced, nil)

		require.True(t, stored)
		require.Nil(t, client.apiSessionCertificate)
	})

	t.Run("stores nothing when the stored certificate is no longer the replaced one", func(t *testing.T) {
		now := time.Now()
		replaced := []*x509.Certificate{{NotBefore: now.Add(-9 * time.Hour), NotAfter: now.Add(3 * time.Hour)}}
		next := []*x509.Certificate{{NotBefore: now, NotAfter: now.Add(12 * time.Hour)}}
		current := []*x509.Certificate{{NotBefore: now, NotAfter: now.Add(12 * time.Hour)}}
		client := &CtrlClient{apiSessionCertificate: current}

		stored := client.replaceApiSessionCertificate(replaced, next)

		require.False(t, stored)
		require.Same(t, current[0], client.apiSessionCertificate[0])
	})

	t.Run("stores nothing when no certificate is stored", func(t *testing.T) {
		now := time.Now()
		replaced := []*x509.Certificate{{NotBefore: now.Add(-9 * time.Hour), NotAfter: now.Add(3 * time.Hour)}}
		next := []*x509.Certificate{{NotBefore: now, NotAfter: now.Add(12 * time.Hour)}}
		client := &CtrlClient{}

		stored := client.replaceApiSessionCertificate(replaced, next)

		require.False(t, stored)
		require.Nil(t, client.apiSessionCertificate)
	})
}
