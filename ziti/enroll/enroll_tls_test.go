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

package enroll

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"math/big"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/openziti/foundation/v2/tlz"
	"github.com/openziti/identity"
	"github.com/openziti/sdk-golang/v2/ziti"
	"github.com/stretchr/testify/require"
)

var _ http.Handler = (*tlsVersionRecorder)(nil)

type tlsVersionRecorder struct {
	versions chan uint16
}

func (self *tlsVersionRecorder) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	self.versions <- r.TLS.Version
	w.Header().Set("Content-Type", "application/json")
	_, _ = w.Write([]byte("{}"))
}

func (self *tlsVersionRecorder) recordedVersion() (uint16, error) {
	select {
	case version := <-self.versions:
		return version, nil
	default:
		return 0, errors.New("the server received no request")
	}
}

func newTlsVersionRecorder() *tlsVersionRecorder {
	return &tlsVersionRecorder{versions: make(chan uint16, 8)}
}

func serverCaPool(server *httptest.Server) *x509.CertPool {
	pool := x509.NewCertPool()
	pool.AddCert(server.Certificate())
	return pool
}

func newEnrollTestClaims(issuer string, method string) *ziti.EnrollmentClaims {
	claims := &ziti.EnrollmentClaims{EnrollmentMethod: method}
	claims.Issuer = issuer
	claims.ID = "enroll-tls-test"
	return claims
}

func newEnrollTestIdConfig() (identity.Config, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return identity.Config{}, err
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "enroll tls test"},
		NotBefore:    time.Now().Add(-time.Minute),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}
	certDer, err := x509.CreateCertificate(rand.Reader, template, template, key.Public(), key)
	if err != nil {
		return identity.Config{}, err
	}
	keyDer, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		return identity.Config{}, err
	}

	return identity.Config{
		Key:  "pem:" + string(pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDer})),
		Cert: "pem:" + string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: certDer})),
	}, nil
}

func resetTlzConfig() {
	tlz.SetConfig(nil)
}

// newEnrollTestToken returns an enrollment JWT whose issuer is server and that server's key signs.
func newEnrollTestToken(server *httptest.Server) (string, error) {
	claims := newEnrollTestClaims(server.URL, "ott")
	return jwt.NewWithClaims(jwt.SigningMethodRS256, claims).SignedString(server.TLS.Certificates[0].PrivateKey)
}

func Test_EnrollClientsUseTlsOverride(t *testing.T) {
	t.Run("FetchServerCertWithTlsConfig negotiates within the override", func(t *testing.T) {
		req := require.New(t)
		defer resetTlzConfig()
		recorder := newTlsVersionRecorder()
		server := httptest.NewTLSServer(recorder)
		defer server.Close()
		tlsOverride := &tlz.Config{MaxVersion: tls.VersionTLS12}

		_, err := FetchServerCertWithTlsConfig(server.URL, tlsOverride)

		req.NoError(err)
		version, err := recorder.recordedVersion()
		req.NoError(err)
		req.Equal(uint16(tls.VersionTLS12), version, "the override caps the connection at TLS 1.2")
	})

	t.Run("FetchCertificatesWithTlsConfig negotiates within the override", func(t *testing.T) {
		req := require.New(t)
		defer resetTlzConfig()
		recorder := newTlsVersionRecorder()
		server := httptest.NewTLSServer(recorder)
		defer server.Close()
		tlsOverride := &tlz.Config{MaxVersion: tls.VersionTLS12}

		_ = FetchCertificatesWithTlsConfig(server.URL, serverCaPool(server), tlsOverride)

		version, err := recorder.recordedVersion()
		req.NoError(err)
		req.Equal(uint16(tls.VersionTLS12), version, "the override caps the connection at TLS 1.2")
	})

	t.Run("ParseTokenWithTlsConfig negotiates within the override", func(t *testing.T) {
		req := require.New(t)
		defer resetTlzConfig()
		recorder := newTlsVersionRecorder()
		server := httptest.NewTLSServer(recorder)
		defer server.Close()
		token, err := newEnrollTestToken(server)
		req.NoError(err)
		tlsOverride := &tlz.Config{MaxVersion: tls.VersionTLS12}

		claims, _, err := ParseTokenWithTlsConfig(token, tlsOverride)

		req.NoError(err)
		req.Equal(server.URL, claims.Issuer)
		version, err := recorder.recordedVersion()
		req.NoError(err)
		req.Equal(uint16(tls.VersionTLS12), version, "the override caps the connection at TLS 1.2")
	})

	t.Run("a nil override leaves the tlz range in place", func(t *testing.T) {
		req := require.New(t)
		defer resetTlzConfig()
		recorder := newTlsVersionRecorder()
		server := httptest.NewTLSServer(recorder)
		defer server.Close()
		tlz.SetConfig(&tlz.Config{MaxVersion: tls.VersionTLS12})

		_, err := FetchServerCertWithTlsConfig(server.URL, nil)

		req.NoError(err)
		version, err := recorder.recordedVersion()
		req.NoError(err)
		req.Equal(uint16(tls.VersionTLS12), version, "the process-wide maximum still applies")
	})
}

func Test_EnrollClientsUseTlzValues(t *testing.T) {
	t.Run("FetchServerCert negotiates within the tlz range", func(t *testing.T) {
		req := require.New(t)
		defer resetTlzConfig()
		recorder := newTlsVersionRecorder()
		server := httptest.NewTLSServer(recorder)
		defer server.Close()
		tlz.SetConfig(&tlz.Config{MaxVersion: tls.VersionTLS12})

		_, err := FetchServerCert(server.URL)

		req.NoError(err)
		version, err := recorder.recordedVersion()
		req.NoError(err)
		req.Equal(uint16(tls.VersionTLS12), version)
	})

	t.Run("FetchCertificates negotiates within the tlz range", func(t *testing.T) {
		req := require.New(t)
		defer resetTlzConfig()
		recorder := newTlsVersionRecorder()
		server := httptest.NewTLSServer(recorder)
		defer server.Close()
		tlz.SetConfig(&tlz.Config{MaxVersion: tls.VersionTLS12})

		_ = FetchCertificates(server.URL, serverCaPool(server))

		version, err := recorder.recordedVersion()
		req.NoError(err)
		req.Equal(uint16(tls.VersionTLS12), version)
	})

	t.Run("enrollUpdb negotiates within the tlz range", func(t *testing.T) {
		req := require.New(t)
		defer resetTlzConfig()
		recorder := newTlsVersionRecorder()
		server := httptest.NewTLSServer(recorder)
		defer server.Close()
		claims := newEnrollTestClaims(server.URL, "updb")
		tlz.SetConfig(&tlz.Config{MaxVersion: tls.VersionTLS12})

		_, err := enrollUpdb("user", "password", claims, serverCaPool(server))

		req.NoError(err)
		version, err := recorder.recordedVersion()
		req.NoError(err)
		req.Equal(uint16(tls.VersionTLS12), version)
	})

	t.Run("enrollOTT negotiates within the tlz range", func(t *testing.T) {
		req := require.New(t)
		defer resetTlzConfig()
		recorder := newTlsVersionRecorder()
		server := httptest.NewTLSServer(recorder)
		defer server.Close()
		claims := newEnrollTestClaims(server.URL, "ott")
		idConfig, err := newEnrollTestIdConfig()
		req.NoError(err)
		cfg := &ziti.Config{ID: idConfig}
		tlz.SetConfig(&tlz.Config{MaxVersion: tls.VersionTLS12})

		_ = enrollOTT(claims, cfg, serverCaPool(server))

		version, err := recorder.recordedVersion()
		req.NoError(err)
		req.Equal(uint16(tls.VersionTLS12), version)
	})

	t.Run("enrollCA negotiates within the tlz range", func(t *testing.T) {
		req := require.New(t)
		defer resetTlzConfig()
		recorder := newTlsVersionRecorder()
		server := httptest.NewTLSServer(recorder)
		defer server.Close()
		claims := newEnrollTestClaims(server.URL, ziti.EnrollmentMethodCa)
		idConfig, err := newEnrollTestIdConfig()
		req.NoError(err)
		cfg := &ziti.Config{ID: idConfig}
		tlz.SetConfig(&tlz.Config{MaxVersion: tls.VersionTLS12})

		err = enrollCA(claims, cfg, serverCaPool(server))

		req.NoError(err)
		version, err := recorder.recordedVersion()
		req.NoError(err)
		req.Equal(uint16(tls.VersionTLS12), version)
	})

	t.Run("enrollCAAuto negotiates within the tlz range", func(t *testing.T) {
		req := require.New(t)
		defer resetTlzConfig()
		recorder := newTlsVersionRecorder()
		server := httptest.NewTLSServer(recorder)
		defer server.Close()
		enFlags := EnrollmentFlags{Token: newEnrollTestClaims(server.URL, ziti.EnrollmentMethodCa)}
		idConfig, err := newEnrollTestIdConfig()
		req.NoError(err)
		cfg := &ziti.Config{ID: idConfig}
		tlz.SetConfig(&tlz.Config{MaxVersion: tls.VersionTLS12})

		err = enrollCAAuto(enFlags, cfg, serverCaPool(server))

		req.NoError(err)
		version, err := recorder.recordedVersion()
		req.NoError(err)
		req.Equal(uint16(tls.VersionTLS12), version)
	})
}
