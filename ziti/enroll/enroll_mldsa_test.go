//go:build go1.27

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
	"crypto/mldsa"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/openziti/sdk-golang/v2/ziti"
	"github.com/stretchr/testify/require"
)

// TestParseTokenMLDSA enrolls against a controller whose server certificate has an ML-DSA key:
// the SDK must fetch that certificate over TLS and verify the enrollment JWT it signed. The
// test does not import jwtmldsa itself, so it also checks that the SDK registers ML-DSA.
func TestParseTokenMLDSA(t *testing.T) {
	key, err := mldsa.GenerateKey(mldsa.MLDSA65())
	require.NoError(t, err)

	template := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "ml-dsa controller"},
		NotBefore:    time.Now().Add(-time.Minute),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, key.PublicKey(), key)
	require.NoError(t, err)

	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {}))
	server.TLS = &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}}
	server.StartTLS()
	defer server.Close()

	method := jwt.GetSigningMethod("ML-DSA-65")
	require.NotNil(t, method, "the SDK does not register ML-DSA-65")

	claims := &ziti.EnrollmentClaims{
		RegisteredClaims: jwt.RegisteredClaims{
			Issuer:    server.URL,
			Subject:   "identity-id",
			ExpiresAt: jwt.NewNumericDate(time.Now().Add(time.Hour)),
		},
		EnrollmentMethod: "ott",
	}
	token, err := jwt.NewWithClaims(method, claims).SignedString(key)
	require.NoError(t, err)

	parsedClaims, parsedToken, err := ParseToken(token)
	require.NoError(t, err)
	require.True(t, parsedToken.Valid)
	require.Equal(t, "ott", parsedClaims.EnrollmentMethod)
	require.Equal(t, der, parsedClaims.SignatureCert.Raw)
}
