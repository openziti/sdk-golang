/*
	Copyright 2019 NetFoundry Inc.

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

package ziti

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/openziti/edge-api/rest_model"
	"github.com/openziti/identity"
	apis "github.com/openziti/sdk-golang/v2/edge-apis"
	"github.com/stretchr/testify/require"
)

// fakeAuthenticatorExtender stands in for the controller's extend and extend-verify endpoints. It signs the
// certificate signing request it is given with its own key, unless foreignKey is set, in which case it issues
// the certificate for that key instead. It returns caPem as the CA bundle of the extend response.
type fakeAuthenticatorExtender struct {
	caKey       *ecdsa.PrivateKey
	caPem       string
	foreignKey  crypto.Signer
	verifyErr   error
	extendCsr   *x509.CertificateRequest
	issuedPem   string
	verifiedPem string
	verifyCalls int
}

func (f *fakeAuthenticatorExtender) extend(csrPem string) (string, string, error) {
	block, _ := pem.Decode([]byte(csrPem))
	if block == nil {
		return "", "", errors.New("csr is not pem")
	}

	csr, err := x509.ParseCertificateRequest(block.Bytes)
	if err != nil {
		return "", "", err
	}
	if err = csr.CheckSignature(); err != nil {
		return "", "", err
	}
	f.extendCsr = csr

	var publicKey crypto.PublicKey = csr.PublicKey
	if f.foreignKey != nil {
		publicKey = f.foreignKey.Public()
	}

	template := &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()),
		Subject:      csr.Subject,
		NotBefore:    time.Now().Add(-time.Minute),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}

	der, err := x509.CreateCertificate(rand.Reader, template, template, publicKey, f.caKey)
	if err != nil {
		return "", "", err
	}

	f.issuedPem = string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))

	return f.issuedPem, f.caPem, nil
}

func (f *fakeAuthenticatorExtender) verify(certPem string) error {
	f.verifyCalls++
	f.verifiedPem = certPem
	return f.verifyErr
}

func newFakeAuthenticatorExtender() (*fakeAuthenticatorExtender, error) {
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}

	template := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "fake extender ca"},
		NotBefore:             time.Now().Add(-time.Minute),
		NotAfter:              time.Now().Add(time.Hour),
		KeyUsage:              x509.KeyUsageCertSign,
		IsCA:                  true,
		BasicConstraintsValid: true,
	}

	caDer, err := x509.CreateCertificate(rand.Reader, template, template, caKey.Public(), caKey)
	if err != nil {
		return nil, err
	}

	return &fakeAuthenticatorExtender{
		caKey: caKey,
		caPem: string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDer})),
	}, nil
}

// newClientKeyAndCertPem returns a PEM P-384 private key and a PEM self-signed client certificate for it.
func newClientKeyAndCertPem(commonName string) (string, string, error) {
	key, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		return "", "", err
	}

	keyDer, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		return "", "", err
	}

	template := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: commonName, Organization: []string{"OpenZiti SDK Tests"}},
		NotBefore:    time.Now().Add(-time.Minute),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}

	certDer, err := x509.CreateCertificate(rand.Reader, template, template, key.Public(), key)
	if err != nil {
		return "", "", err
	}

	keyPem := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDer})
	certPem := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: certDer})

	return string(keyPem), string(certPem), nil
}

// newLegacyApiSession returns a Legacy API Session with the given id and detail values.
func newLegacyApiSession(id string, detail rest_model.APISessionDetail) *apis.ApiSessionLegacy {
	detail.ID = &id

	return &apis.ApiSessionLegacy{
		Detail: &rest_model.CurrentAPISessionDetail{APISessionDetail: detail},
	}
}

// newOidcApiSession returns an OIDC API Session whose access token has the given claims.
func newOidcApiSession(claims jwt.MapClaims) (*apis.ApiSessionOidc, error) {
	accessToken, err := jwt.NewWithClaims(jwt.SigningMethodHS256, claims).SignedString([]byte("test-secret"))
	if err != nil {
		return nil, err
	}

	return apis.NewApiSessionOidc(accessToken, "refresh"), nil
}

func Test_extendIdentityCert_UsesNewCertAndCaInMemory(t *testing.T) {
	req := require.New(t)
	keyPem, certPem, err := newClientKeyAndCertPem("pem-extend")
	req.NoError(err)
	id, err := identity.LoadIdentity(identity.Config{Key: "pem:" + keyPem, Cert: "pem:" + certPem})
	req.NoError(err)
	extender, err := newFakeAuthenticatorExtender()
	req.NoError(err)

	err = extendIdentityCert(id, extender.extend, extender.verify)

	req.NoError(err)
	req.Equal("pem-extend", extender.extendCsr.Subject.CommonName, "the csr must carry the subject of the current cert")
	req.Equal(extender.issuedPem, extender.verifiedPem, "the issued cert must be sent to extend-verify")
	req.Equal("pem:"+extender.issuedPem, id.GetConfig().Cert, "the config must hold the new cert")
	req.Equal("pem:"+extender.caPem, id.GetConfig().CA, "the config must hold the returned ca bundle")
	req.Equal("pem:"+keyPem, id.GetConfig().Key, "the config must keep the current key")
	activeCertPem := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: id.Cert().Leaf.Raw}))
	req.Equal(extender.issuedPem, activeCertPem, "the identity must use the new cert")
	currentKey := id.Cert().PrivateKey.(*ecdsa.PrivateKey)
	req.True(currentKey.PublicKey.Equal(extender.extendCsr.PublicKey), "the csr must be signed by the current key")
}

func Test_extendIdentityCert_LeavesFileStorageUnchanged(t *testing.T) {
	req := require.New(t)
	keyPem, certPem, err := newClientKeyAndCertPem("file-extend")
	req.NoError(err)
	dir := t.TempDir()
	keyPath := filepath.Join(dir, "key.pem")
	certPath := filepath.Join(dir, "cert.pem")
	req.NoError(os.WriteFile(keyPath, []byte(keyPem), 0600))
	req.NoError(os.WriteFile(certPath, []byte(certPem), 0600))
	id, err := identity.LoadIdentity(identity.Config{Key: "file://" + keyPath, Cert: "file://" + certPath})
	req.NoError(err)
	extender, err := newFakeAuthenticatorExtender()
	req.NoError(err)

	err = extendIdentityCert(id, extender.extend, extender.verify)

	req.NoError(err)
	keyFileContent, err := os.ReadFile(keyPath)
	req.NoError(err)
	certFileContent, err := os.ReadFile(certPath)
	req.NoError(err)
	req.Equal(keyPem, string(keyFileContent), "the key file must be unchanged")
	req.Equal(certPem, string(certFileContent), "the cert file must be unchanged")
	req.Equal("file://"+keyPath, id.GetConfig().Key, "the config must still point at the key file")
	req.Equal("pem:"+extender.issuedPem, id.GetConfig().Cert, "the config must hold the new cert as pem")
	activeCertPem := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: id.Cert().Leaf.Raw}))
	req.Equal(extender.issuedPem, activeCertPem, "the identity must use the new cert")
}

func Test_extendIdentityCert_KeepsCaWhenResponseHasNone(t *testing.T) {
	req := require.New(t)
	keyPem, certPem, err := newClientKeyAndCertPem("no-ca")
	req.NoError(err)
	id, err := identity.LoadIdentity(identity.Config{Key: "pem:" + keyPem, Cert: "pem:" + certPem, CA: "pem:" + certPem})
	req.NoError(err)
	extender, err := newFakeAuthenticatorExtender()
	req.NoError(err)
	extender.caPem = ""

	err = extendIdentityCert(id, extender.extend, extender.verify)

	req.NoError(err)
	req.Equal("pem:"+certPem, id.GetConfig().CA, "the ca must be unchanged when the response has no ca bundle")
}

func Test_extendIdentityCert_ChangesNothingWhenVerifyFails(t *testing.T) {
	req := require.New(t)
	keyPem, certPem, err := newClientKeyAndCertPem("verify-fails")
	req.NoError(err)
	id, err := identity.LoadIdentity(identity.Config{Key: "pem:" + keyPem, Cert: "pem:" + certPem})
	req.NoError(err)
	extender, err := newFakeAuthenticatorExtender()
	req.NoError(err)
	extender.verifyErr = errors.New("verify rejected")

	err = extendIdentityCert(id, extender.extend, extender.verify)

	req.ErrorIs(err, extender.verifyErr)
	req.Equal("pem:"+certPem, id.GetConfig().Cert, "the cert must be unchanged when extend-verify fails")
	req.Empty(id.GetConfig().CA, "the ca must be unchanged when extend-verify fails")
}

func Test_extendIdentityCert_RejectsCertForAnotherKey(t *testing.T) {
	req := require.New(t)
	keyPem, certPem, err := newClientKeyAndCertPem("foreign-key")
	req.NoError(err)
	id, err := identity.LoadIdentity(identity.Config{Key: "pem:" + keyPem, Cert: "pem:" + certPem})
	req.NoError(err)
	extender, err := newFakeAuthenticatorExtender()
	req.NoError(err)
	extender.foreignKey, err = ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	req.NoError(err)

	err = extendIdentityCert(id, extender.extend, extender.verify)

	req.Error(err)
	req.Zero(extender.verifyCalls, "a cert issued for another key must not be sent to extend-verify")
	req.Equal("pem:"+certPem, id.GetConfig().Cert, "the cert must be unchanged")
}

func Test_extendIdentityCert_RejectsIdentityWithoutConfig(t *testing.T) {
	req := require.New(t)
	keyPem, certPem, err := newClientKeyAndCertPem("no-config")
	req.NoError(err)
	loaded, err := identity.LoadIdentity(identity.Config{Key: "pem:" + keyPem, Cert: "pem:" + certPem})
	req.NoError(err)
	id := identity.NewClientTokenIdentityWithPool([]*x509.Certificate{loaded.Cert().Leaf}, loaded.Cert().PrivateKey, nil)
	extender, err := newFakeAuthenticatorExtender()
	req.NoError(err)

	err = extendIdentityCert(id, extender.extend, extender.verify)

	req.Error(err)
	req.Nil(extender.extendCsr, "an identity with no cert in its config must not be sent to extend")
}

// extendRequestCounter is a controller stand-in that counts the requests made to an authenticator's extend
// endpoint and fails each one.
type extendRequestCounter struct {
	extendRequests atomic.Int32
}

func (c *extendRequestCounter) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if strings.HasSuffix(r.URL.Path, "/extend") {
		c.extendRequests.Add(1)
	}

	w.WriteHeader(http.StatusInternalServerError)
}

// newContextForController returns a ContextImpl that uses the given test server as its controller. Its
// identity has a new client certificate with the given common name.
func newContextForController(server *httptest.Server, commonName string) (*ContextImpl, error) {
	keyPem, certPem, err := newClientKeyAndCertPem(commonName)
	if err != nil {
		return nil, err
	}

	caPem := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw}))

	zitiContext, err := NewContext(&Config{
		ZtAPI: server.URL + "/edge/client/v1",
		ID:    identity.Config{Key: "pem:" + keyPem, Cert: "pem:" + certPem, CA: "pem:" + caPem},
	})
	if err != nil {
		return nil, err
	}

	contextImpl, ok := zitiContext.(*ContextImpl)
	if !ok {
		return nil, fmt.Errorf("expected %T from NewContext, got %T", contextImpl, zitiContext)
	}

	return contextImpl, nil
}

func Test_extendCertAuthenticator_SkipsWithoutListener(t *testing.T) {
	req := require.New(t)
	controller := &extendRequestCounter{}
	server := httptest.NewTLSServer(controller)
	defer server.Close()
	zitiContext, err := newContextForController(server, "no-listener")
	req.NoError(err)
	defer zitiContext.Close()
	extendable := true
	authenticatorId := "authenticator-1"
	apiSession := newLegacyApiSession("session-1", rest_model.APISessionDetail{
		AuthenticatorID:       &authenticatorId,
		IsCertExtendable:      &extendable,
		IsCertExtendRequested: true,
	})

	zitiContext.extendCertAuthenticator(apiSession)

	req.Zero(controller.extendRequests.Load(), "a context without a listener for EventAuthenticatorCertExtended must not start an extension")
}

func Test_extendCertAuthenticator_RequestsExtendWithListener(t *testing.T) {
	req := require.New(t)
	controller := &extendRequestCounter{}
	server := httptest.NewTLSServer(controller)
	defer server.Close()
	zitiContext, err := newContextForController(server, "with-listener")
	req.NoError(err)
	defer zitiContext.Close()
	removeListener := zitiContext.AddAuthenticatorCertExtendedListener(func(Context, AuthenticatorCertExtendedEvent) {})
	defer removeListener()
	extendable := true
	authenticatorId := "authenticator-1"
	apiSession := newLegacyApiSession("session-1", rest_model.APISessionDetail{
		AuthenticatorID:       &authenticatorId,
		IsCertExtendable:      &extendable,
		IsCertExtendRequested: true,
	})

	zitiContext.extendCertAuthenticator(apiSession)

	req.Equal(int32(1), controller.extendRequests.Load(), "a context with a listener must send the extend request")
}

func Test_certExtendReason_NotExtendable(t *testing.T) {
	req := require.New(t)
	now := time.Now()
	extendable := false
	apiSession := newLegacyApiSession("session-1", rest_model.APISessionDetail{
		IsCertExtendable:        &extendable,
		IsCertExtendRequested:   true,
		IsCertKeyRollRequested:  true,
		ImproperClientCertChain: true,
	})
	cert := &x509.Certificate{NotBefore: now.Add(-80 * 24 * time.Hour), NotAfter: now.Add(10 * 24 * time.Hour)}

	reason := certExtendReason(apiSession, cert, 0, "", now)

	req.Empty(reason, "a cert the controller cannot extend must never be extended")
}

func Test_certExtendReason_ExtendRequested(t *testing.T) {
	req := require.New(t)
	now := time.Now()
	extendable := true
	apiSession := newLegacyApiSession("session-1", rest_model.APISessionDetail{
		IsCertExtendable:      &extendable,
		IsCertExtendRequested: true,
	})
	cert := &x509.Certificate{NotBefore: now, NotAfter: now.Add(365 * 24 * time.Hour)}

	reason := certExtendReason(apiSession, cert, 0, "", now)

	req.NotEmpty(reason, "an extend request from the controller must extend the cert")
}

func Test_certExtendReason_KeyRollRequested(t *testing.T) {
	req := require.New(t)
	now := time.Now()
	extendable := true
	apiSession := newLegacyApiSession("session-1", rest_model.APISessionDetail{
		IsCertExtendable:       &extendable,
		IsCertKeyRollRequested: true,
	})
	cert := &x509.Certificate{NotBefore: now, NotAfter: now.Add(365 * 24 * time.Hour)}

	reason := certExtendReason(apiSession, cert, 0, "", now)

	req.NotEmpty(reason, "a key roll request from the controller must extend the cert")
}

func Test_certExtendReason_LegacyExtendRequestedAlreadyExtended(t *testing.T) {
	req := require.New(t)
	now := time.Now()
	extendable := true
	apiSession := newLegacyApiSession("session-1", rest_model.APISessionDetail{
		IsCertExtendable:      &extendable,
		IsCertExtendRequested: true,
	})
	cert := &x509.Certificate{NotBefore: now, NotAfter: now.Add(365 * 24 * time.Hour)}

	reason := certExtendReason(apiSession, cert, 0, "session-1", now)

	req.Empty(reason, "a controller request must extend the cert at most once per API Session")
}

func Test_certExtendReason_OidcExtendRequestedAlreadyExtended(t *testing.T) {
	req := require.New(t)
	now := time.Now()
	apiSession, err := newOidcApiSession(jwt.MapClaims{"z_asid": "session-1", "z_ice": true, "z_cer": true, "z_ckrr": true})
	req.NoError(err)
	cert := &x509.Certificate{NotBefore: now, NotAfter: now.Add(365 * 24 * time.Hour)}

	reason := certExtendReason(apiSession, cert, 0, "session-1", now)

	req.Empty(reason, "an OIDC access token keeps the request after the extension, so it must not extend the cert again")
}

func Test_certExtendReason_OidcExtendRequested(t *testing.T) {
	req := require.New(t)
	now := time.Now()
	apiSession, err := newOidcApiSession(jwt.MapClaims{"z_asid": "session-1", "z_ice": true, "z_cer": true})
	req.NoError(err)
	cert := &x509.Certificate{NotBefore: now, NotAfter: now.Add(365 * 24 * time.Hour)}

	reason := certExtendReason(apiSession, cert, 0, "", now)

	req.NotEmpty(reason, "an extend request in the OIDC access token must extend the cert")
}

func Test_certExtendReason_ImproperClientCertChain(t *testing.T) {
	req := require.New(t)
	now := time.Now()
	extendable := true
	apiSession := newLegacyApiSession("session-1", rest_model.APISessionDetail{
		IsCertExtendable:        &extendable,
		ImproperClientCertChain: true,
	})
	cert := &x509.Certificate{NotBefore: now, NotAfter: now.Add(365 * 24 * time.Hour)}

	reason := certExtendReason(apiSession, cert, 0, "", now)

	req.NotEmpty(reason, "an improper client cert chain must extend the cert")
}

func Test_certExtendReason_ImproperClientCertChainAlreadyExtended(t *testing.T) {
	req := require.New(t)
	now := time.Now()
	extendable := true
	apiSession := newLegacyApiSession("session-1", rest_model.APISessionDetail{
		IsCertExtendable:        &extendable,
		ImproperClientCertChain: true,
	})
	cert := &x509.Certificate{NotBefore: now, NotAfter: now.Add(365 * 24 * time.Hour)}

	reason := certExtendReason(apiSession, cert, 0, "session-1", now)

	req.Empty(reason, "an API Session keeps its improper chain value, so it must not extend the cert again")
}

func Test_certExtendReason_BeforeTwoThirdsOfLifetime(t *testing.T) {
	req := require.New(t)
	now := time.Now()
	extendable := true
	apiSession := newLegacyApiSession("session-1", rest_model.APISessionDetail{IsCertExtendable: &extendable})
	cert := &x509.Certificate{NotBefore: now.Add(-59 * 24 * time.Hour), NotAfter: now.Add(31 * 24 * time.Hour)}

	reason := certExtendReason(apiSession, cert, 0, "", now)

	req.Empty(reason, "a cert before two thirds of its lifetime must not be extended")
}

func Test_certExtendReason_AtTwoThirdsOfLifetime(t *testing.T) {
	req := require.New(t)
	now := time.Now()
	extendable := true
	apiSession := newLegacyApiSession("session-1", rest_model.APISessionDetail{IsCertExtendable: &extendable})
	cert := &x509.Certificate{NotBefore: now.Add(-60 * 24 * time.Hour), NotAfter: now.Add(30 * 24 * time.Hour)}

	reason := certExtendReason(apiSession, cert, 0, "", now)

	req.NotEmpty(reason, "a cert at two thirds of its lifetime must be extended when the jitter is 0")
}

func Test_certExtendReason_JitterDelaysToFiveSixthsOfLifetime(t *testing.T) {
	req := require.New(t)
	now := time.Now()
	extendable := true
	apiSession := newLegacyApiSession("session-1", rest_model.APISessionDetail{IsCertExtendable: &extendable})
	cert := &x509.Certificate{NotBefore: now.Add(-74 * 24 * time.Hour), NotAfter: now.Add(16 * 24 * time.Hour)}

	reason := certExtendReason(apiSession, cert, 1, "", now)

	req.Empty(reason, "a cert before five sixths of its lifetime must not be extended when the jitter is 1")
}

func Test_certExtendReason_AtFiveSixthsOfLifetime(t *testing.T) {
	req := require.New(t)
	now := time.Now()
	extendable := true
	apiSession := newLegacyApiSession("session-1", rest_model.APISessionDetail{IsCertExtendable: &extendable})
	cert := &x509.Certificate{NotBefore: now.Add(-75 * 24 * time.Hour), NotAfter: now.Add(15 * 24 * time.Hour)}

	reason := certExtendReason(apiSession, cert, 1, "", now)

	req.NotEmpty(reason, "a cert at five sixths of its lifetime must be extended when the jitter is 1")
}

func Test_certExtendReason_PastDueInApiSessionAlreadyExtended(t *testing.T) {
	req := require.New(t)
	now := time.Now()
	extendable := true
	apiSession := newLegacyApiSession("session-1", rest_model.APISessionDetail{IsCertExtendable: &extendable})
	cert := &x509.Certificate{NotBefore: now.Add(-80 * 24 * time.Hour), NotAfter: now.Add(10 * 24 * time.Hour)}

	reason := certExtendReason(apiSession, cert, 0, "session-1", now)

	req.NotEmpty(reason, "a cert past its due time must be extended in an API Session that already had an extension")
}
