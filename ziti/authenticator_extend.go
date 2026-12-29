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
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"time"

	"github.com/michaelquigley/pfxlog"
	nfPem "github.com/openziti/foundation/v2/pem"
	"github.com/openziti/identity"
	apis "github.com/openziti/sdk-golang/v2/edge-apis"
)

// extendCertAuthenticator checks whether the client certificate used to authenticate apiSession should be
// extended, and extends it if needed. See certExtendReason for details. Additionally, extension only occurs
// when a listener is registered for EventAuthenticatorCertExtended.
//
// After an extension the context uses the new client certificate and CA bundle for router connections and
// controller requests. It then emits EventAuthenticatorCertExtended with both as PEM values. The SDK itself
// does not persist them. The listener must persist them.
//
// Only one extension runs at a time. Key roll requests are not supported and result in an extension with
// the current private key.
func (context *ContextImpl) extendCertAuthenticator(apiSession apis.ApiSession) {
	if apiSession == nil {
		return
	}

	if !context.certExtendLock.TryLock() {
		return
	}
	defer context.certExtendLock.Unlock()

	idProvider, ok := context.CtrlClt.Credentials.(apis.IdentityProvider)
	if !ok {
		return
	}

	id := idProvider.GetIdentity()
	if id == nil {
		return
	}

	clientCert := id.Cert()
	if clientCert == nil || clientCert.Leaf == nil {
		return
	}

	reason := certExtendReason(apiSession, clientCert.Leaf, context.certExtendJitter, context.certExtendedApiSessionId, time.Now())
	if reason == "" {
		return
	}

	authenticatorId := apiSession.GetAuthenticatorId()
	log := pfxlog.Logger().WithField("authenticatorId", authenticatorId).WithField("reason", reason)

	if context.Events().ListenerCount(EventAuthenticatorCertExtended) == 0 {
		log.Warn("the client certificate needs to be extended but no listener is registered for EventAuthenticatorCertExtended")
		return
	}

	if authenticatorId == "" {
		log.Error("the client certificate needs to be extended but the api session has no authenticator id")
		return
	}

	if apiSession.IsCertKeyRollRequested() {
		log.Warn("the controller requested a private key roll, which is not supported, extending the client certificate with the current key")
	}

	event := AuthenticatorCertExtendedEvent{}

	extend := func(csrPem string) (string, string, error) {
		certs, err := context.CtrlClt.ExtendCurrentIdentityAuthenticator(authenticatorId, csrPem)
		if err != nil {
			return "", "", err
		}
		event.ClientCertPem = certs.ClientCert
		event.CaPem = certs.Ca
		return certs.ClientCert, certs.Ca, nil
	}

	verify := func(certPem string) error {
		return context.CtrlClt.ExtendVerifyCurrentIdentityAuthenticator(authenticatorId, certPem)
	}

	if err := extendIdentityCert(id, extend, verify); err != nil {
		log.WithError(err).Error("could not extend the client certificate")
		return
	}

	context.certExtendedApiSessionId = apiSession.GetId()

	tlsClientConfig := context.CtrlClt.TlsAwareTransport.GetTlsClientConfig()
	tlsClientConfig.Certificates = context.CtrlClt.Credentials.TlsCerts()
	if caPool := context.CtrlClt.Credentials.GetCaPool(); caPool != nil {
		tlsClientConfig.RootCAs = caPool
	}
	context.CtrlClt.TlsAwareTransport.CloseIdleConnections()

	log.Info("client certificate extended")
	context.Emit(EventAuthenticatorCertExtended, event)
}

// certExtendReason checks whether the client certificate should be extended. It returns the reason for the
// extension, or an empty string if an extension is not needed. The controller must report the certificate
// as extendable, and one of the following must be true:
//
//   - the controller requested an extension or a key roll
//   - the controller reported that the client certificate chain is improper
//   - the certificate has reached a point between 2/3rds and 5/6ths of its lifetime
//
// The jitter value decides where that point is: 0 is 2/3rds and 1 is 5/6ths. Each context picks its jitter
// randomly to avoid context herding.
//
// The first two reasons only apply once per API Session. The controller's request remains on the API
// Session after an extension and would otherwise cause another extension on every refresh.
// extendedApiSessionId is the id of the API Session that was last extended.
func certExtendReason(apiSession apis.ApiSession, cert *x509.Certificate, jitter float64, extendedApiSessionId string, now time.Time) string {
	if !apiSession.IsCertExtendable() {
		return ""
	}

	if extendedApiSessionId == "" || apiSession.GetId() != extendedApiSessionId {
		if apiSession.IsCertExtendRequested() || apiSession.IsCertKeyRollRequested() {
			return "the controller requested an extension"
		}

		if apiSession.ImproperClientCertChain() {
			return "the controller reported the client certificate chain as improper"
		}
	}

	if isCertificateDue(cert, jitter, now) {
		return fmt.Sprintf("the client certificate expires at %s", cert.NotAfter.Format(time.RFC3339))
	}

	return ""
}

// extendIdentityCert extends the identity's client certificate and updates the identity to use the new
// client certificate and CA bundle. The update is in memory only. The SDK itself does not persist it.
//
// The identity must have a client certificate in its configuration. The extend function receives a
// certificate signing request as PEM and must return the new client certificate and CA bundle as PEM values.
// The verify function receives the new client certificate as PEM and must confirm it with the controller.
//
// The identity is not changed unless verification succeeds.
func extendIdentityCert(id identity.Identity, extend func(csrPem string) (string, string, error), verify func(certPem string) error) error {
	currentCert := id.Cert()
	if currentCert == nil || currentCert.Leaf == nil {
		return errors.New("the identity has no client certificate")
	}

	config := id.GetConfig()
	if config == nil || config.Cert == "" {
		return errors.New("the identity has no client certificate in its configuration to replace")
	}

	signer, ok := currentCert.PrivateKey.(crypto.Signer)
	if !ok {
		return fmt.Errorf("a private key of type %T cannot sign a certificate signing request", currentCert.PrivateKey)
	}

	csrDer, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{Subject: currentCert.Leaf.Subject}, signer)
	if err != nil {
		return fmt.Errorf("could not create the certificate signing request: %w", err)
	}
	csrPem := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: csrDer}))

	certPem, caPem, err := extend(csrPem)
	if err != nil {
		return fmt.Errorf("the extend request failed: %w", err)
	}

	newCerts := nfPem.PemStringToCertificates(certPem)
	if len(newCerts) == 0 {
		return errors.New("the extend response held no certificate")
	}

	signerPublicKey, ok := signer.Public().(interface{ Equal(crypto.PublicKey) bool })
	if !ok || !signerPublicKey.Equal(newCerts[0].PublicKey) {
		return errors.New("the extend response certificate does not match the key of the certificate signing request")
	}

	newConfig := *config
	newConfig.Cert = identity.StoragePem + ":" + certPem
	if caPem != "" {
		newConfig.CA = identity.StoragePem + ":" + caPem
	}

	if _, err = identity.LoadIdentity(newConfig); err != nil {
		return fmt.Errorf("the extend response could not be loaded as an identity: %w", err)
	}

	if err = verify(certPem); err != nil {
		return fmt.Errorf("the extend verify request failed: %w", err)
	}

	config.Cert = newConfig.Cert
	config.CA = newConfig.CA

	if err = id.Reload(); err != nil {
		return fmt.Errorf("the controller accepted the new certificate but the identity could not be reloaded: %w", err)
	}

	return nil
}
