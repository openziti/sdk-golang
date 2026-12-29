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

package ziti

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net/http"
	"slices"
	"sync"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/michaelquigley/pfxlog"
	"github.com/openziti/edge-api/rest_client_api_client/informational"
	"github.com/openziti/edge-api/rest_model"
	"github.com/openziti/foundation/v2/stringz"
	apis "github.com/openziti/sdk-golang/v2/edge-apis"
	"github.com/openziti/sdk-golang/v2/ziti/edge"
	"github.com/openziti/sdk-golang/v2/ziti/edge/e2ee"
)

const (
	e2eeAllowedModesSetting = "e2ee.allowedModes"
	e2eeAllowLegacySetting  = "e2ee.allowLegacy"

	controllerKeySetPath      = "/oidc/keys"
	controllerKeySetSizeLimit = 1024 * 1024
	controllerKeySetTimeout   = 30 * time.Second
)

// e2eeSettings holds what a controller's version endpoint reports about E2EE.
type e2eeSettings struct {
	// controllerCapable is true when the controller lists the E2EE capability and at least one
	// trust domain.
	controllerCapable bool

	// trustDomains holds the network's SPIFFE trust domains.
	trustDomains []string

	// allowedModes holds the e2ee.allowedModes network setting, in the network's order of
	// precedence. It is nil when the controller does not publish the setting.
	allowedModes []string

	// allowLegacy holds the e2ee.allowLegacy network setting. It is true when the controller
	// does not publish the setting.
	allowLegacy bool
}

// newE2EESettings reads the E2EE capability, the trust domains, and the e2ee network settings
// from a controller's version.
func newE2EESettings(version *rest_model.Version) (*e2eeSettings, error) {
	if version == nil {
		return nil, errors.New("no controller version to read the E2EE settings from")
	}

	result := &e2eeSettings{
		allowLegacy: true,
	}

	for _, trustDomain := range version.TrustDomains {
		if trustDomain != "" {
			result.trustDomains = append(result.trustDomains, trustDomain)
		}
	}

	result.controllerCapable = len(result.trustDomains) > 0 && slices.Contains(version.Capabilities, string(rest_model.CapabilitiesE2EE))

	if value, found := version.NetworkSettings[e2eeAllowLegacySetting]; found {
		allowLegacy, ok := value.(bool)
		if !ok {
			return nil, fmt.Errorf("network setting %s is a %T, expected a boolean", e2eeAllowLegacySetting, value)
		}
		result.allowLegacy = allowLegacy
	}

	if value, found := version.NetworkSettings[e2eeAllowedModesSetting]; found {
		entries, ok := value.([]any)
		if !ok {
			return nil, fmt.Errorf("network setting %s is a %T, expected a list", e2eeAllowedModesSetting, value)
		}
		result.allowedModes = make([]string, 0, len(entries))
		for _, entry := range entries {
			mode, ok := entry.(string)
			if !ok {
				return nil, fmt.Errorf("network setting %s holds a %T, expected a string", e2eeAllowedModesSetting, entry)
			}
			result.allowedModes = append(result.allowedModes, mode)
		}
	}

	return result, nil
}

// supportedModes returns the modes in implemented that the network allows, in the order of
// implemented. It returns nil when controllerCapable is false.
func (self *e2eeSettings) supportedModes(implemented []string) []string {
	if !self.controllerCapable {
		return nil
	}

	var result []string
	for _, mode := range implemented {
		if slices.Contains(self.allowedModes, mode) {
			result = append(result, mode)
		}
	}
	return result
}

// e2eeCertificate returns the certificate this client presents for E2EE. It returns the
// certificate of the credentials when that is usable for E2EE. Otherwise it returns the API
// Session Certificate, requesting one when none is stored. It returns an error when neither is
// usable.
func (self *CtrlClient) e2eeCertificate(settings *e2eeSettings, now time.Time) (*tls.Certificate, error) {
	apiSession := self.GetCurrentApiSession()
	if apiSession == nil {
		return nil, errors.New("no API Session to select an E2EE certificate for")
	}

	endpoint := "identity/" + apiSession.GetIdentityId()
	roots := self.TlsAwareTransport.GetTlsClientConfig().RootCAs

	if idProvider, ok := self.Credentials.(apis.IdentityProvider); ok {
		if cert := idProvider.GetIdentity().Cert(); cert != nil {
			err := checkUsableTlsCertificate(cert, roots, settings.trustDomains, endpoint, now)
			if err == nil {
				return cert, nil
			}
			pfxlog.Logger().WithError(err).Debug("the certificate of the credentials is not usable for E2EE, using an API Session Certificate")
		}
	}

	chain, err := self.ensureApiSessionCertificate()
	if err != nil {
		return nil, fmt.Errorf("could not get an API Session Certificate for E2EE: %w", err)
	}

	if err = e2ee.CheckUsableCertificate(chain, roots, settings.trustDomains, endpoint, now); err != nil {
		return nil, fmt.Errorf("the API Session Certificate is not usable for E2EE: %w", err)
	}

	cert := &tls.Certificate{PrivateKey: self.GetApiSessionPrivateKey(), Leaf: chain[0]}
	for _, entry := range chain {
		cert.Certificate = append(cert.Certificate, entry.Raw)
	}
	return cert, nil
}

// checkUsableTlsCertificate applies e2ee.CheckUsableCertificate to the chain of cert.
func checkUsableTlsCertificate(cert *tls.Certificate, roots *x509.CertPool, trustDomains []string, endpoint string, now time.Time) error {
	chain := make([]*x509.Certificate, 0, len(cert.Certificate))
	for _, der := range cert.Certificate {
		parsed, err := x509.ParseCertificate(der)
		if err != nil {
			return fmt.Errorf("could not parse the certificate chain: %w", err)
		}
		chain = append(chain, parsed)
	}

	return e2ee.CheckUsableCertificate(chain, roots, trustDomains, endpoint, now)
}

// readControllerKeySet returns the JSON Web Key Set document of a controller in the transport
// pool. It trusts the controller by the TLS configuration of the client.
func (self *CtrlClient) readControllerKeySet() ([]byte, error) {
	result, err := self.AuthEnabledApi.GetClientTransportPool().TryTransportForF(func(transport *apis.ApiClientTransport) (any, error) {
		return readKeySetDocument(self.HttpClient, "https://"+transport.ApiUrl.Host+controllerKeySetPath)
	})
	if err != nil {
		return nil, err
	}

	return result.([]byte), nil
}

// readKeySetDocument returns the body of a GET of keySetUrl, up to controllerKeySetSizeLimit.
func readKeySetDocument(client *http.Client, keySetUrl string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(context.Background(), controllerKeySetTimeout)
	defer cancel()

	request, err := http.NewRequestWithContext(ctx, http.MethodGet, keySetUrl, nil)
	if err != nil {
		return nil, err
	}

	response, err := client.Do(request)
	if err != nil {
		return nil, err
	}
	defer func() { _ = response.Body.Close() }()

	if response.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("the controller key set request returned status %d", response.StatusCode)
	}

	document, err := io.ReadAll(io.LimitReader(response.Body, controllerKeySetSizeLimit+1))
	if err != nil {
		return nil, err
	}
	if len(document) > controllerKeySetSizeLimit {
		return nil, fmt.Errorf("the controller key set is larger than %d bytes", controllerKeySetSizeLimit)
	}

	return document, nil
}

// implementedE2EEModes holds the E2EE modes this SDK implements.
var implementedE2EEModes = []string{e2ee.ModeTls13, e2ee.ModeLibsodium}

// e2eeState holds what a context keeps between dials and binds to negotiate E2EE: the E2EE
// settings of the network and the controller key set.
type e2eeState struct {
	lock     sync.Mutex
	settings *e2eeSettings
	keySet   *e2ee.KeySet

	// settingsForgotten is when forgetSettings last dropped the kept settings.
	settingsForgotten time.Time

	// now returns the current time. Nil means time.Now.
	now func() time.Time
}

// e2eeSettingsRecheckInterval is the least time between two loads of the E2EE settings that
// denied dials and binds cause.
const e2eeSettingsRecheckInterval = 2 * time.Second

// currentTime returns the time now gives, or time.Now when now is nil.
func (self *e2eeState) currentTime() time.Time {
	if self.now != nil {
		return self.now()
	}
	return time.Now()
}

// getSettings returns the kept E2EE settings. It calls load when none are kept.
func (self *e2eeState) getSettings(load func() (*e2eeSettings, error)) (*e2eeSettings, error) {
	self.lock.Lock()
	defer self.lock.Unlock()

	if self.settings != nil {
		return self.settings, nil
	}

	settings, err := load()
	if err != nil {
		return nil, err
	}
	self.settings = settings
	return settings, nil
}

// forgetSettings drops the kept E2EE settings, so the next getSettings loads them again. It
// does nothing within e2eeSettingsRecheckInterval of the last drop, which limits how often
// denied dials and binds make the SDK request the settings.
func (self *e2eeState) forgetSettings() {
	self.lock.Lock()
	defer self.lock.Unlock()

	now := self.currentTime()
	if !self.settingsForgotten.IsZero() && now.Sub(self.settingsForgotten) < e2eeSettingsRecheckInterval {
		return
	}
	self.settings = nil
	self.settingsForgotten = now
}

// forgetSettingsNow drops the kept E2EE settings whenever they were last dropped. It is for a
// router that reports the settings changed.
func (self *e2eeState) forgetSettingsNow() {
	self.lock.Lock()
	defer self.lock.Unlock()

	self.settings = nil
	self.settingsForgotten = self.currentTime()
}

// getKeySet returns the kept controller key set. It creates one that gets its document from
// read when none is kept.
func (self *e2eeState) getKeySet(read func() ([]byte, error)) *e2ee.KeySet {
	self.lock.Lock()
	defer self.lock.Unlock()

	if self.keySet == nil {
		self.keySet = e2ee.NewKeySet(read)
	}
	return self.keySet
}

// isE2EESettingsDenial reports whether err is a denial that an edge router or a controller
// gives an endpoint whose E2EE settings differ from the network's.
func isE2EESettingsDenial(err error) bool {
	return errors.Is(err, edge.ErrE2eeNoSupportedMode) ||
		errors.Is(err, edge.ErrE2eeNoCommonMode) ||
		errors.Is(err, edge.ErrE2eeLegacyNotAllowed)
}

// newE2EENegotiation returns what a dial or a bind of the service offers for E2EE. It offers
// the implemented modes the network allows when cert is not nil, and no modes otherwise. It
// returns nil when the controller does not implement E2EE. The handshake timeout comes from
// options.
func newE2EENegotiation(settings *e2eeSettings, implemented []string, serviceId string, identityId string, cert *tls.Certificate, roots *x509.CertPool, keyfunc jwt.Keyfunc, options *Options) *e2ee.Negotiation {
	if !settings.controllerCapable {
		return nil
	}

	negotiation := &e2ee.Negotiation{
		AllowLegacy:      settings.allowLegacy,
		Endpoint:         "identity/" + identityId,
		ServiceId:        serviceId,
		Certificate:      cert,
		Roots:            roots,
		TrustDomains:     settings.trustDomains,
		HandshakeTimeout: options.E2EEHandshakeTimeout,
		Keyfunc:          keyfunc,
	}

	if cert != nil {
		negotiation.SupportedModes = settings.supportedModes(implemented)
	}

	return negotiation
}

// limitE2EEModes returns the modes of implemented that requested lists, in the order of
// implemented. It returns implemented when requested is empty.
func limitE2EEModes(implemented []string, requested []string) []string {
	if len(requested) == 0 {
		return implemented
	}

	var result []string
	for _, mode := range implemented {
		if slices.Contains(requested, mode) {
			result = append(result, mode)
		}
	}
	return result
}

// checkRequestedE2EEModes returns an error that matches edge.ErrE2eeNoSupportedMode when a dial
// or a bind of service is limited to the requested modes and negotiation offers none of them.
// This ensures that a dial or a bind limited to some E2EE modes does not run Legacy E2EE because
// none of them can be offered.
func checkRequestedE2EEModes(negotiation *e2ee.Negotiation, requested []string, service *rest_model.ServiceDetail) error {
	if negotiation == nil || len(requested) == 0 || len(negotiation.SupportedModes) > 0 {
		return nil
	}

	return &edge.ConnError{
		ServiceName: stringz.OrEmpty(service.Name),
		ServiceId:   stringz.OrEmpty(service.ID),
		Cause:       edge.CauseE2eeNoSupportedMode,
		Err:         fmt.Errorf("the E2EE modes are limited to %v and none of them can be offered", requested),
	}
}

// e2eeNegotiation returns what a dial or a bind of service offers for E2EE. A requested that is
// not empty limits the modes offered to the ones it lists. It returns nil, which leaves the dial
// or bind on Legacy E2EE, when this SDK implements no mode, when the controller does not
// implement E2EE, and when the E2EE settings cannot be read. It returns an error when requested
// is not empty and none of its modes can be offered.
func (context *ContextImpl) e2eeNegotiation(service *rest_model.ServiceDetail, requested []string) (*e2ee.Negotiation, error) {
	if len(implementedE2EEModes) == 0 || context.CtrlClt == nil {
		return nil, nil
	}

	logger := pfxlog.Logger().WithField("serviceId", stringz.OrEmpty(service.ID))

	settings, err := context.e2ee.getSettings(context.CtrlClt.loadE2EESettings)
	if err != nil {
		logger.WithError(err).Warn("could not read the E2EE settings, offering no E2EE mode")
		return nil, nil
	}

	apiSession := context.CtrlClt.GetCurrentApiSession()
	if apiSession == nil {
		return nil, nil
	}

	var cert *tls.Certificate
	if settings.controllerCapable {
		if cert, err = context.CtrlClt.e2eeCertificate(settings, time.Now()); err != nil {
			logger.WithError(err).Warn("no certificate usable for E2EE, offering no E2EE mode")
			cert = nil
		}
	}

	keySet := context.e2ee.getKeySet(context.CtrlClt.readControllerKeySet)

	roots := context.CtrlClt.TlsAwareTransport.GetTlsClientConfig().RootCAs

	implemented := limitE2EEModes(implementedE2EEModes, requested)
	negotiation := newE2EENegotiation(settings, implemented, stringz.OrEmpty(service.ID), apiSession.GetIdentityId(), cert, roots, keySet.Keyfunc, context.options)
	if err = checkRequestedE2EEModes(negotiation, requested, service); err != nil {
		return nil, err
	}
	if negotiation != nil && cert != nil {
		negotiation.GetCertificate = context.currentE2EECertificate
		negotiation.GetRoots = context.currentE2EERoots
	}
	return negotiation, nil
}

// currentE2EECertificate returns the certificate this context presents for E2EE.
func (context *ContextImpl) currentE2EECertificate() (*tls.Certificate, error) {
	settings, err := context.e2ee.getSettings(context.CtrlClt.loadE2EESettings)
	if err != nil {
		return nil, err
	}
	return context.CtrlClt.e2eeCertificate(settings, time.Now())
}

// currentE2EERoots returns the root certificates this context verifies an E2EE peer against.
func (context *ContextImpl) currentE2EERoots() *x509.CertPool {
	return context.CtrlClt.TlsAwareTransport.GetTlsClientConfig().RootCAs
}

// loadE2EESettings requests the controller's version and returns the E2EE settings it reports.
// Every call sends a request.
func (self *CtrlClient) loadE2EESettings() (*e2eeSettings, error) {
	result, err := self.API.Informational.ListVersion(informational.NewListVersionParams())
	if err != nil {
		return nil, fmt.Errorf("could not read the controller version: %w", err)
	}
	if result == nil || result.Payload == nil {
		return nil, errors.New("the controller returned no version")
	}

	return newE2EESettings(result.Payload.Data)
}
