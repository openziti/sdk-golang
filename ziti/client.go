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
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha1"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/go-openapi/strfmt"
	"github.com/golang-jwt/jwt/v5"
	"github.com/google/uuid"
	"github.com/michaelquigley/pfxlog"
	"github.com/openziti/edge-api/rest_client_api_client/authentication"
	"github.com/openziti/edge-api/rest_client_api_client/current_api_session"
	"github.com/openziti/edge-api/rest_client_api_client/current_identity"
	"github.com/openziti/edge-api/rest_client_api_client/informational"
	"github.com/openziti/edge-api/rest_client_api_client/posture_checks"
	"github.com/openziti/edge-api/rest_client_api_client/service"
	"github.com/openziti/edge-api/rest_client_api_client/session"
	"github.com/openziti/edge-api/rest_model"
	"github.com/openziti/edge-api/rest_util"
	"github.com/openziti/foundation/v2/genext"
	nfPem "github.com/openziti/foundation/v2/pem"
	"github.com/openziti/foundation/v2/versions"
	"github.com/openziti/identity"
	apis "github.com/openziti/sdk-golang/v2/edge-apis"
	"github.com/openziti/sdk-golang/v2/ziti/edge/posture"
	"github.com/openziti/transport/v2"
)

// apiSessionCertRetryMax is the longest wait between API Session Certificate renewal requests after
// repeated failures.
const apiSessionCertRetryMax = 5 * time.Minute

// CtrlClient is a stateful version of ZitiEdgeClient that simplifies operations
type CtrlClient struct {
	*apis.ClientApiClient
	Credentials apis.Credentials

	lastServiceUpdate *strfmt.DateTime

	ApiSessionCertificateDetail rest_model.CurrentAPISessionCertificateDetail
	ApiSessionCsr               x509.CertificateRequest
	apiSessionCertLock          sync.Mutex
	apiSessionCertificate       []*x509.Certificate
	apiSessionPrivateKey        *ecdsa.PrivateKey
	apiSessionCertInstance      string

	PostureCache                     *posture.Cache
	ConfigTypes                      []string
	supportsConfigTypesOnServiceList atomic.Bool
	capabilitiesLoaded               atomic.Bool
	lastCapabilitiesAttempt          atomic.Int64
	controllerVersion                atomic.Pointer[versions.SemVer]
}

// RequestTotpToken implements TotpTokenRequestor, exchanging a TOTP code for a TOTP token.
func (self *CtrlClient) RequestTotpToken(code string) <-chan apis.TotpTokenResult {
	totpTokenResultChan := make(chan apis.TotpTokenResult)

	go func() {
		totpToken, err := self.CreateTotpToken(code)

		if err != nil {
			totpTokenResultChan <- apis.TotpTokenResult{
				Err: fmt.Errorf("could not request totp token: %v", err),
			}
			return
		}

		totpTokenResultChan <- apis.TotpTokenResult{
			Token:    *totpToken.Token,
			IssuedAt: time.Time(*totpToken.IssuedAt),
			Err:      nil,
		}
	}()

	return totpTokenResultChan
}

// CreateTotpToken submits a TOTP code to the controller and returns a TOTP token.
func (self *CtrlClient) CreateTotpToken(code string) (*rest_model.TotpToken, error) {
	params := current_api_session.NewCreateTotpTokenParams()
	params.MfaValidation = &rest_model.MfaCode{
		Code: &code,
	}

	response, err := self.API.CurrentAPISession.CreateTotpToken(params, nil)

	if err != nil {
		return nil, err
	}

	return response.Payload.Data, nil
}

func (self *CtrlClient) GetExternalSigners() (rest_model.ClientExternalJWTSignerList, error) {
	response, err := self.API.ExternalJWTSigner.ListExternalJWTSigners(nil)
	if err != nil {
		return nil, err
	}

	return response.Payload.Data, nil
}

// GetCurrentApiSession returns the current cached ApiSession or nil
func (self *CtrlClient) GetCurrentApiSession() apis.ApiSession {
	return self.ClientApiClient.GetCurrentApiSession()
}

// Refresh will contact the controller extending the current ApiSession for legacy API Sessions
func (self *CtrlClient) Refresh() (apis.ApiSession, error) {
	if apiSession := self.GetCurrentApiSession(); apiSession != nil {
		newApiSession, err := self.API.RefreshApiSession(apiSession, self.HttpClient)

		if err != nil {
			return nil, err
		}

		self.ApiSession.Store(&newApiSession)

		return newApiSession, nil
	}

	return nil, errors.New("no api session")
}

// IsServiceListUpdateAvailable will contact the controller to determine if a new set of services are available. Service
// updates could entail gaining/losing service access via policy or runtime authorization revocation due to posture
// checks.
func (self *CtrlClient) IsServiceListUpdateAvailable() (bool, *strfmt.DateTime, error) {
	resp, err := self.API.CurrentAPISession.ListServiceUpdates(current_api_session.NewListServiceUpdatesParams(), self.GetCurrentApiSession())

	if err != nil {
		return true, nil, err
	}

	return self.lastServiceUpdate == nil || !resp.Payload.Data.LastChangeAt.Equal(*self.lastServiceUpdate), resp.Payload.Data.LastChangeAt, nil
}

// Authenticate attempts to authenticate, overwriting any existing ApiSession.
func (self *CtrlClient) Authenticate() (apis.ApiSession, error) {
	var err error

	self.SetApiSessionCertificate(nil)

	apiSession, err := self.ClientApiClient.Authenticate(self.Credentials, self.ConfigTypes)

	if err != nil {
		return nil, rest_util.WrapErr(err)
	}

	_, err = self.GetIdentity()
	if err != nil {
		return nil, rest_util.WrapErr(err)
	}

	return apiSession, nil
}

// AuthenticateMFA handles MFA authentication queries may be provided. AuthenticateMFA allows
// the current identity for their current api session to attempt to pass MFA authentication.
func (self *CtrlClient) AuthenticateMFA(code string) error {
	params := authentication.NewAuthenticateMfaParams()
	params.MfaAuth = &rest_model.MfaCode{
		Code: &code,
	}
	_, err := self.API.Authentication.AuthenticateMfa(params, self.GetCurrentApiSession())

	if err != nil {
		return rest_util.WrapErr(err)
	}

	return nil
}

// SendPostureResponse creates a posture response (some state data the controller has requested) for services. This
// information is used to determine runtime authorization access to services via posture checks.
func (self *CtrlClient) SendPostureResponse(response rest_model.PostureResponseCreate) error {
	params := posture_checks.NewCreatePostureResponseParams()
	params.PostureResponse = response
	_, err := self.API.PostureChecks.CreatePostureResponse(params, self.GetCurrentApiSession())

	if err != nil {
		return rest_util.WrapErr(err)
	}
	return nil
}

// SendPostureResponseBulk provides the same functionality as SendPostureResponse but allows multiple responses
// to be sent in a single request.
func (self *CtrlClient) SendPostureResponseBulk(responses []rest_model.PostureResponseCreate) error {
	if len(responses) == 0 {
		return nil
	}

	params := posture_checks.NewCreatePostureResponseBulkParams()
	params.PostureResponse = responses
	_, err := self.API.PostureChecks.CreatePostureResponseBulk(params, self.GetCurrentApiSession())

	if err != nil {
		return rest_util.WrapErr(err)
	}
	return nil
}

// GetCurrentIdentity returns the rest_model.IdentityDetail for the currently authenticated ApiSession.
func (self *CtrlClient) GetCurrentIdentity() (*rest_model.IdentityDetail, error) {
	params := current_identity.NewGetCurrentIdentityParams()
	resp, err := self.API.CurrentIdentity.GetCurrentIdentity(params, self.GetCurrentApiSession())

	if err != nil {
		return nil, rest_util.WrapErr(err)
	}

	return resp.Payload.Data, nil
}

// GetSession returns the full rest_model.SessionDetail for a specific id. Does not function with JWT backed sessions.
func (self *CtrlClient) GetSession(id string) (*rest_model.SessionDetail, error) {
	params := session.NewDetailSessionParams()
	params.ID = id
	resp, err := self.API.Session.DetailSession(params, self.GetCurrentApiSession())

	if err != nil {
		return nil, rest_util.WrapErr(err)
	}

	self.sanitizeSessionUrls(resp.Payload.Data)
	return resp.Payload.Data, nil
}

func (self *CtrlClient) GetSessionFromJwt(sessionToken string) (*rest_model.SessionDetail, error) {
	parser := jwt.NewParser()
	serviceAccessClaims := &apis.ServiceAccessClaims{}

	_, _, err := parser.ParseUnverified(sessionToken, serviceAccessClaims)

	if err != nil {
		return nil, err
	}

	params := service.NewListServiceEdgeRoutersParams()
	params.SessionToken = &sessionToken
	params.ID = serviceAccessClaims.Subject //service id

	resp, err := self.API.Service.ListServiceEdgeRouters(params, self.GetCurrentApiSession())

	if err != nil {
		return nil, rest_util.WrapErr(err)
	}
	createdAt := strfmt.DateTime(serviceAccessClaims.IssuedAt.Time)
	sessionType := rest_model.DialBind(serviceAccessClaims.Type)

	sessionDetail := &rest_model.SessionDetail{
		BaseEntity: rest_model.BaseEntity{
			Links:     nil,
			CreatedAt: &createdAt,
			ID:        &serviceAccessClaims.ID,
		},
		APISessionID: &serviceAccessClaims.ApiSessionId,
		IdentityID:   &serviceAccessClaims.IdentityId,
		ServiceID:    &serviceAccessClaims.Subject,
		Token:        &sessionToken,
		Type:         &sessionType,
	}

	for _, er := range resp.Payload.Data.EdgeRouters {
		sessionDetail.EdgeRouters = append(sessionDetail.EdgeRouters, &rest_model.SessionEdgeRouter{
			CommonEdgeRouterProperties: *er,
		})
	}

	self.sanitizeSessionUrls(sessionDetail)

	return sessionDetail, nil
}

// GetIdentity returns the identity.Identity used to facilitate authentication. Each identity.Identity instance
// may provide authentication material in the form of x509 certificates and private keys and/or trusted CA pools.
func (self *CtrlClient) GetIdentity() (identity.Identity, error) {
	if idProvider, ok := self.Credentials.(apis.IdentityProvider); ok {
		return idProvider.GetIdentity(), nil
	}

	certs, err := self.ensureApiSessionCertificate()

	if err != nil {
		return nil, fmt.Errorf("could not ensure an API Session certificate is available: %v", err)
	}

	rootCaPool := self.TlsAwareTransport.GetTlsClientConfig().RootCAs
	return identity.NewClientTokenIdentityWithPool(certs, self.GetApiSessionPrivateKey(), rootCaPool), nil
}

// EnsureApiSessionCertificate will create an ApiSessionCertificate if one does not already exist.
func (self *CtrlClient) EnsureApiSessionCertificate() error {
	_, err := self.ensureApiSessionCertificate()

	return err
}

// ensureApiSessionCertificate returns the stored ApiSessionCertificate chain. When none is stored it requests
// one, stores it, and returns it. The returned chain is never empty when the error is nil, even when the
// stored certificate is cleared while it runs.
func (self *CtrlClient) ensureApiSessionCertificate() ([]*x509.Certificate, error) {
	if certs := self.GetApiSessionCertificate(); len(certs) > 0 {
		return certs, nil
	}

	certs, err := self.requestApiSessionCertificate()

	if err != nil {
		return nil, err
	}

	self.SetApiSessionCertificate(certs)

	return certs, nil
}

// NewApiSessionCertificate requests a new ephemeral certificate that may be used with the current ApiSession
// and stores it as the ApiSessionCertificate. It creates the ephemeral private key on first use and reuses it
// for later certificates. The certificate and private key are scoped to the ApiSession used to create them.
func (self *CtrlClient) NewApiSessionCertificate() error {
	certs, err := self.requestApiSessionCertificate()

	if err != nil {
		return err
	}

	self.SetApiSessionCertificate(certs)

	return nil
}

// GetApiSessionCertificate returns the stored ApiSessionCertificate chain, leaf first, or nil when there is
// none. It is safe to call while the context renews the certificate.
func (self *CtrlClient) GetApiSessionCertificate() []*x509.Certificate {
	self.apiSessionCertLock.Lock()
	defer self.apiSessionCertLock.Unlock()

	return self.apiSessionCertificate
}

// GetApiSessionPrivateKey returns the ephemeral private key that every ApiSessionCertificate is issued for,
// or nil when no certificate has been requested yet. It is safe to call while the context renews the
// certificate.
func (self *CtrlClient) GetApiSessionPrivateKey() *ecdsa.PrivateKey {
	self.apiSessionCertLock.Lock()
	defer self.apiSessionCertLock.Unlock()

	return self.apiSessionPrivateKey
}

// SetApiSessionCertificate stores certs, leaf first, as the ApiSessionCertificate. The leaf must be signed
// for the key GetApiSessionPrivateKey returns. It is safe to call while the context renews the certificate.
func (self *CtrlClient) SetApiSessionCertificate(certs []*x509.Certificate) {
	self.apiSessionCertLock.Lock()
	defer self.apiSessionCertLock.Unlock()

	self.apiSessionCertificate = certs
}

// renewApiSessionCertificateIfDue requests a new API Session Certificate when the stored one is due for
// renewal. It sends no request when the credentials supply their own identity, when no certificate is
// stored, or when the stored certificate is not yet due. renewJitter moves the due time as described on
// isApiSessionCertificateDue. A successful request stores the renewed certificate. A failed request leaves
// the stored certificate in place until its NotAfter and stores nil once NotAfter has passed.
func (self *CtrlClient) renewApiSessionCertificateIfDue(renewJitter float64) error {
	if _, ok := self.Credentials.(apis.IdentityProvider); ok {
		return nil
	}

	replaced := self.GetApiSessionCertificate()

	if !isApiSessionCertificateDue(replaced, renewJitter, time.Now()) {
		return nil
	}

	renewed, err := self.requestApiSessionCertificate()

	if err != nil {
		if isApiSessionCertificateExpired(replaced, time.Now()) {
			self.replaceApiSessionCertificate(replaced, nil)
		}

		return err
	}

	self.replaceApiSessionCertificate(replaced, renewed)

	return nil
}

// replaceApiSessionCertificate stores next as the ApiSessionCertificate when the stored certificate is still
// replaced, and reports whether it did. It stores nothing when the stored certificate changed, as that
// certificate belongs to a newer authentication.
func (self *CtrlClient) replaceApiSessionCertificate(replaced, next []*x509.Certificate) bool {
	self.apiSessionCertLock.Lock()
	defer self.apiSessionCertLock.Unlock()

	if len(replaced) == 0 || len(self.apiSessionCertificate) == 0 || self.apiSessionCertificate[0] != replaced[0] {
		return false
	}

	self.apiSessionCertificate = next

	return true
}

// isApiSessionCertificateExpired reports whether now is past the leaf certificate's NotAfter. It reports
// false when there is no certificate.
func isApiSessionCertificateExpired(certs []*x509.Certificate, now time.Time) bool {
	if len(certs) == 0 {
		return false
	}

	return now.After(certs[0].NotAfter)
}

// isApiSessionCertificateDue reports whether the leaf certificate is due for renewal at now. renewJitter is a
// fraction from 0 to 1 that places the due time between two thirds and five sixths of the certificate's
// lifetime: 0 is two thirds, 1 is five sixths. A value outside that range is clamped. It reports false when
// there is no certificate.
func isApiSessionCertificateDue(certs []*x509.Certificate, renewJitter float64, now time.Time) bool {
	if len(certs) == 0 {
		return false
	}

	return isCertificateDue(certs[0], renewJitter, now)
}

// isCertificateDue reports whether a certificate has reached the point in its lifetime where it should be
// replaced. That point is between 2/3rds and 5/6ths of the certificate's lifetime. The jitter value decides
// where: 0 is 2/3rds and 1 is 5/6ths.
func isCertificateDue(cert *x509.Certificate, jitter float64, now time.Time) bool {
	jitter = min(max(jitter, 0), 1)

	lifetime := cert.NotAfter.Sub(cert.NotBefore)
	dueAt := cert.NotBefore.Add(lifetime*2/3 + time.Duration(float64(lifetime/6)*jitter))

	return !now.Before(dueAt)
}

// nextApiSessionCertRetryDelay returns the wait before the next renewal request after a failed one: double
// the previous delay, capped at apiSessionCertRetryMax.
func nextApiSessionCertRetryDelay(previous time.Duration) time.Duration {
	return min(previous*2, apiSessionCertRetryMax)
}

// requestApiSessionCertificate sends a CSR signed by the apiSessionPrivateKey to the controller and returns
// the issued certificate chain. It creates the private key when one doesn't exist.
func (self *CtrlClient) requestApiSessionCertificate() ([]*x509.Certificate, error) {
	self.apiSessionCertLock.Lock()

	if self.apiSessionCertInstance == "" {
		self.apiSessionCertInstance = uuid.NewString()
	}

	if self.apiSessionPrivateKey == nil {
		var err error
		self.apiSessionPrivateKey, err = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)

		if err != nil {
			self.apiSessionCertLock.Unlock()
			return nil, fmt.Errorf("could not generate private key for api session certificate: %v", err)
		}
	}

	privateKey := self.apiSessionPrivateKey
	certInstance := self.apiSessionCertInstance
	self.apiSessionCertLock.Unlock()

	csrTemplate := &x509.CertificateRequest{
		Subject: pkix.Name{
			Organization:       []string{"Ziti SDK"},
			OrganizationalUnit: []string{"golang"},
			CommonName:         "golang-sdk-" + certInstance + "-" + uuid.NewString(),
		},
	}

	csrBytes, err := x509.CreateCertificateRequest(rand.Reader, csrTemplate, privateKey)
	if err != nil {
		panic(err)
	}
	block := &pem.Block{
		Type:    "CERTIFICATE REQUEST",
		Headers: nil,
		Bytes:   csrBytes,
	}
	csrPemString := string(pem.EncodeToMemory(block))

	params := current_api_session.NewCreateCurrentAPISessionCertificateParams()
	params.SessionCertificate = &rest_model.CurrentAPISessionCertificateCreate{
		Csr: &csrPemString,
	}

	resp, err := self.API.CurrentAPISession.CreateCurrentAPISessionCertificate(params, self.GetCurrentApiSession())

	if err != nil {
		return nil, rest_util.WrapErr(err)
	}

	certs := nfPem.PemBytesToCertificates([]byte(*resp.Payload.Data.Certificate))

	if len(certs) == 0 {
		return nil, fmt.Errorf("expected at least 1 certificate creating an API Session Certificate, got 0")
	}

	pfxlog.Logger().Infof("new API Session Certificate: %x", sha1.Sum(certs[0].Raw))

	return certs, nil
}

// ExtendCurrentIdentityAuthenticator requests a new client certificate for the given certificate
// authenticator. It takes a certificate signing request as PEM and returns the new client certificate and CA
// bundle. The new client certificate must be verified with ExtendVerifyCurrentIdentityAuthenticator.
func (self *CtrlClient) ExtendCurrentIdentityAuthenticator(authenticatorId string, csrPem string) (*rest_model.IdentityExtendCerts, error) {
	params := current_api_session.NewExtendCurrentIdentityAuthenticatorParams()
	params.ID = authenticatorId
	params.Extend = &rest_model.IdentityExtendEnrollmentRequest{
		ClientCertCsr: &csrPem,
	}

	resp, err := self.API.CurrentAPISession.ExtendCurrentIdentityAuthenticator(params, self.GetCurrentApiSession())

	if err != nil {
		return nil, rest_util.WrapErr(err)
	}

	if resp.Payload == nil || resp.Payload.Data == nil {
		return nil, errors.New("the controller returned no certificate for the authenticator extension")
	}

	return resp.Payload.Data, nil
}

// ExtendVerifyCurrentIdentityAuthenticator verifies the new client certificate returned by
// ExtendCurrentIdentityAuthenticator. It takes that client certificate as PEM.
func (self *CtrlClient) ExtendVerifyCurrentIdentityAuthenticator(authenticatorId string, clientCertPem string) error {
	params := current_api_session.NewExtendVerifyCurrentIdentityAuthenticatorParams()
	params.ID = authenticatorId
	params.Extend = &rest_model.IdentityExtendValidateEnrollmentRequest{
		ClientCert: &clientCertPem,
	}

	_, err := self.API.CurrentAPISession.ExtendVerifyCurrentIdentityAuthenticator(params, self.GetCurrentApiSession())

	if err != nil {
		return rest_util.WrapErr(err)
	}

	return nil
}

// GetServices will fetch the list of services that the identity of the current ApiSession has access to for dialing
// or binding.
func (self *CtrlClient) GetServices() ([]*rest_model.ServiceDetail, error) {
	params := service.NewListServicesParams()

	pageOffset := int64(0)

	pageLimit := int64(500)
	params.Limit = &pageLimit

	if self.supportsSetOfConfigTypesOnServiceList() {
		params.ConfigTypes = self.ConfigTypes
	}

	var services []*rest_model.ServiceDetail

	for {
		params.Offset = &pageOffset
		resp, err := self.API.Service.ListServices(params, self.GetCurrentApiSession())

		if err != nil {
			return nil, rest_util.WrapErr(err)
		}

		if services == nil {
			services = make([]*rest_model.ServiceDetail, 0, *resp.Payload.Meta.Pagination.TotalCount)
		}

		services = append(services, resp.Payload.Data...)

		pageOffset += pageLimit
		if pageOffset >= *resp.Payload.Meta.Pagination.TotalCount {
			break
		}
	}

	return services, nil
}

// GetService will fetch the specific service requested. If the service doesn't exist,
// nil will be returned
func (self *CtrlClient) GetService(name string) (*rest_model.ServiceDetail, error) {
	params := service.NewListServicesParams()

	filter := fmt.Sprintf(`name="%s"`, name)
	params.Filter = &filter

	resp, err := self.API.Service.ListServices(params, self.GetCurrentApiSession())

	if err != nil {
		return nil, rest_util.WrapErr(err)
	}

	if len(resp.Payload.Data) > 0 {
		return resp.Payload.Data[0], nil
	}

	return nil, nil
}

// GetServiceTerminators returns the client terminator details for a specific service.
func (self *CtrlClient) GetServiceTerminators(svc *rest_model.ServiceDetail, offset int, limit int) ([]*rest_model.TerminatorClientDetail, int, error) {
	params := service.NewListServiceTerminatorsParams()

	pageOffset := int64(offset)
	params.Offset = &pageOffset

	pageLimit := int64(limit)
	params.Limit = &pageLimit

	params.ID = *svc.ID

	resp, err := self.API.Service.ListServiceTerminators(params, self.GetCurrentApiSession())

	if err != nil {
		return nil, 0, rest_util.WrapErr(err)
	}

	return resp.Payload.Data, int(*resp.Payload.Meta.Pagination.TotalCount), nil
}

// CreateSession will attempt to obtain a session token for a specific service id and type.
func (self *CtrlClient) CreateSession(id string, sessionType SessionType) (*rest_model.SessionDetail, error) {
	params := session.NewCreateSessionParams()
	params.Session = &rest_model.SessionCreate{
		ServiceID: id,
		Type:      rest_model.DialBind(sessionType),
	}

	resp, err := self.API.Session.CreateSession(params, self.GetCurrentApiSession())

	if err != nil {
		return nil, rest_util.WrapErr(err)
	}

	self.sanitizeSessionUrls(resp.Payload.Data)
	return resp.Payload.Data, nil
}

// EnrollMfa will attempt to start TOTP MFA enrollment for the currently authenticated identity.
func (self *CtrlClient) EnrollMfa() (*rest_model.DetailMfa, error) {
	enrollMfaParams := current_identity.NewEnrollMfaParams()

	apiSession := self.GetCurrentApiSession()

	_, enrollMfaErr := self.API.CurrentIdentity.EnrollMfa(enrollMfaParams, apiSession)

	if enrollMfaErr != nil {
		return nil, enrollMfaErr
	}

	detailMfaParams := current_identity.NewDetailMfaParams()
	detailMfaResp, detailMfaErr := self.API.CurrentIdentity.DetailMfa(detailMfaParams, apiSession)

	if detailMfaErr != nil {
		return nil, rest_util.WrapErr(detailMfaErr)
	}

	return detailMfaResp.Payload.Data, nil
}

// VerifyMfa will complete a TOTP MFA enrollment created via EnrollMfa.
func (self *CtrlClient) VerifyMfa(code string) error {
	params := current_identity.NewVerifyMfaParams()

	params.MfaValidation = &rest_model.MfaCode{
		Code: &code,
	}

	_, err := self.API.CurrentIdentity.VerifyMfa(params, self.GetCurrentApiSession())

	return rest_util.WrapErr(err)
}

// RemoveMfa will remove the currently enrolled TOTP MFA added by EnrollMfa() and verified by VerifyMfa()
func (self *CtrlClient) RemoveMfa(code string) error {
	params := current_identity.NewDeleteMfaParams()
	params.MfaValidationCode = &code

	_, err := self.API.CurrentIdentity.DeleteMfa(params, self.GetCurrentApiSession())

	return rest_util.WrapErr(err)
}

// sanitizeSessionUrls will transform ER urls to transport friendly URIs and remove
// any addresses that cannot be parsed
func (self *CtrlClient) sanitizeSessionUrls(session *rest_model.SessionDetail) {
	for _, edgeRouter := range session.EdgeRouters {
		self.sanitizeEdgeRouterUrls(&edgeRouter.CommonEdgeRouterProperties)
	}
}

// sanitizeEdgeRouterUrls normalizes the SupportedProtocols map of a single ER, dropping
// any addresses the transport package can't parse.
func (self *CtrlClient) sanitizeEdgeRouterUrls(er *rest_model.CommonEdgeRouterProperties) {
	newUrls := map[string]string{}
	for protocol, url := range er.SupportedProtocols {
		url = strings.Replace(url, "://", ":", 1)
		if _, err := transport.ParseAddress(url); err == nil {
			newUrls[protocol] = url
		} else {
			pfxlog.Logger().WithError(err).Debugf("ignoring address [%s] for router [%s], as it can't be parsed", url, genext.OrDefault(er.Name))
		}
	}
	er.SupportedProtocols = newUrls
}

// capabilitiesRetryInterval bounds how often ensureCtrlCapabilities re-attempts a failed
// capability load, so a controller that never returns a parseable version isn't re-queried
// on every dial.
const capabilitiesRetryInterval = 30 * time.Second

// ensureCtrlCapabilities loads controller capabilities if they haven't loaded yet, throttling
// retries to capabilitiesRetryInterval. A transient failure recovers on a later call; a
// persistent one falls back to the safe V1 path without re-querying the controller per dial.
func (self *CtrlClient) ensureCtrlCapabilities() {
	if self.capabilitiesLoaded.Load() {
		return
	}
	last := self.lastCapabilitiesAttempt.Load()
	now := time.Now().UnixNano()
	if last != 0 && now-last < int64(capabilitiesRetryInterval) {
		return
	}
	// stamp before the call so concurrent dials during a slow load don't pile on
	self.lastCapabilitiesAttempt.Store(now)
	self.loadCtrlCapabilities()
}

// loadCtrlCapabilities fetches and caches the controller version and derived capability flags.
// If the version can't be fetched or parsed, the cache is left unpopulated so a later
// ensureCtrlCapabilities call retries, rather than pinning capabilities based on a transient
// failure.
func (self *CtrlClient) loadCtrlCapabilities() {
	result, _ := self.API.Informational.ListVersion(informational.NewListVersionParams())
	if result != nil && result.Payload != nil && result.Payload.Data != nil {
		if sv, err := versions.ParseSemVer(result.Payload.Data.Version); err == nil {
			self.controllerVersion.Store(sv)
			if sv.Equals(versions.MustParseSemVer("0.0.0")) || sv.CompareTo(versions.MustParseSemVer("1.1.0")) >= 0 {
				self.supportsConfigTypesOnServiceList.Store(true)
			}
			self.capabilitiesLoaded.Store(true)
		}
	}
}

func (self *CtrlClient) supportsSetOfConfigTypesOnServiceList() bool {
	self.ensureCtrlCapabilities()
	return self.supportsConfigTypesOnServiceList.Load()
}

// supportsServiceEdgeRouterList returns true if the controller exposes the sessionless
// GET /services/{id}/edge-routers endpoint on the client API (controller >= 1.0.0). Dev builds
// reporting "0.0.0" are assumed to support it. While the controller version is still unknown
// it returns false, taking the V1 session path; the version load is retried on the next call.
func (self *CtrlClient) supportsServiceEdgeRouterList() bool {
	self.ensureCtrlCapabilities()
	sv := self.controllerVersion.Load()
	if sv == nil {
		return false
	}
	return sv.Equals(versions.MustParseSemVer("0.0.0")) || sv.CompareTo(versions.MustParseSemVer("1.0.0")) >= 0
}

// GetServiceEdgeRouters returns the edge routers the current identity may use to reach the given
// service. It calls the sessionless GET /services/{id}/edge-routers endpoint, which filters by
// the authenticated API-session identity and the provided service id (same logic CreateSession
// would use). No service-session token is required. The endpoint is only available on
// controllers >= 1.0.0; check supportsServiceEdgeRouterList before calling.
func (self *CtrlClient) GetServiceEdgeRouters(serviceId string) ([]*rest_model.CommonEdgeRouterProperties, error) {
	params := service.NewListServiceEdgeRoutersParams()
	params.ID = serviceId

	resp, err := self.API.Service.ListServiceEdgeRouters(params, self.GetCurrentApiSession())
	if err != nil {
		return nil, rest_util.WrapErr(err)
	}

	if resp.Payload == nil || resp.Payload.Data == nil {
		return nil, nil
	}

	ers := resp.Payload.Data.EdgeRouters
	for _, er := range ers {
		self.sanitizeEdgeRouterUrls(er)
	}
	return ers, nil
}

// GetAvailableERs retrieves edge routers accessible to the current identity from the controller.
// Returns detailed router information including supported protocols and connection addresses
// for establishing data plane connections.
func (self *CtrlClient) GetAvailableERs() ([]*rest_model.CurrentIdentityEdgeRouterDetail, error) {
	params := current_identity.NewGetCurrentIdentityEdgeRoutersParams()

	var ers []*rest_model.CurrentIdentityEdgeRouterDetail

	resp, err := self.API.CurrentIdentity.GetCurrentIdentityEdgeRouters(params, self.GetCurrentApiSession())

	if err != nil {
		return nil, rest_util.WrapErr(err)
	}

	ers = make([]*rest_model.CurrentIdentityEdgeRouterDetail, 0, *resp.Payload.Meta.Pagination.TotalCount)

	ers = append(ers, resp.Payload.Data...)

	return ers, nil
}
