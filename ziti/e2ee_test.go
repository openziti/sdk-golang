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
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/openziti/edge-api/rest_model"
	"github.com/openziti/sdk-golang/v2/ziti/edge"
	"github.com/openziti/sdk-golang/v2/ziti/edge/e2ee"
	"github.com/stretchr/testify/require"
)

func Test_newE2EESettings(t *testing.T) {
	t.Run("reads the capability and both settings from version JSON", func(t *testing.T) {
		version := &rest_model.Version{}
		err := json.Unmarshal([]byte(`{
			"capabilities": ["OIDC_AUTH", "E2EE"],
			"trustDomains": ["network.example.com", "earlier.example.com"],
			"networkSettings": {"e2ee.allowedModes": ["libsodium", "tls13"], "e2ee.allowLegacy": false}
		}`), version)
		require.NoError(t, err)

		settings, err := newE2EESettings(version)

		require.NoError(t, err)
		require.True(t, settings.controllerCapable)
		require.Equal(t, []string{"network.example.com", "earlier.example.com"}, settings.trustDomains)
		require.Equal(t, []string{"libsodium", "tls13"}, settings.allowedModes, "the network's order must be kept")
		require.False(t, settings.allowLegacy)
	})

	t.Run("a controller without the capability or the settings allows only Legacy E2EE", func(t *testing.T) {
		version := &rest_model.Version{Capabilities: []string{"OIDC_AUTH"}}

		settings, err := newE2EESettings(version)

		require.NoError(t, err)
		require.False(t, settings.controllerCapable)
		require.Nil(t, settings.allowedModes)
		require.True(t, settings.allowLegacy, "a controller that publishes no e2ee.allowLegacy accepts Legacy E2EE")
	})

	t.Run("a controller with the capability and no trust domains is not capable", func(t *testing.T) {
		version := &rest_model.Version{Capabilities: []string{"E2EE"}}

		settings, err := newE2EESettings(version)

		require.NoError(t, err)
		require.False(t, settings.controllerCapable)
	})

	t.Run("a controller with the capability and only an empty trust domain is not capable", func(t *testing.T) {
		version := &rest_model.Version{Capabilities: []string{"E2EE"}, TrustDomains: []string{""}}

		settings, err := newE2EESettings(version)

		require.NoError(t, err)
		require.False(t, settings.controllerCapable)
		require.Empty(t, settings.trustDomains)
	})

	t.Run("a controller with trust domains and no capability is not capable", func(t *testing.T) {
		version := &rest_model.Version{TrustDomains: []string{"network.example.com"}}

		settings, err := newE2EESettings(version)

		require.NoError(t, err)
		require.False(t, settings.controllerCapable)
	})

	t.Run("rejects a missing version", func(t *testing.T) {
		_, err := newE2EESettings(nil)

		require.Error(t, err)
	})

	t.Run("rejects an allowLegacy that is not a boolean", func(t *testing.T) {
		version := &rest_model.Version{NetworkSettings: map[string]any{"e2ee.allowLegacy": "false"}}

		_, err := newE2EESettings(version)

		require.ErrorContains(t, err, "e2ee.allowLegacy")
	})

	t.Run("rejects an allowedModes that is not a list", func(t *testing.T) {
		version := &rest_model.Version{NetworkSettings: map[string]any{"e2ee.allowedModes": "tls13"}}

		_, err := newE2EESettings(version)

		require.ErrorContains(t, err, "e2ee.allowedModes")
	})

	t.Run("rejects an allowedModes entry that is not a string", func(t *testing.T) {
		version := &rest_model.Version{NetworkSettings: map[string]any{"e2ee.allowedModes": []any{"tls13", 7}}}

		_, err := newE2EESettings(version)

		require.ErrorContains(t, err, "e2ee.allowedModes")
	})
}

func Test_checkUsableTlsCertificate(t *testing.T) {
	t.Run("rejects a chain entry that is not a certificate", func(t *testing.T) {
		cert := &tls.Certificate{Certificate: [][]byte{[]byte("not a certificate")}}

		err := checkUsableTlsCertificate(cert, x509.NewCertPool(), []string{"network.example.com"}, "identity/id1", time.Now())

		require.ErrorContains(t, err, "could not parse the certificate chain")
	})

	t.Run("rejects an empty chain", func(t *testing.T) {
		cert := &tls.Certificate{}

		err := checkUsableTlsCertificate(cert, x509.NewCertPool(), []string{"network.example.com"}, "identity/id1", time.Now())

		require.Error(t, err)
	})
}

// keySetHandler answers every request with its status and body.
type keySetHandler struct {
	status int
	body   []byte
}

func (self *keySetHandler) ServeHTTP(w http.ResponseWriter, _ *http.Request) {
	w.WriteHeader(self.status)
	_, _ = w.Write(self.body)
}

func Test_readKeySetDocument(t *testing.T) {
	t.Run("returns the body of a 200 response", func(t *testing.T) {
		server := httptest.NewServer(&keySetHandler{status: http.StatusOK, body: []byte(`{"keys":[]}`)})
		defer server.Close()

		document, err := readKeySetDocument(server.Client(), server.URL+controllerKeySetPath)

		require.NoError(t, err)
		require.Equal(t, `{"keys":[]}`, string(document))
	})

	t.Run("rejects a response that is not a 200", func(t *testing.T) {
		server := httptest.NewServer(&keySetHandler{status: http.StatusNotFound, body: []byte(`{"keys":[]}`)})
		defer server.Close()

		_, err := readKeySetDocument(server.Client(), server.URL+controllerKeySetPath)

		require.ErrorContains(t, err, "404")
	})

	t.Run("rejects a body over the size limit", func(t *testing.T) {
		server := httptest.NewServer(&keySetHandler{status: http.StatusOK, body: make([]byte, controllerKeySetSizeLimit+1)})
		defer server.Close()

		_, err := readKeySetDocument(server.Client(), server.URL+controllerKeySetPath)

		require.ErrorContains(t, err, "larger than")
	})

	t.Run("rejects a server whose certificate the client does not trust", func(t *testing.T) {
		server := httptest.NewTLSServer(&keySetHandler{status: http.StatusOK, body: []byte(`{"keys":[]}`)})
		defer server.Close()

		_, err := readKeySetDocument(&http.Client{}, server.URL+controllerKeySetPath)

		require.Error(t, err)
	})
}

func Test_e2eeSettings_supportedModes(t *testing.T) {
	t.Run("returns the implemented modes the network allows", func(t *testing.T) {
		settings := &e2eeSettings{controllerCapable: true, allowedModes: []string{"custom", "libsodium"}}

		modes := settings.supportedModes([]string{"tls13", "libsodium"})

		require.Equal(t, []string{"libsodium"}, modes)
	})

	t.Run("returns nothing when no implemented mode is allowed", func(t *testing.T) {
		settings := &e2eeSettings{controllerCapable: true, allowedModes: []string{"custom"}}

		modes := settings.supportedModes([]string{"tls13", "libsodium"})

		require.Empty(t, modes)
	})

	t.Run("returns nothing when the controller lacks the E2EE capability", func(t *testing.T) {
		settings := &e2eeSettings{allowedModes: []string{"tls13"}}

		modes := settings.supportedModes([]string{"tls13"})

		require.Empty(t, modes)
	})
}

func Test_limitE2EEModes(t *testing.T) {
	t.Run("returns every implemented mode when none is requested", func(t *testing.T) {
		modes := limitE2EEModes([]string{"tls13", "libsodium"}, nil)

		require.Equal(t, []string{"tls13", "libsodium"}, modes)
	})

	t.Run("returns only the implemented modes that are requested", func(t *testing.T) {
		modes := limitE2EEModes([]string{"tls13", "libsodium"}, []string{"libsodium", "custom"})

		require.Equal(t, []string{"libsodium"}, modes)
	})

	t.Run("returns nothing when no requested mode is implemented", func(t *testing.T) {
		modes := limitE2EEModes([]string{"tls13", "libsodium"}, []string{"custom"})

		require.Empty(t, modes)
	})
}

func Test_checkRequestedE2EEModes(t *testing.T) {
	t.Run("returns an error that matches edge.ErrE2eeNoSupportedMode when no requested mode is offered", func(t *testing.T) {
		negotiation := &e2ee.Negotiation{}
		serviceId := "service1"
		serviceName := "service one"
		service := &rest_model.ServiceDetail{Name: &serviceName}
		service.ID = &serviceId

		err := checkRequestedE2EEModes(negotiation, []string{"tls13"}, service)

		require.ErrorIs(t, err, edge.ErrE2eeNoSupportedMode)
		var connErr *edge.ConnError
		require.ErrorAs(t, err, &connErr)
		require.Equal(t, "service1", connErr.ServiceId)
		require.Equal(t, "service one", connErr.ServiceName)
		require.ErrorContains(t, err, "[tls13]")
	})

	t.Run("returns nil when a requested mode is offered", func(t *testing.T) {
		negotiation := &e2ee.Negotiation{SupportedModes: []string{"tls13"}}

		err := checkRequestedE2EEModes(negotiation, []string{"tls13", "libsodium"}, &rest_model.ServiceDetail{})

		require.NoError(t, err)
	})

	t.Run("returns nil when no mode is requested", func(t *testing.T) {
		err := checkRequestedE2EEModes(&e2ee.Negotiation{}, nil, &rest_model.ServiceDetail{})

		require.NoError(t, err)
	})

	t.Run("returns nil when the controller does not implement E2EE", func(t *testing.T) {
		err := checkRequestedE2EEModes(nil, []string{"tls13"}, &rest_model.ServiceDetail{})

		require.NoError(t, err)
	})
}

func Test_newE2EENegotiation(t *testing.T) {
	t.Run("offers the implemented modes the network allows", func(t *testing.T) {
		settings := &e2eeSettings{controllerCapable: true, allowedModes: []string{"libsodium"}, allowLegacy: false}

		negotiation := newE2EENegotiation(settings, []string{"tls13", "libsodium"}, "service1", "identity1", &tls.Certificate{}, nil, nil, &Options{})

		require.Equal(t, []string{"libsodium"}, negotiation.SupportedModes)
		require.False(t, negotiation.AllowLegacy)
		require.Equal(t, "identity/identity1", negotiation.Endpoint)
		require.Equal(t, "service1", negotiation.ServiceId)
	})

	t.Run("offers no mode without a usable certificate", func(t *testing.T) {
		settings := &e2eeSettings{controllerCapable: true, allowedModes: []string{"libsodium"}, allowLegacy: true}

		negotiation := newE2EENegotiation(settings, []string{"libsodium"}, "service1", "identity1", nil, nil, nil, &Options{})

		require.Empty(t, negotiation.SupportedModes)
		require.True(t, negotiation.AllowLegacy)
	})

	t.Run("returns nothing when the controller lacks the E2EE capability", func(t *testing.T) {
		settings := &e2eeSettings{allowedModes: []string{"libsodium"}, allowLegacy: true}

		negotiation := newE2EENegotiation(settings, []string{"libsodium"}, "service1", "identity1", &tls.Certificate{}, nil, nil, &Options{})

		require.Nil(t, negotiation)
	})

	t.Run("uses the E2EE handshake timeout of the options", func(t *testing.T) {
		settings := &e2eeSettings{controllerCapable: true, allowedModes: []string{"libsodium"}, allowLegacy: true}
		options := &Options{E2EEHandshakeTimeout: 3 * time.Second}

		negotiation := newE2EENegotiation(settings, []string{"libsodium"}, "service1", "identity1", &tls.Certificate{}, nil, nil, options)

		require.Equal(t, 3*time.Second, negotiation.HandshakeTimeout)
	})
}

// testClock returns the time a test sets.
type testClock struct {
	now time.Time
}

func (self *testClock) Now() time.Time {
	return self.now
}

// settingsLoader counts the loads of E2EE settings and returns a new value for each.
type settingsLoader struct {
	calls int
	err   error
}

func (self *settingsLoader) load() (*e2eeSettings, error) {
	self.calls++
	if self.err != nil {
		return nil, self.err
	}
	return &e2eeSettings{controllerCapable: true}, nil
}

func Test_e2eeState(t *testing.T) {
	t.Run("loads the settings once and keeps them", func(t *testing.T) {
		state := &e2eeState{}
		loader := &settingsLoader{}
		first, err := state.getSettings(loader.load)
		require.NoError(t, err)

		second, err := state.getSettings(loader.load)

		require.NoError(t, err)
		require.Same(t, first, second)
		require.Equal(t, 1, loader.calls)
	})

	t.Run("loads the settings again after they are forgotten", func(t *testing.T) {
		state := &e2eeState{}
		loader := &settingsLoader{}
		first, err := state.getSettings(loader.load)
		require.NoError(t, err)
		state.forgetSettings()

		second, err := state.getSettings(loader.load)

		require.NoError(t, err)
		require.NotSame(t, first, second)
		require.Equal(t, 2, loader.calls)
	})

	t.Run("keeps the settings when they were forgotten less than the recheck interval ago", func(t *testing.T) {
		clock := &testClock{now: time.Now()}
		state := &e2eeState{now: clock.Now}
		loader := &settingsLoader{}
		state.forgetSettings()
		first, err := state.getSettings(loader.load)
		require.NoError(t, err)
		clock.now = clock.now.Add(e2eeSettingsRecheckInterval - time.Millisecond)
		state.forgetSettings()

		second, err := state.getSettings(loader.load)

		require.NoError(t, err)
		require.Same(t, first, second)
		require.Equal(t, 1, loader.calls)
	})

	t.Run("loads the settings again when they were forgotten the recheck interval ago", func(t *testing.T) {
		clock := &testClock{now: time.Now()}
		state := &e2eeState{now: clock.Now}
		loader := &settingsLoader{}
		state.forgetSettings()
		first, err := state.getSettings(loader.load)
		require.NoError(t, err)
		clock.now = clock.now.Add(e2eeSettingsRecheckInterval)
		state.forgetSettings()

		second, err := state.getSettings(loader.load)

		require.NoError(t, err)
		require.NotSame(t, first, second)
		require.Equal(t, 2, loader.calls)
	})

	t.Run("forgetSettingsNow loads the settings again within the recheck interval", func(t *testing.T) {
		clock := &testClock{now: time.Now()}
		state := &e2eeState{now: clock.Now}
		loader := &settingsLoader{}
		state.forgetSettings()
		first, err := state.getSettings(loader.load)
		require.NoError(t, err)
		state.forgetSettingsNow()

		second, err := state.getSettings(loader.load)

		require.NoError(t, err)
		require.NotSame(t, first, second)
		require.Equal(t, 2, loader.calls)
	})

	t.Run("keeps nothing from a failed load", func(t *testing.T) {
		state := &e2eeState{}
		loader := &settingsLoader{err: errors.New("controller unreachable")}
		_, err := state.getSettings(loader.load)
		require.Error(t, err)
		loader.err = nil

		settings, err := state.getSettings(loader.load)

		require.NoError(t, err)
		require.NotNil(t, settings)
		require.Equal(t, 2, loader.calls)
	})

	t.Run("keeps one key set", func(t *testing.T) {
		state := &e2eeState{}
		first := state.getKeySet(nil)

		second := state.getKeySet(nil)

		require.Same(t, first, second)
	})
}

func Test_isE2EESettingsDenial(t *testing.T) {
	t.Run("is true for the E2EE denials of stale settings", func(t *testing.T) {
		for _, cause := range []edge.FailureCause{edge.CauseE2eeNoSupportedMode, edge.CauseE2eeNoCommonMode, edge.CauseE2eeLegacyNotAllowed} {
			err := fmt.Errorf("unable to dial: %w", &edge.ConnError{Cause: cause})

			require.True(t, isE2EESettingsDenial(err), cause.String())
		}
	})

	t.Run("is false for other failures and for no failure", func(t *testing.T) {
		require.False(t, isE2EESettingsDenial(&edge.ConnError{Cause: edge.CauseAccessDenied}))
		require.False(t, isE2EESettingsDenial(&edge.ConnError{Cause: edge.CauseE2eeInvalidDialNonce}))
		require.False(t, isE2EESettingsDenial(nil))
	})
}
