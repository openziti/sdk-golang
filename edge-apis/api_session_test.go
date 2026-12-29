package edge_apis

import (
	"encoding/json"
	"testing"

	"github.com/golang-jwt/jwt/v5"
	"github.com/openziti/edge-api/rest_model"
	"github.com/stretchr/testify/require"
)

func Test_ApiSessionMarshalling(t *testing.T) {

	t.Run("test marshalling", func(t *testing.T) {
		req := require.New(t)
		type testStruct struct {
			ApiSession ApiSessionJsonWrapper `json:"apiSession"`
		}

		test := &testStruct{
			ApiSession: ApiSessionJsonWrapper{
				ApiSession: NewApiSessionOidc("access", "refresh"),
			},
		}

		testJson, err := json.Marshal(test)
		req.NoError(err)

		testUnmarhsal := &testStruct{}

		err = json.Unmarshal(testJson, testUnmarhsal)
		req.NoError(err)
		req.Equal(test.ApiSession.ApiSession.GetToken(), testUnmarhsal.ApiSession.ApiSession.GetToken())
	})
}

func Test_ApiSessionOidcReadsCertExtensionClaims(t *testing.T) {
	req := require.New(t)
	claims := jwt.MapClaims{
		"z_authid": "authenticator-1",
		"z_ice":    true,
		"z_cer":    true,
		"z_ckrr":   true,
		"z_iccc":   true,
	}
	accessToken, err := jwt.NewWithClaims(jwt.SigningMethodHS256, claims).SignedString([]byte("test-secret"))
	req.NoError(err)
	apiSession := NewApiSessionOidc(accessToken, "refresh")

	authenticatorId := apiSession.GetAuthenticatorId()
	isExtendable := apiSession.IsCertExtendable()
	isExtendRequested := apiSession.IsCertExtendRequested()
	isKeyRollRequested := apiSession.IsCertKeyRollRequested()
	isImproper := apiSession.ImproperClientCertChain()

	req.Equal("authenticator-1", authenticatorId, "z_authid must be read as the authenticator id")
	req.True(isExtendable, "z_ice must be read as cert extendable")
	req.True(isExtendRequested, "z_cer must be read as cert extend requested")
	req.True(isKeyRollRequested, "z_ckrr must be read as cert key roll requested")
	req.True(isImproper, "z_iccc must be read as an improper client cert chain")
}

func Test_ApiSessionOidcWithoutCertExtensionClaims(t *testing.T) {
	req := require.New(t)
	accessToken, err := jwt.NewWithClaims(jwt.SigningMethodHS256, jwt.MapClaims{}).SignedString([]byte("test-secret"))
	req.NoError(err)
	apiSession := NewApiSessionOidc(accessToken, "refresh")

	authenticatorId := apiSession.GetAuthenticatorId()
	isExtendable := apiSession.IsCertExtendable()
	isExtendRequested := apiSession.IsCertExtendRequested()
	isKeyRollRequested := apiSession.IsCertKeyRollRequested()
	isImproper := apiSession.ImproperClientCertChain()

	req.Empty(authenticatorId)
	req.False(isExtendable)
	req.False(isExtendRequested)
	req.False(isKeyRollRequested)
	req.False(isImproper)
}

func Test_ApiSessionLegacyReadsCertExtensionDetail(t *testing.T) {
	req := require.New(t)
	authenticatorId := "authenticator-1"
	extendable := true
	apiSession := &ApiSessionLegacy{
		Detail: &rest_model.CurrentAPISessionDetail{
			APISessionDetail: rest_model.APISessionDetail{
				AuthenticatorID:         &authenticatorId,
				IsCertExtendable:        &extendable,
				IsCertExtendRequested:   true,
				IsCertKeyRollRequested:  true,
				ImproperClientCertChain: true,
			},
		},
	}

	gotAuthenticatorId := apiSession.GetAuthenticatorId()
	isExtendable := apiSession.IsCertExtendable()
	isExtendRequested := apiSession.IsCertExtendRequested()
	isKeyRollRequested := apiSession.IsCertKeyRollRequested()
	isImproper := apiSession.ImproperClientCertChain()

	req.Equal("authenticator-1", gotAuthenticatorId)
	req.True(isExtendable)
	req.True(isExtendRequested)
	req.True(isKeyRollRequested)
	req.True(isImproper)
}

func Test_ApiSessionLegacyWithoutCertExtensionDetail(t *testing.T) {
	req := require.New(t)
	apiSession := NewApiSessionLegacy("token")

	authenticatorId := apiSession.GetAuthenticatorId()
	isExtendable := apiSession.IsCertExtendable()
	isExtendRequested := apiSession.IsCertExtendRequested()
	isKeyRollRequested := apiSession.IsCertKeyRollRequested()
	isImproper := apiSession.ImproperClientCertChain()

	req.Empty(authenticatorId)
	req.False(isExtendable)
	req.False(isExtendRequested)
	req.False(isKeyRollRequested)
	req.False(isImproper)
}
