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

package e2ee

import (
	"errors"
	"fmt"
)

// ErrorName names an E2EE failure an endpoint raises itself.
type ErrorName string

const (
	// PeerCertificateMissing means the peer presented no certificate.
	PeerCertificateMissing ErrorName = "peer_certificate_missing"

	// PeerCertificateInvalid means the peer's certificate chain failed to parse, is over the
	// chain limit, does not chain to the network, or lacks the usage for the peer's role.
	PeerCertificateInvalid ErrorName = "peer_certificate_invalid"

	// PeerIdentityMismatch means the SPIFFE ID of the peer's certificate is not the endpoint the
	// Circuit JWT names.
	PeerIdentityMismatch ErrorName = "peer_identity_mismatch"

	// PeerNotAuthorized means the Circuit JWT failed a check, or the peer is not bound to the
	// circuit, the service, or the dial nonce the Circuit JWT names.
	PeerNotAuthorized ErrorName = "peer_not_authorized"

	// PeerTokenMissing means the peer's first Data message was not a peer-signed JWT.
	PeerTokenMissing ErrorName = "peer_token_missing"

	// PeerTokenInvalid means the peer-signed JWT failed its signature, algorithm, expiry, mode,
	// role, or public key check.
	PeerTokenInvalid ErrorName = "peer_token_invalid"

	// PeerTokenTimeout means the peer-signed JWT did not arrive within the handshake timeout.
	PeerTokenTimeout ErrorName = "peer_token_timeout"

	// LocalCertificateChainTooLarge means the endpoint's own certificate chain is over the chain
	// limit.
	LocalCertificateChainTooLarge ErrorName = "local_certificate_chain_too_large"

	// LocalCryptoProviderError means a local cryptographic operation failed.
	LocalCryptoProviderError ErrorName = "local_crypto_provider_error"

	// MeshTransportError means the circuit failed underneath the handshake.
	MeshTransportError ErrorName = "mesh_transport_error"

	// TlsVersionNotSupported means the peer will not do TLS 1.3.
	TlsVersionNotSupported ErrorName = "tls_version_not_supported"

	// TlsCipherNotSupported means the endpoints share no acceptable cipher suite.
	TlsCipherNotSupported ErrorName = "tls_cipher_not_supported"

	// TlsAlpnMismatch means the dialer's ALPN value does not carry the dialer and the dial nonce
	// the Circuit JWT names.
	TlsAlpnMismatch ErrorName = "tls_alpn_mismatch"

	// TlsHandshakeTimeout means the TLS handshake did not finish within the handshake timeout.
	TlsHandshakeTimeout ErrorName = "tls_handshake_timeout"

	// TlsProtocolError means a fatal TLS protocol violation.
	TlsProtocolError ErrorName = "tls_protocol_error"

	// TlsRecordAuthenticationFailed means a TLS record failed its authentication.
	TlsRecordAuthenticationFailed ErrorName = "tls_record_authentication_failed"

	// TlsUncleanShutdown means the circuit ended inside a chunk, before the peer closed the TLS
	// connection.
	TlsUncleanShutdown ErrorName = "tls_unclean_shutdown"

	// IdleTimeout means the endpoint closed the connection because it read and wrote no data
	// within the idle timeout.
	IdleTimeout ErrorName = "idle_timeout"
)

// Error is an E2EE failure an endpoint raises itself. It is never sent to the peer.
type Error struct {
	// Name classifies the failure.
	Name ErrorName

	// Err is the underlying cause.
	Err error
}

var _ error = (*Error)(nil)

func (self *Error) Error() string {
	if self.Err == nil {
		return string(self.Name)
	}
	return string(self.Name) + ": " + self.Err.Error()
}

// Unwrap returns the underlying cause.
func (self *Error) Unwrap() error {
	return self.Err
}

// NewError returns an Error named name with err as its cause.
func NewError(name ErrorName, err error) *Error {
	return &Error{Name: name, Err: err}
}

// NameOf returns the name of the first Error in the chain of err, or an empty name when the
// chain holds none.
func NameOf(err error) ErrorName {
	var e2eeErr *Error
	if errors.As(err, &e2eeErr) {
		return e2eeErr.Name
	}
	return ""
}

func newErrorf(name ErrorName, format string, args ...any) *Error {
	return &Error{Name: name, Err: fmt.Errorf(format, args...)}
}
