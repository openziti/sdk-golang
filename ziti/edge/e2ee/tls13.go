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
	"crypto/tls"
	"errors"
)

const (
	// ModeTls13 is the name of the tls13 mode.
	ModeTls13 = "tls13"

	tls13AlpnPrefix = "ziti-e2ee/1/"
)

// Role returns the side of the circuit this endpoint is on.
func (self *Circuit) Role() Role {
	return self.offer.role
}

// Tls13Alpn returns the ALPN value of the circuit in the tls13 mode, which carries the dialer
// and the dial nonce the Circuit JWT names.
func (self *Circuit) Tls13Alpn() (string, error) {
	if self.Claims == nil {
		return "", NewError(PeerNotAuthorized, errors.New("the circuit has no Circuit JWT"))
	}
	if self.Claims.DialNonce == "" {
		return "", NewError(PeerNotAuthorized, errors.New("the Circuit JWT carries no dial nonce"))
	}
	return tls13AlpnPrefix + self.Claims.InitiatingIdentity + "/" + self.Claims.DialNonce, nil
}

// Tls13Config returns the TLS configuration this endpoint runs the tls13 mode of the circuit
// with: TLS 1.3 only, this endpoint's certificate, the circuit's ALPN value, no session
// resumption, records of the full size from the first write, and VerifyTls13Peer as the check
// of the peer. A dialer uses it as a TLS client and a host as a TLS server.
func (self *Circuit) Tls13Config() (*tls.Config, error) {
	alpn, err := self.Tls13Alpn()
	if err != nil {
		return nil, err
	}

	cert := self.offer.negotiation.certificate()
	if cert == nil || len(cert.Certificate) == 0 {
		return nil, NewError(LocalCryptoProviderError, errors.New("no certificate to run TLS with"))
	}
	if err = CheckChainLimit(cert.Certificate); err != nil {
		return nil, NewError(LocalCertificateChainTooLarge, err)
	}

	config := &tls.Config{
		MinVersion:                  tls.VersionTLS13,
		MaxVersion:                  tls.VersionTLS13,
		Certificates:                []tls.Certificate{*cert},
		NextProtos:                  []string{alpn},
		SessionTicketsDisabled:      true,
		DynamicRecordSizingDisabled: true,
		ClientAuth:                  tls.RequestClientCert,
		InsecureSkipVerify:          true,
		Time:                        self.offer.negotiation.now,
		VerifyConnection:            self.VerifyTls13Peer,
	}

	return config, nil
}

// VerifyTls13Peer checks the peer of a TLS connection on the circuit: TLS 1.3, the circuit's
// ALPN value, a certificate chain to the network root with the usage of the peer's role, and a
// leaf that names the peer the Circuit JWT names. It also refuses once the Circuit JWT has
// expired. Every failure is an Error.
func (self *Circuit) VerifyTls13Peer(state tls.ConnectionState) error {
	alpn, err := self.Tls13Alpn()
	if err != nil {
		return err
	}

	if state.Version != tls.VersionTLS13 {
		return newErrorf(TlsVersionNotSupported, "the connection runs TLS version %#x", state.Version)
	}
	if state.NegotiatedProtocol != alpn {
		return NewError(TlsAlpnMismatch, errors.New("the negotiated ALPN value is not the one of the circuit"))
	}
	if len(state.PeerCertificates) == 0 {
		return NewError(PeerCertificateMissing, errors.New("the peer presented no certificate"))
	}

	negotiation := self.offer.negotiation
	now := negotiation.now()

	peerRole := RoleHost
	if self.offer.role == RoleHost {
		peerRole = RoleDialer
	}

	if err = verifyPeerChain(state.PeerCertificates, negotiation.roots(), peerRole, now); err != nil {
		return err
	}
	if err = checkPeerIdentity(state.PeerCertificates[0], negotiation.TrustDomains, self.Claims.Peer(self.offer.role)); err != nil {
		return err
	}

	if self.Claims.ExpiresAt == nil || !self.Claims.ExpiresAt.After(now) {
		return NewError(PeerNotAuthorized, errors.New("the Circuit JWT expired before the peer was verified"))
	}

	return nil
}
