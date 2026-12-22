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
	"crypto"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"encoding/asn1"
	"encoding/base64"
	"errors"
	"fmt"
	"math/big"
	"slices"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

const (
	// PeerJwtType is the typ header of a peer-signed JWT.
	PeerJwtType = "ziti-e2ee+jwt"

	// PeerJwtDuration is how long a peer-signed JWT is valid for.
	PeerJwtDuration = 180 * time.Second

	// PeerRoleInitiator is the z_role claim of a dialer's peer-signed JWT.
	PeerRoleInitiator = "initiator"

	// PeerRoleTerminator is the z_role claim of a host's peer-signed JWT.
	PeerRoleTerminator = "terminator"

	// MaxChainCertificates is the most certificates a certificate chain holds, leaf included.
	MaxChainCertificates = 8

	// MaxChainBytes is the most bytes the certificates of a chain add up to, leaf included.
	MaxChainBytes = 32 * 1024

	// PeerPublicKeyBytes is the size of the X25519 public key a peer-signed JWT carries.
	PeerPublicKeyBytes = 32

	peerJwtChainHeader = "x5c"
	peerJwtTypeHeader  = "typ"
)

// peerJwtSigningMethods are the signing methods a peer-signed JWT is accepted with.
var peerJwtSigningMethods = []string{"ES256", "ES384", "ES512", "PS256"}

// PeerClaims are the claims of a peer-signed JWT, which an endpoint of a libsodium circuit signs
// with its certificate to deliver its X25519 public key.
type PeerClaims struct {
	jwt.RegisteredClaims

	// Role is PeerRoleInitiator for a dialer and PeerRoleTerminator for a host.
	Role string `json:"z_role"`

	// Mode is the E2EE mode of the circuit.
	Mode string `json:"z_e2eem"`

	// PublicKey is the signer's X25519 public key, base64url encoded.
	PublicKey string `json:"z_pub"`

	// PeerPublicKey is the dialer's PublicKey, returned by a host. A dialer leaves it empty.
	PeerPublicKey string `json:"z_ppub,omitempty"`

	// DialNonce is the dial nonce of the circuit.
	DialNonce string `json:"z_dn"`

	// CircuitId is the id of the circuit.
	CircuitId string `json:"z_cid"`

	// ServiceId is the id of the service the circuit was created for.
	ServiceId string `json:"z_sid"`

	// Leaf is the certificate that signed the JWT. VerifyPeerJwt sets it.
	Leaf *x509.Certificate `json:"-"`

	// Algorithm is the signing method of the JWT. VerifyPeerJwt sets it.
	Algorithm string `json:"-"`
}

// DecodePublicKey returns the X25519 public key of the claims.
func (self *PeerClaims) DecodePublicKey() ([]byte, error) {
	key, err := base64.RawURLEncoding.DecodeString(self.PublicKey)
	if err != nil {
		return nil, fmt.Errorf("the public key is not base64url: %w", err)
	}
	if len(key) != PeerPublicKeyBytes {
		return nil, fmt.Errorf("the public key is %d bytes, expected %d", len(key), PeerPublicKeyBytes)
	}
	return key, nil
}

// PeerJwt holds what an endpoint puts in the peer-signed JWT it sends.
type PeerJwt struct {
	// Role is the side of the circuit the endpoint is on.
	Role Role

	// Endpoint is the endpoint itself, as the Circuit JWT names it.
	Endpoint string

	// Peer is the endpoint on the other side of the circuit, as the Circuit JWT names it.
	Peer string

	// Mode is the E2EE mode of the circuit.
	Mode string

	// PublicKey is the endpoint's X25519 public key.
	PublicKey []byte

	// PeerPublicKey is the dialer's X25519 public key. Only a host sets it.
	PeerPublicKey []byte

	// DialNonce is the dial nonce of the circuit.
	DialNonce string

	// CircuitId is the id of the circuit.
	CircuitId string

	// ServiceId is the id of the service the circuit was created for.
	ServiceId string

	// Now is the issuance time.
	Now time.Time
}

// CheckChainLimit reports whether a certificate chain, as DER certificates with the leaf first,
// is within MaxChainCertificates and MaxChainBytes.
func CheckChainLimit(chain [][]byte) error {
	if len(chain) > MaxChainCertificates {
		return fmt.Errorf("the certificate chain holds %d certificates, the limit is %d", len(chain), MaxChainCertificates)
	}

	size := 0
	for _, der := range chain {
		size += len(der)
	}
	if size > MaxChainBytes {
		return fmt.Errorf("the certificate chain is %d bytes, the limit is %d", size, MaxChainBytes)
	}

	return nil
}

// SignPeerJwt returns a peer-signed JWT for content, signed with the private key of cert and
// carrying the chain of cert in its x5c header.
func SignPeerJwt(cert *tls.Certificate, content *PeerJwt) (string, error) {
	if cert == nil || len(cert.Certificate) == 0 {
		return "", NewError(LocalCryptoProviderError, errors.New("no certificate to sign the peer-signed JWT with"))
	}

	if err := CheckChainLimit(cert.Certificate); err != nil {
		return "", NewError(LocalCertificateChainTooLarge, err)
	}

	leaf := cert.Leaf
	if leaf == nil {
		var err error
		if leaf, err = x509.ParseCertificate(cert.Certificate[0]); err != nil {
			return "", NewError(LocalCryptoProviderError, fmt.Errorf("could not parse the certificate: %w", err))
		}
	}

	spiffeId, err := CertificateSpiffeId(leaf)
	if err != nil {
		return "", NewError(LocalCryptoProviderError, err)
	}

	signer, ok := cert.PrivateKey.(crypto.Signer)
	if !ok {
		return "", newErrorf(LocalCryptoProviderError, "the private key of type %T cannot sign", cert.PrivateKey)
	}

	method, hash, err := peerJwtSigningMethod(leaf.PublicKey)
	if err != nil {
		return "", NewError(LocalCryptoProviderError, err)
	}

	claims := &PeerClaims{
		RegisteredClaims: jwt.RegisteredClaims{
			Issuer:    spiffeId.String(),
			Subject:   content.Endpoint,
			Audience:  jwt.ClaimStrings{content.Peer},
			IssuedAt:  jwt.NewNumericDate(content.Now),
			ExpiresAt: jwt.NewNumericDate(content.Now.Add(PeerJwtDuration)),
		},
		Role:      peerRoleName(content.Role),
		Mode:      content.Mode,
		PublicKey: base64.RawURLEncoding.EncodeToString(content.PublicKey),
		DialNonce: content.DialNonce,
		CircuitId: content.CircuitId,
		ServiceId: content.ServiceId,
	}
	if len(content.PeerPublicKey) > 0 {
		claims.PeerPublicKey = base64.RawURLEncoding.EncodeToString(content.PeerPublicKey)
	}

	token := jwt.NewWithClaims(method, claims)
	token.Header[peerJwtTypeHeader] = PeerJwtType

	chain := make([]string, 0, len(cert.Certificate))
	for _, der := range cert.Certificate {
		chain = append(chain, base64.StdEncoding.EncodeToString(der))
	}
	token.Header[peerJwtChainHeader] = chain

	signingString, err := token.SigningString()
	if err != nil {
		return "", NewError(LocalCryptoProviderError, err)
	}

	hasher := hash.New()
	hasher.Write([]byte(signingString))
	digest := hasher.Sum(nil)

	var signature []byte
	if key, isEcdsa := leaf.PublicKey.(*ecdsa.PublicKey); isEcdsa {
		signature, err = signEcdsaJws(signer, key, digest, hash)
	} else {
		signature, err = signer.Sign(rand.Reader, digest, &rsa.PSSOptions{SaltLength: rsa.PSSSaltLengthEqualsHash, Hash: hash})
	}
	if err != nil {
		return "", NewError(LocalCryptoProviderError, fmt.Errorf("could not sign the peer-signed JWT: %w", err))
	}

	return signingString + "." + base64.RawURLEncoding.EncodeToString(signature), nil
}

// signEcdsaJws signs digest and returns the signature as the two fixed-size integers a JWS holds.
func signEcdsaJws(signer crypto.Signer, key *ecdsa.PublicKey, digest []byte, hash crypto.Hash) ([]byte, error) {
	der, err := signer.Sign(rand.Reader, digest, hash)
	if err != nil {
		return nil, err
	}

	parsed := struct{ R, S *big.Int }{}
	if _, err = asn1.Unmarshal(der, &parsed); err != nil {
		return nil, fmt.Errorf("could not parse the ECDSA signature: %w", err)
	}

	size := (key.Curve.Params().BitSize + 7) / 8
	signature := make([]byte, 2*size)
	parsed.R.FillBytes(signature[:size])
	parsed.S.FillBytes(signature[size:])
	return signature, nil
}

// peerJwtSigningMethod returns the signing method and hash a peer-signed JWT uses for a leaf
// public key.
func peerJwtSigningMethod(key crypto.PublicKey) (jwt.SigningMethod, crypto.Hash, error) {
	switch typed := key.(type) {
	case *ecdsa.PublicKey:
		switch typed.Curve.Params().BitSize {
		case 256:
			return jwt.SigningMethodES256, crypto.SHA256, nil
		case 384:
			return jwt.SigningMethodES384, crypto.SHA384, nil
		case 521:
			return jwt.SigningMethodES512, crypto.SHA512, nil
		}
		return nil, 0, fmt.Errorf("no peer-signed JWT signing method for an ECDSA key of %d bits", typed.Curve.Params().BitSize)
	case *rsa.PublicKey:
		return jwt.SigningMethodPS256, crypto.SHA256, nil
	}
	return nil, 0, fmt.Errorf("no peer-signed JWT signing method for a key of type %T", key)
}

func peerRoleName(role Role) string {
	if role == RoleDialer {
		return PeerRoleInitiator
	}
	return PeerRoleTerminator
}

// PeerJwtCheck holds what an endpoint expects of the peer-signed JWT it receives.
type PeerJwtCheck struct {
	// Roots holds the network's root certificates.
	Roots *x509.CertPool

	// TrustDomains holds the network's SPIFFE trust domains.
	TrustDomains []string

	// Role is the side of the circuit the peer is on.
	Role Role

	// Peer is the peer, as the Circuit JWT names it.
	Peer string

	// Endpoint is the endpoint that received the JWT, as the Circuit JWT names it.
	Endpoint string

	// Mode is the E2EE mode of the circuit.
	Mode string

	// CircuitId is the id of the circuit.
	CircuitId string

	// ServiceId is the id of the service the circuit was created for.
	ServiceId string

	// DialNonce is the dial nonce of the circuit.
	DialNonce string

	// PublicKey is the X25519 public key the endpoint sent, which a host returns. A host that
	// checks a dialer's JWT leaves it empty.
	PublicKey []byte

	// Now is the time to validate the JWT and its certificate chain at.
	Now time.Time
}

// VerifyPeerJwt verifies a peer-signed JWT: the certificate chain in its x5c header, its
// signature by the leaf of that chain, its registered claims, and its claims against check. It
// returns the claims. Every failure is an Error.
func VerifyPeerJwt(token string, check *PeerJwtCheck) (*PeerClaims, error) {
	if token == "" {
		return nil, NewError(PeerTokenMissing, errors.New("no peer-signed JWT"))
	}
	if check == nil || check.Roots == nil {
		return nil, NewError(PeerCertificateInvalid, errors.New("no network root certificates to verify the peer with"))
	}
	if check.Peer == "" || check.Endpoint == "" || check.Mode == "" || check.CircuitId == "" || check.ServiceId == "" || check.DialNonce == "" {
		return nil, NewError(PeerNotAuthorized, errors.New("the circuit to compare the peer-signed JWT with is incomplete"))
	}

	var leaf *x509.Certificate
	keyFunc := func(parsed *jwt.Token) (any, error) {
		var err error
		leaf, err = verifyPeerJwtChain(parsed, check)
		if err != nil {
			return nil, err
		}
		return leaf.PublicKey, nil
	}

	claims := &PeerClaims{}
	parsed, err := jwt.ParseWithClaims(token, claims, keyFunc,
		jwt.WithValidMethods(peerJwtSigningMethods),
		jwt.WithExpirationRequired(),
		jwt.WithIssuedAt(),
		jwt.WithTimeFunc(func() time.Time { return check.Now }),
	)
	if err != nil {
		var e2eeErr *Error
		if errors.As(err, &e2eeErr) {
			return nil, e2eeErr
		}
		if errors.Is(err, jwt.ErrTokenMalformed) {
			return nil, NewError(PeerTokenMissing, err)
		}
		return nil, NewError(PeerTokenInvalid, err)
	}

	if err = checkPeerIdentity(leaf, check.TrustDomains, check.Peer); err != nil {
		return nil, err
	}

	spiffeId, err := CertificateSpiffeId(leaf)
	if err != nil {
		return nil, NewError(PeerIdentityMismatch, err)
	}
	if claims.Issuer != spiffeId.String() {
		return nil, newErrorf(PeerIdentityMismatch, "the peer-signed JWT issuer %q is not the SPIFFE ID of its certificate", claims.Issuer)
	}

	if claims.Subject != check.Peer {
		return nil, newErrorf(PeerNotAuthorized, "the peer-signed JWT is from %q, the Circuit JWT names %q", claims.Subject, check.Peer)
	}
	if len(claims.Audience) != 1 || claims.Audience[0] != check.Endpoint {
		return nil, newErrorf(PeerNotAuthorized, "the peer-signed JWT is not for %q", check.Endpoint)
	}
	if claims.CircuitId != check.CircuitId {
		return nil, newErrorf(PeerNotAuthorized, "the peer-signed JWT is for circuit %q, expected %q", claims.CircuitId, check.CircuitId)
	}
	if claims.ServiceId != check.ServiceId {
		return nil, newErrorf(PeerNotAuthorized, "the peer-signed JWT is for service %q, expected %q", claims.ServiceId, check.ServiceId)
	}
	if claims.DialNonce != check.DialNonce {
		return nil, NewError(PeerNotAuthorized, errors.New("the peer-signed JWT dial nonce is not the one of the circuit"))
	}

	if claims.Role != peerRoleName(check.Role) {
		return nil, newErrorf(PeerTokenInvalid, "the peer-signed JWT role is %q, expected %q", claims.Role, peerRoleName(check.Role))
	}
	if claims.Mode != check.Mode {
		return nil, newErrorf(PeerTokenInvalid, "the peer-signed JWT names mode %q, the circuit runs %q", claims.Mode, check.Mode)
	}
	if _, err = claims.DecodePublicKey(); err != nil {
		return nil, NewError(PeerTokenInvalid, err)
	}

	expectedPeerPublicKey := ""
	if len(check.PublicKey) > 0 {
		expectedPeerPublicKey = base64.RawURLEncoding.EncodeToString(check.PublicKey)
	}
	if claims.PeerPublicKey != expectedPeerPublicKey {
		return nil, NewError(PeerTokenInvalid, errors.New("the peer-signed JWT does not return the public key that was sent"))
	}

	claims.Leaf = leaf
	claims.Algorithm = parsed.Method.Alg()

	return claims, nil
}

// verifyPeerChain verifies a peer's certificate chain, leaf first: the leaf carries the usage
// for role, the side of the circuit the peer is on, and chains to roots at now. A failure is an
// Error named PeerCertificateInvalid.
func verifyPeerChain(chain []*x509.Certificate, roots *x509.CertPool, role Role, now time.Time) error {
	if roots == nil {
		return NewError(PeerCertificateInvalid, errors.New("no network root certificates to verify the peer with"))
	}

	leaf := chain[0]

	usage := x509.ExtKeyUsageClientAuth
	if role == RoleHost {
		usage = x509.ExtKeyUsageServerAuth
	}
	if !slices.Contains(leaf.ExtKeyUsage, usage) {
		return newErrorf(PeerCertificateInvalid, "the peer's certificate lacks the %s extended key usage", extKeyUsageName(usage))
	}

	intermediates := x509.NewCertPool()
	for _, intermediate := range chain[1:] {
		intermediates.AddCert(intermediate)
	}

	_, err := leaf.Verify(x509.VerifyOptions{
		Roots:         roots,
		Intermediates: intermediates,
		CurrentTime:   now,
		KeyUsages:     []x509.ExtKeyUsage{usage},
	})
	if err != nil {
		return NewError(PeerCertificateInvalid, fmt.Errorf("the peer's certificate does not chain to the network: %w", err))
	}

	return nil
}

// checkPeerIdentity checks that leaf names peer, the endpoint the Circuit JWT names. A failure
// is an Error named PeerIdentityMismatch.
func checkPeerIdentity(leaf *x509.Certificate, trustDomains []string, peer string) error {
	named, err := CertificateEndpoint(leaf, trustDomains)
	if err != nil {
		return NewError(PeerIdentityMismatch, err)
	}
	if named != peer {
		return newErrorf(PeerIdentityMismatch, "the peer's certificate names %q, the Circuit JWT names %q", named, peer)
	}
	return nil
}

// verifyPeerJwtChain checks the typ header of a peer-signed JWT and verifies the certificate
// chain in its x5c header: the chain limit, the chain to check.Roots, the usage for the peer's
// role, and that the signing method fits the leaf key. It returns the leaf.
func verifyPeerJwtChain(token *jwt.Token, check *PeerJwtCheck) (*x509.Certificate, error) {
	if typ, _ := token.Header[peerJwtTypeHeader].(string); typ != PeerJwtType {
		return nil, newErrorf(PeerTokenMissing, "the JWT type is %q, expected %q", typ, PeerJwtType)
	}

	encoded, _ := token.Header[peerJwtChainHeader].([]any)
	if len(encoded) == 0 {
		return nil, NewError(PeerCertificateMissing, errors.New("the peer-signed JWT carries no certificate chain"))
	}
	if len(encoded) > MaxChainCertificates {
		return nil, newErrorf(PeerCertificateInvalid, "the certificate chain holds %d certificates, the limit is %d", len(encoded), MaxChainCertificates)
	}

	ders := make([][]byte, 0, len(encoded))
	for _, entry := range encoded {
		text, ok := entry.(string)
		if !ok {
			return nil, NewError(PeerCertificateInvalid, errors.New("the certificate chain holds a value that is not a string"))
		}
		der, err := base64.StdEncoding.DecodeString(text)
		if err != nil {
			return nil, NewError(PeerCertificateInvalid, fmt.Errorf("the certificate chain is not base64: %w", err))
		}
		ders = append(ders, der)
	}

	if err := CheckChainLimit(ders); err != nil {
		return nil, NewError(PeerCertificateInvalid, err)
	}

	chain := make([]*x509.Certificate, 0, len(ders))
	for _, der := range ders {
		cert, err := x509.ParseCertificate(der)
		if err != nil {
			return nil, NewError(PeerCertificateInvalid, fmt.Errorf("could not parse the certificate chain: %w", err))
		}
		chain = append(chain, cert)
	}

	leaf := chain[0]

	if err := verifyPeerChain(chain, check.Roots, check.Role, check.Now); err != nil {
		return nil, err
	}

	method, _, err := peerJwtSigningMethod(leaf.PublicKey)
	if err != nil {
		return nil, NewError(PeerTokenInvalid, err)
	}
	if method.Alg() != token.Method.Alg() {
		return nil, newErrorf(PeerTokenInvalid, "the signing method %s does not fit the peer's certificate key, which needs %s", token.Method.Alg(), method.Alg())
	}

	return leaf, nil
}
