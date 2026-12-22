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
	"crypto/x509"
	"errors"
	"fmt"
	"net/url"
	"slices"
	"strings"
	"time"
)

const (
	spiffeScheme = "spiffe"

	endpointKindIdentity = "identity"
	endpointKindRouter   = "router"

	apiSessionSegment            = "apiSession"
	apiSessionCertificateSegment = "apiSessionCertificate"
)

// CertificateSpiffeId returns the SPIFFE ID of a certificate. The certificate must carry exactly
// one.
func CertificateSpiffeId(cert *x509.Certificate) (*url.URL, error) {
	if cert == nil {
		return nil, errors.New("no certificate")
	}

	var spiffeId *url.URL
	for _, uri := range cert.URIs {
		if uri == nil || uri.Scheme != spiffeScheme {
			continue
		}
		if spiffeId != nil {
			return nil, errors.New("the certificate carries more than one SPIFFE ID")
		}
		spiffeId = uri
	}

	if spiffeId == nil {
		return nil, errors.New("the certificate carries no SPIFFE ID")
	}

	return spiffeId, nil
}

// CertificateEndpoint returns the endpoint a certificate names, as identity/<identity id> or
// router/<router id>, the form the Circuit JWT uses in z_ii and z_ti. The certificate must carry
// exactly one SPIFFE ID. The trust domain of the SPIFFE ID must be in trustDomains. The path
// must be one of the paths a network issues: an identity certificate, an API Session
// Certificate, or a router certificate.
func CertificateEndpoint(cert *x509.Certificate, trustDomains []string) (string, error) {
	spiffeId, err := CertificateSpiffeId(cert)
	if err != nil {
		return "", err
	}

	if spiffeId.User != nil || spiffeId.Port() != "" || spiffeId.RawQuery != "" || spiffeId.ForceQuery || spiffeId.Fragment != "" || spiffeId.Opaque != "" {
		return "", fmt.Errorf("the SPIFFE ID %q holds more than a trust domain and a path", spiffeId.String())
	}

	if spiffeId.Host == "" || !slices.Contains(trustDomains, spiffeId.Host) {
		return "", fmt.Errorf("the trust domain %q of the SPIFFE ID is not one of the network's", spiffeId.Host)
	}

	path := spiffeId.EscapedPath()
	if !strings.HasPrefix(path, "/") {
		return "", fmt.Errorf("the SPIFFE ID path %q is not one a network issues", path)
	}

	segments := strings.Split(path[1:], "/")
	for _, segment := range segments {
		if segment == "" || strings.Contains(segment, "%") {
			return "", fmt.Errorf("the SPIFFE ID path %q is not one a network issues", path)
		}
	}

	switch {
	case len(segments) == 2 && segments[0] == endpointKindIdentity:
	case len(segments) == 2 && segments[0] == endpointKindRouter:
	case len(segments) == 6 && segments[0] == endpointKindIdentity && segments[2] == apiSessionSegment && segments[4] == apiSessionCertificateSegment:
	default:
		return "", fmt.Errorf("the SPIFFE ID path %q is not one a network issues", path)
	}

	return segments[0] + "/" + segments[1], nil
}

// CheckUsableCertificate reports why a certificate chain cannot be used for E2EE, or nil when
// it can. chain holds the leaf first, then its intermediates. The leaf must chain to roots at
// now, carry both the client and the server authentication extended key usage, and name
// endpoint by the rules of CertificateEndpoint.
func CheckUsableCertificate(chain []*x509.Certificate, roots *x509.CertPool, trustDomains []string, endpoint string, now time.Time) error {
	if len(chain) == 0 || chain[0] == nil {
		return errors.New("no certificate")
	}
	if roots == nil {
		return errors.New("no network root certificates to verify the certificate against")
	}

	leaf := chain[0]

	intermediates := x509.NewCertPool()
	for _, intermediate := range chain[1:] {
		if intermediate != nil {
			intermediates.AddCert(intermediate)
		}
	}

	for _, usage := range []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth, x509.ExtKeyUsageServerAuth} {
		if !slices.Contains(leaf.ExtKeyUsage, usage) {
			return fmt.Errorf("the certificate lacks the %s extended key usage", extKeyUsageName(usage))
		}

		_, err := leaf.Verify(x509.VerifyOptions{
			Roots:         roots,
			Intermediates: intermediates,
			CurrentTime:   now,
			KeyUsages:     []x509.ExtKeyUsage{usage},
		})
		if err != nil {
			return fmt.Errorf("the certificate does not chain to the network for %s: %w", extKeyUsageName(usage), err)
		}
	}

	named, err := CertificateEndpoint(leaf, trustDomains)
	if err != nil {
		return err
	}

	if named != endpoint {
		return fmt.Errorf("the certificate names %q, expected %q", named, endpoint)
	}

	return nil
}

func extKeyUsageName(usage x509.ExtKeyUsage) string {
	switch usage {
	case x509.ExtKeyUsageClientAuth:
		return "clientAuth"
	case x509.ExtKeyUsageServerAuth:
		return "serverAuth"
	default:
		return fmt.Sprintf("extended key usage %d", usage)
	}
}
