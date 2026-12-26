package server

import (
	"context"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"fmt"
	"net"
	"slices"
	"time"

	fapi "go.idfoundry.dev/fapigo"
	"go.idfoundry.dev/fapigo/internal/clientassertion"
	"go.idfoundry.dev/fapigo/internal/mtls"
	"go.idfoundry.dev/fapigo/storage"
)

// matchesRegisteredThumbprint reports whether cert's RFC 8705 §3.1
// x5t#S256 thumbprint equals one of a client's registered
// ExpectedCertificateThumbprints (ClientAuthMethodSelfSignedTLSClientAuth,
// RFC 8705 §2.2).
func matchesRegisteredThumbprint(cert *x509.Certificate, expected []string) bool {
	thumbprint := mtls.Thumbprint(cert)
	return slices.ContainsFunc(expected, func(e string) bool { return e != "" && e == thumbprint })
}

// carriesRegisteredKey reports whether cert's public key is among a
// client's registered CertificateKeyThumbprints, or the client
// registered none (no restriction).
func carriesRegisteredKey(cert *x509.Certificate, registered []string) bool {
	if len(registered) == 0 {
		return true
	}
	thumbprint, err := mtls.PublicKeyThumbprint(cert.PublicKey)
	return err == nil && slices.Contains(registered, thumbprint)
}

// matchesRegisteredSubjectDN reports whether cert's subject equals a
// client's registered ExpectedSubjectDN (ClientAuthMethodTLSClientAuth,
// RFC 8705 §2.1's "tls_client_auth_subject_dn"), in either of two
// forms:
//
//   - the RFC 4514 string of the certificate's own RDN sequence, as
//     encoded (pkix.RDNSequence.String() of RawSubject): exact, keeping
//     every attribute, its order and its RDN grouping;
//   - Go's pkix.Name.String() serialization (crypto/x509.Certificate's
//     Subject.String()), the form earlier versions compared. pkix.Name
//     keeps a single CommonName and SerialNumber, and skips a standard
//     attribute whose value isn't a string, so a subject carrying either
//     more than once, or any non-string value, renders without the
//     others; this form is refused for such a subject rather than
//     matching on a DN that isn't the certificate's.
//
// See storage.RegisteredClientConfig.ExpectedSubjectDN's own doc comment
// for what each form compares.
func matchesRegisteredSubjectDN(cert *x509.Certificate, expected string) bool {
	if expected == "" {
		return false
	}
	var rdns pkix.RDNSequence
	if rest, err := asn1.Unmarshal(cert.RawSubject, &rdns); err == nil && len(rest) == 0 && rdns.String() == expected {
		return true
	}
	return cert.Subject.String() == expected && !subjectStringDropsAttributes(cert.Subject)
}

var (
	oidCommonName   = asn1.ObjectIdentifier{2, 5, 4, 3}
	oidSerialNumber = asn1.ObjectIdentifier{2, 5, 4, 5}
)

// subjectStringDropsAttributes reports whether name.String() leaves out
// attributes of the subject it was parsed from: pkix.Name holds one
// CommonName and one SerialNumber (the last of each), and String renders
// those fields rather than every parsed value; it also skips a standard
// attribute whose value isn't a string (e.g. an OU encoded as an
// INTEGER).
func subjectStringDropsAttributes(name pkix.Name) bool {
	var commonNames, serialNumbers int
	for _, atv := range name.Names {
		if _, ok := atv.Value.(string); !ok {
			return true
		}
		switch {
		case atv.Type.Equal(oidCommonName):
			commonNames++
		case atv.Type.Equal(oidSerialNumber):
			serialNumbers++
		}
	}
	return commonNames > 1 || serialNumbers > 1
}

// matchesRegisteredSANDNS reports whether one of cert's subjectAltName
// dNSName entries exactly equals a client's registered ExpectedSANDNS
// (ClientAuthMethodTLSClientAuthSANDNS, RFC 8705 §2.1's
// "tls_client_auth_san_dns"). No explicit empty-expected guard: expected
// is always client.ExpectedSANDNS() for a client whose ClientAuthMethod
// is this exact value, and storage.RegisteredClient — an opaque type
// with no exported fields, constructible only through the validating
// NewRegisteredClient — structurally guarantees that's never empty; an
// empty comparand also could never spuriously match a real certificate's
// own (never-empty) dNSName entries regardless.
func matchesRegisteredSANDNS(cert *x509.Certificate, expected string) bool {
	for _, name := range cert.DNSNames {
		if name == expected {
			return true
		}
	}
	return false
}

// matchesRegisteredSANURI reports whether one of cert's subjectAltName
// uniformResourceIdentifier entries, serialized via *url.URL.String(),
// exactly equals a client's registered ExpectedSANURI
// (ClientAuthMethodTLSClientAuthSANURI, RFC 8705 §2.1's
// "tls_client_auth_san_uri"). See matchesRegisteredSANDNS's own doc
// comment for why no explicit empty-expected guard is needed.
func matchesRegisteredSANURI(cert *x509.Certificate, expected string) bool {
	for _, u := range cert.URIs {
		if u.String() == expected {
			return true
		}
	}
	return false
}

// matchesRegisteredSANIP reports whether one of cert's subjectAltName
// iPAddress entries equals a client's registered ExpectedSANIP
// (ClientAuthMethodTLSClientAuthSANIP, RFC 8705 §2.1's
// "tls_client_auth_san_ip") — compared as parsed net.IP values, so
// equivalent representations of the same address (e.g. an IPv4 address
// written in its IPv4-in-IPv6 form) still match. No explicit
// parse-failure guard: NewRegisteredClient already validated expected
// parses (and, like matchesRegisteredSANDNS's own doc comment explains,
// guarantees it's never empty either); even if net.ParseIP somehow
// returned nil here, net.IP.Equal against a nil operand returns false
// for every real (non-nil) entry in cert.IPAddresses, the same
// fail-closed outcome an explicit guard would produce.
func matchesRegisteredSANIP(cert *x509.Certificate, expected string) bool {
	expectedIP := net.ParseIP(expected)
	for _, ip := range cert.IPAddresses {
		if ip.Equal(expectedIP) {
			return true
		}
	}
	return false
}

// matchesRegisteredSANEmail reports whether one of cert's
// subjectAltName rfc822Name entries exactly equals a client's
// registered ExpectedSANEmail (ClientAuthMethodTLSClientAuthSANEmail,
// RFC 8705 §2.1's "tls_client_auth_san_email"). See
// matchesRegisteredSANDNS's own doc comment for why no explicit
// empty-expected guard is needed.
func matchesRegisteredSANEmail(cert *x509.Certificate, expected string) bool {
	for _, email := range cert.EmailAddresses {
		if email == expected {
			return true
		}
	}
	return false
}

// isCertificateAuthMethod reports whether method authenticates a client
// with its TLS client certificate (RFC 8705 §2).
func isCertificateAuthMethod(method storage.ClientAuthMethod) bool {
	switch method {
	case storage.ClientAuthMethodSelfSignedTLSClientAuth, storage.ClientAuthMethodTLSClientAuth,
		storage.ClientAuthMethodTLSClientAuthSANDNS, storage.ClientAuthMethodTLSClientAuthSANURI,
		storage.ClientAuthMethodTLSClientAuthSANIP, storage.ClientAuthMethodTLSClientAuthSANEmail:
		return true
	}
	return false
}

// isPKICertificateAuthMethod reports whether method authenticates with a
// CA-issued certificate (RFC 8705 §2.1), whose chain
// Dependencies.ClientCertificateTrust decides how to trust.
func isPKICertificateAuthMethod(method storage.ClientAuthMethod) bool {
	return isCertificateAuthMethod(method) && method != storage.ClientAuthMethodSelfSignedTLSClientAuth
}

// automaticClientAuthMethods is the client authentication methods
// automatic registration may register. Under TrustedClientCAs, which
// verifies every certificate's chain, it's allowed as configured, empty
// meaning every method. Otherwise nothing in this package verifies a
// CA-issued certificate's chain (tls_client_auth and its SAN* siblings),
// and a Relying Party's subject or SAN is public in its metadata, so an
// empty allowed list means every method but those. Under
// ClientCertificateChainVerifiedUpstream (or NoClientCertificateChainTrust)
// naming one explicitly is the opt-in for a deployment whose TLS
// termination verifies the chain; under
// NoPKIClientAuthentication, which refuses them, it's a contradiction,
// refused.
func automaticClientAuthMethods(allowed []storage.ClientAuthMethod, trust ClientCertificateTrust) ([]storage.ClientAuthMethod, error) {
	if trust.chainTrust() == chainVerifiedHere {
		return allowed, nil
	}
	if len(allowed) == 0 {
		return []storage.ClientAuthMethod{
			storage.ClientAuthMethodPrivateKeyJWT,
			storage.ClientAuthMethodSelfSignedTLSClientAuth,
		}, nil
	}
	if trust.chainTrust() != chainNoPKI {
		return allowed, nil
	}
	for _, method := range allowed {
		if isPKICertificateAuthMethod(method) {
			return nil, fmt.Errorf("server: Config.AutomaticRegistration.AllowedClientAuthMethods names %v, which Dependencies.ClientCertificateTrust, NoPKIClientAuthentication{}, refuses", method)
		}
	}
	return allowed, nil
}

// authenticateClientViaCertificate authenticates a client identified by a
// plain client_id form parameter (no client_assertion — the TLS client
// certificate itself is the credential) against its registered
// ClientAuthMethodSelfSignedTLSClientAuth/ClientAuthMethodTLSClientAuth
// identity. Returns a synthesized VerifiedAssertion (zero ExpiresAt)
// rather than a real one, since there is no assertion to verify — every
// authenticateClient call site already discards this return value.
func (s *Server) authenticateClientViaCertificate(ctx context.Context, clientID fapi.ClientID, peerCert *x509.Certificate) (storage.RegisteredClient, clientassertion.VerifiedAssertion, *Error) {
	client, err := s.deps.Clients.ResolveClient(ctx, clientID)
	if err != nil {
		return storage.RegisteredClient{}, clientassertion.VerifiedAssertion{}, unresolvedClientError(ctx, err)
	}
	// A client_id with no other credential is certificate
	// authentication only for a client registered for it. For any other
	// client — private_key_jwt or attestation, say — the request simply
	// carried no credential: answer as for no credentials at all, rather
	// than asking for a certificate the client was never meant to have.
	// These descriptions, and an unknown client's, are kept apart on
	// purpose: see ErrorInvalidClient.
	if !slices.ContainsFunc(client.ClientAuthMethods(), isCertificateAuthMethod) {
		return storage.RegisteredClient{}, clientassertion.VerifiedAssertion{},
			newError(ErrorInvalidClient, 401, "client authentication is required", nil)
	}
	if peerCert == nil {
		return storage.RegisteredClient{}, clientassertion.VerifiedAssertion{},
			newError(ErrorInvalidClient, 401, "a client certificate is required for client authentication", nil)
	}
	if err := checkCertificateEncoding(peerCert); err != nil {
		return storage.RegisteredClient{}, clientassertion.VerifiedAssertion{}, err
	}
	if err := checkCertificateValidity(peerCert, s.deps.Clock.Now(), s.cfg.Limits.MaxClockSkew); err != nil {
		return storage.RegisteredClient{}, clientassertion.VerifiedAssertion{}, err
	}
	if err := s.checkCertificateKey(peerCert, ErrorInvalidClient, 401); err != nil {
		return storage.RegisteredClient{}, clientassertion.VerifiedAssertion{}, err
	}

	if verifyErr := s.verifyClientCertificate(ctx, client, peerCert); verifyErr != nil {
		return storage.RegisteredClient{}, clientassertion.VerifiedAssertion{}, verifyErr
	}

	return client, clientassertion.VerifiedAssertion{ClientID: clientID.String()}, nil
}

// checkCertificateValidity refuses a client certificate outside its
// validity period, notBefore through notAfter inclusive (RFC 5280
// §4.1.2.5), at now, Dependencies.Clock's current time, allowing skew,
// Limits.MaxClockSkew, on both ends. It runs for every certificate-based
// method. Under TrustedClientCAs, crypto/x509's chain verification
// refuses such a certificate too, at now with no allowance; nothing else
// in this package does for ClientAuthMethodSelfSignedTLSClientAuth,
// whose thumbprint match verifies no chain (and whose TLS listener
// can't verify one either), or under
// ClientCertificateChainVerifiedUpstream and
// NoClientCertificateChainTrust.
func checkCertificateValidity(cert *x509.Certificate, now time.Time, skew time.Duration) *Error {
	if now.Before(cert.NotBefore.Add(-skew)) || now.After(cert.NotAfter.Add(skew)) {
		return newError(ErrorInvalidClient, 401, certificateOutsideValidityPeriod, nil)
	}
	return nil
}

// certificateOutsideValidityPeriod describes a client certificate
// refused for being outside its validity period, by
// checkCertificateValidity or by TrustedClientCAs' chain verification.
const certificateOutsideValidityPeriod = "client certificate is outside its validity period"

// verifyClientCertificate dispatches to client's own registered
// ClientAuthMethod's certificate check — split out of
// authenticateClientViaCertificate purely to keep that method's own
// cognitive complexity manageable.
func (s *Server) verifyClientCertificate(ctx context.Context, client storage.RegisteredClient, peerCert *x509.Certificate) *Error {
	var lastErr *Error
	for _, method := range client.ClientAuthMethods() {
		err, certificateBased := s.verifyClientCertificateFor(ctx, method, client, peerCert)
		if !certificateBased {
			continue
		}
		if err == nil {
			return nil
		}
		lastErr = err
	}
	if lastErr == nil {
		return newError(ErrorInvalidClient, 401, "client is not registered for certificate-based client authentication", nil)
	}
	return lastErr
}

// verifyClientCertificateFor checks peerCert against client's
// registration for one certificate-based method, reporting false when
// method isn't certificate-based. A client allowing several such methods
// is authenticated when any one of them matches.
func (s *Server) verifyClientCertificateFor(ctx context.Context, method storage.ClientAuthMethod, client storage.RegisteredClient, peerCert *x509.Certificate) (*Error, bool) {
	switch method {
	case storage.ClientAuthMethodSelfSignedTLSClientAuth:
		if !matchesRegisteredThumbprint(peerCert, client.ExpectedCertificateThumbprints()) {
			return newError(ErrorInvalidClient, 401, "client certificate does not match the registered thumbprint", nil), true
		}
		return nil, true
	case storage.ClientAuthMethodTLSClientAuth:
		return s.verifyChainedFieldMatch(ctx, client, peerCert, matchesRegisteredSubjectDN(peerCert, client.ExpectedSubjectDN())), true
	case storage.ClientAuthMethodTLSClientAuthSANDNS:
		return s.verifyChainedFieldMatch(ctx, client, peerCert, matchesRegisteredSANDNS(peerCert, client.ExpectedSANDNS())), true
	case storage.ClientAuthMethodTLSClientAuthSANURI:
		return s.verifyChainedFieldMatch(ctx, client, peerCert, matchesRegisteredSANURI(peerCert, client.ExpectedSANURI())), true
	case storage.ClientAuthMethodTLSClientAuthSANIP:
		return s.verifyChainedFieldMatch(ctx, client, peerCert, matchesRegisteredSANIP(peerCert, client.ExpectedSANIP())), true
	case storage.ClientAuthMethodTLSClientAuthSANEmail:
		return s.verifyChainedFieldMatch(ctx, client, peerCert, matchesRegisteredSANEmail(peerCert, client.ExpectedSANEmail())), true
	default:
		return nil, false
	}
}

// verifyChainedFieldMatch is the shared shape 5 of
// verifyClientCertificate's 6 ClientAuthMethod cases have: check
// Dependencies.ClientCertificateTrust (see checkChainsToRoot's own doc
// comment), then fieldMatched, the case's own already-computed
// registered-field comparison, then that the certificate carries one of
// client's CertificateKeyThumbprints when it registered any (an
// automatically registered federation RP: OpenID Federation 1.0
// §12.1.1.2 requires its authenticating key to be in its RP JWK Set).
func (s *Server) verifyChainedFieldMatch(ctx context.Context, client storage.RegisteredClient, peerCert *x509.Certificate, fieldMatched bool) *Error {
	if chainErr := s.checkChainsToRoot(ctx, peerCert); chainErr != nil {
		return chainErr
	}
	if !fieldMatched {
		return newError(ErrorInvalidClient, 401, "client certificate subject does not match the registered subject", nil)
	}
	if !carriesRegisteredKey(peerCert, client.CertificateKeyThumbprints()) {
		return newError(ErrorInvalidClient, 401, "client certificate's public key is not one of the client's registered keys", nil)
	}
	return nil
}

// checkChainsToRoot enforces Dependencies.ClientCertificateTrust, at
// Dependencies.Clock's current time — see that field's own doc comment
// for why ClientAuthMethodSelfSignedTLSClientAuth (checked before this
// is ever called) needs no such check.
func (s *Server) checkChainsToRoot(ctx context.Context, peerCert *x509.Certificate) *Error {
	return s.deps.ClientCertificateTrust.verifyChain(ctx, peerCert, s.deps.Clock.Now())
}
