package server

import (
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"slices"
	"time"

	"go.idfoundry.dev/fapigo/internal/depcheck"
)

// ClientCertificateTrust decides how chain-of-trust for a client
// certificate presented under ClientAuthMethodTLSClientAuth or one of
// its SAN* siblings is established. There is no implicit default —
// New rejects a nil Dependencies.ClientCertificateTrust the same way
// it rejects a nil Dependencies.Revocation, for the same reason:
// declining this package's own chain check must be a conscious,
// visible line of code (NoClientCertificateChainTrust{}), never a
// silently-forgotten field. ClientAuthMethodSelfSignedTLSClientAuth is
// unaffected either way: its thumbprint match already cryptographically
// binds the exact certificate, so it needs no chain trust to begin
// with.
//
// Its implementations are TrustedClientCAs,
// ClientCertificateChainVerifiedUpstream, NoPKIClientAuthentication and
// NoClientCertificateChainTrust. A server with no client using
// ClientAuthMethodTLSClientAuth or a SAN* sibling passes
// NoPKIClientAuthentication{}. Under AssuranceProduction, New refuses
// NoClientCertificateChainTrust.
//
// A struct embedding one of them is a ClientCertificateTrust too, with
// the embedded one's behaviour: nothing it does can be overridden, so
// New treats it as the embedded implementation, under
// AssuranceProduction and in what Metadata and automatic registration
// offer.
type ClientCertificateTrust interface {
	verifyChain(ctx context.Context, cert *x509.Certificate, now time.Time) *Error
	validate() error
	chainTrust() clientChainTrust
}

// clientChainTrust is which of ClientCertificateTrust's implementations
// decides a chain's trust. New reads it through the interface's own
// method rather than a type switch, so a struct embedding an
// implementation is classified as that implementation (whose behaviour
// it has) instead of slipping past a check that names the concrete type.
type clientChainTrust int

const (
	// chainVerifiedHere is TrustedClientCAs.
	chainVerifiedHere clientChainTrust = iota + 1
	// chainVerifiedUpstream is ClientCertificateChainVerifiedUpstream.
	chainVerifiedUpstream
	// chainNoPKI is NoPKIClientAuthentication.
	chainNoPKI
	// chainUntrusted is NoClientCertificateChainTrust.
	chainUntrusted
)

// TrustedClientCAs has this package verify a presented client
// certificate against Roots itself (crypto/x509.Certificate.Verify,
// ExtKeyUsageClientAuth), at Dependencies.Clock's current time, then
// ask Revocation whether it has been revoked. This server only ever
// sees the single leaf certificate a caller extracted (e.g. via
// PeerCertificateFromHTTP), never the full chain a TLS handshake
// presented, so it builds the chain from Intermediates and Roots.
//
// A certificate in Roots is a trust anchor: chain building stops at it,
// and nothing checks whether it has been revoked — revoking one means
// removing it from Roots. For a PKI whose client certificates are
// issued by an intermediate CA, put its root in Roots and the
// intermediate in Intermediates, so the intermediate is part of the
// verified chain and Revocation checks it too. A leaf certificate put
// directly in Roots is its own trust anchor, never checked for
// revocation at all.
//
// A certificate whose chain doesn't verify is refused with
// invalid_client. A certificate in the chain that is outside its
// validity period is described as such: the client certificate as
// "client certificate is outside its validity period", as under every
// ClientCertificateTrust, and an intermediate or root as "a CA
// certificate in the client certificate's chain is outside its validity
// period". Anything else, including a chain crypto/x509 reports only as
// signed by an unknown authority, is "client certificate does not chain
// to a trusted root".
type TrustedClientCAs struct {
	// Roots is required. A nil pool would have crypto/x509 fall back to
	// the system roots, trusting every public CA to issue client
	// certificates, so New rejects it.
	Roots *x509.CertPool

	// Intermediates are CA certificates chains may pass through to
	// reach Roots, without being trusted on their own. Optional.
	Intermediates *x509.CertPool

	// Revocation is required, with no default: pass
	// ClientCertificateCRLs{...}, your own ClientCertificateRevocation
	// (OCSP, for example), or NoClientCertificateRevocationCheck{} to
	// explicitly decline. A certificate's validity period alone can't
	// stop a compromised key before it expires; that's what revocation
	// is for. It's checked whenever a client authenticates with a
	// certificate. An access token already bound to that certificate
	// stays usable at a resource server (resource.Verifier checks the
	// binding, not revocation) until it expires, so keep
	// Limits.AccessTokenLifetime short.
	Revocation ClientCertificateRevocation
}

func (t TrustedClientCAs) verifyChain(ctx context.Context, cert *x509.Certificate, now time.Time) *Error {
	chains, err := cert.Verify(x509.VerifyOptions{
		Roots:         t.Roots,
		Intermediates: t.Intermediates,
		CurrentTime:   now,
		KeyUsages:     []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	})
	if err != nil {
		return chainVerificationError(cert, err)
	}
	_, revErr := checkChainsRevocation(ctx, t.Revocation, chains, now)
	return revocationError(revErr, "client certificate")
}

// chainVerificationError maps err, crypto/x509's refusal to verify
// cert's chain, to invalid_client (401). A certificate outside its
// validity period gets a description saying so: cert itself the one
// checkCertificateValidity gives (crypto/x509 allows no
// Limits.MaxClockSkew), and an intermediate or root CA certificate one
// that names neither the certificate nor its dates. Any other failure
// is "does not chain to a trusted root". err, which names the
// certificate and its dates, is the log-only cause either way.
func chainVerificationError(cert *x509.Certificate, err error) *Error {
	var invalid x509.CertificateInvalidError
	if errors.As(err, &invalid) && invalid.Reason == x509.Expired {
		if invalid.Cert.Equal(cert) {
			return newError(ErrorInvalidClient, 401, certificateOutsideValidityPeriod, err)
		}
		return newError(ErrorInvalidClient, 401, "a CA certificate in the client certificate's chain is outside its validity period", err)
	}
	return newError(ErrorInvalidClient, 401, "client certificate does not chain to a trusted root", err)
}

// checkChainsRevocation asks revocation about each of chains, verified
// chains for one leaf, in turn, and returns the first that passes: a
// certificate is accepted when at least one path from it to a trust
// anchor has nothing revoked (RFC 5280 §6 accepts any valid path). The
// leaf is on every path, so a revoked leaf fails them all; a revoked
// intermediate fails only the paths through it, so a cross-certified
// PKI with a clean alternative path still authenticates. With none
// passing, the error is the first that couldn't decide, if any, since
// that path might have passed — so the request fails closed with
// server_error rather than a revocation the check didn't establish —
// and otherwise the first chain's revocation.
func checkChainsRevocation(ctx context.Context, revocation ClientCertificateRevocation, chains [][]*x509.Certificate, now time.Time) ([]*x509.Certificate, error) {
	var revoked, undecided error
	for _, chain := range chains {
		err := revocation.CheckRevocation(ctx, ClientCertificateRevocationCheck{Chain: slices.Clone(chain), Now: now})
		switch {
		case err == nil:
			return chain, nil
		case errors.Is(err, ErrCertificateRevoked):
			if revoked == nil {
				revoked = err
			}
		case undecided == nil:
			undecided = err
		}
	}
	if undecided != nil {
		return nil, undecided
	}
	if revoked == nil {
		return nil, errors.New("server: no verified certificate chain to check for revocation")
	}
	return nil, revoked
}

// revocationError maps a ClientCertificateRevocation's error for the
// certificate subject names: nil for nil, invalid_client (401) for one
// wrapping ErrCertificateRevoked, and server_error (500) for any other —
// a check that couldn't decide.
func revocationError(err error, subject string) *Error {
	switch {
	case err == nil:
		return nil
	case errors.Is(err, ErrCertificateRevoked):
		return newError(ErrorInvalidClient, 401, subject+" is revoked", err)
	default:
		return newError(ErrorServerError, 500, "failed to check the "+subject+"'s revocation status", err)
	}
}

func (TrustedClientCAs) chainTrust() clientChainTrust { return chainVerifiedHere }

func (t TrustedClientCAs) validate() error {
	if t.Roots == nil {
		return errors.New("trusted client CAs: roots is required")
	}
	if t.Revocation == nil {
		return errors.New("trusted client CAs: revocation is required (pass ClientCertificateCRLs{...} or NoClientCertificateRevocationCheck{} to explicitly decline)")
	}
	// Before Revocation's own validate: a typed nil there (a nil
	// *ClientCertificateCRLs) would panic in it.
	if found, ok := depcheck.FindTypedNil(t, nil); ok {
		return fmt.Errorf("trusted client CAs: %s is a nil %s", found.Name, found.Type)
	}
	if v, ok := t.Revocation.(interface{ validate() error }); ok {
		if err := v.validate(); err != nil {
			return fmt.Errorf("trusted client CAs: %w", err)
		}
	}
	return nil
}

// NoPKIClientAuthentication declares that no client authenticates with a
// CA-issued certificate: ClientAuthMethodTLSClientAuth and its SAN*
// siblings (RFC 8705 §2.1) are refused with invalid_client, whatever a
// client's registration says, and automatic registration (OpenID
// Federation) never registers them, even for a Relying Party that lists
// them in its metadata. ClientAuthMethodSelfSignedTLSClientAuth still
// works: its thumbprint binds the exact certificate, needing no chain
// trust.
//
// It's the right choice for a server with no PKI-authenticated client.
// NoClientCertificateChainTrust would accept such a client's
// certificate unverified: anyone could then present a self-signed
// certificate naming a registered subject or SAN — for an
// automatically registered Relying Party, the one its public metadata
// publishes — and authenticate as that client.
type NoPKIClientAuthentication struct{}

func (NoPKIClientAuthentication) verifyChain(context.Context, *x509.Certificate, time.Time) *Error {
	return newError(ErrorInvalidClient, 401, "this server accepts no CA-issued client certificate (tls_client_auth)", nil)
}

func (NoPKIClientAuthentication) validate() error { return nil }

func (NoPKIClientAuthentication) chainTrust() clientChainTrust { return chainNoPKI }

// ClientCertificateChainVerifiedUpstream declares that every client
// certificate this server is handed has already had its chain verified
// before this package sees it, so this package's own chain-of-trust
// check is skipped while ClientAuthMethodTLSClientAuth and its SAN*
// siblings are still accepted. That holds only when every request
// carrying a client certificate — at the token, PAR, CIBA and every
// other client-authenticating endpoint, and their MTLSEndpoints aliases
// — arrives over a connection whose TLS termination required a
// certificate chaining to the CAs trusted to issue client certificates
// (Go's tls.Config.ClientCAs with ClientAuth RequireAndVerifyClientCert
// or VerifyClientCertIfGiven — never RequestClientCert or
// RequireAnyClientCert, which don't verify), or through a gateway that
// verified it the same way and passes on only certificates it verified.
// Whoever verifies the chain also owns checking revocation.
//
// Declaring it when it isn't true is a mistake this package cannot
// detect: any self-signed certificate whose subject or SAN an attacker
// chose to match a registered client's is accepted as that client. If
// this server can verify the chain itself, pass TrustedClientCAs{...}
// instead; it doesn't depend on how the deployment terminates TLS.
//
// Automatic registration (OpenID Federation) registers those methods
// under it only when AutomaticRegistrationConfig.AllowedClientAuthMethods
// names them, since a Relying Party's subject or SAN is public in its
// metadata.
type ClientCertificateChainVerifiedUpstream struct{}

func (ClientCertificateChainVerifiedUpstream) verifyChain(context.Context, *x509.Certificate, time.Time) *Error {
	return nil
}

func (ClientCertificateChainVerifiedUpstream) validate() error { return nil }

func (ClientCertificateChainVerifiedUpstream) chainTrust() clientChainTrust {
	return chainVerifiedUpstream
}

// NoClientCertificateChainTrust accepts ClientAuthMethodTLSClientAuth and
// its SAN* siblings with no chain-of-trust check at all, here or
// upstream: any self-signed certificate whose subject or SAN matches a
// registered client's authenticates as that client. It's for a
// conformance or development deployment with no CA trust store of its
// own, which has deliberately accepted that risk, and New refuses it
// under AssuranceProduction. A server whose TLS termination verifies
// client certificate chains passes ClientCertificateChainVerifiedUpstream{};
// one that can verify them itself, TrustedClientCAs{...}; one with no
// such client, NoPKIClientAuthentication{}.
//
// Automatic registration (OpenID Federation) registers those methods
// under it only when AutomaticRegistrationConfig.AllowedClientAuthMethods
// names them, as under ClientCertificateChainVerifiedUpstream. Exists so
// declining chain trust requires a conscious, visible line of code, the
// same reason NoRevocation exists.
type NoClientCertificateChainTrust struct{}

func (NoClientCertificateChainTrust) verifyChain(context.Context, *x509.Certificate, time.Time) *Error {
	return nil
}

func (NoClientCertificateChainTrust) validate() error { return nil }

func (NoClientCertificateChainTrust) chainTrust() clientChainTrust { return chainUntrusted }

// checkProductionClientCertificateTrust refuses NoClientCertificateChainTrust,
// by value or pointer or embedded in a struct, under AssuranceProduction.
func checkProductionClientCertificateTrust(trust ClientCertificateTrust) error {
	if trust.chainTrust() == chainUntrusted {
		return errors.New("server: dependencies: client_certificate_trust NoClientCertificateChainTrust{} is not permitted under AssuranceProduction: pass ClientCertificateChainVerifiedUpstream{} when your TLS termination verifies client certificate chains, TrustedClientCAs{...} to verify them here, or NoPKIClientAuthentication{} when no client uses tls_client_auth")
	}
	return nil
}

// ClientCertificateRevocation decides whether a certificate whose chain
// this package has already verified has been revoked: a client
// certificate, for TrustedClientCAs, or an attester's signing
// certificate, for X5CAttesterChain. Implement it for a revocation
// source this package doesn't bundle (OCSP, a revocation service of
// your own); ClientCertificateCRLs covers Certificate Revocation Lists.
type ClientCertificateRevocation interface {
	// CheckRevocation returns nil when no certificate in check.Chain
	// below its trust anchor has been revoked, and an error wrapping
	// ErrCertificateRevoked when one has — the request is refused with
	// invalid_client (401). Any other error means it couldn't decide (no
	// current CRL, an unreachable revocation source, an OCSP responder
	// that didn't answer), and refuses the request with server_error
	// (500): this package fails closed, without telling the client its
	// certificate is revoked when nobody knows. An implementation that
	// would rather accept a certificate whose status it can't currently
	// determine (soft-fail) returns nil itself. It runs on every certificate-authenticated request (for
	// X5CAttesterChain, every attestation-authenticated one), so cache
	// whatever it fetches.
	CheckRevocation(ctx context.Context, check ClientCertificateRevocationCheck) error
}

// ErrCertificateRevoked is what a ClientCertificateRevocation's error
// wraps when a certificate in the chain has been revoked: the request is
// refused with invalid_client (401). Any other error means the status
// couldn't be decided (no current CRL, an unreachable revocation source,
// an OCSP responder that didn't answer) and refuses the request with
// server_error (500) instead of invalid_client.
var ErrCertificateRevoked = errors.New("server: the certificate is revoked")

// ClientCertificateRevocationCheck is what ClientCertificateRevocation
// checks.
type ClientCertificateRevocationCheck struct {
	// Chain is a chain crypto/x509 verified, leaf first, through any
	// of TrustedClientCAs.Intermediates, and ending at the trust anchor
	// from TrustedClientCAs.Roots, so Chain[i+1] issued Chain[i]. Under
	// X5CAttesterChain it is the attester's signing certificate, through
	// the attestation's other "x5c" certificates, to the trust anchor —
	// under AttesterIssuerBoundToAnchor, a chain ending at an anchor
	// bound to the client's attester. When more than one chain verifies
	// (a cross-certified PKI, say), each is checked in turn, in the
	// order crypto/x509 returns them, until one passes: the certificate
	// is accepted when any path from it to a trust anchor has nothing
	// revoked, as RFC 5280 path validation accepts any valid path. Its
	// own revocation fails every path, so it is always refused.
	Chain []*x509.Certificate
	// Now is Dependencies.Clock's current time, the time the chain was
	// verified at.
	Now time.Time
}

// NoClientCertificateRevocationCheck explicitly declines checking
// whether a CA-issued client certificate (or, for X5CAttesterChain, an
// attester certificate) has been revoked: a certificate stays accepted
// until it expires at Dependencies.Clock's time, even if its key is
// compromised. Right for a development or test deployment, or a PKI
// whose certificates are so short-lived that expiry stands in for
// revocation. A ClientAuthMethodSelfSignedTLSClientAuth certificate is
// never checked for revocation, whichever Revocation is chosen: removing
// its thumbprint from the client's registration is what revokes it.
// Exists so declining is a conscious, visible line of code, the same
// reason NoClientCertificateChainTrust exists.
type NoClientCertificateRevocationCheck struct{}

// CheckRevocation implements ClientCertificateRevocation by accepting
// every certificate.
func (NoClientCertificateRevocationCheck) CheckRevocation(context.Context, ClientCertificateRevocationCheck) error {
	return nil
}
