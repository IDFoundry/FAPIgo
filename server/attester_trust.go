package server

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rsa"
	"crypto/x509"
	"errors"
	"fmt"
	"slices"
	"time"

	fapi "go.idfoundry.dev/fapigo"
	"go.idfoundry.dev/fapigo/internal/clientattestation"
	"go.idfoundry.dev/fapigo/internal/depcheck"
	"go.idfoundry.dev/fapigo/internal/jose"
	"go.idfoundry.dev/fapigo/keys"
	"go.idfoundry.dev/fapigo/storage"
)

// AttesterTrust decides how this server establishes the key that
// verifies a client's attestation (OAuth 2.0 Attestation-Based Client
// Authentication — a Wallet Attestation, under HAIP) — Dependencies.
// AttesterTrust, required when Config.AttestationBasedClientAuthentication
// is set. There is deliberately no default: whether attestations are
// trusted by pre-registered keys or by a certificate chain to a trust
// anchor is a choice every deployment makes explicitly, the same stance
// ClientCertificateTrust takes for mTLS.
//
// It can only be one of this package's own implementations:
//
//   - X5CAttesterChain verifies the attestation's "x5c" certificate
//     chain against trust anchors — what HAIP 1.0 §4.4.1 expects;
//   - RegisteredAttesterKeys looks the key up in an AttesterKeySource by
//     the client's registered attester and "kid", ignoring any "x5c".
//
// A deployment customises which anchors to trust — per client, from a
// trust list, refreshed however it likes — through X5CAttesterChain's
// TrustAnchors (an AttesterTrustAnchors) or, under
// AttesterIssuerBoundToAnchor, its Anchors (an AttesterAnchorSource,
// which also binds each anchor to the attesters it may vouch for),
// never by resolving keys itself, so certificate path validation always
// happens here rather than in code that could forget to do it.
//
// A struct embedding X5CAttesterChain or RegisteredAttesterKeys is an
// AttesterTrust too, with the embedded one's behaviour, so New checks it
// as the embedded one: its key or trust-anchor sources included, under
// AssuranceProduction.
type AttesterTrust interface {
	attesterKey(ctx context.Context, s *Server, client storage.RegisteredClient, attestation clientattestation.Attestation) (attesterSigner, error)
	validate() error
	// trustSources is the sources the trust draws from, for the
	// AssuranceProduction checks. A method of the sealed interface, not
	// a type switch, so an embedding struct's sources are still checked.
	trustSources() []namedSource
}

// attesterSigner is what an AttesterTrust establishes for an
// attestation: the key to verify its signature with and, under
// X5CAttesterChain, the verified certificate chains that key comes
// from — each leaf first, ending at the trust anchor, so chain[i+1]
// issued chain[i] — and the ClientCertificateRevocation to check them
// with once the attestation's PoP has verified (checkChainsRevocation:
// one must pass). chain is the first of chains, or, once revocation has
// been checked, the one that passed. chain, chains and revocation are
// nil under RegisteredAttesterKeys.
type attesterSigner struct {
	key        crypto.PublicKey
	chain      []*x509.Certificate
	chains     [][]*x509.Certificate
	revocation ClientCertificateRevocation
}

// RegisteredAttesterKeys verifies a client's attestation with a key
// Keys returns for the client's registered attester
// (storage.RegisteredClient.ExpectedAttesterIssuer), selected by the
// attestation's "kid" (any key with the client's registered attestation
// algorithm when there is no "kid"); when several keys match, up to
// eight are tried, and the one whose signature verifies is used. Any "x5c" header is ignored, not
// validated — so rotating an Attester's signing key means
// re-registering it, and a certificate's expiry or trust status plays
// no part. Use X5CAttesterChain for HAIP's certificate-based trust.
//
// Attester keys come from their own source, keyed by attester, never
// from Dependencies.ClientKeys: a key source that answers by client
// (keys/ephemeral's, or federation's, which returns a relying party's
// own published keys) would hand back a client's own key, and the
// client could attest for itself.
type RegisteredAttesterKeys struct {
	// Keys resolves each attester's verification keys, by its issuer —
	// keys.StaticAttesterKeys, or your own keys.AttesterKeySource.
	// Required; under AssuranceProduction it must declare
	// keys.KeySourceAssurance, as Dependencies.ClientKeys must. New
	// checks every key a keys.StaticAttesterKeys holds, refusing one
	// that could never verify an attestation, an attester with no
	// issuer, and a kid naming two different keys of one attester.
	Keys keys.AttesterKeySource
}

func (r RegisteredAttesterKeys) attesterKey(ctx context.Context, s *Server, client storage.RegisteredClient, attestation clientattestation.Attestation) (attesterSigner, error) {
	alg, kid := client.ClientAttestationAlgorithm(), attestation.KeyID()
	set, err := r.Keys.ResolveAttesterKeys(ctx, keys.AttesterKeyRequest{
		Issuer: client.ExpectedAttesterIssuer(), Algorithm: alg, KeyID: kid,
	})
	if err != nil {
		return attesterSigner{}, err
	}
	candidates, err := verificationKeyCandidates(set, alg, kid, s.minRSAModulusBits())
	if err != nil {
		return attesterSigner{}, err
	}
	// The key is the first candidate whose signature verifies, so a
	// rotation without distinct kids doesn't lock clients out; the full
	// verification, claims included, then runs once with it (see
	// verifyClientAttestation).
	key, err := verifyWithCandidates(candidates, func(pub crypto.PublicKey) (crypto.PublicKey, error) {
		return pub, attestation.VerifySignature(pub, alg)
	})
	if err != nil {
		return attesterSigner{}, err
	}
	return attesterSigner{key: key}, nil
}

func (r RegisteredAttesterKeys) trustSources() []namedSource {
	return []namedSource{{"attester_trust keys", r.Keys}}
}

func (r RegisteredAttesterKeys) validate() error {
	if r.Keys == nil {
		return errors.New("server: dependencies: attester trust: RegisteredAttesterKeys needs Keys, the attesters' own key source (e.g. keys.StaticAttesterKeys)")
	}
	if found, ok := depcheck.FindTypedNil(r, map[string]string{"Keys": "Keys"}); ok {
		return fmt.Errorf("server: dependencies: attester trust: RegisteredAttesterKeys.%s is a nil %s", found.Name, found.Type)
	}
	static, ok := r.Keys.(keys.StaticAttesterKeys)
	if pointer, isPointer := r.Keys.(*keys.StaticAttesterKeys); isPointer {
		static, ok = *pointer, true
	}
	if !ok {
		return nil
	}
	if err := validateStaticAttesterKeys(static); err != nil {
		return fmt.Errorf("server: dependencies: attester trust: RegisteredAttesterKeys.Keys: %w", err)
	}
	return nil
}

// validateStaticAttesterKeys checks, at New, every key a
// keys.StaticAttesterKeys registers, so one that could never verify an
// attestation fails at startup rather than as invalid_client at the
// first attestation it should have verified: an attester without an
// issuer; a key whose PublicKey doesn't suit its Algorithm (nil, a
// private key, an EC point off its curve, an RSA modulus outside 2048
// to 8192 bits, a key of another type, or an unsupported algorithm);
// and one kid naming two different keys of an attester, since the kid
// is how an attestation selects its key.
func validateStaticAttesterKeys(static keys.StaticAttesterKeys) error {
	for issuer, registered := range static {
		if issuer == "" {
			return errors.New("an attester has no issuer")
		}
		if err := validateAttesterKeys(registered); err != nil {
			return fmt.Errorf("attester %q: %w", issuer, err)
		}
	}
	return nil
}

// validateAttesterKeys is validateStaticAttesterKeys for one attester's
// keys.
func validateAttesterKeys(registered []keys.VerificationKey) error {
	for i, k := range registered {
		if _, err := jose.NewJWK(k.PublicKey, k.Algorithm); err != nil {
			return fmt.Errorf("key %d (kid %q): %w", i, k.KeyID, err)
		}
		for j, earlier := range registered[:i] {
			if k.KeyID != "" && earlier.KeyID == k.KeyID && !samePublicKey(earlier.PublicKey, k.PublicKey) {
				return fmt.Errorf("keys %d and %d share kid %q but are different keys", j, i, k.KeyID)
			}
		}
	}
	return nil
}

// samePublicKey reports whether a and b are the same public key. Every
// key jose.NewJWK accepts has an Equal method.
func samePublicKey(a, b crypto.PublicKey) bool {
	equal, ok := a.(interface{ Equal(crypto.PublicKey) bool })
	return ok && equal.Equal(b)
}

// X5CAttesterChain verifies a client's attestation with the key of the
// certificate in its "x5c" header (HAIP 1.0 §4.4.1), after verifying
// that certificate's chain against the anchors TrustAnchors returns for
// the client. An attestation without "x5c" is rejected — there is no
// fallback to "kid", which would let an attestation skip the chain
// check just by omitting it — and "kid" plays no part.
//
// "x5c" must be a single path, in order (RFC 7515 §4.1.6): each
// certificate is named as the issuer of the one before it, and no two
// share a subject or a public key, except that the last two may be
// cross-certificates of one CA (one subject and key, different issuers). Every "x5c" certificate holding an
// RSA key must hold one of at most 4096 bits with exponent 65537, the
// limits on any RSA key a caller supplies. All of this is checked before
// any signature, so a chain can't choose how much work verifying it
// costs. Anchors TrustAnchors or
// Anchors return are configured, not sent, and aren't limited.
//
// The signing certificate must:
//
//   - chain to one of the anchors through the other "x5c" certificates,
//     valid at the server's Clock time (not the wall clock);
//   - not be self-signed, even if it is itself an anchor — HAIP keeps
//     the trust anchor out of "x5c" and rejects self-signed signing
//     certificates wherever else it uses x5c, so the signing key can be
//     rotated or revoked without redistributing anchors;
//   - come with intermediates: HAIP 1.0 §4.4.1 has the wallet leave
//     the trust anchor out of "x5c", so an attestation is refused when
//     any other "x5c" certificate is self-signed, or when every
//     verified chain ends at an anchor the wallet sent — one with the
//     subject and public key of an "x5c" certificate, such as an
//     intermediate configured as an anchor, or a re-issued or
//     cross-signed copy of it. One chain ending at an anchor not in
//     "x5c" is enough: with anchors {root, intermediate}, x5c [leaf,
//     intermediate] is accepted, since it verifies on to root and the
//     wallet can't know which of its CAs the server lists;
//   - permit digital signatures, if it restricts key usage at all;
//   - hold a key of the type the client's registered attestation
//     algorithm needs.
//
// No standard extended key usage exists for attestation signing, so
// none is required, but LeafPolicy (DefaultAttesterLeafPolicy unless
// set) refuses a signing certificate issued for another role — TLS
// server or client, OCSP responder, an ISO/IEC 18013-5 or 23220-4
// mdoc role, document signing, SSH — or reachable only through a CA restricted to such
// roles; only the chains it accepts are checked further. Revocation asks whether a certificate in the
// verified chain below its anchor has been revoked, once the
// attestation's PoP has verified; an anchor itself is withdrawn by an
// AttesterTrustAnchors (or AttesterAnchorSource) that tracks a trust
// list and stops returning it. Whether the attestation itself has been
// withdrawn — a single wallet instance revoked through a status list —
// is Dependencies.ClientAttestationStatus's to decide.
//
// A valid chain proves only that some attester certified under an
// anchor signed the attestation, not which one. The attestation's "iss"
// is checked when present against the client's ExpectedAttesterIssuer, but "iss" is
// a claim the attester writes itself, so on its own it binds nothing:
// with anchors shared between attesters — a trust list whose CA
// certifies many Wallet Providers, StaticAttesterTrustAnchors across
// clients, let alone public web PKI roots — any of them could attest
// for any client. IssuerBinding says what ties the certificate to the
// client's attester instead; see AttesterIssuerBinding.
type X5CAttesterChain struct {
	// TrustAnchors supplies the anchors a client's attestation chain
	// must verify against, under AttesterIssuerInCertificate and
	// AttesterIssuerByTrustAnchors. Required for those modes, and must be
	// nil under AttesterIssuerBoundToAnchor, which reads Anchors instead.
	// New refuses a value that is also an AttesterAnchorSource: anchors
	// bound to attesters belong in Anchors, under
	// AttesterIssuerBoundToAnchor, where the bindings are checked —
	// TrustAnchors would treat them as one unbound pool.
	TrustAnchors AttesterTrustAnchors

	// Anchors supplies the anchors, each bound to the attesters it may
	// vouch for, under AttesterIssuerBoundToAnchor. Required for that
	// mode, and must be nil under the others — New refuses a
	// configuration where it's unclear which field applies.
	Anchors AttesterAnchorSource

	// IssuerBinding decides what ties the signing certificate to the
	// client's registered attester. Required, with no default — see
	// AttesterIssuerBinding.
	IssuerBinding AttesterIssuerBinding

	// Revocation is required, with no default, as for TrustedClientCAs:
	// pass ClientCertificateCRLs{...} with the CRLs of the CAs issuing
	// attester certificates, your own ClientCertificateRevocation (OCSP,
	// for example), or NoClientCertificateRevocationCheck{} to explicitly
	// decline. A certificate's validity period alone can't stop a
	// compromised attester key before it expires. It's checked, with the
	// verified chain (leaf first, ending at the trust anchor) and
	// Dependencies.Clock's time, on every attestation-authenticated
	// request once the attestation and its PoP have verified; with more
	// than one verified chain, each in turn until one passes (see
	// ClientCertificateRevocationCheck.Chain). An error
	// wrapping ErrCertificateRevoked rejects the client with
	// invalid_client; any other error, a check that couldn't decide,
	// refuses the request with server_error. Tokens already issued to
	// the client stay usable until they expire.
	Revocation ClientCertificateRevocation

	// LeafPolicy judges, by the role its certificates were issued for,
	// each verified chain (leaf first, ending at the trust anchor) the
	// signing certificate has; chains it refuses play no further part,
	// in the issuer binding or Revocation, and an attestation with none
	// left is rejected with invalid_client. nil means
	// DefaultAttesterLeafPolicy{}, which refuses other roles'
	// certificates, such as TLS servers' and OCSP responders'. Pass an
	// AttesterLeafPolicyFunc that calls DefaultAttesterLeafPolicy first
	// to also require an ecosystem's own Wallet Provider purpose, or
	// AnyAttesterLeaf{} to explicitly decline the role check.
	LeafPolicy AttesterLeafPolicy
}

// AttesterIssuerBinding decides what ties an X5CAttesterChain signing
// certificate to the client's registered attester
// (storage.RegisteredClient.ExpectedAttesterIssuer). There is no default:
// the choice depends on how a deployment's anchors are shared, which
// this package can't see.
type AttesterIssuerBinding uint8

const (
	_ AttesterIssuerBinding = iota

	// AttesterIssuerInCertificate requires the signing certificate to
	// carry a URI subject alternative name exactly equal to the client's
	// ExpectedAttesterIssuer. An attestation that includes "iss" must name
	// that issuer too. That stops an attester from claiming another's identity
	// only while it can't put that identity in a certificate: with
	// anchors shared between attesters — a trust list, one anchor pool
	// for every client — any attester that runs a CA under any of the
	// anchors can issue itself a certificate naming another attester,
	// and attest for that attester's clients. Name constraints confine
	// that only if they are uniformResourceIdentifier constraints, on the
	// attester's CA or one above it, and then only a URI's host: RFC 5280
	// §4.2.1.10 applies each constraint to names of its own type, so a
	// CA constrained to the dNSName attester-a.example can still certify
	// https://attester-b.example. Choose AttesterIssuerBoundToAnchor for
	// shared trust lists; this mode suits anchors that issue only to
	// attesters they have vetted for every identifier they certify.
	AttesterIssuerInCertificate

	// AttesterIssuerByTrustAnchors ties nothing in the certificate to the
	// attester: it declares that the anchors TrustAnchors returns for a
	// client are specific to that client's attester — every certificate
	// chaining to them belongs to the attester the client is registered
	// with — so the anchors themselves are the binding. That is the
	// deployment's guarantee, not something this package checks: shared
	// anchors (a multi-provider trust-list CA, StaticAttesterTrustAnchors
	// serving clients of different attesters, system or web PKI roots)
	// break it, and with it client authentication. Choose it only for
	// attester certificates that carry no usable identifier.
	AttesterIssuerByTrustAnchors

	// AttesterIssuerBoundToAnchor requires what AttesterIssuerInCertificate
	// does — a URI subject alternative name exactly equal to the client's
	// ExpectedAttesterIssuer — and, in addition, that the chain verify to
	// an anchor bound to that identifier. Each anchor carries the
	// attester identifiers it may vouch for (AttesterAnchor), so a CA
	// under attester A's anchor can't issue a certificate that
	// authenticates attester B's clients, even in a pool shared by every
	// attester. Configure the anchors through X5CAttesterChain.Anchors
	// (StaticAttesterAnchors, or an AttesterAnchorSource of your own),
	// not TrustAnchors. Choose it for a trust list of several attesters'
	// own CAs.
	AttesterIssuerBoundToAnchor
)

// trustSources returns c's trust-anchor sources: TrustAnchors or
// Anchors, whichever is set.
func (c X5CAttesterChain) trustSources() []namedSource {
	var sources []namedSource
	if c.TrustAnchors != nil {
		sources = append(sources, namedSource{"attester_trust trust_anchors", c.TrustAnchors})
	}
	if c.Anchors != nil {
		sources = append(sources, namedSource{"attester_trust anchors", c.Anchors})
	}
	return sources
}

func (c X5CAttesterChain) validate() error {
	if c.Revocation == nil {
		return fmt.Errorf("server: dependencies: attester_trust: X5CAttesterChain.Revocation is required (pass ClientCertificateCRLs{...} or NoClientCertificateRevocationCheck{} to explicitly decline)")
	}
	// Before Revocation's own validate: a typed nil there (a nil
	// *ClientCertificateCRLs) would panic in it.
	if found, ok := depcheck.FindTypedNil(c, x5cAttesterChainFieldNames); ok {
		return fmt.Errorf("server: dependencies: attester_trust: X5CAttesterChain.%s is a nil %s", found.Name, found.Type)
	}
	if v, ok := c.Revocation.(interface{ validate() error }); ok {
		if err := v.validate(); err != nil {
			return fmt.Errorf("server: dependencies: attester_trust: X5CAttesterChain.Revocation: %w", err)
		}
	}
	switch c.IssuerBinding {
	case AttesterIssuerInCertificate, AttesterIssuerByTrustAnchors, AttesterIssuerBoundToAnchor:
	default:
		return fmt.Errorf("server: dependencies: attester_trust: X5CAttesterChain.IssuerBinding is required (AttesterIssuerInCertificate, AttesterIssuerByTrustAnchors or AttesterIssuerBoundToAnchor)")
	}
	if c.IssuerBinding == AttesterIssuerBoundToAnchor {
		return c.validateBoundAnchors()
	}
	if c.Anchors != nil {
		return fmt.Errorf("server: dependencies: attester_trust: X5CAttesterChain.Anchors applies only to AttesterIssuerBoundToAnchor; use TrustAnchors")
	}
	if c.TrustAnchors == nil {
		return fmt.Errorf("server: dependencies: attester_trust: X5CAttesterChain.TrustAnchors is required")
	}
	if static, ok := c.TrustAnchors.(StaticAttesterTrustAnchors); ok && static.Roots == nil {
		return fmt.Errorf("server: dependencies: attester_trust: StaticAttesterTrustAnchors.Roots is required")
	}
	if _, ok := c.TrustAnchors.(AttesterAnchorSource); ok {
		return fmt.Errorf("server: dependencies: attester_trust: X5CAttesterChain.TrustAnchors is an AttesterAnchorSource, whose attester bindings TrustAnchors would ignore; set it as Anchors with IssuerBinding AttesterIssuerBoundToAnchor")
	}
	return nil
}

// x5cAttesterChainFieldNames names X5CAttesterChain's interface fields
// as Go does, for a typed-nil error.
var x5cAttesterChainFieldNames = map[string]string{
	"TrustAnchors": "TrustAnchors",
	"Anchors":      "Anchors",
	"Revocation":   "Revocation",
	"LeafPolicy":   "LeafPolicy",
}

// validateBoundAnchors checks an AttesterIssuerBoundToAnchor
// configuration: Anchors set, TrustAnchors not, and static anchors usable.
func (c X5CAttesterChain) validateBoundAnchors() error {
	if c.TrustAnchors != nil {
		return fmt.Errorf("server: dependencies: attester_trust: AttesterIssuerBoundToAnchor reads X5CAttesterChain.Anchors; leave TrustAnchors nil")
	}
	if c.Anchors == nil {
		return fmt.Errorf("server: dependencies: attester_trust: AttesterIssuerBoundToAnchor needs X5CAttesterChain.Anchors")
	}
	if static, ok := c.Anchors.(StaticAttesterAnchors); ok {
		if err := checkAttesterAnchors(static); err != nil {
			return fmt.Errorf("server: dependencies: attester_trust: StaticAttesterAnchors: %w", err)
		}
	}
	return nil
}

func (c X5CAttesterChain) attesterKey(ctx context.Context, s *Server, client storage.RegisteredClient, attestation clientattestation.Attestation) (attesterSigner, error) {
	ders, present, err := attestation.CertificateChain()
	if err != nil {
		return attesterSigner{}, err
	}
	if !present {
		return attesterSigner{}, errors.New("attestation has no x5c certificate chain")
	}
	roots, anchors, err := c.resolveAnchors(ctx, client)
	if err != nil {
		return attesterSigner{}, err
	}
	leaf, chains, err := verifyAttesterChain(ders, roots, s.deps.Clock.Now())
	if err != nil {
		return attesterSigner{}, err
	}
	if chains, err = approvedAttesterChains(c.LeafPolicy, chains); err != nil {
		return attesterSigner{}, err
	}
	if !keyFitsAlgorithm(leaf.PublicKey, client.ClientAttestationAlgorithm()) {
		return attesterSigner{}, fmt.Errorf("attester certificate key does not fit algorithm %s", client.ClientAttestationAlgorithm())
	}
	if err := jose.CheckRSAModulusFloor(leaf.PublicKey, s.minRSAModulusBits()); err != nil {
		return attesterSigner{}, fmt.Errorf("attester certificate key is under Limits.MinRSAModulusBits: %w", err)
	}
	expected := client.ExpectedAttesterIssuer()
	if c.IssuerBinding != AttesterIssuerByTrustAnchors && !hasURIName(leaf, expected) {
		return attesterSigner{}, fmt.Errorf("attester certificate does not name the client's attester %q as a URI subject alternative name", expected)
	}
	if c.IssuerBinding == AttesterIssuerBoundToAnchor {
		chains = chainsEndingAtAnchorFor(chains, anchors, expected)
		if len(chains) == 0 {
			return attesterSigner{}, fmt.Errorf("attester certificate chain does not end at a trust anchor bound to the client's attester %q", expected)
		}
	}
	return attesterSigner{key: leaf.PublicKey, chain: chains[0], chains: chains, revocation: c.Revocation}, nil
}

// resolveAnchors returns the pool a client's attestation chain must
// verify against and, under AttesterIssuerBoundToAnchor, the bound
// anchors it was built from.
func (c X5CAttesterChain) resolveAnchors(ctx context.Context, client storage.RegisteredClient) (*x509.CertPool, []AttesterAnchor, error) {
	if c.IssuerBinding == AttesterIssuerBoundToAnchor {
		anchors, err := c.Anchors.AttesterAnchors(ctx, client)
		if err != nil {
			return nil, nil, fmt.Errorf("resolve attester trust anchors: %w", err)
		}
		if err := checkAttesterAnchors(anchors); err != nil {
			return nil, nil, fmt.Errorf("resolve attester trust anchors: %w", err)
		}
		pool := x509.NewCertPool()
		for _, a := range anchors {
			pool.AddCert(a.Certificate)
		}
		return pool, anchors, nil
	}
	roots, err := c.TrustAnchors.TrustAnchors(ctx, client)
	if err != nil {
		return nil, nil, fmt.Errorf("resolve attester trust anchors: %w", err)
	}
	if roots == nil {
		return nil, nil, errors.New("no attester trust anchors for this client")
	}
	return roots, nil, nil
}

// chainsEndingAtAnchorFor returns those of chains — each leaf first,
// anchor last, as x509.Certificate.Verify returns them — that end at an
// anchor bound to issuer, in order.
func chainsEndingAtAnchorFor(chains [][]*x509.Certificate, anchors []AttesterAnchor, issuer string) [][]*x509.Certificate {
	var bound [][]*x509.Certificate
	for _, chain := range chains {
		if len(chain) == 0 {
			continue
		}
		root := chain[len(chain)-1]
		if slices.ContainsFunc(anchors, func(a AttesterAnchor) bool {
			return a.Certificate.Equal(root) && slices.Contains(a.Issuers, issuer)
		}) {
			bound = append(bound, chain)
		}
	}
	return bound
}

// hasURIName reports whether cert carries uri, exactly, as a URI
// subject alternative name — exact string comparison, the same way the
// attestation's "iss" is compared.
func hasURIName(cert *x509.Certificate, uri string) bool {
	for _, u := range cert.URIs {
		if u.String() == uri {
			return true
		}
	}
	return false
}

// AttesterTrustAnchors supplies the trust anchors X5CAttesterChain
// verifies a client's attestation certificate chain against. It is
// consulted on every attestation, so an implementation backed by a
// trust list can refresh or withdraw anchors without restarting the
// server, and can scope anchors per client (e.g. the Wallet Providers
// accepted for that client's wallet type). Returning a nil pool
// rejects the attestation.
//
// Under AssuranceProduction it must also implement
// keys.KeySourceAssurance and declare LiveFetchHardened: true when it
// fetches anchors only through fapihttp with no loopback exception, or
// fetches nothing (StaticAttesterTrustAnchors). A trust list fetched
// some other way can't be told apart from a hardened one, so New
// refuses a source that declares nothing.
type AttesterTrustAnchors interface {
	TrustAnchors(ctx context.Context, client storage.RegisteredClient) (*x509.CertPool, error)
}

// AttesterAnchor is a trust anchor bound to the attester identifiers it
// may vouch for, for AttesterIssuerBoundToAnchor: an attestation chain
// ending at Certificate authenticates a client only if the client's
// ExpectedAttesterIssuer is one of Issuers (and the signing certificate
// names it).
type AttesterAnchor struct {
	// Certificate is the anchor. Required.
	Certificate *x509.Certificate

	// Issuers are the attester identifiers — what clients register as
	// ExpectedAttesterIssuer — this anchor may vouch for. At least one.
	Issuers []string
}

// AttesterAnchorSource supplies, for AttesterIssuerBoundToAnchor, the
// anchors a client's attestation chain must verify against, each bound
// to the attester identifiers it may vouch for. Like
// AttesterTrustAnchors, it is consulted on every attestation, so a
// trust-list-backed implementation can refresh or withdraw anchors.
// Returning no anchors rejects the attestation.
//
// Under AssuranceProduction it must also implement
// keys.KeySourceAssurance and declare LiveFetchHardened, as
// AttesterTrustAnchors must; StaticAttesterAnchors does.
type AttesterAnchorSource interface {
	AttesterAnchors(ctx context.Context, client storage.RegisteredClient) ([]AttesterAnchor, error)
}

// StaticAttesterAnchors trusts the same bound anchors for every client,
// for X5CAttesterChain.Anchors under AttesterIssuerBoundToAnchor: a
// trust list of several attesters' own CAs, each bound to the attesters
// it certifies. It is deliberately not an AttesterTrustAnchors, so it
// can't be set as TrustAnchors, where its bindings would be ignored.
// New refuses an empty list, an anchor without a certificate, and an
// anchor bound to no attester.
type StaticAttesterAnchors []AttesterAnchor

// AttesterAnchors implements AttesterAnchorSource.
func (a StaticAttesterAnchors) AttesterAnchors(context.Context, storage.RegisteredClient) ([]AttesterAnchor, error) {
	return a, nil
}

// Capabilities implements keys.KeySourceAssurance: StaticAttesterAnchors
// fetches nothing, so it declares LiveFetchHardened, as
// AssuranceProduction requires of X5CAttesterChain's anchor source. That
// describes its own AttesterAnchors: a wrapper overriding it to fetch
// must override Capabilities too (see keys.KeySourceAssurance).
func (StaticAttesterAnchors) Capabilities() keys.KeySourceCapabilities {
	return keys.KeySourceCapabilities{LiveFetchHardened: true}
}

// checkAttesterAnchors refuses an empty anchor list, an anchor without a
// certificate, and an anchor bound to no attester.
func checkAttesterAnchors(anchors []AttesterAnchor) error {
	if len(anchors) == 0 {
		return errors.New("no attester trust anchors")
	}
	for i, a := range anchors {
		if a.Certificate == nil {
			return fmt.Errorf("anchor %d has no certificate", i)
		}
		if len(a.Issuers) == 0 {
			return fmt.Errorf("anchor %d (%s) is bound to no attester", i, a.Certificate.Subject)
		}
		for _, issuer := range a.Issuers {
			if issuer == "" {
				return fmt.Errorf("anchor %d (%s) has an empty attester identifier", i, a.Certificate.Subject)
			}
		}
	}
	return nil
}

// StaticAttesterTrustAnchors trusts the same anchors, Roots, for every
// client. With clients of more than one attester that pool is shared,
// so pair it with AttesterIssuerInCertificate — or keep it to a single
// attester's own anchors.
type StaticAttesterTrustAnchors struct {
	Roots *x509.CertPool
}

// TrustAnchors implements AttesterTrustAnchors.
func (a StaticAttesterTrustAnchors) TrustAnchors(context.Context, storage.RegisteredClient) (*x509.CertPool, error) {
	return a.Roots, nil
}

// Capabilities implements keys.KeySourceAssurance:
// StaticAttesterTrustAnchors fetches nothing, so it declares
// LiveFetchHardened, as AssuranceProduction requires of
// X5CAttesterChain's trust-anchor source. That describes its own
// TrustAnchors: a wrapper overriding it to fetch must override
// Capabilities too (see keys.KeySourceAssurance).
func (StaticAttesterTrustAnchors) Capabilities() keys.KeySourceCapabilities {
	return keys.KeySourceCapabilities{LiveFetchHardened: true}
}

// checkX5COrder refuses an "x5c" that isn't a single path, before any
// signature is checked, comparing names and keys only. Each certificate
// must be named as the issuer of the one before it, in the order RFC 7515
// §4.1.6 requires, and no two may share a subject or a public key, with
// one exception: the last two certificates may be copies of one CA
// (one subject, one key) certified by different issuers, its
// cross-certificates to different anchors. Path building then has at
// most one candidate from "x5c" at each step below the top, so its cost
// grows with the length of "x5c" rather than with the paths through it.
// Without these rules, a chain of certificates that certify each other
// under two names drives crypto/x509's path builder to its limit of
// signature checks, about 60 ms of CPU for P-521 keys, on an
// unauthenticated request.
func checkX5COrder(certs []*x509.Certificate) error {
	top := len(certs) - 1
	for top > 1 && sameCA(certs[top-1], certs[top]) {
		top--
	}
	if copies := len(certs) - top; copies > maxX5CCrossCertificates {
		return fmt.Errorf("attester x5c ends with %d certificates of one CA, more than %d", copies, maxX5CCrossCertificates)
	}
	subjects := make(map[string]int, len(certs))
	keys := make(map[string]int, len(certs))
	for i, c := range certs[:top+1] {
		if j, seen := subjects[string(c.RawSubject)]; seen {
			return fmt.Errorf("attester x5c certificates %d and %d have the same subject: x5c must be a single path", j, i)
		}
		if j, seen := keys[string(c.RawSubjectPublicKeyInfo)]; seen {
			return fmt.Errorf("attester x5c certificates %d and %d have the same public key: x5c must be a single path", j, i)
		}
		subjects[string(c.RawSubject)] = i
		keys[string(c.RawSubjectPublicKeyInfo)] = i
		if i > 0 && !bytes.Equal(certs[i-1].RawIssuer, c.RawSubject) {
			return fmt.Errorf("attester x5c certificate %d isn't named as the issuer of certificate %d: x5c must list each certificate before the one that certifies it (RFC 7515 §4.1.6)", i, i-1)
		}
	}
	return nil
}

// maxX5CCrossCertificates bounds the copies of one CA checkX5COrder
// accepts at the top of "x5c": each is a path the builder tries, and
// a CA in transition between two anchors needs two.
const maxX5CCrossCertificates = 2

// sameCA reports whether a and b certify one CA: the same subject and
// the same public key.
func sameCA(a, b *x509.Certificate) bool {
	return bytes.Equal(a.RawSubject, b.RawSubject) && bytes.Equal(a.RawSubjectPublicKeyInfo, b.RawSubjectPublicKeyInfo)
}

// verifyAttesterChain parses ders (leaf first) and verifies the leaf
// against roots at now, returning it and the chains that verify (each
// ending at an anchor); see X5CAttesterChain for the rules.
func verifyAttesterChain(ders [][]byte, roots *x509.CertPool, now time.Time) (*x509.Certificate, [][]*x509.Certificate, error) {
	if len(ders) == 0 {
		return nil, nil, errors.New("attester certificate chain is empty")
	}
	certs := make([]*x509.Certificate, len(ders))
	for i, der := range ders {
		cert, err := x509.ParseCertificate(der)
		if err != nil {
			return nil, nil, fmt.Errorf("parse x5c certificate %d: %w", i, err)
		}
		if !supportedCertificateSignature(cert.SignatureAlgorithm) {
			return nil, nil, fmt.Errorf("x5c certificate %d: unsupported signature algorithm %s", i, cert.SignatureAlgorithm)
		}
		// Before any of these keys checks a signature (isSelfSigned,
		// path building): the caller chose them, and crypto/x509 bounds
		// neither an RSA modulus nor its exponent.
		if err := jose.ValidateCallerCertificateKey(cert.PublicKey); err != nil {
			return nil, nil, fmt.Errorf("x5c certificate %d: %w", i, err)
		}
		certs[i] = cert
	}
	if err := checkX5COrder(certs); err != nil {
		return nil, nil, err
	}
	leaf := certs[0]
	if isSelfSigned(leaf) {
		return nil, nil, errors.New("attester certificate must not be self-signed")
	}
	// An attester signs attestations, not certificates: a CA
	// certificate as the signing certificate would let a CA key, or
	// whoever holds an intermediate, attest directly.
	if leaf.IsCA {
		return nil, nil, errors.New("attester certificate must not be a CA certificate")
	}
	if leaf.KeyUsage != 0 && leaf.KeyUsage&x509.KeyUsageDigitalSignature == 0 {
		return nil, nil, errors.New("attester certificate key usage does not permit digital signatures")
	}
	intermediates := x509.NewCertPool()
	for i, c := range certs[1:] {
		// HAIP 1.0 has the wallet keep the trust anchor out of x5c; a
		// self-signed certificate there can only be an anchor,
		// configured or not.
		if isSelfSigned(c) {
			return nil, nil, fmt.Errorf("attester x5c must not include a self-signed certificate (HAIP 1.0 keeps the trust anchor out): x5c certificate %d is self-signed", i+1)
		}
		intermediates.AddCert(c)
	}
	// ExtKeyUsageAny: no extended key usage marks attestation signing,
	// so roles are judged per chain by X5CAttesterChain.LeafPolicy.
	chains, err := leaf.Verify(x509.VerifyOptions{
		Roots:         roots,
		Intermediates: intermediates,
		CurrentTime:   now,
		KeyUsages:     []x509.ExtKeyUsage{x509.ExtKeyUsageAny},
	})
	if err != nil {
		return nil, nil, fmt.Errorf("attester certificate chain does not verify: %w", err)
	}
	if err := checkX5CReachesUnsentAnchor(certs[1:], chains); err != nil {
		return nil, nil, err
	}
	return leaf, chains, nil
}

// checkX5CReachesUnsentAnchor refuses an x5c (extra, the certificates
// below the leaf) when every verified chain ends at an anchor the
// wallet sent itself. A certificate with the anchor's subject and
// public key is the anchor for path building, whatever else differs,
// so a copy re-issued by the anchor's own issuer or cross-signed by
// another CA counts as sending it just as the configured certificate
// does. One chain ending at an anchor not in x5c is enough, as when the
// x5c intermediate is also configured as an anchor but verifies on to
// a root: the wallet can't know which of its CAs the server lists, and
// every chain ends at a configured anchor anyway. A pool's anchors
// can't be listed, so only those a chain reached are compared.
func checkX5CReachesUnsentAnchor(extra []*x509.Certificate, chains [][]*x509.Certificate) error {
	for _, chain := range chains {
		// x509.Certificate.Verify never returns an empty chain.
		anchor := chain[len(chain)-1]
		if !slices.ContainsFunc(extra, func(c *x509.Certificate) bool {
			return bytes.Equal(c.RawSubject, anchor.RawSubject) && bytes.Equal(c.RawSubjectPublicKeyInfo, anchor.RawSubjectPublicKeyInfo)
		}) {
			return nil
		}
	}
	return errors.New("attester x5c includes the trust anchor every verified chain ends at (HAIP 1.0 has the wallet leave it out)")
}

// isSelfSigned reports whether cert is signed by its own key —
// deliberately not CheckSignatureFrom, which also demands CA basic
// constraints a self-signed leaf typically lacks.
func isSelfSigned(cert *x509.Certificate) bool {
	return bytes.Equal(cert.RawIssuer, cert.RawSubject) &&
		cert.CheckSignature(cert.SignatureAlgorithm, cert.RawTBSCertificate, cert.Signature) == nil
}

// keyFitsAlgorithm reports whether pub is the kind of key alg signs
// with, so a certificate for the wrong key type fails with a clear
// error before signature verification.
func keyFitsAlgorithm(pub crypto.PublicKey, alg fapi.SignatureAlgorithm) bool {
	switch alg {
	case fapi.ES256:
		k, ok := pub.(*ecdsa.PublicKey)
		return ok && k.Curve == elliptic.P256()
	case fapi.ES384:
		k, ok := pub.(*ecdsa.PublicKey)
		return ok && k.Curve == elliptic.P384()
	case fapi.ES512:
		k, ok := pub.(*ecdsa.PublicKey)
		return ok && k.Curve == elliptic.P521()
	case fapi.PS256:
		_, ok := pub.(*rsa.PublicKey)
		return ok
	case fapi.EdDSA, fapi.Ed25519:
		_, ok := pub.(ed25519.PublicKey)
		return ok
	default:
		return false
	}
}
