package dpop

import (
	"context"
	"crypto/subtle"
	"fmt"
	"net/url"
	"slices"
	"time"

	"go.idfoundry.dev/fapigo"
	"go.idfoundry.dev/fapigo/internal/canonical"
	"go.idfoundry.dev/fapigo/internal/jose"
	"go.idfoundry.dev/fapigo/internal/timeutil"
)

// ReplayChecker records that a DPoP proof's "jti" has been used by the
// key the proof was signed with, failing if that key has used it
// before. key is that key's JWK thumbprint: scoping by it means a proof
// signed with one key can't use up a jti another key will send.
// Implementations are expected to key storage by a namespaced digest of
// key and jti, not the raw values — see storage.ReplayStore — but that
// adaptation is the caller's responsibility so this package stays
// decoupled from a specific storage contract.
type ReplayChecker interface {
	UseOnce(ctx context.Context, key jose.Thumbprint, jti string, expiresAt time.Time) error
}

// VerifyRequest describes one DPoP proof to verify.
type VerifyRequest struct {
	// Proof is the compact JWS presented in the DPoP header.
	Proof string

	// Algorithms is every algorithm the proof may be signed with. A
	// proof whose "alg" isn't one of them is refused before its
	// signature is checked. Required — there is no implicit default.
	Algorithms []fapi.SignatureAlgorithm

	// MinRSAModulusBits is the shortest RSA "jwk" a proof may carry,
	// checked before its signature (jose.CheckRSAModulusFloor): the
	// verifier's Limits.MinRSAModulusBits. Under 2048, 2048 applies.
	MinRSAModulusBits int

	// Method and URL are the HTTP method and target URI of the request
	// the proof was presented with. The proof's "htm" must equal Method
	// exactly: methods are case-sensitive (RFC 9110 §9.1), so "get" is
	// not "GET". Its "htu" must name URL once both are canonicalized
	// (canonical.URI). URL must be an absolute http or https URL with a
	// host, as must the htu: a relative reference, or another scheme,
	// binds the proof to no origin at all.
	Method string
	URL    *url.URL

	// AccessToken, if non-empty, is the access token presented alongside
	// this proof. When set, the proof's "ath" claim must match its hash;
	// when empty, the proof must not carry an "ath" claim at all.
	AccessToken string

	// RequiredNonce, if non-empty, is the nonce this verifier previously
	// issued; the proof's "nonce" claim must match it exactly.
	RequiredNonce string

	// Now is the time to validate the proof's "iat" against.
	Now time.Time

	// MaxProofAge is how old (relative to Now) a proof's "iat" may be
	// before it is rejected. Required — there is no implicit default.
	MaxProofAge time.Duration

	// MaxClockSkew bounds how far in the future (relative to Now) a
	// proof's "iat" may be before it is rejected. Zero means no
	// tolerance for a future-dated proof.
	MaxClockSkew time.Duration

	// Replay, if non-nil, is used to detect proof replay by "jti", once
	// every other check has passed. A nil Replay skips replay detection:
	// a caller with checks of its own that can still refuse the proof
	// (a server nonce, RFC 9449 §8, say) passes nil and records the jti
	// itself once those pass, until ReplayExpiresAt, so a proof it
	// refuses spends no jti. Every server or resource verification
	// records it one way or the other.
	Replay ReplayChecker
}

// VerifiedProof is everything about a DPoP proof worth retaining once it
// has been verified: the thumbprint of the key it was signed with (for
// binding against a token's cnf.jkt), when it was issued, and the
// proof's own "nonce" claim (empty if absent).
//
// Nonce is handed back unconditionally, regardless of RequiredNonce —
// unlike RequiredNonce's own compare-to-one-known-value check, a caller
// implementing single-use, issued-per-challenge nonces (RFC 9449 §8,
// §9) doesn't know the expected value in advance; it has to look up
// whether the presented value was one it actually issued, which only it
// (not this package) can do.
type VerifiedProof struct {
	Thumbprint jose.Thumbprint
	IssuedAt   time.Time
	Nonce      string
	// JTI is the proof's "jti", for a caller that passed a nil Replay
	// so it can record the use itself later.
	JTI string
}

// Verify checks a DPoP proof against req. On success, the returned
// VerifiedProof's Thumbprint identifies the key that produced it — the
// caller is responsible for checking that thumbprint against whatever it
// expects (e.g. a token's cnf.jkt), since what counts as "expected"
// differs between the authorization server issuing a token and a
// resource server checking one.
func Verify(ctx context.Context, req VerifyRequest) (VerifiedProof, error) {
	if req.Method == "" {
		return VerifiedProof{}, fmt.Errorf("dpop: method is empty")
	}
	if req.URL == nil {
		return VerifiedProof{}, fmt.Errorf("dpop: url is nil")
	}
	if !isAbsoluteHTTP(req.URL) {
		return VerifiedProof{}, fmt.Errorf("dpop: url must be an absolute http or https URL with a host")
	}
	if req.Now.IsZero() {
		return VerifiedProof{}, fmt.Errorf("dpop: now is zero")
	}
	if req.MaxProofAge <= 0 {
		return VerifiedProof{}, fmt.Errorf("dpop: MaxProofAge must be positive")
	}
	if len(req.Algorithms) == 0 {
		return VerifiedProof{}, fmt.Errorf("dpop: Algorithms must not be empty")
	}

	compact, err := parseProof(req)
	if err != nil {
		return VerifiedProof{}, err
	}
	if err := jose.CheckRSAModulusFloor(compact.Header.JWK.PublicKey(), req.MinRSAModulusBits); err != nil {
		return VerifiedProof{}, fmt.Errorf("dpop: jwk: %w", err)
	}
	if err := compact.Verify(compact.Header.JWK.PublicKey(), compact.Header.Algorithm); err != nil {
		return VerifiedProof{}, fmt.Errorf("dpop: %w", err)
	}

	c, err := parseClaims(compact.Payload)
	if err != nil {
		return VerifiedProof{}, err
	}

	iat := c.IAT.Time()
	if err := verifyProofClaims(c, req, iat); err != nil {
		return VerifiedProof{}, err
	}

	thumbprint, err := compact.Header.JWK.Thumbprint()
	if err != nil {
		return VerifiedProof{}, fmt.Errorf("dpop: %w", err)
	}

	if req.Replay != nil {
		if err := req.Replay.UseOnce(ctx, thumbprint, c.JTI, ReplayExpiresAt(iat, req.MaxProofAge, req.MaxClockSkew)); err != nil {
			return VerifiedProof{}, fmt.Errorf("dpop: replay check: %w", err)
		}
	}
	return VerifiedProof{Thumbprint: thumbprint, IssuedAt: iat, Nonce: c.Nonce, JTI: c.JTI}, nil
}

// ReplayExpiresAt is when the replay record of a proof issued at iat
// may expire, for a verifier accepting proofs up to maxProofAge old
// with maxClockSkew of tolerance. Another instance accepts the proof
// until iat+maxProofAge by its own clock, which may run up to
// maxClockSkew behind this one's; keeping the record 2×maxClockSkew
// longer covers that, so a store that drops records at their expiry
// can't let the proof be replayed.
func ReplayExpiresAt(iat time.Time, maxProofAge, maxClockSkew time.Duration) time.Time {
	return iat.Add(timeutil.SaturatingAdd(maxProofAge, maxClockSkew, maxClockSkew))
}

// parseProof parses req.Proof and checks its header: typ dpop+jwt, a
// "jwk", and an alg req.Algorithms lists. Only then is the jwk parsed
// (jose.ParseCompactDeferringJWK), so a proof under an alg this
// verifier refuses gets no work done on its key, and is refused for
// the alg even when its key is one jose.ParseJWK would refuse. Split
// out of Verify to keep that function's cognitive complexity
// manageable.
func parseProof(req VerifyRequest) (jose.Compact, error) {
	compact, err := jose.ParseCompactDeferringJWK(req.Proof)
	if err != nil {
		return jose.Compact{}, fmt.Errorf("dpop: %w", err)
	}
	if !jose.TypeIs(compact.Header.Type, jwtType) {
		return jose.Compact{}, ErrWrongType
	}
	if !compact.HasHeaderJWK() {
		return jose.Compact{}, ErrMissingJWK
	}
	if !slices.Contains(req.Algorithms, compact.Header.Algorithm) {
		return jose.Compact{}, fmt.Errorf("%w: %s", ErrAlgorithmNotAllowed, compact.Header.Algorithm)
	}
	if err := compact.ParseHeaderJWK(); err != nil {
		return jose.Compact{}, fmt.Errorf("dpop: %w", err)
	}
	return compact, nil
}

// isAbsoluteHTTP reports whether u is an absolute http or https URL
// with a host (the scheme compared case-insensitively, as RFC 3986 §3.1
// has it).
func isAbsoluteHTTP(u *url.URL) bool {
	if u == nil || u.Opaque != "" || u.Host == "" {
		return false
	}
	scheme := canonical.LowerASCII(u.Scheme)
	return scheme == "https" || scheme == "http"
}

// checkProofTimes holds the proof to its iat: no further in the future
// than MaxClockSkew and no older than MaxProofAge. An nbf or exp the
// proof carries counts too (RFC 7519 §4.1.4-§4.1.5): FAPI 2.0 Security
// Profile §5.3.2.1 item 13 has a server "reject JWTs with an iat or nbf
// timestamp greater than 60 seconds in the future", MaxClockSkew being
// that window.
func checkProofTimes(c claims, req VerifyRequest, iat time.Time) error {
	latest := req.Now.Add(req.MaxClockSkew)
	if iat.After(latest) {
		return ErrIssuedInFuture
	}
	if c.NBF != 0 && c.NBF.Time().After(latest) {
		return ErrNotYetValid
	}
	if req.Now.Sub(iat) > req.MaxProofAge {
		return ErrExpired
	}
	if c.EXP != 0 && req.Now.After(c.EXP.Time().Add(req.MaxClockSkew)) {
		return ErrExpired
	}
	return nil
}

// verifyProofClaims checks c's htm/htu/iat/ath/nonce claims against
// req, given iat already parsed from c.IAT — split out of Verify
// purely to keep that function's own cognitive complexity manageable.
func verifyProofClaims(c claims, req VerifyRequest, iat time.Time) error {
	if c.HTM != req.Method {
		return ErrMethodMismatch
	}
	// htu is compared canonicalized on both sides (RFC 9449 §4.3 matches
	// it "ignoring any query and fragment parts"), not as a raw
	// string — a proof's own htu claim may legitimately differ from
	// req.URL in case or in carrying a query/fragment the sender didn't
	// bother to strip.
	//
	// A host that isn't ASCII, in either the htu or the request's own
	// URL, never matches: hosts compare case-insensitively in ASCII only
	// (canonical.LowerASCII), and a non-ASCII one names, through IDNA,
	// a different DNS name than any spelling of it this comparison
	// could equate ("İbank.example" is "xn--ibank-7fd.example", not
	// "ibank.example"). An internationalized host is given as its xn--
	// A-label on both sides.
	//
	// A relative htu ("/accounts"), or one with another scheme, binds the
	// proof to no origin, so it never matches either.
	htu, err := url.Parse(c.HTU)
	if err != nil || !isAbsoluteHTTP(htu) || !canonical.IsASCII(htu.Host) {
		return ErrURIMismatch
	}
	if !canonical.IsASCII(req.URL.Host) || canonical.URI(htu) != canonical.URI(req.URL) {
		return ErrURIMismatch
	}

	if err := checkProofTimes(c, req, iat); err != nil {
		return err
	}

	if req.AccessToken != "" {
		want := accessTokenHash(req.AccessToken)
		if subtle.ConstantTimeCompare([]byte(c.ATH), []byte(want)) != 1 {
			return ErrAccessTokenHashMismatch
		}
	} else if c.ATH != "" {
		return ErrAccessTokenHashMismatch
	}

	if req.RequiredNonce != "" {
		if subtle.ConstantTimeCompare([]byte(c.Nonce), []byte(req.RequiredNonce)) != 1 {
			return ErrNonceMismatch
		}
	}
	return nil
}
