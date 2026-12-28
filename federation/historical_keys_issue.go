package federation

import (
	"context"
	"crypto"
	"fmt"
	"net/http"
	"slices"

	fapi "go.idfoundry.dev/fapigo"
	intfed "go.idfoundry.dev/fapigo/internal/federation"
	"go.idfoundry.dev/fapigo/internal/jose"
	"go.idfoundry.dev/fapigo/keys"
)

// These name the internal/federation types a Federation Historical Keys
// response is built from and parsed into (OpenID Federation 1.0 §8.7.2),
// so code outside this module can construct HistoricalKeysIssuer's
// input and read Resolver.FetchHistoricalKeys' output by name.
type (
	// HistoricalKeyParams is one retired key to publish through
	// HistoricalKeysIssuer.Response: its "kid" (KeyID, required), the
	// algorithm it signed with (Algorithm, required), its public key
	// (PublicKey, required — never a private key), its "exp" (ExpiresAt,
	// required: §8.7.2 "After this time the key MUST NOT be considered
	// valid"), its optional "iat" (IssuedAt) and "nbf" (NotBefore), and
	// its optional "revoked" object (Revoked).
	HistoricalKeyParams = intfed.HistoricalKeyParams

	// HistoricalKey is one verified "keys" entry, as
	// Resolver.FetchHistoricalKeys returns it in HistoricalKeysClaims.
	HistoricalKey = intfed.HistoricalKey

	// KeyRevocation is a historical key's "revoked" object (§8.7.2):
	// RevokedAt (its "revoked_at", required when the object is present)
	// and Reason (its "reason", optional).
	KeyRevocation = intfed.KeyRevocation

	// KeyRevocationReason is a KeyRevocation's "reason" (§8.7.3).
	KeyRevocationReason = intfed.KeyRevocationReason
)

// The key revocation reasons OpenID Federation 1.0 §8.7.3 defines. A
// federation MAY define more; see HistoricalKeysIssueConfig's
// AdditionalRevocationReasons.
const (
	KeyRevocationReasonUnspecified = intfed.KeyRevocationReasonUnspecified
	KeyRevocationReasonCompromised = intfed.KeyRevocationReasonCompromised
	KeyRevocationReasonSuperseded  = intfed.KeyRevocationReasonSuperseded
)

// HistoricalKeysIssueConfig configures a HistoricalKeysIssuer. It is
// copied by NewHistoricalKeysIssuer; mutating a HistoricalKeysIssueConfig
// afterwards has no effect.
type HistoricalKeysIssueConfig struct {
	// EntityID is this entity's own Entity Identifier — the "iss" every
	// Federation Historical Keys response it signs carries (§8.7.2: "The
	// Entity's Entity Identifier"), and the entity ID a peer passes to
	// Resolver.FetchHistoricalKeys. Any Federation Entity may publish a
	// federation_historical_keys_endpoint (§5.1.1), so nothing here
	// requires a particular role. Required.
	EntityID string

	// AdditionalRevocationReasons are the "reason" values Response
	// accepts on top of §8.7.3's own unspecified, compromised and
	// superseded — §8.7.3: "A federation MAY specify and utilize
	// additional reasons depending on the trust or security framework in
	// use." Empty (the default) accepts only §8.7.3's three, so a typo
	// isn't published as though it were a reason. NewHistoricalKeysIssuer
	// refuses an empty entry.
	AdditionalRevocationReasons []KeyRevocationReason

	// Algorithm is the algorithm this entity's federation signing key
	// signs with: Response asks Dependencies.Keys for its
	// keys.FederationEntitySigning key of this algorithm. Required.
	Algorithm fapi.SignatureAlgorithm

	// AdditionalPublishedAlgorithms are the further algorithms whose
	// keys this entity's Entity Configuration publishes: give it what
	// SelfIssueConfig.AdditionalPublishedAlgorithms is. Response counts
	// Dependencies.Keys' keys.FederationEntitySigning keys of each as
	// still published too, and refuses one as a retired key. Empty (the
	// default) counts Algorithm's keys alone.
	//
	// NewHistoricalKeysIssuer refuses an entry that isn't a defined
	// algorithm, is Algorithm itself, or is listed twice. Response
	// fails when Dependencies.Keys has no key of a listed algorithm.
	AdditionalPublishedAlgorithms []fapi.SignatureAlgorithm
}

// clone returns c with a copy of AdditionalRevocationReasons and of
// AdditionalPublishedAlgorithms, nil staying nil.
func (c HistoricalKeysIssueConfig) clone() HistoricalKeysIssueConfig {
	c.AdditionalRevocationReasons = slices.Clone(c.AdditionalRevocationReasons)
	c.AdditionalPublishedAlgorithms = slices.Clone(c.AdditionalPublishedAlgorithms)
	return c
}

// HistoricalKeysIssueDependencies are a HistoricalKeysIssuer's injected
// collaborators. NewHistoricalKeysIssuer rejects a nil value for either
// field — there is no implicit default key manager or clock.
type HistoricalKeysIssueDependencies struct {
	// Keys holds this entity's federation signing key, under
	// keys.FederationEntitySigning and Config.Algorithm: the same
	// manager SelfIssueDependencies.Keys is, so what it reports is what
	// this entity's Entity Configuration publishes. Response asks it
	// each time it signs:
	//
	//   - for the current key, which signs the response (§8.7.2: "It is
	//     signed with a Federation Entity Key") and whose kid its header
	//     names (§8.7.2: "Historical keys JWTs MUST include the kid (Key
	//     ID) header parameter with its value being the Key ID of the
	//     signing key used") — the key a peer's
	//     Resolver.FetchHistoricalKeys verifies against after resolving
	//     this entity's Trust Chain;
	//   - for every key it currently publishes, of Config.Algorithm and
	//     of each algorithm in Config.AdditionalPublishedAlgorithms, a
	//     keys.RotatingKeyManager's outgoing key during a rotation's
	//     overlap included, since a key still in the Entity
	//     Configuration isn't historical yet (§8.7.4: historical keys
	//     are those "no longer published in the Entity's Entity
	//     Configuration"). Response refuses a retired key whose kid or
	//     public key is among them.
	//
	// The dependencies print [REDACTED] for Keys and refuse to be
	// encoded: see ErrIssueDependenciesSerialization.
	Keys keys.KeyManager

	Clock Clock
}

// HistoricalKeysIssuer signs Federation Historical Keys responses
// (OpenID Federation 1.0 §8.7.2) listing this entity's own retired
// federation signing keys, so a statement signed before a key rollover
// can still be checked against the key that signed it. It is the
// producing counterpart of Resolver.FetchHistoricalKeys. Construct one
// with NewHistoricalKeysIssuer.
//
// Like every other type in this package, HistoricalKeysIssuer is
// transport-agnostic: it signs and returns a token. Serving it is the
// caller's: answer a GET (§8.7.1; this package covers no
// client-authenticated POST variant, on either side) at the URL this
// entity publishes as federation_historical_keys_endpoint in its own
// federation_entity metadata (§5.1.1: an https URL with no fragment),
// with WriteHistoricalKeys. This package keeps no record of which keys
// an entity has retired, or when — the caller's own key management
// supplies Response's input.
type HistoricalKeysIssuer struct {
	cfg  HistoricalKeysIssueConfig
	deps *HistoricalKeysIssueDependencies
}

// NewHistoricalKeysIssuer validates cfg and deps and returns a
// HistoricalKeysIssuer.
func NewHistoricalKeysIssuer(cfg HistoricalKeysIssueConfig, deps HistoricalKeysIssueDependencies) (*HistoricalKeysIssuer, error) {
	// Copied before anything reads it, so what's validated is what's
	// kept.
	cfg = cfg.clone()
	if cfg.EntityID == "" {
		return nil, fmt.Errorf("federation: HistoricalKeysIssueConfig.EntityID is required")
	}
	if err := ValidEntityID(cfg.EntityID); err != nil {
		return nil, fmt.Errorf("federation: HistoricalKeysIssueConfig.EntityID: %w", err)
	}
	if slices.Contains(cfg.AdditionalRevocationReasons, "") {
		return nil, fmt.Errorf("federation: HistoricalKeysIssueConfig.AdditionalRevocationReasons must not hold an empty reason")
	}
	if err := validateIssuerKeys("HistoricalKeys", cfg.Algorithm, deps.Keys); err != nil {
		return nil, err
	}
	if err := validateAdditionalPublishedAlgorithms("HistoricalKeys", cfg.Algorithm, cfg.AdditionalPublishedAlgorithms); err != nil {
		return nil, err
	}
	if deps.Clock == nil {
		return nil, fmt.Errorf("federation: HistoricalKeysIssueDependencies.Clock is required")
	}
	return &HistoricalKeysIssuer{cfg: cfg, deps: &deps}, nil
}

// Response signs and returns a Federation Historical Keys response
// (OpenID Federation 1.0 §8.7.2: iss == Config.EntityID, iat from
// Dependencies.Clock) whose "keys" claim lists keys, in order. The
// returned token is a jwk-set+jwt compact serialization, meant to be
// served verbatim with WriteHistoricalKeys.
//
// keys may be empty — an entity that hasn't yet retired a key publishes
// an empty "keys" array. Each entry must have a KeyID unique within
// keys, a valid Algorithm, a PublicKey matching it (a public key: a
// private key is refused, never published), and a non-zero ExpiresAt
// not before its IssuedAt or NotBefore. A Revoked entry must have a
// non-zero RevokedAt, and a Reason that is empty (§8.7.3: "The reason
// MAY be omitted"), one of §8.7.3's own, or one of
// Config.AdditionalRevocationReasons. Response refuses an entry that is
// still an active key — the key Dependencies.Keys currently signs with,
// or any key it currently publishes, by kid or by public key — so a
// key's lifecycle can't be misreported by a caller passing the wrong
// slice. An expired key can later be reissued here with Revoked set
// (§8.7: "an expired key can be later additionally marked as revoked").
// It signs under ctx, as SelfIssuer.EntityConfiguration describes.
func (i *HistoricalKeysIssuer) Response(ctx context.Context, keys []HistoricalKeyParams) (string, error) {
	signer, kid, err := signingKey(ctx, i.deps.Keys, i.cfg.Algorithm)
	if err != nil {
		return "", err
	}
	_, published, err := publishedKeys(ctx, i.deps.Keys, i.cfg.Algorithm, i.cfg.AdditionalPublishedAlgorithms)
	if err != nil {
		return "", err
	}
	active := activeKeys{signingKeyID: kid, signingKey: signer.Public(), published: published}

	seen := make(map[string]bool, len(keys))
	for n, k := range keys {
		if err := i.checkRetiredKey(fmt.Sprintf("keys[%d]", n), k, active); err != nil {
			return "", fmt.Errorf("federation: HistoricalKeysIssuer.Response: %w", err)
		}
		if seen[k.KeyID] {
			return "", fmt.Errorf("federation: HistoricalKeysIssuer.Response: keys[%d].KeyID %q repeats an earlier key's", n, k.KeyID)
		}
		seen[k.KeyID] = true
	}

	token, err := intfed.CreateHistoricalKeysResponse(intfed.CreateHistoricalKeysResponseParams{
		Signer: signer, Algorithm: i.cfg.Algorithm, KeyID: kid,
		Issuer: i.cfg.EntityID, Now: i.deps.Clock.Now(), Keys: keys,
	})
	if err != nil {
		return "", fmt.Errorf("federation: issue historical keys response: %w", err)
	}
	return token, nil
}

// checkRetiredKey applies Response's per-key rules beyond the shape
// checks intfed.CreateHistoricalKeysResponse already makes (kid,
// algorithm, key-type-for-algorithm, exp, revoked_at). at names k in an
// error, as an element of Response's keys ("keys[0]").
func (i *HistoricalKeysIssuer) checkRetiredKey(at string, k HistoricalKeyParams, active activeKeys) error {
	if err := checkRetiredKeyShape(at, k); err != nil {
		return err
	}
	if err := i.checkRevocation(at, k); err != nil {
		return err
	}
	return active.checkNotActive(at, k)
}

// checkRetiredKeyShape checks k's own members: a kid, a public (never
// private) key, and an exp not before its iat or nbf.
func checkRetiredKeyShape(at string, k HistoricalKeyParams) error {
	if k.KeyID == "" {
		return fmt.Errorf("%s.KeyID is required", at)
	}
	if k.PublicKey == nil {
		return fmt.Errorf("%s.PublicKey is required, for kid %q", at, k.KeyID)
	}
	if _, ok := k.PublicKey.(crypto.Signer); ok {
		return fmt.Errorf("%s.PublicKey, for kid %q, is a private key: pass the public key", at, k.KeyID)
	}
	if k.ExpiresAt.IsZero() {
		return fmt.Errorf("%s.ExpiresAt is required, for kid %q", at, k.KeyID)
	}
	if (!k.IssuedAt.IsZero() && k.ExpiresAt.Before(k.IssuedAt)) || (!k.NotBefore.IsZero() && k.ExpiresAt.Before(k.NotBefore)) {
		return fmt.Errorf("%s.ExpiresAt, for kid %q, is before its IssuedAt or NotBefore", at, k.KeyID)
	}
	return nil
}

// checkRevocation checks k's "revoked" object, when present: a
// revoked_at, and a reason Response accepts.
func (i *HistoricalKeysIssuer) checkRevocation(at string, k HistoricalKeyParams) error {
	if k.Revoked == nil {
		return nil
	}
	if k.Revoked.RevokedAt.IsZero() {
		return fmt.Errorf("%s.Revoked.RevokedAt is required, for kid %q", at, k.KeyID)
	}
	if !i.knownRevocationReason(k.Revoked.Reason) {
		return fmt.Errorf("%s.Revoked.Reason, for kid %q, is %q, which isn't a known reason", at, k.KeyID, k.Revoked.Reason)
	}
	return nil
}

// activeKeys are the entity's federation keys that aren't historical
// yet, as its key manager reported them for one Response: the key it
// signs with, and every key it publishes.
type activeKeys struct {
	signingKeyID string
	signingKey   crypto.PublicKey
	published    []jose.ParsedJWK
}

// checkNotActive refuses k when it is still an active key: the signing
// key, or one the key manager publishes, by kid or by public key.
func (a activeKeys) checkNotActive(at string, k HistoricalKeyParams) error {
	if k.KeyID == a.signingKeyID || samePublicKey(k.PublicKey, a.signingKey) {
		return fmt.Errorf("%s, kid %q, is the active signing key", at, k.KeyID)
	}
	for _, published := range a.published {
		if k.KeyID == published.KeyID || samePublicKey(k.PublicKey, published.PublicKey) {
			return fmt.Errorf("%s, kid %q, is still published in the entity's jwks", at, k.KeyID)
		}
	}
	return nil
}

func (i *HistoricalKeysIssuer) knownRevocationReason(reason KeyRevocationReason) bool {
	switch reason {
	case "", KeyRevocationReasonUnspecified, KeyRevocationReasonCompromised, KeyRevocationReasonSuperseded:
		return true
	}
	return slices.Contains(i.cfg.AdditionalRevocationReasons, reason)
}

// samePublicKey reports whether a and b are the same public key, via
// the Equal method every crypto/* public key type implements.
func samePublicKey(a, b crypto.PublicKey) bool {
	eq, ok := a.(interface{ Equal(crypto.PublicKey) bool })
	return ok && eq.Equal(b)
}

// WriteHistoricalKeys writes jwt — HistoricalKeysIssuer.Response's own
// return value — to w as a complete Federation Historical Keys response
// (OpenID Federation 1.0 §8.7.2: "A successful response MUST use the
// HTTP status code 200 with the content type application/jwk-set+jwt"):
// the Content-Type header HistoricalKeysContentType, then jwt verbatim
// as the body. Like WriteEntityStatement, it writes to an
// http.ResponseWriter the caller already has, nothing more, and must be
// called before anything else writes to w.
func WriteHistoricalKeys(w http.ResponseWriter, jwt string) {
	w.Header().Set("Content-Type", HistoricalKeysContentType)
	_, _ = w.Write([]byte(jwt))
}
