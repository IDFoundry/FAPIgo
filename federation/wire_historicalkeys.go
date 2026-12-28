package federation

import (
	"crypto"
	"encoding/json"
	"fmt"
	"time"

	fapi "go.idfoundry.dev/fapigo"
	"go.idfoundry.dev/fapigo/internal/jose"
	"go.idfoundry.dev/fapigo/internal/numericdate"
)

// historicalKeysJWTType is the JWS "typ" header value every Federation
// Historical Keys response JWT MUST carry (OpenID Federation 1.0
// §8.7.2: "explicitly typed by setting the typ header parameter to
// jwk-set+jwt to prevent cross-JWT confusion, per Section 3.11 of
// [RFC8725]. Historical keys JWTs without a typ header parameter or
// with a different typ value MUST be rejected").
const historicalKeysJWTType = "jwk-set+jwt"

// parsedHistoricalKeysResponse is a parsed, but not yet signature-verified,
// Federation Historical Keys response JWT — the same "claims safe to
// read as lookup keys, never as a basis for trust until Verify
// succeeds" contract every other type in this package already
// establishes.
type parsedHistoricalKeysResponse struct {
	compact jose.Compact
	claims  HistoricalKeysClaims
}

// parseHistoricalKeysResponse parses token without verifying its
// signature.
func parseHistoricalKeysResponse(token string) (parsedHistoricalKeysResponse, error) {
	compact, err := jose.ParseCompact(token)
	if err != nil {
		return parsedHistoricalKeysResponse{}, fmt.Errorf("federation: %w", err)
	}
	if !jose.TypeIs(compact.Header.Type, historicalKeysJWTType) {
		return parsedHistoricalKeysResponse{}, errHistoricalKeysWrongType
	}
	if compact.Header.KeyID == "" {
		// OpenID Federation 1.0 §8.7.2: historical keys JWTs "MUST include the kid
		// (Key ID) header parameter".
		return parsedHistoricalKeysResponse{}, errMissingKeyID
	}
	claims, err := parseHistoricalKeysClaims(compact.Payload)
	if err != nil {
		return parsedHistoricalKeysResponse{}, err
	}
	return parsedHistoricalKeysResponse{compact: compact, claims: claims}, nil
}

// KeyID returns the response header's "kid" — never empty, since
// parsing refuses a JWT without one — identifying the signing key used for this response itself, never one
// of the historical keys named inside its own "keys" claim. Untrusted
// until Verify succeeds; use only to select which of the issuer's
// currently published keys to verify against.
func (r parsedHistoricalKeysResponse) KeyID() string { return r.compact.Header.KeyID }

// Algorithm returns the algorithm the response header claims to use.
// Untrusted until Verify succeeds — a caller must still supply the
// algorithm it expects via historicalKeysVerifyPolicy rather than
// trusting this value, exactly as jose.Compact.Verify requires.
func (r parsedHistoricalKeysResponse) Algorithm() fapi.SignatureAlgorithm {
	return r.compact.Header.Algorithm
}

// ClaimedIssuer returns the response's unverified "iss" claim, for use
// as a lookup key only (e.g. which entity's currently published keys to
// resolve candidates from before Verify runs).
func (r parsedHistoricalKeysResponse) ClaimedIssuer() string { return r.claims.Issuer }

// historicalKeysVerifyPolicy is the set of checks Verify enforces
// against a HistoricalKeysResponse.
type historicalKeysVerifyPolicy struct {
	// ExpectedIssuer is the entity the caller is trying to authenticate
	// as having issued this response — the response's iss claim must
	// equal it exactly.
	ExpectedIssuer string

	// Algorithm is the algorithm ExpectedIssuer is registered or
	// discovered to sign with. The response header's algorithm must
	// equal it exactly — this is what prevents algorithm-confusion
	// attacks, so it must come from the issuer's own currently published
	// jwks (via its kid), never trusted from the response itself.
	Algorithm fapi.SignatureAlgorithm

	// Now is the time to validate iat against. There is no exp claim to
	// also check here — §8.7.2 defines no expiry for the response JWT
	// itself (each individual HistoricalKey carries its own exp
	// instead); this response is a point-in-time answer, not a
	// credential with its own validity window, the same shape
	// trustMarkStatusResponseVerifyPolicy already has for the identical
	// reason.
	Now time.Time

	// MaxClockSkew bounds how far in the future an iat claim may be.
	// Zero means no tolerance.
	MaxClockSkew time.Duration
}

// Verify checks r's signature against pub and its claims against
// policy, returning the response's now-trusted claims.
func (r parsedHistoricalKeysResponse) Verify(pub crypto.PublicKey, policy historicalKeysVerifyPolicy) (HistoricalKeysClaims, error) {
	if policy.ExpectedIssuer == "" {
		return HistoricalKeysClaims{}, fmt.Errorf("federation: ExpectedIssuer is empty")
	}
	if policy.Now.IsZero() {
		return HistoricalKeysClaims{}, fmt.Errorf("federation: Now is zero")
	}

	if err := r.compact.Verify(pub, policy.Algorithm); err != nil {
		return HistoricalKeysClaims{}, fmt.Errorf("federation: %w", err)
	}
	c := r.claims

	if c.Issuer != policy.ExpectedIssuer {
		return HistoricalKeysClaims{}, errHistoricalKeysIssuerMismatch
	}
	if policy.Now.Before(c.IssuedAt.Add(-policy.MaxClockSkew)) {
		return HistoricalKeysClaims{}, errHistoricalKeysNotYetValid
	}

	return c, nil
}

// rawHistoricalKey is one "keys" array entry's historical-keys-specific
// members — parsed separately from its JWK material (kty/crv/x/y/n/e/
// kid/alg), which goes through jose.ParseJWKSet via a synthetic
// single-entry set instead, reusing that package's own algorithm
// detection and shape validation rather than duplicating it. "revoked"
// stays raw until decodeKeyRevocation reads it: encoding/json would
// merge the copies of a repeated "revoked" into one struct, taking
// revoked_at from one and reason from another. parseHistoricalKeysClaims
// refuses a repeated member whose copies differ, anywhere in the claims
// set, before any of them is decoded, and parseHistoricalKeyEntry's
// jose.ParseJWKSet skips an entry repeating a member at all, identical
// copies included, so neither a merge nor a last copy is ever read.
type rawHistoricalKey struct {
	IAT     *numericdate.Value `json:"iat"`
	EXP     *numericdate.Value `json:"exp"`
	NBF     *numericdate.Value `json:"nbf"`
	Revoked json.RawMessage    `json:"revoked"`
}

// rawKeyRevocation is a historical key entry's "revoked" object.
type rawKeyRevocation struct {
	RevokedAt *numericdate.Value `json:"revoked_at"`
	Reason    string             `json:"reason"`
}

// decodeKeyRevocation decodes raw, a historical key entry's "revoked"
// member, as received: nil when it's absent or null, and false when it
// isn't an object of the expected shape.
func decodeKeyRevocation(raw json.RawMessage) (*rawKeyRevocation, bool) {
	if len(raw) == 0 || string(raw) == "null" {
		return nil, true
	}
	var revoked rawKeyRevocation
	if err := json.Unmarshal(raw, &revoked); err != nil {
		return nil, false
	}
	return &revoked, true
}

func parseHistoricalKeysClaims(payload []byte) (HistoricalKeysClaims, error) {
	raw, err := decodeClaimsObject(payload)
	if err != nil {
		return HistoricalKeysClaims{}, err
	}

	iss, err := popRequiredString(raw, "iss")
	if err != nil {
		return HistoricalKeysClaims{}, err
	}
	iat, err := popRequiredInt64(raw, "iat")
	if err != nil {
		return HistoricalKeysClaims{}, err
	}
	keysRaw, ok := raw["keys"]
	if !ok {
		return HistoricalKeysClaims{}, fmt.Errorf("%w: missing \"keys\"", errMalformedClaims)
	}
	var entries []json.RawMessage
	if err := json.Unmarshal(keysRaw, &entries); err != nil {
		return HistoricalKeysClaims{}, fmt.Errorf("%w: keys: %v", errMalformedClaims, err)
	}

	keys := make([]HistoricalKey, 0, len(entries))
	for _, entry := range entries {
		key, ok := parseHistoricalKeyEntry(entry)
		if !ok {
			continue
		}
		keys = append(keys, key)
	}

	return HistoricalKeysClaims{Issuer: iss, IssuedAt: time.Unix(iat, 0), Keys: keys}, nil
}

// parseHistoricalKeyEntry parses one "keys" array entry, reporting ok
// false for anything that doesn't yield a usable HistoricalKey (an
// unsupported/malformed JWK, or a missing REQUIRED "kid", "exp" or
// "revoked_at") — see
// HistoricalKeysClaims.Keys's own doc comment for why that's a skip,
// not a hard failure of the whole response.
func parseHistoricalKeyEntry(entry json.RawMessage) (HistoricalKey, bool) {
	wrapped, err := json.Marshal(map[string][]json.RawMessage{"keys": {entry}})
	if err != nil {
		return HistoricalKey{}, false
	}
	parsed, err := jose.ParseJWKSet(wrapped)
	if err != nil || len(parsed) != 1 {
		return HistoricalKey{}, false
	}

	var extra rawHistoricalKey
	if err := json.Unmarshal(entry, &extra); err != nil {
		return HistoricalKey{}, false
	}
	revoked, ok := decodeKeyRevocation(extra.Revoked)
	if !ok {
		return HistoricalKey{}, false
	}
	// §8.7.2: each key's kid and exp are REQUIRED, and so is a
	// revocation's revoked_at.
	if extra.EXP == nil || parsed[0].KeyID == "" || (revoked != nil && revoked.RevokedAt == nil) {
		return HistoricalKey{}, false
	}

	key := HistoricalKey{
		KeyID: parsed[0].KeyID, Algorithm: parsed[0].Algorithm, PublicKey: parsed[0].PublicKey,
		ExpiresAt: extra.EXP.Time(),
	}
	if extra.IAT != nil {
		key.IssuedAt = extra.IAT.Time()
	}
	if extra.NBF != nil {
		key.NotBefore = extra.NBF.Time()
	}
	if revoked != nil {
		key.Revoked = &KeyRevocation{
			RevokedAt: revoked.RevokedAt.Time(),
			Reason:    KeyRevocationReason(revoked.Reason),
		}
	}
	return key, true
}

// createHistoricalKeysResponseParams describes one Federation Historical
// Keys response to create (OpenID Federation 1.0 §8.7.2).
type createHistoricalKeysResponseParams struct {
	// Signer produces the response's signature — this entity's own
	// currently active federation key (a historical key itself, being
	// retired, is never used to sign the response naming it).
	Signer crypto.Signer

	// Algorithm Signer signs with.
	Algorithm fapi.SignatureAlgorithm

	// KeyID is recorded in the response's "kid" header. Required —
	// OpenID Federation 1.0 §8.7.2: "Historical keys JWTs MUST include
	// the kid (Key ID) header parameter."
	KeyID string

	// Issuer is the "iss" claim — this entity's own Entity Identifier.
	Issuer string

	// Now is the response's issuance time ("iat").
	Now time.Time

	// Keys is the "keys" claim — every historical key to publish. May be
	// empty: an entity that hasn't yet retired a key publishes an empty
	// array, which §8.7.2's REQUIRED "keys" claim still permits.
	Keys []HistoricalKeyParams
}

// createHistoricalKeysResponse builds and signs a Federation Historical
// Keys response JWT for p.
func createHistoricalKeysResponse(p createHistoricalKeysResponseParams) (string, error) {
	if p.Signer == nil {
		return "", fmt.Errorf("federation: signer is nil")
	}
	if !p.Algorithm.IsValid() {
		return "", fmt.Errorf("federation: invalid algorithm %v", p.Algorithm)
	}
	if p.KeyID == "" {
		return "", fmt.Errorf(`federation: key id is required (OpenID Federation 1.0 §8.7.2: "Historical keys JWTs MUST include the kid (Key ID) header parameter")`)
	}
	if p.Issuer == "" {
		return "", fmt.Errorf("federation: issuer is empty")
	}
	if p.Now.IsZero() {
		return "", fmt.Errorf("federation: now is zero")
	}

	// make, not a nil slice, so an empty Keys still encodes as the
	// REQUIRED "keys" array (§8.7.2) rather than null.
	keys := make([]json.RawMessage, len(p.Keys))
	for i, k := range p.Keys {
		raw, err := historicalKeyJSON(k)
		if err != nil {
			return "", fmt.Errorf("federation: keys[%d]: %w", i, err)
		}
		keys[i] = raw
	}

	claims := map[string]any{
		"iss": p.Issuer, "iat": p.Now.Unix(), "keys": keys,
	}
	return signClaims(p.Signer, p.Algorithm, p.KeyID, historicalKeysJWTType, claims)
}

// historicalKeyJSON builds one "keys" array entry: k's own JWK
// representation (via jose.NewJWK, the same base every other JWK this
// module emits goes through), extended with the historical-keys-specific
// iat/exp/nbf/revoked members §8.7.2 defines on top of the base JWK
// shape.
func historicalKeyJSON(k HistoricalKeyParams) (json.RawMessage, error) {
	if k.KeyID == "" {
		return nil, fmt.Errorf("key id is required")
	}
	if !k.Algorithm.IsValid() {
		return nil, fmt.Errorf("invalid algorithm %v", k.Algorithm)
	}
	if k.PublicKey == nil {
		return nil, fmt.Errorf("public key is required")
	}
	if k.ExpiresAt.IsZero() {
		return nil, fmt.Errorf("exp is required")
	}
	if k.Revoked != nil && k.Revoked.RevokedAt.IsZero() {
		return nil, fmt.Errorf("revoked_at is required")
	}

	jwk, err := jose.NewJWK(k.PublicKey, k.Algorithm)
	if err != nil {
		return nil, fmt.Errorf("build jwk: %w", err)
	}
	base, err := jwk.WithKeyID(k.KeyID).MarshalJSON()
	if err != nil {
		return nil, fmt.Errorf("marshal jwk: %w", err)
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(base, &fields); err != nil {
		return nil, fmt.Errorf("unmarshal jwk: %w", err)
	}

	if !k.IssuedAt.IsZero() {
		fields["iat"], _ = json.Marshal(k.IssuedAt.Unix())
	}
	fields["exp"], _ = json.Marshal(k.ExpiresAt.Unix())
	if !k.NotBefore.IsZero() {
		fields["nbf"], _ = json.Marshal(k.NotBefore.Unix())
	}
	if k.Revoked != nil {
		revoked := map[string]any{"revoked_at": k.Revoked.RevokedAt.Unix()}
		// §8.7.3: "The reason MAY be omitted" — an empty Reason omits the
		// member rather than publishing "" as though it were a reason.
		if k.Revoked.Reason != "" {
			revoked["reason"] = string(k.Revoked.Reason)
		}
		fields["revoked"], _ = json.Marshal(revoked)
	}
	return json.Marshal(fields)
}
