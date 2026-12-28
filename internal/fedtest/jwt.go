package fedtest

import (
	"crypto"
	"encoding/json"
	"testing"
	"time"

	fapi "go.idfoundry.dev/fapigo"
	"go.idfoundry.dev/fapigo/internal/jose"
)

// The "typ" header of the JWTs OpenID Federation 1.0 defines that the
// tests using this package read or forge.
const (
	EntityStatementType = "entity-statement+jwt"
	TrustMarkType       = "trust-mark+jwt"
	HistoricalKeysType  = "jwk-set+jwt"
)

// JWT is a signed JWT's header and claims, as they came.
type JWT struct {
	Header jose.Header
	Claims map[string]json.RawMessage
}

// Sign returns claims as a JWT under header, signed by signer. It checks
// nothing about either: it is for the JWT a test needs and no issuer of
// package federation would build.
func Sign(t testing.TB, signer crypto.Signer, header jose.Header, claims map[string]any) string {
	t.Helper()
	payload, err := json.Marshal(claims)
	if err != nil {
		t.Fatalf("fedtest.Sign: marshal the claims: %v", err)
	}
	token, err := jose.Sign(signer, header, payload)
	if err != nil {
		t.Fatalf("fedtest.Sign: %v", err)
	}
	return token
}

// SignStatement is Sign for an Entity Statement: claims under the
// entity-statement+jwt typ, with keyID as the header's kid.
func SignStatement(t testing.TB, signer crypto.Signer, algorithm fapi.SignatureAlgorithm, keyID string, claims map[string]any) string {
	t.Helper()
	return Sign(t, signer, jose.Header{Algorithm: algorithm, Type: EntityStatementType, KeyID: keyID}, claims)
}

// Read returns token's header and claims without verifying anything.
func Read(t testing.TB, token string) JWT {
	t.Helper()
	jwt, _ := read(t, token)
	return jwt
}

func read(t testing.TB, token string) (JWT, jose.Compact) {
	t.Helper()
	compact, err := jose.ParseCompact(token)
	if err != nil {
		t.Fatalf("fedtest: not a compact JWT: %v", err)
	}
	var claims map[string]json.RawMessage
	if err := json.Unmarshal(compact.Payload, &claims); err != nil {
		t.Fatalf("fedtest: the JWT's payload isn't a JSON object: %v", err)
	}
	return JWT{Header: compact.Header, Claims: claims}, compact
}

// Verified returns token's header and claims once its signature
// verifies under key with algorithm, failing t otherwise. It judges
// nothing else.
func Verified(t testing.TB, token string, key crypto.PublicKey, algorithm fapi.SignatureAlgorithm) JWT {
	t.Helper()
	jwt, compact := read(t, token)
	if err := compact.Verify(key, algorithm); err != nil {
		t.Fatalf("fedtest: the JWT's signature doesn't verify under the given key as %v: %v", algorithm, err)
	}
	return jwt
}

// StatementPolicy is what VerifiedStatement holds an Entity Statement
// to.
type StatementPolicy struct {
	// Issuer and Subject are the statement's "iss" and "sub": equal for
	// an Entity Configuration.
	Issuer, Subject string

	// Algorithm is the algorithm the statement must be signed with.
	Algorithm fapi.SignatureAlgorithm

	// Now is the time its "iat" and "exp" are judged at.
	Now time.Time

	// MaxLifetime bounds how far past Now its "exp" may be.
	MaxLifetime time.Duration

	// MaxClockSkew is how far in the future its "iat" may be, and how
	// long past its "exp" it is still accepted. Zero allows none.
	MaxClockSkew time.Duration
}

// ReadStatement returns an Entity Statement's header and claims
// without verifying its signature, failing t unless it has the shape of
// one: its "typ" is entity-statement+jwt, its header names a "kid", and
// it carries "iss", "sub", "iat", "exp" and a "jwks" with at least one
// usable key.
func ReadStatement(t testing.TB, token string) JWT {
	t.Helper()
	jwt := Read(t, token)
	requireStatementShape(t, jwt)
	return jwt
}

func requireStatementShape(t testing.TB, jwt JWT) {
	t.Helper()
	if !jose.TypeIs(jwt.Header.Type, EntityStatementType) {
		t.Fatalf("fedtest: the statement's typ is %q, want %s", jwt.Header.Type, EntityStatementType)
	}
	if jwt.Header.KeyID == "" {
		t.Fatalf("fedtest: the statement's header names no kid")
	}
	jwt.String(t, "iss")
	jwt.String(t, "sub")
	jwt.Time(t, "iat")
	jwt.Time(t, "exp")
	if len(jwt.Keys(t)) == 0 {
		t.Fatalf("fedtest: the statement's jwks holds no usable key")
	}
}

// VerifiedStatement returns an Entity Statement's header and claims
// once it holds to policy, failing t otherwise: it has the shape
// ReadStatement requires, its signature verifies under key with
// policy.Algorithm, its issuer and subject are policy's, and Now is
// within its lifetime.
func VerifiedStatement(t testing.TB, token string, key crypto.PublicKey, policy StatementPolicy) JWT {
	t.Helper()
	jwt := Verified(t, token, key, policy.Algorithm)
	requireStatementShape(t, jwt)
	if iss, sub := jwt.String(t, "iss"), jwt.String(t, "sub"); iss != policy.Issuer || sub != policy.Subject {
		t.Fatalf("fedtest: the statement's iss/sub = %q/%q, want %q/%q", iss, sub, policy.Issuer, policy.Subject)
	}
	issuedAt, expiresAt := jwt.Time(t, "iat"), jwt.Time(t, "exp")
	switch {
	case policy.Now.After(expiresAt.Add(policy.MaxClockSkew)):
		t.Fatalf("fedtest: the statement expired at %v, before %v", expiresAt, policy.Now)
	case expiresAt.Sub(policy.Now) > policy.MaxLifetime+policy.MaxClockSkew:
		t.Fatalf("fedtest: the statement expires at %v, more than %v after %v", expiresAt, policy.MaxLifetime, policy.Now)
	case policy.Now.Before(issuedAt.Add(-policy.MaxClockSkew)):
		t.Fatalf("fedtest: the statement was issued at %v, after %v", issuedAt, policy.Now)
	}
	return jwt
}

// Decode reads the claim into the value into points at, failing t when
// the JWT has no such claim or it doesn't fit.
func (j JWT) Decode(t testing.TB, claim string, into any) {
	t.Helper()
	raw, ok := j.Claims[claim]
	if !ok {
		t.Fatalf("fedtest: the JWT has no %q claim", claim)
	}
	if err := json.Unmarshal(raw, into); err != nil {
		t.Fatalf("fedtest: the JWT's %q claim, %s: %v", claim, raw, err)
	}
}

// String is the claim's string value. It fails t when the claim is
// absent or not a string.
func (j JWT) String(t testing.TB, claim string) string {
	t.Helper()
	var value string
	j.Decode(t, claim, &value)
	return value
}

// Strings is the claim's array of strings, or nil when the JWT has no
// such claim. It fails t when the claim is anything else.
func (j JWT) Strings(t testing.TB, claim string) []string {
	t.Helper()
	if _, ok := j.Claims[claim]; !ok {
		return nil
	}
	var values []string
	j.Decode(t, claim, &values)
	return values
}

// Time is the claim's NumericDate. It fails t when the claim is absent
// or not a whole number of seconds.
func (j JWT) Time(t testing.TB, claim string) time.Time {
	t.Helper()
	var seconds int64
	j.Decode(t, claim, &seconds)
	return time.Unix(seconds, 0)
}

// Keys is the usable keys of the JWT's "jwks" claim, an Entity
// Statement's own. It fails t when the claim is absent or not a JWK
// Set.
func (j JWT) Keys(t testing.TB) []jose.ParsedJWK {
	t.Helper()
	raw, ok := j.Claims["jwks"]
	if !ok {
		t.Fatalf("fedtest: the JWT has no \"jwks\" claim")
	}
	keys, err := jose.ParseJWKSet(raw)
	if err != nil {
		t.Fatalf("fedtest: the JWT's jwks: %v", err)
	}
	return keys
}

// Metadata is the JWT's "metadata" claim, by Entity Type, or nil when
// it has none.
func (j JWT) Metadata(t testing.TB) map[string]json.RawMessage {
	t.Helper()
	if _, ok := j.Claims["metadata"]; !ok {
		return nil
	}
	var metadata map[string]json.RawMessage
	j.Decode(t, "metadata", &metadata)
	return metadata
}
