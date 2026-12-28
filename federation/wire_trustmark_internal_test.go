package federation

import (
	"crypto/ecdsa"
	"encoding/json"
	"errors"
	"testing"
	"time"

	fapi "go.idfoundry.dev/fapigo"
	"go.idfoundry.dev/fapigo/internal/jose"
)

// createTrustMarkToken signs a Trust Mark JWT with the given claims,
// typ (pass trustMarkJWTType for a well-formed one) and kid, bypassing
// createTrustMark entirely — used only for cases createTrustMark
// itself can't produce (a wrong typ header, a malformed claim), so
// those parse/verify tests aren't coupled to createTrustMark's own
// correctness.
func createTrustMarkToken(t *testing.T, key *ecdsa.PrivateKey, kid, typ string, claims map[string]any) string {
	t.Helper()
	payload, err := json.Marshal(claims)
	if err != nil {
		t.Fatalf("marshal claims: %v", err)
	}
	token, err := jose.Sign(key, jose.Header{Algorithm: fapi.ES256, Type: typ, KeyID: kid}, payload)
	if err != nil {
		t.Fatalf("jose.Sign: %v", err)
	}
	return token
}

func validTrustMarkClaims(now time.Time) map[string]any {
	return map[string]any{
		"iss":             "https://issuer.example.org",
		"sub":             "https://rp.example.org",
		"trust_mark_type": "https://federation.example.org/marks/certified",
		"iat":             now.Unix(),
		"exp":             now.Add(time.Hour).Unix(),
	}
}

func defaultTrustMarkVerifyPolicy(now time.Time) trustMarkVerifyPolicy {
	return trustMarkVerifyPolicy{
		ExpectedSubject:       "https://rp.example.org",
		ExpectedTrustMarkType: "https://federation.example.org/marks/certified",
		Algorithm:             fapi.ES256,
		Now:                   now,
	}
}

func TestParseTrustMarkAndVerifyRoundTrip(t *testing.T) {
	key := generateKey(t)
	now := time.Now()
	token := createTrustMarkToken(t, key, "issuer-kid", trustMarkJWTType, validTrustMarkClaims(now))

	tm, err := parseTrustMark(token)
	if err != nil {
		t.Fatalf("parseTrustMark: %v", err)
	}
	if tm.ClaimedIssuer() != "https://issuer.example.org" {
		t.Errorf("ClaimedIssuer() = %q", tm.ClaimedIssuer())
	}
	if tm.ClaimedSubject() != "https://rp.example.org" {
		t.Errorf("ClaimedSubject() = %q", tm.ClaimedSubject())
	}
	if tm.ClaimedTrustMarkType() != "https://federation.example.org/marks/certified" {
		t.Errorf("ClaimedTrustMarkType() = %q", tm.ClaimedTrustMarkType())
	}
	if tm.KeyID() != "issuer-kid" {
		t.Errorf("KeyID() = %q", tm.KeyID())
	}

	claims, err := tm.Verify(&key.PublicKey, defaultTrustMarkVerifyPolicy(now.Add(time.Second)))
	if err != nil {
		t.Fatalf("Verify: %v", err)
	}
	if claims.Issuer != "https://issuer.example.org" {
		t.Errorf("claims.Issuer = %q", claims.Issuer)
	}
	if claims.ExpiresAt.IsZero() {
		t.Errorf("claims.ExpiresAt is zero, want the declared exp")
	}
}

func TestVerifyTrustMarkAcceptsNoExpiry(t *testing.T) {
	key := generateKey(t)
	now := time.Now()
	claims := validTrustMarkClaims(now)
	delete(claims, "exp")
	token := createTrustMarkToken(t, key, "issuer-kid", trustMarkJWTType, claims)

	tm, err := parseTrustMark(token)
	if err != nil {
		t.Fatalf("parseTrustMark: %v", err)
	}
	verified, err := tm.Verify(&key.PublicKey, defaultTrustMarkVerifyPolicy(now.Add(24*time.Hour)))
	if err != nil {
		t.Fatalf("Verify(no exp, far in the future): %v, want nil error", err)
	}
	if !verified.ExpiresAt.IsZero() {
		t.Errorf("ExpiresAt = %v, want zero (no exp claim)", verified.ExpiresAt)
	}
}

func TestParseTrustMarkRejectsWrongType(t *testing.T) {
	key := generateKey(t)
	now := time.Now()
	token := createTrustMarkToken(t, key, "issuer-kid", "some-other+jwt", validTrustMarkClaims(now))
	if _, err := parseTrustMark(token); !errors.Is(err, errTrustMarkWrongType) {
		t.Fatalf("parseTrustMark(wrong typ) = %v, want errTrustMarkWrongType", err)
	}
}

func TestParseTrustMarkRejectsMissingType(t *testing.T) {
	key := generateKey(t)
	now := time.Now()
	token := createTrustMarkToken(t, key, "issuer-kid", "", validTrustMarkClaims(now))
	if _, err := parseTrustMark(token); !errors.Is(err, errTrustMarkWrongType) {
		t.Fatalf("parseTrustMark(missing typ) = %v, want errTrustMarkWrongType", err)
	}
}

func TestParseTrustMarkRejectsMissingRequiredClaims(t *testing.T) {
	key := generateKey(t)
	now := time.Now()
	for _, field := range []string{"iss", "sub", "trust_mark_type", "iat"} {
		t.Run(field, func(t *testing.T) {
			claims := validTrustMarkClaims(now)
			delete(claims, field)
			token := createTrustMarkToken(t, key, "issuer-kid", trustMarkJWTType, claims)
			if _, err := parseTrustMark(token); !errors.Is(err, errMalformedClaims) {
				t.Fatalf("parseTrustMark(missing %s) = %v, want errMalformedClaims", field, err)
			}
		})
	}
}

func TestParseTrustMarkRejectsNonJSONPayload(t *testing.T) {
	key := generateKey(t)
	token, err := jose.Sign(key, jose.Header{Algorithm: fapi.ES256, Type: trustMarkJWTType, KeyID: "k"}, []byte("not json"))
	if err != nil {
		t.Fatalf("jose.Sign: %v", err)
	}
	if _, err := parseTrustMark(token); !errors.Is(err, errMalformedClaims) {
		t.Fatalf("parseTrustMark(non-JSON payload) = %v, want errMalformedClaims", err)
	}
}

func TestTrustMarkVerifyRejectsSubjectMismatch(t *testing.T) {
	key := generateKey(t)
	now := time.Now()
	token := createTrustMarkToken(t, key, "issuer-kid", trustMarkJWTType, validTrustMarkClaims(now))
	tm, err := parseTrustMark(token)
	if err != nil {
		t.Fatalf("parseTrustMark: %v", err)
	}
	policy := defaultTrustMarkVerifyPolicy(now)
	policy.ExpectedSubject = "https://someone-else.example.org"
	if _, err := tm.Verify(&key.PublicKey, policy); !errors.Is(err, errSubjectMismatch) {
		t.Fatalf("Verify(wrong subject) = %v, want errSubjectMismatch", err)
	}
}

func TestVerifyTrustMarkRejectsTypeMismatch(t *testing.T) {
	key := generateKey(t)
	now := time.Now()
	token := createTrustMarkToken(t, key, "issuer-kid", trustMarkJWTType, validTrustMarkClaims(now))
	tm, err := parseTrustMark(token)
	if err != nil {
		t.Fatalf("parseTrustMark: %v", err)
	}
	policy := defaultTrustMarkVerifyPolicy(now)
	policy.ExpectedTrustMarkType = "https://federation.example.org/marks/different"
	if _, err := tm.Verify(&key.PublicKey, policy); !errors.Is(err, errTrustMarkTypeMismatch) {
		t.Fatalf("Verify(wrong trust_mark_type) = %v, want errTrustMarkTypeMismatch", err)
	}
}

func TestTrustMarkVerifyRejectsExpired(t *testing.T) {
	key := generateKey(t)
	now := time.Now()
	token := createTrustMarkToken(t, key, "issuer-kid", trustMarkJWTType, validTrustMarkClaims(now))
	tm, err := parseTrustMark(token)
	if err != nil {
		t.Fatalf("parseTrustMark: %v", err)
	}
	if _, err := tm.Verify(&key.PublicKey, defaultTrustMarkVerifyPolicy(now.Add(2*time.Hour))); !errors.Is(err, errTrustMarkExpired) {
		t.Fatalf("Verify(expired) = %v, want errTrustMarkExpired", err)
	}
}

func TestVerifyTrustMarkRejectsNotYetValid(t *testing.T) {
	key := generateKey(t)
	now := time.Now()
	token := createTrustMarkToken(t, key, "issuer-kid", trustMarkJWTType, validTrustMarkClaims(now))
	tm, err := parseTrustMark(token)
	if err != nil {
		t.Fatalf("parseTrustMark: %v", err)
	}
	if _, err := tm.Verify(&key.PublicKey, defaultTrustMarkVerifyPolicy(now.Add(-time.Hour))); !errors.Is(err, errTrustMarkNotYetValid) {
		t.Fatalf("Verify(not yet valid) = %v, want errTrustMarkNotYetValid", err)
	}
}

func TestVerifyTrustMarkRejectsWrongKey(t *testing.T) {
	key := generateKey(t)
	otherKey := generateKey(t)
	now := time.Now()
	token := createTrustMarkToken(t, key, "issuer-kid", trustMarkJWTType, validTrustMarkClaims(now))
	tm, err := parseTrustMark(token)
	if err != nil {
		t.Fatalf("parseTrustMark: %v", err)
	}
	if _, err := tm.Verify(&otherKey.PublicKey, defaultTrustMarkVerifyPolicy(now)); err == nil {
		t.Fatalf("Verify(wrong key) = nil error, want error")
	}
}

func TestVerifyTrustMarkRejectsMissingSubject(t *testing.T) {
	key := generateKey(t)
	now := time.Now()
	token := createTrustMarkToken(t, key, "issuer-kid", trustMarkJWTType, validTrustMarkClaims(now))
	tm, err := parseTrustMark(token)
	if err != nil {
		t.Fatalf("parseTrustMark: %v", err)
	}
	policy := defaultTrustMarkVerifyPolicy(now)
	policy.ExpectedSubject = ""
	if _, err := tm.Verify(&key.PublicKey, policy); err == nil {
		t.Fatalf("Verify(empty ExpectedSubject) = nil error, want error")
	}
	policy = defaultTrustMarkVerifyPolicy(now)
	policy.ExpectedTrustMarkType = ""
	if _, err := tm.Verify(&key.PublicKey, policy); err == nil {
		t.Fatalf("Verify(empty ExpectedTrustMarkType) = nil error, want error")
	}
	policy = defaultTrustMarkVerifyPolicy(now)
	policy.Now = time.Time{}
	if _, err := tm.Verify(&key.PublicKey, policy); err == nil {
		t.Fatalf("Verify(zero Now) = nil error, want error")
	}
}

func TestParseTrustMarkRejectsMalformedCompact(t *testing.T) {
	if _, err := parseTrustMark("not-a-jws-at-all"); err == nil {
		t.Fatalf("parseTrustMark(garbage) = nil error, want error")
	}
}

func TestParseTrustMarkRejectsMalformedExp(t *testing.T) {
	key := generateKey(t)
	now := time.Now()
	claims := validTrustMarkClaims(now)
	claims["exp"] = "not-a-number"
	token := createTrustMarkToken(t, key, "issuer-kid", trustMarkJWTType, claims)
	if _, err := parseTrustMark(token); !errors.Is(err, errMalformedClaims) {
		t.Fatalf("parseTrustMark(malformed exp) = %v, want errMalformedClaims", err)
	}
}

func TestTrustMarkAlgorithm(t *testing.T) {
	key := generateKey(t)
	now := time.Now()
	token := createTrustMarkToken(t, key, "issuer-kid", trustMarkJWTType, validTrustMarkClaims(now))
	tm, err := parseTrustMark(token)
	if err != nil {
		t.Fatalf("parseTrustMark: %v", err)
	}
	if tm.Algorithm() != fapi.ES256 {
		t.Errorf("Algorithm() = %v, want ES256", tm.Algorithm())
	}
}

func TestTrustMarkClaimedDelegationAbsent(t *testing.T) {
	key := generateKey(t)
	now := time.Now()
	token := createTrustMarkToken(t, key, "issuer-kid", trustMarkJWTType, validTrustMarkClaims(now))
	tm, err := parseTrustMark(token)
	if err != nil {
		t.Fatalf("parseTrustMark: %v", err)
	}
	if tm.ClaimedDelegation() != "" {
		t.Errorf("ClaimedDelegation() = %q, want empty", tm.ClaimedDelegation())
	}
}

func TestTrustMarkClaimedDelegationPresent(t *testing.T) {
	key := generateKey(t)
	now := time.Now()
	claims := validTrustMarkClaims(now)
	claims["delegation"] = "opaque-delegation-jwt"
	token := createTrustMarkToken(t, key, "issuer-kid", trustMarkJWTType, claims)
	tm, err := parseTrustMark(token)
	if err != nil {
		t.Fatalf("parseTrustMark: %v", err)
	}
	if tm.ClaimedDelegation() != "opaque-delegation-jwt" {
		t.Errorf("ClaimedDelegation() = %q, want opaque-delegation-jwt", tm.ClaimedDelegation())
	}
}

func TestParseTrustMarkRejectsEmptyDelegation(t *testing.T) {
	key := generateKey(t)
	now := time.Now()
	claims := validTrustMarkClaims(now)
	claims["delegation"] = ""
	token := createTrustMarkToken(t, key, "issuer-kid", trustMarkJWTType, claims)
	if _, err := parseTrustMark(token); !errors.Is(err, errMalformedClaims) {
		t.Fatalf("parseTrustMark(empty delegation) = %v, want errMalformedClaims", err)
	}
}

// --- Trust Mark Delegation --------------------------------------------
//
// createTrustMarkToken (defined above) builds a delegation JWT too —
// same shape, just a different typ/claims set; no separate helper
// needed.

func validTrustMarkDelegationClaims(now time.Time) map[string]any {
	return map[string]any{
		"iss":             "https://owner.example.org",
		"sub":             "https://issuer.example.org",
		"trust_mark_type": "https://federation.example.org/marks/certified",
		"iat":             now.Unix(),
		"exp":             now.Add(time.Hour).Unix(),
	}
}

func defaultTrustMarkDelegationVerifyPolicy(now time.Time) trustMarkDelegationVerifyPolicy {
	return trustMarkDelegationVerifyPolicy{
		ExpectedIssuer:        "https://owner.example.org",
		ExpectedSubject:       "https://issuer.example.org",
		ExpectedTrustMarkType: "https://federation.example.org/marks/certified",
		Algorithm:             fapi.ES256,
		Now:                   now,
	}
}

func TestParseTrustMarkDelegationAndVerifyRoundTrip(t *testing.T) {
	key := generateKey(t)
	now := time.Now()
	token := createTrustMarkToken(t, key, "owner-kid", trustMarkDelegationJWTType, validTrustMarkDelegationClaims(now))

	d, err := parseTrustMarkDelegation(token)
	if err != nil {
		t.Fatalf("parseTrustMarkDelegation: %v", err)
	}
	if d.ClaimedIssuer() != "https://owner.example.org" {
		t.Errorf("ClaimedIssuer() = %q", d.ClaimedIssuer())
	}
	if d.ClaimedSubject() != "https://issuer.example.org" {
		t.Errorf("ClaimedSubject() = %q", d.ClaimedSubject())
	}
	if d.ClaimedTrustMarkType() != "https://federation.example.org/marks/certified" {
		t.Errorf("ClaimedTrustMarkType() = %q", d.ClaimedTrustMarkType())
	}
	if d.KeyID() != "owner-kid" {
		t.Errorf("KeyID() = %q", d.KeyID())
	}
	if d.Algorithm() != fapi.ES256 {
		t.Errorf("Algorithm() = %v, want ES256", d.Algorithm())
	}

	claims, err := d.Verify(&key.PublicKey, defaultTrustMarkDelegationVerifyPolicy(now.Add(time.Second)))
	if err != nil {
		t.Fatalf("Verify: %v", err)
	}
	if claims.Issuer != "https://owner.example.org" {
		t.Errorf("claims.Issuer = %q", claims.Issuer)
	}
}

func TestVerifyTrustMarkDelegationAcceptsNoExpiry(t *testing.T) {
	key := generateKey(t)
	now := time.Now()
	claims := validTrustMarkDelegationClaims(now)
	delete(claims, "exp")
	token := createTrustMarkToken(t, key, "owner-kid", trustMarkDelegationJWTType, claims)

	d, err := parseTrustMarkDelegation(token)
	if err != nil {
		t.Fatalf("parseTrustMarkDelegation: %v", err)
	}
	verified, err := d.Verify(&key.PublicKey, defaultTrustMarkDelegationVerifyPolicy(now.Add(24*time.Hour)))
	if err != nil {
		t.Fatalf("Verify(no exp, far in the future): %v, want nil error", err)
	}
	if !verified.ExpiresAt.IsZero() {
		t.Errorf("ExpiresAt = %v, want zero (no exp claim)", verified.ExpiresAt)
	}
}

func TestParseTrustMarkDelegationRejectsWrongType(t *testing.T) {
	key := generateKey(t)
	now := time.Now()
	token := createTrustMarkToken(t, key, "owner-kid", "some-other+jwt", validTrustMarkDelegationClaims(now))
	if _, err := parseTrustMarkDelegation(token); !errors.Is(err, errTrustMarkDelegationWrongType) {
		t.Fatalf("parseTrustMarkDelegation(wrong typ) = %v, want errTrustMarkDelegationWrongType", err)
	}
}

func TestParseTrustMarkDelegationRejectsMissingRequiredClaims(t *testing.T) {
	key := generateKey(t)
	now := time.Now()
	for _, field := range []string{"iss", "sub", "trust_mark_type", "iat"} {
		t.Run(field, func(t *testing.T) {
			claims := validTrustMarkDelegationClaims(now)
			delete(claims, field)
			token := createTrustMarkToken(t, key, "owner-kid", trustMarkDelegationJWTType, claims)
			if _, err := parseTrustMarkDelegation(token); !errors.Is(err, errMalformedClaims) {
				t.Fatalf("parseTrustMarkDelegation(missing %s) = %v, want errMalformedClaims", field, err)
			}
		})
	}
}

func TestParseTrustMarkDelegationRejectsMalformedCompact(t *testing.T) {
	if _, err := parseTrustMarkDelegation("not-a-jws-at-all"); err == nil {
		t.Fatalf("parseTrustMarkDelegation(garbage) = nil error, want error")
	}
}

func TestParseTrustMarkDelegationRejectsNonJSONPayload(t *testing.T) {
	key := generateKey(t)
	token, err := jose.Sign(key, jose.Header{Algorithm: fapi.ES256, Type: trustMarkDelegationJWTType, KeyID: "k"}, []byte("not json"))
	if err != nil {
		t.Fatalf("jose.Sign: %v", err)
	}
	if _, err := parseTrustMarkDelegation(token); !errors.Is(err, errMalformedClaims) {
		t.Fatalf("parseTrustMarkDelegation(non-JSON payload) = %v, want errMalformedClaims", err)
	}
}

func TestParseTrustMarkDelegationRejectsMalformedExp(t *testing.T) {
	key := generateKey(t)
	now := time.Now()
	claims := validTrustMarkDelegationClaims(now)
	claims["exp"] = "not-a-number"
	token := createTrustMarkToken(t, key, "owner-kid", trustMarkDelegationJWTType, claims)
	if _, err := parseTrustMarkDelegation(token); !errors.Is(err, errMalformedClaims) {
		t.Fatalf("parseTrustMarkDelegation(malformed exp) = %v, want errMalformedClaims", err)
	}
}

func TestVerifyTrustMarkDelegationRejectsIssuerMismatch(t *testing.T) {
	key := generateKey(t)
	now := time.Now()
	token := createTrustMarkToken(t, key, "owner-kid", trustMarkDelegationJWTType, validTrustMarkDelegationClaims(now))
	d, err := parseTrustMarkDelegation(token)
	if err != nil {
		t.Fatalf("parseTrustMarkDelegation: %v", err)
	}
	policy := defaultTrustMarkDelegationVerifyPolicy(now)
	policy.ExpectedIssuer = "https://someone-else.example.org"
	if _, err := d.Verify(&key.PublicKey, policy); !errors.Is(err, errIssuerMismatch) {
		t.Fatalf("Verify(wrong issuer) = %v, want errIssuerMismatch", err)
	}
}

func TestVerifyTrustMarkDelegationRejectsSubjectMismatch(t *testing.T) {
	key := generateKey(t)
	now := time.Now()
	token := createTrustMarkToken(t, key, "owner-kid", trustMarkDelegationJWTType, validTrustMarkDelegationClaims(now))
	d, err := parseTrustMarkDelegation(token)
	if err != nil {
		t.Fatalf("parseTrustMarkDelegation: %v", err)
	}
	policy := defaultTrustMarkDelegationVerifyPolicy(now)
	policy.ExpectedSubject = "https://someone-else.example.org"
	if _, err := d.Verify(&key.PublicKey, policy); !errors.Is(err, errSubjectMismatch) {
		t.Fatalf("Verify(wrong subject) = %v, want errSubjectMismatch", err)
	}
}

func TestVerifyTrustMarkDelegationRejectsTypeMismatch(t *testing.T) {
	key := generateKey(t)
	now := time.Now()
	token := createTrustMarkToken(t, key, "owner-kid", trustMarkDelegationJWTType, validTrustMarkDelegationClaims(now))
	d, err := parseTrustMarkDelegation(token)
	if err != nil {
		t.Fatalf("parseTrustMarkDelegation: %v", err)
	}
	policy := defaultTrustMarkDelegationVerifyPolicy(now)
	policy.ExpectedTrustMarkType = "https://federation.example.org/marks/different"
	if _, err := d.Verify(&key.PublicKey, policy); !errors.Is(err, errTrustMarkDelegationTypeMismatch) {
		t.Fatalf("Verify(wrong trust_mark_type) = %v, want errTrustMarkDelegationTypeMismatch", err)
	}
}

func TestVerifyTrustMarkDelegationRejectsExpired(t *testing.T) {
	key := generateKey(t)
	now := time.Now()
	token := createTrustMarkToken(t, key, "owner-kid", trustMarkDelegationJWTType, validTrustMarkDelegationClaims(now))
	d, err := parseTrustMarkDelegation(token)
	if err != nil {
		t.Fatalf("parseTrustMarkDelegation: %v", err)
	}
	if _, err := d.Verify(&key.PublicKey, defaultTrustMarkDelegationVerifyPolicy(now.Add(2*time.Hour))); !errors.Is(err, errTrustMarkDelegationExpired) {
		t.Fatalf("Verify(expired) = %v, want errTrustMarkDelegationExpired", err)
	}
}

func TestVerifyTrustMarkDelegationRejectsNotYetValid(t *testing.T) {
	key := generateKey(t)
	now := time.Now()
	token := createTrustMarkToken(t, key, "owner-kid", trustMarkDelegationJWTType, validTrustMarkDelegationClaims(now))
	d, err := parseTrustMarkDelegation(token)
	if err != nil {
		t.Fatalf("parseTrustMarkDelegation: %v", err)
	}
	if _, err := d.Verify(&key.PublicKey, defaultTrustMarkDelegationVerifyPolicy(now.Add(-time.Hour))); !errors.Is(err, errTrustMarkDelegationNotYetValid) {
		t.Fatalf("Verify(not yet valid) = %v, want errTrustMarkDelegationNotYetValid", err)
	}
}

func TestVerifyTrustMarkDelegationRejectsWrongKey(t *testing.T) {
	key := generateKey(t)
	otherKey := generateKey(t)
	now := time.Now()
	token := createTrustMarkToken(t, key, "owner-kid", trustMarkDelegationJWTType, validTrustMarkDelegationClaims(now))
	d, err := parseTrustMarkDelegation(token)
	if err != nil {
		t.Fatalf("parseTrustMarkDelegation: %v", err)
	}
	if _, err := d.Verify(&otherKey.PublicKey, defaultTrustMarkDelegationVerifyPolicy(now)); err == nil {
		t.Fatalf("Verify(wrong key) = nil error, want error")
	}
}

func TestVerifyTrustMarkDelegationRejectsMissingPolicyFields(t *testing.T) {
	key := generateKey(t)
	now := time.Now()
	token := createTrustMarkToken(t, key, "owner-kid", trustMarkDelegationJWTType, validTrustMarkDelegationClaims(now))
	d, err := parseTrustMarkDelegation(token)
	if err != nil {
		t.Fatalf("parseTrustMarkDelegation: %v", err)
	}
	policy := defaultTrustMarkDelegationVerifyPolicy(now)
	policy.ExpectedIssuer = ""
	if _, err := d.Verify(&key.PublicKey, policy); err == nil {
		t.Fatalf("Verify(empty ExpectedIssuer) = nil error, want error")
	}
	policy = defaultTrustMarkDelegationVerifyPolicy(now)
	policy.ExpectedSubject = ""
	if _, err := d.Verify(&key.PublicKey, policy); err == nil {
		t.Fatalf("Verify(empty ExpectedSubject) = nil error, want error")
	}
	policy = defaultTrustMarkDelegationVerifyPolicy(now)
	policy.ExpectedTrustMarkType = ""
	if _, err := d.Verify(&key.PublicKey, policy); err == nil {
		t.Fatalf("Verify(empty ExpectedTrustMarkType) = nil error, want error")
	}
	policy = defaultTrustMarkDelegationVerifyPolicy(now)
	policy.Now = time.Time{}
	if _, err := d.Verify(&key.PublicKey, policy); err == nil {
		t.Fatalf("Verify(zero Now) = nil error, want error")
	}
}

func TestCreateTrustMarkRoundTripsThroughParseAndVerify(t *testing.T) {
	key := generateKey(t)
	now := time.Now()

	token, err := createTrustMark(createTrustMarkParams{
		Signer: key, Algorithm: fapi.ES256, KeyID: "issuer-kid",
		Issuer: "https://issuer.example.org", Subject: "https://rp.example.org",
		TrustMarkType: "https://federation.example.org/marks/certified",
		Now:           now, Lifetime: time.Hour,
	})
	if err != nil {
		t.Fatalf("createTrustMark: %v", err)
	}

	tm, err := parseTrustMark(token)
	if err != nil {
		t.Fatalf("parseTrustMark: %v", err)
	}
	if tm.KeyID() != "issuer-kid" {
		t.Errorf("KeyID = %q, want \"issuer-kid\"", tm.KeyID())
	}
	claims, err := tm.Verify(&key.PublicKey, defaultTrustMarkVerifyPolicy(now))
	if err != nil {
		t.Fatalf("Verify: %v", err)
	}
	if claims.ExpiresAt.Unix() != now.Add(time.Hour).Unix() {
		t.Errorf("ExpiresAt = %v, want %v", claims.ExpiresAt, now.Add(time.Hour))
	}
}

func TestCreateTrustMarkOmitsExpWhenLifetimeIsZero(t *testing.T) {
	key := generateKey(t)
	now := time.Now()

	token, err := createTrustMark(createTrustMarkParams{
		Signer: key, Algorithm: fapi.ES256, KeyID: "issuer-kid",
		Issuer: "https://issuer.example.org", Subject: "https://rp.example.org",
		TrustMarkType: "https://federation.example.org/marks/certified",
		Now:           now,
	})
	if err != nil {
		t.Fatalf("createTrustMark: %v", err)
	}
	tm, err := parseTrustMark(token)
	if err != nil {
		t.Fatalf("parseTrustMark: %v", err)
	}
	policy := defaultTrustMarkVerifyPolicy(now)
	claims, err := tm.Verify(&key.PublicKey, policy)
	if err != nil {
		t.Fatalf("Verify: %v", err)
	}
	if !claims.ExpiresAt.IsZero() {
		t.Errorf("ExpiresAt = %v, want zero (no exp claim)", claims.ExpiresAt)
	}
}

func TestCreateTrustMarkIncludesDelegation(t *testing.T) {
	key := generateKey(t)
	now := time.Now()

	token, err := createTrustMark(createTrustMarkParams{
		Signer: key, Algorithm: fapi.ES256, KeyID: "issuer-kid",
		Issuer: "https://issuer.example.org", Subject: "https://rp.example.org",
		TrustMarkType: "https://federation.example.org/marks/certified",
		Now:           now, Lifetime: time.Hour, Delegation: "a.b.c",
	})
	if err != nil {
		t.Fatalf("createTrustMark: %v", err)
	}
	tm, err := parseTrustMark(token)
	if err != nil {
		t.Fatalf("parseTrustMark: %v", err)
	}
	if tm.ClaimedDelegation() != "a.b.c" {
		t.Errorf("ClaimedDelegation = %q, want \"a.b.c\"", tm.ClaimedDelegation())
	}
}

func TestCreateTrustMarkRejectsInvalidParams(t *testing.T) {
	valid := func() createTrustMarkParams {
		return createTrustMarkParams{
			Signer: generateKey(t), Algorithm: fapi.ES256, KeyID: "k",
			Issuer: "https://issuer.example.org", Subject: "https://rp.example.org",
			TrustMarkType: "https://federation.example.org/marks/certified",
			Now:           time.Now(),
		}
	}
	cases := map[string]func(*createTrustMarkParams){
		"nil signer":        func(p *createTrustMarkParams) { p.Signer = nil },
		"invalid algorithm": func(p *createTrustMarkParams) { p.Algorithm = fapi.SignatureAlgorithm(255) },
		"empty key id":      func(p *createTrustMarkParams) { p.KeyID = "" },
		"empty issuer":      func(p *createTrustMarkParams) { p.Issuer = "" },
		"empty subject":     func(p *createTrustMarkParams) { p.Subject = "" },
		"empty type":        func(p *createTrustMarkParams) { p.TrustMarkType = "" },
		"zero now":          func(p *createTrustMarkParams) { p.Now = time.Time{} },
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			p := valid()
			mutate(&p)
			if _, err := createTrustMark(p); err == nil {
				t.Fatalf("createTrustMark(%s) = nil error, want error", name)
			}
		})
	}
}

func TestCreateTrustMarkDelegationRoundTripsThroughParseAndVerify(t *testing.T) {
	key := generateKey(t)
	now := time.Now()

	token, err := createTrustMarkDelegation(createTrustMarkDelegationParams{
		Signer: key, Algorithm: fapi.ES256, KeyID: "owner-kid",
		Issuer: "https://owner.example.org", Subject: "https://issuer.example.org",
		TrustMarkType: "https://federation.example.org/marks/certified",
		Now:           now, Lifetime: time.Hour,
	})
	if err != nil {
		t.Fatalf("createTrustMarkDelegation: %v", err)
	}

	d, err := parseTrustMarkDelegation(token)
	if err != nil {
		t.Fatalf("parseTrustMarkDelegation: %v", err)
	}
	if d.KeyID() != "owner-kid" {
		t.Errorf("KeyID = %q, want \"owner-kid\"", d.KeyID())
	}
	claims, err := d.Verify(&key.PublicKey, trustMarkDelegationVerifyPolicy{
		ExpectedIssuer: "https://owner.example.org", ExpectedSubject: "https://issuer.example.org",
		ExpectedTrustMarkType: "https://federation.example.org/marks/certified",
		Algorithm:             fapi.ES256, Now: now,
	})
	if err != nil {
		t.Fatalf("Verify: %v", err)
	}
	if claims.ExpiresAt.Unix() != now.Add(time.Hour).Unix() {
		t.Errorf("ExpiresAt = %v, want %v", claims.ExpiresAt, now.Add(time.Hour))
	}
}

func TestCreateTrustMarkDelegationOmitsExpWhenLifetimeIsZero(t *testing.T) {
	key := generateKey(t)
	now := time.Now()

	token, err := createTrustMarkDelegation(createTrustMarkDelegationParams{
		Signer: key, Algorithm: fapi.ES256, KeyID: "owner-kid",
		Issuer: "https://owner.example.org", Subject: "https://issuer.example.org",
		TrustMarkType: "https://federation.example.org/marks/certified",
		Now:           now,
	})
	if err != nil {
		t.Fatalf("createTrustMarkDelegation: %v", err)
	}
	d, err := parseTrustMarkDelegation(token)
	if err != nil {
		t.Fatalf("parseTrustMarkDelegation: %v", err)
	}
	claims, err := d.Verify(&key.PublicKey, trustMarkDelegationVerifyPolicy{
		ExpectedIssuer: "https://owner.example.org", ExpectedSubject: "https://issuer.example.org",
		ExpectedTrustMarkType: "https://federation.example.org/marks/certified",
		Algorithm:             fapi.ES256, Now: now,
	})
	if err != nil {
		t.Fatalf("Verify: %v", err)
	}
	if !claims.ExpiresAt.IsZero() {
		t.Errorf("ExpiresAt = %v, want zero (no exp claim)", claims.ExpiresAt)
	}
}

func TestCreateTrustMarkDelegationRejectsInvalidParams(t *testing.T) {
	valid := func() createTrustMarkDelegationParams {
		return createTrustMarkDelegationParams{
			Signer: generateKey(t), Algorithm: fapi.ES256, KeyID: "k",
			Issuer: "https://owner.example.org", Subject: "https://issuer.example.org",
			TrustMarkType: "https://federation.example.org/marks/certified",
			Now:           time.Now(),
		}
	}
	cases := map[string]func(*createTrustMarkDelegationParams){
		"nil signer":        func(p *createTrustMarkDelegationParams) { p.Signer = nil },
		"invalid algorithm": func(p *createTrustMarkDelegationParams) { p.Algorithm = fapi.SignatureAlgorithm(255) },
		"empty key id":      func(p *createTrustMarkDelegationParams) { p.KeyID = "" },
		"empty issuer":      func(p *createTrustMarkDelegationParams) { p.Issuer = "" },
		"empty subject":     func(p *createTrustMarkDelegationParams) { p.Subject = "" },
		"empty type":        func(p *createTrustMarkDelegationParams) { p.TrustMarkType = "" },
		"zero now":          func(p *createTrustMarkDelegationParams) { p.Now = time.Time{} },
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			p := valid()
			mutate(&p)
			if _, err := createTrustMarkDelegation(p); err == nil {
				t.Fatalf("createTrustMarkDelegation(%s) = nil error, want error", name)
			}
		})
	}
}
