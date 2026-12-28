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

// createTrustMarkStatusResponseToken mirrors createTrustMarkToken —
// used only for cases createTrustMarkStatusResponse itself can't
// produce (a wrong typ header, a malformed claim).
func createTrustMarkStatusResponseToken(t *testing.T, key *ecdsa.PrivateKey, kid, typ string, claims map[string]any) string {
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

func validTrustMarkStatusResponseClaims(now time.Time) map[string]any {
	return map[string]any{
		"iss":        "https://issuer.example.org",
		"iat":        now.Unix(),
		"trust_mark": "a.b.c",
		"status":     "active",
	}
}

func defaultTrustMarkStatusResponseVerifyPolicy(now time.Time) trustMarkStatusResponseVerifyPolicy {
	return trustMarkStatusResponseVerifyPolicy{
		ExpectedIssuer: "https://issuer.example.org", ExpectedTrustMark: "a.b.c",
		Algorithm: fapi.ES256, Now: now, MaxAge: time.Minute,
	}
}

func TestParseTrustMarkStatusResponseAndVerifyRoundTrip(t *testing.T) {
	key := generateKey(t)
	now := time.Now()
	token := createTrustMarkStatusResponseToken(t, key, "issuer-kid", trustMarkStatusResponseJWTType, validTrustMarkStatusResponseClaims(now))

	r, err := parseTrustMarkStatusResponse(token)
	if err != nil {
		t.Fatalf("parseTrustMarkStatusResponse: %v", err)
	}
	if r.ClaimedIssuer() != "https://issuer.example.org" {
		t.Errorf("ClaimedIssuer() = %q", r.ClaimedIssuer())
	}
	if r.ClaimedTrustMark() != "a.b.c" {
		t.Errorf("ClaimedTrustMark() = %q", r.ClaimedTrustMark())
	}
	if r.KeyID() != "issuer-kid" {
		t.Errorf("KeyID() = %q", r.KeyID())
	}

	claims, err := r.Verify(&key.PublicKey, defaultTrustMarkStatusResponseVerifyPolicy(now.Add(time.Second)))
	if err != nil {
		t.Fatalf("Verify: %v", err)
	}
	if claims.Status != TrustMarkStatusActive {
		t.Errorf("claims.Status = %q, want active", claims.Status)
	}
}

func TestParseTrustMarkStatusResponseRejectsWrongType(t *testing.T) {
	key := generateKey(t)
	now := time.Now()
	token := createTrustMarkStatusResponseToken(t, key, "issuer-kid", "some-other+jwt", validTrustMarkStatusResponseClaims(now))
	if _, err := parseTrustMarkStatusResponse(token); !errors.Is(err, errTrustMarkStatusResponseWrongType) {
		t.Fatalf("parseTrustMarkStatusResponse(wrong typ) = %v, want errTrustMarkStatusResponseWrongType", err)
	}
}

func TestParseTrustMarkStatusResponseRejectsMissingRequiredClaims(t *testing.T) {
	key := generateKey(t)
	now := time.Now()
	for _, field := range []string{"iss", "trust_mark", "status", "iat"} {
		t.Run(field, func(t *testing.T) {
			claims := validTrustMarkStatusResponseClaims(now)
			delete(claims, field)
			token := createTrustMarkStatusResponseToken(t, key, "issuer-kid", trustMarkStatusResponseJWTType, claims)
			if _, err := parseTrustMarkStatusResponse(token); !errors.Is(err, errMalformedClaims) {
				t.Fatalf("parseTrustMarkStatusResponse(missing %s) = %v, want errMalformedClaims", field, err)
			}
		})
	}
}

func TestParseTrustMarkStatusResponseRejectsMalformedCompact(t *testing.T) {
	if _, err := parseTrustMarkStatusResponse("not-a-jws-at-all"); err == nil {
		t.Fatalf("parseTrustMarkStatusResponse(garbage) = nil error, want error")
	}
}

func TestParseTrustMarkStatusResponseRejectsNonJSONPayload(t *testing.T) {
	key := generateKey(t)
	token, err := jose.Sign(key, jose.Header{Algorithm: fapi.ES256, Type: trustMarkStatusResponseJWTType, KeyID: "k"}, []byte("not json"))
	if err != nil {
		t.Fatalf("jose.Sign: %v", err)
	}
	if _, err := parseTrustMarkStatusResponse(token); !errors.Is(err, errMalformedClaims) {
		t.Fatalf("parseTrustMarkStatusResponse(non-JSON payload) = %v, want errMalformedClaims", err)
	}
}

func TestTrustMarkStatusResponseAlgorithm(t *testing.T) {
	key := generateKey(t)
	now := time.Now()
	token := createTrustMarkStatusResponseToken(t, key, "issuer-kid", trustMarkStatusResponseJWTType, validTrustMarkStatusResponseClaims(now))
	r, err := parseTrustMarkStatusResponse(token)
	if err != nil {
		t.Fatalf("parseTrustMarkStatusResponse: %v", err)
	}
	if r.Algorithm() != fapi.ES256 {
		t.Errorf("Algorithm() = %v, want ES256", r.Algorithm())
	}
}

func TestVerifyTrustMarkStatusResponseRejectsIssuerMismatch(t *testing.T) {
	key := generateKey(t)
	now := time.Now()
	token := createTrustMarkStatusResponseToken(t, key, "issuer-kid", trustMarkStatusResponseJWTType, validTrustMarkStatusResponseClaims(now))
	r, err := parseTrustMarkStatusResponse(token)
	if err != nil {
		t.Fatalf("parseTrustMarkStatusResponse: %v", err)
	}
	policy := defaultTrustMarkStatusResponseVerifyPolicy(now)
	policy.ExpectedIssuer = "https://someone-else.example.org"
	if _, err := r.Verify(&key.PublicKey, policy); !errors.Is(err, errTrustMarkStatusResponseIssuerMismatch) {
		t.Fatalf("Verify(wrong issuer) = %v, want errTrustMarkStatusResponseIssuerMismatch", err)
	}
}

func TestVerifyTrustMarkStatusResponseRejectsTrustMarkMismatch(t *testing.T) {
	key := generateKey(t)
	now := time.Now()
	token := createTrustMarkStatusResponseToken(t, key, "issuer-kid", trustMarkStatusResponseJWTType, validTrustMarkStatusResponseClaims(now))
	r, err := parseTrustMarkStatusResponse(token)
	if err != nil {
		t.Fatalf("parseTrustMarkStatusResponse: %v", err)
	}
	policy := defaultTrustMarkStatusResponseVerifyPolicy(now)
	policy.ExpectedTrustMark = "x.y.z"
	if _, err := r.Verify(&key.PublicKey, policy); !errors.Is(err, errTrustMarkStatusResponseTrustMarkMismatch) {
		t.Fatalf("Verify(wrong trust mark) = %v, want errTrustMarkStatusResponseTrustMarkMismatch", err)
	}
}

func TestVerifyTrustMarkStatusResponseRejectsNotYetValid(t *testing.T) {
	key := generateKey(t)
	now := time.Now()
	token := createTrustMarkStatusResponseToken(t, key, "issuer-kid", trustMarkStatusResponseJWTType, validTrustMarkStatusResponseClaims(now))
	r, err := parseTrustMarkStatusResponse(token)
	if err != nil {
		t.Fatalf("parseTrustMarkStatusResponse: %v", err)
	}
	if _, err := r.Verify(&key.PublicKey, defaultTrustMarkStatusResponseVerifyPolicy(now.Add(-time.Hour))); !errors.Is(err, errTrustMarkStatusResponseNotYetValid) {
		t.Fatalf("Verify(not yet valid) = %v, want errTrustMarkStatusResponseNotYetValid", err)
	}
}

func TestVerifyTrustMarkStatusResponseRejectsWrongKey(t *testing.T) {
	key := generateKey(t)
	otherKey := generateKey(t)
	now := time.Now()
	token := createTrustMarkStatusResponseToken(t, key, "issuer-kid", trustMarkStatusResponseJWTType, validTrustMarkStatusResponseClaims(now))
	r, err := parseTrustMarkStatusResponse(token)
	if err != nil {
		t.Fatalf("parseTrustMarkStatusResponse: %v", err)
	}
	if _, err := r.Verify(&otherKey.PublicKey, defaultTrustMarkStatusResponseVerifyPolicy(now)); err == nil {
		t.Fatal("Verify(wrong key) = nil error, want error")
	}
}

func TestVerifyTrustMarkStatusResponseRejectsMissingPolicyFields(t *testing.T) {
	key := generateKey(t)
	now := time.Now()
	token := createTrustMarkStatusResponseToken(t, key, "issuer-kid", trustMarkStatusResponseJWTType, validTrustMarkStatusResponseClaims(now))
	r, err := parseTrustMarkStatusResponse(token)
	if err != nil {
		t.Fatalf("parseTrustMarkStatusResponse: %v", err)
	}
	policy := defaultTrustMarkStatusResponseVerifyPolicy(now)
	policy.ExpectedIssuer = ""
	if _, err := r.Verify(&key.PublicKey, policy); err == nil {
		t.Fatalf("Verify(empty ExpectedIssuer) = nil error, want error")
	}
	policy = defaultTrustMarkStatusResponseVerifyPolicy(now)
	policy.ExpectedTrustMark = ""
	if _, err := r.Verify(&key.PublicKey, policy); err == nil {
		t.Fatalf("Verify(empty ExpectedTrustMark) = nil error, want error")
	}
	policy = defaultTrustMarkStatusResponseVerifyPolicy(now)
	policy.Now = time.Time{}
	if _, err := r.Verify(&key.PublicKey, policy); err == nil {
		t.Fatalf("Verify(zero Now) = nil error, want error")
	}
}

func TestCreateTrustMarkStatusResponseRoundTripsThroughParseAndVerify(t *testing.T) {
	key := generateKey(t)
	now := time.Now()

	token, err := createTrustMarkStatusResponse(createTrustMarkStatusResponseParams{
		Signer: key, Algorithm: fapi.ES256, KeyID: "issuer-kid",
		Issuer: "https://issuer.example.org", TrustMark: "a.b.c",
		Status: TrustMarkStatusRevoked, Now: now,
	})
	if err != nil {
		t.Fatalf("createTrustMarkStatusResponse: %v", err)
	}

	r, err := parseTrustMarkStatusResponse(token)
	if err != nil {
		t.Fatalf("parseTrustMarkStatusResponse: %v", err)
	}
	if r.KeyID() != "issuer-kid" {
		t.Errorf("KeyID() = %q, want \"issuer-kid\"", r.KeyID())
	}
	claims, err := r.Verify(&key.PublicKey, trustMarkStatusResponseVerifyPolicy{
		ExpectedIssuer: "https://issuer.example.org", ExpectedTrustMark: "a.b.c",
		Algorithm: fapi.ES256, Now: now, MaxAge: time.Minute,
	})
	if err != nil {
		t.Fatalf("Verify: %v", err)
	}
	if claims.Status != TrustMarkStatusRevoked {
		t.Errorf("claims.Status = %q, want revoked", claims.Status)
	}
}

func TestCreateTrustMarkStatusResponseRejectsInvalidParams(t *testing.T) {
	valid := func() createTrustMarkStatusResponseParams {
		return createTrustMarkStatusResponseParams{
			Signer: generateKey(t), Algorithm: fapi.ES256, KeyID: "k",
			Issuer: "https://issuer.example.org", TrustMark: "a.b.c",
			Status: TrustMarkStatusActive, Now: time.Now(),
		}
	}
	cases := map[string]func(*createTrustMarkStatusResponseParams){
		"nil signer":        func(p *createTrustMarkStatusResponseParams) { p.Signer = nil },
		"invalid algorithm": func(p *createTrustMarkStatusResponseParams) { p.Algorithm = fapi.SignatureAlgorithm(255) },
		"empty key id":      func(p *createTrustMarkStatusResponseParams) { p.KeyID = "" },
		"empty issuer":      func(p *createTrustMarkStatusResponseParams) { p.Issuer = "" },
		"empty trust mark":  func(p *createTrustMarkStatusResponseParams) { p.TrustMark = "" },
		"empty status":      func(p *createTrustMarkStatusResponseParams) { p.Status = "" },
		"zero now":          func(p *createTrustMarkStatusResponseParams) { p.Now = time.Time{} },
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			p := valid()
			mutate(&p)
			if _, err := createTrustMarkStatusResponse(p); err == nil {
				t.Fatalf("createTrustMarkStatusResponse(%s) = nil error, want error", name)
			}
		})
	}
}

// TestVerifyTrustMarkStatusResponseRejectsTooOld: the response has no
// exp, so Verify bounds its iat's age by MaxAge (plus MaxClockSkew), and
// requires MaxAge.
func TestVerifyTrustMarkStatusResponseRejectsTooOld(t *testing.T) {
	key := generateKey(t)
	now := time.Now()
	token := createTrustMarkStatusResponseToken(t, key, "issuer-kid", trustMarkStatusResponseJWTType, validTrustMarkStatusResponseClaims(now.Add(-2*time.Minute)))
	r, err := parseTrustMarkStatusResponse(token)
	if err != nil {
		t.Fatalf("parseTrustMarkStatusResponse: %v", err)
	}
	policy := defaultTrustMarkStatusResponseVerifyPolicy(now)
	if _, err := r.Verify(&key.PublicKey, policy); !errors.Is(err, errTrustMarkStatusResponseTooOld) {
		t.Errorf("Verify(2 minutes old, MaxAge 1 minute) = %v, want errTrustMarkStatusResponseTooOld", err)
	}
	policy.MaxClockSkew = 2 * time.Minute
	if _, err := r.Verify(&key.PublicKey, policy); err != nil {
		t.Errorf("Verify(within MaxAge plus skew) = %v", err)
	}
	policy.MaxAge = 0
	if _, err := r.Verify(&key.PublicKey, policy); err == nil {
		t.Error("Verify(MaxAge 0) = nil error, want MaxAge required")
	}
}
