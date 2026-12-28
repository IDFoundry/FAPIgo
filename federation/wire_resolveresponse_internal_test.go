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

func createResolveResponseToken(t *testing.T, key *ecdsa.PrivateKey, kid, typ string, claims map[string]any) string {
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

func validResolveResponseClaims(now time.Time) map[string]any {
	return map[string]any{
		"iss": "https://resolver.example.org",
		"sub": "https://op.example.org",
		"iat": now.Unix(),
		"exp": now.Add(time.Hour).Unix(),
		"metadata": map[string]any{
			"openid_provider": map[string]any{"issuer": "https://op.example.org"},
		},
		"trust_chain": []string{"a.b.c", "d.e.f"},
	}
}

func defaultResolveResponseVerifyPolicy(now time.Time) resolveResponseVerifyPolicy {
	return resolveResponseVerifyPolicy{
		ExpectedIssuer: "https://resolver.example.org", ExpectedSubject: "https://op.example.org",
		Algorithm: fapi.ES256, Now: now,
	}
}

func TestParseResolveResponseAndVerifyRoundTrip(t *testing.T) {
	key := generateKey(t)
	now := time.Now()
	claims := validResolveResponseClaims(now)
	claims["trust_marks"] = []map[string]string{
		{"trust_mark_type": "https://marks.example.org/certified", "trust_mark": "x.y.z"},
	}
	token := createResolveResponseToken(t, key, "resolver-kid", resolveResponseJWTType, claims)

	r, err := parseResolveResponse(token)
	if err != nil {
		t.Fatalf("parseResolveResponse: %v", err)
	}
	if r.ClaimedIssuer() != "https://resolver.example.org" {
		t.Errorf("ClaimedIssuer() = %q", r.ClaimedIssuer())
	}
	if r.KeyID() != "resolver-kid" {
		t.Errorf("KeyID() = %q", r.KeyID())
	}

	got, err := r.Verify(&key.PublicKey, defaultResolveResponseVerifyPolicy(now.Add(time.Second)))
	if err != nil {
		t.Fatalf("Verify: %v", err)
	}
	if got.Subject != "https://op.example.org" {
		t.Errorf("Subject = %q", got.Subject)
	}
	if _, ok := got.Metadata["openid_provider"]; !ok {
		t.Errorf("Metadata missing openid_provider: %v", got.Metadata)
	}
	if len(got.TrustChain) != 2 || got.TrustChain[0] != "a.b.c" || got.TrustChain[1] != "d.e.f" {
		t.Errorf("TrustChain = %v, want [a.b.c d.e.f]", got.TrustChain)
	}
	if len(got.TrustMarks) != 1 || got.TrustMarks[0].TrustMarkType != "https://marks.example.org/certified" {
		t.Errorf("TrustMarks = %+v", got.TrustMarks)
	}
}

func TestParseResolveResponseRejectsWrongType(t *testing.T) {
	key := generateKey(t)
	now := time.Now()
	token := createResolveResponseToken(t, key, "resolver-kid", "some-other+jwt", validResolveResponseClaims(now))
	if _, err := parseResolveResponse(token); !errors.Is(err, errResolveResponseWrongType) {
		t.Fatalf("parseResolveResponse(wrong typ) = %v, want errResolveResponseWrongType", err)
	}
}

func TestParseResolveResponseRejectsMissingRequiredClaims(t *testing.T) {
	key := generateKey(t)
	now := time.Now()
	for _, field := range []string{"iss", "sub", "iat", "exp", "metadata", "trust_chain"} {
		t.Run(field, func(t *testing.T) {
			claims := validResolveResponseClaims(now)
			delete(claims, field)
			token := createResolveResponseToken(t, key, "resolver-kid", resolveResponseJWTType, claims)
			if _, err := parseResolveResponse(token); !errors.Is(err, errMalformedClaims) {
				t.Fatalf("parseResolveResponse(missing %s) = %v, want errMalformedClaims", field, err)
			}
		})
	}
}

func TestParseResolveResponseRejectsMalformedCompact(t *testing.T) {
	if _, err := parseResolveResponse("not-a-jws-at-all"); err == nil {
		t.Fatalf("parseResolveResponse(garbage) = nil error, want error")
	}
}

func TestParseResolveResponseRejectsNonJSONPayload(t *testing.T) {
	key := generateKey(t)
	token, err := jose.Sign(key, jose.Header{Algorithm: fapi.ES256, Type: resolveResponseJWTType, KeyID: "k"}, []byte("not json"))
	if err != nil {
		t.Fatalf("jose.Sign: %v", err)
	}
	if _, err := parseResolveResponse(token); !errors.Is(err, errMalformedClaims) {
		t.Fatalf("parseResolveResponse(non-JSON payload) = %v, want errMalformedClaims", err)
	}
}

func TestParseResolveResponseRejectsMalformedFields(t *testing.T) {
	key := generateKey(t)
	now := time.Now()
	cases := map[string]func(map[string]any){
		"metadata not an object":    func(c map[string]any) { c["metadata"] = "not-an-object" },
		"trust_chain not an array":  func(c map[string]any) { c["trust_chain"] = "not-an-array" },
		"trust_marks not an array":  func(c map[string]any) { c["trust_marks"] = "not-an-array" },
		"trust_marks entry missing": func(c map[string]any) { c["trust_marks"] = []map[string]string{{"trust_mark_type": "x"}} },
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			claims := validResolveResponseClaims(now)
			mutate(claims)
			token := createResolveResponseToken(t, key, "resolver-kid", resolveResponseJWTType, claims)
			if _, err := parseResolveResponse(token); !errors.Is(err, errMalformedClaims) {
				t.Fatalf("parseResolveResponse(%s) = %v, want errMalformedClaims", name, err)
			}
		})
	}
}

func TestResolveResponseAlgorithm(t *testing.T) {
	key := generateKey(t)
	now := time.Now()
	token := createResolveResponseToken(t, key, "resolver-kid", resolveResponseJWTType, validResolveResponseClaims(now))
	r, err := parseResolveResponse(token)
	if err != nil {
		t.Fatalf("parseResolveResponse: %v", err)
	}
	if r.Algorithm() != fapi.ES256 {
		t.Errorf("Algorithm() = %v, want ES256", r.Algorithm())
	}
}

func TestResolveResponseVerifyRejectsWrongKey(t *testing.T) {
	key := generateKey(t)
	otherKey := generateKey(t)
	now := time.Now()
	token := createResolveResponseToken(t, key, "resolver-kid", resolveResponseJWTType, validResolveResponseClaims(now))
	r, err := parseResolveResponse(token)
	if err != nil {
		t.Fatalf("parseResolveResponse: %v", err)
	}
	if _, err := r.Verify(&otherKey.PublicKey, defaultResolveResponseVerifyPolicy(now.Add(time.Second))); err == nil {
		t.Fatal("Verify(wrong key) = nil error, want error")
	}
}

func TestResolveResponseVerifyRejectsMissingPolicyFields(t *testing.T) {
	key := generateKey(t)
	now := time.Now()
	token := createResolveResponseToken(t, key, "resolver-kid", resolveResponseJWTType, validResolveResponseClaims(now))
	r, err := parseResolveResponse(token)
	if err != nil {
		t.Fatalf("parseResolveResponse: %v", err)
	}
	cases := map[string]func(*resolveResponseVerifyPolicy){
		"no expected issuer":  func(p *resolveResponseVerifyPolicy) { p.ExpectedIssuer = "" },
		"no expected subject": func(p *resolveResponseVerifyPolicy) { p.ExpectedSubject = "" },
		"zero now":            func(p *resolveResponseVerifyPolicy) { p.Now = time.Time{} },
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			policy := defaultResolveResponseVerifyPolicy(now.Add(time.Second))
			mutate(&policy)
			if _, err := r.Verify(&key.PublicKey, policy); err == nil {
				t.Fatalf("Verify(%s) = nil error, want error", name)
			}
		})
	}
}

func TestResolveResponseVerifyRejectsIssuerMismatch(t *testing.T) {
	key := generateKey(t)
	now := time.Now()
	token := createResolveResponseToken(t, key, "resolver-kid", resolveResponseJWTType, validResolveResponseClaims(now))
	r, err := parseResolveResponse(token)
	if err != nil {
		t.Fatalf("parseResolveResponse: %v", err)
	}
	policy := defaultResolveResponseVerifyPolicy(now.Add(time.Second))
	policy.ExpectedIssuer = "https://someone-else.example.org"
	if _, err := r.Verify(&key.PublicKey, policy); !errors.Is(err, errResolveResponseIssuerMismatch) {
		t.Fatalf("Verify(issuer mismatch) = %v, want errResolveResponseIssuerMismatch", err)
	}
}

func TestResolveResponseVerifyRejectsSubjectMismatch(t *testing.T) {
	key := generateKey(t)
	now := time.Now()
	token := createResolveResponseToken(t, key, "resolver-kid", resolveResponseJWTType, validResolveResponseClaims(now))
	r, err := parseResolveResponse(token)
	if err != nil {
		t.Fatalf("parseResolveResponse: %v", err)
	}
	policy := defaultResolveResponseVerifyPolicy(now.Add(time.Second))
	policy.ExpectedSubject = "https://someone-else.example.org"
	if _, err := r.Verify(&key.PublicKey, policy); !errors.Is(err, errResolveResponseSubjectMismatch) {
		t.Fatalf("Verify(subject mismatch) = %v, want errResolveResponseSubjectMismatch", err)
	}
}

func TestResolveResponseVerifyRejectsExpired(t *testing.T) {
	key := generateKey(t)
	now := time.Now()
	token := createResolveResponseToken(t, key, "resolver-kid", resolveResponseJWTType, validResolveResponseClaims(now))
	r, err := parseResolveResponse(token)
	if err != nil {
		t.Fatalf("parseResolveResponse: %v", err)
	}
	policy := defaultResolveResponseVerifyPolicy(now.Add(2 * time.Hour))
	if _, err := r.Verify(&key.PublicKey, policy); !errors.Is(err, errResolveResponseExpired) {
		t.Fatalf("Verify(expired) = %v, want errResolveResponseExpired", err)
	}
}

func TestCreateResolveResponseRoundTrip(t *testing.T) {
	key := generateKey(t)
	now := time.Now()
	token, err := createResolveResponse(createResolveResponseParams{
		Signer: key, Algorithm: fapi.ES256, KeyID: "resolver-kid",
		Issuer: "https://resolver.example.org", Subject: "https://op.example.org",
		Now: now, Lifetime: time.Hour,
		Metadata:   map[string]json.RawMessage{"openid_provider": json.RawMessage(`{"issuer":"https://op.example.org"}`)},
		TrustChain: []string{"a.b.c", "d.e.f"},
		TrustMarks: []RawTrustMark{{TrustMarkType: "https://marks.example.org/certified", TrustMark: "x.y.z"}},
	})
	if err != nil {
		t.Fatalf("createResolveResponse: %v", err)
	}

	r, err := parseResolveResponse(token)
	if err != nil {
		t.Fatalf("parseResolveResponse: %v", err)
	}
	claims, err := r.Verify(&key.PublicKey, defaultResolveResponseVerifyPolicy(now.Add(time.Second)))
	if err != nil {
		t.Fatalf("Verify: %v", err)
	}
	if len(claims.TrustChain) != 2 || claims.TrustChain[0] != "a.b.c" {
		t.Errorf("TrustChain = %v", claims.TrustChain)
	}
	if len(claims.TrustMarks) != 1 || claims.TrustMarks[0].TrustMark != "x.y.z" {
		t.Errorf("TrustMarks = %+v", claims.TrustMarks)
	}
}

func TestCreateResolveResponseRejectsMissingFields(t *testing.T) {
	key := generateKey(t)
	now := time.Now()
	base := func() createResolveResponseParams {
		return createResolveResponseParams{
			Signer: key, Algorithm: fapi.ES256, KeyID: "resolver-kid",
			Issuer: "https://resolver.example.org", Subject: "https://op.example.org",
			Now: now, Lifetime: time.Hour,
			Metadata:   map[string]json.RawMessage{"openid_provider": json.RawMessage(`{}`)},
			TrustChain: []string{"a.b.c"},
		}
	}
	cases := map[string]func(*createResolveResponseParams){
		"no signer":      func(p *createResolveResponseParams) { p.Signer = nil },
		"invalid alg":    func(p *createResolveResponseParams) { p.Algorithm = 0 },
		"no key id":      func(p *createResolveResponseParams) { p.KeyID = "" },
		"no issuer":      func(p *createResolveResponseParams) { p.Issuer = "" },
		"no subject":     func(p *createResolveResponseParams) { p.Subject = "" },
		"zero now":       func(p *createResolveResponseParams) { p.Now = time.Time{} },
		"zero lifetime":  func(p *createResolveResponseParams) { p.Lifetime = 0 },
		"no metadata":    func(p *createResolveResponseParams) { p.Metadata = nil },
		"no trust chain": func(p *createResolveResponseParams) { p.TrustChain = nil },
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			p := base()
			mutate(&p)
			if _, err := createResolveResponse(p); err == nil {
				t.Fatalf("createResolveResponse(%s) = nil error, want error", name)
			}
		})
	}
}

func TestResolveResponseVerifyRejectsNotYetValid(t *testing.T) {
	key := generateKey(t)
	now := time.Now()
	token := createResolveResponseToken(t, key, "resolver-kid", resolveResponseJWTType, validResolveResponseClaims(now.Add(time.Hour)))
	r, err := parseResolveResponse(token)
	if err != nil {
		t.Fatalf("parseResolveResponse: %v", err)
	}
	policy := defaultResolveResponseVerifyPolicy(now)
	if _, err := r.Verify(&key.PublicKey, policy); !errors.Is(err, errResolveResponseNotYetValid) {
		t.Fatalf("Verify(not yet valid) = %v, want errResolveResponseNotYetValid", err)
	}
}
