package token

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"encoding/json"
	"errors"
	"testing"
	"time"

	fapi "go.idfoundry.dev/fapigo"
)

func baseIDTokenParams(key crypto.Signer, now time.Time, lifetime time.Duration) IDTokenParams {
	return IDTokenParams{
		Signer: key, Algorithm: fapi.ES256,
		Issuer: "https://as.example", Subject: "user-1", Audience: "client-123",
		Now: now, Lifetime: lifetime,
	}
}

func baseIDTokenPolicy(now time.Time) IDTokenValidatePolicy {
	return IDTokenValidatePolicy{
		ExpectedIssuer: "https://as.example", ExpectedAudience: "client-123",
		Algorithm: fapi.ES256, Now: now, MaxLifetime: 2 * time.Minute,
	}
}

func TestIDTokenRoundTrip(t *testing.T) {
	key := generateKey(t)
	now := time.Now()
	p := baseIDTokenParams(key, now, time.Minute)
	p.Nonce = "opaque-nonce"
	p.AuthTime = now.Add(-30 * time.Second)
	p.ACR = "urn:mace:incommon:iap:silver"
	p.AMR = []string{"pwd", "otp"}
	p.Parameters = map[string]json.RawMessage{"custom_claim": jsonRaw(t, "value")}

	tok, err := IssueIDToken(p)
	if err != nil {
		t.Fatalf("IssueIDToken: %v", err)
	}

	parsed, err := ParseIDToken(tok)
	if err != nil {
		t.Fatalf("ParseIDToken: %v", err)
	}
	if parsed.ClaimedIssuer() != "https://as.example" {
		t.Fatalf("ClaimedIssuer() = %q, want %q", parsed.ClaimedIssuer(), "https://as.example")
	}

	policy := baseIDTokenPolicy(now.Add(time.Second))
	policy.ExpectedNonce = "opaque-nonce"
	validated, err := parsed.Validate(&key.PublicKey, policy)
	if err != nil {
		t.Fatalf("Validate: %v", err)
	}
	checkRoundTripIdentity(t, validated)
	checkRoundTripAuthentication(t, validated, now)
	if _, ok := validated.Parameters["custom_claim"]; !ok {
		t.Fatalf("Parameters missing custom_claim")
	}
}

// checkRoundTripIdentity checks the claims TestIDTokenRoundTrip's token
// names its issuer, subject and audience with.
func checkRoundTripIdentity(t *testing.T, validated ValidatedIDToken) {
	t.Helper()
	if validated.Issuer != "https://as.example" {
		t.Fatalf("Issuer = %q, want %q", validated.Issuer, "https://as.example")
	}
	if validated.Subject != "user-1" {
		t.Fatalf("Subject = %q, want %q", validated.Subject, "user-1")
	}
	if len(validated.Audience) != 1 || validated.Audience[0] != "client-123" {
		t.Fatalf("Audience = %v, want [client-123]", validated.Audience)
	}
	if validated.AZP != "" {
		t.Fatalf("AZP = %q, want empty (single-audience token)", validated.AZP)
	}
}

// checkRoundTripAuthentication checks the claims TestIDTokenRoundTrip's
// token describes the authentication with.
func checkRoundTripAuthentication(t *testing.T, validated ValidatedIDToken, now time.Time) {
	t.Helper()
	if validated.Nonce != "opaque-nonce" {
		t.Fatalf("Nonce = %q, want %q", validated.Nonce, "opaque-nonce")
	}
	if validated.ACR != "urn:mace:incommon:iap:silver" {
		t.Fatalf("ACR = %q, want %q", validated.ACR, "urn:mace:incommon:iap:silver")
	}
	if len(validated.AMR) != 2 || validated.AMR[0] != "pwd" || validated.AMR[1] != "otp" {
		t.Fatalf("AMR = %v, want [pwd otp]", validated.AMR)
	}
	if validated.AuthTime.Unix() != now.Add(-30*time.Second).Unix() {
		t.Fatalf("AuthTime = %v, want %v", validated.AuthTime, now.Add(-30*time.Second))
	}
	if validated.IssuedAt.Unix() != now.Unix() {
		t.Fatalf("IssuedAt = %v, want %v", validated.IssuedAt, now)
	}
}

// TestIDTokenValidateExposesAZP confirms AZP survives Validate for a
// multi-audience token — TestIDTokenRoundTrip only exercises the
// single-audience (AZP absent) case.
func TestIDTokenValidateExposesAZP(t *testing.T) {
	key := generateKey(t)
	now := time.Now()

	tok := buildRawIDTokenWithClaims(t, key, map[string]any{
		"iss": "https://as.example",
		"sub": "user-1",
		"aud": []string{"client-123", "trusted-party"},
		"azp": "client-123",
		"exp": now.Add(time.Minute).Unix(),
		"iat": now.Unix(),
	})

	parsed, err := ParseIDToken(tok)
	if err != nil {
		t.Fatalf("ParseIDToken: %v", err)
	}
	policy := baseIDTokenPolicy(now)
	policy.TrustedAudiences = []string{"trusted-party"}
	validated, err := parsed.Validate(&key.PublicKey, policy)
	if err != nil {
		t.Fatalf("Validate: %v", err)
	}
	if validated.AZP != "client-123" {
		t.Fatalf("AZP = %q, want %q", validated.AZP, "client-123")
	}
	if len(validated.Audience) != 2 || validated.Audience[0] != "client-123" || validated.Audience[1] != "trusted-party" {
		t.Fatalf("Audience = %v, want [client-123 trusted-party]", validated.Audience)
	}
}

func TestIDTokenWithoutNonceWhenNotExpected(t *testing.T) {
	key := generateKey(t)
	now := time.Now()
	tok, err := IssueIDToken(baseIDTokenParams(key, now, time.Minute))
	if err != nil {
		t.Fatalf("IssueIDToken: %v", err)
	}
	parsed, err := ParseIDToken(tok)
	if err != nil {
		t.Fatalf("ParseIDToken: %v", err)
	}
	if _, err := parsed.Validate(&key.PublicKey, baseIDTokenPolicy(now)); err != nil {
		t.Fatalf("Validate: %v", err)
	}
}

func TestIDTokenValidateRejectsNonceMismatch(t *testing.T) {
	key := generateKey(t)
	now := time.Now()
	p := baseIDTokenParams(key, now, time.Minute)
	p.Nonce = "actual-nonce"
	tok, err := IssueIDToken(p)
	if err != nil {
		t.Fatalf("IssueIDToken: %v", err)
	}
	parsed, err := ParseIDToken(tok)
	if err != nil {
		t.Fatalf("ParseIDToken: %v", err)
	}
	policy := baseIDTokenPolicy(now)
	policy.ExpectedNonce = "different-nonce"
	if _, err := parsed.Validate(&key.PublicKey, policy); !errors.Is(err, ErrNonceMismatch) {
		t.Fatalf("Validate(wrong nonce) = %v, want ErrNonceMismatch", err)
	}
}

func TestIDTokenValidateRejectsMissingNonceWhenExpected(t *testing.T) {
	key := generateKey(t)
	now := time.Now()
	tok, err := IssueIDToken(baseIDTokenParams(key, now, time.Minute))
	if err != nil {
		t.Fatalf("IssueIDToken: %v", err)
	}
	parsed, err := ParseIDToken(tok)
	if err != nil {
		t.Fatalf("ParseIDToken: %v", err)
	}
	policy := baseIDTokenPolicy(now)
	policy.ExpectedNonce = "expected-nonce"
	if _, err := parsed.Validate(&key.PublicKey, policy); !errors.Is(err, ErrNonceMismatch) {
		t.Fatalf("Validate(missing nonce, expected one) = %v, want ErrNonceMismatch", err)
	}
}

func TestIssueIDTokenRejectsReservedClaimName(t *testing.T) {
	key := generateKey(t)
	p := baseIDTokenParams(key, time.Now(), time.Minute)
	p.Parameters = map[string]json.RawMessage{"acr": jsonRaw(t, "custom")}
	if _, err := IssueIDToken(p); err == nil {
		t.Fatalf("IssueIDToken with reserved claim = nil error, want error")
	}
}

// TestIssueIDTokenRejectsReservedParameters: beyond the claims
// IssueIDToken sets itself, an ID token never carries a claim that
// changes how a relying party processes it, nor code, state or error,
// by whose presence a relying party tells a JARM response from an ID
// token.
func TestIssueIDTokenRejectsReservedParameters(t *testing.T) {
	key := generateKey(t)
	for _, name := range []string{"code", "state", "error", "events", "_claim_names", "_claim_sources", "sub_jwk", "azp", "jti", "nbf", "cnf", "c_hash", "s_hash"} {
		p := baseIDTokenParams(key, time.Now(), time.Minute)
		p.Parameters = map[string]json.RawMessage{name: jsonRaw(t, "x")}
		if _, err := IssueIDToken(p); err == nil {
			t.Errorf("IssueIDToken(parameter %q) = nil error, want error", name)
		}
	}
}

// TestIssueIDTokenAllowsAuthorizationAttributes: roles and delegation
// are the issuer's to decide, so its own parameters may carry them.
func TestIssueIDTokenAllowsAuthorizationAttributes(t *testing.T) {
	key := generateKey(t)
	p := baseIDTokenParams(key, time.Now(), time.Minute)
	p.Parameters = map[string]json.RawMessage{"roles": jsonRaw(t, []string{"admin"}), "act": jsonRaw(t, map[string]string{"sub": "delegate"})}
	if _, err := IssueIDToken(p); err != nil {
		t.Fatalf("IssueIDToken(roles, act) = %v", err)
	}
}

func TestIDTokenValidateRejectsWrongKey(t *testing.T) {
	key := generateKey(t)
	other := generateKey(t)
	now := time.Now()
	tok, err := IssueIDToken(baseIDTokenParams(key, now, time.Minute))
	if err != nil {
		t.Fatalf("IssueIDToken: %v", err)
	}
	parsed, err := ParseIDToken(tok)
	if err != nil {
		t.Fatalf("ParseIDToken: %v", err)
	}
	if _, err := parsed.Validate(&other.PublicKey, baseIDTokenPolicy(now)); err == nil {
		t.Fatalf("Validate(wrong key) = nil error, want error")
	}
}

func TestIDTokenValidateRejectsIssuerAndAudienceMismatch(t *testing.T) {
	key := generateKey(t)
	now := time.Now()
	tok, err := IssueIDToken(baseIDTokenParams(key, now, time.Minute))
	if err != nil {
		t.Fatalf("IssueIDToken: %v", err)
	}
	parsed, err := ParseIDToken(tok)
	if err != nil {
		t.Fatalf("ParseIDToken: %v", err)
	}

	issuerPolicy := baseIDTokenPolicy(now)
	issuerPolicy.ExpectedIssuer = "https://other-as.example"
	if _, err := parsed.Validate(&key.PublicKey, issuerPolicy); !errors.Is(err, ErrIssuerMismatch) {
		t.Fatalf("Validate(wrong issuer) = %v, want ErrIssuerMismatch", err)
	}

	audPolicy := baseIDTokenPolicy(now)
	audPolicy.ExpectedAudience = "different-client"
	if _, err := parsed.Validate(&key.PublicKey, audPolicy); !errors.Is(err, ErrAudienceMismatch) {
		t.Fatalf("Validate(wrong audience) = %v, want ErrAudienceMismatch", err)
	}
}

// OIDC Core §2 documents "aud" as possibly array-valued for an ID token
// ("In the general case, the aud value is an array of case sensitive
// strings") - a single-element array naming just this client's own ID
// must validate exactly like a bare string would. Confirmed against the
// OIDF conformance suite's own
// fapi2-security-profile-final-client-test-valid-aud-as-array module
// (which, per its own summary and AddAudValueAsArrayToIdToken source,
// specifically wraps the single value in an array — not a genuine
// multi-audience token), not just the spec text.
func TestIDTokenValidateAcceptsSingleElementAudienceArray(t *testing.T) {
	key := generateKey(t)
	now := time.Now()

	header := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"ES256"}`))
	payloadJSON, err := json.Marshal(map[string]any{
		"iss": "https://as.example",
		"sub": "user-1",
		"aud": []string{"client-123"},
		"exp": now.Add(time.Minute).Unix(),
		"iat": now.Unix(),
	})
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	signingInput := header + "." + base64.RawURLEncoding.EncodeToString(payloadJSON)
	tok := signingInput + "." + signRaw(t, key, signingInput)

	parsed, err := ParseIDToken(tok)
	if err != nil {
		t.Fatalf("ParseIDToken: %v", err)
	}
	if _, err := parsed.Validate(&key.PublicKey, baseIDTokenPolicy(now)); err != nil {
		t.Fatalf("Validate(single-element aud array) = %v, want nil error", err)
	}
}

// OIDC Core §3.1.3.7 step 3: "The ID Token MUST be rejected if the ID
// Token does not list the Client as a valid audience, or if it contains
// additional audiences not trusted by the Client." This package has no
// mechanism for a caller to name any audience as trusted besides
// itself, so a second, untrusted audience value must be rejected even
// though the client's own ID is genuinely present too. Confirmed
// against the OIDF conformance suite's own
// fapi2-security-profile-final-client-test-invalid-secondary-aud
// module and its AddUntrustedSecondAudValueToIdToken source.
func TestIDTokenValidateRejectsUntrustedSecondAudience(t *testing.T) {
	key := generateKey(t)
	now := time.Now()

	header := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"ES256"}`))
	payloadJSON, err := json.Marshal(map[string]any{
		"iss": "https://as.example",
		"sub": "user-1",
		"aud": []string{"client-123", "client-1231"},
		"exp": now.Add(time.Minute).Unix(),
		"iat": now.Unix(),
	})
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	signingInput := header + "." + base64.RawURLEncoding.EncodeToString(payloadJSON)
	tok := signingInput + "." + signRaw(t, key, signingInput)

	parsed, err := ParseIDToken(tok)
	if err != nil {
		t.Fatalf("ParseIDToken: %v", err)
	}
	if _, err := parsed.Validate(&key.PublicKey, baseIDTokenPolicy(now)); !errors.Is(err, ErrAudienceMismatch) {
		t.Fatalf("Validate(untrusted second aud) = %v, want ErrAudienceMismatch", err)
	}
}

// buildRawIDTokenWithClaims hand-crafts a validly signed ES256 ID token
// from claims, for tests that need shapes IssueIDToken's public API
// can't produce (a multi-element "aud" array, an "azp" claim).
func buildRawIDTokenWithClaims(t *testing.T, key *ecdsa.PrivateKey, claims map[string]any) string {
	t.Helper()
	header := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"ES256"}`))
	payloadJSON, err := json.Marshal(claims)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	signingInput := header + "." + base64.RawURLEncoding.EncodeToString(payloadJSON)
	return signingInput + "." + signRaw(t, key, signingInput)
}

// OIDC Core §3.1.3.7 step 3's "additional audiences not trusted by the
// Client" is exactly what IDTokenValidatePolicy.TrustedAudiences exists
// to permit — an aud entry that isn't the client's own ExpectedAudience
// but is listed in TrustedAudiences must not, on its own, cause
// rejection (see TestIDTokenValidateRejectsUntrustedSecondAudience for
// the same shape without a trust-list entry, which must still reject).
func TestIDTokenValidateAcceptsTrustedSecondAudience(t *testing.T) {
	key := generateKey(t)
	now := time.Now()

	tok := buildRawIDTokenWithClaims(t, key, map[string]any{
		"iss": "https://as.example",
		"sub": "user-1",
		"aud": []string{"client-123", "trusted-party"},
		"azp": "client-123",
		"exp": now.Add(time.Minute).Unix(),
		"iat": now.Unix(),
	})

	parsed, err := ParseIDToken(tok)
	if err != nil {
		t.Fatalf("ParseIDToken: %v", err)
	}
	policy := baseIDTokenPolicy(now)
	policy.TrustedAudiences = []string{"trusted-party"}
	if _, err := parsed.Validate(&key.PublicKey, policy); err != nil {
		t.Fatalf("Validate(trusted second aud) = %v, want nil error", err)
	}
}

// OIDC Core §3.1.3.7 step 3: aud MUST contain the client's own
// client_id — a token whose every audience is merely trusted, but which
// never names this client, is a token issued to someone else and must
// be rejected whatever azp says.
func TestIDTokenValidateRejectsOnlyTrustedAudiences(t *testing.T) {
	key := generateKey(t)
	now := time.Now()

	tests := []struct {
		name string
		aud  []string
		azp  string
	}{
		{name: "single trusted aud, no azp", aud: []string{"trusted-party"}},
		{name: "single trusted aud, azp is client", aud: []string{"trusted-party"}, azp: "client-123"},
		{name: "two trusted auds, azp is client", aud: []string{"trusted-party", "other-trusted"}, azp: "client-123"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			claims := map[string]any{
				"iss": "https://as.example",
				"sub": "user-1",
				"aud": tt.aud,
				"exp": now.Add(time.Minute).Unix(),
				"iat": now.Unix(),
			}
			if tt.azp != "" {
				claims["azp"] = tt.azp
			}
			parsed, err := ParseIDToken(buildRawIDTokenWithClaims(t, key, claims))
			if err != nil {
				t.Fatalf("ParseIDToken: %v", err)
			}
			policy := baseIDTokenPolicy(now)
			policy.TrustedAudiences = []string{"trusted-party", "other-trusted"}
			if _, err := parsed.Validate(&key.PublicKey, policy); !errors.Is(err, ErrAudienceMismatch) {
				t.Fatalf("Validate(aud %v, azp %q) = %v, want ErrAudienceMismatch", tt.aud, tt.azp, err)
			}
		})
	}
}

// OIDC Core §3.1.3.7 step 9: when aud names more than one audience, the
// Client SHOULD verify azp is present — enforced here even though every
// audience is individually trusted, since azp is what disambiguates
// which of them the token was actually authorized for.
func TestIDTokenValidateRejectsMissingAzpWithMultipleAudiences(t *testing.T) {
	key := generateKey(t)
	now := time.Now()

	tok := buildRawIDTokenWithClaims(t, key, map[string]any{
		"iss": "https://as.example",
		"sub": "user-1",
		"aud": []string{"client-123", "trusted-party"},
		"exp": now.Add(time.Minute).Unix(),
		"iat": now.Unix(),
	})

	parsed, err := ParseIDToken(tok)
	if err != nil {
		t.Fatalf("ParseIDToken: %v", err)
	}
	policy := baseIDTokenPolicy(now)
	policy.TrustedAudiences = []string{"trusted-party"}
	if _, err := parsed.Validate(&key.PublicKey, policy); !errors.Is(err, ErrMissingAuthorizedParty) {
		t.Fatalf("Validate(multi-aud, no azp) = %v, want ErrMissingAuthorizedParty", err)
	}
}

// OIDC Core §3.1.3.7 step 10: when azp is present, the Client SHOULD
// verify it equals the Client's own client_id — checked even for a
// single-audience token, since azp being present at all is itself a
// signal worth acting on.
func TestIDTokenValidateRejectsAzpMismatch(t *testing.T) {
	key := generateKey(t)
	now := time.Now()

	tok := buildRawIDTokenWithClaims(t, key, map[string]any{
		"iss": "https://as.example",
		"sub": "user-1",
		"aud": "client-123",
		"azp": "someone-else",
		"exp": now.Add(time.Minute).Unix(),
		"iat": now.Unix(),
	})

	parsed, err := ParseIDToken(tok)
	if err != nil {
		t.Fatalf("ParseIDToken: %v", err)
	}
	if _, err := parsed.Validate(&key.PublicKey, baseIDTokenPolicy(now)); !errors.Is(err, ErrAuthorizedPartyMismatch) {
		t.Fatalf("Validate(azp mismatch) = %v, want ErrAuthorizedPartyMismatch", err)
	}
}

func TestIDTokenValidateRejectsExpiredAndExceededLifetime(t *testing.T) {
	key := generateKey(t)
	now := time.Now()

	expiredTok, err := IssueIDToken(baseIDTokenParams(key, now, time.Minute))
	if err != nil {
		t.Fatalf("IssueIDToken: %v", err)
	}
	expiredParsed, err := ParseIDToken(expiredTok)
	if err != nil {
		t.Fatalf("ParseIDToken: %v", err)
	}
	expiredPolicy := baseIDTokenPolicy(now.Add(2 * time.Minute))
	if _, err := expiredParsed.Validate(&key.PublicKey, expiredPolicy); !errors.Is(err, ErrExpired) {
		t.Fatalf("Validate(expired) = %v, want ErrExpired", err)
	}

	longTok, err := IssueIDToken(baseIDTokenParams(key, now, 10*time.Minute))
	if err != nil {
		t.Fatalf("IssueIDToken: %v", err)
	}
	longParsed, err := ParseIDToken(longTok)
	if err != nil {
		t.Fatalf("ParseIDToken: %v", err)
	}
	if _, err := longParsed.Validate(&key.PublicKey, baseIDTokenPolicy(now)); !errors.Is(err, ErrLifetimeExceeded) {
		t.Fatalf("Validate(exceeds max lifetime) = %v, want ErrLifetimeExceeded", err)
	}
}

// TestIDTokenValidateRejectsIssuedAtTooOld covers OIDC Core §3.1.3.7
// step 10: an iat further in the past than MaxLifetime allows is
// rejected, even though the token's own exp is still both valid and
// within MaxLifetime of the validation time — isolating this check from
// ErrExpired/ErrLifetimeExceeded, which a naively-chosen exp would trip
// first.
func TestIDTokenValidateRejectsIssuedAtTooOld(t *testing.T) {
	key := generateKey(t)
	now := time.Now()

	// baseIDTokenPolicy's MaxLifetime is 2 minutes. Issued at now with a
	// 4-minute lifetime (exp = now+4m); validated at now+3m: exp is
	// still 1 minute out (within MaxLifetime, not expired), but iat is
	// already 3 minutes old (exceeds MaxLifetime).
	tok, err := IssueIDToken(baseIDTokenParams(key, now, 4*time.Minute))
	if err != nil {
		t.Fatalf("IssueIDToken: %v", err)
	}
	parsed, err := ParseIDToken(tok)
	if err != nil {
		t.Fatalf("ParseIDToken: %v", err)
	}
	if _, err := parsed.Validate(&key.PublicKey, baseIDTokenPolicy(now.Add(3*time.Minute))); !errors.Is(err, ErrIssuedAtTooOld) {
		t.Fatalf("Validate(iat too old) = %v, want ErrIssuedAtTooOld", err)
	}
}

// An iat further in the future than the issuer's clock may run ahead
// is refused, as it is for an access token.
func TestIDTokenValidateRejectsIssuedInFuture(t *testing.T) {
	key := generateKey(t)
	now := time.Now()

	tok, err := IssueIDToken(baseIDTokenParams(key, now.Add(30*time.Second), time.Minute))
	if err != nil {
		t.Fatalf("IssueIDToken: %v", err)
	}
	parsed, err := ParseIDToken(tok)
	if err != nil {
		t.Fatalf("ParseIDToken: %v", err)
	}
	policy := baseIDTokenPolicy(now)
	policy.MaxClockSkew = 10 * time.Second
	if _, err := parsed.Validate(&key.PublicKey, policy); !errors.Is(err, ErrIssuedInFuture) {
		t.Fatalf("Validate(iat 30s ahead, 10s skew) = %v, want ErrIssuedInFuture", err)
	}
	policy.MaxClockSkew = 30 * time.Second
	if _, err := parsed.Validate(&key.PublicKey, policy); err != nil {
		t.Fatalf("Validate(iat 30s ahead, 30s skew) = %v", err)
	}
}

func TestParseIDTokenRejectsMissingRequiredClaims(t *testing.T) {
	header := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"ES256"}`))
	cases := []string{
		`{"sub":"user-1","aud":"client-123","exp":9999999999,"iat":1}`,
		`{"iss":"https://as.example","aud":"client-123","exp":9999999999,"iat":1}`,
		`{"iss":"https://as.example","sub":"user-1","exp":9999999999,"iat":1}`,
		`{"iss":"https://as.example","sub":"user-1","aud":"client-123","iat":1}`,
		`{"iss":"https://as.example","sub":"user-1","aud":"client-123","exp":9999999999}`,
	}
	for _, payloadJSON := range cases {
		payload := base64.RawURLEncoding.EncodeToString([]byte(payloadJSON))
		tok := header + "." + payload + "." + base64.RawURLEncoding.EncodeToString(make([]byte, 64))
		if _, err := ParseIDToken(tok); !errors.Is(err, ErrMalformedClaims) {
			t.Fatalf("ParseIDToken(%s) = %v, want ErrMalformedClaims", payloadJSON, err)
		}
	}
}

// wantATHash independently computes OIDC Core §3.1.3.6's at_hash value —
// base64url(leftmost half of hash(accessToken)), hashed with SHA-256 for
// ES256/PS256 or SHA-512 for EdDSA (the convention for a hash algorithm
// with no natural "half," matching panva/oidc-token-hash) — without
// calling computeATHash itself, so these tests actually exercise its
// correctness rather than just its wiring.
func wantATHash(t *testing.T, accessToken string, alg fapi.SignatureAlgorithm) string {
	t.Helper()
	var sum []byte
	switch alg {
	case fapi.ES256, fapi.PS256:
		digest := sha256.Sum256([]byte(accessToken))
		sum = digest[:]
	case fapi.EdDSA:
		digest := sha512.Sum512([]byte(accessToken))
		sum = digest[:]
	default:
		t.Fatalf("wantATHash: unsupported algorithm %v", alg)
	}
	return base64.RawURLEncoding.EncodeToString(sum[:len(sum)/2])
}

func TestIssueIDTokenSetsCorrectATHash(t *testing.T) {
	key := generateKey(t)
	now := time.Now()
	accessToken := "access-token-value"

	p := baseIDTokenParams(key, now, time.Minute)
	p.AccessToken = accessToken
	tok, err := IssueIDToken(p)
	if err != nil {
		t.Fatalf("IssueIDToken: %v", err)
	}
	parsed, err := ParseIDToken(tok)
	if err != nil {
		t.Fatalf("ParseIDToken: %v", err)
	}
	if want := wantATHash(t, accessToken, fapi.ES256); parsed.claims.ATHash != want {
		t.Fatalf("at_hash = %q, want %q", parsed.claims.ATHash, want)
	}
}

func TestIssueIDTokenOmitsATHashWithoutAccessToken(t *testing.T) {
	key := generateKey(t)
	now := time.Now()
	tok, err := IssueIDToken(baseIDTokenParams(key, now, time.Minute))
	if err != nil {
		t.Fatalf("IssueIDToken: %v", err)
	}
	parsed, err := ParseIDToken(tok)
	if err != nil {
		t.Fatalf("ParseIDToken: %v", err)
	}
	if parsed.claims.ATHash != "" {
		t.Fatalf("at_hash = %q, want empty", parsed.claims.ATHash)
	}
}

func TestIssueIDTokenRejectsATHashParameterCollision(t *testing.T) {
	key := generateKey(t)
	p := baseIDTokenParams(key, time.Now(), time.Minute)
	p.Parameters = map[string]json.RawMessage{"at_hash": jsonRaw(t, "custom")}
	if _, err := IssueIDToken(p); err == nil {
		t.Fatalf("IssueIDToken with reserved at_hash parameter = nil error, want error")
	}
}

func TestIDTokenValidateAcceptsCorrectATHash(t *testing.T) {
	key := generateKey(t)
	now := time.Now()
	accessToken := "access-token-value"

	p := baseIDTokenParams(key, now, time.Minute)
	p.AccessToken = accessToken
	tok, err := IssueIDToken(p)
	if err != nil {
		t.Fatalf("IssueIDToken: %v", err)
	}
	parsed, err := ParseIDToken(tok)
	if err != nil {
		t.Fatalf("ParseIDToken: %v", err)
	}

	policy := baseIDTokenPolicy(now)
	policy.AccessToken = accessToken
	if _, err := parsed.Validate(&key.PublicKey, policy); err != nil {
		t.Fatalf("Validate(correct at_hash) = %v, want nil error", err)
	}
}

func TestIDTokenValidateAcceptsCorrectATHashEdDSA(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate ed25519 key: %v", err)
	}
	now := time.Now()
	accessToken := "access-token-value"

	p := IDTokenParams{
		Signer: priv, Algorithm: fapi.EdDSA,
		Issuer: "https://as.example", Subject: "user-1", Audience: "client-123",
		Now: now, Lifetime: time.Minute,
		AccessToken: accessToken,
	}
	tok, err := IssueIDToken(p)
	if err != nil {
		t.Fatalf("IssueIDToken: %v", err)
	}
	parsed, err := ParseIDToken(tok)
	if err != nil {
		t.Fatalf("ParseIDToken: %v", err)
	}

	policy := IDTokenValidatePolicy{
		ExpectedIssuer: "https://as.example", ExpectedAudience: "client-123",
		Algorithm: fapi.EdDSA, Now: now, MaxLifetime: 2 * time.Minute,
		AccessToken: accessToken,
	}
	if _, err := parsed.Validate(pub, policy); err != nil {
		t.Fatalf("Validate(correct at_hash, EdDSA) = %v, want nil error", err)
	}
}

// TestIDTokenATHashEd25519 covers Ed25519, RFC 9864's name for the
// algorithm EdDSA names: an ID token signed with it carries the at_hash
// an EdDSA one would, SHA-512's left half, and validates under it.
func TestIDTokenATHashEd25519(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate ed25519 key: %v", err)
	}
	now := time.Now()
	accessToken := "access-token-value"

	tok, err := IssueIDToken(IDTokenParams{
		Signer: priv, Algorithm: fapi.Ed25519,
		Issuer: "https://as.example", Subject: "user-1", Audience: "client-123",
		Now: now, Lifetime: time.Minute,
		AccessToken: accessToken,
	})
	if err != nil {
		t.Fatalf("IssueIDToken: %v", err)
	}
	parsed, err := ParseIDToken(tok)
	if err != nil {
		t.Fatalf("ParseIDToken: %v", err)
	}
	if want := wantATHash(t, accessToken, fapi.EdDSA); parsed.claims.ATHash != want {
		t.Fatalf("at_hash = %q, want %q (SHA-512's left half, as for EdDSA)", parsed.claims.ATHash, want)
	}

	policy := IDTokenValidatePolicy{
		ExpectedIssuer: "https://as.example", ExpectedAudience: "client-123",
		Algorithm: fapi.Ed25519, Now: now, MaxLifetime: 2 * time.Minute,
		AccessToken: accessToken,
	}
	if _, err := parsed.Validate(pub, policy); err != nil {
		t.Fatalf("Validate(correct at_hash, Ed25519) = %v, want nil error", err)
	}
	policy.AccessToken = "a-different-access-token"
	if _, err := parsed.Validate(pub, policy); !errors.Is(err, ErrAccessTokenHashMismatch) {
		t.Fatalf("Validate(at_hash mismatch, Ed25519) = %v, want ErrAccessTokenHashMismatch", err)
	}
}

func TestIDTokenValidateRejectsATHashMismatch(t *testing.T) {
	key := generateKey(t)
	now := time.Now()

	p := baseIDTokenParams(key, now, time.Minute)
	p.AccessToken = "access-token-value"
	tok, err := IssueIDToken(p)
	if err != nil {
		t.Fatalf("IssueIDToken: %v", err)
	}
	parsed, err := ParseIDToken(tok)
	if err != nil {
		t.Fatalf("ParseIDToken: %v", err)
	}

	policy := baseIDTokenPolicy(now)
	policy.AccessToken = "a-different-access-token"
	if _, err := parsed.Validate(&key.PublicKey, policy); !errors.Is(err, ErrAccessTokenHashMismatch) {
		t.Fatalf("Validate(at_hash mismatch) = %v, want ErrAccessTokenHashMismatch", err)
	}
}

// OIDC Core §3.1.3.6 requires a client to verify at_hash whenever it is
// present — a caller that forgot to supply the access token it received
// alongside this ID token is a bug, not a token free to pass unchecked.
func TestIDTokenValidateRejectsATHashWithoutAccessToken(t *testing.T) {
	key := generateKey(t)
	now := time.Now()

	p := baseIDTokenParams(key, now, time.Minute)
	p.AccessToken = "access-token-value"
	tok, err := IssueIDToken(p)
	if err != nil {
		t.Fatalf("IssueIDToken: %v", err)
	}
	parsed, err := ParseIDToken(tok)
	if err != nil {
		t.Fatalf("ParseIDToken: %v", err)
	}

	if _, err := parsed.Validate(&key.PublicKey, baseIDTokenPolicy(now)); err == nil {
		t.Fatalf("Validate(at_hash present, no AccessToken in policy) = nil error, want error")
	} else if errors.Is(err, ErrAccessTokenHashMismatch) {
		t.Fatalf("Validate(at_hash present, no AccessToken in policy) = %v, want a caller-error, not ErrAccessTokenHashMismatch", err)
	}
}

// A token that never carries at_hash at all must validate regardless of
// whether the caller happens to supply AccessToken — mirrors every other
// existing test in this file, none of which set policy.AccessToken.
func TestIDTokenValidateAcceptsMissingATHashRegardlessOfAccessToken(t *testing.T) {
	key := generateKey(t)
	now := time.Now()
	tok, err := IssueIDToken(baseIDTokenParams(key, now, time.Minute))
	if err != nil {
		t.Fatalf("IssueIDToken: %v", err)
	}
	parsed, err := ParseIDToken(tok)
	if err != nil {
		t.Fatalf("ParseIDToken: %v", err)
	}

	policy := baseIDTokenPolicy(now)
	policy.AccessToken = "access-token-value"
	if _, err := parsed.Validate(&key.PublicKey, policy); err != nil {
		t.Fatalf("Validate(no at_hash, AccessToken supplied) = %v, want nil error", err)
	}
}

func TestParseIDTokenRejectsNonStringATHash(t *testing.T) {
	key := generateKey(t)
	now := time.Now()

	tok := buildRawIDTokenWithClaims(t, key, map[string]any{
		"iss":     "https://as.example",
		"sub":     "user-1",
		"aud":     "client-123",
		"exp":     now.Add(time.Minute).Unix(),
		"iat":     now.Unix(),
		"at_hash": 12345,
	})
	if _, err := ParseIDToken(tok); !errors.Is(err, ErrMalformedClaims) {
		t.Fatalf("ParseIDToken(non-string at_hash) = %v, want ErrMalformedClaims", err)
	}
}

func TestComputeATHashRejectsUnsupportedAlgorithm(t *testing.T) {
	if _, err := computeATHash("access-token-value", fapi.SignatureAlgorithm(99)); err == nil {
		t.Fatalf("computeATHash(unsupported algorithm) = nil error, want error")
	}
}

// TestIDTokenValidateChecksAuthTime: an auth_time later than now beyond
// the clock skew isn't a time the user can have authenticated, and fails
// validation, as a negative one fails parsing; one within the skew, the
// epoch itself, and a token without auth_time pass.
func TestIDTokenValidateChecksAuthTime(t *testing.T) {
	key := generateKey(t)
	now := time.Now().Truncate(time.Second)
	tests := map[string]struct {
		authTime time.Time
		wantErr  bool
	}{
		"absent":       {time.Time{}, false},
		"now":          {now, false},
		"within skew":  {now.Add(5 * time.Second), false},
		"the epoch":    {time.Unix(0, 0), false},
		"beyond skew":  {now.Add(11 * time.Second), true},
		"a year ahead": {now.Add(365 * 24 * time.Hour), true},
	}
	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			p := baseIDTokenParams(key, now, time.Minute)
			p.AuthTime = tc.authTime
			tok, err := IssueIDToken(p)
			if err != nil {
				t.Fatalf("IssueIDToken: %v", err)
			}
			parsed, err := ParseIDToken(tok)
			if err != nil {
				t.Fatalf("ParseIDToken: %v", err)
			}
			policy := baseIDTokenPolicy(now)
			policy.MaxClockSkew = 10 * time.Second
			_, err = parsed.Validate(&key.PublicKey, policy)
			if tc.wantErr != errors.Is(err, ErrAuthTimeInvalid) {
				t.Fatalf("Validate = %v, want ErrAuthTimeInvalid: %v", err, tc.wantErr)
			}
			if !tc.wantErr && err != nil {
				t.Fatalf("Validate: %v", err)
			}
		})
	}
}

// TestParseIDTokenRefusesNegativeAuthTime: auth_time counts seconds from
// the epoch, so a negative one is malformed — including the most
// negative values, which would otherwise decode to the zero time.Time
// and read as no auth_time at all.
func TestParseIDTokenRefusesNegativeAuthTime(t *testing.T) {
	key := generateKey(t)
	now := time.Now()
	for name, authTime := range map[string]time.Time{
		"one second before the epoch": time.Unix(-1, 0),
		"near the zero time":          time.Time{}.Add(time.Nanosecond),
	} {
		p := baseIDTokenParams(key, now, time.Minute)
		p.AuthTime = authTime
		tok, err := IssueIDToken(p)
		if err != nil {
			t.Fatalf("%s: IssueIDToken: %v", name, err)
		}
		if _, err := ParseIDToken(tok); !errors.Is(err, ErrMalformedClaims) {
			t.Fatalf("%s: ParseIDToken = %v, want ErrMalformedClaims", name, err)
		}
	}
}

// TestComputeATHashFollowsTheAlgorithmsHash: at_hash is the left half of
// the access token's hash under the ID token's own algorithm (OIDC Core
// §3.1.3.6): SHA-384 for ES384, SHA-512 for ES512.
func TestComputeATHashFollowsTheAlgorithmsHash(t *testing.T) {
	const accessToken = "access-token-value"
	sum384 := sha512.Sum384([]byte(accessToken))
	sum512 := sha512.Sum512([]byte(accessToken))
	for alg, half := range map[fapi.SignatureAlgorithm][]byte{fapi.ES384: sum384[:24], fapi.ES512: sum512[:32]} {
		got, err := computeATHash(accessToken, alg)
		if err != nil {
			t.Fatalf("computeATHash(%v): %v", alg, err)
		}
		if want := base64.RawURLEncoding.EncodeToString(half); got != want {
			t.Errorf("computeATHash(%v) = %q, want %q", alg, got, want)
		}
	}
}
