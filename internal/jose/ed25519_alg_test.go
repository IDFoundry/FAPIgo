package jose

import (
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	fapi "go.idfoundry.dev/fapigo"
)

// TestSignVerifyRoundTripEd25519: a JWS signed under Ed25519 (RFC 9864)
// carries that name in its header, is pure Ed25519 over the JWS Signing
// Input exactly as EdDSA is, and verifies under Ed25519.
func TestSignVerifyRoundTripEd25519(t *testing.T) {
	pub, priv := generateEd25519Key(t)
	token, err := Sign(priv, Header{Algorithm: fapi.Ed25519, Type: "test+jwt"}, []byte(`{"hello":"world"}`))
	if err != nil {
		t.Fatalf("Sign: %v", err)
	}
	compact, err := ParseCompact(token)
	if err != nil {
		t.Fatalf("ParseCompact: %v", err)
	}
	if compact.Header.Algorithm != fapi.Ed25519 {
		t.Fatalf("header alg = %v, want Ed25519", compact.Header.Algorithm)
	}
	if !ed25519.Verify(pub, compact.signingInput, compact.signature) {
		t.Fatalf("signature isn't pure Ed25519 over the JWS Signing Input")
	}
	if err := compact.Verify(pub, fapi.Ed25519); err != nil {
		t.Fatalf("Verify: %v", err)
	}
	other, _ := generateEd25519Key(t)
	if err := compact.Verify(other, fapi.Ed25519); !errors.Is(err, ErrInvalidSignature) {
		t.Fatalf("Verify(another key) = %v, want ErrInvalidSignature", err)
	}
}

// TestVerifyRefusesEdDSAForEd25519: the two names verify the same way,
// but a header naming one is refused under the other, so a policy
// stating EdDSA never accepts an Ed25519 token, nor the reverse.
func TestVerifyRefusesEdDSAForEd25519(t *testing.T) {
	pub, priv := generateEd25519Key(t)
	for _, tc := range []struct{ signed, expected fapi.SignatureAlgorithm }{
		{fapi.Ed25519, fapi.EdDSA},
		{fapi.EdDSA, fapi.Ed25519},
	} {
		token, err := Sign(priv, Header{Algorithm: tc.signed}, []byte(`{"hello":"world"}`))
		if err != nil {
			t.Fatalf("Sign(%v): %v", tc.signed, err)
		}
		compact, err := ParseCompact(token)
		if err != nil {
			t.Fatalf("ParseCompact: %v", err)
		}
		if err := compact.Verify(pub, tc.expected); !errors.Is(err, ErrAlgorithmMismatch) {
			t.Errorf("%v token verified under %v: err = %v, want ErrAlgorithmMismatch", tc.signed, tc.expected, err)
		}
	}
}

// TestSignEd25519RefusesOtherKeyTypes: Ed25519 signs with an Ed25519
// key only.
func TestSignEd25519RefusesOtherKeyTypes(t *testing.T) {
	if _, err := Sign(generateEC(t), Header{Algorithm: fapi.Ed25519}, []byte(`{}`)); err == nil {
		t.Fatalf("Sign(P-256 key, Ed25519) = nil error, want error")
	}
	if _, err := NewJWK(&generateEC(t).PublicKey, fapi.Ed25519); err == nil {
		t.Fatalf("NewJWK(P-256 key, Ed25519) = nil error, want error")
	}
}

// TestNewJWKEd25519: a JWK for Ed25519 publishes that "alg", and its
// RFC 7638 thumbprint, which leaves "alg" out, is the EdDSA JWK's.
func TestNewJWKEd25519(t *testing.T) {
	pub, _ := generateEd25519Key(t)
	jwk, err := NewJWK(pub, fapi.Ed25519)
	if err != nil {
		t.Fatalf("NewJWK: %v", err)
	}
	if jwk.Algorithm() != fapi.Ed25519 {
		t.Fatalf("Algorithm() = %v, want Ed25519", jwk.Algorithm())
	}
	data, err := jwk.MarshalJSON()
	if err != nil {
		t.Fatalf("MarshalJSON: %v", err)
	}
	var members map[string]string
	if err := json.Unmarshal(data, &members); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if members["alg"] != "Ed25519" || members["kty"] != "OKP" || members["crv"] != "Ed25519" || members["use"] != "sig" {
		t.Fatalf("JWK = %s, want an OKP Ed25519 signature key with \"alg\":\"Ed25519\"", data)
	}

	eddsa, err := NewJWK(pub, fapi.EdDSA)
	if err != nil {
		t.Fatalf("NewJWK(EdDSA): %v", err)
	}
	a, errA := jwk.Thumbprint()
	b, errB := eddsa.Thumbprint()
	if errA != nil || errB != nil || !a.Equal(b) {
		t.Fatalf("thumbprints %v (%v) and %v (%v), want equal", a, errA, b, errB)
	}
}

func TestKeyServes(t *testing.T) {
	for _, tc := range []struct {
		key, token fapi.SignatureAlgorithm
		want       bool
	}{
		{fapi.ES256, fapi.ES256, true},
		{fapi.PS256, fapi.PS256, true},
		{fapi.EdDSA, fapi.EdDSA, true},
		{fapi.Ed25519, fapi.Ed25519, true},
		{fapi.EdDSA, fapi.Ed25519, true},
		{fapi.Ed25519, fapi.EdDSA, true},
		{fapi.ES256, fapi.PS256, false},
		{fapi.PS256, fapi.ES256, false},
		{fapi.ES256, fapi.EdDSA, false},
		{fapi.ES256, fapi.Ed25519, false},
		{fapi.Ed25519, fapi.ES256, false},
		{fapi.PS256, fapi.Ed25519, false},
		{fapi.Ed25519, fapi.PS256, false},
		{fapi.EdDSA, fapi.PS256, false},
		{0, fapi.Ed25519, false},
		{fapi.Ed25519, 0, false},
	} {
		if got := KeyServes(tc.key, tc.token); got != tc.want {
			t.Errorf("KeyServes(%v, %v) = %v, want %v", tc.key, tc.token, got, tc.want)
		}
	}
}

// TestParseJWKSetReadsEd25519Alg: an entry published with
// "alg":"Ed25519" is a key for Ed25519, where it used to be skipped as
// an unsupported algorithm; one with no "alg" still reads as EdDSA.
func TestParseJWKSetReadsEd25519Alg(t *testing.T) {
	labelled, _ := generateEd25519Key(t)
	bare, _ := generateEd25519Key(t)
	labelledJWK, err := NewJWK(labelled, fapi.Ed25519)
	if err != nil {
		t.Fatalf("NewJWK: %v", err)
	}
	bareJWK, err := NewJWK(bare, fapi.EdDSA)
	if err != nil {
		t.Fatalf("NewJWK: %v", err)
	}
	body := jwkSetBody(t,
		rawKeySetEntry(t, labelledJWK.WithKeyID("ed25519"), nil),
		rawKeySetEntry(t, bareJWK.WithKeyID("bare"), map[string]any{"alg": nil}),
	)
	if !strings.Contains(string(body), `"alg":"Ed25519"`) {
		t.Fatalf("set %s has no \"alg\":\"Ed25519\" entry", body)
	}
	parsed, skipped, err := ParseJWKSetWithSkips(body)
	if err != nil {
		t.Fatalf("ParseJWKSetWithSkips: %v", err)
	}
	if len(skipped) != 0 {
		t.Fatalf("skipped = %+v, want none", skipped)
	}
	if len(parsed) != 2 {
		t.Fatalf("len(parsed) = %d, want 2", len(parsed))
	}
	if parsed[0].KeyID != "ed25519" || parsed[0].Algorithm != fapi.Ed25519 || !labelled.Equal(parsed[0].PublicKey) {
		t.Fatalf("parsed[0] = %+v, want kid=ed25519 alg=Ed25519 with the published key", parsed[0])
	}
	if parsed[1].KeyID != "bare" || parsed[1].Algorithm != fapi.EdDSA || !bare.Equal(parsed[1].PublicKey) {
		t.Fatalf("parsed[1] = %+v, want kid=bare alg=EdDSA with the published key", parsed[1])
	}
}

// TestParseJWKSetSkipsEd25519AlgOnAnotherKeyType: "alg":"Ed25519" on a
// key that isn't an Ed25519 key is skipped, with a reason.
func TestParseJWKSetSkipsEd25519AlgOnAnotherKeyType(t *testing.T) {
	ecJWK, err := NewJWK(&generateEC(t).PublicKey, fapi.ES256)
	if err != nil {
		t.Fatalf("NewJWK: %v", err)
	}
	body := jwkSetBody(t, rawKeySetEntry(t, ecJWK.WithKeyID("mislabelled"), map[string]any{"alg": "Ed25519"}))
	parsed, skipped, err := ParseJWKSetWithSkips(body)
	if err != nil {
		t.Fatalf("ParseJWKSetWithSkips: %v", err)
	}
	if len(parsed) != 0 || len(skipped) != 1 || skipped[0].KeyID != "mislabelled" {
		t.Fatalf("parsed %+v, skipped %+v; want the entry skipped", parsed, skipped)
	}
}
