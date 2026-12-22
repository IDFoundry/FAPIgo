package jose

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"errors"
	"strings"
	"testing"

	fapi "go.idfoundry.dev/fapigo"
)

func TestSignVerifyRoundTripES256(t *testing.T) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	header := Header{Algorithm: fapi.ES256, Type: "test+jwt"}
	payload := []byte(`{"hello":"world"}`)

	token, err := Sign(priv, header, payload)
	if err != nil {
		t.Fatalf("Sign: %v", err)
	}

	compact, err := ParseCompact(token)
	if err != nil {
		t.Fatalf("ParseCompact: %v", err)
	}
	if compact.Header.Type != "test+jwt" {
		t.Fatalf("Header.Type = %q, want %q", compact.Header.Type, "test+jwt")
	}
	if string(compact.Payload) != string(payload) {
		t.Fatalf("Payload = %q, want %q", compact.Payload, payload)
	}
	if err := compact.Verify(&priv.PublicKey, fapi.ES256); err != nil {
		t.Fatalf("Verify: %v", err)
	}
}

func TestSignVerifyRoundTripPS256(t *testing.T) {
	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	header := Header{Algorithm: fapi.PS256, Type: "test+jwt"}
	payload := []byte(`{"hello":"world"}`)

	token, err := Sign(priv, header, payload)
	if err != nil {
		t.Fatalf("Sign: %v", err)
	}
	compact, err := ParseCompact(token)
	if err != nil {
		t.Fatalf("ParseCompact: %v", err)
	}
	if err := compact.Verify(&priv.PublicKey, fapi.PS256); err != nil {
		t.Fatalf("Verify: %v", err)
	}
}

func TestVerifyRejectsTamperedPayload(t *testing.T) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	token, err := Sign(priv, Header{Algorithm: fapi.ES256}, []byte(`{"amount":10}`))
	if err != nil {
		t.Fatalf("Sign: %v", err)
	}

	parts := strings.Split(token, ".")
	tamperedPayload := base64.RawURLEncoding.EncodeToString([]byte(`{"amount":10000}`))
	tampered := parts[0] + "." + tamperedPayload + "." + parts[2]

	compact, err := ParseCompact(tampered)
	if err != nil {
		t.Fatalf("ParseCompact: %v", err)
	}
	if err := compact.Verify(&priv.PublicKey, fapi.ES256); err == nil {
		t.Fatalf("Verify(tampered payload) = nil error, want error")
	}
}

func TestVerifyRejectsTamperedSignature(t *testing.T) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	token, err := Sign(priv, Header{Algorithm: fapi.ES256}, []byte(`{}`))
	if err != nil {
		t.Fatalf("Sign: %v", err)
	}

	parts := strings.Split(token, ".")
	sig, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil {
		t.Fatalf("decode sig: %v", err)
	}
	sig[0] ^= 0xFF
	tampered := parts[0] + "." + parts[1] + "." + base64.RawURLEncoding.EncodeToString(sig)

	compact, err := ParseCompact(tampered)
	if err != nil {
		t.Fatalf("ParseCompact: %v", err)
	}
	if err := compact.Verify(&priv.PublicKey, fapi.ES256); err == nil {
		t.Fatalf("Verify(tampered signature) = nil error, want error")
	}
}

func TestVerifyRejectsWrongKey(t *testing.T) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	other, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate other key: %v", err)
	}
	token, err := Sign(priv, Header{Algorithm: fapi.ES256}, []byte(`{}`))
	if err != nil {
		t.Fatalf("Sign: %v", err)
	}
	compact, err := ParseCompact(token)
	if err != nil {
		t.Fatalf("ParseCompact: %v", err)
	}
	if err := compact.Verify(&other.PublicKey, fapi.ES256); err == nil {
		t.Fatalf("Verify(wrong key) = nil error, want error")
	}
}

func TestVerifyRejectsAlgorithmMismatch(t *testing.T) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	token, err := Sign(priv, Header{Algorithm: fapi.ES256}, []byte(`{}`))
	if err != nil {
		t.Fatalf("Sign: %v", err)
	}
	compact, err := ParseCompact(token)
	if err != nil {
		t.Fatalf("ParseCompact: %v", err)
	}
	if err := compact.Verify(&priv.PublicKey, fapi.PS256); err == nil {
		t.Fatalf("Verify(header alg ES256, expected PS256) = nil error, want error")
	}
}

func TestSignRejectsMismatchedHeaderJWK(t *testing.T) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	other, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate other key: %v", err)
	}
	otherJWK, err := NewJWK(&other.PublicKey, fapi.ES256)
	if err != nil {
		t.Fatalf("NewJWK: %v", err)
	}

	_, err = Sign(priv, Header{Algorithm: fapi.ES256, JWK: &otherJWK}, []byte(`{}`))
	if err == nil {
		t.Fatalf("Sign with mismatched header jwk = nil error, want error")
	}
}

// TestParseCompactRejectsUnknownCriticalHeaderField covers RFC 7515
// §4.1.11: "crit" naming a Header Parameter this package doesn't
// understand and process makes the whole JWS invalid — an issuer
// marking something critical that this package would otherwise
// silently ignore is exactly the case "crit" exists to catch.
func TestParseCompactRejectsUnknownCriticalHeaderField(t *testing.T) {
	// {"alg":"ES256","crit":["foo"]}
	header := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"ES256","crit":["foo"]}`))
	payload := base64.RawURLEncoding.EncodeToString([]byte(`{}`))
	sig := base64.RawURLEncoding.EncodeToString(make([]byte, 64))
	token := header + "." + payload + "." + sig

	if _, err := ParseCompact(token); err == nil {
		t.Fatalf("ParseCompact with unknown critical header field = nil error, want error")
	}
}

// TestParseCompactIgnoresUnknownNonCriticalHeaderField covers RFC 7515
// §4.2/§4.3: a Public or Private Header Parameter Name this package
// doesn't act on (here, a made-up "x5t" — a real issuer's own
// certificate-thumbprint member) must be ignored, not rejected, as
// long as it isn't named in "crit". The header is entirely
// signature-covered, so this can't weaken what Verify checks.
func TestParseCompactIgnoresUnknownNonCriticalHeaderField(t *testing.T) {
	// {"alg":"ES256","x5t":"unused-thumbprint"}
	header := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"ES256","x5t":"unused-thumbprint"}`))
	payload := base64.RawURLEncoding.EncodeToString([]byte(`{}`))
	sig := base64.RawURLEncoding.EncodeToString(make([]byte, 64))
	token := header + "." + payload + "." + sig

	compact, err := ParseCompact(token)
	if err != nil {
		t.Fatalf("ParseCompact with unknown non-critical header field = %v, want nil error", err)
	}
	if compact.Header.Algorithm != fapi.ES256 {
		t.Fatalf("Header.Algorithm = %v, want ES256", compact.Header.Algorithm)
	}
}

// TestParseCompactRefusesMalformedCriticalHeader covers the rest of RFC
// 7515 §4.1.11 beyond unknown names: "crit" must be a non-empty list of
// distinct extension parameter names, and the registered parameters
// this package does process are never valid entries.
func TestParseCompactRefusesMalformedCriticalHeader(t *testing.T) {
	for name, header := range map[string]string{
		"registered kid":  `{"alg":"ES256","kid":"key-1","crit":["kid"]}`,
		"registered crit": `{"alg":"ES256","crit":["crit"]}`,
		"empty":           `{"alg":"ES256","crit":[]}`,
		"null":            `{"alg":"ES256","crit":null}`,
		"duplicate":       `{"alg":"ES256","crit":["foo","foo"]}`,
		"not an array":    `{"alg":"ES256","crit":"foo"}`,
	} {
		t.Run(name, func(t *testing.T) {
			token := base64.RawURLEncoding.EncodeToString([]byte(header)) + "." +
				base64.RawURLEncoding.EncodeToString([]byte(`{}`)) + "." +
				base64.RawURLEncoding.EncodeToString(make([]byte, 64))
			if _, err := ParseCompact(token); err == nil {
				t.Fatalf("ParseCompact(%s) = nil error, want error", header)
			}
		})
	}
}

func TestParseCompactRejectsMalformed(t *testing.T) {
	cases := []string{
		"",
		"only-one-part",
		"two.parts",
		"..",
		"a.b.c.d",
	}
	for _, c := range cases {
		if _, err := ParseCompact(c); err == nil {
			t.Fatalf("ParseCompact(%q) = nil error, want error", c)
		}
	}
}

// A header that is well-formed JSON with no repeated member, but gives
// a member the wrong type, or isn't an object at all, is refused as it
// is decoded.
func TestParseHeaderRefusesMistypedMembers(t *testing.T) {
	for _, header := range []string{`{"alg":1}`, `{"alg":"ES256","kid":{}}`, `{"alg":"ES256","typ":["JWT"]}`, `[]`, `"ES256"`} {
		if _, err := parseHeader([]byte(header)); err == nil {
			t.Errorf("parseHeader(%s) = nil error, want an error", header)
		}
	}
}

func TestParseCompactRejectsOversized(t *testing.T) {
	huge := strings.Repeat("a", DefaultMaxCompactBytes+1)
	if _, err := ParseCompact(huge); err == nil {
		t.Fatalf("ParseCompact(oversized) = nil error, want error")
	}
	if _, err := ParseCompact(huge); !errors.Is(err, ErrTooLarge) {
		t.Fatalf("ParseCompact(oversized) error = %v, want ErrTooLarge", err)
	}
}

func TestParseCompactMaxRespectsExplicitLimit(t *testing.T) {
	tooLarge := strings.Repeat("a", 101)
	if _, err := ParseCompactMax(tooLarge, 100); !errors.Is(err, ErrTooLarge) {
		t.Fatalf("ParseCompactMax(101 bytes, max 100) error = %v, want ErrTooLarge", err)
	}
}

// TestHeaderCarriesX5CWithoutInterpretingIt pins that "x5c" is carried
// through Sign/ParseCompact untouched and never validated here: a
// malformed value mustn't make a JWT that doesn't use certificate
// chains unparseable, exactly as before x5c was carried at all.
func TestHeaderCarriesX5CWithoutInterpretingIt(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	for _, x5c := range []string{`["AQID"]`, `123`, `{"not":"an array"}`, `["!!not base64"]`} {
		compact, err := Sign(key, Header{Algorithm: fapi.ES256, X5C: []byte(x5c)}, []byte(`{}`))
		if err != nil {
			t.Fatalf("Sign(x5c=%s): %v", x5c, err)
		}
		parsed, err := ParseCompact(compact)
		if err != nil {
			t.Fatalf("ParseCompact(x5c=%s): %v", x5c, err)
		}
		if string(parsed.Header.X5C) != x5c {
			t.Fatalf("X5C = %s, want %s", parsed.Header.X5C, x5c)
		}
		if err := parsed.Verify(&key.PublicKey, fapi.ES256); err != nil {
			t.Fatalf("Verify(x5c=%s): %v", x5c, err)
		}
	}
	compact, err := Sign(key, Header{Algorithm: fapi.ES256}, []byte(`{}`))
	if err != nil {
		t.Fatalf("Sign: %v", err)
	}
	if parsed, err := ParseCompact(compact); err != nil || parsed.Header.X5C != nil {
		t.Fatalf("absent x5c: X5C = %s, err %v; want nil", parsed.Header.X5C, err)
	}
}

// TestParseCompactDeferringJWK: ParseCompactDeferringJWK parses all
// ParseCompact does but the header's "jwk", which ParseHeaderJWK then
// parses as ParseCompact would have: into the same key, or refused with
// the same error.
func TestParseCompactDeferringJWK(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	jwk, err := NewJWK(&key.PublicKey, fapi.ES256)
	if err != nil {
		t.Fatalf("NewJWK: %v", err)
	}
	withKey, err := Sign(key, Header{Algorithm: fapi.ES256, JWK: &jwk}, []byte(`{}`))
	if err != nil {
		t.Fatalf("Sign: %v", err)
	}
	withoutKey, err := Sign(key, Header{Algorithm: fapi.ES256}, []byte(`{}`))
	if err != nil {
		t.Fatalf("Sign: %v", err)
	}

	checkDeferredHeaderJWK(t, withKey)
	checkEagerHeaderJWK(t, withKey)
	checkAbsentHeaderJWK(t, withoutKey)

	ecJSON, err := jwk.MarshalJSON()
	if err != nil {
		t.Fatalf("MarshalJSON: %v", err)
	}
	edPublic, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate Ed25519 key: %v", err)
	}
	edJWK, err := NewJWK(edPublic, fapi.EdDSA)
	if err != nil {
		t.Fatalf("NewJWK(Ed25519): %v", err)
	}
	edJSON, err := edJWK.MarshalJSON()
	if err != nil {
		t.Fatalf("MarshalJSON(Ed25519): %v", err)
	}
	for name, raw := range map[string]string{
		"private key member":           strings.TrimSuffix(string(ecJSON), "}") + `,"d":"AQ"}`,
		"another algorithm's key type": string(edJSON),
		"null":                         `null`,
		"not an object":                `"key"`,
	} {
		t.Run(name, func(t *testing.T) { checkRefusedHeaderJWK(t, raw) })
	}
}

// checkDeferredHeaderJWK: ParseCompactDeferringJWK leaves the "jwk" in
// token's header unparsed, and ParseHeaderJWK then gives the key token's
// signature verifies against.
func checkDeferredHeaderJWK(t *testing.T, token string) {
	t.Helper()
	deferred, err := ParseCompactDeferringJWK(token)
	if err != nil || deferred.Header.JWK != nil || !deferred.HasHeaderJWK() {
		t.Fatalf("ParseCompactDeferringJWK(with jwk): JWK %v, HasHeaderJWK %v, err %v; want an unparsed jwk", deferred.Header.JWK, deferred.HasHeaderJWK(), err)
	}
	if err := deferred.ParseHeaderJWK(); err != nil || deferred.Header.JWK == nil || !deferred.HasHeaderJWK() {
		t.Fatalf("ParseHeaderJWK: JWK %v, HasHeaderJWK %v, err %v; want the key", deferred.Header.JWK, deferred.HasHeaderJWK(), err)
	}
	if err := deferred.Verify(deferred.Header.JWK.PublicKey(), fapi.ES256); err != nil {
		t.Fatalf("Verify with the parsed jwk: %v", err)
	}
}

// checkEagerHeaderJWK: ParseCompact parses the "jwk" in token's header,
// and ParseHeaderJWK keeps the key it gave.
func checkEagerHeaderJWK(t *testing.T, token string) {
	t.Helper()
	eager, err := ParseCompact(token)
	if err != nil || eager.Header.JWK == nil || !eager.HasHeaderJWK() {
		t.Fatalf("ParseCompact(with jwk): JWK %v, HasHeaderJWK %v, err %v; want the key", eager.Header.JWK, eager.HasHeaderJWK(), err)
	}
	if err := eager.ParseHeaderJWK(); err != nil || eager.Header.JWK == nil {
		t.Fatalf("ParseHeaderJWK after ParseCompact: JWK %v, err %v; want the key kept", eager.Header.JWK, err)
	}
}

// checkAbsentHeaderJWK: token's header has no "jwk", so there is none
// for ParseHeaderJWK to parse, which isn't an error.
func checkAbsentHeaderJWK(t *testing.T, token string) {
	t.Helper()
	none, err := ParseCompactDeferringJWK(token)
	if err != nil || none.HasHeaderJWK() {
		t.Fatalf("ParseCompactDeferringJWK(no jwk): HasHeaderJWK %v, err %v; want false, nil", none.HasHeaderJWK(), err)
	}
	if err := none.ParseHeaderJWK(); err != nil || none.Header.JWK != nil {
		t.Fatalf("ParseHeaderJWK(no jwk): JWK %v, err %v; want nil, nil", none.Header.JWK, err)
	}
}

// checkRefusedHeaderJWK: a header "jwk" of raw, which ParseCompact
// refuses, gets past ParseCompactDeferringJWK unparsed, and
// ParseHeaderJWK refuses it with ParseCompact's error.
func checkRefusedHeaderJWK(t *testing.T, raw string) {
	t.Helper()
	b64 := base64.RawURLEncoding
	token := b64.EncodeToString([]byte(`{"alg":"ES256","jwk":`+raw+`}`)) + "." + b64.EncodeToString([]byte(`{}`)) + "." + b64.EncodeToString([]byte("sig"))
	_, want := ParseCompact(token)
	if want == nil {
		t.Fatalf("ParseCompact accepted jwk %s", raw)
	}
	c, err := ParseCompactDeferringJWK(token)
	if err != nil || !c.HasHeaderJWK() {
		t.Fatalf("ParseCompactDeferringJWK: HasHeaderJWK %v, err %v; want an unparsed jwk", c.HasHeaderJWK(), err)
	}
	if err := c.ParseHeaderJWK(); err == nil || err.Error() != want.Error() || c.Header.JWK != nil {
		t.Fatalf("ParseHeaderJWK = %v, JWK %v; want ParseCompact's %v", err, c.Header.JWK, want)
	}
}
