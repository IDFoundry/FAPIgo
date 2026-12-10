package fapi

import "testing"

func TestSignatureAlgorithmStringRoundTrip(t *testing.T) {
	for _, alg := range []SignatureAlgorithm{ES256, PS256, EdDSA, Ed25519, ES384, ES512, MLDSA65} {
		s := alg.String()
		if s == "" {
			t.Fatalf("%v.String() = %q, want non-empty", alg, s)
		}
		got, err := ParseSignatureAlgorithm(s)
		if err != nil {
			t.Fatalf("ParseSignatureAlgorithm(%q) error: %v", s, err)
		}
		if got != alg {
			t.Fatalf("ParseSignatureAlgorithm(%q) = %v, want %v", s, got, alg)
		}
		if !alg.IsValid() {
			t.Fatalf("%v.IsValid() = false, want true", alg)
		}
	}
}

func TestParseSignatureAlgorithmRejectsUnsupported(t *testing.T) {
	for _, s := range []string{"none", "HS256", "RS256", "", "es256", "es384", "ES521", "ES256K", "RS384", "PS384", "ML-DSA-44", "ML-DSA-87", "ml-dsa-65", "MLDSA65"} {
		if _, err := ParseSignatureAlgorithm(s); err == nil {
			t.Fatalf("ParseSignatureAlgorithm(%q) = nil error, want error", s)
		}
	}
}

func TestSignatureAlgorithmZeroValueInvalid(t *testing.T) {
	var alg SignatureAlgorithm
	if alg.IsValid() {
		t.Fatalf("zero value SignatureAlgorithm.IsValid() = true, want false")
	}
	if alg.String() != "" {
		t.Fatalf("zero value SignatureAlgorithm.String() = %q, want empty", alg.String())
	}
}

// TestEd25519IsItsOwnAlgorithm: RFC 9864's "Ed25519" parses to Ed25519
// and back, and it is a different value from EdDSA, so an allow-list
// naming one never admits the other.
func TestEd25519IsItsOwnAlgorithm(t *testing.T) {
	got, err := ParseSignatureAlgorithm("Ed25519")
	if err != nil || got != Ed25519 {
		t.Fatalf("ParseSignatureAlgorithm(%q) = %v, %v; want Ed25519", "Ed25519", got, err)
	}
	if s := Ed25519.String(); s != "Ed25519" {
		t.Fatalf("Ed25519.String() = %q, want %q", s, "Ed25519")
	}
	if !Ed25519.IsValid() {
		t.Fatalf("Ed25519.IsValid() = false, want true")
	}
	if Ed25519 == EdDSA || Ed25519.String() == EdDSA.String() {
		t.Fatalf("Ed25519 and EdDSA are the same algorithm, want two")
	}
	for _, s := range []string{"ed25519", "ED25519", "Ed448", "EdDSA25519"} {
		if _, err := ParseSignatureAlgorithm(s); err == nil {
			t.Errorf("ParseSignatureAlgorithm(%q) = nil error, want error", s)
		}
	}
}

// TestInFAPIProfile: ES256, PS256, EdDSA and Ed25519 are FAPI 2.0's
// algorithms; ES384, ES512 and ML-DSA-65 are extensions, and an unknown
// value is neither.
func TestInFAPIProfile(t *testing.T) {
	for alg, want := range map[SignatureAlgorithm]bool{
		ES256: true, PS256: true, EdDSA: true, Ed25519: true,
		ES384: false, ES512: false, MLDSA65: false, 0: false, 99: false,
	} {
		if got := alg.InFAPIProfile(); got != want {
			t.Errorf("%v.InFAPIProfile() = %v, want %v", alg, got, want)
		}
	}
}

// TestMLDSA65Name: RFC 9964 registers ML-DSA-65's JOSE "alg" as
// "ML-DSA-65", hyphens included.
func TestMLDSA65Name(t *testing.T) {
	if s := MLDSA65.String(); s != "ML-DSA-65" {
		t.Fatalf("MLDSA65.String() = %q, want %q", s, "ML-DSA-65")
	}
}
