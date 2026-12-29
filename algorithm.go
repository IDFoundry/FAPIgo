package fapi

import (
	"fmt"

	"go.idfoundry.dev/fapigo/internal/enumtext"
)

// SignatureAlgorithm is a closed set of JWS signature algorithms this
// module supports. It exists so a JWT/JWS "alg" header — untrusted
// input — is never treated as policy: callers state which
// SignatureAlgorithm they expect before a signature is checked, rather
// than trusting whatever the token header claims.
type SignatureAlgorithm uint8

const (
	_ SignatureAlgorithm = iota

	// ES256 is ECDSA using the P-256 curve and SHA-256 (RFC 7518 §3.4).
	ES256

	// PS256 is RSASSA-PSS using SHA-256 and MGF1 with SHA-256
	// (RFC 7518 §3.5), with a minimum 2048-bit modulus.
	PS256

	// EdDSA is pure EdDSA using the Ed25519 variant (RFC 8037 §3.1) —
	// the third algorithm FAPI 2.0 Security Profile Final §5.4.1 item
	// 1.b permits, alongside ES256 and PS256. Unlike those two, EdDSA
	// signs the JWS Signing Input directly rather than a digest of it
	// (RFC 8037 §3.1: "the JWS Signing Input (as message)") — this
	// module's own SignatureAlgorithm doesn't encode that difference
	// itself, but every caller that produces or checks a signature
	// (internal/jose, keys.KeyManager) must not pre-hash for this
	// algorithm the way it does for ES256/PS256.
	//
	// RFC 9864 deprecates "EdDSA" as polymorphic (it names no curve) in
	// favour of fully-specified identifiers, of which Ed25519 is this
	// variant's. FAPI 2.0 names EdDSA, and peers still send it, so it
	// stays.
	EdDSA

	// Ed25519 is RFC 9864's fully-specified identifier for the same
	// algorithm EdDSA names here: pure EdDSA over the JWS Signing Input
	// with an Ed25519 key (an OKP JWK with "crv":"Ed25519"), no
	// pre-hashing, and a 64-byte signature. FAPI 2.0 Security Profile
	// Final §5.4.1 permits EdDSA "using the Ed25519 variant", and its
	// note allows a fully-specified identifier for it, so Ed25519 is
	// within the profile.
	//
	// It signs and verifies exactly as EdDSA does, but is a distinct
	// value wherever an algorithm is policy: an allow-list or a
	// client's registered algorithm that lists one of the two doesn't
	// admit the other. server.RecommendedAlgorithmSet lists both, for
	// client assertions and request objects. The allow-lists that apply
	// when a field is left empty (DPoP proofs, federation statements)
	// have EdDSA alone: list Ed25519 there to accept it. Only when
	// choosing candidate keys for a token whose algorithm has already
	// been allowed is a key for either name treated as one for both,
	// since it is the same kind of key.
	Ed25519

	// ES384 is ECDSA using the P-384 curve and SHA-384 (RFC 7518 §3.4),
	// with a 96-byte signature. It is outside FAPI 2.0 Security Profile
	// §5.4.1, which lists PS256, ES256 and EdDSA: a role accepts it only
	// with its config's ExtensionAlgorithms set, and then only where an
	// allow-list or a client's registration names it (InFAPIProfile).
	ES384

	// ES512 is ECDSA using the P-521 curve and SHA-512 (RFC 7518 §3.4),
	// with a 132-byte signature. Like ES384, it is outside FAPI 2.0 and
	// needs ExtensionAlgorithms.
	ES512

	// MLDSA65 is ML-DSA-65 (FIPS 204), the post-quantum signature
	// RFC 9964 registers for JOSE as "ML-DSA-65": pure ML-DSA over the
	// JWS Signing Input itself, with an empty context string, under an
	// AKP JWK whose "pub" is the 1,952-byte public key. A signature is
	// 3,309 bytes. Like ES384, it is outside FAPI 2.0 and needs
	// ExtensionAlgorithms. For now this module accepts it for client
	// assertions and request objects, which a client signs and a server
	// verifies, and for ID tokens, which a server signs for a client that
	// registered for it. Its at_hash is SHAKE256 with 64 bytes of output,
	// as the OpenID Connect Token Hash Algorithm Implementer's Guide
	// gives for ML-DSA. Every role refuses it in any other
	// allow-list or signing algorithm (JARM and UserInfo responses, DPoP
	// proofs, access tokens, CIBA requests, federation statements).
	MLDSA65

	// MLDSA87 is ML-DSA-87 (FIPS 204), RFC 9964's "ML-DSA-87": the same
	// construction as MLDSA65 with the parameter set of NIST security
	// category 5, which CNSA 2.0 requires. Its AKP JWK's "pub" is 2,592
	// bytes and a signature 4,627 bytes. It needs ExtensionAlgorithms and
	// is accepted for exactly what MLDSA65 is (client assertions, request
	// objects and ID tokens), with the same at_hash: the Token Hash
	// Algorithm Implementer's Guide gives SHAKE256 with 64 bytes of output
	// for every ML-DSA parameter set.
	MLDSA87
)

// InFAPIProfile reports whether a is one FAPI 2.0 Security Profile
// §5.4.1 permits: PS256, ES256, or EdDSA with Ed25519, under either
// name (EdDSA or Ed25519). Any other algorithm this module implements
// (ES384, ES512, MLDSA65, MLDSA87) is an extension, accepted by a role only when its
// config sets ExtensionAlgorithms.
func (a SignatureAlgorithm) InFAPIProfile() bool {
	switch a {
	case ES256, PS256, EdDSA, Ed25519:
		return true
	default:
		return false
	}
}

// String returns the JOSE "alg" header value for a, or "" if a is not a
// recognized algorithm.
func (a SignatureAlgorithm) String() string {
	switch a {
	case ES256:
		return "ES256"
	case PS256:
		return "PS256"
	case EdDSA:
		return "EdDSA"
	case Ed25519:
		return "Ed25519"
	case ES384:
		return "ES384"
	case ES512:
		return "ES512"
	case MLDSA65:
		return "ML-DSA-65"
	case MLDSA87:
		return "ML-DSA-87"
	default:
		return ""
	}
}

// IsValid reports whether a is one of the algorithms this module
// supports, inside FAPI 2.0 or not (see InFAPIProfile).
func (a SignatureAlgorithm) IsValid() bool {
	switch a {
	case ES256, PS256, EdDSA, Ed25519, ES384, ES512, MLDSA65, MLDSA87:
		return true
	default:
		return false
	}
}

// ParseSignatureAlgorithm maps a JOSE "alg" header value to a
// SignatureAlgorithm. It rejects every value outside the closed set this
// module supports, including algorithms that are valid JOSE algorithms
// in general — "none", "HS256", "RS256" and so on — since accepting one
// of those would silently downgrade the sender-constraint and
// integrity guarantees the rest of this module assumes.
func ParseSignatureAlgorithm(alg string) (SignatureAlgorithm, error) {
	switch alg {
	case "ES256":
		return ES256, nil
	case "PS256":
		return PS256, nil
	case "EdDSA":
		return EdDSA, nil
	case "Ed25519":
		return Ed25519, nil
	case "ES384":
		return ES384, nil
	case "ES512":
		return ES512, nil
	case "ML-DSA-65":
		return MLDSA65, nil
	case "ML-DSA-87":
		return MLDSA87, nil
	default:
		return 0, fmt.Errorf("fapi: unsupported signature algorithm %q", alg)
	}
}

// MarshalText implements encoding.TextMarshaler: a's name, as String
// gives it, so encoding/json and log/slog write a by name. The zero
// value, which is no SignatureAlgorithm, is written as "".
func (a SignatureAlgorithm) MarshalText() ([]byte, error) { return []byte(a.String()), nil }

// UnmarshalText implements encoding.TextUnmarshaler: it reads a name as
// ParseSignatureAlgorithm does, and "" as the zero value.
func (a *SignatureAlgorithm) UnmarshalText(text []byte) error {
	return enumtext.Unmarshal(a, text, ParseSignatureAlgorithm)
}

// UnmarshalJSON implements json.Unmarshaler: it reads the name
// MarshalText writes, and the number releases before v0.103.0 wrote.
func (a *SignatureAlgorithm) UnmarshalJSON(data []byte) error {
	return enumtext.UnmarshalJSON(a, data, "fapi.SignatureAlgorithm", ParseSignatureAlgorithm)
}
