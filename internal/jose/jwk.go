package jose

import (
	"bytes"
	"crypto"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"math/big"

	fapi "go.idfoundry.dev/fapigo"
	"go.idfoundry.dev/fapigo/internal/strictb64"
	"go.idfoundry.dev/fapigo/internal/strictjson"
)

// JWK is a parsed, validated public key together with the algorithm it
// is to be used with, and which RFC 7517 §4.2 "use" it was built for.
// There is no exported way to construct one from raw coordinates — only
// NewJWK/NewEncryptionJWK (from a crypto.PublicKey the caller already
// trusts) or ParseJWK (which validates untrusted wire input) can
// produce one. Exactly one of sigAlg/encAlg is meaningful, chosen by
// use — the same "exactly one of these is populated, selected by a
// discriminator" shape keys.SigningRequest's own Digest/SigningInput
// split uses, for the same reason: a signing-use JWK and an
// encryption-use JWK are never interchangeable, so nothing here should
// let a caller read the wrong one by accident.
type JWK struct {
	pub    crypto.PublicKey
	use    jwkUse
	sigAlg fapi.SignatureAlgorithm
	encAlg fapi.KeyManagementAlgorithm
	kid    string
}

// jwkUse is RFC 7517 §4.2's "use" member, restricted to the two values
// this package ever produces.
type jwkUse string

const (
	jwkUseSignature  jwkUse = "sig"
	jwkUseEncryption jwkUse = "enc"
)

// NewJWK wraps pub for use with alg (a "use":"sig" JWK). It fails if
// pub's type or size does not match what alg requires, if pub is empty,
// or if an ECDSA pub is not a point on its curve.
func NewJWK(pub crypto.PublicKey, alg fapi.SignatureAlgorithm) (JWK, error) {
	if err := validateKeyForAlgorithm(pub, alg); err != nil {
		return JWK{}, err
	}
	return JWK{pub: pub, use: jwkUseSignature, sigAlg: alg}, nil
}

// NewEncryptionJWK wraps pub for use with alg (a "use":"enc" JWK) —
// RSAOAEP256 (an *rsa.PublicKey) or ECDHESA256KW (an *ecdh.PublicKey on
// curve P-256). It fails if pub's type, curve, or size does not match
// what alg requires.
func NewEncryptionJWK(pub crypto.PublicKey, alg fapi.KeyManagementAlgorithm) (JWK, error) {
	if err := validateKeyForKeyManagementAlgorithm(pub, alg); err != nil {
		return JWK{}, err
	}
	return JWK{pub: pub, use: jwkUseEncryption, encAlg: alg}, nil
}

// WithKeyID returns a copy of k with its "kid" member set to kid, so it
// appears in MarshalJSON's output. It exists for publishing a key in a
// JWKS document, where kid lets a verifier choose the right key; a JWK
// embedded directly in a JWS header (DPoP, request objects) doesn't need
// this — a kid there, if present, belongs in the surrounding JWS header
// instead, not duplicated into the embedded key.
func (k JWK) WithKeyID(kid string) JWK {
	k.kid = kid
	return k
}

// PublicKey returns the wrapped public key.
func (k JWK) PublicKey() crypto.PublicKey { return k.pub }

// Algorithm returns the algorithm this key is to be used with. Only
// meaningful for a JWK built by NewJWK/ParseJWK — the zero
// SignatureAlgorithm for one built by NewEncryptionJWK.
func (k JWK) Algorithm() fapi.SignatureAlgorithm { return k.sigAlg }

// algString returns the JOSE "alg" header value to marshal, drawn from
// whichever of sigAlg/encAlg use actually selects.
func (k JWK) algString() string {
	if k.use == jwkUseEncryption {
		return k.encAlg.String()
	}
	return k.sigAlg.String()
}

// Thumbprint computes the RFC 7638 JWK thumbprint: the SHA-256 digest of
// the key's required members, serialized with no whitespace and in
// lexicographic member-name order. It encodes the key itself, never the
// member strings a parsed JWK arrived with: EC coordinates at their
// curve's full size, RSA "n" and "e" minimally, as MarshalJSON does. A
// key parsed from a non-minimal "n" or "e" so has the same thumbprint
// as one parsed from its minimal encoding (see the package doc).
func (k JWK) Thumbprint() (Thumbprint, error) {
	var canonical string
	switch pub := k.pub.(type) {
	case *ecdsa.PublicKey:
		size := coordinateSize(pub.Curve)
		x := base64.RawURLEncoding.EncodeToString(pub.X.FillBytes(make([]byte, size)))
		y := base64.RawURLEncoding.EncodeToString(pub.Y.FillBytes(make([]byte, size)))
		canonical = fmt.Sprintf(`{"crv":%q,"kty":"EC","x":%q,"y":%q}`, pub.Curve.Params().Name, x, y)
	case *rsa.PublicKey:
		n := base64.RawURLEncoding.EncodeToString(pub.N.Bytes())
		e := base64.RawURLEncoding.EncodeToString(big.NewInt(int64(pub.E)).Bytes())
		canonical = fmt.Sprintf(`{"e":%q,"kty":"RSA","n":%q}`, e, n)
	case ed25519.PublicKey:
		// RFC 8037 §2's required OKP members, in the RFC 7638 §3.2
		// lexicographic order this thumbprint format requires: crv,
		// kty, x.
		x := base64.RawURLEncoding.EncodeToString(pub)
		canonical = fmt.Sprintf(`{"crv":%q,"kty":"OKP","x":%q}`, "Ed25519", x)
	case *mldsa.PublicKey:
		// RFC 9964 §6's required AKP members, in lexicographic order:
		// alg, kty, pub. The algorithm is the key's own parameter set,
		// whose name is its JOSE "alg".
		canonical = fmt.Sprintf(`{"alg":%q,"kty":"AKP","pub":%q}`, pub.Parameters().String(),
			base64.RawURLEncoding.EncodeToString(pub.Bytes()))
	case *ecdh.PublicKey:
		x, y, err := ecdhP256Coordinates(pub)
		if err != nil {
			return Thumbprint{}, fmt.Errorf("jose: %w", err)
		}
		canonical = fmt.Sprintf(`{"crv":%q,"kty":"EC","x":%q,"y":%q}`, "P-256",
			base64.RawURLEncoding.EncodeToString(x), base64.RawURLEncoding.EncodeToString(y))
	default:
		return Thumbprint{}, fmt.Errorf("jose: cannot compute thumbprint for key type %T", pub)
	}
	return Thumbprint(sha256.Sum256([]byte(canonical))), nil
}

// MarshalJSON encodes k as a public-only JWK containing exactly the
// members required for its key type, plus "use" and "alg" (see
// algString), plus "kid" if WithKeyID was used.
func (k JWK) MarshalJSON() ([]byte, error) {
	use, alg := string(k.use), k.algString()
	switch pub := k.pub.(type) {
	case *ecdsa.PublicKey:
		size := coordinateSize(pub.Curve)
		raw := rawJWK{
			Kty: "EC",
			Crv: pub.Curve.Params().Name,
			X:   base64.RawURLEncoding.EncodeToString(pub.X.FillBytes(make([]byte, size))),
			Y:   base64.RawURLEncoding.EncodeToString(pub.Y.FillBytes(make([]byte, size))),
			Use: use, Alg: alg, Kid: k.kid,
		}
		return json.Marshal(raw)
	case *rsa.PublicKey:
		raw := rawJWK{
			Kty: "RSA",
			N:   base64.RawURLEncoding.EncodeToString(pub.N.Bytes()),
			E:   base64.RawURLEncoding.EncodeToString(big.NewInt(int64(pub.E)).Bytes()),
			Use: use, Alg: alg, Kid: k.kid,
		}
		return json.Marshal(raw)
	case ed25519.PublicKey:
		raw := rawJWK{
			Kty: "OKP",
			Crv: "Ed25519",
			X:   base64.RawURLEncoding.EncodeToString(pub),
			Use: use, Alg: alg, Kid: k.kid,
		}
		return json.Marshal(raw)
	case *mldsa.PublicKey:
		// RFC 9964 §3: an AKP key always names its algorithm.
		raw := rawJWK{
			Kty: "AKP",
			Pub: base64.RawURLEncoding.EncodeToString(pub.Bytes()),
			Use: use, Alg: pub.Parameters().String(), Kid: k.kid,
		}
		return json.Marshal(raw)
	case *ecdh.PublicKey:
		x, y, err := ecdhP256Coordinates(pub)
		if err != nil {
			return nil, fmt.Errorf("jose: %w", err)
		}
		raw := rawJWK{
			Kty: "EC",
			Crv: "P-256",
			X:   base64.RawURLEncoding.EncodeToString(x),
			Y:   base64.RawURLEncoding.EncodeToString(y),
			Use: use, Alg: alg, Kid: k.kid,
		}
		return json.Marshal(raw)
	default:
		return nil, fmt.Errorf("jose: cannot marshal key type %T", pub)
	}
}

// ecdhP256Coordinates extracts the X and Y coordinates from pub, which
// must be on curve P-256 — the only curve ECDHESA256KW supports.
// crypto/ecdh has no coordinate accessor of its own (deliberately: it
// keeps point representation curve-specific), so this decodes
// PublicKey.Bytes()'s uncompressed SEC1 point encoding (0x04 || X || Y,
// each a fixed 32 bytes for P-256) directly.
func ecdhP256Coordinates(pub *ecdh.PublicKey) (x, y []byte, err error) {
	if pub.Curve() != ecdh.P256() {
		return nil, nil, fmt.Errorf("cannot encode ecdh key on curve %v as a JWK: only P-256 is supported", pub.Curve())
	}
	raw := pub.Bytes()
	const uncompressedP256Len = 1 + 32 + 32
	if len(raw) != uncompressedP256Len {
		return nil, nil, fmt.Errorf("unexpected P-256 public key encoding length %d, want %d", len(raw), uncompressedP256Len)
	}
	if raw[0] != 0x04 {
		return nil, nil, fmt.Errorf("unexpected P-256 public key encoding: leading byte 0x%02x, want 0x04 (uncompressed)", raw[0])
	}
	return raw[1:33], raw[33:65], nil
}

// ParseJWK parses and validates a public JWK from untrusted wire data,
// checking it against alg. It rejects any member indicating private
// key material (e.g. "d", "k") — a "public" JWK unexpectedly carrying
// that is either a server bug leaking private keys or actively
// malicious, not something to tolerate. Every other member this
// package doesn't act on (e.g. "x5c", "x5u", "x5t", "x5t#S256", "use")
// is ignored, not rejected: RFC 7517 §4 requires exactly this —
// "Additional members can be present in the JWK; if not understood by
// implementations encountering them, they MUST be ignored" — and this
// package never resolves a key via its certificate chain, so an x5c
// present alongside otherwise-valid key material changes nothing about
// which key gets used.
//
// A JWK repeating a member name at any depth, exactly or as a case
// variant, is refused with an error wrapping
// strictjson.ErrDuplicateMember: RFC 7517 §4 requires a JWK's member
// names to be unique, and encoding/json would keep the last copy where
// another reader may keep the first.
//
// The key is treated as one a caller supplied (see
// maxCallerRSAModulusBits): an RSA modulus over 4096 bits is refused
// with ErrRSAKeyTooLarge, and, like every RSA JWK this package parses,
// an exponent other than 65537 with ErrUnsupportedRSAExponent. Its
// members are held to the encodings the package doc describes: an EC
// "x" or "y" that isn't the full size of a coordinate on its curve (32,
// 48 or 66 octets) is refused with ErrCoordinateLength,
// while an RSA "n" or "e" may carry leading zero octets.
func ParseJWK(data []byte, alg fapi.SignatureAlgorithm) (JWK, error) {
	return parseJWK(data, alg, maxCallerRSAModulusBits)
}

// parseJWK is ParseJWK with the RSA modulus ceiling as a parameter:
// maxCallerRSAModulusBits for a key a caller supplied, maxRSAModulusBits
// for one the operator chose to trust (see ParseTrustedJWKSet).
func parseJWK(data []byte, alg fapi.SignatureAlgorithm, maxRSABits int) (JWK, error) {
	dec := json.NewDecoder(bytes.NewReader(data))
	var raw rawJWK
	if err := strictjson.CheckDuplicateMembers(data); err != nil {
		return JWK{}, fmt.Errorf("jose: parse jwk: %w", err)
	}
	if err := strictjson.CheckFieldCase(data, &raw); err != nil {
		return JWK{}, fmt.Errorf("jose: parse jwk: %w", err)
	}
	if err := dec.Decode(&raw); err != nil {
		return JWK{}, fmt.Errorf("jose: parse jwk: %w", err)
	}
	if raw.D != nil || raw.K != nil || raw.P != nil || raw.Q != nil ||
		raw.Dp != nil || raw.Dq != nil || raw.Qi != nil || raw.Priv != nil {
		return JWK{}, ErrPrivateKeyMaterial
	}

	var pub crypto.PublicKey
	var err error
	switch raw.Kty {
	case "EC":
		pub, err = parseECPublicKey(raw)
	case "RSA":
		pub, err = parseRSAPublicKey(raw)
	case "OKP":
		pub, err = parseOKPPublicKey(raw)
	case "AKP":
		pub, err = parseAKPPublicKey(raw, alg)
	default:
		err = fmt.Errorf("jose: unsupported key type %q", raw.Kty)
	}
	if err != nil {
		return JWK{}, err
	}
	if err := checkRSAModulusCeiling(pub, maxRSABits); err != nil {
		return JWK{}, err
	}

	if err := validateKeyForAlgorithm(pub, alg); err != nil {
		return JWK{}, err
	}
	return JWK{pub: pub, use: jwkUseSignature, sigAlg: alg}, nil
}

// ecdsaCurves are the curves an EC signing JWK may name ("crv"), each
// one an ECDSA algorithm's (ES256, ES384, ES512). Go's curve names are
// JOSE's.
var ecdsaCurves = map[string]elliptic.Curve{
	"P-256": elliptic.P256(),
	"P-384": elliptic.P384(),
	"P-521": elliptic.P521(),
}

// parseECPublicKey decodes an EC JWK on one of ecdsaCurves. Each
// coordinate must be exactly the curve's size (32, 48 or 66 octets: RFC
// 7518 §6.2.1.2), and the point must be on the curve.
func parseECPublicKey(raw rawJWK) (crypto.PublicKey, error) {
	curve, ok := ecdsaCurves[raw.Crv]
	if !ok {
		return nil, fmt.Errorf("jose: unsupported EC curve %q", raw.Crv)
	}
	x, err := decodeFullCoordinate(raw.X, coordinateSize(curve))
	if err != nil {
		return nil, fmt.Errorf("jose: decode jwk x: %w", err)
	}
	y, err := decodeFullCoordinate(raw.Y, coordinateSize(curve))
	if err != nil {
		return nil, fmt.Errorf("jose: decode jwk y: %w", err)
	}
	if x.Sign() == 0 && y.Sign() == 0 {
		return nil, fmt.Errorf("jose: jwk ec point is the point at infinity")
	}
	if !curve.IsOnCurve(x, y) {
		return nil, fmt.Errorf("jose: jwk ec point is not on curve %s", raw.Crv)
	}
	return &ecdsa.PublicKey{Curve: curve, X: x, Y: y}, nil
}

func parseRSAPublicKey(raw rawJWK) (crypto.PublicKey, error) {
	n, err := decodeUInt(raw.N)
	if err != nil {
		return nil, fmt.Errorf("jose: decode jwk n: %w", err)
	}
	e, err := decodeExponent(raw.E)
	if err != nil {
		return nil, fmt.Errorf("jose: decode jwk e: %w", err)
	}
	return &rsa.PublicKey{N: n, E: e}, nil
}

func parseOKPPublicKey(raw rawJWK) (crypto.PublicKey, error) {
	if raw.Crv != "Ed25519" {
		return nil, fmt.Errorf("jose: unsupported OKP curve %q", raw.Crv)
	}
	if raw.X == "" {
		return nil, fmt.Errorf("jose: jwk x is required")
	}
	x, err := strictb64.URL(raw.X)
	if err != nil {
		return nil, fmt.Errorf("jose: decode jwk x: %w", err)
	}
	if len(x) != ed25519.PublicKeySize {
		return nil, fmt.Errorf("jose: jwk x must be %d bytes for Ed25519, got %d", ed25519.PublicKeySize, len(x))
	}
	if err := checkEd25519PublicKey(x); err != nil {
		return nil, fmt.Errorf("jose: jwk x: %w", err)
	}
	return ed25519.PublicKey(x), nil
}

// parseAKPPublicKey decodes an AKP JWK (RFC 9964 §3) as a key for alg.
// An AKP key is bound to one algorithm: its "alg" is required and must
// be alg, so a key published for one algorithm is never used for
// another (RFC 9964 §7.4). "pub" must be the parameter set's public key
// encoding, at its exact size.
func parseAKPPublicKey(raw rawJWK, alg fapi.SignatureAlgorithm) (crypto.PublicKey, error) {
	p, ok := mldsaParams(alg)
	if !ok {
		return nil, fmt.Errorf("jose: an AKP key can't be used for %v", alg)
	}
	if raw.Alg != alg.String() {
		return nil, fmt.Errorf("jose: AKP jwk alg %s is not %v", quoteKeyID(raw.Alg), alg)
	}
	if raw.Pub == "" {
		return nil, fmt.Errorf("jose: jwk pub is required")
	}
	encoded, err := strictb64.URL(raw.Pub)
	if err != nil {
		return nil, fmt.Errorf("jose: decode jwk pub: %w", err)
	}
	if len(encoded) != p.PublicKeySize() {
		return nil, fmt.Errorf("jose: jwk pub must be %d bytes for %s, got %d", p.PublicKeySize(), p, len(encoded))
	}
	pub, err := mldsa.NewPublicKey(p, encoded)
	if err != nil {
		return nil, fmt.Errorf("jose: jwk pub: %w", err)
	}
	return pub, nil
}

// Thumbprint is an RFC 7638 JWK thumbprint.
type Thumbprint [32]byte

// String returns the base64url (no padding) encoding of t.
func (t Thumbprint) String() string {
	return base64.RawURLEncoding.EncodeToString(t[:])
}

// Equal reports whether t and other are the same thumbprint.
func (t Thumbprint) Equal(other Thumbprint) bool {
	return t == other
}

// rawJWK is the wire representation of a JWK (RFC 7517). Only the
// public-key members this package acts on, plus the private-key
// members it explicitly checks for and rejects, are listed here —
// every other member (certificate-chain hints, "key_ops", ...) is left
// for encoding/json's own default behavior (silently ignored) rather
// than modeled, per RFC 7517 §4's own ignore-unknown-members rule; see
// ParseJWK's doc comment. (The JWK Set parsers read "key_ops" on their
// own: see checkKeyOps.) "use" is marshaled (MarshalJSON sets it from
// JWK.use) but still not read back on parse — ParseJWK's caller already
// states which alg/purpose it expects a JWK to satisfy, the same way
// every other role-declared expectation in this module isn't
// re-derived from untrusted input.
type rawJWK struct {
	Kty string `json:"kty"`
	Crv string `json:"crv,omitempty"`
	X   string `json:"x,omitempty"`
	Y   string `json:"y,omitempty"`
	N   string `json:"n,omitempty"`
	E   string `json:"e,omitempty"`
	Pub string `json:"pub,omitempty"`

	Use string `json:"use,omitempty"`
	Alg string `json:"alg,omitempty"`
	Kid string `json:"kid,omitempty"`

	// Presence of any of the following indicates private key material,
	// not acceptable in a public JWK used for DPoP or request-object
	// verification.
	D  json.RawMessage `json:"d,omitempty"`
	K  json.RawMessage `json:"k,omitempty"`
	P  json.RawMessage `json:"p,omitempty"`
	Q  json.RawMessage `json:"q,omitempty"`
	Dp json.RawMessage `json:"dp,omitempty"`
	Dq json.RawMessage `json:"dq,omitempty"`
	Qi json.RawMessage `json:"qi,omitempty"`
	// Priv is an AKP key's private seed (RFC 9964 §4).
	Priv json.RawMessage `json:"priv,omitempty"`
}

func validateKeyForAlgorithm(pub crypto.PublicKey, alg fapi.SignatureAlgorithm) error {
	switch alg {
	case fapi.ES256, fapi.ES384, fapi.ES512:
		return validateECDSAKey(pub, alg)
	case fapi.PS256:
		return validateRSAKey(pub, "PS256")
	case fapi.EdDSA, fapi.Ed25519:
		key, ok := pub.(ed25519.PublicKey)
		if !ok {
			return fmt.Errorf("jose: %v requires an Ed25519 public key, got %T", alg, pub)
		}
		if len(key) != ed25519.PublicKeySize {
			return fmt.Errorf("jose: %v requires a %d-byte Ed25519 public key, got %d", alg, ed25519.PublicKeySize, len(key))
		}
		return nil
	case fapi.MLDSA65, fapi.MLDSA87:
		p, _ := mldsaParams(alg)
		key, ok := pub.(*mldsa.PublicKey)
		if !ok {
			return fmt.Errorf("jose: %v requires an ML-DSA public key, got %T", alg, pub)
		}
		if key.Parameters() != p {
			return fmt.Errorf("jose: %v requires an %s key, got %s", alg, p, key.Parameters())
		}
		return nil
	default:
		return fmt.Errorf("jose: unsupported algorithm %v", alg)
	}
}

// validateECDSAKey checks that pub is a usable ECDSA public key on alg's
// curve (P-256, P-384 or P-521): not empty, and a point on the curve. A
// point off the curve, or a coordinate outside the field, can't be
// encoded at the curve's size, so Thumbprint and MarshalJSON would panic
// in FillBytes.
func validateECDSAKey(pub crypto.PublicKey, alg fapi.SignatureAlgorithm) error {
	p, _ := ecdsaParamsFor(alg)
	name := p.curve.Params().Name
	key, ok := pub.(*ecdsa.PublicKey)
	if !ok {
		return fmt.Errorf("jose: %v requires an ECDSA public key, got %T", alg, pub)
	}
	if key == nil || key.X == nil || key.Y == nil {
		return fmt.Errorf("jose: %v requires an ECDSA public key, got an empty one", alg)
	}
	if key.Curve != p.curve {
		return fmt.Errorf("jose: %v requires curve %s", alg, name)
	}
	if _, err := key.ECDH(); err != nil {
		return fmt.Errorf("jose: %v requires a point on curve %s: %w", alg, name, err)
	}
	return nil
}

// validateRSAKey checks that pub is an RSA public key with a modulus of
// 2048 to maxRSAModulusBits bits, for alg (named in its errors).
func validateRSAKey(pub crypto.PublicKey, alg string) error {
	key, ok := pub.(*rsa.PublicKey)
	if !ok {
		return fmt.Errorf("jose: %s requires an RSA public key, got %T", alg, pub)
	}
	if key == nil || key.N == nil {
		return fmt.Errorf("jose: %s requires an RSA public key, got an empty one", alg)
	}
	if key.N.BitLen() < 2048 {
		return fmt.Errorf("jose: %s requires an RSA key of at least 2048 bits, got %d", alg, key.N.BitLen())
	}
	if key.N.BitLen() > maxRSAModulusBits {
		return fmt.Errorf("jose: %s requires an RSA key of at most %d bits, got %d", alg, maxRSAModulusBits, key.N.BitLen())
	}
	return nil
}

// validateKeyForKeyManagementAlgorithm is validateKeyForAlgorithm's
// counterpart for the two fapi.KeyManagementAlgorithm values this
// module supports (RSAOAEP256, ECDHESA256KW) rather than the three
// fapi.SignatureAlgorithm ones — a different closed set, since a
// signing key and a key-management key are never interchangeable even
// when they happen to share a Go type (RSA does; EC/ECDH don't, since
// *ecdsa.PublicKey and *ecdh.PublicKey are distinct types for the same
// curve).
func validateKeyForKeyManagementAlgorithm(pub crypto.PublicKey, alg fapi.KeyManagementAlgorithm) error {
	switch alg {
	case fapi.RSAOAEP256:
		return validateRSAKey(pub, "RSAOAEP256")
	case fapi.ECDHESA256KW:
		key, ok := pub.(*ecdh.PublicKey)
		if !ok {
			return fmt.Errorf("jose: ECDHESA256KW requires an ECDH public key, got %T", pub)
		}
		if key == nil {
			return fmt.Errorf("jose: ECDHESA256KW requires an ECDH public key, got an empty one")
		}
		if key.Curve() != ecdh.P256() {
			return fmt.Errorf("jose: ECDHESA256KW requires curve P-256")
		}
		return nil
	default:
		return fmt.Errorf("jose: unsupported key management algorithm %v", alg)
	}
}

func coordinateSize(curve elliptic.Curve) int {
	return (curve.Params().BitSize + 7) / 8
}

// decodeUInt decodes an RSA JWK's "n" or "e", a Base64urlUInt (RFC 7518
// §2, §6.3.1). RFC 7518 asks a producer for the integer's minimal
// encoding, but some write a modulus as 257 octets, a zero octet first,
// so leading zero octets are accepted: only the integer they encode is
// kept, and MarshalJSON and Thumbprint write it minimally again.
func decodeUInt(s string) (*big.Int, error) {
	b, err := decodeOctets(s)
	if err != nil {
		return nil, err
	}
	return new(big.Int).SetBytes(b), nil
}

// decodeFullCoordinate decodes an EC JWK's "x" or "y", which RFC 7518
// §6.2.1.2 and §6.2.1.3 require to be the full size of a coordinate on
// the key's curve, leading zero octets included: size octets, or
// ErrCoordinateLength for any other length, even one encoding the same
// integer.
func decodeFullCoordinate(s string, size int) (*big.Int, error) {
	b, err := decodeOctets(s)
	if err != nil {
		return nil, err
	}
	if len(b) != size {
		return nil, fmt.Errorf("%w: %d octets, want %d", ErrCoordinateLength, len(b), size)
	}
	return new(big.Int).SetBytes(b), nil
}

// decodeOctets decodes a JWK member's non-empty base64url value, which
// must be canonical (internal/strictb64).
func decodeOctets(s string) ([]byte, error) {
	if s == "" {
		return nil, fmt.Errorf("empty value")
	}
	return strictb64.URL(s)
}

// decodeExponent decodes an RSA JWK's "e", accepting only 65537
// (rsaPublicExponent). RFC 7518 §6.3.1.2 lets "e" be any value, and
// FAPI 2.0 Security Profile §5.4.1 constrains only the modulus (at
// least 2048 bits), but every mainstream key generator — crypto/rsa,
// OpenSSL, HSMs, cloud KMSs, and the OpenID conformance suite's own
// keys — uses 65537, and the larger exponents RFC 7518 would otherwise
// allow multiply the cost of every verification with the key (up to
// 2^31-1, about 2.5 times the work of 65537 at the same modulus) while
// a small one like 3 is a classic source of signature-forgery bugs in
// lax verifiers. Refusing anything else therefore costs no real key
// and closes both.
func decodeExponent(s string) (int, error) {
	n, err := decodeUInt(s)
	if err != nil {
		return 0, err
	}
	if !n.IsInt64() || n.Int64() != rsaPublicExponent {
		return 0, fmt.Errorf("%w: only %d is accepted", ErrUnsupportedRSAExponent, rsaPublicExponent)
	}
	return rsaPublicExponent, nil
}
