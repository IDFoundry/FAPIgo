package jose

import (
	"crypto"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"strings"

	fapi "go.idfoundry.dev/fapigo"
	"go.idfoundry.dev/fapigo/internal/strictb64"
	"go.idfoundry.dev/fapigo/internal/strictjson"
)

// DefaultMaxCompactBytes bounds how large a compact serialization
// ParseCompact will attempt to parse, to avoid doing unbounded work on
// attacker-supplied input before any signature has been checked. It's
// sized for a JWS whose claims are fixed in shape and count (a DPoP
// proof, a client assertion, a request object) — a caller whose
// accepted input can legitimately scale beyond that (an issuer
// response shaped by however many scopes/claims a deployment grants)
// should call ParseCompactMax with its own configured ceiling instead.
const DefaultMaxCompactBytes = 16 * 1024

// Sign produces a JWS compact serialization:
// BASE64URL(header) || "." || BASE64URL(payload) || "." || BASE64URL(signature).
//
// If header.JWK is set, it must match signer's public key — Sign refuses
// to produce a proof that asserts possession of a key other than the one
// actually used to sign. payload must be non-empty: ParseCompact rejects
// any empty segment (including an empty payload's ""), so Sign refuses
// to produce a token its own sibling function can't parse back — every
// caller in this module already marshals a real claims struct (at
// minimum "{}"), so this never triggers in practice. For the same reason
// it refuses a payload that isn't valid UTF-8 or carries an unpaired
// surrogate escape, which ParseCompact refuses (RFC 8725 §3.7): an
// application-supplied claim value is the one way such a payload can
// arise.
func Sign(signer crypto.Signer, header Header, payload []byte) (string, error) {
	if signer == nil {
		return "", fmt.Errorf("jose: signer is nil")
	}
	if len(payload) == 0 {
		return "", fmt.Errorf("jose: payload is empty")
	}
	if !strictjson.DecodesLosslessly(payload) {
		return "", fmt.Errorf("jose: payload is not valid UTF-8, or has an unpaired surrogate escape")
	}
	if !header.Algorithm.IsValid() {
		return "", fmt.Errorf("jose: invalid algorithm %v", header.Algorithm)
	}
	if header.JWK != nil {
		eq, ok := signer.Public().(interface{ Equal(crypto.PublicKey) bool })
		if !ok || !eq.Equal(header.JWK.PublicKey()) {
			return "", fmt.Errorf("jose: header jwk does not match signer's public key")
		}
	}

	headerJSON, err := marshalHeader(header)
	if err != nil {
		return "", err
	}
	signingInput := base64.RawURLEncoding.EncodeToString(headerJSON) + "." +
		base64.RawURLEncoding.EncodeToString(payload)

	var sig []byte
	switch header.Algorithm {
	case fapi.ES256, fapi.ES384, fapi.ES512:
		p, _ := ecdsaParamsFor(header.Algorithm)
		sig, err = signECDSA(signer, p, p.digest([]byte(signingInput)))
	case fapi.PS256:
		hash := sha256.Sum256([]byte(signingInput))
		sig, err = signRSAPSS(signer, hash[:])
	case fapi.EdDSA, fapi.Ed25519:
		// No pre-hashing: RFC 8037 §3.1 requires pure EdDSA over the
		// signing input itself, unlike ES256/PS256's digest-then-sign.
		// Ed25519 (RFC 9864) is the same algorithm under its
		// fully-specified name.
		sig, err = signEdDSA(signer, []byte(signingInput))
	case fapi.MLDSA65, fapi.MLDSA87:
		// Pure ML-DSA over the signing input, like EdDSA (RFC 9964 §5).
		p, _ := mldsaParams(header.Algorithm)
		sig, err = signMLDSA(signer, p, []byte(signingInput))
	default:
		return "", fmt.Errorf("jose: unsupported algorithm %v", header.Algorithm)
	}
	if err != nil {
		return "", err
	}
	return signingInput + "." + base64.RawURLEncoding.EncodeToString(sig), nil
}

// Compact is a parsed, but not yet signature-verified, JWS compact
// serialization. Header and Payload must not be trusted until Verify
// returns nil.
type Compact struct {
	Header  Header
	Payload []byte

	// headerJWK is the header's "jwk" member as it appeared, which
	// ParseCompactDeferringJWK leaves for ParseHeaderJWK to parse; nil
	// once parsed, when the header has none, and from ParseCompact.
	headerJWK    json.RawMessage
	signingInput []byte
	signature    []byte
}

// ParseCompact splits and decodes a compact JWS without verifying its
// signature, rejecting one longer than DefaultMaxCompactBytes. A "jwk"
// in its header is parsed, as a key for the header's alg, into
// Header.JWK.
func ParseCompact(s string) (Compact, error) {
	return ParseCompactMax(s, DefaultMaxCompactBytes)
}

// ParseCompactMax is ParseCompact with an explicit size ceiling, in
// bytes, instead of DefaultMaxCompactBytes.
func ParseCompactMax(s string, maxBytes int) (Compact, error) {
	return parseCompact(s, maxBytes, false)
}

// ParseCompactDeferringJWK is ParseCompact for a caller that verifies
// with the key in the header's "jwk" and accepts only some algorithms,
// a DPoP proof's verifier: it leaves that member unparsed, so the
// caller can refuse the header's alg before any work is done on a key
// it would never use. Header.JWK stays nil, whether or not the header
// has a "jwk", until ParseHeaderJWK parses it; HasHeaderJWK reports
// whether it has one.
func ParseCompactDeferringJWK(s string) (Compact, error) {
	return parseCompact(s, DefaultMaxCompactBytes, true)
}

// HasHeaderJWK reports whether c's header has a "jwk" member, parsed
// into Header.JWK or not yet.
func (c Compact) HasHeaderJWK() bool {
	return c.Header.JWK != nil || len(c.headerJWK) > 0
}

// ParseHeaderJWK parses the header's "jwk", which
// ParseCompactDeferringJWK left unparsed, into Header.JWK as a key for
// the header's alg: call it once that alg is one the caller accepts.
// It refuses a key ParseCompact would have refused, with the error
// ParseCompact would have returned, and does nothing when the header
// has no "jwk" or Header.JWK already holds it.
func (c *Compact) ParseHeaderJWK() error {
	if len(c.headerJWK) == 0 {
		return nil
	}
	jwk, err := parseHeaderJWK(c.headerJWK, c.Header.Algorithm)
	if err != nil {
		return err
	}
	c.Header.JWK, c.headerJWK = jwk, nil
	return nil
}

// parseCompact is ParseCompactMax, leaving the header's "jwk" unparsed
// when deferJWK is set.
func parseCompact(s string, maxBytes int, deferJWK bool) (Compact, error) {
	if len(s) > maxBytes {
		return Compact{}, fmt.Errorf("%w: %d bytes exceeds the %d byte limit", ErrTooLarge, len(s), maxBytes)
	}
	parts := strings.Split(s, ".")
	if len(parts) != 3 {
		return Compact{}, ErrMalformed
	}
	headerB64, payloadB64, sigB64 := parts[0], parts[1], parts[2]
	if headerB64 == "" || payloadB64 == "" || sigB64 == "" {
		return Compact{}, ErrMalformed
	}

	headerJSON, err := strictb64.URL(headerB64)
	if err != nil {
		return Compact{}, fmt.Errorf("%w: header: %v", ErrMalformed, err)
	}
	var header Header
	var headerJWK json.RawMessage
	if deferJWK {
		header, headerJWK, err = parseHeaderDeferringJWK(headerJSON)
	} else {
		header, err = parseHeader(headerJSON)
	}
	if err != nil {
		return Compact{}, err
	}
	payload, err := strictb64.URL(payloadB64)
	if err != nil {
		return Compact{}, fmt.Errorf("%w: payload: %v", ErrMalformed, err)
	}
	// RFC 7519 §7.2 and RFC 8725 §3.7: a JWT's claims set must be valid
	// UTF-8. encoding/json would read invalid UTF-8, and a lone
	// surrogate escape, as U+FFFD, so two different signed payloads
	// would decode to the same claims.
	if !strictjson.DecodesLosslessly(payload) {
		return Compact{}, fmt.Errorf("%w: payload: not valid UTF-8, or an unpaired surrogate escape", ErrMalformed)
	}
	sig, err := strictb64.URL(sigB64)
	if err != nil {
		return Compact{}, fmt.Errorf("%w: signature: %v", ErrMalformed, err)
	}

	return Compact{
		Header:       header,
		Payload:      payload,
		headerJWK:    headerJWK,
		signingInput: []byte(headerB64 + "." + payloadB64),
		signature:    sig,
	}, nil
}

// Verify checks c's signature against pub for exactly alg. It fails if
// the header's own algorithm does not match alg, so a caller must state
// which algorithm it expects rather than trusting whatever the header
// claims — this is what prevents algorithm-confusion attacks. That
// holds between EdDSA and Ed25519 too: a header naming one doesn't
// verify under the other, although the two verify the same way.
func (c Compact) Verify(pub crypto.PublicKey, alg fapi.SignatureAlgorithm) error {
	if c.Header.Algorithm != alg {
		return fmt.Errorf("%w: header has %s, expected %s", ErrAlgorithmMismatch, c.Header.Algorithm, alg)
	}
	switch alg {
	case fapi.ES256, fapi.ES384, fapi.ES512:
		p, _ := ecdsaParamsFor(alg)
		return verifyECDSA(pub, p, p.digest(c.signingInput), c.signature)
	case fapi.PS256:
		hash := sha256.Sum256(c.signingInput)
		return verifyRSAPSS(pub, hash[:], c.signature)
	case fapi.EdDSA, fapi.Ed25519:
		return verifyEdDSA(pub, c.signingInput, c.signature)
	case fapi.MLDSA65, fapi.MLDSA87:
		p, _ := mldsaParams(alg)
		return verifyMLDSA(pub, p, c.signingInput, c.signature)
	default:
		return fmt.Errorf("jose: unsupported algorithm %v", alg)
	}
}
