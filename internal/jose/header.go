package jose

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"

	fapi "go.idfoundry.dev/fapigo"
	"go.idfoundry.dev/fapigo/internal/critical"
	"go.idfoundry.dev/fapigo/internal/strictjson"
)

// Header is a JWS protected header. Only the members this module's
// supported operations need are represented, but that does not make
// this a closed allow-list: RFC 7515 §4.2/§4.3 requires any Public or
// Private Header Parameter Name a recipient doesn't act on (e.g.
// "x5c", "cty") to be ignored, not rejected — the header is entirely
// signature-covered, so an unrecognized informational member can't
// weaken what Verify checks. The one member enforced beyond what's
// modeled here is "crit" (RFC 7515 §4.1.11): this parser processes no
// extension parameters, so a header carrying "crit" at all fails to
// parse (see internal/critical) — an issuer marking something critical
// that this package doesn't act on is exactly the case "crit" exists
// to catch.
type Header struct {
	Algorithm fapi.SignatureAlgorithm
	Type      string // "typ", optional
	KeyID     string // "kid", optional
	JWK       *JWK   // "jwk", optional — an embedded public key (used by DPoP)

	// X5C is the "x5c" member (RFC 7515 §4.1.6) exactly as it appeared,
	// or nil if absent. It is carried, never interpreted or validated
	// here: a JWT type whose verification uses a certificate chain
	// decodes and verifies it itself (clientattestation.Attestation's
	// CertificateChain), and every other type ignores it as before, so
	// a malformed x5c can't make an otherwise-valid JWT unparseable.
	X5C json.RawMessage
}

type rawHeader struct {
	Alg  string          `json:"alg"`
	Typ  string          `json:"typ,omitempty"`
	Kid  string          `json:"kid,omitempty"`
	Jwk  json.RawMessage `json:"jwk,omitempty"`
	X5C  json.RawMessage `json:"x5c,omitempty"`
	Crit json.RawMessage `json:"crit,omitempty"`
}

// understoodExtensionParams is every extension Header Parameter this
// package processes — the set a "crit" list (RFC 7515 §4.1.11) may
// name. There are none (no "b64", for one): every member Header models
// is registered, and a registered name is never a valid "crit" entry.
var understoodExtensionParams = map[string]bool{}

func marshalHeader(h Header) ([]byte, error) {
	if !h.Algorithm.IsValid() {
		return nil, fmt.Errorf("jose: invalid algorithm %v", h.Algorithm)
	}
	raw := rawHeader{Alg: h.Algorithm.String(), Typ: h.Type, Kid: h.KeyID, X5C: h.X5C}
	if h.JWK != nil {
		jwkJSON, err := h.JWK.MarshalJSON()
		if err != nil {
			return nil, fmt.Errorf("jose: marshal header jwk: %w", err)
		}
		raw.Jwk = jwkJSON
	}
	return json.Marshal(raw)
}

// parseHeader decodes data, a JWS protected header, parsing its "jwk",
// if any, as a key for its alg.
func parseHeader(data []byte) (Header, error) {
	h, rawJWK, err := parseHeaderDeferringJWK(data)
	if err != nil {
		return Header{}, err
	}
	if h.JWK, err = parseHeaderJWK(rawJWK, h.Algorithm); err != nil {
		return Header{}, err
	}
	return h, nil
}

// parseHeaderDeferringJWK is parseHeader without parsing the "jwk": it
// returns that member as it appeared, nil if absent, for parseHeaderJWK.
func parseHeaderDeferringJWK(data []byte) (Header, json.RawMessage, error) {
	raw, err := decodeRawHeader(data)
	if err != nil {
		return Header{}, nil, fmt.Errorf("jose: parse header: %w", err)
	}
	alg, err := fapi.ParseSignatureAlgorithm(raw.Alg)
	if err != nil {
		return Header{}, nil, fmt.Errorf("jose: parse header: %w", err)
	}
	return Header{Algorithm: alg, Type: raw.Typ, KeyID: raw.Kid, X5C: raw.X5C}, raw.Jwk, nil
}

// parseHeaderJWK parses rawJWK, a header's "jwk" member, as a key for
// alg, the header's alg: nil when rawJWK is empty, the header having no
// "jwk".
func parseHeaderJWK(rawJWK json.RawMessage, alg fapi.SignatureAlgorithm) (*JWK, error) {
	if len(rawJWK) == 0 {
		return nil, nil
	}
	jwk, err := ParseJWK(rawJWK, alg)
	if err != nil {
		return nil, fmt.Errorf("jose: parse header jwk: %w", err)
	}
	return &jwk, nil
}

// decodeRawHeader decodes data, a JWS protected header, refusing one
// that isn't valid UTF-8 or holds a lone surrogate escape (RFC 8725
// §3.7: encoding/json would read either as U+FFFD), repeats a member
// name at any depth (two that differ only in case count as one), or
// carries a member that only case-folds to one it models, and checking
// its "crit". RFC 7515 §4 requires Header Parameter names to be unique;
// encoding/json would keep the last copy of a repeated one, where
// another implementation may keep the first.
func decodeRawHeader(data []byte) (rawHeader, error) {
	var raw rawHeader
	if !strictjson.DecodesLosslessly(data) {
		return rawHeader{}, errors.New("not valid UTF-8, or an unpaired surrogate escape")
	}
	if err := strictjson.CheckDuplicateMembers(data); err != nil {
		return rawHeader{}, err
	}
	if err := strictjson.CheckFieldCase(data, &raw); err != nil {
		return rawHeader{}, err
	}
	if err := json.NewDecoder(bytes.NewReader(data)).Decode(&raw); err != nil {
		return rawHeader{}, err
	}
	if err := critical.Check(raw.Crit, understoodExtensionParams); err != nil {
		return rawHeader{}, err
	}
	return raw, nil
}
