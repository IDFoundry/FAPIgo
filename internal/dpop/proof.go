package dpop

import (
	"fmt"

	"go.idfoundry.dev/fapigo/internal/numericdate"
	"go.idfoundry.dev/fapigo/internal/strictjson"
)

// jwtType is the required JWS "typ" header value for a DPoP proof
// (RFC 9449 §4.2).
const jwtType = "dpop+jwt"

// claims is the DPoP proof payload (RFC 9449 §4.2). Unrecognized fields
// are tolerated, not rejected: a DPoP proof is a JWT, and general JWT
// claim extensibility (RFC 7519 §4) permits a sender to include
// additional claims (registered or private) that this verifier has no
// opinion on. Verify relies on Iat for freshness; nbf and exp, which RFC
// 9449 doesn't define but RFC 7519 §4.1.4-§4.1.5 holds every JWT to, are
// checked when present.
type claims struct {
	JTI   string            `json:"jti"`
	HTM   string            `json:"htm"`
	HTU   string            `json:"htu"`
	IAT   numericdate.Value `json:"iat"`
	NBF   numericdate.Value `json:"nbf,omitempty"`
	EXP   numericdate.Value `json:"exp,omitempty"`
	ATH   string            `json:"ath,omitempty"`
	Nonce string            `json:"nonce,omitempty"`
}

func parseClaims(payload []byte) (claims, error) {
	var c claims
	// UnmarshalNoConflicts: RFC 7519 §4 requires unique claim names, and
	// encoding/json keeps the last copy of a repeated one, where another
	// reader of the same proof may keep the first. A repeat with
	// identical copies reads the same either way, so only differing
	// copies (and case variants) are refused.
	if err := strictjson.UnmarshalNoConflicts(payload, &c); err != nil {
		return claims{}, fmt.Errorf("%w: %v", ErrMalformedClaims, err)
	}
	if c.JTI == "" || c.HTM == "" || c.HTU == "" {
		return claims{}, ErrMalformedClaims
	}
	// iat is required too (RFC 9449 §4.2). Absent, it would read as the
	// Unix epoch, and the proof be refused only by its age: as expired
	// under any MaxProofAge short of 56 years, but accepted under a
	// longer one. A zero or null iat is refused with it: neither can be
	// told apart from an absent one here, and no proof dates from 1970.
	if c.IAT == 0 {
		return claims{}, fmt.Errorf("%w: iat is absent or zero", ErrMalformedClaims)
	}
	return c, nil
}
