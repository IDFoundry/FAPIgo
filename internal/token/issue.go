package token

import (
	"crypto"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"time"

	fapi "go.idfoundry.dev/fapigo"
	"go.idfoundry.dev/fapigo/internal/claimnames"
	"go.idfoundry.dev/fapigo/internal/jose"
	"go.idfoundry.dev/fapigo/internal/strictjson"
)

// jtiSize is the byte length of the random value used to build an
// access token's "jti" claim — 128 bits.
const jtiSize = 16

// AccessTokenParams describes one access token to issue.
type AccessTokenParams struct {
	Signer    crypto.Signer
	Algorithm fapi.SignatureAlgorithm
	KeyID     string

	Issuer   string
	Subject  string
	Audience string
	// Audiences, when set, is the token's "aud" instead of Audience: a
	// JSON string for one, an array for several (RFC 7519 §4.1.3) — the
	// resources an RFC 8707 resource indicator restricted it to.
	Audiences []string
	ClientID  string
	Scope     string // "" to omit

	// Confirmation binds the token to a DPoP key or an mTLS client
	// certificate by thumbprint (exactly one of Confirmation.JKT/X5TS256
	// set, never both). Leave nil to issue a bearer (non-sender-constrained)
	// token — whether that's acceptable is a policy decision made above
	// this package.
	Confirmation *Confirmation

	Now      time.Time
	Lifetime time.Duration

	// Random is the source of randomness for the token's "jti". If nil,
	// crypto/rand.Reader is used.
	Random io.Reader

	// Parameters are additional top-level claims to embed — most
	// notably a granted authorization_details (RFC 9396) — each already
	// encoded as JSON. Parameters must not use a claim name
	// internal/claimnames reserves against the embedder for this kind of
	// token.
	Parameters map[string]json.RawMessage
}

// validateAccessTokenParams checks p's required fields and invariants,
// split out of IssueAccessToken purely to keep that function's own
// cognitive complexity manageable — this is every check IssueAccessToken
// must pass before it does any actual work.
func validateAccessTokenParams(p AccessTokenParams) error {
	if p.Signer == nil {
		return fmt.Errorf("token: signer is nil")
	}
	if !p.Algorithm.IsValid() {
		return fmt.Errorf("token: invalid algorithm %v", p.Algorithm)
	}
	if p.Issuer == "" {
		return fmt.Errorf("token: issuer is empty")
	}
	if p.Subject == "" {
		return fmt.Errorf("token: subject is empty")
	}
	if err := validateAccessTokenAudiences(p); err != nil {
		return err
	}
	if p.ClientID == "" {
		return fmt.Errorf("token: client ID is empty")
	}
	if p.Now.IsZero() {
		return fmt.Errorf("token: now is zero")
	}
	if p.Lifetime <= 0 {
		return fmt.Errorf("token: lifetime must be positive")
	}
	if err := checkReservedParameters(claimnames.AccessToken, p.Parameters); err != nil {
		return err
	}
	if p.Confirmation != nil && (p.Confirmation.JKT == "") == (p.Confirmation.X5TS256 == "") {
		return fmt.Errorf("token: confirmation must set exactly one of jkt or x5t#S256")
	}
	return nil
}

// validateAccessTokenAudiences checks p names an audience, in Audience
// or Audiences, and that none of Audiences is empty.
func validateAccessTokenAudiences(p AccessTokenParams) error {
	if p.Audience == "" && len(p.Audiences) == 0 {
		return fmt.Errorf("token: audience is empty")
	}
	for _, a := range p.Audiences {
		if a == "" {
			return fmt.Errorf("token: an audience is empty")
		}
	}
	return nil
}

// IssueAccessToken builds and signs a JWT access token for p, returning
// the compact JWT and the "jti" claim embedded in it — callers that
// need to later revoke this specific token (e.g. on detected
// authorization-code reuse, RFC 6749 §4.1.2) need the jti; previously
// generated internally and discarded.
func IssueAccessToken(p AccessTokenParams) (token string, jti string, err error) {
	if err := validateAccessTokenParams(p); err != nil {
		return "", "", err
	}

	jti, err = randomJTI(p.Random)
	if err != nil {
		return "", "", fmt.Errorf("token: generate jti: %w", err)
	}

	claims := make(map[string]json.RawMessage, len(p.Parameters)+8)
	for k, v := range p.Parameters {
		claims[k] = v
	}
	standard := map[string]any{
		"iss":       p.Issuer,
		"sub":       p.Subject,
		"aud":       accessTokenAudience(p),
		"client_id": p.ClientID,
		"exp":       p.Now.Add(p.Lifetime).Unix(),
		"iat":       p.Now.Unix(),
		"jti":       jti,
	}
	if p.Scope != "" {
		standard["scope"] = p.Scope
	}
	if p.Confirmation != nil {
		standard["cnf"] = rawConfirmation{JKT: p.Confirmation.JKT, X5TS256: p.Confirmation.X5TS256}
	}
	for k, v := range standard {
		encoded, err := json.Marshal(v)
		if err != nil {
			return "", "", fmt.Errorf("token: marshal %q: %w", k, err)
		}
		claims[k] = encoded
	}

	payload, err := strictjson.MarshalUnescaped(claims)
	if err != nil {
		return "", "", fmt.Errorf("token: marshal claims: %w", err)
	}

	header := jose.Header{Algorithm: p.Algorithm, Type: atJWTType, KeyID: p.KeyID}
	tok, err := jose.Sign(p.Signer, header, payload)
	if err != nil {
		return "", "", fmt.Errorf("token: %w", err)
	}
	return tok, jti, nil
}

// checkReservedParameters refuses parameters that use a name
// claimnames reserves in a JWT of kind against the embedder — the
// claims IssueIDToken/IssueAccessToken set themselves, and the ones
// that would change how a recipient processes the token. It refuses,
// too, parameters ParseIDToken and ParseAccessToken would refuse once
// signed into the claims set (strictjson.CheckConflictingObject): a
// value repeating a member with differing copies, or as a case
// variant, at any depth, and two names that differ only in case.
// Readers keeping the first copy and the last would take different
// claims from such a token.
func checkReservedParameters(kind claimnames.Kind, parameters map[string]json.RawMessage) error {
	for name := range parameters {
		if claimnames.Reserved(kind, claimnames.Embedder, name) {
			return fmt.Errorf("token: parameters must not set reserved claim %q", name)
		}
	}
	if name, err := strictjson.CheckConflictingObject(parameters); err != nil {
		return fmt.Errorf("token: parameter %q would not parse: %w", name, err)
	}
	return nil
}

// IDTokenParams describes one ID token to issue.
type IDTokenParams struct {
	Signer    crypto.Signer
	Algorithm fapi.SignatureAlgorithm
	KeyID     string

	Issuer   string
	Subject  string
	Audience string

	Nonce    string    // "" to omit
	AuthTime time.Time // zero to omit
	ACR      string    // "" to omit
	AMR      []string  // nil to omit

	// AccessToken, when non-empty, is hashed into this ID token's own
	// at_hash claim (OIDC Core §3.1.3.6) — the access token issued
	// alongside this ID token in the same response. Leave empty only
	// for an ID token issued with no access token in the same response
	// (e.g. a refresh that returns no new access token); see
	// IDTokenValidatePolicy.AccessToken's own doc comment for why a
	// client normally always has one to check against. An ML-DSA ID
	// token carries no at_hash whatever this holds: OIDC Core defines
	// none for ML-DSA, and §3.1.3.6 makes at_hash OPTIONAL in the
	// token endpoint's ID token (see hasATHash).
	AccessToken string // "" to omit

	Now      time.Time
	Lifetime time.Duration

	// Parameters are additional top-level claims to embed, each already
	// encoded as JSON. Parameters must not use a claim name
	// internal/claimnames reserves against the embedder for this kind of
	// token.
	Parameters map[string]json.RawMessage
}

// validateIDTokenParams checks p's required fields and invariants,
// split out of IssueIDToken for the same reason
// validateAccessTokenParams is split out of IssueAccessToken.
func validateIDTokenParams(p IDTokenParams) error {
	if p.Signer == nil {
		return fmt.Errorf("token: signer is nil")
	}
	if !p.Algorithm.IsValid() {
		return fmt.Errorf("token: invalid algorithm %v", p.Algorithm)
	}
	if p.Issuer == "" {
		return fmt.Errorf("token: issuer is empty")
	}
	if p.Subject == "" {
		return fmt.Errorf("token: subject is empty")
	}
	if p.Audience == "" {
		return fmt.Errorf("token: audience is empty")
	}
	if p.Now.IsZero() {
		return fmt.Errorf("token: now is zero")
	}
	if p.Lifetime <= 0 {
		return fmt.Errorf("token: lifetime must be positive")
	}
	if err := checkReservedParameters(claimnames.IDToken, p.Parameters); err != nil {
		return err
	}
	return nil
}

// IssueIDToken builds and signs an ID token for p.
func IssueIDToken(p IDTokenParams) (string, error) {
	if err := validateIDTokenParams(p); err != nil {
		return "", err
	}

	claims := make(map[string]json.RawMessage, len(p.Parameters)+8)
	for k, v := range p.Parameters {
		claims[k] = v
	}
	standard := map[string]any{
		"iss": p.Issuer,
		"sub": p.Subject,
		"aud": p.Audience,
		"exp": p.Now.Add(p.Lifetime).Unix(),
		"iat": p.Now.Unix(),
	}
	if p.Nonce != "" {
		standard["nonce"] = p.Nonce
	}
	if !p.AuthTime.IsZero() {
		standard["auth_time"] = p.AuthTime.Unix()
	}
	if p.ACR != "" {
		standard["acr"] = p.ACR
	}
	if len(p.AMR) > 0 {
		standard["amr"] = p.AMR
	}
	if p.AccessToken != "" && hasATHash(p.Algorithm) {
		atHash, err := computeATHash(p.AccessToken, p.Algorithm)
		if err != nil {
			return "", fmt.Errorf("token: %w", err)
		}
		standard["at_hash"] = atHash
	}
	for k, v := range standard {
		encoded, err := json.Marshal(v)
		if err != nil {
			return "", fmt.Errorf("token: marshal %q: %w", k, err)
		}
		claims[k] = encoded
	}

	payload, err := strictjson.MarshalUnescaped(claims)
	if err != nil {
		return "", fmt.Errorf("token: marshal claims: %w", err)
	}

	header := jose.Header{Algorithm: p.Algorithm, KeyID: p.KeyID}
	tok, err := jose.Sign(p.Signer, header, payload)
	if err != nil {
		return "", fmt.Errorf("token: %w", err)
	}
	return tok, nil
}

func randomJTI(r io.Reader) (string, error) {
	if r == nil {
		r = rand.Reader
	}
	buf := make([]byte, jtiSize)
	if _, err := io.ReadFull(r, buf); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(buf), nil
}

// GrantTypeClaim is the access token claim the server sets to
// ClientCredentialsGrantType on a token issued by the client credentials
// grant, whose "sub" is the client's own client_id rather than an end
// user's (RFC 9068 §5): a resource server reads it to tell the two
// apart. Tokens from every other grant don't carry it.
const GrantTypeClaim = "grant_type"

// ClientCredentialsGrantType is GrantTypeClaim's one value.
const ClientCredentialsGrantType = "client_credentials"

// PairwiseSectorClaim is the access token claim the server sets on a
// token whose "sub" is a pairwise subject (OpenID Connect Core §8): the
// sector the subject was derived for, which a resource server needs to
// look the subject up (pairwise.Lookup). Tokens with a public subject
// don't carry it.
const PairwiseSectorClaim = "pairwise_sector"

// ClientSubjectClaim is the claim a server-side access token record
// (OpaqueAccessTokens) keeps the client's pairwise "sub" under, while
// the record's own subject is the end user's internal one. It never
// appears in a self-contained token, whose "sub" is the pairwise one.
const ClientSubjectClaim = "client_sub"

// AudienceRecordClaim is the claim a server-side access token record
// (OpaqueAccessTokens) keeps the token's audiences under, as a JSON
// array: the resources an RFC 8707 resource indicator restricted it to,
// or the issuer. A resource server reads it back as the token's
// audience, never as one of its claims.
const AudienceRecordClaim = "aud"

// IssuerRecordClaim is the claim a server-side access token record
// (OpaqueAccessTokens) keeps the issuer identifier of the server that
// issued it under, as a JSON string. A resource server refuses a record
// another issuer wrote, or one with none, and reads it back as the
// token's issuer, never as one of its claims.
const IssuerRecordClaim = "iss"

// accessTokenAudience is p's "aud" value: Audiences when set (a string
// for one, an array for several), and otherwise Audience.
func accessTokenAudience(p AccessTokenParams) any {
	switch len(p.Audiences) {
	case 0:
		return p.Audience
	case 1:
		return p.Audiences[0]
	default:
		return p.Audiences
	}
}
