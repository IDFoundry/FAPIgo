package server

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"strings"
	"time"

	fapi "go.idfoundry.dev/fapigo"
	"go.idfoundry.dev/fapigo/internal/depcheck"
	"go.idfoundry.dev/fapigo/internal/token"
	"go.idfoundry.dev/fapigo/keys"
	"go.idfoundry.dev/fapigo/storage"
)

// AccessTokenParams is the input to AccessTokenIssuer.IssueAccessToken.
type AccessTokenParams struct {
	ClientID fapi.ClientID

	// Subject is the token's "sub": the sub the client was given for the
	// end user, which for a client with pairwise subjects (OpenID
	// Connect Core §8) is the pairwise one, never the end user's internal
	// subject. A token may safely carry it wherever the client can read
	// it.
	Subject string

	// InternalSubject is the end user's internal subject when it differs
	// from Subject (a pairwise client), and "" otherwise. Only an issuer
	// that keeps its tokens server-side may record it, as
	// OpaqueAccessTokens does so a resource server gets the internal
	// subject without a lookup; a self-contained format must never
	// embed it, since the client can read its own access token.
	InternalSubject string

	Scope      []string
	Thumbprint string

	// SenderConstrain says which mechanism Thumbprint represents — a
	// DPoP proof key thumbprint (SenderConstrainDPoP, the zero value)
	// or an mTLS client certificate thumbprint (SenderConstrainMTLS).
	// Always the issuing client's own storage.RegisteredClient.SenderConstrain(),
	// or SenderConstrainDPoP for a token issued without an authenticated
	// client (see AccessTokenIssuer).
	SenderConstrain storage.SenderConstrain

	// Claims are the token's other claims, which an issuer must carry
	// into the token (JWTAccessTokens signs them in, OpaqueAccessTokens
	// keeps them in the token's record). Among them is "grant_type" on
	// a client credentials token, which is how
	// resource.AuthorizationContext.SubjectKind tells the client's own
	// token from an end user's: an issuer dropping it has a resource
	// server read a client credentials token, whose subject is the
	// client_id, as a user's. Another is GrantIDClaim on a token whose
	// grant has an ID: an issuer dropping it leaves the token out of
	// RevokeGrant's reach.
	Claims map[string]json.RawMessage

	// Issuer is the token's "iss": JWTAccessTokens signs it into the
	// token, and OpaqueAccessTokens keeps it in the token's record,
	// where resource.OpaqueAccessTokens refuses a token another issuer
	// wrote. Required by OpaqueAccessTokens.
	Issuer string

	// Audience is the token's audience: the server's issuer identifier,
	// or, when the client named RFC 8707 resource indicators, the first
	// of them — so an issuer reading only Audience still restricts the
	// token to a resource the client asked for. Audiences, when set,
	// lists every resource the token is restricted to (Audience is its
	// first element); it's nil when the client named none. An issuer
	// supporting several audiences issues Audiences in place of
	// Audience: JWTAccessTokens as "aud" (a string for one, an array
	// for several), OpaqueAccessTokens in the token's record, where a
	// resource.OpaqueAccessTokens with an Audience checks it.
	Audience  string
	Audiences []string

	Now      time.Time
	Lifetime time.Duration
	Random   io.Reader
}

// GrantIDClaim is the access token claim carrying a grant's ID
// (GrantedAuthorization.GrantID, IssueAccessTokenRequest.GrantID,
// IssueRefreshTokenRequest.GrantID) as a JSON string: "grant_id", the
// name the FAPI working group's Grant Management draft uses for a
// grant's ID. This server sets it on every access token it issues for
// a grant with an ID, and RevokeGrant ends those tokens by it: a
// resource.Verifier reading the same revocation store refuses a token
// whose grant ID was revoked, and reports the ID as
// resource.AuthorizationContext.GrantID. Set it yourself only on an
// access token you issue through Dependencies.AccessTokens directly
// (see AccessTokenIssuer), for RevokeGrant to end that token too.
const GrantIDClaim = "grant_id"

// AccessTokenIssuer lets this server mint an access token. Required,
// like every Dependencies field — JWTAccessTokens is the default,
// exported, ship-in-the-box implementation; pass it, or
// OpaqueAccessTokens, or your own.
//
// It is this server's to call: an embedder issuing an access token for
// a grant it serves itself, to a client AuthenticateAttestedClient
// authenticated, calls Server.IssueAccessToken, which checks the grant,
// sets the claims that make the token revocable (a grant's ID) and its
// issuer, audience, lifetime and binding, and keeps it within
// Limits.MaxAccessTokenClaimsBytes and MaxAccessTokenBytes, rather than
// calling the issuer directly.
//
// The one exception is a grant served without client authentication,
// such as OpenID4VCI's pre-authorized code redeemed anonymously, whose
// DPoP proof VerifyTokenRequestDPoP checks: IssueAccessToken issues
// only to an authenticated client, so the embedder calls the issuer
// itself, and what IssueAccessToken would check, set and audit is the
// embedder's. Pass a ClientID no registered client has (RFC 9068 §2.2
// requires one, and JWTAccessTokens refuses ""), the proof's Thumbprint
// with SenderConstrainDPoP, this server's Issuer, an Audience its
// resource servers accept, and Limits.AccessTokenLifetime. Claims may
// carry granted authorization_details, GrantIDClaim (so RevokeGrant
// ends the token) and claims of the embedder's own, but none of those
// this server sets from a grant it recorded: grant_type (a
// resource.Verifier refuses any value but client_credentials, which
// marks the client's own token), code_grant_id, pairwise_sector,
// client_sub, RequestedUserinfoClaimsKey or
// RequestedUserinfoClaimValuesKey. Nothing checks such a token against
// Limits.MaxAccessTokenClaimsBytes or MaxAccessTokenBytes, or audits
// it, and IssueRefreshToken issues no refresh token for its grant.
type AccessTokenIssuer interface {
	// IssueAccessToken returns the raw token plus a revocation-lookup
	// key (a JWT's jti claim for JWTAccessTokens, an opaque token's
	// own hash for OpaqueAccessTokens) — passed to
	// Dependencies.Revocation exactly as returned; its shape is an
	// implementation detail specific to each AccessTokenIssuer.
	IssueAccessToken(ctx context.Context, p AccessTokenParams) (accessToken string, key string, err error)
}

// JWTAccessTokens issues self-contained JWT access tokens (RFC 9068)
// — the format this server has always used, still the default. Owns
// its own signing key and algorithm, independent of Dependencies.Keys
// (still used for ID token/JARM signing).
type JWTAccessTokens struct {
	Keys      keys.KeyManager
	Algorithm fapi.SignatureAlgorithm
}

// NewJWTAccessTokens validates keys/algorithm and returns a
// JWTAccessTokens. Not required — a caller confident its values are
// already correct may use the JWTAccessTokens{...} literal directly —
// but mirrors storage.NewRegisteredClient/ephemeral.NewKeyManager's
// validate-at-construction pattern for callers who want it, since New
// itself only nil-checks Dependencies.AccessTokens (an interface
// value), the same shallow check every other Dependencies field gets.
func NewJWTAccessTokens(keys keys.KeyManager, algorithm fapi.SignatureAlgorithm) (JWTAccessTokens, error) {
	if keys == nil {
		return JWTAccessTokens{}, fmt.Errorf("server: JWTAccessTokens: keys is required")
	}
	if !algorithm.IsValid() {
		return JWTAccessTokens{}, fmt.Errorf("server: JWTAccessTokens: algorithm is invalid")
	}
	return JWTAccessTokens{Keys: keys, Algorithm: algorithm}, nil
}

// checkBuiltInAccessTokens refuses a JWTAccessTokens or
// OpaqueAccessTokens, by value or pointer, built without what it
// issues with: a JWTAccessTokens without Keys, or with a nil key
// manager behind the interface, or without a valid Algorithm; an
// OpaqueAccessTokens without a Store, or with a nil store behind the
// interface. Such an issuer passed New and failed at its first token
// request, under either assurance level: the production checks read
// its keys or store only to check their assurance, and skipped a
// missing one.
func checkBuiltInAccessTokens(issuer AccessTokenIssuer) error {
	switch t := issuer.(type) {
	case JWTAccessTokens:
		return t.check()
	case *JWTAccessTokens:
		if t != nil {
			return t.check()
		}
	case OpaqueAccessTokens:
		return t.check()
	case *OpaqueAccessTokens:
		if t != nil {
			return t.check()
		}
	}
	return nil
}

func (j JWTAccessTokens) check() error {
	if j.Keys == nil {
		return errors.New("server: dependencies: access_tokens: JWTAccessTokens.Keys is required, the key manager access tokens are signed with")
	}
	if found, ok := depcheck.FindTypedNil(j, map[string]string{"Keys": "Keys"}); ok {
		return fmt.Errorf("server: dependencies: access_tokens: JWTAccessTokens.%s is a nil %s", found.Name, found.Type)
	}
	if !j.Algorithm.IsValid() {
		return errors.New("server: dependencies: access_tokens: JWTAccessTokens.Algorithm is invalid")
	}
	return nil
}

func (o OpaqueAccessTokens) check() error {
	if o.Store == nil {
		return errors.New("server: dependencies: access_tokens: OpaqueAccessTokens.Store is required, the store opaque access tokens are kept in")
	}
	if found, ok := depcheck.FindTypedNil(o, map[string]string{"Store": "Store"}); ok {
		return fmt.Errorf("server: dependencies: access_tokens: OpaqueAccessTokens.%s is a nil %s", found.Name, found.Type)
	}
	return nil
}

// IssueAccessToken implements AccessTokenIssuer.
func (j JWTAccessTokens) IssueAccessToken(ctx context.Context, p AccessTokenParams) (string, string, error) {
	signer, kid, err := newSignerFromKeys(ctx, j.Keys, keys.AccessTokenSigning, j.Algorithm)
	if err != nil {
		return "", "", err
	}
	return token.IssueAccessToken(token.AccessTokenParams{
		Signer: signer, Algorithm: j.Algorithm, KeyID: kid,
		Issuer: p.Issuer, Subject: p.Subject, Audience: p.Audience, Audiences: p.Audiences,
		ClientID:     p.ClientID.String(),
		Scope:        strings.Join(p.Scope, " "),
		Confirmation: confirmationFor(p.SenderConstrain, p.Thumbprint),
		Now:          p.Now, Lifetime: p.Lifetime,
		Random:     p.Random,
		Parameters: p.Claims,
	})
}

// confirmationFor builds the "cnf" claim for thumbprint under
// senderConstrain — the one place a bare thumbprint string is turned
// into the correctly-shaped RFC 7800 confirmation (JKT vs X5TS256);
// see internal/token.Confirmation's own doc comment for why exactly
// one is ever set.
func confirmationFor(senderConstrain storage.SenderConstrain, thumbprint string) *token.Confirmation {
	if senderConstrain == storage.SenderConstrainMTLS {
		return &token.Confirmation{X5TS256: thumbprint}
	}
	return &token.Confirmation{JKT: thumbprint}
}

// OpaqueAccessTokens issues opaque, storage-backed access tokens: a
// random value with nothing embedded in it, backed by Store for later
// lookup — the same shape refresh tokens already use (see
// issueRefreshToken), just for access tokens too. Each record keeps
// the issuer and audiences the token was issued with in its Claims, so
// a resource server (resource.OpaqueAccessTokens) can refuse one
// another issuer or resource's token: a store that persists Claims
// persists them too.
type OpaqueAccessTokens struct {
	Store storage.AccessTokenStore
}

// NewOpaqueAccessTokens validates store is non-nil and returns an
// OpaqueAccessTokens — same validate-at-construction rationale as
// NewJWTAccessTokens.
func NewOpaqueAccessTokens(store storage.AccessTokenStore) (OpaqueAccessTokens, error) {
	if store == nil {
		return OpaqueAccessTokens{}, fmt.Errorf("server: OpaqueAccessTokens: store is required")
	}
	return OpaqueAccessTokens{Store: store}, nil
}

// IssueAccessToken implements AccessTokenIssuer.
func (o OpaqueAccessTokens) IssueAccessToken(ctx context.Context, p AccessTokenParams) (string, string, error) {
	if p.Issuer == "" {
		// resource.OpaqueAccessTokens refuses a record without one.
		return "", "", errors.New("server: OpaqueAccessTokens: issuer is required")
	}
	raw, err := generateOpaqueAccessToken(p.Random)
	if err != nil {
		return "", "", err
	}
	hash := sha256.Sum256([]byte(raw))
	subject := p.Subject
	claims := maps.Clone(p.Claims)
	if claims == nil {
		claims = map[string]json.RawMessage{}
	}
	if p.InternalSubject != "" {
		// The record keeps the end user's internal subject, which only
		// this server and its resource servers read, and the pairwise
		// sub the client was given beside it.
		subject = p.InternalSubject
		claims[token.ClientSubjectClaim], _ = json.Marshal(p.Subject) // a string always marshals
	}
	// The record keeps the token's issuer, so a resource server can
	// refuse a token another issuer wrote to a shared store.
	claims[token.IssuerRecordClaim], _ = json.Marshal(p.Issuer) // a string always marshals
	// The record keeps the token's audiences, so a resource server can
	// refuse a token restricted to another resource (RFC 8707).
	audiences := p.Audiences
	if len(audiences) == 0 && p.Audience != "" {
		audiences = []string{p.Audience}
	}
	if len(audiences) > 0 {
		claims[token.AudienceRecordClaim], _ = json.Marshal(audiences) // a []string always marshals
	}
	if err := o.Store.CreateAccessToken(ctx, storage.NewAccessToken{
		TokenHash:       hash,
		ClientID:        p.ClientID,
		Subject:         subject,
		Scope:           p.Scope,
		Thumbprint:      p.Thumbprint,
		SenderConstrain: p.SenderConstrain,
		Claims:          claims,
		ExpiresAt:       p.Now.Add(p.Lifetime),
	}); err != nil {
		return "", "", err
	}
	return raw, hex.EncodeToString(hash[:]), nil
}

// issueAccessToken issues p through Dependencies.AccessTokens, within
// Limits.MaxAccessTokenClaimsBytes and Limits.MaxAccessTokenBytes: one
// over either fails as server_error, so this server never issues a
// token its own resource servers refuse. It returns the token and its
// revocation-lookup key.
func (s *Server) issueAccessToken(ctx context.Context, p AccessTokenParams) (string, string, *Error) {
	if size := claimsSize(p.Claims); size > s.cfg.Limits.MaxAccessTokenClaimsBytes {
		return "", "", newError(ErrorServerError, 500, "access token claims exceed limits.max_access_token_claims_bytes", fmt.Errorf("%d bytes, limit %d", size, s.cfg.Limits.MaxAccessTokenClaimsBytes))
	}
	accessToken, key, err := s.deps.AccessTokens.IssueAccessToken(ctx, p)
	if err != nil {
		return "", "", newError(ErrorServerError, 500, "failed to issue access token", err)
	}
	if size, limit := len(accessToken), s.cfg.Limits.MaxAccessTokenBytes(); size > limit {
		return "", "", newError(ErrorServerError, 500, "the issued access token is larger than limits.max_access_token_claims_bytes allows", fmt.Errorf("%d bytes, limit %d", size, limit))
	}
	return accessToken, key, nil
}
