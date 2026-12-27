package resource

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
	"time"

	fapi "go.idfoundry.dev/fapigo"
	"go.idfoundry.dev/fapigo/internal/depcheck"
	"go.idfoundry.dev/fapigo/internal/fieldpath"
	"go.idfoundry.dev/fapigo/internal/issuerurl"
	"go.idfoundry.dev/fapigo/internal/jose"
	"go.idfoundry.dev/fapigo/internal/resourceerr"
	"go.idfoundry.dev/fapigo/internal/token"
	"go.idfoundry.dev/fapigo/keys"
	"go.idfoundry.dev/fapigo/storage"
)

// accessTokenInvalidDescription is the error_description of an
// invalid_token for a token this server won't accept: a bad signature or
// claims, an opaque token it doesn't know, or an audience other than
// this server's.
const accessTokenInvalidDescription = "access token is invalid"

// ResolveAccessTokenRequest is the input to
// AccessTokenResolver.ResolveAccessToken.
type ResolveAccessTokenRequest struct {
	// Raw is the presented access token, exactly as received. A
	// ResolveAccessTokenRequest prints and logs it as [REDACTED], but
	// encoding/json doesn't, so never log the field.
	Raw string

	// Now is available for a format-specific issuance-time sanity
	// check (e.g. JWTAccessTokens' defense against a forged/over-long
	// exp claim) — NOT for checking ordinary expiry, which Verify()
	// does uniformly for every implementation. See AccessTokenResolver's
	// own doc comment.
	Now time.Time

	// MaxClockSkew is the Verifier's Limits.MaxClockSkew: how far the
	// issuer's clock may run ahead of Now, for the same sanity checks
	// (a JWT's iat and nbf may be up to this far in the future).
	MaxClockSkew time.Duration

	// MinRSAModulusBits is the Verifier's Limits.MinRSAModulusBits, the
	// shortest RSA key the authorization server may have signed the
	// token with (2048 when zero). JWTAccessTokens passes over a shorter
	// key before checking any signature with it; a resolver of your own
	// that verifies signatures should do the same.
	MinRSAModulusBits int
}

// ResolvedAccessToken is what a successful ResolveAccessToken returns.
type ResolvedAccessToken struct {
	Subject   string
	ClientID  fapi.ClientID
	Scopes    []string
	Claims    map[string]json.RawMessage
	ExpiresAt time.Time

	// Thumbprint is this token's own claimed/stored sender-constraint
	// thumbprint (e.g. a JWT's signature-verified cnf.jkt/cnf.x5t#S256
	// claim, or an opaque token's stored thumbprint) — Verify() compares
	// it against the caller's already-verified DPoP proof or presented
	// TLS client certificate (per SenderConstrain, below); this method
	// does not.
	Thumbprint string

	// SenderConstrain says which mechanism Thumbprint represents — a
	// DPoP proof key thumbprint (SenderConstrainDPoP, the zero value)
	// or an mTLS client certificate thumbprint (SenderConstrainMTLS) —
	// so Verify() knows whether to compare it against a DPoP proof or a
	// peer certificate.
	SenderConstrain storage.SenderConstrain

	// Key is this token's revocation-lookup identifier — a JWT's jti
	// claim for JWTAccessTokens, an opaque token's own hash for
	// OpaqueAccessTokens — asked about, namespaced by Issuer, with
	// Dependencies.Revocation.IsRevoked (see RevocationChecker); its
	// shape is an implementation detail specific to each
	// AccessTokenResolver. Required: Verify answers a
	// resolved token with no Key as 500 server_error, since revocation
	// couldn't apply to it.
	Key string

	// Issuer, Audience and IssuedAt are the token's "iss", "aud" and
	// "iat" — for a JWT access token, already checked (iss/aud) or
	// required-present (iat) by internal/token.AccessToken.Validate;
	// exposed for a caller's own telemetry or audit logging, not for
	// re-validation. OpaqueAccessTokens has no wire-level claims to
	// report these from: its Issuer and Audience are the ones a FAPIgo
	// server recorded with the token (the audience being the resources
	// an RFC 8707 resource indicator restricted it to, or the issuer),
	// both already checked, and its IssuedAt is always zero.
	//
	// Issuer is required, as Key is: the server records a revoked token
	// or grant under a key naming its issuer (see RevocationChecker), so
	// Verify answers a resolved token with no Issuer as 500 server_error,
	// since revocation couldn't apply to it.
	Issuer   string
	Audience []string
	IssuedAt time.Time

	// selfContained is set by JWTAccessTokens: the token's claims are
	// its own signed claims, not a server-side record's, so a
	// token.ClientSubjectClaim among them isn't one a FAPIgo server
	// recorded (it never puts one in a self-contained token) and
	// Verify doesn't take ClientSubject from it.
	selfContained bool
}

// AccessTokenResolver resolves a presented access token's raw bytes to
// its claims — nothing more. It does NOT check DPoP sender-constraint
// binding, ordinary expiry, or revocation: Verify() enforces all three
// itself, once, uniformly for every implementation, by comparing the
// Thumbprint and ExpiresAt this method returns against the caller's
// already-verified DPoP proof and Dependencies.Revocation. Binding
// checking is structurally impossible here — ResolveAccessTokenRequest
// carries no expected thumbprint to compare against. Expiry checking
// is not similarly prevented (req.Now is available for other reasons,
// e.g. MaxLifetime enforcement), but an implementation MUST NOT
// perform its own — doing so would silently duplicate, and risk
// diverging from, logic Verify() already applies uniformly. Return the
// token's own claimed Thumbprint/ExpiresAt verbatim (e.g. a JWT's
// signature-verified cnf.jkt claim, or an opaque token's stored
// thumbprint) and let Verify() decide whether they're acceptable.
//
// Required — pass JWTAccessTokens{...} (the default),
// OpaqueAccessTokens{...}, or your own.
//
// A returned error should be a *Error (NewError, or this package's own
// resolvers' errors) rather than a bare error — see ARCHITECTURE.md
// design rule 16, "Errors carry their own exposure": whether a failure
// is a client-facing invalid_token (401) or an operational server_error
// (500, e.g. IssuerKeys unreachable) is a distinction each
// AccessTokenResolver implementation is best placed to make, not
// something Verify() should collapse into one status for every failure
// reason. Verify() propagates a *Error unchanged, whether returned as
// is or wrapped (errors.As). Any other error falls back to
// ErrorInvalidToken/401,
// except one wrapping storage.ErrStoreUnavailable or a cancelled or
// timed-out context, which is ErrorServerError/500.
type AccessTokenResolver interface {
	ResolveAccessToken(ctx context.Context, req ResolveAccessTokenRequest) (ResolvedAccessToken, error)
}

// JWTAccessTokens verifies self-contained JWT access tokens (RFC 9068)
// — the format this verifier has always accepted, still the default.
// Owns Issuer/Audience/Algorithm/MaxTokenLifetime and its own
// IssuerKeys source — none of which Config/Dependencies carry, since
// every one of them is a JWT-specific concern with no other use in
// this package.
type JWTAccessTokens struct {
	// IssuerKeys resolves the authorization server's access-token
	// verification keys. Required. NewJWTAccessTokens and NewVerifier
	// refuse a source bound to an issuer other than Issuer
	// (keys.IssuerBound: a keys.LocalIssuerKeys or
	// keys.JWKSIssuerKeySource), since it would refuse every lookup. A
	// source of your own shared between verifiers of different issuers
	// must be bound too: an unbound one serves its keys for any issuer.
	IssuerKeys keys.IssuerKeySource

	// Issuer is the authorization server's issuer identifier; a token's
	// "iss" must equal it. Required, and without a query (RFC 8414 §2):
	// parse it with fapi.ParseIssuerURL.
	Issuer fapi.URL

	// Audience is the value a token's "aud" must contain. Required.
	//
	// A FAPIgo authorization server sets "aud" to the RFC 8707 resource
	// indicators the client named (server.Config.Resources), and to its
	// own issuer identifier when it named none. A resource server with
	// its own resource identifier sets Audience to it, and so refuses a
	// token issued for another resource server: one that received the
	// token can't replay it here. One without (every token is addressed
	// to the authorization server) sets it to Issuer.String(), and must
	// then decide what a token may do here from its scope,
	// authorization_details and claims, since every resource server
	// accepting the issuer audience accepts every such token.
	Audience string

	// AdditionalAudiences are further values a token's "aud" may
	// contain instead of Audience. Optional. While moving a resource
	// server to resource indicators, set Audience to its own identifier
	// and AdditionalAudiences to {Issuer.String()}, so tokens from
	// clients that don't send "resource" yet keep working; remove it
	// once they all do, since until then a token for no particular
	// resource server is accepted here too.
	AdditionalAudiences []string

	// Algorithm is the one signature algorithm a token may use (RFC
	// 8725 §3.1). Required.
	Algorithm fapi.SignatureAlgorithm

	// MaxTokenLifetime bounds how far ahead of now a token's "exp" may
	// be: a token valid for longer is refused, whatever its own "iat"
	// says. Required.
	MaxTokenLifetime time.Duration

	// MaxKeyCandidates bounds how many of IssuerKeys' returned candidate
	// keys ResolveAccessToken will actually attempt a signature
	// verification against for one presented token. Required — an
	// integrator's own choice, not a library default, because only the
	// integrator knows how many keys their own IssuerKeySource may
	// legitimately return at once (e.g. how much key-rotation overlap
	// they run): IssuerKeys can be a live remote JWKS fetch
	// (keys.NewJWKSIssuerKeySource) with no upstream cap on key *count*
	// (only on response byte size), so without this bound, a JWKS
	// response packed with many keys turns one token verification into
	// unbounded signature-verification work.
	MaxKeyCandidates int

	// MaxTokenBytes bounds the size of a compact access token
	// ResolveAccessToken parses; a larger one is invalid_token. Optional:
	// zero means 16 KiB (DefaultMaxAccessTokenBytes). A FAPIgo
	// authorization server never issues a token over its own
	// server.Limits.MaxAccessTokenBytes, which is 16 KiB unless
	// Limits.MaxAccessTokenClaimsBytes is raised past
	// RecommendedLimits'; set this to it then. serverresource.NewVerifier
	// does so itself. The exception is an access token its embedder
	// issues through server.Dependencies.AccessTokens itself, for a grant
	// without client authentication: nothing but the embedder keeps that
	// one within the limit.
	MaxTokenBytes int
}

// DefaultMaxAccessTokenBytes is the size of compact access token
// JWTAccessTokens parses when MaxTokenBytes is zero: 16 KiB.
const DefaultMaxAccessTokenBytes = 16 << 10

// NewJWTAccessTokens validates every field and returns a
// JWTAccessTokens. Not required — a caller confident its values are
// already correct may use the JWTAccessTokens{...} literal directly —
// but mirrors this module's other validate-at-construction
// constructors for callers who want it.
func NewJWTAccessTokens(issuerKeys keys.IssuerKeySource, issuer fapi.URL, audience string, algorithm fapi.SignatureAlgorithm, maxTokenLifetime time.Duration, maxKeyCandidates int) (JWTAccessTokens, error) {
	j := JWTAccessTokens{
		IssuerKeys: issuerKeys, Issuer: issuer, Audience: audience,
		Algorithm: algorithm, MaxTokenLifetime: maxTokenLifetime,
		MaxKeyCandidates: maxKeyCandidates,
	}
	if err := j.validate("resource: NewJWTAccessTokens", jwtAccessTokensParameter); err != nil {
		return JWTAccessTokens{}, err
	}
	return j, nil
}

// jwtAccessTokensParameter names a JWTAccessTokens field by the
// NewJWTAccessTokens parameter that sets it, or, for a field none sets,
// as JWTAccessTokens.Field.
func jwtAccessTokensParameter(field string) fieldpath.Path {
	switch field {
	case "IssuerKeys":
		return "issuerKeys"
	case "Issuer":
		return "issuer"
	case "Audience":
		return "audience"
	case "Algorithm":
		return "algorithm"
	case "MaxTokenLifetime":
		return "maxTokenLifetime"
	case "MaxKeyCandidates":
		return "maxKeyCandidates"
	}
	return "JWTAccessTokens." + fieldpath.Path(field)
}

// jwtAccessTokensDependency names a JWTAccessTokens field by its path
// from the Dependencies NewVerifier takes.
func jwtAccessTokensDependency(field string) fieldpath.Path {
	return "Dependencies.AccessTokens: JWTAccessTokens." + fieldpath.Path(field)
}

// requiredError reports that field is unset, from pkg.
func requiredError(pkg string, field fieldpath.Path) error {
	return fieldpath.Errorf(pkg, "%v is required", field)
}

// validate checks every field, for NewJWTAccessTokens and for
// NewVerifier, which refuses a JWTAccessTokens{...} literal it would
// fail (or, for a nil IssuerKeys, panic) on every request. Its errors
// start with pkg, and name j's fields as name does: by the parameter
// that sets each for NewJWTAccessTokens, by its path from Dependencies
// for NewVerifier.
func (j JWTAccessTokens) validate(pkg string, name func(field string) fieldpath.Path) error {
	// A typed nil (a nil *keys.JWKSIssuerKeySource, say) isn't == nil, so it
	// would pass the check below and panic on the first request.
	if found, ok := depcheck.FindTypedNil(j); ok {
		_, field, _ := strings.Cut(found.Name, ".")
		return fieldpath.Errorf(pkg, "%v is a nil %s", name(field), found.Type)
	}
	switch {
	case j.IssuerKeys == nil:
		return requiredError(pkg, name("IssuerKeys"))
	case j.Issuer.IsZero():
		return requiredError(pkg, name("Issuer"))
	case issuerurl.HasQuery(j.Issuer.URL()):
		return fieldpath.Errorf(pkg, "%v %s", name("Issuer"), issuerurl.NoQuery)
	case j.Audience == "":
		return requiredError(pkg, name("Audience"))
	case slices.Contains(j.AdditionalAudiences, ""):
		return fieldpath.Errorf(pkg, "%v must not hold an empty audience", name("AdditionalAudiences"))
	case !j.Algorithm.IsValid():
		return fieldpath.Errorf(pkg, "%v is invalid", name("Algorithm"))
	case j.MaxTokenLifetime <= 0:
		return fieldpath.Errorf(pkg, "%v must be positive", name("MaxTokenLifetime"))
	case j.MaxKeyCandidates <= 0:
		return fieldpath.Errorf(pkg, "%v must be positive", name("MaxKeyCandidates"))
	case j.MaxTokenBytes < 0:
		return fieldpath.Errorf(pkg, "%v must not be negative", name("MaxTokenBytes"))
	}
	return j.checkIssuerKeysBinding(pkg, name)
}

// checkIssuerKeysBinding refuses an IssuerKeys bound (see
// keys.IssuerBound) to an issuer other than Issuer: it would refuse
// every lookup ResolveAccessToken makes, so no token could ever verify.
// Issuers are compared exactly, as a token's "iss" is. An unbound
// source, or one not implementing keys.IssuerBound, passes. pkg and name
// are as for validate.
func (j JWTAccessTokens) checkIssuerKeysBinding(pkg string, name func(field string) fieldpath.Path) error {
	bound, ok := j.IssuerKeys.(keys.IssuerBound)
	if !ok {
		return nil
	}
	if iss := bound.BoundIssuer(); iss != "" && iss != j.Issuer.String() {
		return fieldpath.Errorf(pkg, "%v is bound to issuer %q, not %v %q", name("IssuerKeys"), iss, name("Issuer"), j.Issuer.String())
	}
	return nil
}

// rsaKeysAtLeast returns candidates without any RSA key under minBits
// (jose.CheckRSAModulusFloor), and the error the last one left out was
// refused with, if any.
func rsaKeysAtLeast(candidates []keys.IssuerKey, minBits int) (kept []keys.IssuerKey, tooSmall error) {
	kept = make([]keys.IssuerKey, 0, len(candidates))
	for _, candidate := range candidates {
		if err := jose.CheckRSAModulusFloor(candidate.PublicKey, minBits); err != nil {
			tooSmall = err
			continue
		}
		kept = append(kept, candidate)
	}
	return kept, tooSmall
}

// ResolveAccessToken implements AccessTokenResolver.
func (j JWTAccessTokens) ResolveAccessToken(ctx context.Context, req ResolveAccessTokenRequest) (ResolvedAccessToken, error) {
	maxBytes := j.MaxTokenBytes
	if maxBytes == 0 {
		maxBytes = DefaultMaxAccessTokenBytes
	}
	parsed, err := token.ParseAccessTokenMax(req.Raw, maxBytes)
	if err != nil {
		return ResolvedAccessToken{}, newError(ErrorInvalidToken, 401, "access token is malformed", err)
	}

	candidates, err := j.IssuerKeys.ResolveIssuerKeys(ctx, keys.IssuerKeyRequest{
		Issuer:    j.Issuer.String(),
		Purpose:   keys.AccessTokenVerification,
		Algorithm: j.Algorithm,
		KeyID:     parsed.KeyID(),
	})
	if err != nil {
		return ResolvedAccessToken{}, newError(ErrorServerError, 500, "failed to resolve issuer keys", err)
	}
	if len(candidates.Keys) == 0 {
		return ResolvedAccessToken{}, newError(ErrorInvalidToken, 401, "no matching issuer key", nil)
	}
	issuerKeys, tooSmall := rsaKeysAtLeast(candidates.Keys, req.MinRSAModulusBits)
	if len(issuerKeys) == 0 {
		return ResolvedAccessToken{}, newError(ErrorInvalidToken, 401, "no matching issuer key at least Limits.MinRSAModulusBits long", tooSmall)
	}

	policy := token.AccessTokenValidatePolicy{
		ExpectedIssuer:      j.Issuer.String(),
		ExpectedAudience:    j.Audience,
		AdditionalAudiences: j.AdditionalAudiences,
		Algorithm:           j.Algorithm,
		Now:                 req.Now,
		MaxLifetime:         j.MaxTokenLifetime,
		MaxClockSkew:        req.MaxClockSkew,
	}

	var (
		validated token.ValidatedAccessToken
		// validErr starts non-nil so that trying zero candidates — for
		// any reason, whether len(candidates.Keys) is legitimately
		// smaller than MaxKeyCandidates or MaxKeyCandidates is itself
		// misconfigured to <= 0 (only reachable via a bare struct
		// literal bypassing NewJWTAccessTokens' own validation) — falls
		// through to rejection below rather than treating an
		// unvalidated, zero-value validated as a successful match.
		validErr = fmt.Errorf("no candidate key attempted (MaxKeyCandidates exhausted or misconfigured)")
	)
	for i, candidate := range issuerKeys {
		if i >= j.MaxKeyCandidates {
			break
		}
		validated, validErr = parsed.Validate(candidate.PublicKey, policy)
		if validErr == nil {
			break
		}
	}
	if validErr != nil {
		return ResolvedAccessToken{}, newError(ErrorInvalidToken, 401, accessTokenInvalidDescription, validErr)
	}

	var scopes []string
	if validated.Scope != "" {
		scopes = strings.Fields(validated.Scope)
	}
	// The token's own "cnf" claim is self-describing — whichever of
	// JKT/X5TS256 validated.Validate populated (see
	// internal/token.Confirmation's own doc comment: exactly one, never
	// both) says which mechanism this token is bound with.
	thumbprint, senderConstrain := validated.JKT, storage.SenderConstrainDPoP
	if validated.X5TS256 != "" {
		thumbprint, senderConstrain = validated.X5TS256, storage.SenderConstrainMTLS
	}
	return ResolvedAccessToken{
		Subject:         validated.Subject,
		ClientID:        fapi.ClientID(validated.ClientID),
		Scopes:          scopes,
		Claims:          validated.Parameters,
		ExpiresAt:       validated.ExpiresAt,
		Thumbprint:      thumbprint,
		SenderConstrain: senderConstrain,
		// internal/token.ValidatedAccessToken.JTI is NOT renamed — it's
		// internal, JWT-only by construction (internal/token never
		// handles opaque tokens, see internal/token/doc.go). Only this
		// package-level ResolvedAccessToken.Key is.
		Key:           validated.JTI,
		Issuer:        validated.Issuer,
		Audience:      validated.Audience,
		IssuedAt:      validated.IssuedAt,
		selfContained: true,
	}, nil
}

// OpaqueAccessTokens resolves opaque, storage-backed access tokens:
// hash the presented token and look it up — there is no signature to
// verify, and (see AccessTokenResolver's own doc comment) no DPoP
// binding or expiry check to perform here either; it returns the
// looked-up thumbprint/expiry verbatim for Verify() to check. It does
// check the issuer and audience server.OpaqueAccessTokens recorded with
// the token, as JWTAccessTokens checks a JWT's "iss" and "aud".
type OpaqueAccessTokens struct {
	Store storage.AccessTokenStore

	// Issuer is the authorization server's issuer identifier: a token
	// whose record names another issuer, or none (one written before
	// v0.61.0, when records began carrying it), is refused. Stores must
	// never be shared by servers with different issuers (see package
	// storage), and this is the backstop when they are: without it, a
	// token one tenant issued would be accepted by another's resource
	// server and act for that tenant's user with the same subject.
	// Required, and without a query (RFC 8414 §2): parse it with
	// fapi.ParseIssuerURL.
	Issuer fapi.URL

	// Audience, if set, is the audience a token's record must name: a
	// FAPIgo server records the RFC 8707 resource indicators a token was
	// restricted to, or its issuer identifier, and a token recorded for
	// neither Audience nor one of AdditionalAudiences, or for no
	// audience at all, is refused, exactly as JWTAccessTokens refuses
	// one whose "aud" names neither. Set it to this resource server's
	// own identifier, or to the issuer's when it has none. Required under
	// AssuranceProduction (RFC 9700 §2.3: a resource server "MUST
	// refuse" a token issued for another). Empty, which only
	// AssuranceDevelopment accepts, no audience is checked.
	Audience string

	// AdditionalAudiences are further audiences accepted besides
	// Audience, for the same migration JWTAccessTokens'
	// AdditionalAudiences serves. Ignored without Audience.
	AdditionalAudiences []string
}

// NewOpaqueAccessTokens validates store and issuer and returns an
// OpaqueAccessTokens. Set Audience on the result (required under
// AssuranceProduction).
func NewOpaqueAccessTokens(store storage.AccessTokenStore, issuer fapi.URL) (OpaqueAccessTokens, error) {
	o := OpaqueAccessTokens{Store: store, Issuer: issuer}
	if err := o.validate("resource: NewOpaqueAccessTokens", opaqueAccessTokensParameter); err != nil {
		return OpaqueAccessTokens{}, err
	}
	return o, nil
}

// opaqueAccessTokensParameter names an OpaqueAccessTokens field by the
// NewOpaqueAccessTokens parameter that sets it, or, for a field none
// sets, as OpaqueAccessTokens.Field.
func opaqueAccessTokensParameter(field string) fieldpath.Path {
	switch field {
	case "Store":
		return "store"
	case "Issuer":
		return "issuer"
	}
	return "OpaqueAccessTokens." + fieldpath.Path(field)
}

// opaqueAccessTokensDependency names an OpaqueAccessTokens field by its
// path from the Dependencies NewVerifier takes.
func opaqueAccessTokensDependency(field string) fieldpath.Path {
	return "Dependencies.AccessTokens: OpaqueAccessTokens." + fieldpath.Path(field)
}

// validate checks Store and Issuer, for NewOpaqueAccessTokens and for
// NewVerifier, which refuses an OpaqueAccessTokens{} literal that would
// panic, or refuse every token, on every request. pkg and name are as
// for JWTAccessTokens.validate.
func (o OpaqueAccessTokens) validate(pkg string, name func(field string) fieldpath.Path) error {
	// A typed nil (a nil *memstore.AccessTokenStore, say) isn't == nil,
	// so it would pass the check below and panic on the first request.
	if found, ok := depcheck.FindTypedNil(o); ok {
		_, field, _ := strings.Cut(found.Name, ".")
		return fieldpath.Errorf(pkg, "%v is a nil %s", name(field), found.Type)
	}
	switch {
	case o.Store == nil:
		return requiredError(pkg, name("Store"))
	case o.Issuer.IsZero():
		return requiredError(pkg, name("Issuer"))
	case issuerurl.HasQuery(o.Issuer.URL()):
		return fieldpath.Errorf(pkg, "%v %s", name("Issuer"), issuerurl.NoQuery)
	case o.Audience == "" && len(o.AdditionalAudiences) > 0:
		return fieldpath.Errorf(pkg, "%v requires %v", name("AdditionalAudiences"), name("Audience"))
	case slices.Contains(o.AdditionalAudiences, ""):
		return fieldpath.Errorf(pkg, "%v must not hold an empty audience", name("AdditionalAudiences"))
	}
	return nil
}

// ResolveAccessToken implements AccessTokenResolver.
func (o OpaqueAccessTokens) ResolveAccessToken(ctx context.Context, req ResolveAccessTokenRequest) (ResolvedAccessToken, error) {
	hash := sha256.Sum256([]byte(req.Raw))
	looked, err := o.Store.LookupAccessToken(ctx, storage.AccessTokenLookup{TokenHash: hash})
	if err != nil {
		return ResolvedAccessToken{}, lookupError(err)
	}
	claims, issuer, audience, recordErr := recordedIssuerAndAudience(looked.Claims)
	if recordErr != nil {
		return ResolvedAccessToken{}, newError(ErrorServerError, 500, "access token record is malformed", recordErr)
	}
	if issuer != o.Issuer.String() {
		// Another issuer's token in a shared store, or one recorded
		// before records carried an issuer: unknown here either way.
		return ResolvedAccessToken{}, newError(ErrorInvalidToken, 401, accessTokenInvalidDescription, errors.New("issuer mismatch"))
	}
	if !o.acceptsAudience(audience) {
		return ResolvedAccessToken{}, newError(ErrorInvalidToken, 401, accessTokenInvalidDescription, errors.New("audience mismatch"))
	}
	return ResolvedAccessToken{
		Subject:         looked.Subject,
		ClientID:        looked.ClientID,
		Scopes:          looked.Scope,
		Claims:          claims,
		Issuer:          issuer,
		Audience:        audience,
		ExpiresAt:       looked.ExpiresAt,
		Thumbprint:      looked.Thumbprint,
		SenderConstrain: looked.SenderConstrain,
		Key:             hex.EncodeToString(hash[:]),
	}, nil
}

// recordedIssuerAndAudience separates the issuer and audience a
// FAPIgo server recorded with an opaque token (token.IssuerRecordClaim,
// token.AudienceRecordClaim) from its other claims: neither is one of
// the token's claims to the application. Each is empty when the record
// has none; a malformed one is an error.
func recordedIssuerAndAudience(claims map[string]json.RawMessage) (rest map[string]json.RawMessage, issuer string, audience []string, err error) {
	rawIss, hasIss := claims[token.IssuerRecordClaim]
	rawAud, hasAud := claims[token.AudienceRecordClaim]
	if !hasIss && !hasAud {
		return claims, "", nil, nil
	}
	if hasIss {
		if err := json.Unmarshal(rawIss, &issuer); err != nil || issuer == "" {
			return nil, "", nil, errors.New("recorded issuer is not a non-empty string")
		}
	}
	if hasAud {
		if err := json.Unmarshal(rawAud, &audience); err != nil || len(audience) == 0 {
			return nil, "", nil, errors.New("recorded audience is not a non-empty array of strings")
		}
	}
	rest = maps.Clone(claims)
	delete(rest, token.IssuerRecordClaim)
	delete(rest, token.AudienceRecordClaim)
	if len(rest) == 0 {
		rest = nil
	}
	return rest, issuer, audience, nil
}

// acceptsAudience reports whether a token recorded for audience may be
// used here: always without Audience; otherwise only when it names
// Audience or one of AdditionalAudiences, never when the record names
// none.
func (o OpaqueAccessTokens) acceptsAudience(audience []string) bool {
	if o.Audience == "" {
		return true
	}
	return slices.Contains(audience, o.Audience) || slices.ContainsFunc(o.AdditionalAudiences, func(a string) bool {
		return slices.Contains(audience, a)
	})
}

// lookupError classifies an error resolving an access token. A store
// that couldn't answer (see storeUnavailable) says nothing about the
// token, so it is a 500 server_error rather than telling the client its
// token is invalid; any other error means the token is unknown (see
// storage.AccessTokenStore's LookupAccessToken), a 401 invalid_token.
func lookupError(err error) *Error {
	if storeUnavailable(err) {
		return newError(ErrorServerError, 500, "failed to look up the access token", err)
	}
	return newError(ErrorInvalidToken, 401, accessTokenInvalidDescription, err)
}

// storeUnavailable reports whether err is a store failing to answer
// rather than answering no: it wraps storage.ErrStoreUnavailable, or a
// cancelled or timed-out context.
func storeUnavailable(err error) bool {
	return resourceerr.StoreUnavailable(err)
}
