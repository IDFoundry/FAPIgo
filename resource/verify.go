package resource

import (
	"context"
	"crypto/subtle"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"strings"
	"time"

	fapi "go.idfoundry.dev/fapigo"
	"go.idfoundry.dev/fapigo/internal/dpop"
	"go.idfoundry.dev/fapigo/internal/enumtext"
	"go.idfoundry.dev/fapigo/internal/grantrevocation"
	"go.idfoundry.dev/fapigo/internal/mtls"
	"go.idfoundry.dev/fapigo/internal/timeutil"
	"go.idfoundry.dev/fapigo/internal/token"
	"go.idfoundry.dev/fapigo/pairwise"
	"go.idfoundry.dev/fapigo/storage"
)

// VerifyRequest describes one incoming request to verify: the HTTP
// method and target URL it was made against, its raw Authorization
// header value, and either its DPoP header values or the TLS client
// certificate presented on the connection it arrived on — whichever
// the resolved access token turns out to actually need (see Verify's
// own doc comment). Every access token this package accepts is
// sender-constrained one way or the other; a bearer token presented
// with neither a DPoP proof nor a client certificate is rejected.
type VerifyRequest struct {
	// Method is the request's HTTP method, which a DPoP proof's htm must
	// name.
	Method string

	// URL is the absolute URL the client called, which a DPoP proof's
	// htu must name. Leave it nil with a request built by
	// VerifyRequestFromHTTP: Verify then builds it from the request's
	// escaped path and Config.ResourceURLs: at the origin
	// WithResourceOrigin marked the request with, or else at the one
	// origin whose ResourceURLs cover the path. A DPoP request whose path
	// several origins cover, with neither, is refused as a 500: the
	// deployment must say which it was received at. Set, it must be an absolute
	// http(s) URL under one of Config.ResourceURLs, or Verify refuses
	// the request — so one built from the request's Host header, which
	// the client controls, can name no other resource server. A path
	// with a dot segment or a percent-encoded unreserved character is
	// refused too, as VerifyRequestFromHTTP's is.
	URL *url.URL

	// Authorization is the request's one Authorization header. A request
	// with more than one is malformed (RFC 9110 §5.3: the field isn't a
	// list): VerifyRequestFromHTTP marks it so for Verify to refuse, and
	// an adapter filling this field itself refuses it first, rather than
	// passing one of them on. A proxy in front might act on another. It
	// is the raw access token: a VerifyRequest prints and logs it as its
	// scheme and [REDACTED], but encoding/json doesn't, so never log the
	// field.
	Authorization string

	// DPoPProofs is every "DPoP" header value the request carried, in
	// receipt order — pass net/http's own Header.Values("DPoP")
	// directly, not Header.Get, which silently collapses multiple
	// values down to the first instead of letting Verify reject the
	// request as RFC 9449 §4.3 requires. Empty means no DPoP header was
	// present at all. Only relevant when Authorization uses the "DPoP"
	// scheme. A VerifyRequest prints and logs each as [REDACTED]; never
	// log the field.
	DPoPProofs []string

	// PeerCertificate is the TLS client certificate presented on the
	// connection this request arrived on, if any. Only relevant when
	// Authorization uses the "Bearer" scheme (RFC 8705 §3: an mTLS-bound
	// access token is presented "as described in [RFC6750]", an ordinary
	// Bearer token; there is no additional signed proof artifact the way
	// DPoP has one). An HTTP adapter reads this straight from the connection's
	// own TLS state; this package never terminates TLS itself.
	//
	// Behind a proxy that terminates TLS, set it from however the proxy
	// forwards the certificate (fapihttp.ForwardedClientCertificate
	// reads RFC 9440's Client-Cert header) — but only from your own
	// proxy, over a hop the client can't reach or forge, with the proxy
	// removing any copy of its forwarding header the client sent. A certificate is
	// public, so having one proves nothing; only the TLS handshake
	// proves the client holds its private key. A certificate taken
	// from anything the client controls lets anyone present a stolen
	// certificate-bound token.
	//
	// It must carry its DER encoding in Raw, as a certificate
	// x509.ParseCertificate returns does: the RFC 8705 §3.1 thumbprint
	// is taken over it, and Verify fails with server_error for a
	// certificate without one.
	PeerCertificate *x509.Certificate

	// requestPath is the escaped path (url.URL.EscapedPath) of the
	// request VerifyRequestFromHTTP built this from, which Verify places
	// under Config.ResourceURLs when URL is nil.
	requestPath string

	// requestOrigin is the canonical origin (canonical.URI of its scheme
	// and host) WithResourceOrigin marked the request with, "" for none:
	// Verify then places requestPath only under the ResourceURLs at that
	// origin.
	requestOrigin string

	// repeatedAuthorization is VerifyRequestFromHTTP's mark of a request
	// with more than one Authorization header.
	repeatedAuthorization bool
}

// SubjectKind says what an access token's subject is: an end user, or
// the client itself.
type SubjectKind int

const (
	// SubjectEndUser: the token was issued for an end user (an
	// authorization code, refresh or CIBA grant); InternalSubject is that
	// user's identifier.
	SubjectEndUser SubjectKind = iota + 1
	// SubjectClient: the token was issued by the client credentials
	// grant, for the client acting on its own behalf; InternalSubject is
	// the client's own client_id and there is no end user.
	SubjectClient
)

// String returns k's name ("end_user" or "client"), or "" if k is
// neither.
func (k SubjectKind) String() string {
	switch k {
	case SubjectEndUser:
		return "end_user"
	case SubjectClient:
		return "client"
	default:
		return ""
	}
}

// parseSubjectKind maps a name String returns to its SubjectKind.
func parseSubjectKind(name string) (SubjectKind, error) {
	for _, k := range []SubjectKind{SubjectEndUser, SubjectClient} {
		if k.String() == name {
			return k, nil
		}
	}
	return 0, fmt.Errorf("resource: unrecognized subject kind %q", name)
}

// MarshalText implements encoding.TextMarshaler: k's name, as String
// gives it, so encoding/json and log/slog write k by name. The zero
// value, which is no SubjectKind, is written as "".
func (k SubjectKind) MarshalText() ([]byte, error) { return []byte(k.String()), nil }

// UnmarshalText implements encoding.TextUnmarshaler: it reads a name
// String returns, and "" as the zero value.
func (k *SubjectKind) UnmarshalText(text []byte) error {
	return enumtext.Unmarshal(k, text, parseSubjectKind)
}

// UnmarshalJSON implements json.Unmarshaler: it reads the name
// MarshalText writes, and the number releases before v0.103.0 wrote.
func (k *SubjectKind) UnmarshalJSON(data []byte) error {
	return enumtext.UnmarshalJSON(k, data, "resource.SubjectKind", parseSubjectKind)
}

// AuthorizationContext is what Verify returns for a successfully
// verified request: who is acting (InternalSubject and ClientSubject, and
// SubjectKind for what it is), on behalf of which client (ClientID),
// with what granted scope, and any additional claims the access token
// carried.
type AuthorizationContext struct {
	// InternalSubject is the token's subject as the OpenID Provider knows
	// it: an end user's internal identifier, or, for a client credentials
	// token, the client's own client_id. It is for this resource
	// server's own authorization decisions, never for anything returned
	// to a client: for a client with pairwise subjects (OpenID Connect
	// Core §8) it's exactly what the client's pairwise sub hides. It is
	// left out of this struct's JSON encoding for the same reason.
	//
	// Authorize a user's resources by EndUser, which checks SubjectKind,
	// not by InternalSubject alone: a client registered with a client_id
	// it chose (automatically through OpenID Federation, for one) could
	// otherwise present a client credentials token whose subject equals
	// an end user's (RFC 9068 §5). Under
	// Config.PairwiseResolution PairwiseClientSubjectsOnly it is "" for a
	// pairwise sub, which the verifier then doesn't map back.
	InternalSubject string `json:"-"`
	// SubjectKind is what InternalSubject names. A token from the client
	// credentials grant carries a "grant_type" claim saying so
	// (SubjectClient); any other is SubjectEndUser. Zero only in an
	// AuthorizationContext built by hand.
	//
	// The claim is a FAPIgo authorization server's own (server sets it,
	// and an AccessTokenIssuer of its must keep it): a token from any
	// other authorization server, or one a custom AccessTokenResolver
	// resolves without it, reads as SubjectEndUser even when it came
	// from the client credentials grant, whose sub RFC 9068 §2.2 makes
	// the client's own client_id. Nothing else in such a token says it
	// is the client's own, and Verify doesn't guess from sub equaling
	// client_id, which a user's token can also have. With such an
	// authorization server, SubjectKind tells a client from a user only
	// as far as it keeps client_ids and user identifiers apart (RFC
	// 9068 §5); where it doesn't, refuse a token whose InternalSubject
	// equals its ClientID yourself, or have it set this claim.
	SubjectKind SubjectKind

	// ClientSubject is the sub the client was given for the end user:
	// its pairwise subject when the client has pairwise subjects,
	// otherwise the same as InternalSubject. Compare and return anything
	// client-facing with ClientSubject, never InternalSubject: a user ID
	// in a request path or body, the sub of an ID token the client
	// holds, a "me" response, or the "sub" of a UserInfo response
	// (serverresource.UserInfoClaims uses it).
	ClientSubject string
	ClientID      fapi.ClientID
	Scopes        []string
	Claims        map[string]json.RawMessage
	ExpiresAt     time.Time

	// Key is the access token's revocation-lookup identifier (see
	// ResolvedAccessToken.Key), exposed for a caller's own audit
	// logging — it's already available at this point (see
	// Dependencies.Revocation), so surfacing it costs nothing.
	//
	// It identifies one access token, not the grant behind it: every
	// refresh issues a new access token, with a new Key, carrying the
	// same scope and authorization_details. Something the user approved
	// once — one payment, say — is spent per grant, by CodeGrantID (or
	// GrantID), never by Key, or a client allowed to refresh spends it
	// once per refresh.
	Key string

	// Issuer, Audience and IssuedAt mirror ResolvedAccessToken's own
	// fields of the same name — see that type's doc comment, including
	// why IssuedAt is always zero for an opaque access token.
	Issuer   string
	Audience []string
	IssuedAt time.Time

	// NextDPoPNonce is the DPoP nonce this Verifier currently hands out
	// (replaced before half its lifetime has passed), which the caller
	// should set as this response's own DPoP-Nonce header, so its next
	// call already carries a valid one instead of needing its own
	// challenge/retry round trip (RFC 9449 §9): SetDPoPNonce does that.
	// Always "" when nonce challenges are declined (Dependencies.Nonces
	// nil or NoDPoPNonces{}), and for a token that isn't DPoP-bound;
	// otherwise always populated on a successful Verify.
	NextDPoPNonce string

	// usedDPoP records that the request presented its token with the
	// DPoP scheme, so NewInsufficientScopeError can answer in kind.
	usedDPoP bool
	// dpopAlgs is the Verifier's DPoP challenge algs parameter, for
	// NewInsufficientScopeError's challenge.
	dpopAlgs string
}

// GrantID is the grant ID the authorization server's application named
// when it authorized the grant (server.GrantedAuthorization.GrantID),
// from the token's "grant_id" claim (server.GrantIDClaim): the same for
// every access token issued from the grant, refreshed ones included.
// It is "" when the application named none. The application chooses
// it, so it is unique only among one issuer's grants, and only as
// unique as the application makes it.
func (a AuthorizationContext) GrantID() string {
	return stringClaim(a.Claims, grantrevocation.Claim)
}

// CodeGrantID identifies the one authorization the access token was
// issued from — an authorization code's exchange, or an approved CIBA
// request — from the token's "code_grant_id" claim: the same for every
// access token issued from it, refreshed ones included, and different
// for every authorization, even of the same request by the same user.
// That makes it the key for "one approval, one use": record it as used
// (a storage.ReplayStore's UseOnce, with Issuer in the digest when this
// verifier accepts more than one issuer's tokens) for as long as the
// grant can still issue tokens — the server's RefreshTokenLifetime plus
// AccessTokenLifetime and MaxClockSkew, not just this token's
// ExpiresAt.
//
// It is "" for a token from a grant that has none: a client credentials
// token, a token from a grant the embedder issued itself
// (Server.IssueAccessToken), and any token
// from a server whose Dependencies.Revocation is server.NoRevocation,
// which derives none. Refuse a single-use operation then, rather than
// falling back to Key.
func (a AuthorizationContext) CodeGrantID() string {
	return stringClaim(a.Claims, grantrevocation.CodeClaim)
}

// EndUser returns InternalSubject when the token was issued for an end
// user (SubjectEndUser), and ok false for a token a client was issued
// for itself (SubjectClient, the client credentials grant), whose
// InternalSubject is its own client_id, not a user's. Authorize anything
// that belongs to a user by it, refusing the request (a 403
// insufficient_scope, NewInsufficientScopeError) when ok is false:
// a client is free to pick a client_id equal to a user's identifier.
//
// ok is false, too, for an AuthorizationContext built by hand without a
// SubjectKind, and when InternalSubject is "" (a pairwise sub under
// PairwiseClientSubjectsOnly, which the verifier doesn't map back;
// authorize by ClientSubject with ClientID there).
//
// It tells a client credentials token apart only when the token says
// what it is, as a FAPIgo authorization server's do (see SubjectKind):
// a client credentials token from another authorization server reads
// as an end user's, its sub the client's client_id, so ok is true for
// it.
func (a AuthorizationContext) EndUser() (internalSubject string, ok bool) {
	if a.SubjectKind != SubjectEndUser || a.InternalSubject == "" {
		return "", false
	}
	return a.InternalSubject, true
}

// stringClaim is claims[name] as a string, or "" when it is absent or
// not a string. Verify has already refused a malformed grant_id or
// code_grant_id.
func stringClaim(claims map[string]json.RawMessage, name string) string {
	var v string
	if raw, ok := claims[name]; !ok || json.Unmarshal(raw, &v) != nil {
		return ""
	}
	return v
}

// Verify checks req's Authorization header and its sender-constraining
// credential — a DPoP proof or a presented mTLS client certificate —
// together: token verification is inseparable from HTTP request
// context, so there is no bare VerifyJWT or VerifyDPoP entry point; see
// ARCHITECTURE.md, "Resource server verifies in HTTP context, not in
// isolation". Which credential is expected is driven by the
// Authorization scheme on the wire ("DPoP" or "Bearer" — RFC 8705 §3
// presents an mTLS-bound token as RFC 6750 does), then cross-checked
// against the resolved access token's own SenderConstrain once
// resolved, so a token bound one way can never be redeemed by
// presenting the other credential. On success it returns the
// AuthorizationContext the caller is granted; on failure it returns a
// typed Error describing what's safe to expose to the caller of the
// protected API.
//
// A request presenting no credentials at all — no Authorization header,
// or a scheme this verifier doesn't accept — fails with an *Error whose
// Code is empty: RFC 6750 §3.1 and RFC 9449 §7.2 answer it with 401 and
// a challenge carrying no error information (see Error.WriteJSON).
func (v *Verifier) Verify(ctx context.Context, req VerifyRequest) (AuthorizationContext, error) {
	authz, usedDPoP, err := v.verify(ctx, req)
	if err == nil {
		authz.dpopAlgs = v.dpopAlgs
		return authz, nil
	}
	// RFC 9449 §7.2: a request that used the DPoP scheme gets its error
	// in a DPoP challenge. Any challenge naming algs names this
	// verifier's. A copy: an AccessTokenResolver's own *Error isn't
	// this method's to modify. Not made when nothing changes, so a
	// verifier on the default algorithms hands a non-DPoP request's
	// error back as it was.
	var e *Error
	if errors.As(err, &e) && (usedDPoP || v.dpopAlgs != defaultDPoPAlgs) {
		c := *e
		c.dpopChallenge = c.dpopChallenge || usedDPoP
		c.dpopAlgs = v.dpopAlgs
		return AuthorizationContext{}, &c
	}
	return authz, err
}

// verify is Verify, also reporting whether the request used the DPoP
// scheme, which decides the challenge an error is sent with.
func (v *Verifier) verify(ctx context.Context, req VerifyRequest) (AuthorizationContext, bool, error) {
	dpopProof, raw, usedDPoP, perr := parseAuthorization(req)
	if perr != nil {
		return AuthorizationContext{}, usedDPoP, perr
	}
	target, terr := v.requestTarget(req, usedDPoP)
	if terr != nil {
		return AuthorizationContext{}, usedDPoP, terr
	}

	now := v.deps.Clock.Now()

	senderConstrain, verifiedProof, certThumbprint, verr := v.resolveCredential(ctx, req, target, dpopProof, raw, usedDPoP, now)
	if verr != nil {
		return AuthorizationContext{}, usedDPoP, verr
	}

	resolved, verr := v.resolveAccessToken(ctx, raw, now)
	if verr != nil {
		return AuthorizationContext{}, usedDPoP, verr
	}
	if verr := v.checkBinding(resolved, senderConstrain, verifiedProof, certThumbprint, now); verr != nil {
		return AuthorizationContext{}, usedDPoP, verr
	}
	if verr := v.checkNotRevoked(ctx, resolved); verr != nil {
		return AuthorizationContext{}, usedDPoP, verr
	}
	kind, verr := subjectKindOf(resolved.Claims)
	if verr != nil {
		return AuthorizationContext{}, usedDPoP, verr
	}
	subject, clientSubject, verr := v.resolveSubjects(ctx, resolved)
	if verr != nil {
		return AuthorizationContext{}, usedDPoP, verr
	}

	if senderConstrain == storage.SenderConstrainDPoP {
		if verr := v.consumeDPoPProof(ctx, verifiedProof, now); verr != nil {
			return AuthorizationContext{}, usedDPoP, verr
		}
	}

	var nextNonce string
	if v.deps.Nonces != nil && senderConstrain == storage.SenderConstrainDPoP {
		var err error
		nextNonce, err = v.issueDPoPNonce(ctx, now)
		if err != nil {
			return AuthorizationContext{}, usedDPoP, newError(ErrorServerError, 500, "failed to issue dpop nonce", err)
		}
	}

	return AuthorizationContext{
		InternalSubject: subject,
		SubjectKind:     kind,
		ClientSubject:   clientSubject,
		ClientID:        resolved.ClientID,
		Scopes:          resolved.Scopes,
		Claims:          resolved.Claims,
		ExpiresAt:       resolved.ExpiresAt,
		Key:             resolved.Key,
		Issuer:          resolved.Issuer,
		Audience:        resolved.Audience,
		IssuedAt:        resolved.IssuedAt,
		NextDPoPNonce:   nextNonce,
		usedDPoP:        usedDPoP,
	}, usedDPoP, nil
}

// parseAuthorization checks req's shape and splits its Authorization
// header: the one DPoP proof, if any, the access token, and whether the
// DPoP scheme was used. usedDPoP is set on error too, for the challenge
// the error is sent with.
func parseAuthorization(req VerifyRequest) (dpopProof, raw string, usedDPoP bool, err *Error) {
	if req.Method == "" {
		return "", "", false, newError(ErrorInvalidRequest, 400, "method is required", nil)
	}
	if req.URL == nil && req.requestPath == "" {
		return "", "", false, newError(ErrorInvalidRequest, 400, "url is required", nil)
	}

	dpopProof, dpopOK := dpop.ResolveHeaderValues(req.DPoPProofs)
	if !dpopOK {
		// RFC 9449 §4.3 check 1: a proof is valid only as the one DPoP
		// header field.
		return "", "", true, newError(ErrorInvalidDPoPProof, 401, "multiple DPoP proofs are not permitted", nil)
	}

	if req.repeatedAuthorization {
		return "", "", false, newError(ErrorInvalidRequest, 400, "multiple Authorization headers are not permitted", nil)
	}
	if strings.TrimSpace(req.Authorization) == "" {
		return "", "", false, noCredentials("no Authorization header")
	}
	// RFC 9110 §11.4: credentials = auth-scheme [ 1*SP ( token68 /
	// #auth-param ) ], so any number of spaces may follow the scheme.
	scheme, raw, _ := strings.Cut(req.Authorization, " ")
	raw = strings.TrimLeft(raw, " ")
	usedDPoP = strings.EqualFold(scheme, "DPoP")
	if !usedDPoP && !strings.EqualFold(scheme, "Bearer") {
		return "", "", false, noCredentials("authorization scheme is neither DPoP nor Bearer")
	}
	if raw == "" {
		return "", "", usedDPoP, newError(ErrorInvalidRequest, 400, "authorization header has no access token", nil)
	}
	return dpopProof, raw, usedDPoP, nil
}

// resolveAccessToken resolves raw through Dependencies.AccessTokens.
func (v *Verifier) resolveAccessToken(ctx context.Context, raw string, now time.Time) (ResolvedAccessToken, *Error) {
	resolved, err := v.deps.AccessTokens.ResolveAccessToken(ctx, ResolveAccessTokenRequest{Raw: raw, Now: now, MaxClockSkew: v.cfg.Limits.MaxClockSkew, MinRSAModulusBits: v.cfg.Limits.MinRSAModulusBits})
	if err != nil {
		// A *Error, returned as is or wrapped, carries its own exposure
		// (see AccessTokenResolver's own doc comment on why that's the
		// implementation's call, not this method's) — propagate it
		// unchanged. Any other error (a third-party AccessTokenResolver
		// that didn't follow that convention) falls back to the same
		// invalid_token/401 every other rejection here defaults to,
		// except a store that couldn't answer
		// (storage.ErrStoreUnavailable) or a cancelled or timed-out
		// context, which is a 500 (see lookupError).
		var rerr *Error
		if errors.As(err, &rerr) {
			return ResolvedAccessToken{}, rerr
		}
		return ResolvedAccessToken{}, lookupError(err)
	}
	return resolved, nil
}

// checkBinding checks that resolved is bound to the credential the
// request presented, and hasn't expired.
func (v *Verifier) checkBinding(resolved ResolvedAccessToken, senderConstrain storage.SenderConstrain, verifiedProof dpop.VerifiedProof, certThumbprint string, now time.Time) *Error {
	// A token bound one way can't be redeemed by presenting the other
	// credential — checked explicitly, not left to an incidental
	// thumbprint mismatch, since a DPoP JKT and an mTLS x5t#S256 live in
	// unrelated value spaces and a caller shouldn't have to reason about
	// whether they could ever collide.
	//
	// Both refusals say only that the token is invalid, as a token this
	// server doesn't know does (accessTokenInvalidDescription), with the
	// reason left in the cause for logs: "not bound to the presented
	// credential" would tell whoever presents a stolen token that it is
	// genuine, and an opaque one that it is still on record.
	if resolved.SenderConstrain != senderConstrain {
		return newError(ErrorInvalidToken, 401, accessTokenInvalidDescription, errors.New("access token is not bound via the presented credential's mechanism"))
	}

	// Sender-constraint binding and ordinary expiry are enforced here,
	// once, uniformly for every AccessTokenResolver implementation —
	// see that interface's own doc comment for why this moved out of
	// each implementation. Constant-time: resolved.Thumbprint (from an
	// implementation that never set it) is "", which always
	// length-mismatches a real presented credential's own thumbprint
	// encoding (never empty) and so always fails closed. The one empty
	// presented value — a Bearer request with no client certificate —
	// is refused explicitly, so it can never equal that "".
	var presented string
	if senderConstrain == storage.SenderConstrainMTLS {
		presented = certThumbprint
	} else {
		presented = verifiedProof.Thumbprint.String()
	}
	if presented == "" || subtle.ConstantTimeCompare([]byte(resolved.Thumbprint), []byte(presented)) != 1 {
		return newError(ErrorInvalidToken, 401, accessTokenInvalidDescription, errors.New("access token is not bound to the presented credential"))
	}
	if now.After(resolved.ExpiresAt.Add(v.cfg.Limits.MaxClockSkew)) {
		return newError(ErrorInvalidToken, 401, "access token has expired", nil)
	}
	return v.checkUnrevocableLifetime(resolved, now)
}

// checkUnrevocableLifetime refuses, when Dependencies.Revocation is
// NoRevocationUntilExpiry, a token expiring further ahead than its
// MaxTokenLifetime (plus MaxClockSkew): revocation isn't checked, so
// that window is all that bounds a revoked token's use here.
func (v *Verifier) checkUnrevocableLifetime(resolved ResolvedAccessToken, now time.Time) *Error {
	lifetime, ok := unrevocableLifetime(v.deps.Revocation)
	if !ok || resolved.ExpiresAt.Sub(now) <= timeutil.SaturatingAdd(lifetime, v.cfg.Limits.MaxClockSkew) {
		return nil
	}
	return newError(ErrorInvalidToken, 401, accessTokenInvalidDescription, errors.New("access token expires later than NoRevocationUntilExpiry.MaxTokenLifetime allows"))
}

// checkNotRevoked checks that neither resolved itself nor the grant it
// was issued from has been revoked.
func (v *Verifier) checkNotRevoked(ctx context.Context, resolved ResolvedAccessToken) *Error {
	// An empty Key or Issuer is a resolver bug, not a token without a
	// revocation identity: asked about a key without either, IsRevoked
	// would never report the token revoked, so revocation would silently
	// stop applying to it.
	if resolved.Key == "" {
		return newError(ErrorServerError, 500, "access token resolver returned no revocation key", nil)
	}
	if resolved.Issuer == "" {
		return newError(ErrorServerError, 500, "access token resolver returned no issuer", nil)
	}
	answered, anyRevoked := v.checkAnyRevoked(ctx, resolved)
	if answered && !anyRevoked {
		return nil
	}
	if verr := v.checkEachNotRevoked(ctx, resolved); verr != nil || !answered {
		return verr
	}
	// The batch said revoked but no single key does now (one has expired
	// since, say): refuse, rather than accept on the later answer.
	return newError(ErrorInvalidToken, 401, "access token has been revoked", nil)
}

// checkEachNotRevoked is checkNotRevoked one IsRevoked call at a time:
// the token's own key, then each of its grants' keys.
func (v *Verifier) checkEachNotRevoked(ctx context.Context, resolved ResolvedAccessToken) *Error {
	revoked, err := v.deps.Revocation.IsRevoked(ctx, tokenRevocationKey(resolved))
	if err != nil {
		return newError(ErrorServerError, 500, "failed to check token revocation", err)
	}
	if revoked {
		return newError(ErrorInvalidToken, 401, "access token has been revoked", nil)
	}
	return v.checkGrantNotRevoked(ctx, resolved.Issuer, resolved.Claims)
}

// tokenRevocationKey is the key resolved itself is revoked under: its Key
// namespaced by its Issuer (grantrevocation.AccessTokenKey).
func tokenRevocationKey(resolved ResolvedAccessToken) string {
	return grantrevocation.AccessTokenKey(resolved.Issuer, resolved.Key)
}

// resolveCredential verifies whichever sender-constraining credential
// scheme (the Authorization header's own DPoP/Bearer distinction —
// RFC 8705 §3 presents an mTLS-bound token as RFC 6750 does) demands, and
// reports back which SenderConstrain the caller must now cross-check
// the resolved access token against. Split out of Verify purely to keep
// that method's own token-resolution/binding/revocation pipeline
// readable — this is the one genuinely separable sub-task within it.
func (v *Verifier) resolveCredential(ctx context.Context, req VerifyRequest, target *url.URL, dpopProof, raw string, usedDPoP bool, now time.Time) (storage.SenderConstrain, dpop.VerifiedProof, string, *Error) {
	if usedDPoP {
		if dpopProof == "" {
			return 0, dpop.VerifiedProof{}, "", newError(ErrorInvalidRequest, 400, "DPoP header is required", nil)
		}
		// No Replay here: recording the jti, like checking the nonce,
		// writes to storage, so both wait until consumeDPoPProof, after
		// the access token is known to be valid and bound to this
		// proof's key. A proof anyone can sign with their own key and a
		// made-up token must not be able to write to either store.
		verifiedProof, err := dpop.Verify(ctx, dpop.VerifyRequest{
			Proof:             dpopProof,
			Algorithms:        v.dpopAlgorithms,
			Method:            req.Method,
			URL:               target,
			AccessToken:       raw,
			Now:               now,
			MaxProofAge:       v.cfg.Limits.MaxDPoPProofAge,
			MaxClockSkew:      v.cfg.Limits.MaxClockSkew,
			MinRSAModulusBits: v.cfg.Limits.MinRSAModulusBits,
		})
		if err != nil {
			return 0, dpop.VerifiedProof{}, "", newError(ErrorInvalidDPoPProof, 401, "DPoP proof verification failed", err)
		}
		return storage.SenderConstrainDPoP, verifiedProof, "", nil
	}
	// Bearer: RFC 8705 §3's presentation of an mTLS-bound token. With
	// no certificate on the connection the thumbprint stays "", and the
	// request is refused once the token is resolved: RFC 8705 §3 answers
	// a certificate that doesn't match the token's with 401
	// invalid_token, and no certificate matches none. Unlike a missing
	// DPoP header under the DPoP scheme, nothing is missing from the
	// HTTP request itself, so this isn't invalid_request.
	if req.PeerCertificate == nil {
		return storage.SenderConstrainMTLS, dpop.VerifiedProof{}, "", nil
	}
	if len(req.PeerCertificate.Raw) == 0 {
		// A certificate built field by field rather than parsed: its
		// thumbprint would be the digest of nothing, the same for every
		// such certificate. The caller's mistake, not the client's.
		return 0, dpop.VerifiedProof{}, "", newError(ErrorServerError, 500, "failed to verify request", errors.New("resource: VerifyRequest.PeerCertificate has no DER encoding: set it to a certificate x509.ParseCertificate returned"))
	}
	return storage.SenderConstrainMTLS, dpop.VerifiedProof{}, mtls.Thumbprint(req.PeerCertificate), nil
}

// consumeDPoPProof applies the checks on a DPoP proof that write to
// storage — the nonce challenge (RFC 9449 §9) and jti replay detection —
// once Verify has established that the access token is valid, unrevoked
// and bound to the proof's key. Done any earlier, an unauthenticated
// caller could make every request write a nonce or jti record. The nonce
// comes first, so a proof that only lacks a current nonce doesn't also
// spend its jti.
func (v *Verifier) consumeDPoPProof(ctx context.Context, proof dpop.VerifiedProof, now time.Time) *Error {
	if v.deps.Nonces != nil {
		if challenge := v.checkDPoPNonce(ctx, proof.Nonce, now); challenge != nil {
			return challenge
		}
	}
	// 2×MaxClockSkew past the proof's own acceptance window: another
	// resource server sharing the replay store may accept it that much
	// later by its own clock.
	if err := v.dpopReplayChecker().UseOnce(ctx, proof.Thumbprint, proof.JTI, proof.IssuedAt.Add(timeutil.SaturatingAdd(v.cfg.Limits.MaxDPoPProofAge, v.cfg.Limits.MaxClockSkew, v.cfg.Limits.MaxClockSkew))); err != nil {
		if storeUnavailable(err) {
			return newError(ErrorServerError, 500, "failed to check DPoP proof replay", err)
		}
		return newError(ErrorInvalidDPoPProof, 401, "DPoP proof verification failed", fmt.Errorf("dpop: replay check: %w", err))
	}
	return nil
}

// checkGrantNotRevoked refuses an access token whose grant has been
// revoked: one carrying a grant_id claim the revocation store records as
// revoked (server.RevokeGrant), or a code_grant_id claim it records as
// revoked (the server revokes it when the authorization code the grant
// came from is reused). A token without either is unaffected — its
// grant has no ID to revoke it by.
func (v *Verifier) checkGrantNotRevoked(ctx context.Context, issuer string, claims map[string]json.RawMessage) *Error {
	for _, c := range grantRevocationClaims {
		raw, ok := claims[c.claim]
		if !ok {
			continue
		}
		var id string
		if err := json.Unmarshal(raw, &id); err != nil || id == "" {
			return newError(ErrorInvalidToken, 401, "access token's "+c.claim+" is malformed", err)
		}
		revoked, err := v.deps.Revocation.IsRevoked(ctx, c.key(issuer, id))
		if err != nil {
			return newError(ErrorServerError, 500, "failed to check grant revocation", err)
		}
		if revoked {
			return newError(ErrorInvalidToken, 401, "access token's grant has been revoked", nil)
		}
	}
	return nil
}

// grantRevocationClaims are the access token claims naming a grant the
// server may have revoked, each with the revocation key it records that
// grant under.
var grantRevocationClaims = []struct {
	claim string
	key   func(issuer, id string) string
}{
	{grantrevocation.Claim, grantrevocation.Key},
	{grantrevocation.CodeClaim, grantrevocation.CodeKey},
}

// checkAnyRevoked asks a storage.RevocationBatchChecker
// Dependencies.Revocation, in one IsAnyRevoked call, whether any of
// resolved's revocation keys — its own and its grants' — is revoked.
// answered is false when it couldn't: no batch checker, a grant claim
// checkGrantNotRevoked refuses, or an error. Only "answered, none
// revoked" lets the token through on this answer alone; anything else,
// checkNotRevoked asks about each key in turn as it would without a
// batch checker, so every outcome keeps its own response.
func (v *Verifier) checkAnyRevoked(ctx context.Context, resolved ResolvedAccessToken) (answered, revoked bool) {
	batch, ok := v.deps.Revocation.(storage.RevocationBatchChecker)
	if !ok {
		return false, false
	}
	keys, ok := grantRevocationKeys(resolved.Issuer, resolved.Claims)
	if !ok {
		return false, false
	}
	revoked, err := batch.IsAnyRevoked(ctx, append([]string{tokenRevocationKey(resolved)}, keys...))
	if err != nil {
		return false, false
	}
	return true, revoked
}

// grantRevocationKeys is the revocation key of each grant claims name
// (grantRevocationClaims), or false when checkGrantNotRevoked would
// refuse them instead: a malformed claim.
func grantRevocationKeys(issuer string, claims map[string]json.RawMessage) ([]string, bool) {
	var keys []string
	for _, c := range grantRevocationClaims {
		raw, ok := claims[c.claim]
		if !ok {
			continue
		}
		var id string
		if err := json.Unmarshal(raw, &id); err != nil || id == "" {
			return nil, false
		}
		keys = append(keys, c.key(issuer, id))
	}
	return keys, true
}

// resolveSubjects returns the access token's InternalSubject and
// ClientSubject (AuthorizationContext). A server-side record
// (OpaqueAccessTokens) keeps the internal subject as its own and the
// client's pairwise sub under token.ClientSubjectClaim. A self-contained
// token's sub is the client's; when it's pairwise
// (token.PairwiseSectorClaim), the internal subject is looked up under
// the sector it was derived for (mapPairwiseSubject). A public sub is
// both. A JWT access token (JWTAccessTokens) is self-contained whatever
// claims it carries: a client_sub among them isn't a record's, so it
// can't make the token's sub the internal subject and skip the lookup.
// Under PairwiseClientSubjectsOnly a pairwise sub is never mapped back,
// whatever the token's format, and InternalSubject is "".
func (v *Verifier) resolveSubjects(ctx context.Context, resolved ResolvedAccessToken) (internal, clientSubject string, verr *Error) {
	clientOnly := v.cfg.PairwiseResolution == PairwiseClientSubjectsOnly
	if raw, ok := resolved.Claims[token.ClientSubjectClaim]; ok && !resolved.selfContained {
		var sub string
		if err := json.Unmarshal(raw, &sub); err != nil || sub == "" {
			return "", "", newError(ErrorInvalidToken, 401, "access token's client subject is malformed", err)
		}
		if clientOnly {
			return "", sub, nil
		}
		return resolved.Subject, sub, nil
	}
	raw, ok := resolved.Claims[token.PairwiseSectorClaim]
	if !ok {
		return resolved.Subject, resolved.Subject, nil
	}
	var sector string
	if err := json.Unmarshal(raw, &sector); err != nil || sector == "" {
		return "", "", newError(ErrorInvalidToken, 401, "access token's pairwise sector is malformed", err)
	}
	if clientOnly {
		return "", resolved.Subject, nil
	}
	internal, verr = v.mapPairwiseSubject(ctx, resolved, sector)
	if verr != nil {
		return "", "", verr
	}
	return internal, resolved.Subject, nil
}

// mapPairwiseSubject maps a self-contained access token's pairwise sub,
// derived for sector, back to the end user's internal subject, through
// Dependencies.PairwiseSubjects or else
// Dependencies.PairwiseSubjectResolver. It fails closed: without either,
// or when they can't map it, the request is refused rather than given a
// pairwise sub as its internal subject.
func (v *Verifier) mapPairwiseSubject(ctx context.Context, resolved ResolvedAccessToken, sector string) (string, *Error) {
	ctx, cancel := context.WithTimeout(ctx, pairwiseLookupTimeout)
	defer cancel()
	switch {
	case v.deps.PairwiseSubjects != nil:
		return v.lookUpPairwiseSubject(ctx, resolved, sector)
	case v.deps.PairwiseSubjectResolver != nil:
		return pairwiseResult(v.deps.PairwiseSubjectResolver.ResolveSubject(ctx, resolved.Issuer, sector, resolved.Subject))
	}
	return "", newError(ErrorServerError, 500, "access token's subject is pairwise, but this verifier can't map it back: set Dependencies.PairwiseSubjects (the OP's reversible deriver) or Dependencies.PairwiseSubjectResolver (the mapping of an OP with a one-way deriver) on the OP's own resource servers, or Config.PairwiseResolution PairwiseClientSubjectsOnly on a resource server outside the OP", nil)
}

// pairwiseLookupTimeout bounds a pairwise lookup or resolver call, as
// the server bounds its own: a store or key service that hangs fails the
// request with server_error rather than holding it open.
const pairwiseLookupTimeout = 10 * time.Second

// lookUpPairwiseSubject maps resolved's pairwise sub, derived for
// sector, back to the end user's internal subject through
// Dependencies.PairwiseSubjects, after stripping Config.PairwisePrefix.
// It fails closed: a pairwise sub is never given as the internal
// subject.
func (v *Verifier) lookUpPairwiseSubject(ctx context.Context, resolved ResolvedAccessToken, sector string) (string, *Error) {
	body, ok := strings.CutPrefix(resolved.Subject, v.cfg.PairwisePrefix.String())
	if !ok || pairwise.CheckBody(body) != nil {
		return "", newError(ErrorInvalidToken, 401, "access token's pairwise subject isn't one this server issued", nil)
	}
	return pairwiseResult(v.deps.PairwiseSubjects.LookupInternalSubject(ctx, resolved.Issuer, sector, body))
}

// pairwiseResult turns what a pairwise lookup or resolver returned into
// the internal subject, failing closed: a sub it doesn't know
// (pairwise.ErrSubjectNotFound) is invalid_token, and any other failure,
// or no subject, is server_error.
func pairwiseResult(internal string, err error) (string, *Error) {
	switch {
	case errors.Is(err, pairwise.ErrSubjectNotFound):
		return "", newError(ErrorInvalidToken, 401, "access token's pairwise subject isn't one this server issued", err)
	case err != nil:
		return "", newError(ErrorServerError, 500, "failed to look up the access token's pairwise subject", err)
	case internal == "":
		return "", newError(ErrorServerError, 500, "the pairwise subject lookup returned no subject", nil)
	}
	return internal, nil
}

// subjectKindOf reads what an access token's subject is from its
// "grant_type" claim, which the authorization server sets on client
// credentials tokens only. Any other value fails closed: the claim is
// the server's own, so one it didn't set means a token it didn't issue.
func subjectKindOf(claims map[string]json.RawMessage) (SubjectKind, *Error) {
	raw, ok := claims[token.GrantTypeClaim]
	if !ok {
		return SubjectEndUser, nil
	}
	var grantType string
	if err := json.Unmarshal(raw, &grantType); err != nil || grantType != token.ClientCredentialsGrantType {
		return 0, newError(ErrorInvalidToken, 401, "access token's grant_type is malformed", err)
	}
	return SubjectClient, nil
}
