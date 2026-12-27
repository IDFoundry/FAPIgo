package server

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"time"

	fapi "go.idfoundry.dev/fapigo"
	"go.idfoundry.dev/fapigo/internal/conformancehook"
	"go.idfoundry.dev/fapigo/internal/httperror"
	"go.idfoundry.dev/fapigo/internal/par"
	"go.idfoundry.dev/fapigo/internal/redact"
	"go.idfoundry.dev/fapigo/storage"
)

// AuthorizationAction is a closed sum type returned by BeginAuthorization,
// so a caller can never mistake one outcome for another — in particular,
// an unvalidated redirect_uri or an unrecognized request_uri produces a
// LocalErrorResponse, never something that looks like a normal redirect.
//
// Its variants are InteractionRequired, RedirectResponse and
// LocalErrorResponse; switch on the concrete type.
type AuthorizationAction interface {
	authorizationAction()
}

// InteractionRequired means the embedding application must authenticate
// the resource owner (and obtain consent) before authorization can
// proceed. Handle must be passed back to CompleteAuthorization once that
// interaction concludes. It prints and logs with its Handle as
// [REDACTED].
type InteractionRequired struct {
	Handle      InteractionHandle
	Interaction InteractionRequest

	// ExpiresAt is when Handle expires (Limits.InteractionLifetime from
	// now, by Dependencies.Clock): CompleteAuthorization refuses it after
	// that, so whatever carries the interaction until then — a cookie, a
	// session — can expire with it. It may be after the pushed request's
	// own expiry: see Limits.InteractionLifetime.
	ExpiresAt time.Time
}

// Discriminator for AuthorizationAction — deliberately empty.
func (InteractionRequired) authorizationAction() {}

// RedirectResponse means the caller should redirect the browser to
// Destination directly, with no further interaction — e.g. a
// pre-existing session satisfies the request. It is reserved: no
// current code path constructs it, so a handler's case for it can't be
// exercised yet. It exists now because it is part of
// BeginAuthorization's documented outcome space, and adding it later
// would be a breaking change to callers that type-switch on
// AuthorizationAction. Handle it as a plain redirect to Destination (a
// field here, unlike AuthorizationRedirect's Destination method).
// Printed or logged itself, it shows Destination as
// AuthorizationRedirect does, without its query's values. The field
// itself is the full URL, an exported fapi.URL, so unlike
// AuthorizationRedirect's, it prints whole, code included, wherever
// fmt's reflection fallback reaches it (a RedirectResponse in an
// unexported field, or under %p and %w) and through encoding/json.
type RedirectResponse struct {
	Destination fapi.URL
}

// Discriminator for AuthorizationAction — deliberately empty.
func (RedirectResponse) authorizationAction() {}

// LocalErrorResponse means the caller must render a local error rather
// than redirect anywhere — the request could not be validated well
// enough to trust any redirect destination. Render it with
// Error.WriteText (or Code and PublicDescription in a page of your
// own); never Error.Error(), which carries internal causes.
type LocalErrorResponse struct {
	Error *Error
}

// Discriminator for AuthorizationAction — deliberately empty.
func (LocalErrorResponse) authorizationAction() {}

// BeginAuthorizationRequest is the input to Server.BeginAuthorization —
// the request_uri and client_id query parameters presented at the
// authorization endpoint.
type BeginAuthorizationRequest struct {
	RequestURI string
	ClientID   fapi.ClientID

	// Request is the request parameter (a request object, OIDC Core
	// §6.1) the authorization request carried, if any. This server takes
	// request objects only at the pushed authorization request
	// endpoint, so one sent here without a request_uri is refused with
	// ErrorRequestNotSupported; beside a request_uri it's ignored, like
	// any other parameter but client_id (RFC 9126 §4).
	// BeginAuthorizationRequestFromHTTP sets it.
	Request string
}

// BeginAuthorization redeems a request_uri previously obtained from
// PushAuthorizationRequest and returns what the caller should do next.
// Every outcome — including one this package cannot safely redirect
// for — is represented in the returned AuthorizationAction; the error
// return is reserved for failures outside the request itself (e.g.
// context cancellation propagating from a dependency).
//
// The request_uri is a bearer value in the front channel until the
// interaction completes: anyone who holds it while it's live can begin
// an interaction for the client's pushed request, and complete it as
// themselves (FAPI 2.0 Security Profile §6.4). BeginAuthorization
// accepts a request_uri more than once — a browser reloading or
// prefetching the page must not use it up (§5.3.2.2 Note 3) — but only
// one interaction for it can ever complete, and at most
// maxInteractionsPerRequestURI can begin: each stores its own copy of
// the pushed request until it expires, so beyond that the request_uri
// is refused with ErrorInvalidRequestURI. Keep it out of anything a
// third party can read: serve the login page with
// "Referrer-Policy: no-referrer" and no third-party resources, and don't
// log full authorization request URLs.
//
// The interactions are counted in Dependencies.Replay, in the namespace
// "server:authorization-interaction", so the bound holds across
// instances. Nobody has authenticated at the authorization endpoint, so
// before counting one BeginAuthorization asks
// Dependencies.PushedRequestLookup, when it's set, whether the
// request_uri can be begun at all: one that is unknown, expired, already
// used or presented with another client_id is refused with
// ErrorInvalidRequestURI, as the store would refuse it, and leaves
// nothing behind. Without the lookup, each such request leaves a record
// in Dependencies.Replay until it expires: set it, and rate-limit the
// authorization endpoint. A lookup that couldn't answer is an
// ErrorServerError LocalErrorResponse, as a store that couldn't is.
func (s *Server) BeginAuthorization(ctx context.Context, req BeginAuthorizationRequest) (AuthorizationAction, error) {
	// Until it matches the client that pushed the request (below), the
	// query's client_id is only what the browser claims: those failures
	// are audited with no client (AuditEvent.ClientID), never with this
	// unverified value, which could carry anything into an audit log.
	reference, refusal := beginReference(req)
	if refusal != nil {
		return s.beginFail(ctx, "", refusal), nil
	}

	now := s.deps.Clock.Now()
	handleExpiresAt := now.Add(s.cfg.Limits.InteractionLifetime)
	referenceKey := parReferenceKey(s.cfg.Issuer.String(), req.ClientID, reference)
	if unusable := s.refuseUnusableRequestURI(ctx, req.ClientID, referenceKey, now); unusable != nil {
		return s.beginFail(ctx, "", unusable), nil
	}
	// Only once the lookup, when set, has let the request_uri through: a
	// request_uri it refuses reads nothing from Random either.
	handle, err := generateInteractionHandle(s.deps.Random)
	if err != nil {
		return s.beginFail(ctx, "", newError(ErrorServerError, 500, "failed to generate interaction handle", err)), nil
	}
	if slotErr := s.claimInteractionSlot(ctx, referenceKey, now); slotErr != nil {
		return s.beginFail(ctx, "", slotErr), nil
	}
	// Keyed by this server's issuer and the client_id presented with it
	// (parReferenceKey), a request_uri presented with another client_id,
	// or pushed to a server of another issuer sharing the store, is
	// unknown to the store, and one the store finds expired at now is
	// refused there: none mints an interaction record.
	pushed, err := s.deps.Transactions.BeginAuthorization(ctx, storage.BeginAuthorizationTransaction{
		Reference:       referenceKey,
		Handle:          interactionHandleKey(s.cfg.Issuer.String(), handle),
		HandleExpiresAt: handleExpiresAt,
		Now:             now,
	})
	if err != nil {
		return s.beginFail(ctx, "", storeFailure(ctx, err, "failed to look up the pushed authorization request", newError(ErrorInvalidRequestURI, 400, "request_uri is invalid, expired, or already used", err))), nil
	}

	// Backstops: a store keying by Reference can't return another
	// client's request, nor (keeping to its contract) an expired one.
	if pushed.ClientID != req.ClientID {
		return s.beginFail(ctx, "", newError(ErrorInvalidRequestURI, 400, "client_id does not match the pushed authorization request", nil)), nil
	}
	if !now.Before(pushed.ExpiresAt) {
		return s.beginFail(ctx, req.ClientID, newError(ErrorInvalidRequestURI, 400, "request_uri has expired", nil)), nil
	}
	// Resolved again, not carried over from the pushed request: the
	// consent screen needs its display details, and a client that has
	// since stopped resolving (e.g. a federation member whose Trust Chain
	// no longer holds) shouldn't be consented to.
	client, err := s.deps.Clients.ResolveClient(ctx, req.ClientID)
	if err != nil {
		if storeUnavailable(ctx, err) {
			return s.beginFail(ctx, req.ClientID, newError(ErrorServerError, 500, "failed to look up the client", err)), nil
		}
		return s.beginFail(ctx, req.ClientID, newError(ErrorUnauthorizedClient, 400, "client is no longer registered", err)), nil
	}

	request, err := s.decodeOwnRequestRecord(pushed.Request)
	if err != nil {
		return s.beginFail(ctx, req.ClientID, recordFailure(err, newError(ErrorInvalidRequestURI, 400, "request_uri is invalid, expired, or already used", nil), "pushed authorization request")), nil
	}

	interaction, err := s.authorizationInteraction(client, request)
	if err != nil {
		return s.beginFail(ctx, req.ClientID, newError(ErrorServerError, 500, "stored extension parameters no longer validate", err)), nil
	}

	action := InteractionRequired{
		Handle:      InteractionHandle{value: redact.MakeHandle(handle)},
		Interaction: interaction,
		ExpiresAt:   handleExpiresAt,
	}
	s.audit(ctx, AuditEventBeginAuthorization, req.ClientID, AuditOutcomeSuccess, "")
	return action, nil
}

// beginReference returns the reference of the request_uri req presents,
// or why BeginAuthorization can't begin anything from req: a request
// object without a request_uri, a request_uri this server didn't issue,
// or no client_id.
func beginReference(req BeginAuthorizationRequest) (string, *Error) {
	if req.RequestURI == "" && req.Request != "" {
		// OIDC Core §6.1: an OP that doesn't support the request
		// parameter here answers request_not_supported.
		return "", newError(ErrorRequestNotSupported, 400, "the request parameter is not supported at the authorization endpoint: push the request object (RFC 9126)", nil)
	}
	reference, ok := par.SplitRequestURI(req.RequestURI)
	if !ok {
		return "", newError(ErrorInvalidRequest, 400, "request_uri is not recognized", nil)
	}
	if req.ClientID == "" {
		return "", newError(ErrorInvalidRequest, 400, "client_id is required", nil)
	}
	return reference, nil
}

// authorizationInteraction is the InteractionRequest for request, a
// pushed request from client, as BeginAuthorization and
// LookupInteraction return it.
func (s *Server) authorizationInteraction(client storage.RegisteredClient, request requestRecord) (InteractionRequest, error) {
	extensions, err := s.interactionExtensions(request.Parameters, coreAuthorizationParameters, request.ExtensionSource)
	if err != nil {
		return InteractionRequest{}, err
	}
	interaction := s.interactionRequestFrom(client.ID(), request.Parameters)
	interaction.RequiredSubject = request.requiredSubjectForApplication()
	interaction.ClientDisplay = client.Display()
	interaction.Extensions = extensions
	interaction.Resources = slices.Clone(request.Resources)
	return interaction, nil
}

func (s *Server) interactionRequestFrom(clientID fapi.ClientID, params map[string]json.RawMessage) InteractionRequest {
	var scopes []string
	if scope, err := jsonString(params, "scope"); err == nil && scope != "" {
		scopes = strings.Fields(scope)
	}

	var hint LoginHint
	if raw, ok := params["login_hint"]; ok {
		if v, err := jsonStringValue(raw); err == nil {
			hint = LoginHint(v)
		}
	}

	// Validated at the pushed authorization request, so an error here
	// can't happen; ignoring it leaves HasMaxAge false.
	maxAge, hasMaxAge, _ := requestedMaxAge(params)
	prompt, _ := requestedPrompt(params)
	essentialACR, _ := essentialACRValues(params)
	// Validated against the client's registration at the pushed
	// authorization request; parsed here only for display.
	var redirectURI fapi.URL
	if raw, err := jsonString(params, "redirect_uri"); err == nil {
		redirectURI, _ = fapi.ParseRedirectURL(raw, fapi.AllowLoopbackHTTP(), fapi.AllowPrivateUseScheme())
	}

	return InteractionRequest{
		ClientID:             clientID,
		Scope:                scopes,
		Hints:                AuthenticationHints{LoginHint: hint},
		ACRValues:            requestedACRValues(params),
		EssentialACRValues:   essentialACR,
		MaxAge:               maxAge,
		HasMaxAge:            hasMaxAge,
		Prompt:               prompt,
		UILocales:            requestedLocales(params, "ui_locales"),
		ClaimsLocales:        requestedLocales(params, "claims_locales"),
		Display:              requestedDisplay(params),
		AuthorizationDetails: rarValuesFromStoredParameters(s.cfg.RAR, params),
		RequestedClaims:      requestedClaimsFrom(params),
		RedirectURI:          redirectURI,
	}
}

func (s *Server) beginFail(ctx context.Context, clientID fapi.ClientID, err *Error) AuthorizationAction {
	s.auditFailure(ctx, AuditEventBeginAuthorization, clientID, auditedGrant{}, err)
	return LocalErrorResponse{Error: err}
}

// buildAuthorizationErrorRedirect builds the standard OAuth/FAPI
// authorization-error response — query parameters for plain profiles,
// a signed JARM response under ProfileFAPISecurityWithMessageSigning —
// for redirect.Client at redirect.RedirectURI, carrying its ErrorCode,
// Description and State (State may be empty, and is simply omitted from
// the response when it is).
//
// It is not part of this package's API: this module's conformance
// binary reaches it through internal/conformancehook. The OpenID
// Foundation conformance suite can only verify a validation failure
// that is delivered by redirect, never the content of a locally
// rendered page, which is what BeginAuthorization's LocalErrorResponse
// asks for. Ordinary FAPI clients have no such need — a rendered local
// error page is a perfectly good, safe outcome for a human in a browser
// — so BeginAuthorization itself is deliberately unaware of it.
//
// Unlike BeginAuthorization, which never itself returns a redirect
// destination it hasn't established as trustworthy from the request
// under validation, its whole purpose is to build one from a
// RedirectURI the caller obtained some other way — so it checks
// RedirectURI against Client.HasRedirectURI itself (a client may have
// more than one registered redirect URI; any exact match is accepted)
// and, if it isn't one of Client's own (or isn't an acceptable redirect
// destination for this client, as a pushed authorization request would
// have required), returns an *Error with ErrorInvalidRequest rather
// than building a destination. That check is what makes it safe to
// call at all: without it, it would hand back a signed or
// query-parameter redirect to anywhere the caller named, reintroducing
// the open-redirect risk BeginAuthorization's LocalErrorResponse exists
// to avoid.
//
// Under AssuranceProduction it refuses, with ErrorServerError, to build
// anything. The redirect it builds happens before any user has
// authenticated, from a request nobody pushed, which RFC 9700 §4.11.2
// forbids: the authorization server "MUST always authenticate the user
// first ... before redirecting the user", since any client — one
// registered automatically through OpenID Federation, say — can
// register its own phishing page as a redirect URI and use the server
// to bounce users there.
func (s *Server) buildAuthorizationErrorRedirect(ctx context.Context, redirect conformancehook.AuthorizationErrorRedirect) (fapi.URL, error) {
	client := redirect.Client
	if s.cfg.Assurance == AssuranceProduction {
		return fapi.URL{}, newError(ErrorServerError, 500, "an authorization error redirect before the user has authenticated is refused under AssuranceProduction (RFC 9700 section 4.11.2)", nil)
	}
	if !client.HasRedirectURI(redirect.RedirectURI) {
		return fapi.URL{}, newError(ErrorInvalidRequest, 400, "redirect_uri is not registered for this client", nil)
	}
	// What the pushed authorization request would have held it to: this
	// redirect never went through one.
	if _, err := s.parseRedirectURI(client, redirect.RedirectURI); err != nil {
		return fapi.URL{}, newError(ErrorInvalidRequest, 400, "redirect_uri is not an acceptable redirect destination", err)
	}
	if !httperror.IsErrorText(redirect.ErrorCode) {
		return fapi.URL{}, newError(ErrorServerError, 500, "errorCode is not RFC 6749 error text", nil)
	}
	params := map[string]string{"error": redirect.ErrorCode, "state": redirect.State}
	// Dropped, as NewError drops one, when outside RFC 6749 §4.1.2.1's
	// error_description characters.
	if httperror.IsErrorText(redirect.Description) {
		params["error_description"] = redirect.Description
	}
	dest, jarmKey, buildErr := s.buildAuthorizationResponse(ctx, client, redirect.RedirectURI, params)
	if buildErr != nil {
		return fapi.URL{}, buildErr
	}
	s.auditDetailed(ctx, AuditEventBeginAuthorization, client.ID(), AuditOutcomeFailure, redirect.ErrorCode, auditDetails{keys: auditKeys{issued: jarmKey}, cause: auditCause(redirect.Description)})
	return dest, nil
}

func init() {
	conformancehook.BuildAuthorizationErrorRedirect = func(ctx context.Context, srv any, redirect conformancehook.AuthorizationErrorRedirect) (fapi.URL, error) {
		s, ok := srv.(*Server)
		if !ok || s == nil {
			return fapi.URL{}, newError(ErrorServerError, 500, "srv is not a *server.Server", nil)
		}
		return s.buildAuthorizationErrorRedirect(ctx, redirect)
	}
}

// checkRedirectURIStillRegistered checks, as an interaction completes,
// that redirectURI — validated against the client's registration when
// the request was pushed — is still one of clientID's: a redirect URI
// removed since, because its host changed hands say, must not receive
// a code or an error. Either way the caller renders the failure
// locally. It returns the client's current registration, which the
// response to that redirect URI is built for.
func (s *Server) checkRedirectURIStillRegistered(ctx context.Context, clientID fapi.ClientID, redirectURI string) (storage.RegisteredClient, *Error) {
	client, err := s.deps.Clients.ResolveClient(ctx, clientID)
	if err != nil {
		if storeUnavailable(ctx, err) {
			return storage.RegisteredClient{}, newError(ErrorServerError, 500, "failed to look up the client", err)
		}
		return storage.RegisteredClient{}, newError(ErrorUnauthorizedClient, 400, "client is no longer registered", err)
	}
	if !client.HasRedirectURI(redirectURI) {
		return storage.RegisteredClient{}, newError(ErrorInvalidRequest, 400, "redirect_uri is no longer registered for this client", nil)
	}
	return client, nil
}

// requestDeclinedDescription is a DenyLocally's public description when
// its reason can't be one.
const requestDeclinedDescription = "the request was declined"

// localDenial is DenyLocally's outcome: access_denied, rendered by the
// application, with reason as its public description when it is RFC
// 6749 error text, and otherwise as its cause, for logs and the audit
// event alone.
func localDenial(reason string) *Error {
	switch {
	case reason == "":
		return newError(ErrorAccessDenied, 403, requestDeclinedDescription, nil)
	case !httperror.IsErrorText(reason):
		return newError(ErrorAccessDenied, 403, requestDeclinedDescription, errors.New(reason))
	}
	return newError(ErrorAccessDenied, 403, reason, nil)
}
