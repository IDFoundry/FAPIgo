package client

import (
	"context"
	"crypto"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"time"
	"unicode/utf8"

	fapi "go.idfoundry.dev/fapigo"
	"go.idfoundry.dev/fapigo/internal/jarm"
	"go.idfoundry.dev/fapigo/internal/par"
	"go.idfoundry.dev/fapigo/keys"
	"go.idfoundry.dev/fapigo/storage"
)

// AuthorizationCallback is the input to Client.HandleAuthorizationResponse
// — the raw query string of the request the user agent's redirect back
// to RedirectURI carried. Passing the raw string (rather than a
// pre-parsed url.Values) means this package — not an HTTP adapter —
// detects a duplicated parameter, the same raw-request-boundary
// discipline server's FormRequest applies; see internal/par.DecodeForm.
type AuthorizationCallback struct {
	// RawQuery is the redirect URI request's query string, exactly as
	// received (net/http's r.URL.RawQuery): the authorization response's
	// own parameters, or, for a JARM response, its "response" parameter.
	RawQuery string

	// Session is the SessionHandle BeginAuthorization returned for this
	// attempt, recovered from wherever the caller bound it to the user
	// agent (see SessionHandle) — never from the callback itself.
	// Required — a callback whose "state" isn't the one BeginAuthorization
	// derived from it is rejected before its session is consumed, so a
	// callback URL delivered to a different browser, or read on its way
	// and replayed from one, can't complete someone else's flow — unless
	// Config.CallbackBinding is CallbackBindingDeviceLocalStore, for a
	// native app whose session store is its own on-device storage: see
	// that constant.
	Session SessionHandle
}

// ValidatedAuthorizationResponse is what HandleAuthorizationResponse
// returns for a successful callback. It is opaque and can only be
// constructed by HandleAuthorizationResponse — the only way to obtain
// one is to have already passed every check HandleAuthorizationResponse
// performs, so ExchangeCode can never be called with an
// unvalidated code. It is bound to the Client that validated it:
// ExchangeCode on a Client for another issuer or client ID, or with the
// zero value, fails without sending anything.
//
// It prints and logs without its code, PKCE verifier and nonce, which
// show as [REDACTED] under every fmt verb, in log/slog, and wherever a
// struct holding it in a field of its own is printed.
type ValidatedAuthorizationResponse struct {
	// issuer and clientID are the validating Client's Config.Issuer and
	// Config.ClientID: the code, PKCE verifier and redirect URI go only
	// to that issuer's token endpoint.
	issuer       string
	clientID     string
	code         fapi.Secret
	redirectURI  string
	pkceVerifier fapi.Secret
	nonce        fapi.Secret
	// maxAge is the max_age the authorization request carried, when
	// hasMaxAge: ExchangeCode checks the ID token's auth_time against it.
	maxAge    time.Duration
	hasMaxAge bool
	// openID is whether the request's scope included "openid": the
	// token response must then carry an ID token.
	openID bool
	// essentialACR is the request's essential "acr" values: the ID
	// token's acr must be one of them.
	essentialACR []string
	// resource is the request's resource indicators (RFC 8707), sent
	// again on the token request.
	resource []string
	// scope is the request's scope, which a token response omitting
	// "scope" was granted (RFC 6749 §5.1).
	scope []string
}

// CallbackResult is a closed sum type returned by
// HandleAuthorizationResponse, so a caller can't assume every callback
// carries a code and can't forget to branch on the error case.
//
// Its variants are CallbackSuccess and CallbackDenied; switch on the
// concrete type.
type CallbackResult interface {
	callbackResult()
}

// CallbackSuccess means the authorization server granted the request.
// Response must be passed to ExchangeCode to complete the flow.
type CallbackSuccess struct {
	Response ValidatedAuthorizationResponse
}

// Discriminator for CallbackResult — deliberately empty.
func (CallbackSuccess) callbackResult() {}

// CallbackDenied means the authorization server (or the resource owner,
// via the authorization server) declined the request. Code and
// Description come from the authorization server's own error response,
// restricted to RFC 6749 §4.1.2.1's character set: a malformed Code is
// rejected, and a malformed Description is dropped. Description is the
// server's own text, meant for an operator rather than as a
// user-facing message.
type CallbackDenied struct {
	Code        string
	Description string
}

// Discriminator for CallbackResult — deliberately empty.
func (CallbackDenied) callbackResult() {}

// HandleAuthorizationResponse validates an authorization callback: the
// "iss" parameter (RFC 9207 §2.4) for a plain-mode response — checked
// before anything else derived from params is trusted, including an
// "error" code, since "clients MUST NOT assume that the error
// originates from the intended authorization server" until iss itself
// checks out — the callback's binding to cb.Session (see
// AuthorizationCallback.Session), correlation state (via
// SessionStore.Consume, which also prevents the same callback being
// processed twice), issuer, JARM signature and claims when
// Config.Profile requires one, response-mode consistency with what this
// session requested, and authorization-code or error-response presence.
// A JARM response with no Session, or whose "state" isn't the Session's,
// is refused before any issuer key is resolved for it.
//
// It needs the authorization code flow configured, as BeginAuthorization
// does: on a client missing either Endpoints.Authorization or
// Dependencies.Sessions, such as one for CIBA or client credentials only
// (with or without a session store), it returns ErrorInvalidRequest
// before reading cb. An application running a Client per issuer routes
// each callback to the Client that began its flow by a value it kept
// with the session itself, such as the provider named by
// client/sessioncookie's sealed value, never by the callback's own "iss"
// or path, which whoever sends the callback chooses.
func (c *Client) HandleAuthorizationResponse(ctx context.Context, cb AuthorizationCallback) (CallbackResult, error) {
	if err := c.checkAuthorizationCodeFlow(); err != nil {
		return nil, err
	}
	params, respMode, err := c.parseCallbackParams(ctx, cb)
	if err != nil {
		return nil, err
	}

	// RFC 9207 §2.4's "iss" parameter is a plain-mode-only mechanism: a
	// JARM response has no top-level "iss" query parameter to check in
	// the first place (parseCallbackParams's jarm.Verify call already
	// cryptographically ties the response to c.cfg.Issuer via its own
	// signed "iss" claim — a strictly stronger guarantee than this plain
	// comparison), and internal/jarm's Claims parsing pops "iss" out of
	// Parameters entirely, so this check would otherwise always see it
	// as "missing" for a JARM response, regardless of the actual token.
	if respMode == responseModePlain {
		if err := c.checkAuthorizationResponseIss(params); err != nil {
			return nil, err
		}
	}

	consumed, err := c.consumeCallbackSession(ctx, cb, params, respMode)
	if err != nil {
		return nil, err
	}

	if denied, ok, err := callbackDenied(params); ok {
		if err != nil {
			return nil, err
		}
		return denied, nil
	}

	code, ok := paramString(params, "code")
	if !ok || code == "" {
		return nil, newError(ErrorInvalidResponse, "authorization response carries neither code nor error", nil)
	}

	maxAge, hasMaxAge := consumed.maxAge()
	return CallbackSuccess{Response: ValidatedAuthorizationResponse{
		issuer:       c.cfg.Issuer.String(),
		clientID:     c.cfg.ClientID.String(),
		code:         fapi.NewSecret(code),
		redirectURI:  consumed.RedirectURI,
		pkceVerifier: fapi.NewSecret(consumed.PKCEVerifier),
		nonce:        fapi.NewSecret(consumed.Nonce),
		maxAge:       maxAge,
		hasMaxAge:    hasMaxAge,
		openID:       consumed.OpenID,
		essentialACR: consumed.EssentialACR,
		resource:     consumed.Resource,
		scope:        consumed.Scope,
	}}, nil
}

// checkAuthorizationResponseIss checks a plain-mode response's "iss"
// parameter (RFC 9207 §2.4).
func (c *Client) checkAuthorizationResponseIss(params map[string]json.RawMessage) *Error {
	// A present "iss" must equal this client's configured issuer
	// exactly (simple string comparison, no normalization); an
	// absent one is only an error when the server is known to
	// support the parameter — this client can't tell that on its
	// own, so the caller states it via
	// Config.AuthorizationResponseIssPolicy.
	if iss, ok := paramString(params, "iss"); ok {
		if iss != c.cfg.Issuer.String() {
			return newError(ErrorInvalidResponse, "authorization response iss does not match expected issuer", nil)
		}
	} else if c.cfg.AuthorizationResponseIssPolicy == RequireAuthorizationResponseIss {
		return newError(ErrorInvalidResponse, "authorization response is missing iss", nil)
	}
	return nil
}

// consumeCallbackSession binds the callback to the user agent that
// began the flow, then consumes that flow's session and returns its
// record, checking it belongs to this client, hasn't expired, and
// expected a response in respMode.
func (c *Client) consumeCallbackSession(ctx context.Context, cb AuthorizationCallback, params map[string]json.RawMessage, respMode string) (sessionRecord, *Error) {
	state, _ := paramString(params, "state")
	// Bind the callback to the user agent that began the flow (RFC 9700
	// §4.7) before consuming anything: a mismatch leaves the session
	// intact for its rightful browser.
	if bindErr := c.checkCallbackBinding(cb, state); bindErr != nil {
		return sessionRecord{}, bindErr
	}

	consumed, consumeErr := c.deps.Sessions.Consume(ctx, storage.SessionConsumption{State: state})
	if consumeErr != nil {
		// A store that couldn't answer says nothing about the session,
		// which may still be good: that is this client's failure, not a
		// callback to refuse.
		if storeUnavailable(consumeErr) {
			return sessionRecord{}, newError(ErrorInternal, "the session store couldn't be read", consumeErr)
		}
		return sessionRecord{}, newError(ErrorInvalidSession, "session is invalid, expired, or already used", consumeErr)
	}
	// A session belongs to the client that began it: its issuer and its
	// client ID. An application running several clients over a shared
	// SessionStore — one per issuer, or several registrations at one
	// issuer — routes each callback to a client itself; a callback
	// routed to the wrong one must not complete another client's flow
	// with that flow's PKCE verifier and nonce. A callback routed to
	// another issuer's client is normally refused before Consume,
	// leaving the session for the right client: its "iss" (or JARM
	// response's signed iss) names the other issuer, and a JARM
	// response's signed aud names the other client. A plain-mode
	// response carries no client identifier, so one routed to another
	// client at the same issuer — or one without "iss", under
	// TolerateAbsentAuthorizationResponseIss — gets this far and is
	// refused here, having spent the session: SessionStore has no read
	// that doesn't consume, so the user signs in again.
	record, decodeErr := decodeSessionRecord(consumed.Record)
	if decodeErr != nil {
		return sessionRecord{}, newError(ErrorInternal, "session record is missing or unreadable", decodeErr)
	}
	if record.Issuer != c.cfg.Issuer.String() {
		return sessionRecord{}, newError(ErrorInvalidSession, "session was begun by a client for a different issuer", nil)
	}
	if record.ClientID != c.cfg.ClientID.String() {
		return sessionRecord{}, newError(ErrorInvalidSession, "session was begun by a different client", nil)
	}
	now := c.deps.Clock.Now()
	if !now.Before(consumed.ExpiresAt) {
		return sessionRecord{}, newError(ErrorInvalidSession, "session has expired", nil)
	}
	if respMode != record.ResponseMode {
		return sessionRecord{}, newError(ErrorInvalidResponse, "authorization response arrived in an unexpected mode", nil)
	}
	return record, nil
}

// storeUnavailable reports whether err is a store failing to answer
// rather than answering no: it wraps storage.ErrStoreUnavailable, or a
// cancelled or timed-out context, as package server and package
// resource read a store's error.
func storeUnavailable(err error) bool {
	return errors.Is(err, storage.ErrStoreUnavailable) || errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded)
}

// checkCallbackBinding refuses a callback whose "state" is state unless
// it is bound to the user agent that began its flow (RFC 9700 §4.7):
// state must be the one BeginAuthorization derived from cb.Session, the
// handle that user agent kept (stateForHandle), compared in constant
// time. Under CallbackBindingDeviceLocalStore a callback may come
// without a Session: the store holds only this app's sessions, so one
// found by the callback's state is this app's. It reads and changes
// nothing, so a refused callback leaves the session for its rightful
// user agent.
func (c *Client) checkCallbackBinding(cb AuthorizationCallback, state string) *Error {
	if state == "" {
		return newError(ErrorInvalidRequest, "callback is missing state", nil)
	}
	if cb.Session.value.IsZero() {
		if c.cfg.CallbackBinding == CallbackBindingDeviceLocalStore {
			return nil
		}
		return newError(ErrorInvalidRequest, "callback is not bound to a session: pass the SessionHandle kept with this user agent as AuthorizationCallback.Session (client/sessioncookie keeps it for a browser)", nil)
	}
	if subtle.ConstantTimeCompare([]byte(state), []byte(stateForHandle(cb.Session.value.Reveal()))) != 1 {
		return newError(ErrorInvalidRequest, "callback state does not match this user agent's session", nil)
	}
	return nil
}

// callbackDenied returns the authorization server's error response, if
// params is one (ok), and an error if its error code is malformed.
func callbackDenied(params map[string]json.RawMessage) (CallbackResult, bool, *Error) {
	errCode, ok := paramString(params, "error")
	if !ok || errCode == "" {
		return nil, false, nil
	}
	if !isErrorText(errCode) {
		return nil, true, newError(ErrorInvalidResponse, "authorization error response has a malformed error code", nil)
	}
	errDesc, _ := paramString(params, "error_description")
	if !isErrorText(errDesc) {
		errDesc = ""
	}
	return CallbackDenied{Code: errCode, Description: errDesc}, true, nil
}

// parseCallbackParams extracts the authorization response parameters
// from cb, either directly from its query parameters (plain mode) or
// from a verified JARM response's claims (message-signing mode) —
// selecting which by Config.Profile, never by which shape cb happens to
// contain, so a plain-mode response can't be substituted for a
// message-signed one. A JARM response cb's Session can't accept is
// refused before any issuer key is resolved for it.
func (c *Client) parseCallbackParams(ctx context.Context, cb AuthorizationCallback) (map[string]json.RawMessage, string, *Error) {
	form, err := par.DecodeForm([]byte(cb.RawQuery))
	if err != nil {
		return nil, "", newError(ErrorInvalidRequest, "callback query is malformed or contains a duplicated parameter", err)
	}

	if c.cfg.Profile != ProfileFAPISecurityWithMessageSigning {
		return plainCallbackParams(form)
	}

	responseJWT := form["response"]
	if responseJWT == "" {
		return nil, "", newError(ErrorInvalidResponse, "callback is missing a signed response", nil)
	}
	resp, err := jarm.Parse(responseJWT)
	if err != nil {
		return nil, "", newError(ErrorInvalidResponse, "malformed authorization response", err)
	}
	// Refuse a response cb's Session can't accept (no Session where one
	// is required, or a state that isn't the Session's) before resolving
	// a key or checking a signature for it, so a forged one costs no
	// verification. Its state is unverified here, but it only ever
	// refuses: the signature covers it, so a response refused here would
	// fail verification, or the same check of its verified state in
	// consumeCallbackSession, anyway.
	rawState, _ := resp.Parameter("state")
	unverifiedState, _ := decodeJSONString(rawState)
	if bindErr := c.checkCallbackBinding(cb, unverifiedState); bindErr != nil {
		return nil, "", bindErr
	}

	alg, algErr := acceptSignedWith("authorization response", resp.Algorithm(), c.cfg.Algorithms.JARM, c.cfg.Algorithms.JARMAlgorithms, "JARM", "authorization_signed_response_alg")
	if algErr != nil {
		return nil, "", algErr
	}
	policy := jarm.VerifyPolicy{
		ExpectedIssuer: c.cfg.Issuer.String(), ExpectedAudience: c.cfg.ClientID.String(),
		Algorithm: alg, Now: c.deps.Clock.Now(),
		MaxLifetime: c.cfg.Limits.MaxJARMResponseLifetime, MaxClockSkew: c.cfg.Limits.MaxClockSkew,
	}
	var verified jarm.VerifiedResponse
	verifyErr := c.verifyIssuerSigned(ctx, "authorization response", keys.JARMVerification, alg, resp.KeyID(), func(pub crypto.PublicKey) (err error) {
		verified, err = resp.Verify(pub, policy)
		return err
	})
	if verifyErr != nil {
		return nil, "", verifyErr
	}

	return verified.Parameters, responseModeJARM, nil
}

// plainCallbackParams is parseCallbackParams for a plain-mode response:
// the callback query's own parameters, from its decoded form, each as
// the JSON string it is.
func plainCallbackParams(form map[string]string) (map[string]json.RawMessage, string, *Error) {
	params := make(map[string]json.RawMessage, len(form))
	for k, v := range form {
		// json.Marshal would replace invalid UTF-8 with U+FFFD, so two
		// different values (two codes, say) would read back as one.
		// Refused instead, as this client's JOSE and UserInfo decoding
		// refuses what it can't represent losslessly.
		if !utf8.ValidString(k) || !utf8.ValidString(v) {
			return nil, "", newError(ErrorInvalidRequest, "callback query contains a parameter that isn't valid UTF-8", nil)
		}
		encoded, _ := json.Marshal(v)
		params[k] = encoded
	}
	return params, responseModePlain, nil
}

func paramString(params map[string]json.RawMessage, key string) (string, bool) {
	raw, ok := params[key]
	if !ok {
		return "", false
	}
	return decodeJSONString(raw)
}

// decodeJSONString decodes raw as a JSON string, reporting whether it is
// one.
func decodeJSONString(raw json.RawMessage) (string, bool) {
	var s string
	if err := json.Unmarshal(raw, &s); err != nil {
		return "", false
	}
	return s, true
}
