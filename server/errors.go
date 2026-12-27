package server

import (
	"errors"
	"net/http"

	"go.idfoundry.dev/fapigo/internal/httperror"
)

// ErrorCode is a closed set of OAuth error codes (RFC 6749 §5.2, RFC
// 9126) this server's public methods return.
type ErrorCode string

const (
	ErrorInvalidRequest ErrorCode = "invalid_request"

	// ErrorInvalidClient is RFC 6749 §5.2's error code for client
	// authentication that failed. Its description says what the client is
	// missing: "unknown client" for a client_id nobody registered, or
	// which credential a registered client must send. So anyone who names
	// a client_id learns whether it is registered, and whether for a
	// certificate. That is deliberate: a client identifier "is not a
	// secret" (RFC 6749 §2.2) and authenticates nobody, while a client
	// told only that its authentication failed can't tell a wrong
	// client_id from a missing certificate.
	ErrorInvalidClient ErrorCode = "invalid_client"

	ErrorInvalidRequestObject ErrorCode = "invalid_request_object"
	ErrorInvalidGrant         ErrorCode = "invalid_grant"
	ErrorInvalidScope         ErrorCode = "invalid_scope"
	ErrorUnsupportedGrantType ErrorCode = "unsupported_grant_type"
	ErrorServerError          ErrorCode = "server_error"

	// ErrorUnauthorizedClient is RFC 6749 §5.2's own error code for a
	// client that authenticated successfully but is not permitted to
	// use the grant type it requested — as distinct from
	// ErrorInvalidClient (authentication itself failed) and
	// ErrorUnsupportedGrantType (this server doesn't support the grant
	// type at all, for any client). Used by
	// RequestClientCredentialsToken when the authenticated client's own
	// storage.RegisteredClient.AllowsClientCredentialsGrant() is false.
	ErrorUnauthorizedClient ErrorCode = "unauthorized_client"

	// ErrorUnsupportedResponseType is RFC 6749 §4.1.2.1's error code for
	// an authorization request whose response_type this server doesn't
	// support: anything but "code". A request with no response_type at
	// all is ErrorInvalidRequest.
	ErrorUnsupportedResponseType ErrorCode = "unsupported_response_type"

	// ErrorUnsupportedTokenType is RFC 7009 §2.2.1's error code for a
	// token RevokeToken can't revoke: a live access token issued to the
	// requesting client. An expired one is answered 200, as an invalid
	// token (RFC 7009 §2.2).
	ErrorUnsupportedTokenType ErrorCode = "unsupported_token_type"

	// ErrorInvalidRequestURI is RFC 9101 §7's error code for
	// a request_uri the authorization endpoint cannot use — unknown,
	// already consumed by a completed interaction, expired, or pushed
	// by a different client than the one now presenting it — as
	// distinct from ErrorInvalidRequest, which covers everything else
	// wrong with an authorization request (missing client_id, a
	// malformed request_uri reference that doesn't even parse, etc.).
	ErrorInvalidRequestURI ErrorCode = "invalid_request_uri"

	// ErrorRequestNotSupported is OpenID Connect Core §3.1.2.6's error
	// for an authorization request carrying the "request" parameter at
	// an OP that doesn't take it there (§6.1): this server takes request
	// objects only at the pushed authorization request endpoint.
	ErrorRequestNotSupported ErrorCode = "request_not_supported"

	// ErrorUseDPoPNonce indicates a DPoP proof presented to the PAR or
	// token endpoint was otherwise valid but carried no nonce, or one
	// this server didn't just issue (unknown, already consumed, or
	// expired) — RFC 9449 §8's own error value, distinct from
	// ErrorInvalidGrant/ErrorInvalidRequest (the request itself is
	// fine; the caller just needs to retry with the nonce this error's
	// own Nonce method returns). Only ever returned when
	// Dependencies.Nonces is configured.
	ErrorUseDPoPNonce ErrorCode = "use_dpop_nonce"

	// ErrorAuthorizationPending indicates a CIBA token-endpoint poll for
	// an auth_req_id that has not yet been decided (CIBA §11) — the
	// request itself is fine; the caller should simply poll again after
	// waiting the configured interval.
	ErrorAuthorizationPending ErrorCode = "authorization_pending"

	// ErrorSlowDown indicates a CIBA token-endpoint poll arrived sooner
	// than the configured interval since the previous poll for the same
	// auth_req_id (CIBA §11) — RFC 8628's own error value for this
	// condition, reused by CIBA.
	ErrorSlowDown ErrorCode = "slow_down"

	// ErrorExpiredToken indicates a CIBA token-endpoint poll for an
	// auth_req_id whose own expiry has passed, regardless of whether a
	// decision was ever recorded (CIBA §11). CompleteBackchannelAuthentication
	// also returns it for a decision made after that expiry.
	ErrorExpiredToken ErrorCode = "expired_token"

	// ErrorAccessDenied indicates the end user (or the application, on
	// their behalf) declined to authorize a CIBA request. Unlike the
	// browser-based flow, where a denial is always delivered as a
	// redirect query parameter and never as a *Error (see
	// AuthorizationResult), CIBA's token endpoint has no redirect to
	// carry it in, so this is a real ErrorCode. The backchannel
	// authentication endpoint refuses with it too, with HTTP 403 (CIBA
	// §13), a request past a cap on its end user's pending requests
	// (Limits.MaxPendingBackchannelAuthenticationRequests).
	ErrorAccessDenied ErrorCode = "access_denied"

	// ErrorInvalidBindingMessage indicates a CIBA backchannel
	// authentication request's binding_message (CIBA §7.1) is not one
	// this server can display to an end user as the short,
	// human-scannable transaction-interlocking identifier the protocol
	// intends — see isAcceptableBindingMessage's own doc comment. CIBA
	// §13 lists invalid_binding_message as exactly this rejection's own
	// error code.
	ErrorInvalidBindingMessage ErrorCode = "invalid_binding_message"

	// ErrorInvalidDPoPProof is RFC 9449 §5's error for a DPoP proof that
	// fails the checks of its §4.3: "If the DPoP proof is invalid, the
	// authorization server issues an error response per Section 5.2 of
	// [RFC6749] with invalid_dpop_proof as the value of the error
	// parameter". A missing proof is invalid_request instead.
	ErrorInvalidDPoPProof ErrorCode = "invalid_dpop_proof"

	// ErrorUnknownUserID and ErrorExpiredLoginHintToken are CIBA §13's
	// codes for a backchannel authentication request whose hint names
	// no end user this server can ask, or whose login_hint_token has
	// expired — decided by Dependencies.BackchannelHints; see
	// BackchannelHintChecker.
	ErrorUnknownUserID         ErrorCode = "unknown_user_id"
	ErrorExpiredLoginHintToken ErrorCode = "expired_login_hint_token"

	// ErrorInvalidAuthorizationDetails is RFC 9396 §6/§14.6's dedicated
	// error code for an "authorization_details" entitlement decision —
	// as distinct from a structural failure (unregistered type, wrong
	// shape), which PAR and CIBA continue to report as
	// ErrorInvalidRequest/ErrorInvalidRequestObject, an existing,
	// shipped choice this doesn't revisit. Used by every RARPolicy
	// rejection this package has: RequestClientCredentialsToken's own
	// Dependencies.ClientCredentialsRARPolicy check (RFC 9396 §6's "the
	// AS refuses the request with the error code
	// invalid_authorization_details (similar to invalid_scope)"), and
	// the Authorization Code and CIBA grants' own request-time
	// Dependencies.AuthorizationCodeRARPolicy/CIBARARPolicy checks
	// (checkExtensions/checkBackchannelExtensions) — RFC 9396 §14.6
	// registers this code for both the token and the authorization
	// endpoint, and PAR is this server's own pushed variant of the
	// latter.
	ErrorInvalidAuthorizationDetails ErrorCode = "invalid_authorization_details"

	// ErrorInvalidTarget is RFC 8707 §2's error for a "resource"
	// parameter that's malformed, unknown, or not one the client may
	// request, at PAR, the CIBA endpoint and the token endpoint.
	ErrorInvalidTarget ErrorCode = "invalid_target"

	// ErrorUseFreshAttestation is OAuth 2.0 Attestation-Based Client
	// Authentication's error (draft-ietf-oauth-attestation-based-client-auth-12
	// §7.4) for a Client Attestation that has expired, returned with
	// HTTP 400 as §7.4 says it SHOULD be: the client is otherwise who it
	// claims, and should get a new attestation from its Attester and
	// retry, rather than treat itself as unknown. It's returned only
	// once the attestation's signature has verified, wherever a client
	// authenticates by attestation, AuthenticateAttestedClient included.
	ErrorUseFreshAttestation ErrorCode = "use_fresh_attestation"
)

// Error is the error type every public Server method returns. Code and
// PublicDescription are safe to put directly into an OAuth error
// response; the underlying cause (available via Unwrap, and included in
// Error's own message) is for logs only and must never be copied into a
// public response.
type Error struct {
	code        ErrorCode
	httpStatus  int
	description string
	cause       error
	nonce       string

	// challenge is the WWW-Authenticate value WriteJSON sends, if any:
	// see Challenge.
	challenge string
}

// newError builds the *Error every Server method returns. description
// is made RFC 6749 §5.2 error_description text here (see
// httperror.Description), so no path can put a character outside
// %x20-21 / %x23-5B / %x5D-7E in a response. It must never carry
// request input: anything a client chose belongs in cause, which stays
// out of every response — see requestError.
func newError(code ErrorCode, httpStatus int, description string, cause error) *Error {
	return &Error{code: code, httpStatus: httpStatus, description: httperror.Description(description), cause: cause}
}

// detailedError is a request validation failure whose public
// description names no request input, with detail (which may, such as
// a client-chosen claim name) kept for the log-facing cause only.
type detailedError struct {
	description string
	detail      string
}

func (e *detailedError) Error() string { return e.description + ": " + e.detail }

// requestError is the 400 *Error with code for err, a request
// validation failure: its message is the public description, except a
// detailedError's, whose description alone is public and whose detail
// stays in the cause.
func requestError(code ErrorCode, err error) *Error {
	var detailed *detailedError
	if errors.As(err, &detailed) {
		return newError(code, http.StatusBadRequest, detailed.description, err)
	}
	return newError(code, http.StatusBadRequest, err.Error(), nil)
}

// NewError builds an *Error for a caller reporting an OAuth-shaped
// failure (RFC 6749 §5.2) it detected itself, before ever calling a
// Server method — the one case this package's own methods can't cover,
// since a *Error otherwise only ever comes from one of their return
// values. The usual reason: an HTTP adapter's own request routing
// rejects something (a malformed body, an unrecognized "grant_type"
// value) before it can even decide which Server method to call. No
// cause parameter, unlike the internal constructor every Server method
// itself uses — there is no underlying error to wrap for a failure the
// caller diagnosed directly, and Error's own doc comment already
// forbids putting anything but PublicDescription in a response body.
//
// code must be RFC 6749 §5.2 error text (printable ASCII without a
// double quote or backslash) and httpStatus a 4xx or 5xx status; otherwise the result is
// a 500 server_error instead, so a mistake here can't produce a
// malformed response or panic when written. A description outside the
// same character set is dropped.
func NewError(code ErrorCode, httpStatus int, description string) *Error {
	c, status, desc := httperror.Normalize(string(code), httpStatus, description, false)
	return &Error{code: ErrorCode(c), httpStatus: status, description: desc}
}

// Code returns the OAuth error code.
func (e *Error) Code() ErrorCode { return e.code }

// PublicDescription returns a short, safe-to-expose description.
func (e *Error) PublicDescription() string { return e.description }

// NextDPoPNonce returns the DPoP nonce the client should present next,
// which belongs in the response's own DPoP-Nonce header (RFC 9449 §8):
// always set when Code is ErrorUseDPoPNonce, and on a token endpoint
// error after the request's own nonce was spent, so the client's next
// request isn't challenged first. WriteJSON sends it.
func (e *Error) NextDPoPNonce() string { return e.nonce }

// Challenge returns the WWW-Authenticate header value the response
// carries, "" for none: set on the invalid_client (401) a request gets
// when it tried to authenticate with the Authorization header, which RFC
// 6749 §5.2 answers with "the WWW-Authenticate response header field
// matching the authentication scheme used by the client". WriteJSON
// sends it.
func (e *Error) Challenge() string { return e.challenge }

// HTTPStatus returns the HTTP status code an adapter should respond
// with.
func (e *Error) HTTPStatus() int { return e.httpStatus }

// Error implements the error interface. Its output includes the
// internal cause — a store's or key source's own error, say — and is
// meant for logs only: never render it to a browser or a client, in a
// response body or anywhere else. WriteJSON and WriteText write only
// Code and PublicDescription. It never quotes a Sensitive extension
// parameter's value: a refusal of one names the parameter and its type
// only (see extension.Sensitive).
func (e *Error) Error() string {
	return httperror.Message("server", string(e.code), e.description, e.cause)
}

// Unwrap returns the underlying cause, if any.
func (e *Error) Unwrap() error { return e.cause }

// WriteJSON writes e as a complete RFC 6749 §5.2 OAuth JSON error
// response to w: the DPoP-Nonce header when NextDPoPNonce is non-empty
// (RFC 9449 §8 — see NextDPoPNonce's own doc comment for when that is),
// the
// WWW-Authenticate header when Challenge is non-empty, the
// "application/json" Content-Type, e's own HTTPStatus, and a
// {"error": ..., "error_description": ...} body built from Code and
// PublicDescription — never Unwrap's cause. Every *Error this
// package's own methods return, and any built with NewError, is safe
// to pass here; there is no separate encoding step for an adapter to
// get wrong, forget a header on, or need an internal package for.
//
// Must be called before anything else writes to w — like every
// http.ResponseWriter header/status call, it has no effect once a
// prior write has already sent the response's status line.
func (e *Error) WriteJSON(w http.ResponseWriter) {
	setNoStore(w)
	if e.challenge != "" {
		w.Header().Set("WWW-Authenticate", e.challenge)
	}
	httperror.WriteJSON(w, e.nonce, "", string(e.code), e.description, e.httpStatus)
}

// WriteText writes e as a plain-text page for a browser: e's own
// HTTPStatus and a body of Code and PublicDescription — never Error's
// output or Unwrap's cause, which can carry internal detail. It's for
// the cases that must be rendered locally rather than redirected
// (LocalErrorResponse, AuthorizationLocalError), so a handler doesn't
// reach for e.Error(). It marks the response no-store. A nil e writes
// a 500 server_error, and so does a zero Error: one with no code
// writes server_error, and one whose status isn't an error status
// writes 500.
//
// Like WriteJSON, it must be called before anything else writes to w.
func (e *Error) WriteText(w http.ResponseWriter) {
	if e == nil {
		e = NewError(ErrorServerError, http.StatusInternalServerError, "")
	}
	body := string(e.code)
	if body == "" {
		body = string(ErrorServerError)
	}
	if e.description != "" {
		body += ": " + e.description
	}
	setNoStore(w)
	http.Error(w, body, httperror.Status(e.httpStatus))
}

// setNoStore marks a response that carries tokens, credentials or other
// sensitive information as uncacheable, as RFC 6749 §5.1 has an
// authorization server do: Cache-Control: no-store, and Pragma:
// no-cache for HTTP/1.0 caches.
func setNoStore(w http.ResponseWriter) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Pragma", "no-cache")
}

// WriteError writes err to w: err's own WriteJSON if err is a *Error
// (as every error this package's own methods return is), or a generic
// 500 otherwise — the one case this package can't itself produce a
// *Error for, e.g. a context cancellation surfacing from a dependency
// before this package ever got the chance to classify the failure.
// Saves every HTTP adapter from reimplementing this same
// errors.As-or-fallback dance itself.
func WriteError(w http.ResponseWriter, err error) {
	var srvErr *Error
	if errors.As(err, &srvErr) {
		srvErr.WriteJSON(w)
		return
	}
	http.Error(w, "server_error", http.StatusInternalServerError)
}
