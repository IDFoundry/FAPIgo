package resource

import (
	"errors"
	"net/http"
	"strings"

	fapi "go.idfoundry.dev/fapigo"
	"go.idfoundry.dev/fapigo/internal/httperror"
	"go.idfoundry.dev/fapigo/internal/resourceerr"
)

// ErrorCode is a closed set of error codes, matching the "error" values
// RFC 6750 §3.1 and RFC 9449 §7.1 define for a WWW-Authenticate
// challenge. Verify returns every one except ErrorInsufficientScope,
// which only the protected resource itself can decide.
type ErrorCode string

const (
	ErrorInvalidRequest ErrorCode = "invalid_request"
	ErrorInvalidToken   ErrorCode = "invalid_token"
	ErrorServerError    ErrorCode = "server_error"

	// ErrorUseDPoPNonce indicates the presented DPoP proof was otherwise
	// valid but carried no nonce, or one this verifier didn't just issue
	// (unknown, already consumed, or expired) — RFC 9449 §7.1 and §9's error
	// value, distinct from ErrorInvalidToken (the token itself is fine;
	// the caller just needs to retry with the nonce this error's own
	// Nonce method returns). Only ever returned when
	// Dependencies.Nonces is configured.
	ErrorUseDPoPNonce ErrorCode = "use_dpop_nonce"

	// ErrorInvalidDPoPProof is RFC 9449 §7.1's error for a DPoP proof
	// "deemed invalid based on the criteria of Section 4.3" — one that
	// fails verification, is replayed, or isn't the only DPoP header —
	// distinct from ErrorInvalidToken, which is about the access token.
	// Always sent in a DPoP challenge.
	ErrorInvalidDPoPProof ErrorCode = "invalid_dpop_proof"

	// ErrorInsufficientScope is RFC 6750 §3.1's "The request requires
	// higher privileges than provided by the access token", sent with
	// HTTP 403 Forbidden. Verify never returns it: a token that verifies
	// is valid, and only the protected resource knows whether it covers
	// the request — its scope, or its granted authorization_details
	// (RFC 9396). An adapter reports that with
	// NewInsufficientScopeError, which sends it with a challenge in the
	// scheme the token was presented with.
	ErrorInsufficientScope ErrorCode = "insufficient_scope"
)

// Error is the error type Verify returns. Code and PublicDescription
// are safe to put directly into a WWW-Authenticate challenge or an
// error response body; the underlying cause (available via Unwrap, and
// included in Error's own message) is for logs only and must never be
// copied into a public response.
type Error struct {
	code        ErrorCode
	httpStatus  int
	description string
	cause       error
	nonce       string
	// dpopChallenge sends the error in a DPoP challenge: set by Verify
	// for a request that used the DPoP scheme (RFC 9449 §7.2).
	dpopChallenge bool
	// dpopAlgs is the algs parameter of a DPoP challenge: the Verifier's,
	// set by Verify and NewInsufficientScopeError, or defaultDPoPAlgs
	// when empty.
	dpopAlgs string
}

// wwwAuthenticate is the challenge header (RFC 6750 §3, RFC 9449 §7.1).
const wwwAuthenticate = "WWW-Authenticate"

// noCredentials is the error for a request presenting no credentials
// this verifier accepts: 401 with an empty Code, so WriteJSON sends a
// challenge without error information (RFC 6750 §3.1). reason is for
// logs only.
func noCredentials(reason string) *Error {
	return &Error{httpStatus: 401, cause: errors.New(reason)}
}

// defaultDPoPProofAlgorithms is the set an empty
// Config.DPoPProofAlgorithms stands for.
var defaultDPoPProofAlgorithms = []fapi.SignatureAlgorithm{fapi.ES256, fapi.PS256, fapi.EdDSA, fapi.Ed25519}

// defaultDPoPAlgs is defaultDPoPProofAlgorithms as a DPoP challenge's
// algs parameter, for an Error no Verifier has set dpopAlgs on.
var defaultDPoPAlgs = algsParameter(defaultDPoPProofAlgorithms)

// algsParameter is the algs parameter of a DPoP challenge (RFC 9449
// §7.1) for a verifier accepting a DPoP proof signed with any of algs:
// their names, space-separated.
func algsParameter(algs []fapi.SignatureAlgorithm) string {
	names := make([]string, len(algs))
	for i, a := range algs {
		names[i] = a.String()
	}
	return strings.Join(names, " ")
}

func newError(code ErrorCode, httpStatus int, description string, cause error) *Error {
	return &Error{code: code, httpStatus: httpStatus, description: description, cause: cause}
}

func init() {
	resourceerr.NewWithCause = func(code string, httpStatus int, description string, cause error) error {
		c, status, desc := httperror.Normalize(code, httpStatus, description, false)
		return newError(ErrorCode(c), status, desc, cause)
	}
}

// NewError builds an *Error for a caller reporting an RFC 6750/RFC 9449
// -shaped failure it detected itself — an HTTP adapter's own request
// routing rejecting something before it ever calls Verify. Verify
// itself already refuses a malformed Authorization header, and more
// than one DPoP header when VerifyRequest.DPoPProofs carries them all
// (DPoPProofsFromHTTP). Mirrors server.NewError.
//
// code must be RFC 6750 §3 error text (printable ASCII without a double
// quote or backslash), or empty for a request presenting no credentials
// (see Code) — which is only ever a 401 — and httpStatus a 4xx or 5xx
// status; otherwise the result
// is a 500 server_error instead, so a mistake here can't inject into
// the WWW-Authenticate challenge or panic when written. A description
// outside the same character set is dropped.
//
// An error built here is sent with a Bearer challenge. To refuse a
// verified token for the request it was presented with — a scope or
// authorization_details it doesn't cover — use NewInsufficientScopeError,
// which matches the challenge to the token's scheme.
func NewError(code ErrorCode, httpStatus int, description string) *Error {
	c, status, desc := httperror.Normalize(string(code), httpStatus, description, true)
	return &Error{code: ErrorCode(c), httpStatus: status, description: desc}
}

// NewInsufficientScopeError builds the 403 insufficient_scope error
// (RFC 6750 §3.1) for a request Verify accepted as authz but whose
// token doesn't cover what it asks for. Its challenge uses the scheme
// the request presented the token with, as RFC 9449 §7.1 asks: DPoP for
// a DPoP-bound token, Bearer otherwise. It carries authz.NextDPoPNonce,
// which WriteJSON sends as DPoP-Nonce, so the client's next request
// carries the nonce Verify currently hands out.
// description follows NewError's rules.
func NewInsufficientScopeError(authz AuthorizationContext, description string) *Error {
	return verifiedTokenError(authz, ErrorInsufficientScope, http.StatusForbidden, description)
}

// NewInvalidTokenError builds a 401 invalid_token response for a resource
// server that rejects an access token after Verify, for example when a
// resource-specific token claim is invalid. The response uses the verified
// scheme, the verifier's accepted DPoP algorithms and authz.NextDPoPNonce.
// Description follows NewError's rules.
func NewInvalidTokenError(authz AuthorizationContext, description string) *Error {
	return verifiedTokenError(authz, ErrorInvalidToken, http.StatusUnauthorized, description)
}

func verifiedTokenError(authz AuthorizationContext, code ErrorCode, status int, description string) *Error {
	e := NewError(code, status, description)
	e.dpopChallenge = authz.usedDPoP
	e.dpopAlgs = authz.dpopAlgs
	e.nonce = authz.NextDPoPNonce
	return e
}

// Code returns the error code — empty for a request that presented no
// credentials at all, which RFC 6750 §3.1 answers without one (see
// Verify).
func (e *Error) Code() ErrorCode { return e.code }

// PublicDescription returns a short, safe-to-expose description.
func (e *Error) PublicDescription() string { return e.description }

// NextDPoPNonce returns the nonce a caller should present next, which
// belongs in the response's own DPoP-Nonce header (RFC 9449 §8, §9). It's
// non-empty when Code is ErrorUseDPoPNonce, and on a
// NewInsufficientScopeError error when Verify issued a next nonce.
func (e *Error) NextDPoPNonce() string { return e.nonce }

// HTTPStatus returns the HTTP status code an adapter should respond
// with.
func (e *Error) HTTPStatus() int { return e.httpStatus }

// Error implements the error interface. Its output includes the
// internal cause and is meant for logs, not for a public response.
func (e *Error) Error() string {
	return httperror.Message("resource", string(e.code), e.description, e.cause)
}

// Unwrap returns the underlying cause, if any.
func (e *Error) Unwrap() error { return e.cause }

// WriteJSON writes e as a complete RFC 6750 §3.1 challenge response to
// w: a WWW-Authenticate header, the DPoP-Nonce header when NextDPoPNonce
// is non-empty (RFC 9449 §9 — see NextDPoPNonce's own doc comment for
// when that is), the "application/json" Content-Type, e's own HTTPStatus, and a
// {"error": ..., "error_description": ...} body built from Code and
// PublicDescription — never Unwrap's cause. Every *Error this
// package's own methods return, and any built with NewError, is safe
// to pass here.
//
// The challenge follows RFC 9449 §7.2, for a verifier accepting both
// DPoP-bound and mTLS-bound tokens (the latter presented with the Bearer
// scheme, RFC 8705 §3):
//
//   - An Error with an empty Code — the request presented no credentials
//     this verifier accepts — gets "Bearer, DPoP algs=..." with no error
//     information and no body, as RFC 6750 §3.1 asks.
//   - An error for a request that used the DPoP scheme, and
//     ErrorUseDPoPNonce and ErrorInvalidDPoPProof, gets a DPoP challenge
//     with the error and algs.
//   - NewInsufficientScopeError and NewInvalidTokenError use the verified
//     request’s scheme and accepted DPoP algorithms.
//   - Anything else, including every error built with NewError, gets a
//     Bearer challenge with the error.
//
// Must be called before anything else writes to w — like every
// http.ResponseWriter header/status call, it has no effect once a
// prior write has already sent the response's status line.
func (e *Error) WriteJSON(w http.ResponseWriter) {
	algs := e.dpopAlgs
	if algs == "" {
		algs = defaultDPoPAlgs
	}
	switch {
	case e.code == "":
		w.Header().Set(wwwAuthenticate, `Bearer, DPoP algs="`+algs+`"`)
		w.WriteHeader(httperror.Status(e.httpStatus))
		return
	case e.dpopChallenge || e.code == ErrorUseDPoPNonce || e.code == ErrorInvalidDPoPProof:
		w.Header().Set(wwwAuthenticate, `DPoP error="`+string(e.code)+`", algs="`+algs+`"`)
	default:
		w.Header().Set(wwwAuthenticate, `Bearer error="`+string(e.code)+`"`)
	}
	httperror.WriteJSON(w, e.nonce, "", string(e.code), e.description, e.httpStatus)
}

// WriteError writes err to w: err's own WriteJSON if err is a *Error
// (as every error Verify returns is, a dependency's failure or a
// cancelled context included), or a generic 500 otherwise — an error
// from the adapter's own code, which this package didn't produce. Saves
// every HTTP
// adapter from reimplementing this same errors.As-or-fallback dance
// itself.
func WriteError(w http.ResponseWriter, err error) {
	var resErr *Error
	if errors.As(err, &resErr) {
		resErr.WriteJSON(w)
		return
	}
	http.Error(w, "server_error", http.StatusInternalServerError)
}
