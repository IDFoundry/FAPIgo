package client

import "fmt"

// ErrorCode is a closed set of error codes this client's public methods
// return.
type ErrorCode string

const (
	// ErrorInvalidRequest indicates input was refused before anything
	// was sent: a malformed argument, a request this Config doesn't
	// allow, a callback that isn't bound to this user agent's session,
	// or (ParseBackchannelNotification) a malformed CIBA ping.
	ErrorInvalidRequest ErrorCode = "invalid_request"

	// ErrorInvalidSession indicates an authorization callback whose
	// session can't be used: one the SessionStore doesn't know, an
	// expired one, one already used, or one another client began.
	// Nothing is wrong with this client: the user starts the flow
	// again.
	ErrorInvalidSession ErrorCode = "invalid_session"

	// ErrorServerResponse indicates the authorization server, or a
	// resource, answered the request with an error: a token endpoint's
	// invalid_grant, a UserInfo endpoint's 401. Error.ServerResponse
	// carries what it said, and is set exactly when this is the code.
	// The response itself was read and understood; it is the server
	// refusing the request.
	ErrorServerResponse ErrorCode = "server_response"

	// ErrorInvalidResponse indicates a response that failed this
	// client's validation: a signature that doesn't verify, a wrong
	// issuer, audience or nonce, a token of the wrong type, a body that
	// isn't what the endpoint must return. Unlike ErrorServerResponse,
	// it means the response can't be trusted, which is worth an alert.
	ErrorInvalidResponse ErrorCode = "invalid_response"

	// ErrorTransport indicates the request got no answer: it couldn't
	// be sent, or its response couldn't be read (a refused connection,
	// a timeout, a TLS failure, a context that ended). Whether the
	// server acted on it is unknown.
	ErrorTransport ErrorCode = "transport"

	// ErrorInternal indicates a failure on this client's own side: a
	// key that couldn't be resolved or used, a store that couldn't
	// answer, a request that couldn't be built.
	ErrorInternal ErrorCode = "internal"

	// ErrorResponseTooLarge indicates an ID token or UserInfo response
	// exceeded Config.Limits.MaxJOSECompactBytes, or a protected
	// resource's response Limits.MaxHTTPResponseBytes — distinct from
	// ErrorInvalidResponse because the artifact wasn't malformed, it was
	// simply larger than configured; PublicDescription names which
	// artifact, and the wrapped cause (Unwrap) says more for logs.
	ErrorResponseTooLarge ErrorCode = "response_too_large"

	// ErrorRevocationNotSupported indicates RevokeToken was called with
	// no Config.Endpoints.Revocation: the server offers no revocation
	// endpoint, so the token can only be forgotten locally.
	ErrorRevocationNotSupported ErrorCode = "revocation_not_supported"

	// ErrorTrustChainExpired indicates the call was refused before
	// anything was sent because the authorization server's Trust Chain
	// has expired, for a Client NewFromDiscovery built from
	// DiscoverViaFederation's metadata. The Error wraps
	// ErrTrustChainExpired, which lists the methods it applies to.
	ErrorTrustChainExpired ErrorCode = "trust_chain_expired"
)

// Error is the error type every public Client method returns. Code is
// safe to surface to the embedding application. PublicDescription is
// this package's own text, or, when the error came from a server's error
// response, that server's error_description (see ServerResponse): meant
// for an operator, not shown to a user as is. The underlying cause
// (available via Unwrap, and included in Error's own message) is for
// logs only.
type Error struct {
	code        ErrorCode
	description string
	cause       error
	server      *ServerErrorResponse
}

func newError(code ErrorCode, description string, cause error) *Error {
	return &Error{code: code, description: description, cause: cause}
}

// Code returns the error code.
func (e *Error) Code() ErrorCode { return e.code }

// PublicDescription returns a short, safe-to-expose description. When
// the Error was caused by a server's error response, it is that
// response's error_description (see ServerResponse), which is the
// server's own text.
func (e *Error) PublicDescription() string { return e.description }

// Error implements the error interface. Its output includes the
// internal cause and is meant for logs, not for a user-facing message.
// It never includes a response body. It may include text the remote
// server wrote: an authorization server error response's
// error_description (PublicDescription), limited to RFC 6749's printable
// ASCII, and its error code — quoted, and cut to 64 bytes, when it isn't
// RFC 6749 error text.
// Where only this client's own words may be logged, log Code() and
// ServerResponse()'s Code and HTTPStatus instead.
func (e *Error) Error() string {
	if e.cause != nil {
		return fmt.Sprintf("client: %s: %s: %v", e.code, e.description, e.cause)
	}
	return fmt.Sprintf("client: %s: %s", e.code, e.description)
}

// Unwrap returns the underlying cause, if any.
func (e *Error) Unwrap() error { return e.cause }
