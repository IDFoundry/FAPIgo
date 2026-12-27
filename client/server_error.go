package client

import (
	"fmt"
	"mime"
	"net/http"
	"net/url"
	"strconv"

	"go.idfoundry.dev/fapigo/internal/authchallenge"
	"go.idfoundry.dev/fapigo/internal/par"
	"go.idfoundry.dev/fapigo/storage"
)

// ServerErrorResponse is an error response received from the
// authorization server — RFC 6749 §5.2, from the pushed authorization
// request, token and backchannel authentication endpoints — or from the
// UserInfo endpoint, where Code, Description and URI come from the
// WWW-Authenticate challenge (RFC 6750 §3, RFC 9449 §7.1) or, when that
// carries no error, from an RFC 6749 §5.2-style JSON body.
//
// Code, Description and URI are each empty when the server sent none,
// or sent one containing characters RFC 6749 §5.2 doesn't allow; a
// response that wasn't an OAuth error at all (an HTML 502 page, say)
// still carries HTTPStatus. Description is the server's own text: show
// it to an operator, not as a user-facing message. URI is kept only
// when it is an absolute https URL with a host, so a javascript: or
// data: value never reaches a page that renders it as a link — but it
// is still a link the server chose: escape it like any other
// server-supplied text, and don't send users to it without the same
// care as any other external link.
//
// Whether a failed call is worth retrying depends on the call, not only
// on Code. A pushed authorization request, a client credentials request
// or a backchannel authentication request can simply be made again.
// ExchangeCode can't: after a server_error the authorization server may
// already have consumed the authorization code, so a retry typically
// fails with invalid_grant — and the server may then revoke the tokens
// the first redemption issued — and the flow should restart with
// BeginAuthorization.
type ServerErrorResponse struct {
	Code        string // "error", e.g. "invalid_client"
	Description string // "error_description"
	URI         string // "error_uri", only an absolute https URL
	HTTPStatus  int
}

// ServerResponse returns the server's error response, when this Error
// was caused by one: exactly when Code is ErrorServerResponse. It
// returns false for errors raised before a response arrived
// (ErrorTransport) or by this client's own validation of a successful
// response (ErrorInvalidResponse).
func (e *Error) ServerResponse() (ServerErrorResponse, bool) {
	if e.server == nil {
		return ServerErrorResponse{}, false
	}
	return *e.server, true
}

// serverResponseError is the Error for the error response r, the only
// place one is given a server response: so it carries r exactly when
// its code is ErrorServerResponse.
func serverResponseError(description string, cause error, r ServerErrorResponse) *Error {
	return &Error{code: ErrorServerResponse, description: description, cause: cause, server: &r}
}

// newServerErrorResponse keeps each field only if it is within RFC 6749
// §5.2's character set, so nothing a server sends reaches a caller's UI
// or logs with control characters, quotes or non-ASCII bytes in it.
func newServerErrorResponse(status int, code, description, uri string) ServerErrorResponse {
	r := ServerErrorResponse{HTTPStatus: status}
	if isErrorText(code) {
		r.Code = code
	}
	if isErrorText(description) {
		r.Description = description
	}
	if isErrorURI(uri) {
		r.URI = uri
	}
	return r
}

// parErrorFromResponse maps a non-success pushed authorization request,
// token or backchannel authentication HTTP response to a typed Error,
// falling back to a generic message if the body isn't a well-formed
// OAuth error response.
func parErrorFromResponse(status int, header http.Header, body []byte) *Error {
	errResp, err := par.DecodeErrorResponse(body)
	if err != nil {
		// The body itself stays out: an HTML error page, or a proxy's
		// echo of the request — the authorization code, the DPoP proof,
		// the client's assertions — would otherwise reach every log the
		// error does. Its media type is enough to tell a proxy's HTML
		// page from a gateway's plain text.
		return serverResponseError("authorization server returned an error",
			fmt.Errorf("HTTP %d, with a %d-byte %s body that isn't an OAuth error response", status, len(body), describeContentType(header)),
			ServerErrorResponse{HTTPStatus: status})
	}
	resp := newServerErrorResponse(status, errResp.Code, errResp.Description, errResp.URI)
	code := errResp.Code
	if resp.Code == "" {
		// Quoted, and cut short: only bounded text from the server
		// reaches Error().
		const maxShown = 64
		if len(code) > maxShown {
			code = code[:maxShown] + "…"
		}
		code = strconv.Quote(code)
	}
	return serverResponseError(resp.Description, fmt.Errorf("authorization server error: %s", code), resp)
}

// describeContentType names a response's media type for Error(),
// without its parameters, quoted and cut short like a malformed error
// code: the header is the server's text.
func describeContentType(header http.Header) string {
	value := header.Get("Content-Type")
	if value == "" {
		return "(no Content-Type)"
	}
	mediaType, _, err := mime.ParseMediaType(value)
	if err != nil {
		return "(malformed Content-Type)"
	}
	const maxShown = 64
	if len(mediaType) > maxShown {
		mediaType = mediaType[:maxShown] + "…"
	}
	return strconv.Quote(mediaType)
}

// resourceErrorResponse reads a protected resource's error response:
// the challenge for the scheme this client authenticated with, or,
// when that carries no error, an RFC 6749 §5.2-style JSON body.
func (c *Client) resourceErrorResponse(res *http.Response, body []byte) ServerErrorResponse {
	scheme := "DPoP"
	if c.cfg.SenderConstrain == storage.SenderConstrainMTLS {
		scheme = "Bearer"
	}
	challenge, ok, err := authchallenge.Find(res.Header.Values("WWW-Authenticate"), scheme)
	if err == nil && ok && challenge.Params["error"] != "" {
		return newServerErrorResponse(res.StatusCode, challenge.Params["error"], challenge.Params["error_description"], challenge.Params["error_uri"])
	}
	if errResp, err := par.DecodeErrorResponse(body); err == nil {
		return newServerErrorResponse(res.StatusCode, errResp.Code, errResp.Description, errResp.URI)
	}
	return ServerErrorResponse{HTTPStatus: res.StatusCode}
}

// isErrorText reports whether s is 1*NQSCHAR, the grammar RFC 6749
// §5.2 (and RFC 6750 §3) gives "error" and "error_description":
// %x20-21 / %x23-5B / %x5D-7E.
func isErrorText(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c < 0x20 || c == 0x22 || c == 0x5C || c > 0x7E {
			return false
		}
	}
	return true
}

// isErrorURI reports whether s is within RFC 6749 §5.2's "error_uri"
// character set (%x21 / %x23-5B / %x5D-7E) and is an absolute https URL
// with a host: RFC 6749 §5.2 makes it a web page for the developer, and
// any other scheme (javascript:, data:) is a hazard to a caller that
// renders it as a link, with no use to one that doesn't.
func isErrorURI(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c <= 0x20 || c == 0x22 || c == 0x5C || c > 0x7E {
			return false
		}
	}
	u, err := url.Parse(s)
	return err == nil && u.Scheme == "https" && u.Host != "" && u.Opaque == "" && u.User == nil
}
