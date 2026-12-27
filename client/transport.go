package client

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"

	"go.idfoundry.dev/fapigo/fapihttp"
	"go.idfoundry.dev/fapigo/internal/nofollow"
)

// errTokenRequestFailed is the shared newError description both
// exchange_code.go's and backchannel.go's own token-endpoint retry
// helpers use — the same transport-level failure at every call site
// within either retry sequence.
const errTokenRequestFailed = "token request failed"

// mergeHeaders combines base with extra, extra taking precedence on a
// key collision (none expected in practice: a "DPoP" proof header and
// the two Attestation-Based Client Authentication headers are always
// disjoint). Returns base unchanged, not a copy, when extra is empty —
// none of this package's callers mutate the returned map afterward.
// Shared by every postXxxWithDPoP helper (token, PAR, CIBA backchannel)
// that needs to attach a caller-supplied extra header — currently only
// addClientAuthentication's Attestation branch — alongside its own
// hardcoded DPoP proof header.
func mergeHeaders(base, extra map[string]string) map[string]string {
	if len(extra) == 0 {
		return base
	}
	merged := make(map[string]string, len(base)+len(extra))
	for k, v := range base {
		merged[k] = v
	}
	for k, v := range extra {
		merged[k] = v
	}
	return merged
}

// postFormResponse is a hardened application/x-www-form-urlencoded POST:
// bounded by c.cfg.Limits.HTTPTimeout and c.cfg.Limits.MaxHTTPResponseBytes,
// with every extra header added by extraHeaders. fapihttp.Fetcher.Fetch
// does not fit this call shape — it is a GET-only fetch for discovery
// and JWKS documents (see its own doc comment) — so this package applies
// the same class of protections directly for the POST calls PAR and
// token-endpoint submission require. Response headers are returned
// alongside the body so a caller can read a DPoP-Nonce challenge
// (RFC 9449 §8) without a second round trip.
func (c *Client) postForm(ctx context.Context, url string, body []byte, extraHeaders map[string]string) ([]byte, int, http.Header, error) {
	ctx, cancel := context.WithTimeout(ctx, c.cfg.Limits.HTTPTimeout)
	defer cancel()

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, strings.NewReader(string(body)))
	if err != nil {
		return nil, 0, nil, fmt.Errorf("client: build request: %w", err)
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")
	for k, v := range extraHeaders {
		req.Header.Set(k, v)
	}

	// The body carries the client assertion (and, for a code exchange,
	// the code and PKCE verifier): sent once, never resent to a redirect
	// target. A DPoP nonce retry builds a new request from body itself.
	nofollow.SendOnce(c.deps.HTTP, req)

	res, err := c.deps.HTTP.Do(req)
	if err != nil {
		return nil, 0, nil, transportFailure{fmt.Errorf("client: %w", err)}
	}
	defer func() { _ = res.Body.Close() }()

	if nofollow.Followed(req, res) {
		return nil, 0, nil, fapihttp.ErrRedirectFollowed
	}

	// Dependencies.HTTP is a fully-trusted collaborator (any
	// http.Client-shaped value satisfies it) — unlike Discover's own
	// fetcher, which fapihttp.Fetcher itself asserts this for. A
	// round-tripper that silently downgraded (a stripped proxy, a
	// custom Transport that never dials TLS) leaves res.TLS nil after
	// an https request; that's unambiguous evidence this wasn't really
	// TLS, so PAR/token submission — the calls carrying the client
	// assertion and receiving the token response — get the same
	// backstop fapihttp.Fetcher already applies to discovery/JWKS
	// fetches. This does not, and cannot, detect a transport with
	// certificate verification disabled (InsecureSkipVerify: true still
	// performs a real handshake and populates res.TLS) — only that TLS
	// was used at all.
	if req.URL.Scheme == "https" && res.TLS == nil {
		return nil, 0, nil, fapihttp.ErrMissingTLS
	}
	c.recordAttestationChallenge(res.Header)

	data, err := io.ReadAll(io.LimitReader(res.Body, c.cfg.Limits.MaxHTTPResponseBytes+1))
	if err != nil {
		return nil, 0, nil, transportFailure{fmt.Errorf("client: read response body: %w", err)}
	}
	if int64(len(data)) > c.cfg.Limits.MaxHTTPResponseBytes {
		return nil, 0, nil, fmt.Errorf("client: response body exceeds the configured size limit")
	}
	return data, res.StatusCode, res.Header, nil
}

// transportFailure marks an error as a request that got no answer: it
// couldn't be sent, or its response couldn't be read. requestFailure
// reports it as ErrorTransport, and any other failure of a request
// (a proof that couldn't be signed, a retry that couldn't be built) as
// ErrorInternal.
type transportFailure struct{ err error }

func (f transportFailure) Error() string { return f.err.Error() }
func (f transportFailure) Unwrap() error { return f.err }

// requestFailure is the Error for a request that failed with err
// before any response was read: ErrorTransport when err is a
// transportFailure, ErrorInternal otherwise.
func requestFailure(description string, err error) *Error {
	var transport transportFailure
	if errors.As(err, &transport) {
		return newError(ErrorTransport, description, err)
	}
	return newError(ErrorInternal, description, err)
}
