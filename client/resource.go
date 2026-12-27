package client

import (
	"bytes"
	"context"
	"crypto"
	"errors"
	"io"
	"net/http"
	"net/url"

	fapi "go.idfoundry.dev/fapigo"
	"go.idfoundry.dev/fapigo/fapihttp"
	"go.idfoundry.dev/fapigo/internal/authchallenge"
	"go.idfoundry.dev/fapigo/internal/canonical"
	"go.idfoundry.dev/fapigo/internal/dpop"
	"go.idfoundry.dev/fapigo/internal/nofollow"
	"go.idfoundry.dev/fapigo/keys"
	"go.idfoundry.dev/fapigo/storage"
)

var (
	// errRequestBodyNotReplayable indicates req.Body was non-nil but
	// req.GetBody was nil, so Do could not safely resend it for a DPoP
	// nonce retry.
	errRequestBodyNotReplayable = errors.New("client: request body is not replayable (GetBody is nil)")

	// errResponseBodyTooLarge indicates a protected resource's response
	// body exceeded Config.Limits.MaxHTTPResponseBytes.
	errResponseBodyTooLarge = errors.New("client: response body exceeds the configured size limit")
)

// errProtectedResourceRequestFailed is the shared newError description
// Do's own retry sequence uses at every call site — the same
// transport-level failure regardless of which attempt hit it.
const errProtectedResourceRequestFailed = "protected resource request failed"

// ResourceClient performs sender-constrained requests to a protected
// resource with one already-issued access token — most commonly the
// OIDC UserInfo endpoint, but any FAPI 2.0 protected resource
// sender-constrained to the same token follows the identical shape.
// Client.ProtectedResource, Client.ClientCredentialsResource and
// PublicClient.ProtectedResource make one for tokens their client
// obtained, refusing another issuer's; NewResourceClient makes one for a
// stored token, without a client for the server that issued it. Each
// presents the one access token it was made with, and one made with none
// sends nothing.
//
// It prints and logs without its access token, which shows as
// [REDACTED] under every fmt verb and in log/slog.
type ResourceClient struct {
	client *Client
	token  fapi.Secret
	// bearer is set for a Bearer access token presented under
	// BearerTokensAccepted, by a PublicClient or NewResourceClient: Do
	// sends it with no DPoP proof, as under SenderConstrainMTLS.
	bearer bool
	// err, when set, is returned by every Do: ProtectedResource was
	// given a token set another issuer issued, one with no access token,
	// or a Bearer one a PublicClient refuses.
	err *Error
}

// ProtectedResource returns a ResourceClient bound to tokens' access
// token, ready to make sender-constrained requests to a protected
// resource with it. Under SenderConstrainDPoP (the default), it reuses
// the same DPoP key ExchangeCode originally bound the token to, so
// every proof's JWK thumbprint keeps matching the token's own cnf.jkt
// automatically, without this package ever exposing that key to the
// caller. Under SenderConstrainMTLS, no key is involved at all — the
// resource server derives binding purely from Dependencies.HTTP's own
// configured TLS transport.
//
// A token set that records another issuer than this client's (see
// TokenSet.Issuer, or its ID token's iss) gives a ResourceClient whose
// every Do fails with ErrorInvalidRequest, sending nothing, so a
// multi-issuer application can't present one issuer's token through
// another's client. So does a set with no access token, such as the zero
// TokenSet of a user who hasn't signed in. A set built by hand that
// records no issuer at all is used as given.
func (c *Client) ProtectedResource(tokens TokenSet) *ResourceClient {
	if tokenSetIssuer(tokens) != "" {
		if issuerErr := c.checkTokenSetIssuer(tokens); issuerErr != nil {
			return &ResourceClient{client: c, err: issuerErr}
		}
	}
	return c.resourceClient(tokens.AccessToken)
}

// resourceClient is a ResourceClient that presents token as c does, or,
// when token is empty, one whose every Do fails: Do would otherwise send
// the request, its body included, with an Authorization header naming no
// token.
func (c *Client) resourceClient(token fapi.Secret) *ResourceClient {
	if token.Reveal() == "" {
		return &ResourceClient{client: c, err: newError(ErrorInvalidRequest, "there is no access token to present", nil)}
	}
	return &ResourceClient{client: c, token: token}
}

// ClientCredentialsResource is ProtectedResource for an access token
// from RequestClientCredentialsToken: a ResourceClient bound to
// result's access token, sender-constrained the same way. A result whose
// Issuer is another issuer than this client's, or that has no access
// token, gives a ResourceClient whose every Do fails with
// ErrorInvalidRequest, as ProtectedResource's does; one built by hand
// without an Issuer is used as given.
func (c *Client) ClientCredentialsResource(result ClientCredentialsTokenResult) *ResourceClient {
	if result.Issuer != "" && result.Issuer != c.cfg.Issuer.String() {
		return &ResourceClient{client: c, err: newError(ErrorInvalidRequest, "the token was issued by a different issuer than this client's", nil)}
	}
	return c.resourceClient(result.AccessToken)
}

// UseDPoPNonce has the next Do to resource's origin present nonce in its
// DPoP proof, for a nonce the resource server handed out some other way
// than on a response to Do: OpenID4VCI 1.0 §7.2's Nonce Response may
// carry one in its DPoP-Nonce header, for the Wallet to use "when
// presenting an access token at the Credential Endpoint" (read it from
// fapihttp.FetchResponse.Header). It saves the first request's
// use_dpop_nonce challenge. A nonce is a hint, not a credential: a wrong
// or stale one costs only the challenge and retry Do already handles.
// It does nothing under SenderConstrainMTLS, for a Bearer token presented
// under BearerTokensAccepted (sent with no proof), for a nonce that isn't
// RFC 9449 §8.1's 1*NQCHAR or is over 1024 bytes, or for a ResourceClient
// whose every Do fails (see ProtectedResource).
func (rc *ResourceClient) UseDPoPNonce(ctx context.Context, resource *url.URL, nonce string) {
	if rc.err != nil || rc.client == nil || resource == nil || !rc.usesDPoP() {
		return
	}
	rc.client.cacheDPoPNonce(ctx, resourceNonceScope(resource), nonce)
}

// Do performs req as a sender-constrained request, bounded by
// Config.Limits.HTTPTimeout and Config.Limits.MaxHTTPResponseBytes —
// the same protections this client applies to its own PAR and
// token-endpoint calls.
//
// Under SenderConstrainDPoP (the default), it sets "Authorization: DPoP
// <token>" and a fresh signed DPoP proof (RFC 9449 §4, with "ath" bound
// to the access token per §4.3). If the resource server challenges with
// a fresh nonce (RFC 9449 §9: HTTP 401, a WWW-Authenticate: DPoP
// challenge naming use_dpop_nonce, and a DPoP-Nonce header), Do retries
// exactly once with that nonce echoed into a fresh proof; any other
// response — including a second nonce challenge — is returned as-is
// for the caller to interpret. The challenge's nonce is cached for the
// resource server's origin and sent on later requests there, even when
// the retry's response repeats no DPoP-Nonce header (RFC 9449 §8.2). As with the token endpoint's own nonce
// retry, the DPoP-Nonce header alone is not sufficient grounds to
// retry: a resource server may send it unprompted to pre-seed a
// caller's next request, so the retry is gated on the
// WWW-Authenticate challenge itself too. A nonce on any other success
// or 4xx response (a 403 insufficient_scope, say) is cached the same
// way; an error without one leaves the cached nonce in place, unless
// it's a 431 or a DPoP challenge refusing the proof or its nonce
// (invalid_dpop_proof, use_dpop_nonce), which forget it.
//
// Under SenderConstrainMTLS, it sets "Authorization: Bearer <token>"
// and nothing else — no proof, no nonce challenge/retry (RFC 8705
// defines no such mechanism at the resource server); binding is
// derived purely from Dependencies.HTTP's own configured TLS
// transport. A Bearer access token presented under BearerTokensAccepted
// (see PublicClient.ProtectedResource and NewResourceClient) is sent the
// same way: it's bound to nothing, so there is no proof to send.
//
// req's URL must be https, or, under AssuranceDevelopment only, http to
// a loopback host ("localhost", 127.0.0.0/8 or ::1), and without
// embedded credentials. Under AssuranceProduction its host mustn't be
// loopback over https either: not "localhost", a name under
// ".localhost" or a loopback IP literal, which the transport production
// requires never dials. These are the rules fapi.AllowLoopbackHTTP and
// Config.Assurance apply to this client's own endpoints, and a URL that
// breaks one fails with ErrorInvalidRequest, naming the rule, before a
// DPoP proof is signed or anything is sent. An https response must
// arrive over TLS (fapihttp.ErrMissingTLS otherwise). A redirect
// is returned as the response, never followed: following it would send
// the access token, and under DPoP the proof, to wherever the resource
// server pointed (see Dependencies.HTTP). If Dependencies.HTTP follows
// one itself anyway (a wrapper this client can't configure), Do fails
// with fapihttp.ErrRedirectFollowed, and a request body is never sent
// to the redirect's target.
//
// With a DPoP proof, req's URL path must also be in normal form:
// no "." or ".." segments and no percent-encoded unreserved characters
// (such as %2e or %41), or Do fails with ErrorInvalidRequest, sending
// nothing. The proof's htu names the normalized path (RFC 9449 §4.2) but
// the request goes out with the path as written, so a front end that
// routes by the raw path could deliver /rs-a/%2e%2e/rs-b/x to one
// resource server with a proof another, /rs-b/x, would accept.
// Percent-encoded reserved characters (%2F, say), a trailing slash and
// a query string are all fine.
//
// req's body, if any, must be replayable — Do may send it twice under
// SenderConstrainDPoP's own nonce retry — so req.GetBody must be set;
// http.NewRequestWithContext sets it automatically for the body types
// it accepts (e.g. *bytes.Reader, *strings.Reader). req's own context
// is replaced with one bounded by Config.Limits.HTTPTimeout.
func (rc *ResourceClient) Do(ctx context.Context, req *http.Request) (*http.Response, error) {
	if reqErr := rc.checkRequest(req); reqErr != nil {
		return nil, reqErr
	}
	c := rc.client

	ctx, cancel := context.WithTimeout(ctx, c.cfg.Limits.HTTPTimeout)
	defer cancel()

	var res *http.Response
	if !rc.usesDPoP() {
		var err error
		res, err = rc.sendBearer(ctx, req)
		if err != nil {
			return nil, requestFailure(errProtectedResourceRequestFailed, err)
		}
	} else {
		dpopSigner, _, err := c.newSigner(ctx, keys.DPoPProofSigning, c.cfg.Algorithms.DPoP)
		if err != nil {
			return nil, newError(ErrorInternal, "failed to resolve DPoP signing key", err)
		}
		scope := resourceNonceScope(req.URL)
		res, err = rc.send(ctx, dpopSigner, req, c.cachedDPoPNonce(ctx, scope))
		if err != nil {
			return nil, requestFailure(errProtectedResourceRequestFailed, err)
		}
		if isResourceDPoPNonceChallenge(res.StatusCode, res.Header) {
			nonce := res.Header.Get(dpopNonceHeader)
			// Cached now, not only from the retry's response: a server
			// sends DPoP-Nonce only when the nonce changes, so a retry
			// that succeeds usually carries none, and every later request
			// must still use this one (RFC 9449 §8.2, applied to resource
			// servers by §9).
			c.cacheDPoPNonce(ctx, scope, nonce)
			_ = res.Body.Close()
			retryReq, retryErr := rebuildRequestBody(req)
			if retryErr != nil {
				return nil, newError(ErrorInvalidRequest, "request body is not replayable for a DPoP nonce retry", retryErr)
			}
			res, err = rc.send(ctx, dpopSigner, retryReq, nonce)
			if err != nil {
				return nil, requestFailure(errProtectedResourceRequestFailed, err)
			}
		}
		c.recordDPoPNonce(ctx, scope, res.StatusCode, res.Header, isResourceDPoPRefusal(res.Header))
	}

	bounded, err := boundResponseBody(res, c.cfg.Limits.MaxHTTPResponseBytes)
	if err != nil {
		return nil, resourceBodyFailure(err)
	}
	return bounded, nil
}

// checkRequest refuses what Do can before sending anything: a
// ResourceClient whose every Do fails, a nil request, a URL
// checkResourceURL refuses, and, with a DPoP proof, a URL path the
// proof's htu would name differently (canonical.HasNormalPath).
func (rc *ResourceClient) checkRequest(req *http.Request) *Error {
	if rc.err != nil {
		return rc.err
	}
	if rc.client == nil {
		return newError(ErrorInvalidRequest, "the ResourceClient is empty: make one with Client.ProtectedResource, Client.ClientCredentialsResource, PublicClient.ProtectedResource or NewResourceClient", nil)
	}
	if req == nil {
		return newError(ErrorInvalidRequest, "request is nil", nil)
	}
	if err := checkResourceURL(rc.client.cfg.Assurance, req.URL); err != nil {
		return newError(ErrorInvalidRequest, "protected resource URL is not allowed", err)
	}
	if rc.usesDPoP() && !canonical.HasNormalPath(req.URL) {
		return newError(ErrorInvalidRequest, "protected resource URL path has dot segments or percent-encoded unreserved characters, which a DPoP proof's htu would name differently", nil)
	}
	return nil
}

// usesDPoP reports whether Do presents the access token with a DPoP
// proof: under SenderConstrainDPoP, unless it's a Bearer token presented
// under BearerTokensAccepted.
func (rc *ResourceClient) usesDPoP() bool {
	return rc.client.cfg.SenderConstrain == storage.SenderConstrainDPoP && !rc.bearer
}

// sendBearer performs req as a plain Bearer-scheme request under
// SenderConstrainMTLS, or for a Bearer token presented under
// BearerTokensAccepted — see Do's own doc comment for why no proof or
// nonce handling applies here.
func (rc *ResourceClient) sendBearer(ctx context.Context, req *http.Request) (*http.Response, error) {
	// A deep copy: setting the token on req itself would leave it on the
	// caller's request (and race when one request is a template shared
	// across goroutines).
	req = req.Clone(ctx)
	req.Header.Set("Authorization", "Bearer "+rc.token.Reveal())
	return rc.do(req)
}

// send signs a fresh DPoP proof (new iat and jti — reusing one across
// two requests, including a retry, would make the retry look replayed,
// exactly as postTokenRequestWithDPoP's own doc comment explains) bound
// to req and performs it.
func (rc *ResourceClient) send(ctx context.Context, signer crypto.Signer, req *http.Request, nonce string) (*http.Response, error) {
	proof, err := dpop.CreateProof(dpop.ProofRequest{
		Signer: signer, Algorithm: rc.client.cfg.Algorithms.DPoP,
		Method: req.Method, URL: req.URL, AccessToken: rc.token.Reveal(),
		Nonce: nonce, Now: rc.client.deps.Clock.Now(), Random: rc.client.deps.Random,
	})
	if err != nil {
		return nil, err
	}
	req = req.Clone(ctx) // never the caller's request; see sendBearer
	req.Header.Set("Authorization", "DPoP "+rc.token.Reveal())
	req.Header.Set("DPoP", proof)
	return rc.do(req)
}

// do performs req with Dependencies.HTTP, refusing a response to a
// redirect the HTTPClient followed itself, and an https response that
// didn't arrive over TLS — the checks postForm applies to this client's
// own calls.
func (rc *ResourceClient) do(req *http.Request) (*http.Response, error) {
	// Hand Dependencies.HTTP a copy whose body is sent once: the
	// caller's own GetBody stays on req for this client's DPoP nonce
	// retry (rebuildRequestBody), but the HTTPClient never gets to
	// resend the body to a redirect target.
	sent := req.Clone(req.Context())
	nofollow.SendOnce(rc.client.deps.HTTP, sent)
	res, err := rc.client.deps.HTTP.Do(sent)
	if err != nil {
		return nil, transportFailure{err}
	}
	if nofollow.Followed(req, res) {
		_ = res.Body.Close()
		return nil, fapihttp.ErrRedirectFollowed
	}
	if req.URL.Scheme == "https" && res.TLS == nil {
		_ = res.Body.Close()
		return nil, fapihttp.ErrMissingTLS
	}
	return res, nil
}

// checkResourceURL applies fapi.ParseEndpointURL's rules, with loopback
// http allowed, to a protected resource request's URL — ignoring a
// fragment, which is never sent — and then AssuranceProduction's rules
// for the client's own endpoints: no loopback http
// (checkProductionScheme), and no loopback host over https either
// (checkProductionHost), which the transport production requires would
// refuse to dial.
func checkResourceURL(assurance AssuranceLevel, u *url.URL) error {
	if u == nil {
		return errors.New("request has no URL")
	}
	target := *u
	target.Fragment, target.RawFragment = "", ""
	parsed, err := fapi.ParseEndpointURL(target.String(), fapi.AllowLoopbackHTTP())
	if err != nil {
		return err
	}
	const name = "protected resource URL"
	if err := checkProductionScheme(assurance, name, parsed.URL()); err != nil {
		return err
	}
	return checkProductionHost(assurance, name, "the resource server", parsed.URL())
}

// isResourceDPoPNonceChallenge reports whether status/header is a
// protected resource's RFC 9449 §9 nonce challenge.
func isResourceDPoPNonceChallenge(status int, header http.Header) bool {
	if status != http.StatusUnauthorized || !validDPoPNonce(header.Get(dpopNonceHeader)) {
		return false
	}
	challenge, ok, err := authchallenge.Find(header.Values("WWW-Authenticate"), "DPoP")
	return err == nil && ok && challenge.Params["error"] == "use_dpop_nonce"
}

// isResourceDPoPRefusal reports whether a protected resource's response
// refuses the request's DPoP proof or its nonce: a WWW-Authenticate: DPoP
// challenge naming invalid_dpop_proof (RFC 9449 §7.1) or use_dpop_nonce
// (§9).
func isResourceDPoPRefusal(header http.Header) bool {
	challenge, ok, err := authchallenge.Find(header.Values("WWW-Authenticate"), "DPoP")
	if err != nil || !ok {
		return false
	}
	code := challenge.Params["error"]
	return code == "invalid_dpop_proof" || code == "use_dpop_nonce"
}

// rebuildRequestBody returns a copy of req with a fresh, unconsumed
// body — req.GetBody() re-invoked — so a retried request doesn't send
// an already-drained reader. A body-less request (req.Body == nil, the
// common case for a GET) is always replayable.
func rebuildRequestBody(req *http.Request) (*http.Request, error) {
	clone := req.Clone(req.Context())
	if req.Body == nil {
		return clone, nil
	}
	if req.GetBody == nil {
		return nil, errRequestBodyNotReplayable
	}
	body, err := req.GetBody()
	if err != nil {
		return nil, err
	}
	clone.Body = body
	return clone, nil
}

// resourceBodyFailure is the Error for a protected resource's response
// whose body boundResponseBody refused: ErrorResponseTooLarge when it
// was over the limit, ErrorTransport when it couldn't be read.
func resourceBodyFailure(err error) *Error {
	if errors.Is(err, errResponseBodyTooLarge) {
		return newError(ErrorResponseTooLarge, "protected resource response too large", err)
	}
	return newError(ErrorTransport, "failed to read the protected resource's response", err)
}

// boundResponseBody reads res's body up to limit bytes, replacing it with
// an in-memory, replay-safe reader — the same eager-read-and-bound
// discipline postForm applies to every other outbound response this
// client reads, so a caller can't be handed an unbounded stream by
// mistake.
func boundResponseBody(res *http.Response, limit int64) (*http.Response, error) {
	data, readErr := io.ReadAll(io.LimitReader(res.Body, limit+1))
	closeErr := res.Body.Close()
	if readErr != nil {
		return nil, readErr
	}
	if closeErr != nil {
		return nil, closeErr
	}
	if int64(len(data)) > limit {
		return nil, errResponseBodyTooLarge
	}
	res.Body = io.NopCloser(bytes.NewReader(data))
	res.ContentLength = int64(len(data))
	return res, nil
}
