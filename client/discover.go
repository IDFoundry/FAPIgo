package client

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"slices"
	"strings"
	"time"

	fapi "go.idfoundry.dev/fapigo"
	"go.idfoundry.dev/fapigo/fapihttp"
	"go.idfoundry.dev/fapigo/federation"
	"go.idfoundry.dev/fapigo/internal/metadata"
	"go.idfoundry.dev/fapigo/keys"
)

// discoveryContentType is the content type RFC 8414 §3.2 requires an
// authorization server metadata response to declare.
const discoveryContentType = "application/json"

// DiscoveredMetadata is what Discover and DiscoverViaFederation return:
// the endpoints and published algorithm support a caller needs to build
// a Config, already checked against the issuer identifier the caller
// asked for (the anti-spoofing check RFC 8414 §3.3 and OpenID Connect
// Discovery 1.0 §4.3 require). Its fields are exported, so one can be
// assembled by hand, but only those two functions record the issuer
// they verified (Issuer) — which is what lets NewFromDiscovery fill in
// and cross-check Config.Issuer.
//
// Discover never picks an algorithm on the caller's behalf — each
// Algorithms slice is every value this module's closed
// fapi.SignatureAlgorithm set recognizes among what the server
// advertised (an authorization server may advertise algorithms this
// module doesn't implement, e.g. RS256; those are silently omitted, not
// treated as an error). Choosing which one to actually use for Config is
// a caller decision.
type DiscoveredMetadata struct {
	// Endpoints.UserInfo is the server's advertised UserInfo Endpoint
	// (OpenID Connect Discovery 1.0 §3), if any — OPTIONAL, so a zero
	// fapi.URL means the server didn't advertise one; FetchUserInfo is
	// then unavailable until a caller sets it from its own out-of-band
	// knowledge of the server. Populated here, alongside every other
	// endpoint, precisely so assigning this whole struct to Config's own
	// Endpoints field (the pattern every other endpoint already expects)
	// is enough on its own — a caller doesn't need to separately notice
	// and hand-copy a UserInfo-specific field the way an earlier version
	// of this struct required.
	Endpoints Endpoints
	JWKSURI   fapi.URL

	// MTLSEndpointAliases is the server's advertised RFC 8705 §5
	// "mtls_endpoint_aliases", if any — nil means the server never
	// advertised one, the common case (most servers never offer an
	// mTLS-requiring alternate listener at all). A client that does
	// mutual TLS should use these URLs over the corresponding Endpoints
	// ones. Discover itself never makes that substitution, consistent
	// with never picking anything on the caller's behalf (see this
	// type's own doc comment); NewFromDiscovery does, and
	// MTLSEndpoints.ApplyForConfig does it for Endpoints set by hand.
	MTLSEndpointAliases *MTLSEndpoints

	IDTokenAlgorithms       []fapi.SignatureAlgorithm
	RequestObjectAlgorithms []fapi.SignatureAlgorithm
	JARMAlgorithms          []fapi.SignatureAlgorithm

	// IDTokenEncryptionAlgorithms/IDTokenEncryptionEncValues are every
	// key-management/content-encryption algorithm this module
	// recognizes among what the server advertised for encrypted ID
	// tokens (OIDC Core §10.2). Both empty means the server never
	// advertised encryption support at all — most servers. Populating
	// Config.Algorithms.IDTokenKeyManagement/IDTokenContentEncryption
	// from a value not present here would mean registering for
	// encryption the server never said it could do; this module leaves
	// that check to the caller; it does not enforce it here.
	IDTokenEncryptionAlgorithms []fapi.KeyManagementAlgorithm
	IDTokenEncryptionEncValues  []fapi.ContentEncryptionAlgorithm

	// UserInfoAlgorithms/UserInfoEncryptionAlgorithms/UserInfoEncryptionEncValues
	// mirror the ID-token triple above, for a UserInfo response instead.
	// All three empty means the server never advertised JWT UserInfo
	// support at all — most servers, and consistent with plain-JSON
	// UserInfo needing none of this.
	UserInfoAlgorithms           []fapi.SignatureAlgorithm
	UserInfoEncryptionAlgorithms []fapi.KeyManagementAlgorithm
	UserInfoEncryptionEncValues  []fapi.ContentEncryptionAlgorithm

	// BackchannelAuthenticationRequestAlgorithms is every algorithm this
	// module recognizes among what the server advertised for signed CIBA
	// backchannel authentication requests. Empty means the server never
	// advertised CIBA support at all — most servers, consistent with
	// Endpoints.BackchannelAuthentication being zero in that case too.
	BackchannelAuthenticationRequestAlgorithms []fapi.SignatureAlgorithm

	// RequireSignedRequestObject reflects the server's own
	// require_signed_request_object metadata value — a caller targeting
	// that server should set Config.Profile to
	// ProfileFAPISecurityWithMessageSigning accordingly.
	RequireSignedRequestObject bool

	// AuthorizationResponseIssSupported reflects the server's own
	// authorization_response_iss_parameter_supported metadata value — a
	// caller targeting that server should set
	// Config.AuthorizationResponseIssPolicy accordingly (RFC 9207 §2.4:
	// "Clients MUST reject authorization responses without the iss
	// parameter from authorization servers that do support the
	// parameter") — or use NewFromDiscovery, which does this
	// automatically.
	AuthorizationResponseIssSupported bool

	issuer fapi.URL

	// resolved is the issuer's resolved Trust Chain, for metadata from
	// DiscoverViaFederation; nil otherwise.
	resolved *federation.ResolvedEntity
}

// ResolvedEntity is the issuer's resolved Trust Chain — its Trust
// Anchor, chain, every Entity Type's metadata, and its Trust Marks —
// when this metadata came from DiscoverViaFederation, so a caller that
// also checks those (e.g. a Trust Mark with federation.Resolver.VerifyTrustMark)
// needn't resolve the chain a second time. ok is false for metadata from
// Discover. Treat the result as read-only: its maps and slices are
// shared with this DiscoveredMetadata.
func (d DiscoveredMetadata) ResolvedEntity() (entity federation.ResolvedEntity, ok bool) {
	if d.resolved == nil {
		return federation.ResolvedEntity{}, false
	}
	return *d.resolved, true
}

// Issuer is the issuer identifier this metadata was verified against —
// zero for a DiscoveredMetadata not produced by Discover or
// DiscoverViaFederation.
func (d DiscoveredMetadata) Issuer() fapi.URL { return d.issuer }

// SupportsAlgorithms reports whether every algorithm algs actually
// requires is among what this server advertised, returning a
// descriptive error naming the first unsupported one it finds rather
// than a bare bool — Discover itself never picks an algorithm or
// enforces this on a caller's behalf (see this type's own doc
// comment), so a caller wanting a clear, specific startup failure
// instead of discovering a mismatch downstream — at whatever point a
// signature or JWE actually fails to verify — checks it explicitly
// with this method before building Config.
//
// Only the fields this type actually has discovered data for are
// checked:
//
//   - IDToken, against IDTokenAlgorithms, only if algs.IDToken is
//     non-zero — Config requires it whenever an ID token can be
//     returned, and an OAuthOnly client, which never handles one,
//     leaves it zero (as does an OAuth-only server's discovery
//     document, which advertises no ID token algorithms).
//   - RequestObject, against RequestObjectAlgorithms, only if algs.RequestObject
//     is non-zero (Config only requires it under
//     ProfileFAPISecurityWithMessageSigning).
//   - JARM, against JARMAlgorithms, only if algs.JARM is non-zero (same
//     reasoning).
//   - IDTokenKeyManagement/IDTokenContentEncryption, against
//     IDTokenEncryptionAlgorithms/IDTokenEncryptionEncValues, only if
//     algs.IDTokenKeyManagement is non-zero — encrypted ID token
//     support is opt-in, and Config already requires the pair set
//     together, so checking one non-zero value is enough to trigger
//     checking both.
//   - UserInfo, against UserInfoAlgorithms, only if algs.UserInfo is
//     non-zero — a caller expecting only a plain-JSON UserInfo response
//     leaves this zero, and has nothing to check here at all, exactly
//     like RequestObject/JARM above.
//   - UserInfoKeyManagement/UserInfoContentEncryption, against
//     UserInfoEncryptionAlgorithms/UserInfoEncryptionEncValues, only if
//     algs.UserInfoKeyManagement is non-zero, for the same reason
//     IDTokenKeyManagement is conditional above.
//   - BackchannelAuthenticationRequest, against
//     BackchannelAuthenticationRequestAlgorithms, only if
//     algs.BackchannelAuthenticationRequest is non-zero — a caller not
//     using CIBA leaves this zero, exactly like RequestObject/JARM
//     above.
//
// ClientAuthentication and DPoP are never checked: those are this
// client's own signing choice, verified by the server against a
// registered key it resolves itself, not something a server advertises
// as "supported" the way it does for what it produces or accepts as an
// encryption target. Nor are IDTokenAlgorithms and JARMAlgorithms: they
// list what this client accepts while its registration changes, which
// may include an algorithm the issuer doesn't advertise yet, or no
// longer does.
func (d DiscoveredMetadata) SupportsAlgorithms(algs Algorithms) error {
	if algs.IDToken != 0 && !slices.Contains(d.IDTokenAlgorithms, algs.IDToken) {
		return fmt.Errorf("client: issuer does not support %v for id_token; advertises: %v", algs.IDToken, d.IDTokenAlgorithms)
	}
	if algs.RequestObject != 0 && !slices.Contains(d.RequestObjectAlgorithms, algs.RequestObject) {
		return fmt.Errorf("client: issuer does not support %v for request objects; advertises: %v", algs.RequestObject, d.RequestObjectAlgorithms)
	}
	if algs.JARM != 0 && !slices.Contains(d.JARMAlgorithms, algs.JARM) {
		return fmt.Errorf("client: issuer does not support %v for JARM; advertises: %v", algs.JARM, d.JARMAlgorithms)
	}
	if err := d.checkIDTokenEncryptionSupport(algs); err != nil {
		return err
	}
	if algs.UserInfo != 0 && !slices.Contains(d.UserInfoAlgorithms, algs.UserInfo) {
		return fmt.Errorf("client: issuer does not support %v for userinfo; advertises: %v", algs.UserInfo, d.UserInfoAlgorithms)
	}
	if err := d.checkUserInfoEncryptionSupport(algs); err != nil {
		return err
	}
	if algs.BackchannelAuthenticationRequest != 0 && !slices.Contains(d.BackchannelAuthenticationRequestAlgorithms, algs.BackchannelAuthenticationRequest) {
		return fmt.Errorf("client: issuer does not support %v for backchannel authentication requests; advertises: %v", algs.BackchannelAuthenticationRequest, d.BackchannelAuthenticationRequestAlgorithms)
	}
	return nil
}

// checkIDTokenEncryptionSupport is SupportsAlgorithms' own
// IDTokenKeyManagement/IDTokenContentEncryption pair check, split out
// purely to keep that method's own cognitive complexity manageable —
// see its doc comment for why the pair is checked together.
func (d DiscoveredMetadata) checkIDTokenEncryptionSupport(algs Algorithms) error {
	if algs.IDTokenKeyManagement == 0 {
		return nil
	}
	if !slices.Contains(d.IDTokenEncryptionAlgorithms, algs.IDTokenKeyManagement) {
		return fmt.Errorf("client: issuer does not support %v for id_token encryption; advertises: %v", algs.IDTokenKeyManagement, d.IDTokenEncryptionAlgorithms)
	}
	if !slices.Contains(d.IDTokenEncryptionEncValues, algs.IDTokenContentEncryption) {
		return fmt.Errorf("client: issuer does not support %v content encryption for id_token; advertises: %v", algs.IDTokenContentEncryption, d.IDTokenEncryptionEncValues)
	}
	return nil
}

// checkUserInfoEncryptionSupport mirrors checkIDTokenEncryptionSupport
// for the UserInfoKeyManagement/UserInfoContentEncryption pair.
func (d DiscoveredMetadata) checkUserInfoEncryptionSupport(algs Algorithms) error {
	if algs.UserInfoKeyManagement == 0 {
		return nil
	}
	if !slices.Contains(d.UserInfoEncryptionAlgorithms, algs.UserInfoKeyManagement) {
		return fmt.Errorf("client: issuer does not support %v for userinfo encryption; advertises: %v", algs.UserInfoKeyManagement, d.UserInfoEncryptionAlgorithms)
	}
	if !slices.Contains(d.UserInfoEncryptionEncValues, algs.UserInfoContentEncryption) {
		return fmt.Errorf("client: issuer does not support %v content encryption for userinfo; advertises: %v", algs.UserInfoContentEncryption, d.UserInfoEncryptionEncValues)
	}
	return nil
}

// IssuerKeySource builds a keys.JWKSIssuerKeySource from this metadata's
// own JWKSURI, using fetcher — typically the same *fapihttp.Fetcher
// already passed to Discover. A thin convenience over
// keys.NewJWKSIssuerKeySource: there's no other JWKS URI a caller would
// sensibly use for this issuer's own verification keys, so this removes
// a line every caller of Discover otherwise writes identically, not a
// new decision the caller has to make. The source serves Issuer's keys
// only, so a client of any other issuer sharing it is refused them. It
// needs metadata Discover or DiscoverViaFederation returned, which names
// the issuer.
func (d DiscoveredMetadata) IssuerKeySource(fetcher *fapihttp.Fetcher, cacheTTL time.Duration, opts ...keys.JWKSOption) (*keys.JWKSIssuerKeySource, error) {
	if d.issuer.IsZero() {
		return nil, errors.New("client: DiscoveredMetadata.IssuerKeySource: the metadata names no issuer: use what Discover or DiscoverViaFederation returned")
	}
	return keys.NewJWKSIssuerKeySource(fetcher, d.issuer, d.JWKSURI, cacheTTL, opts...)
}

// Discover fetches and validates issuer's OpenID Connect Discovery
// document (".well-known/openid-configuration" appended after any path
// component issuer itself carries — OIDC Discovery 1.0 §4.1's own
// worked example: issuer "https://example.com/issuer1" resolves to
// "GET /issuer1/.well-known/openid-configuration". This is deliberately
// not RFC 8414 §3.1's insert-before-path algorithm — RFC 8414 §5 itself
// acknowledges "openid-configuration... differs from OpenID Connect
// Discovery 1.0's approach", and real OIDC deployments (this module's
// own conformance suite included) serve the "openid-configuration"
// suffix at the §4.1 location, not the RFC 8414 one) via fetcher, and
// returns the endpoints and algorithm support a caller needs to build a
// Config. It does not construct a Client itself: the caller still
// supplies its own ClientID, RedirectURI, chosen algorithms and
// Dependencies — Discover only ever removes the need to hand-copy an
// authorization server's published endpoints and algorithm list.
//
// The document must name the issuer asked for, a token_endpoint and a
// jwks_uri. Of the other members Discovery §3 marks REQUIRED, such as
// response_types_supported and subject_types_supported, none is checked,
// so a server that leaves one out still works; New checks that the
// endpoints your configuration uses are there.
//
// opts is forwarded to the fapi.URL parse of every discovered endpoint —
// pass fapi.AllowLoopbackHTTP() for a local development authorization
// server, exactly as when parsing an endpoint URL by hand. A client
// built from such endpoints needs AssuranceDevelopment: under
// AssuranceProduction, New and NewFromDiscovery refuse an issuer or
// endpoint on a loopback host, over http or https.
//
// fetcher is a *fapihttp.Fetcher from fapihttp.NewFetcher — usually wrapping
// fapihttp.NewHTTPClient's transport — not the *http.Client that
// Dependencies.HTTP takes.
//
// In production, fetcher must be fapihttp.NewFetcher over fapihttp.NewHTTPClient's
// client (fetcher.HardenedForProduction() reports it). Discover takes no
// assurance level, so it can't check: over any other client, Fetch still
// validates each URL and the addresses its host resolves to, but not the
// address the transport then dials, which a DNS answer that changes in
// between (DNS rebinding) can point at an internal host. The keys and
// endpoints Discover returns are checked again where they're used
// (IssuerKeySource, New); the fetch itself isn't.
func Discover(ctx context.Context, fetcher *fapihttp.Fetcher, issuer fapi.URL, opts ...fapi.URLOption) (DiscoveredMetadata, error) {
	if fetcher == nil {
		return DiscoveredMetadata{}, fmt.Errorf("client: Discover: fetcher is required")
	}
	if issuer.IsZero() {
		return DiscoveredMetadata{}, fmt.Errorf("client: Discover: issuer is required")
	}

	issuerURL := issuer.URL()
	target := wellKnownURL(&issuerURL)

	res, err := fetcher.Fetch(ctx, fapihttp.FetchRequest{URL: target, ExpectedContentType: discoveryContentType})
	if err != nil {
		return DiscoveredMetadata{}, fmt.Errorf("client: discover: fetch metadata: %w", err)
	}

	doc, err := metadata.ParseAndValidate(res.Body, issuer.String())
	if err != nil {
		return DiscoveredMetadata{}, fmt.Errorf("client: discover: %w", err)
	}
	return buildDiscoveredMetadata(doc, opts...)
}

// buildDiscoveredMetadata is Discover's own tail, factored out so
// DiscoverViaFederation (client/federation.go) can build the identical
// DiscoveredMetadata shape from an already-obtained, already-validated
// metadata.Document — resolved.Metadata's own "openid_provider" object,
// in that case, rather than a live ".well-known/openid-configuration"
// fetch. Both callers have already done their own anti-spoofing issuer
// check (metadata.ParseAndValidate's own expectedIssuer parameter)
// before this runs; this function only ever parses doc's own field
// values into typed URLs and algorithm lists, never fetches anything
// itself.
func buildDiscoveredMetadata(doc metadata.Document, opts ...fapi.URLOption) (DiscoveredMetadata, error) {
	issuer, err := fapi.ParseIssuerURL(doc.Issuer, opts...)
	if err != nil {
		return DiscoveredMetadata{}, fmt.Errorf("client: discover: issuer: %w", err)
	}
	tok, err := fapi.ParseEndpointURL(doc.TokenEndpoint, opts...)
	if err != nil {
		return DiscoveredMetadata{}, fmt.Errorf("client: discover: token_endpoint: %w", err)
	}
	// authorization_endpoint and pushed_authorization_request_endpoint
	// are both OPTIONAL — see metadata.ParseAndValidate's own doc
	// comment on why a CIBA-only server advertises neither — so an
	// absent one leaves the corresponding Endpoints field zero rather
	// than failing; a present-but-malformed one still fails, matching
	// UserInfo/BackchannelAuthentication's own "absent is fine, broken
	// is not" convention below.
	authz, err := parseOptionalEndpoint(doc.AuthorizationEndpoint, "authorization_endpoint", opts...)
	if err != nil {
		return DiscoveredMetadata{}, err
	}
	par, err := parseOptionalEndpoint(doc.PushedAuthorizationRequestEndpoint, "pushed_authorization_request_endpoint", opts...)
	if err != nil {
		return DiscoveredMetadata{}, err
	}
	jwksURI, err := fapi.ParseEndpointURL(doc.JWKSURI, opts...)
	if err != nil {
		return DiscoveredMetadata{}, fmt.Errorf("client: discover: jwks_uri: %w", err)
	}
	userinfo, err := parseOptionalEndpoint(doc.UserinfoEndpoint, "userinfo_endpoint", opts...)
	if err != nil {
		return DiscoveredMetadata{}, err
	}
	backchannelAuth, err := parseOptionalEndpoint(doc.BackchannelAuthenticationEndpoint, "backchannel_authentication_endpoint", opts...)
	if err != nil {
		return DiscoveredMetadata{}, err
	}
	revocation, err := parseOptionalEndpoint(doc.RevocationEndpoint, "revocation_endpoint", opts...)
	if err != nil {
		return DiscoveredMetadata{}, err
	}

	mtlsAliases, err := parseMTLSEndpointAliases(doc.MTLSEndpointAliases, opts...)
	if err != nil {
		return DiscoveredMetadata{}, err
	}

	return DiscoveredMetadata{
		Endpoints: Endpoints{
			Authorization:              authz,
			Token:                      tok,
			PushedAuthorizationRequest: par,
			UserInfo:                   userinfo,
			BackchannelAuthentication:  backchannelAuth,
			Revocation:                 revocation,
		},
		MTLSEndpointAliases:                        mtlsAliases,
		JWKSURI:                                    jwksURI,
		IDTokenAlgorithms:                          supportedAlgorithms(doc.IDTokenSigningAlgValuesSupported),
		RequestObjectAlgorithms:                    supportedAlgorithms(doc.RequestObjectSigningAlgValuesSupported),
		JARMAlgorithms:                             supportedAlgorithms(doc.AuthorizationSigningAlgValuesSupported),
		IDTokenEncryptionAlgorithms:                supportedKeyManagementAlgorithms(doc.IDTokenEncryptionAlgValuesSupported),
		IDTokenEncryptionEncValues:                 supportedContentEncryptionAlgorithms(doc.IDTokenEncryptionEncValuesSupported),
		UserInfoAlgorithms:                         supportedAlgorithms(doc.UserinfoSigningAlgValuesSupported),
		UserInfoEncryptionAlgorithms:               supportedKeyManagementAlgorithms(doc.UserinfoEncryptionAlgValuesSupported),
		UserInfoEncryptionEncValues:                supportedContentEncryptionAlgorithms(doc.UserinfoEncryptionEncValuesSupported),
		BackchannelAuthenticationRequestAlgorithms: supportedAlgorithms(doc.BackchannelAuthenticationRequestSigningAlgValuesSupported),
		RequireSignedRequestObject:                 doc.RequireSignedRequestObject,
		AuthorizationResponseIssSupported:          doc.AuthorizationResponseIssParameterSupported,
		issuer:                                     issuer,
	}, nil
}

// parseOptionalEndpoint parses raw, the metadata field named name, as an
// endpoint URL: an absent one is the zero URL, a malformed one an error.
func parseOptionalEndpoint(raw, name string, opts ...fapi.URLOption) (fapi.URL, error) {
	if raw == "" {
		return fapi.URL{}, nil
	}
	u, err := fapi.ParseEndpointURL(raw, opts...)
	if err != nil {
		return fapi.URL{}, fmt.Errorf("client: discover: %s: %w", name, err)
	}
	return u, nil
}

// parseMTLSEndpointAliases parses raw (nil if the document never
// advertised mtls_endpoint_aliases at all — the common case) into an
// *MTLSEndpoints, applying the same "absent field leaves the
// corresponding URL zero, present-but-malformed still fails" rule
// Discover's own plain endpoints already follow.
func parseMTLSEndpointAliases(raw *metadata.MTLSEndpointAliases, opts ...fapi.URLOption) (*MTLSEndpoints, error) {
	if raw == nil {
		return nil, nil
	}
	var out MTLSEndpoints
	var err error
	if raw.TokenEndpoint != "" {
		out.Token, err = fapi.ParseEndpointURL(raw.TokenEndpoint, opts...)
		if err != nil {
			return nil, fmt.Errorf("client: discover: mtls_endpoint_aliases.token_endpoint: %w", err)
		}
	}
	if raw.PushedAuthorizationRequestEndpoint != "" {
		out.PushedAuthorizationRequest, err = fapi.ParseEndpointURL(raw.PushedAuthorizationRequestEndpoint, opts...)
		if err != nil {
			return nil, fmt.Errorf("client: discover: mtls_endpoint_aliases.pushed_authorization_request_endpoint: %w", err)
		}
	}
	if raw.BackchannelAuthenticationEndpoint != "" {
		out.BackchannelAuthentication, err = fapi.ParseEndpointURL(raw.BackchannelAuthenticationEndpoint, opts...)
		if err != nil {
			return nil, fmt.Errorf("client: discover: mtls_endpoint_aliases.backchannel_authentication_endpoint: %w", err)
		}
	}
	if raw.RevocationEndpoint != "" {
		out.Revocation, err = fapi.ParseEndpointURL(raw.RevocationEndpoint, opts...)
		if err != nil {
			return nil, fmt.Errorf("client: discover: mtls_endpoint_aliases.revocation_endpoint: %w", err)
		}
	}
	if raw.UserinfoEndpoint != "" {
		out.UserInfo, err = fapi.ParseEndpointURL(raw.UserinfoEndpoint, opts...)
		if err != nil {
			return nil, fmt.Errorf("client: discover: mtls_endpoint_aliases.userinfo_endpoint: %w", err)
		}
	}
	return &out, nil
}

// wellKnownURL builds the OpenID Connect Discovery 1.0 §4.1 well-known
// URL for issuer: ".well-known/openid-configuration" is appended after
// any path component issuer itself carries (its terminating "/" removed
// first, per §4.1), not inserted between the host and that path — see
// Discover's doc comment for why this, and not RFC 8414 §3.1's
// insert-before-path algorithm, is correct for this specific suffix.
func wellKnownURL(issuer *url.URL) *url.URL {
	out := *issuer
	const suffix = "/.well-known/openid-configuration"
	out.Path = strings.TrimSuffix(issuer.Path, "/") + suffix
	// The escaped path is built alongside, so an issuer path holding an
	// escaped character, such as %2F, keeps it: copied from the issuer
	// unchanged, RawPath would no longer match Path, and EscapedPath
	// would fall back to escaping Path, turning %2F into a separator and
	// asking for another URL.
	out.RawPath = ""
	if issuer.RawPath != "" {
		out.RawPath = strings.TrimSuffix(issuer.EscapedPath(), "/") + suffix
	}
	out.RawQuery = ""
	out.Fragment = ""
	return &out
}

func supportedAlgorithms(values []string) []fapi.SignatureAlgorithm {
	var out []fapi.SignatureAlgorithm
	for _, v := range values {
		alg, err := fapi.ParseSignatureAlgorithm(v)
		if err != nil {
			continue
		}
		out = append(out, alg)
	}
	return out
}

func supportedKeyManagementAlgorithms(values []string) []fapi.KeyManagementAlgorithm {
	var out []fapi.KeyManagementAlgorithm
	for _, v := range values {
		alg, err := fapi.ParseKeyManagementAlgorithm(v)
		if err != nil {
			continue
		}
		out = append(out, alg)
	}
	return out
}

func supportedContentEncryptionAlgorithms(values []string) []fapi.ContentEncryptionAlgorithm {
	var out []fapi.ContentEncryptionAlgorithm
	for _, v := range values {
		alg, err := fapi.ParseContentEncryptionAlgorithm(v)
		if err != nil {
			continue
		}
		out = append(out, alg)
	}
	return out
}
