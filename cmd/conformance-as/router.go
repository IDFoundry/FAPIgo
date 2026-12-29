package main

import (
	"encoding/json"
	"net/http"
	"net/url"

	fapi "go.idfoundry.dev/fapigo"
	fapires "go.idfoundry.dev/fapigo/resource"
	"go.idfoundry.dev/fapigo/server"
)

// newRouter wires every endpoint server.Server exposes onto a plain
// net/http.ServeMux — no third-party router: this module has zero
// third-party dependencies today and a handful of fixed routes doesn't
// need one. /userinfo is not part of server.Server's own surface — see
// resource.go's userinfoHandler doc comment for why it's here (both as
// the OIDC UserInfo endpoint and as the generic protected resource an
// OIDF suite plan config's resource.resourceUrl points at).
//
// /userinfo is registered without a method prefix (matches any method)
// rather than "GET /userinfo": OIDC Core §5.3 permits both GET and
// POST, and an OIDF suite plan config's resource.resourceMethod is a
// free-form per-run choice for the generic-resource role this endpoint
// also plays — nothing here depends on which method the suite picks.
func newRouter(srv *server.Server, consent *consentHandler, backchannel *backchannelHandler, advertisedScopes []string, resourceVerifier *fapires.Verifier, userinfoURL *url.URL, mtlsUserInfoURL *fapi.URL, identityClaims staticIdentityClaims, userinfoSigning bool, cibaApprovalUIToken string, federationEnabled bool, dynFederationClients *dynamicFederationClients, federationTrustAnchorAdminToken string, extraJWKS []json.RawMessage) *http.ServeMux {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /.well-known/openid-configuration", metadataHandler(srv, advertisedScopes, userinfoURL, mtlsUserInfoURL))
	// Off by default (Config.Federation unset) — see federation.go's own
	// doc comment.
	if federationEnabled {
		mux.HandleFunc("GET /.well-known/openid-federation", wellKnownFederationHandler(srv, advertisedScopes, userinfoURL, mtlsUserInfoURL))
	}
	mux.HandleFunc("GET /jwks", jwksHandler(srv, extraJWKS))
	mux.HandleFunc("POST /par", parHandler(srv))
	// Pages a browser shows: not to be framed, cached or leaked in a
	// Referer (server.AuthorizationPageHeaders).
	mux.Handle("GET /authorize", server.AuthorizationPageHeaders(http.HandlerFunc(consent.handleBegin)))
	// OIDC Core §3.1.2.1: GET and POST both (a form-serialized body).
	mux.Handle("POST /authorize", server.AuthorizationPageHeaders(http.HandlerFunc(consent.handleBegin)))
	mux.Handle("POST /authorize/decision", server.AuthorizationPageHeaders(http.HandlerFunc(consent.handleDecision)))
	mux.HandleFunc("POST /token", tokenHandler(srv))
	// Registered unconditionally, like the backchannel authentication
	// endpoint below: without -token-revocation, RevokeToken answers
	// server_error, and the metadata names no revocation_endpoint.
	mux.HandleFunc("POST /revoke", revocationHandler(srv))
	mux.HandleFunc("/userinfo", userinfoHandler(srv, resourceVerifier, identityClaims, userinfoSigning))
	// See accountsHandler's own doc comment (resource.go) for why this
	// binary needs a second protected-resource endpoint.
	mux.HandleFunc("/accounts", accountsHandler(resourceVerifier))
	// The authentication endpoint is registered unconditionally, matching /userinfo's own
	// always-registered-even-when-the-feature-is-off precedent —
	// handleAuthenticate itself fails cleanly (server_error) when -ciba
	// wasn't passed, since BeginBackchannelAuthentication checks
	// Config.Endpoints.BackchannelAuthentication is set.
	mux.HandleFunc("POST /backchannel-authenticate", backchannel.handleAuthenticate)
	if len(backchannel.approverPins) > 0 {
		mux.HandleFunc("POST /backchannel-approve", backchannel.handleApprove)
	}
	// See backchannel_ui.go's own doc comment on why this is
	// token-gated and only registered at all when a token is
	// configured — off by default, matching -ciba/-client-credentials-grant's
	// own "off unless explicitly enabled" convention.
	if cibaApprovalUIToken != "" {
		mux.Handle("GET /ciba-approve", server.AuthorizationPageHeaders(cibaApproveFormHandler(cibaApprovalUIToken)))
		mux.Handle("POST /ciba-approve", server.AuthorizationPageHeaders(cibaApproveSubmitHandler(backchannel, cibaApprovalUIToken)))
	}
	// Only registered when -federation-trust-anchor-admin was passed
	// (dynFederationClients non-nil then, see wiring.go) — see
	// dynamicFederationClients' own doc comment for what this is for.
	if dynFederationClients != nil {
		mux.HandleFunc("POST /internal/federation/trust-anchors", federationTrustAnchorAdminHandler(dynFederationClients, federationTrustAnchorAdminToken))
	}
	return mux
}

// listenerHandler marks each request with the listener that actually
// accepted the connection: its endpoint route, which the server's
// *FromHTTP request constructors take (server.WithEndpointRoute), and
// its public origin, which resource.VerifyRequestFromHTTP takes
// (resource.WithResourceOrigin). Both listeners use the same ServeMux,
// and both decide which URL a DPoP proof sent there must name.
func listenerHandler(next http.Handler, route server.EndpointRoute, origin fapi.URL) http.Handler {
	return server.WithEndpointRoute(route, fapires.WithResourceOrigin(origin, next))
}
