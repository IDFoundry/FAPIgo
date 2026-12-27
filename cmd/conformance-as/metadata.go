package main

import (
	"context"
	"encoding/json"
	"net/http"
	"net/url"

	fapi "go.idfoundry.dev/fapigo"
	"go.idfoundry.dev/fapigo/server"
)

// wireMetadata is server.Metadata (itself directly JSON-marshalable,
// using RFC 8414/OIDC Discovery's own field names) extended with the
// fields server.Metadata doesn't produce: scopes_supported,
// claims_supported and userinfo_endpoint.
type wireMetadata struct {
	server.Metadata
	// MTLSEndpointAliases, when set, shadows server.Metadata's own
	// embedded field of the same JSON name — encoding/json resolves a
	// same-named field at shallower struct-nesting depth in favor of a
	// promoted one at greater depth, so this only ever needs setting
	// when there's a userinfo alias to add (see buildMTLSUserInfoURL's
	// own doc comment for why userinfo_endpoint can't just live on
	// server.MTLSEndpoints itself).
	MTLSEndpointAliases *wireMTLSEndpointAliases `json:"mtls_endpoint_aliases,omitempty"`
	ScopesSupported     []string                 `json:"scopes_supported,omitempty"`
	ClaimsSupported     []string                 `json:"claims_supported,omitempty"`
	UserInfoEndpoint    string                   `json:"userinfo_endpoint,omitempty"`
}

// wireMTLSEndpointAliases is server.MTLSEndpoints's own advertised
// shape plus the one endpoint alias that package doesn't know about.
type wireMTLSEndpointAliases struct {
	server.MTLSEndpointAliases
	UserInfoEndpoint fapi.URL `json:"userinfo_endpoint,omitempty"`
}

// claimsSupported is the protocol claims every ID token carries
// (RFC 6749/OIDC Core mechanics), plus identityClaimNames — the OIDC
// Core §5.1 standard claims this binary actually has values for (see
// identity_claims.go's staticIdentityClaims). Advertising a name here
// without ResolveIdentityClaims returning a value for it would make
// fapi2-security-profile-final-test-claims-parameter-identity-claims
// warn that the claim went unreturned, so the two must stay in sync.
var claimsSupported = append(
	[]string{"sub", "aud", "exp", "iat", "iss", "nonce", "auth_time", "acr", "amr"},
	identityClaimNames...,
)

func metadataHandler(srv *server.Server, advertisedScopes []string, userinfoURL *url.URL, mtlsUserInfoURL *fapi.URL) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		doc := buildWireMetadata(srv, r.Context(), advertisedScopes, userinfoURL, mtlsUserInfoURL)
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(doc)
	}
}

// buildWireMetadata assembles this AS's full discovery document —
// shared by metadataHandler (GET /.well-known/openid-configuration) and
// wellKnownFederationHandler (federation.go), which embeds the same
// document as its own "openid_provider" Entity Type metadata rather
// than building it twice.
func buildWireMetadata(srv *server.Server, ctx context.Context, advertisedScopes []string, userinfoURL *url.URL, mtlsUserInfoURL *fapi.URL) wireMetadata {
	md := srv.Metadata(ctx)
	doc := wireMetadata{
		Metadata:         md,
		ScopesSupported:  advertisedScopes,
		ClaimsSupported:  claimsSupported,
		UserInfoEndpoint: userinfoURL.String(),
	}
	if md.MTLSEndpointAliases != nil && mtlsUserInfoURL != nil {
		doc.MTLSEndpointAliases = &wireMTLSEndpointAliases{
			MTLSEndpointAliases: *md.MTLSEndpointAliases,
			UserInfoEndpoint:    *mtlsUserInfoURL,
		}
	}
	return doc
}
