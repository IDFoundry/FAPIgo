package main

import (
	"encoding/json"
	"net/http"
	"net/url"

	fapi "go.idfoundry.dev/fapigo"
	"go.idfoundry.dev/fapigo/federation"
	"go.idfoundry.dev/fapigo/server"
)

// federationOpenIDProviderMetadata is buildWireMetadata's own document
// (the same one served at /.well-known/openid-configuration), with
// client_registration_types_supported always set — OpenID Federation
// 1.0 §12.1 requires it on any OP that supports Automatic Registration.
// server.Metadata sets it itself when Config.AutomaticRegistration is
// configured, but under -federation-trust-anchor-admin this AS wires its
// own AutomaticClientRepository instead (wiring.go), leaving that config
// zero, so it's set here for both modes.
type federationOpenIDProviderMetadata struct {
	wireMetadata
	ClientRegistrationTypesSupported []string `json:"client_registration_types_supported"`
}

// wellKnownFederationHandler serves this AS's own self-issued Entity
// Configuration (OpenID Federation 1.0 §3.1/§9) at
// /.well-known/openid-federation — buildWireMetadata's own document,
// carried as this statement's "openid_provider" Entity Type metadata,
// signed with the federation identity key Config.Federation configures
// (see wiring.go's own federationSigningAlgorithm/keys.FederationEntitySigning).
// Only registered at all when Config.Federation is set (router.go).
func wellKnownFederationHandler(srv *server.Server, advertisedScopes []string, userinfoURL *url.URL, mtlsUserInfoURL *fapi.URL) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		ctx := r.Context()
		doc := federationOpenIDProviderMetadata{
			wireMetadata:                     buildWireMetadata(srv, ctx, advertisedScopes, userinfoURL, mtlsUserInfoURL),
			ClientRegistrationTypesSupported: []string{"automatic"},
		}
		opMetadata, err := json.Marshal(doc)
		if err != nil {
			http.Error(w, "server_error", http.StatusInternalServerError)
			return
		}
		token, err := srv.EntityConfiguration(ctx, federation.EntityConfigurationParams{
			Metadata: map[string]json.RawMessage{"openid_provider": opMetadata},
		})
		if err != nil {
			http.Error(w, "server_error", http.StatusInternalServerError)
			return
		}
		federation.WriteEntityStatement(w, token)
	}
}
