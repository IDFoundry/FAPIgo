package server_test

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	fapi "go.idfoundry.dev/fapigo"
	"go.idfoundry.dev/fapigo/server"
	"go.idfoundry.dev/fapigo/storage"
)

func containsString(list []string, target string) bool {
	for _, s := range list {
		if s == target {
			return true
		}
	}
	return false
}

func TestMetadataSecurityProfile(t *testing.T) {
	h := newHarness(t, server.ProfileFAPISecurity, true)
	md := h.server.Metadata(context.Background())

	if md.Issuer.String() != testIssuer {
		t.Fatalf("Issuer = %q, want %q", md.Issuer.String(), testIssuer)
	}
	if md.AuthorizationEndpoint.String() != testAuthorizationEndpoint {
		t.Fatalf("AuthorizationEndpoint = %q, want %q", md.AuthorizationEndpoint.String(), testAuthorizationEndpoint)
	}
	if md.TokenEndpoint.String() != testTokenEndpoint {
		t.Fatalf("TokenEndpoint = %q, want %q", md.TokenEndpoint.String(), testTokenEndpoint)
	}
	if md.PushedAuthorizationRequestEndpoint.String() != testPAREndpoint {
		t.Fatalf("PushedAuthorizationRequestEndpoint = %q, want %q", md.PushedAuthorizationRequestEndpoint.String(), testPAREndpoint)
	}
	if md.JWKSURI.String() != testJWKSEndpoint {
		t.Fatalf("JWKSURI = %q, want %q", md.JWKSURI.String(), testJWKSEndpoint)
	}

	if !containsString(md.ResponseTypesSupported, "code") || len(md.ResponseTypesSupported) != 1 {
		t.Fatalf("ResponseTypesSupported = %v, want [code]", md.ResponseTypesSupported)
	}
	if !containsString(md.GrantTypesSupported, "authorization_code") || !containsString(md.GrantTypesSupported, "refresh_token") {
		t.Fatalf("GrantTypesSupported = %v, want to contain authorization_code and refresh_token", md.GrantTypesSupported)
	}
	if !containsString(md.CodeChallengeMethodsSupported, "S256") {
		t.Fatalf("CodeChallengeMethodsSupported = %v, want to contain S256", md.CodeChallengeMethodsSupported)
	}
	if !containsString(md.TokenEndpointAuthMethodsSupported, "private_key_jwt") {
		t.Fatalf("TokenEndpointAuthMethodsSupported = %v, want to contain private_key_jwt", md.TokenEndpointAuthMethodsSupported)
	}
	if !containsString(md.TokenEndpointAuthSigningAlgValuesSupported, "ES256") {
		t.Fatalf("TokenEndpointAuthSigningAlgValuesSupported = %v, want to contain ES256", md.TokenEndpointAuthSigningAlgValuesSupported)
	}
	if !containsString(md.RequestObjectSigningAlgValuesSupported, "ES256") {
		t.Fatalf("RequestObjectSigningAlgValuesSupported = %v, want to contain ES256", md.RequestObjectSigningAlgValuesSupported)
	}
	if !containsString(md.IDTokenSigningAlgValuesSupported, "ES256") {
		t.Fatalf("IDTokenSigningAlgValuesSupported = %v, want to contain ES256", md.IDTokenSigningAlgValuesSupported)
	}
	if !containsString(md.SubjectTypesSupported, "public") {
		t.Fatalf("SubjectTypesSupported = %v, want to contain public", md.SubjectTypesSupported)
	}
	if !md.RequirePushedAuthorizationRequests {
		t.Fatalf("RequirePushedAuthorizationRequests = false, want true")
	}
	if !md.AuthorizationResponseIssParameterSupported {
		t.Fatalf("AuthorizationResponseIssParameterSupported = false, want true")
	}

	// FAPISecurity does not require signed request objects, and does
	// not sign authorization responses.
	if md.RequireSignedRequestObject {
		t.Fatalf("RequireSignedRequestObject = true, want false under ProfileFAPISecurity")
	}
	if len(md.AuthorizationSigningAlgValuesSupported) != 0 {
		t.Fatalf("AuthorizationSigningAlgValuesSupported = %v, want empty under ProfileFAPISecurity", md.AuthorizationSigningAlgValuesSupported)
	}
	if !containsString(md.ResponseModesSupported, "query") {
		t.Fatalf("ResponseModesSupported = %v, want to contain query", md.ResponseModesSupported)
	}
	// RFC 9449 §5.1: present even with Config.Algorithms.DPoPProof
	// empty, which stands for these (see
	// TestMetadataListsDPoPProofAlgorithms).
	if !containsString(md.DPoPSigningAlgValuesSupported, "ES256") ||
		!containsString(md.DPoPSigningAlgValuesSupported, "PS256") ||
		!containsString(md.DPoPSigningAlgValuesSupported, "EdDSA") ||
		!containsString(md.DPoPSigningAlgValuesSupported, "Ed25519") {
		t.Fatalf("DPoPSigningAlgValuesSupported = %v, want to contain ES256, PS256, EdDSA and Ed25519", md.DPoPSigningAlgValuesSupported)
	}
}

// RFC 9396 §10: omitted when Config.RAR isn't configured — RAR is an
// entirely optional capability, the same gating CIBA's own metadata
// fields get from Config.Endpoints.BackchannelAuthentication.
func TestMetadataOmitsAuthorizationDetailsTypesWhenRARNotConfigured(t *testing.T) {
	h := newHarness(t, server.ProfileFAPISecurity, true)
	md := h.server.Metadata(context.Background())

	if len(md.AuthorizationDetailsTypesSupported) != 0 {
		t.Fatalf("AuthorizationDetailsTypesSupported = %v, want empty when Config.RAR is nil", md.AuthorizationDetailsTypesSupported)
	}
}

func TestMetadataAdvertisesAuthorizationDetailsTypesWhenRARConfigured(t *testing.T) {
	h := newHarnessWithRAR(t, server.ProfileFAPISecurity, newTestRARRegistry(t), nil, nil)
	md := h.server.Metadata(context.Background())

	if !containsString(md.AuthorizationDetailsTypesSupported, "payment") || len(md.AuthorizationDetailsTypesSupported) != 1 {
		t.Fatalf("AuthorizationDetailsTypesSupported = %v, want [payment]", md.AuthorizationDetailsTypesSupported)
	}
}

func TestMetadataMessageSigningProfile(t *testing.T) {
	h := newHarness(t, server.ProfileFAPISecurityWithMessageSigning, true)
	md := h.server.Metadata(context.Background())

	if !md.RequireSignedRequestObject {
		t.Fatalf("RequireSignedRequestObject = false, want true under ProfileFAPISecurityWithMessageSigning")
	}
	if !containsString(md.AuthorizationSigningAlgValuesSupported, "ES256") {
		t.Fatalf("AuthorizationSigningAlgValuesSupported = %v, want to contain ES256", md.AuthorizationSigningAlgValuesSupported)
	}
	if !containsString(md.ResponseModesSupported, "jwt") {
		t.Fatalf("ResponseModesSupported = %v, want to contain jwt", md.ResponseModesSupported)
	}
}

// TestMetadataOmitsIDTokenEncryptionWhenNotConfigured confirms a server
// that never enabled encrypted ID tokens (the default, and the common
// case) doesn't advertise either *_values_supported field — OIDC
// Discovery 1.0 §3 leaves both optional/absent in that case.
func TestMetadataOmitsIDTokenEncryptionWhenNotConfigured(t *testing.T) {
	h := newHarness(t, server.ProfileFAPISecurity, true)
	md := h.server.Metadata(context.Background())

	if len(md.IDTokenEncryptionAlgValuesSupported) != 0 {
		t.Fatalf("IDTokenEncryptionAlgValuesSupported = %v, want empty", md.IDTokenEncryptionAlgValuesSupported)
	}
	if len(md.IDTokenEncryptionEncValuesSupported) != 0 {
		t.Fatalf("IDTokenEncryptionEncValuesSupported = %v, want empty", md.IDTokenEncryptionEncValuesSupported)
	}
}

// TestMetadataAdvertisesIDTokenEncryptionWhenConfigured confirms the
// server-wide allow-lists in Config.Algorithms are what's advertised —
// not any per-client RegisteredClient setting, which is a separate,
// narrower concern (see storage.RegisteredClient.IDTokenEncryption).
func TestMetadataAdvertisesIDTokenEncryptionWhenConfigured(t *testing.T) {
	cfg := validConfig(t)
	cfg.Algorithms.IDTokenEncryptionKeyManagement = server.KeyManagementAlgorithmSet{fapi.RSAOAEP256, fapi.ECDHESA256KW}
	cfg.Algorithms.IDTokenEncryptionContentEncryption = server.ContentEncryptionAlgorithmSet{fapi.A256GCM}
	deps := validDependencies()
	deps.ClientEncryptionKeys = fakeClientEncryptionKeySource{}

	srv, err := server.New(cfg, deps)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	md := srv.Metadata(context.Background())

	if !containsString(md.IDTokenEncryptionAlgValuesSupported, "RSA-OAEP-256") || !containsString(md.IDTokenEncryptionAlgValuesSupported, "ECDH-ES+A256KW") {
		t.Fatalf("IDTokenEncryptionAlgValuesSupported = %v, want to contain RSA-OAEP-256 and ECDH-ES+A256KW", md.IDTokenEncryptionAlgValuesSupported)
	}
	if !containsString(md.IDTokenEncryptionEncValuesSupported, "A256GCM") {
		t.Fatalf("IDTokenEncryptionEncValuesSupported = %v, want to contain A256GCM", md.IDTokenEncryptionEncValuesSupported)
	}
}

// TestMetadataOmitsUserInfoAlgorithmsWhenNotConfigured confirms a server
// that never enabled UserInfo signing/encryption (the default, and the
// common case) doesn't advertise any of the three fields — OIDC
// Discovery 1.0 §3 leaves them all optional/absent in that case.
func TestMetadataOmitsUserInfoAlgorithmsWhenNotConfigured(t *testing.T) {
	h := newHarness(t, server.ProfileFAPISecurity, true)
	md := h.server.Metadata(context.Background())

	if len(md.UserInfoSigningAlgValuesSupported) != 0 {
		t.Fatalf("UserInfoSigningAlgValuesSupported = %v, want empty", md.UserInfoSigningAlgValuesSupported)
	}
	if len(md.UserInfoEncryptionAlgValuesSupported) != 0 {
		t.Fatalf("UserInfoEncryptionAlgValuesSupported = %v, want empty", md.UserInfoEncryptionAlgValuesSupported)
	}
	if len(md.UserInfoEncryptionEncValuesSupported) != 0 {
		t.Fatalf("UserInfoEncryptionEncValuesSupported = %v, want empty", md.UserInfoEncryptionEncValuesSupported)
	}
}

// TestMetadataAdvertisesUserInfoAlgorithmsWhenConfigured confirms the
// server-wide Config.Algorithms.UserInfo* values are what's advertised —
// the same conditional-field shape already used for ID token encryption.
func TestMetadataAdvertisesUserInfoAlgorithmsWhenConfigured(t *testing.T) {
	cfg := validConfig(t)
	cfg.Algorithms.UserInfo = server.AlgorithmSet{fapi.ES256}
	cfg.Algorithms.UserInfoEncryptionKeyManagement = server.KeyManagementAlgorithmSet{fapi.RSAOAEP256, fapi.ECDHESA256KW}
	cfg.Algorithms.UserInfoEncryptionContentEncryption = server.ContentEncryptionAlgorithmSet{fapi.A256GCM}
	deps := validDependencies()
	deps.ClientEncryptionKeys = fakeClientEncryptionKeySource{}

	srv, err := server.New(cfg, deps)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	md := srv.Metadata(context.Background())

	if !containsString(md.UserInfoSigningAlgValuesSupported, "ES256") || len(md.UserInfoSigningAlgValuesSupported) != 1 {
		t.Fatalf("UserInfoSigningAlgValuesSupported = %v, want [ES256]", md.UserInfoSigningAlgValuesSupported)
	}
	if !containsString(md.UserInfoEncryptionAlgValuesSupported, "RSA-OAEP-256") || !containsString(md.UserInfoEncryptionAlgValuesSupported, "ECDH-ES+A256KW") {
		t.Fatalf("UserInfoEncryptionAlgValuesSupported = %v, want to contain RSA-OAEP-256 and ECDH-ES+A256KW", md.UserInfoEncryptionAlgValuesSupported)
	}
	if !containsString(md.UserInfoEncryptionEncValuesSupported, "A256GCM") {
		t.Fatalf("UserInfoEncryptionEncValuesSupported = %v, want to contain A256GCM", md.UserInfoEncryptionEncValuesSupported)
	}
}

// TestMetadataMarshalJSONUsesDiscoveryFieldNames confirms server.Metadata
// is directly JSON-marshalable using RFC 8414/OIDC Discovery's own
// snake_case field names, guarding against a renamed/added field silently
// losing its wire name (the risk the old cmd/conformance-as manual-copy
// approach had no protection against at all).
func TestMetadataMarshalJSONUsesDiscoveryFieldNames(t *testing.T) {
	h := newHarness(t, server.ProfileFAPISecurityWithMessageSigning, true)
	md := h.server.Metadata(context.Background())

	b, err := json.Marshal(md)
	if err != nil {
		t.Fatalf("Marshal: %v", err)
	}
	var decoded map[string]any
	if err := json.Unmarshal(b, &decoded); err != nil {
		t.Fatalf("Unmarshal: %v", err)
	}

	for _, key := range []string{
		"issuer",
		"authorization_endpoint",
		"token_endpoint",
		"pushed_authorization_request_endpoint",
		"jwks_uri",
		"response_types_supported",
		"response_modes_supported",
		"grant_types_supported",
		"subject_types_supported",
		"code_challenge_methods_supported",
		"token_endpoint_auth_methods_supported",
		"token_endpoint_auth_signing_alg_values_supported",
		"request_object_signing_alg_values_supported",
		"id_token_signing_alg_values_supported",
		"authorization_signing_alg_values_supported",
		"require_pushed_authorization_requests",
		"require_signed_request_object",
		"authorization_response_iss_parameter_supported",
		"dpop_signing_alg_values_supported",
	} {
		if _, ok := decoded[key]; !ok {
			t.Fatalf("Marshal(md) missing key %q, got %s", key, b)
		}
	}

	if got, want := decoded["issuer"], testIssuer; got != want {
		t.Fatalf("issuer = %v, want %q", got, want)
	}

	// Fields left unset by this profile (no ID token encryption
	// configured) must be entirely absent, not present as null/empty.
	for _, key := range []string{
		"id_token_encryption_alg_values_supported",
		"id_token_encryption_enc_values_supported",
	} {
		if _, ok := decoded[key]; ok {
			t.Fatalf("Marshal(md) unexpectedly contains key %q, got %s", key, b)
		}
	}
}

// TestMetadataOAuthOnlyOmitsOIDCOnlyFields confirms Config.OAuthOnly
// stops Metadata from claiming ID token support it can never provide:
// subject_types_supported and id_token_signing_alg_values_supported,
// the two OIDC-only fields this package otherwise emits unconditionally.
// TestMetadataOAuthOnlyOmitsConfiguredOIDCAlgorithms covers the ones
// gated on configuration.
func TestMetadataOAuthOnlyOmitsOIDCOnlyFields(t *testing.T) {
	cfg := validConfig(t)
	cfg.OAuthOnly = true
	cfg.Algorithms.IDToken = nil
	cfg.Limits.IDTokenLifetime = 0

	srv, err := server.New(cfg, validDependencies())
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	md := srv.Metadata(context.Background())

	if len(md.SubjectTypesSupported) != 0 {
		t.Fatalf("SubjectTypesSupported = %v, want empty under OAuthOnly", md.SubjectTypesSupported)
	}
	if len(md.IDTokenSigningAlgValuesSupported) != 0 {
		t.Fatalf("IDTokenSigningAlgValuesSupported = %v, want empty under OAuthOnly", md.IDTokenSigningAlgValuesSupported)
	}
	// Every other RFC 8414 core field stays present — this is a
	// narrower document, not a broken one.
	if md.Issuer.String() != testIssuer {
		t.Fatalf("Issuer = %q, want %q", md.Issuer.String(), testIssuer)
	}
	if !containsString(md.GrantTypesSupported, "authorization_code") {
		t.Fatalf("GrantTypesSupported = %v, want to still contain authorization_code", md.GrantTypesSupported)
	}
}

// TestMetadataOAuthOnlyOmitsConfiguredOIDCAlgorithms: under
// Config.OAuthOnly the ID token encryption and UserInfo algorithm
// fields, and claims_parameter_supported, are left out even when
// Config.Algorithms and Dependencies.IdentityClaims would otherwise
// advertise them — such a server never issues an ID token or answers
// UserInfo.
func TestMetadataOAuthOnlyOmitsConfiguredOIDCAlgorithms(t *testing.T) {
	cfg := validConfig(t)
	cfg.OAuthOnly = true
	cfg.Algorithms.IDToken = nil
	cfg.Limits.IDTokenLifetime = 0
	cfg.Algorithms.IDTokenEncryptionKeyManagement = server.KeyManagementAlgorithmSet{fapi.RSAOAEP256}
	cfg.Algorithms.IDTokenEncryptionContentEncryption = server.ContentEncryptionAlgorithmSet{fapi.A256GCM}
	cfg.Algorithms.UserInfo = server.AlgorithmSet{fapi.ES256}
	cfg.Algorithms.UserInfoEncryptionKeyManagement = server.KeyManagementAlgorithmSet{fapi.RSAOAEP256}
	cfg.Algorithms.UserInfoEncryptionContentEncryption = server.ContentEncryptionAlgorithmSet{fapi.A256GCM}
	deps := validDependencies()
	deps.ClientEncryptionKeys = fakeClientEncryptionKeySource{}
	deps.IdentityClaims = fakeIdentityClaims{}

	srv, err := server.New(cfg, deps)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	md := srv.Metadata(context.Background())

	for name, got := range map[string][]string{
		"IDTokenEncryptionAlgValuesSupported":  md.IDTokenEncryptionAlgValuesSupported,
		"IDTokenEncryptionEncValuesSupported":  md.IDTokenEncryptionEncValuesSupported,
		"UserInfoSigningAlgValuesSupported":    md.UserInfoSigningAlgValuesSupported,
		"UserInfoEncryptionAlgValuesSupported": md.UserInfoEncryptionAlgValuesSupported,
		"UserInfoEncryptionEncValuesSupported": md.UserInfoEncryptionEncValuesSupported,
	} {
		if len(got) != 0 {
			t.Errorf("%s = %v, want empty under OAuthOnly", name, got)
		}
	}
	if md.ClaimsParameterSupported {
		t.Errorf("ClaimsParameterSupported = true, want false under OAuthOnly")
	}
}

func TestMetadataOmitsClientCredentialsGrantWhenDisabled(t *testing.T) {
	h := newHarness(t, server.ProfileFAPISecurity, true) // ClientCredentialsGrant left false
	md := h.server.Metadata(context.Background())

	if containsString(md.GrantTypesSupported, "client_credentials") {
		t.Fatalf("GrantTypesSupported = %v, want it to omit client_credentials", md.GrantTypesSupported)
	}
}

func TestMetadataIncludesClientCredentialsGrantWhenEnabled(t *testing.T) {
	h := newHarnessWithClientCredentialsGrant(t, storage.SenderConstrainDPoP, true)
	md := h.server.Metadata(context.Background())

	if !containsString(md.GrantTypesSupported, "client_credentials") {
		t.Fatalf("GrantTypesSupported = %v, want it to contain client_credentials", md.GrantTypesSupported)
	}
	// Every other grant type stays advertised alongside it, not replaced.
	if !containsString(md.GrantTypesSupported, "authorization_code") || !containsString(md.GrantTypesSupported, "refresh_token") {
		t.Fatalf("GrantTypesSupported = %v, want to still contain authorization_code and refresh_token", md.GrantTypesSupported)
	}
}

func TestMetadataClaimsParameterSupported(t *testing.T) {
	newServer := func(t *testing.T, oauthOnly bool, source server.IdentityClaimsSource) server.Metadata {
		t.Helper()
		cfg := validConfig(t)
		if oauthOnly {
			cfg.OAuthOnly = true
			cfg.Algorithms.IDToken = nil
			cfg.Limits.IDTokenLifetime = 0
		}
		deps := validDependencies()
		deps.IdentityClaims = source
		srv, err := server.New(cfg, deps)
		if err != nil {
			t.Fatalf("New: %v", err)
		}
		return srv.Metadata(context.Background())
	}
	source := fakeIdentityClaims{subject: "user-1"}

	if !newServer(t, false, source).ClaimsParameterSupported {
		t.Error("ClaimsParameterSupported = false with an IdentityClaimsSource, want true")
	}
	// Accepted but without effect: not advertised.
	if newServer(t, false, nil).ClaimsParameterSupported {
		t.Error("ClaimsParameterSupported = true with no IdentityClaimsSource, want false")
	}
	// No ID token, so nothing for the parameter to shape.
	if newServer(t, true, source).ClaimsParameterSupported {
		t.Error("ClaimsParameterSupported = true under OAuthOnly, want false")
	}
}

func TestMetadataClientRegistrationTypesSupported(t *testing.T) {
	srv, err := server.New(validConfig(t), validDependencies())
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	if got := srv.Metadata(context.Background()).ClientRegistrationTypesSupported; len(got) != 0 {
		t.Errorf("ClientRegistrationTypesSupported = %v without automatic registration, want empty", got)
	}

	f := setupAutomaticRegistrationFixture(t, testRedirectURI)
	md := newAutomaticRegistrationTestServer(t, f).Metadata(context.Background())
	if len(md.ClientRegistrationTypesSupported) != 1 || md.ClientRegistrationTypesSupported[0] != "automatic" {
		t.Errorf("ClientRegistrationTypesSupported = %v with automatic registration, want [automatic]", md.ClientRegistrationTypesSupported)
	}
	raw, err := json.Marshal(md)
	if err != nil {
		t.Fatal(err)
	}
	var wire map[string]json.RawMessage
	if err := json.Unmarshal(raw, &wire); err != nil {
		t.Fatal(err)
	}
	if string(wire["client_registration_types_supported"]) != `["automatic"]` {
		t.Errorf("client_registration_types_supported = %s, want [\"automatic\"]", wire["client_registration_types_supported"])
	}
}

// TestMetadataWriteJSON: Metadata.WriteJSON writes the document as a 200
// JSON response that decodes back to the same metadata.
func TestMetadataWriteJSON(t *testing.T) {
	h := newHarness(t, server.ProfileFAPISecurity, true)
	md := h.server.Metadata(context.Background())

	rec := httptest.NewRecorder()
	md.WriteJSON(rec)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", rec.Code)
	}
	if ct := rec.Header().Get("Content-Type"); ct != "application/json" {
		t.Fatalf("Content-Type = %q, want application/json", ct)
	}
	var got map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
		t.Fatalf("body isn't JSON: %v", err)
	}
	if got["issuer"] != testIssuer || got["token_endpoint"] != testTokenEndpoint {
		t.Fatalf("issuer, token_endpoint = %v, %v; want %q, %q", got["issuer"], got["token_endpoint"], testIssuer, testTokenEndpoint)
	}
}
