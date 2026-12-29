package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"

	fapi "go.idfoundry.dev/fapigo"
	"go.idfoundry.dev/fapigo/server"
)

// interopServer serves a server built with interop's options.
func interopServer(t *testing.T, interop InteropConfig) http.Handler {
	t.Helper()
	return serverWith(t, func(r *ResolvedConfig) { r.Interop = interop })
}

// serverWith serves a server built from a minimal configuration, as
// mutate leaves it.
func serverWith(t *testing.T, mutate func(*ResolvedConfig)) http.Handler {
	t.Helper()
	issuer, err := fapi.ParseIssuerURL("https://as.interop.test")
	if err != nil {
		t.Fatal(err)
	}
	resolved := ResolvedConfig{
		ListenAddr:        "127.0.0.1:0",
		Issuer:            issuer,
		Profile:           server.ProfileFAPISecurity,
		DefaultSubject:    smokeSubject,
		Algorithms:        server.RecommendedAlgorithms(),
		Limits:            server.RecommendedLimits(),
		AccessTokenFormat: AccessTokenFormatJWT,
		AdvertisedScopes:  []string{"openid"},
	}
	mutate(&resolved)
	mux, err := newServerMux(resolved, false, false, false, false, false, "", "")
	if err != nil {
		t.Fatalf("newServerMux: %v", err)
	}
	return mux
}

// get decodes the JSON mux serves at path into v.
func get(t *testing.T, mux http.Handler, path string, v any) {
	t.Helper()
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "https://as.interop.test"+path, nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("GET %s = %d: %s", path, rec.Code, rec.Body)
	}
	if err := json.Unmarshal(rec.Body.Bytes(), v); err != nil {
		t.Fatalf("GET %s: %v", path, err)
	}
}

type publishedKey struct {
	Kty, Crv, Alg, Kid string
}

// TestInteropOptions: the interop config's extension_id_tokens offers
// ES384, ES512, ML-DSA-65 and ML-DSA-87 ID tokens beside ES256,
// publishing a P-384, a P-521 and two AKP keys; unused_akp_key publishes
// an ML-DSA-65 AKP key nothing is signed with beside the server's own;
// extension_client_signatures accepts ES384, ES512, ML-DSA-65 and
// ML-DSA-87 client assertions and request objects; fapi2_id_tokens
// offers PS256, EdDSA and Ed25519 ID tokens beside ES256, publishing an
// RSA and two Ed25519 keys; and ed25519_dpop_proofs accepts Ed25519 DPoP
// proofs. Without them, none of this appears: the conformance runs see
// the recommended algorithms alone, which accept client assertions and
// request objects under EdDSA's two names and DPoP proofs under one.
func TestInteropOptions(t *testing.T) {
	recommended := []string{"ES256", "PS256", "EdDSA", "Ed25519"}
	extended := append(slices.Clone(recommended), "ES384", "ES512", "ML-DSA-65", "ML-DSA-87")
	dpopDefault := []string{"ES256", "PS256", "EdDSA"}
	for _, tc := range []struct {
		name          string
		interop       InteropConfig
		idTokens      []string
		clientSigning []string
		dpop          []string
		wantCurves    []string
		wantAKP       bool
	}{
		{"none", InteropConfig{}, []string{"ES256"}, recommended, dpopDefault, nil, false},
		{"extension_id_tokens", InteropConfig{ExtensionIDTokens: true}, []string{"ES256", "ES384", "ES512", "ML-DSA-65", "ML-DSA-87"}, recommended, dpopDefault, []string{"P-384", "P-521"}, false},
		{"unused_akp_key", InteropConfig{UnusedAKPKey: true}, []string{"ES256"}, recommended, dpopDefault, nil, true},
		{"extension_client_signatures", InteropConfig{ExtensionClientSignatures: true}, []string{"ES256"}, extended, dpopDefault, nil, false},
		{"fapi2_id_tokens", InteropConfig{FAPI2IDTokens: true}, []string{"ES256", "PS256", "EdDSA", "Ed25519"}, recommended, dpopDefault, []string{"Ed25519", "Ed25519", "RSA"}, false},
		{"ed25519_dpop_proofs", InteropConfig{Ed25519DPoPProofs: true}, []string{"ES256"}, recommended, recommended, nil, false},
		{"issuer_audience_only", InteropConfig{IssuerAudienceOnly: true}, []string{"ES256"}, recommended, dpopDefault, nil, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			mux := interopServer(t, tc.interop)
			var metadata struct {
				IDTokenAlgs       []string `json:"id_token_signing_alg_values_supported"`
				AssertionAlgs     []string `json:"token_endpoint_auth_signing_alg_values_supported"`
				RequestObjectAlgs []string `json:"request_object_signing_alg_values_supported"`
				DPoPAlgs          []string `json:"dpop_signing_alg_values_supported"`
			}
			get(t, mux, "/.well-known/openid-configuration", &metadata)
			if !slices.Equal(metadata.IDTokenAlgs, tc.idTokens) {
				t.Errorf("id_token_signing_alg_values_supported = %v, want %v", metadata.IDTokenAlgs, tc.idTokens)
			}
			if !slices.Equal(metadata.AssertionAlgs, tc.clientSigning) {
				t.Errorf("token_endpoint_auth_signing_alg_values_supported = %v, want %v", metadata.AssertionAlgs, tc.clientSigning)
			}
			if !slices.Equal(metadata.RequestObjectAlgs, tc.clientSigning) {
				t.Errorf("request_object_signing_alg_values_supported = %v, want %v", metadata.RequestObjectAlgs, tc.clientSigning)
			}
			if !slices.Equal(metadata.DPoPAlgs, tc.dpop) {
				t.Errorf("dpop_signing_alg_values_supported = %v, want %v", metadata.DPoPAlgs, tc.dpop)
			}

			var set struct{ Keys []publishedKey }
			get(t, mux, "/jwks", &set)
			var curves []string
			akp := false
			for _, k := range set.Keys {
				switch {
				case k.Crv == "P-384", k.Crv == "P-521", k.Crv == "Ed25519":
					curves = append(curves, k.Crv)
				case k.Kty == "RSA":
					curves = append(curves, k.Kty)
				}
				if k.Kty == "AKP" && k.Kid == unusedAKPKeyID {
					akp = k.Alg == "ML-DSA-65"
				}
			}
			slices.Sort(curves)
			if !slices.Equal(curves, tc.wantCurves) {
				t.Errorf("JWKS keys beyond P-256 = %v, want %v", curves, tc.wantCurves)
			}
			if akp != tc.wantAKP {
				t.Errorf("JWKS has the unused ML-DSA-65 AKP key: %v, want %v (keys %+v)", akp, tc.wantAKP, set.Keys)
			}
		})
	}
}

// TestTokenRevocationFlag: -token-revocation advertises the revocation
// endpoint and serves it, refusing a request that authenticates no
// client. Without the flag the metadata names none, and the route
// answers server_error.
func TestTokenRevocationFlag(t *testing.T) {
	for _, tc := range []struct {
		name       string
		enabled    bool
		endpoint   string
		wantStatus int
	}{
		{"on", true, "https://as.interop.test/revoke", http.StatusUnauthorized},
		{"off", false, "", http.StatusInternalServerError},
	} {
		t.Run(tc.name, func(t *testing.T) {
			mux := serverWith(t, func(r *ResolvedConfig) { r.TokenRevocation = tc.enabled })
			var metadata struct {
				RevocationEndpoint string `json:"revocation_endpoint"`
			}
			get(t, mux, "/.well-known/openid-configuration", &metadata)
			if metadata.RevocationEndpoint != tc.endpoint {
				t.Errorf("revocation_endpoint = %q, want %q", metadata.RevocationEndpoint, tc.endpoint)
			}
			req := httptest.NewRequest(http.MethodPost, "https://as.interop.test/revoke", strings.NewReader("token=unknown"))
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			rec := httptest.NewRecorder()
			mux.ServeHTTP(rec, req)
			if rec.Code != tc.wantStatus {
				t.Errorf("POST /revoke = %d, want %d: %s", rec.Code, tc.wantStatus, rec.Body)
			}
		})
	}
}
