package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"slices"
	"testing"

	fapi "go.idfoundry.dev/fapigo"
	"go.idfoundry.dev/fapigo/server"
)

// interopServer serves a server built with interop's options.
func interopServer(t *testing.T, interop InteropConfig) http.Handler {
	t.Helper()
	issuer, err := fapi.ParseIssuerURL("https://as.interop.test")
	if err != nil {
		t.Fatal(err)
	}
	mux, err := newServerMux(ResolvedConfig{
		ListenAddr:        "127.0.0.1:0",
		Issuer:            issuer,
		Profile:           server.ProfileFAPISecurity,
		DefaultSubject:    smokeSubject,
		Algorithms:        server.RecommendedAlgorithms(),
		Limits:            server.RecommendedLimits(),
		AccessTokenFormat: AccessTokenFormatJWT,
		AdvertisedScopes:  []string{"openid"},
		Interop:           interop,
	}, false, false, false, false, false, "", "")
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
// and extension_client_signatures accepts ES384, ES512, ML-DSA-65 and
// ML-DSA-87 client assertions and request objects. Without them, none of this appears:
// the conformance runs see FAPI 2.0's algorithms alone.
func TestInteropOptions(t *testing.T) {
	fapi2 := []string{"ES256", "PS256", "EdDSA"}
	extended := append(slices.Clone(fapi2), "ES384", "ES512", "ML-DSA-65", "ML-DSA-87")
	for _, tc := range []struct {
		name          string
		interop       InteropConfig
		idTokens      []string
		clientSigning []string
		wantCurves    []string
		wantAKP       bool
	}{
		{"none", InteropConfig{}, []string{"ES256"}, fapi2, nil, false},
		{"extension_id_tokens", InteropConfig{ExtensionIDTokens: true}, []string{"ES256", "ES384", "ES512", "ML-DSA-65", "ML-DSA-87"}, fapi2, []string{"P-384", "P-521"}, false},
		{"unused_akp_key", InteropConfig{UnusedAKPKey: true}, []string{"ES256"}, fapi2, nil, true},
		{"extension_client_signatures", InteropConfig{ExtensionClientSignatures: true}, []string{"ES256"}, extended, nil, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			mux := interopServer(t, tc.interop)
			var metadata struct {
				IDTokenAlgs       []string `json:"id_token_signing_alg_values_supported"`
				AssertionAlgs     []string `json:"token_endpoint_auth_signing_alg_values_supported"`
				RequestObjectAlgs []string `json:"request_object_signing_alg_values_supported"`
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

			var set struct{ Keys []publishedKey }
			get(t, mux, "/jwks", &set)
			var curves []string
			akp := false
			for _, k := range set.Keys {
				if k.Crv == "P-384" || k.Crv == "P-521" {
					curves = append(curves, k.Crv)
				}
				if k.Kty == "AKP" && k.Kid == unusedAKPKeyID {
					akp = k.Alg == "ML-DSA-65"
				}
			}
			slices.Sort(curves)
			if !slices.Equal(curves, tc.wantCurves) {
				t.Errorf("JWKS extension curves = %v, want %v", curves, tc.wantCurves)
			}
			if akp != tc.wantAKP {
				t.Errorf("JWKS has the unused ML-DSA-65 AKP key: %v, want %v (keys %+v)", akp, tc.wantAKP, set.Keys)
			}
		})
	}
}
