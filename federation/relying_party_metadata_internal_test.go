package federation

import (
	"encoding/json"
	"reflect"
	"testing"
)

// TestOpenIDRelyingPartyMetadataSigningAlgorithmsReachAutomaticRegistration
// checks that every signing algorithm an RP can publish through
// OpenIDRelyingPartyMetadata is read, under the same name, by
// automatic registration's algorithm choice.
func TestOpenIDRelyingPartyMetadataSigningAlgorithmsReachAutomaticRegistration(t *testing.T) {
	raw, err := json.Marshal(OpenIDRelyingPartyMetadata{
		TokenEndpointAuthSigningAlg:                "ES256",
		TokenEndpointAuthSigningAlgValuesSupported: []string{"ES256", "PS256"},
		IDTokenSignedResponseAlg:                   "ES512",
		IDTokenSigningAlgValuesSupported:           []string{"ES256", "ES512"},
		AuthorizationSignedResponseAlg:             "PS256",
		AuthorizationSigningAlgValuesSupported:     []string{"PS256", "EdDSA"},
		UserinfoSignedResponseAlg:                  "EdDSA",
		UserinfoSigningAlgValuesSupported:          []string{"EdDSA"},
		RequestObjectSigningAlg:                    "ES384",
		RequestObjectSigningAlgValuesSupported:     []string{"ES384", "ES256"},
	})
	if err != nil {
		t.Fatal(err)
	}
	var got relyingPartyMetadata
	if err := json.Unmarshal(raw, &got); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		name      string
		got, want any
	}{
		{"token_endpoint_auth_signing_alg", got.TokenEndpointAuthSigningAlg, "ES256"},
		{"token_endpoint_auth_signing_alg_values_supported", got.TokenEndpointAuthSigningAlgValuesSupported, []string{"ES256", "PS256"}},
		{"id_token_signed_response_alg", got.IDTokenSignedResponseAlg, "ES512"},
		{"id_token_signing_alg_values_supported", got.IDTokenSigningAlgValuesSupported, []string{"ES256", "ES512"}},
		{"authorization_signed_response_alg", got.AuthorizationSignedResponseAlg, "PS256"},
		{"authorization_signing_alg_values_supported", got.AuthorizationSigningAlgValuesSupported, []string{"PS256", "EdDSA"}},
		{"userinfo_signed_response_alg", got.UserinfoSignedResponseAlg, "EdDSA"},
		{"userinfo_signing_alg_values_supported", got.UserinfoSigningAlgValuesSupported, []string{"EdDSA"}},
		{"request_object_signing_alg", got.RequestObjectSigningAlg, "ES384"},
		{"request_object_signing_alg_values_supported", got.RequestObjectSigningAlgValuesSupported, []string{"ES384", "ES256"}},
	} {
		if !reflect.DeepEqual(c.got, c.want) {
			t.Errorf("%s: automatic registration read %v, want %v", c.name, c.got, c.want)
		}
	}
}
