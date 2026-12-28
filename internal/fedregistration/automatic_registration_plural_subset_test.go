package fedregistration_test

import (
	"fmt"
	"slices"
	"testing"

	fapi "go.idfoundry.dev/fapigo"
)

// TestAutomaticRegistrationHoldsTheSingularToSubsetOfOnThePlural: a
// superior's subset_of on an RP Metadata Choices 1.0 plural parameter,
// for an RP declaring only the singular sibling. subset_of acts only on
// a plural that is present (OpenID Federation 1.0 §6.1.3.1.5), so
// without this the RP registers a singular value the superior left out
// of the plural, which an RP declaring both parameters can't: its
// singular must be among the narrowed plural (§2).
func TestAutomaticRegistrationHoldsTheSingularToSubsetOfOnThePlural(t *testing.T) {
	for _, tc := range []struct{ single, plural, declared, other string }{
		{"token_endpoint_auth_signing_alg", "token_endpoint_auth_signing_alg_values_supported", "ES256", "PS256"},
		{"token_endpoint_auth_method", "token_endpoint_auth_methods_supported", "private_key_jwt", "tls_client_auth"},
		{"id_token_signed_response_alg", "id_token_signing_alg_values_supported", "PS256", "ES256"},
	} {
		for _, withPlural := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/plural declared %v", tc.plural, withPlural), func(t *testing.T) {
				members := map[string]any{
					"redirect_uris":                   []string{"https://rp.example.org/cb"},
					"token_endpoint_auth_method":      "private_key_jwt",
					"token_endpoint_auth_signing_alg": "ES256",
					"tls_client_auth_subject_dn":      "CN=rp.example.org",
				}
				members[tc.single] = tc.declared
				if withPlural {
					// The control: an RP declaring both is refused.
					members[tc.plural] = []string{tc.declared, tc.other}
				}
				f := setupAutomaticRegistrationFixtureWithPolicy(t, rpMetadataMembers(t, members),
					mustPolicy(t, `{"openid_relying_party":{"`+tc.plural+`":{"subset_of":["`+tc.other+`"]}}}`))
				cfg := validAutomaticRegistrationConfig()
				cfg.ClientAssertionAlgorithms = []fapi.SignatureAlgorithm{fapi.ES256, fapi.PS256}
				cfg.IDTokenSigningAlgorithms = []fapi.SignatureAlgorithm{fapi.ES256, fapi.PS256}
				client, err := resolveWith(t, f, cfg)
				if err == nil {
					t.Fatalf("ResolveClient registered (assertion algs %v, methods %v, ID token alg %v), want %s %q refused under subset_of %q on %s",
						client.ClientAssertionAlgorithms(), client.ClientAuthMethods(), client.IDTokenSigningAlgorithm(), tc.single, tc.declared, tc.other, tc.plural)
				}
			})
		}
	}
}

// TestAutomaticRegistrationHoldsSingularChoicesToSubsetOfOnThePlural: a
// singular value within a superior's subset_of on the plural registers,
// and an RP declaring neither parameter gets the OP's own algorithms as
// far as the subset_of permits them: the first it permits for the ID
// token, and only those it permits for client assertions.
func TestAutomaticRegistrationHoldsSingularChoicesToSubsetOfOnThePlural(t *testing.T) {
	for name, declared := range map[string]map[string]any{
		"declared within":  {"token_endpoint_auth_signing_alg": "PS256", "id_token_signed_response_alg": "PS256"},
		"neither declared": {},
	} {
		t.Run(name, func(t *testing.T) {
			members := map[string]any{
				"redirect_uris":              []string{"https://rp.example.org/cb"},
				"token_endpoint_auth_method": "private_key_jwt",
			}
			for k, v := range declared {
				members[k] = v
			}
			f := setupAutomaticRegistrationFixtureWithPolicy(t, rpMetadataMembers(t, members), mustPolicy(t, `{"openid_relying_party":{
				"token_endpoint_auth_signing_alg_values_supported":{"subset_of":["PS256"]},
				"id_token_signing_alg_values_supported":{"subset_of":["PS256"]}}}`))
			cfg := validAutomaticRegistrationConfig()
			cfg.ClientAssertionAlgorithms = []fapi.SignatureAlgorithm{fapi.ES256, fapi.PS256}
			cfg.IDTokenSigningAlgorithms = []fapi.SignatureAlgorithm{fapi.ES256, fapi.PS256}
			client, err := resolveWith(t, f, cfg)
			if err != nil {
				t.Fatalf("ResolveClient: %v", err)
			}
			if got, want := client.ClientAssertionAlgorithms(), []fapi.SignatureAlgorithm{fapi.PS256}; !slices.Equal(got, want) {
				t.Errorf("ClientAssertionAlgorithms() = %v, want %v", got, want)
			}
			if got := client.IDTokenSigningAlgorithm(); got != fapi.PS256 {
				t.Errorf("IDTokenSigningAlgorithm() = %v, want %v", got, fapi.PS256)
			}
		})
	}
}
