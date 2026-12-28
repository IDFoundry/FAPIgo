package fedregistration_test

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"testing"

	fapi "go.idfoundry.dev/fapigo"
	"go.idfoundry.dev/fapigo/internal/fedregistration"
	"go.idfoundry.dev/fapigo/storage"
)

// resolveUnderPolicy registers the fixture RP publishing members (plus
// its jwks) under policy, a Trust Anchor's openid_relying_party
// metadata_policy, with ES256 and PS256 as the OP's default assertion
// algorithms.
func resolveUnderPolicy(t *testing.T, policy string, members map[string]any) (storage.RegisteredClient, error) {
	t.Helper()
	f := setupAutomaticRegistrationFixtureWithPolicy(t, rpMetadataMembers(t, members),
		mustPolicy(t, `{"openid_relying_party":`+policy+`}`))
	cfg := validAutomaticRegistrationConfig()
	cfg.ClientAssertionAlgorithms = []fapi.SignatureAlgorithm{fapi.ES256, fapi.PS256}
	repo, err := fedregistration.NewAutomaticClientRepository(cfg, fedregistration.AutomaticRegistrationDependencies{Clients: alwaysFailsRepository{}, Resolver: f.newResolver(t), HTTP: f.fetcher, Clock: fixedClock{now: f.now}})
	if err != nil {
		t.Fatalf("NewAutomaticClientRepository: %v", err)
	}
	return repo.ResolveClient(context.Background(), fapi.ClientID(f.rpID))
}

// TestAutomaticRegistrationHoldsAlgorithmChoicesToPolicy: a superior's
// one_of (or value) on token_endpoint_auth_signing_alg bounds the
// algorithms the RP registers however it declares them — with the
// singular parameter, its RP Metadata Choices plural sibling, or neither
// (the OP's defaults) — since the policy itself checks only the singular
// parameter, and only when it is present.
func TestAutomaticRegistrationHoldsAlgorithmChoicesToPolicy(t *testing.T) {
	base := map[string]any{"redirect_uris": []string{"https://rp.example.org/cb"}, "token_endpoint_auth_method": "private_key_jwt"}
	with := func(extra map[string]any) map[string]any {
		m := map[string]any{}
		for k, v := range base {
			m[k] = v
		}
		for k, v := range extra {
			m[k] = v
		}
		return m
	}
	oneOfPS256 := `{"token_endpoint_auth_signing_alg":{"one_of":["PS256"]}}`
	for _, tc := range []struct {
		name    string
		policy  string
		members map[string]any
		want    []fapi.SignatureAlgorithm // nil: refused
	}{
		{"plural outside one_of", oneOfPS256, with(map[string]any{"token_endpoint_auth_signing_alg_values_supported": []string{"ES256"}}), nil},
		{"plural narrowed to one_of", oneOfPS256, with(map[string]any{"token_endpoint_auth_signing_alg_values_supported": []string{"ES256", "PS256"}}), []fapi.SignatureAlgorithm{fapi.PS256}},
		{"defaults narrowed to one_of", oneOfPS256, base, []fapi.SignatureAlgorithm{fapi.PS256}},
		{"singular within one_of", oneOfPS256, with(map[string]any{"token_endpoint_auth_signing_alg": "PS256"}), []fapi.SignatureAlgorithm{fapi.PS256}},
		{"plural outside value", `{"token_endpoint_auth_signing_alg":{"value":"PS256"}}`, with(map[string]any{"token_endpoint_auth_signing_alg_values_supported": []string{"ES256"}}), nil},
		{"defaults outside one_of", `{"token_endpoint_auth_signing_alg":{"one_of":["RS256"]}}`, base, nil},
		// subset_of on the plural can leave it empty: that declares no
		// algorithm, never "none declared, use the defaults".
		{"plural emptied by subset_of", `{"token_endpoint_auth_signing_alg_values_supported":{"subset_of":["RS256"]}}`, with(map[string]any{"token_endpoint_auth_signing_alg_values_supported": []string{"ES256"}}), nil},
		{"no policy", `{}`, with(map[string]any{"token_endpoint_auth_signing_alg_values_supported": []string{"ES256"}}), []fapi.SignatureAlgorithm{fapi.ES256}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			checkRegisteredUnderPolicy(t, tc.policy, tc.members, tc.want, "ClientAssertionAlgorithms()", storage.RegisteredClient.ClientAssertionAlgorithms)
		})
	}
}

// checkRegisteredUnderPolicy registers an RP publishing members under a
// Trust Anchor's metadata policy, and checks that registered reads want
// from the client (what names it in a failure), or, when want is nil,
// that the registration was refused.
func checkRegisteredUnderPolicy[T comparable](t *testing.T, policy string, members map[string]any, want []T, what string, registered func(storage.RegisteredClient) []T) {
	t.Helper()
	client, err := resolveUnderPolicy(t, policy, members)
	if want == nil {
		if err == nil {
			t.Fatalf("ResolveClient registered %v, want the registration refused", registered(client))
		}
		return
	}
	if err != nil {
		t.Fatalf("ResolveClient: %v", err)
	}
	if got := registered(client); !slices.Equal(got, want) {
		t.Errorf("%s = %v, want %v", what, got, want)
	}
}

// TestAutomaticRegistrationHoldsMethodChoicesToPolicy: likewise for
// token_endpoint_auth_method and token_endpoint_auth_methods_supported.
func TestAutomaticRegistrationHoldsMethodChoicesToPolicy(t *testing.T) {
	members := func(extra map[string]any) map[string]any {
		m := map[string]any{
			"redirect_uris":                   []string{"https://rp.example.org/cb"},
			"token_endpoint_auth_signing_alg": "ES256",
			"tls_client_auth_subject_dn":      "CN=rp.example.org",
		}
		for k, v := range extra {
			m[k] = v
		}
		return m
	}
	both := []string{"tls_client_auth", "private_key_jwt"}
	for _, tc := range []struct {
		name    string
		policy  string
		members map[string]any
		want    []storage.ClientAuthMethod // nil: refused
	}{
		{"plural narrowed to one_of", `{"token_endpoint_auth_method":{"one_of":["private_key_jwt"]}}`,
			members(map[string]any{"token_endpoint_auth_methods_supported": both}),
			[]storage.ClientAuthMethod{storage.ClientAuthMethodPrivateKeyJWT}},
		{"plural outside one_of", `{"token_endpoint_auth_method":{"one_of":["private_key_jwt"]}}`,
			members(map[string]any{"token_endpoint_auth_methods_supported": []string{"tls_client_auth"}}), nil},
		{"plural narrowed to value", `{"token_endpoint_auth_method":{"value":"private_key_jwt"}}`,
			members(map[string]any{"token_endpoint_auth_methods_supported": both}),
			[]storage.ClientAuthMethod{storage.ClientAuthMethodPrivateKeyJWT}},
		// §12.1.4: with no policy on the method, every mutually supported
		// one is registered.
		{"no policy", `{}`,
			members(map[string]any{"token_endpoint_auth_methods_supported": both}),
			[]storage.ClientAuthMethod{storage.ClientAuthMethodTLSClientAuth, storage.ClientAuthMethodPrivateKeyJWT}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			checkRegisteredUnderPolicy(t, tc.policy, tc.members, tc.want, "ClientAuthMethods()", storage.RegisteredClient.ClientAuthMethods)
		})
	}
}

// TestAutomaticRegistrationRefusesEmptyStringParameters: an empty
// string is present to a metadata policy, so it meets essential, but
// would read as left out; every string parameter registration reads
// refuses it. (null never gets this far: OpenID Federation 1.0 §5
// prohibits it as a metadata value, so the Entity Configuration is
// refused when parsed.)
func TestAutomaticRegistrationRefusesEmptyStringParameters(t *testing.T) {
	base := map[string]any{
		"redirect_uris":                   []string{"https://rp.example.org/cb"},
		"token_endpoint_auth_method":      "private_key_jwt",
		"token_endpoint_auth_signing_alg": "ES256",
	}
	with := func(name string, value any) map[string]any {
		m := map[string]any{name: value}
		for k, v := range base {
			if k != name {
				m[k] = v
			}
		}
		return m
	}
	for _, name := range []string{"subject_type", "client_name", "logo_uri", "request_object_signing_alg", "token_endpoint_auth_signing_alg", "backchannel_token_delivery_mode"} {
		t.Run(name, func(t *testing.T) {
			_, err := resolveUnderPolicy(t, `{"`+name+`":{"essential":true}}`, with(name, ""))
			if err == nil || !strings.Contains(err.Error(), name+" must not be empty") {
				t.Errorf("ResolveClient(%s \"\") = %v, want an empty-value error", name, err)
			}
		})
	}
}

// TestAutomaticRegistrationFailureQuotesRPChoices: the plural choices a
// registration fails over are the RP's own, so the failure
// OnResolutionFailure sees quotes them rather than letting a value with
// a newline forge a log line.
func TestAutomaticRegistrationFailureQuotesRPChoices(t *testing.T) {
	const forged = "x\nlevel=INFO msg=ok"
	for _, members := range []map[string]any{
		{"token_endpoint_auth_methods_supported": []string{forged}},
		{"token_endpoint_auth_method": "private_key_jwt", "token_endpoint_auth_signing_alg_values_supported": []string{forged}},
	} {
		members["redirect_uris"] = []string{"https://rp.example.org/cb"}
		f := setupAutomaticRegistrationFixture(t, rpMetadataMembers(t, members))
		_, failure := resolveWith(t, f, validAutomaticRegistrationConfig())
		if failure == nil || !strings.Contains(failure.Error(), "none of") || strings.Contains(failure.Error(), "\n") {
			t.Errorf("registration failure = %q, want one quoting the RP's choices", failure)
		}
	}
}

// TestAutomaticRegistrationHoldsTheSingularToPolicyOnThePlural: a
// metadata policy on an RP Metadata Choices 1.0 plural parameter, for an
// RP declaring only its singular sibling. value, add and default set the
// plural, which a declared singular must then be among (§2), and
// essential requires the plural to be present, so under each the RP
// registers its singular only when the policy's values hold it, and is
// refused otherwise; a policy holding it registers just that one.
func TestAutomaticRegistrationHoldsTheSingularToPolicyOnThePlural(t *testing.T) {
	families := []choiceFamily{
		{"token_endpoint_auth_signing_alg", "token_endpoint_auth_signing_alg_values_supported", "ES256", "PS256",
			func(c storage.RegisteredClient) string { return joinNames(c.ClientAssertionAlgorithms()) }, "ES256"},
		{"token_endpoint_auth_method", "token_endpoint_auth_methods_supported", "private_key_jwt", "tls_client_auth",
			func(c storage.RegisteredClient) string { return joinNames(c.ClientAuthMethods()) }, "private_key_jwt"},
		{"id_token_signed_response_alg", "id_token_signing_alg_values_supported", "PS256", "ES256",
			func(c storage.RegisteredClient) string { return c.IDTokenSigningAlgorithm().String() }, "PS256"},
	}
	for _, fam := range families {
		for _, tc := range []struct {
			name, operators string
			refused         bool
		}{
			{"value without it", `{"value":["` + fam.other + `"]}`, true},
			{"value with it", `{"value":["` + fam.declared + `"]}`, false},
			{"add of another", `{"add":["` + fam.other + `"]}`, true},
			{"add of it", `{"add":["` + fam.declared + `"]}`, false},
			{"default without it", `{"default":["` + fam.other + `"]}`, true},
			{"default with it", `{"default":["` + fam.declared + `"]}`, false},
			{"essential", `{"essential":true}`, true},
		} {
			t.Run(fam.plural+"/"+tc.name, func(t *testing.T) {
				checkSingularUnderPluralPolicy(t, fam, tc.operators, tc.refused)
			})
		}
	}
}

// choiceFamily is an RP Metadata Choices 1.0 singular parameter and its
// plural sibling, with the value an RP declares for the singular and
// another one.
type choiceFamily struct {
	single, plural, declared, other string
	// registered is what the client was registered with for the
	// family's parameter, and want what it is when that is the
	// declared value alone.
	registered func(storage.RegisteredClient) string
	want       string
}

// checkSingularUnderPluralPolicy registers an RP declaring fam's
// singular parameter alone, under a metadata policy of operators on its
// plural, and checks that it is refused, or registered with the declared
// value alone.
func checkSingularUnderPluralPolicy(t *testing.T, fam choiceFamily, operators string, refused bool) {
	t.Helper()
	members := map[string]any{
		"redirect_uris":                   []string{"https://rp.example.org/cb"},
		"token_endpoint_auth_method":      "private_key_jwt",
		"token_endpoint_auth_signing_alg": "ES256",
		"tls_client_auth_subject_dn":      "CN=rp.example.org",
	}
	members[fam.single] = fam.declared
	f := setupAutomaticRegistrationFixtureWithPolicy(t, rpMetadataMembers(t, members),
		mustPolicy(t, `{"openid_relying_party":{"`+fam.plural+`":`+operators+`}}`))
	cfg := validAutomaticRegistrationConfig()
	cfg.ClientAssertionAlgorithms = []fapi.SignatureAlgorithm{fapi.ES256, fapi.PS256}
	cfg.IDTokenSigningAlgorithms = []fapi.SignatureAlgorithm{fapi.ES256, fapi.PS256}
	client, err := resolveWith(t, f, cfg)
	if refused {
		if err == nil {
			t.Fatalf("ResolveClient registered %s, want the registration refused", fam.registered(client))
		}
		return
	}
	if err != nil {
		t.Fatalf("ResolveClient: %v", err)
	}
	if got := fam.registered(client); got != fam.want {
		t.Errorf("registered %s, want %s, the declared %s alone", got, fam.want, fam.single)
	}
}

// joinNames is each of values' name, space-separated.
func joinNames[T fmt.Stringer](values []T) string {
	names := make([]string, len(values))
	for i, v := range values {
		names[i] = v.String()
	}
	return strings.Join(names, " ")
}
