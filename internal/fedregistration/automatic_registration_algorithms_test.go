package fedregistration_test

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	fapi "go.idfoundry.dev/fapigo"
	"go.idfoundry.dev/fapigo/federation"
	"go.idfoundry.dev/fapigo/internal/fedregistration"
	"go.idfoundry.dev/fapigo/storage"
)

// algorithmChoiceMetadata is the fixture RP's metadata for the tests
// below: private_key_jwt with ES256, plus members.
func algorithmChoiceMetadata(members map[string]any) map[string]any {
	md := map[string]any{
		"redirect_uris":                   []string{"https://rp.example.org/cb"},
		"token_endpoint_auth_method":      "private_key_jwt",
		"token_endpoint_auth_signing_alg": "ES256",
	}
	for k, v := range members {
		md[k] = v
	}
	return md
}

// newAlgorithmChoiceRepository registers the fixture RP publishing
// members under policy, with an OP offering ES256 and PS256 for ID
// tokens, configured further by configure.
func newAlgorithmChoiceRepository(t *testing.T, policy string, members map[string]any, configure func(*fedregistration.AutomaticRegistrationConfig)) (*fedregistration.AutomaticClientRepository, fapi.ClientID) {
	t.Helper()
	f := setupAutomaticRegistrationFixtureWithPolicy(t, rpMetadataMembers(t, algorithmChoiceMetadata(members)),
		mustPolicy(t, `{"openid_relying_party":`+policy+`}`))
	cfg := validAutomaticRegistrationConfig()
	cfg.IDTokenSigningAlgorithms = []fapi.SignatureAlgorithm{fapi.ES256, fapi.PS256}
	if configure != nil {
		configure(&cfg)
	}
	repo, err := fedregistration.NewAutomaticClientRepository(cfg, fedregistration.AutomaticRegistrationDependencies{Clients: alwaysFailsRepository{}, Resolver: f.newResolver(t), HTTP: f.fetcher, Clock: fixedClock{now: f.now}})
	if err != nil {
		t.Fatalf("NewAutomaticClientRepository: %v", err)
	}
	return repo, fapi.ClientID(f.rpID)
}

// TestAutomaticRegistrationHoldsSigningAlgorithmChoicesToPolicy: a
// superior's one_of on id_token_signed_response_alg bounds the algorithm
// chosen from the RP's id_token_signing_alg_values_supported, or from the
// OP's own when it names neither, though the policy itself acts only on
// a parameter that is present.
func TestAutomaticRegistrationHoldsSigningAlgorithmChoicesToPolicy(t *testing.T) {
	oneOfPS256 := `{"id_token_signed_response_alg":{"one_of":["PS256"]}}`
	for _, tc := range []struct {
		name    string
		policy  string
		members map[string]any
		want    fapi.SignatureAlgorithm // zero: refused
	}{
		{"list narrowed to one_of", oneOfPS256, map[string]any{"id_token_signing_alg_values_supported": []string{"ES256", "PS256"}}, fapi.PS256},
		{"list outside one_of", oneOfPS256, map[string]any{"id_token_signing_alg_values_supported": []string{"ES256"}}, 0},
		{"OP's algorithms narrowed to one_of", oneOfPS256, nil, fapi.PS256},
		{"no policy", `{}`, map[string]any{"id_token_signing_alg_values_supported": []string{"ES256", "PS256"}}, fapi.ES256},
	} {
		t.Run(tc.name, func(t *testing.T) {
			repo, id := newAlgorithmChoiceRepository(t, tc.policy, tc.members, nil)
			client, err := repo.ResolveClient(context.Background(), id)
			if tc.want == 0 {
				if err == nil {
					t.Fatalf("ResolveClient registered %v, want the registration refused", client.IDTokenSigningAlgorithm())
				}
				return
			}
			if err != nil {
				t.Fatalf("ResolveClient: %v", err)
			}
			if got := client.IDTokenSigningAlgorithm(); got != tc.want {
				t.Errorf("IDTokenSigningAlgorithm() = %v, want %v", got, tc.want)
			}
		})
	}
}

// TestAutomaticRegistrationReportsRegisteredAlgorithms: OnRegistered is
// told, once per registration, what the RP advertised and what it was
// registered with. It runs once the registration is cached, so resolving
// the same client_id from it doesn't wait on the resolution calling it.
func TestAutomaticRegistrationReportsRegisteredAlgorithms(t *testing.T) {
	var reports []federation.RegisteredAlgorithms
	var fromHook error
	var repo *fedregistration.AutomaticClientRepository
	repo, id := newAlgorithmChoiceRepository(t, `{}`,
		map[string]any{"id_token_signing_alg_values_supported": []string{"PS256", "RS256"}},
		func(cfg *fedregistration.AutomaticRegistrationConfig) {
			cfg.OnRegistered = func(ctx context.Context, algs federation.RegisteredAlgorithms) {
				reports = append(reports, algs)
				_, fromHook = repo.ResolveClient(ctx, fapi.ClientID(algs.EntityID))
			}
		})
	for range 2 {
		if _, err := repo.ResolveClient(context.Background(), id); err != nil {
			t.Fatalf("ResolveClient: %v", err)
		}
	}
	if len(reports) != 1 {
		t.Fatalf("OnRegistered called %d times, want once for one registration", len(reports))
	}
	if fromHook != nil {
		t.Errorf("ResolveClient from OnRegistered = %v, want the cached registration", fromHook)
	}
	got := reports[0]
	if got.EntityID != string(id) {
		t.Errorf("EntityID = %q, want %q", got.EntityID, id)
	}
	if !slices.Equal(got.IDToken.Supported, []string{"PS256", "RS256"}) || !slices.Equal(got.IDToken.Registered, []fapi.SignatureAlgorithm{fapi.PS256}) {
		t.Errorf("IDToken = %+v, want PS256 and RS256 advertised and PS256 registered", got.IDToken)
	}
	if got.ClientAssertion.Declared != "ES256" || !slices.Equal(got.ClientAssertion.Registered, []fapi.SignatureAlgorithm{fapi.ES256}) {
		t.Errorf("ClientAssertion = %+v, want ES256 declared and registered", got.ClientAssertion)
	}
}

// TestAutomaticRegistrationRequirementsOutage: an EntityRequirements
// error wrapping storage.ErrStoreUnavailable fails the registration as
// unavailable (the server answers server_error, not invalid_client),
// both for the request that ran the resolution and for one answered
// from the remembered failure. Any other error is an ordinary
// registration failure.
func TestAutomaticRegistrationRequirementsOutage(t *testing.T) {
	for _, tc := range []struct {
		name            string
		err             error
		wantUnavailable bool
	}{
		{"outage", fmt.Errorf("requirements store: %w", storage.ErrStoreUnavailable), true},
		{"refusal", errors.New("entity is suspended"), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			calls := 0
			repo, id := newAlgorithmChoiceRepository(t, `{}`, nil, func(cfg *fedregistration.AutomaticRegistrationConfig) {
				cfg.FailureCacheAge = time.Hour
				cfg.EntityRequirements = func(context.Context, string) (federation.EntityRequirements, error) {
					calls++
					return federation.EntityRequirements{}, tc.err
				}
			})
			for i := range 2 {
				_, err := repo.ResolveClient(context.Background(), id)
				if err == nil {
					t.Fatalf("ResolveClient #%d = nil error, want the registration failed", i+1)
				}
				if got := errors.Is(err, storage.ErrStoreUnavailable); got != tc.wantUnavailable {
					t.Errorf("ResolveClient #%d = %v; wraps storage.ErrStoreUnavailable = %v, want %v", i+1, err, got, tc.wantUnavailable)
				}
			}
			if calls != 1 {
				t.Errorf("EntityRequirements called %d times, want once: the failure is remembered", calls)
			}
		})
	}
}

// TestNewAutomaticClientRepositoryGuardsExtensionAlgorithms: an
// algorithm FAPI 2.0 doesn't list is refused in the repository's config
// unless the resolver it is given has ExtensionAlgorithms on.
func TestNewAutomaticClientRepositoryGuardsExtensionAlgorithms(t *testing.T) {
	f := setupAutomaticRegistrationFixture(t, nil)
	cfg := validAutomaticRegistrationConfig()
	cfg.IDTokenSigningAlgorithms = []fapi.SignatureAlgorithm{fapi.ES256, fapi.ES384}
	_, err := fedregistration.NewAutomaticClientRepository(cfg, fedregistration.AutomaticRegistrationDependencies{Clients: alwaysFailsRepository{}, Resolver: f.newResolver(t), HTTP: f.fetcher, Clock: fixedClock{now: f.now}})
	if err == nil || !strings.Contains(err.Error(), "IDTokenSigningAlgorithms[1]") || !strings.Contains(err.Error(), "ExtensionAlgorithms") {
		t.Fatalf("NewAutomaticClientRepository = %v, want IDTokenSigningAlgorithms[1] refused without ExtensionAlgorithms", err)
	}

	resolver, err := federation.NewResolver(federation.Config{
		TrustAnchors:        []federation.TrustAnchor{{EntityID: f.taID, JWKS: f.taJWKS}},
		Limits:              federation.Limits{MaxPathLength: 5, MaxAuthorityHints: 5, MaxStatementLifetime: 2 * time.Hour, MaxClockSkew: 5 * time.Second},
		ExtensionAlgorithms: true,
	}, federation.Dependencies{HTTP: f.fetcher, Clock: fixedClock{now: f.now}})
	if err != nil {
		t.Fatalf("NewResolver: %v", err)
	}
	if _, err := fedregistration.NewAutomaticClientRepository(cfg, fedregistration.AutomaticRegistrationDependencies{Clients: alwaysFailsRepository{}, Resolver: resolver, HTTP: f.fetcher, Clock: fixedClock{now: f.now}}); err != nil {
		t.Fatalf("NewAutomaticClientRepository with ExtensionAlgorithms on = %v, want nil", err)
	}
}
