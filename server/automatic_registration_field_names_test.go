package server_test

import (
	"strings"
	"testing"
	"time"

	fapi "go.idfoundry.dev/fapigo"
	"go.idfoundry.dev/fapigo/fapihttp"
	"go.idfoundry.dev/fapigo/federation"
	"go.idfoundry.dev/fapigo/server"
	"go.idfoundry.dev/fapigo/storage"
)

// TestNewNamesAutomaticRegistrationFields: New names a field of
// Config.AutomaticRegistration (or the Dependencies it uses) by its path
// from Config or Dependencies, the federation constructors' refusals of
// the configuration built from them included, never by federation's own
// (Config.Limits.MaxPathLength for Config.AutomaticRegistration.MaxPathLength,
// say).
func TestNewNamesAutomaticRegistrationFields(t *testing.T) {
	f := setupAutomaticRegistrationFixture(t, testRedirectURI)
	for _, tc := range []struct {
		name   string
		mutate func(*server.Config, *server.Dependencies)
		want   string
	}{
		{"trust anchor entity ID", func(c *server.Config, _ *server.Dependencies) {
			c.AutomaticRegistration.TrustAnchors = []federation.TrustAnchor{{JWKS: f.taJWKS}}
		}, "server: Config.AutomaticRegistration.TrustAnchors[0].EntityID is empty"},
		{"trust anchor JWKS", func(c *server.Config, _ *server.Dependencies) {
			c.AutomaticRegistration.TrustAnchors = append(c.AutomaticRegistration.TrustAnchors, federation.TrustAnchor{EntityID: "https://ta2.example.com"})
		}, `server: Config.AutomaticRegistration.TrustAnchors[1].JWKS is empty, for Trust Anchor "https://ta2.example.com"`},
		{"loopback trust anchor over a hardened fetcher", func(c *server.Config, d *server.Dependencies) {
			c.AutomaticRegistration.TrustAnchors = []federation.TrustAnchor{{EntityID: "https://localhost:8443", JWKS: f.taJWKS}}
			d.FederationHTTP = hardenedFederationHTTP(t)
		}, `server: Config.AutomaticRegistration.TrustAnchors[0].EntityID's host "localhost" is loopback, which Dependencies.FederationHTTP never fetches from`},
		{"max path length", func(c *server.Config, _ *server.Dependencies) {
			c.AutomaticRegistration.MaxPathLength = 0
		}, "server: Config.AutomaticRegistration.MaxPathLength must be positive"},
		{"max authority hints", func(c *server.Config, _ *server.Dependencies) {
			c.AutomaticRegistration.MaxAuthorityHints = 0
		}, "server: Config.AutomaticRegistration.MaxAuthorityHints must be positive"},
		{"max statement lifetime", func(c *server.Config, _ *server.Dependencies) {
			c.AutomaticRegistration.MaxStatementLifetime = 0
		}, "server: Config.AutomaticRegistration.MaxStatementLifetime must be positive"},
		{"max clock skew", func(c *server.Config, _ *server.Dependencies) {
			c.AutomaticRegistration.MaxClockSkew = -time.Second
		}, "server: Config.AutomaticRegistration.MaxClockSkew must not be negative"},
		{"max resolution duration", func(c *server.Config, _ *server.Dependencies) {
			c.AutomaticRegistration.MaxResolutionDuration = -time.Second
		}, "server: Config.AutomaticRegistration.MaxResolutionDuration must not be negative"},
		{"federation HTTP", func(_ *server.Config, d *server.Dependencies) {
			d.FederationHTTP = nil
		}, "server: Dependencies.FederationHTTP is required when Config.AutomaticRegistration.TrustAnchors is set"},
		{"failure cache age", func(c *server.Config, _ *server.Dependencies) {
			c.AutomaticRegistration.FailureCacheAge = -time.Second
		}, "server: Config.AutomaticRegistration.FailureCacheAge must not be negative"},
		{"max concurrent resolutions", func(c *server.Config, _ *server.Dependencies) {
			c.AutomaticRegistration.MaxConcurrentResolutions = -1
		}, "server: Config.AutomaticRegistration.MaxConcurrentResolutions must not be negative"},
		{"allowed resource", func(c *server.Config, _ *server.Dependencies) {
			c.Resources = []string{resourceA}
			c.AutomaticRegistration.AllowedResources = []string{resourceA, "https://api.example.com/#fragment"}
		}, "server: Config.AutomaticRegistration.AllowedResources[1]: "},
		{"repeated allowed resource", func(c *server.Config, _ *server.Dependencies) {
			c.Resources = []string{resourceA}
			c.AutomaticRegistration.AllowedResources = []string{resourceA, resourceA}
		}, `server: Config.AutomaticRegistration.AllowedResources[1]: "` + resourceA + `" is repeated`},
		{"invalid client auth method", func(c *server.Config, _ *server.Dependencies) {
			c.AutomaticRegistration.AllowedClientAuthMethods = []storage.ClientAuthMethod{storage.ClientAuthMethod(200)}
		}, "server: Config.AutomaticRegistration.AllowedClientAuthMethods: invalid client auth method"},
		{"attestation client auth method", func(c *server.Config, _ *server.Dependencies) {
			c.AutomaticRegistration.AllowedClientAuthMethods = []storage.ClientAuthMethod{storage.ClientAuthMethodAttestation}
		}, "server: Config.AutomaticRegistration.AllowedClientAuthMethods: attest_jwt_client_auth can't be registered automatically"},
		{"PKI client auth method without PKI", func(c *server.Config, d *server.Dependencies) {
			c.AutomaticRegistration.AllowedClientAuthMethods = []storage.ClientAuthMethod{storage.ClientAuthMethodTLSClientAuth}
			d.ClientCertificateTrust = server.NoPKIClientAuthentication{}
		}, "server: Config.AutomaticRegistration.AllowedClientAuthMethods names tls_client_auth, which Dependencies.ClientCertificateTrust, NoPKIClientAuthentication{}, refuses"},
		{"allowed resources without resource indicators", func(c *server.Config, _ *server.Dependencies) {
			c.AutomaticRegistration.AllowedResources = []string{resourceA}
		}, "server: Config.AutomaticRegistration.AllowedResources is set, but resource indicators are disabled (neither Config.Resources nor Dependencies.ResourcePolicy is set)"},
		{"federation algorithm", func(c *server.Config, _ *server.Dependencies) {
			c.AutomaticRegistration.FederationAlgorithms = server.AlgorithmSet{fapi.SignatureAlgorithm(200)}
		}, "server: Config.AutomaticRegistration.FederationAlgorithms"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := validConfig(t)
			cfg.AutomaticRegistration = validAutomaticRegistrationServerConfig(f)
			deps := validDependencies()
			deps.FederationHTTP = f.fetcher
			deps.Clock = fixedClock{now: f.now}
			tc.mutate(&cfg, &deps)
			_, err := server.New(cfg, deps)
			if err == nil || !strings.HasPrefix(err.Error(), tc.want) {
				t.Fatalf("New = %v, want an error starting %q", err, tc.want)
			}
			if strings.Contains(err.Error(), "federation:") || strings.Contains(err.Error(), "AutomaticRegistration: ") {
				t.Errorf("New = %q, want no federation package's names", err)
			}
		})
	}
}

// TestNewRefusesAMalformedTrustAnchorEntityID: New refuses a Trust Anchor
// whose EntityID isn't a valid Entity Identifier by its place in Config.
func TestNewRefusesAMalformedTrustAnchorEntityID(t *testing.T) {
	f := setupAutomaticRegistrationFixture(t, testRedirectURI)
	cfg, deps := validConfig(t), validDependencies()
	cfg.AutomaticRegistration = validAutomaticRegistrationServerConfig(f)
	cfg.AutomaticRegistration.TrustAnchors = append(cfg.AutomaticRegistration.TrustAnchors, federation.TrustAnchor{EntityID: "http://ta.example.org", JWKS: f.taJWKS})
	deps.FederationHTTP, deps.Clock = f.fetcher, fixedClock{now: f.now}
	const want = `server: Config.AutomaticRegistration.TrustAnchors[1].EntityID: federation: entity identifier "http://ta.example.org" must be an https URL with a host`
	if _, err := server.New(cfg, deps); err == nil || err.Error() != want {
		t.Fatalf("New = %v, want %q", err, want)
	}
}

// hardenedFederationHTTP is a fetcher that is HardenedForProduction, as
// AssuranceProduction requires of Dependencies.FederationHTTP.
func hardenedFederationHTTP(t *testing.T) *fapihttp.Fetcher {
	t.Helper()
	transport, err := fapihttp.NewHTTPClient(fapihttp.RecommendedTransportConfig())
	if err != nil {
		t.Fatalf("fapihttp.NewHTTPClient: %v", err)
	}
	fetcher, err := fapihttp.NewFetcher(transport, fapihttp.RecommendedFetcherConfig())
	if err != nil {
		t.Fatalf("fapihttp.NewFetcher: %v", err)
	}
	return fetcher
}
