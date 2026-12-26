package server_test

import (
	"strings"
	"testing"

	fapi "go.idfoundry.dev/fapigo"
	"go.idfoundry.dev/fapigo/server"
)

// privateUseURL is a native app's redirect URI, which is a fapi.URL as an
// endpoint is.
func privateUseURL(t *testing.T) fapi.URL {
	t.Helper()
	u, err := fapi.ParseRedirectURL("com.example.app:/token", fapi.AllowPrivateUseScheme())
	if err != nil {
		t.Fatal(err)
	}
	return u
}

// TestNewRefusesAPrivateUseEndpoint: New refuses a private-use redirect
// URI as the issuer, an endpoint or an mTLS alias, naming the field,
// under either assurance level.
func TestNewRefusesAPrivateUseEndpoint(t *testing.T) {
	prodCfg, prodDeps := productionConfigAndDeps(t)
	levels := map[string]struct {
		cfg  server.Config
		deps server.Dependencies
	}{
		"development": {validConfig(t), validDependencies()},
		"production":  {prodCfg, prodDeps},
	}
	fields := map[string]func(*server.Config) *fapi.URL{
		"Config.Issuer":                                   func(c *server.Config) *fapi.URL { return &c.Issuer },
		"Config.Endpoints.Authorization":                  func(c *server.Config) *fapi.URL { return &c.Endpoints.Authorization },
		"Config.Endpoints.Token":                          func(c *server.Config) *fapi.URL { return &c.Endpoints.Token },
		"Config.Endpoints.PushedAuthorizationRequest":     func(c *server.Config) *fapi.URL { return &c.Endpoints.PushedAuthorizationRequest },
		"Config.Endpoints.JWKS":                           func(c *server.Config) *fapi.URL { return &c.Endpoints.JWKS },
		"Config.Endpoints.BackchannelAuthentication":      func(c *server.Config) *fapi.URL { return &c.Endpoints.BackchannelAuthentication },
		"Config.Endpoints.Revocation":                     func(c *server.Config) *fapi.URL { return &c.Endpoints.Revocation },
		"Config.MTLSEndpoints.Token":                      func(c *server.Config) *fapi.URL { return &c.MTLSEndpoints.Token },
		"Config.MTLSEndpoints.PushedAuthorizationRequest": func(c *server.Config) *fapi.URL { return &c.MTLSEndpoints.PushedAuthorizationRequest },
		"Config.MTLSEndpoints.BackchannelAuthentication":  func(c *server.Config) *fapi.URL { return &c.MTLSEndpoints.BackchannelAuthentication },
		"Config.MTLSEndpoints.Revocation":                 func(c *server.Config) *fapi.URL { return &c.MTLSEndpoints.Revocation },
	}
	for level, l := range levels {
		for field, of := range fields {
			t.Run(level+"/"+field, func(t *testing.T) {
				cfg := l.cfg
				*of(&cfg) = privateUseURL(t)
				if _, err := server.New(cfg, l.deps); err == nil || !strings.Contains(err.Error(), field+" must be an https URL") {
					t.Fatalf("New = %v, want %s refused as not an https URL", err, field)
				}
			})
		}
	}
}

// TestTokenRequestDPoPVerifierRefusesAPrivateUseEndpoint is the same for
// the standalone verifier, whose every proof would otherwise be refused.
func TestTokenRequestDPoPVerifierRefusesAPrivateUseEndpoint(t *testing.T) {
	for _, assurance := range []server.AssuranceLevel{server.AssuranceDevelopment, server.AssuranceProduction} {
		cfg, deps := validTokenRequestDPoPSetup(t)
		cfg.Assurance, cfg.TokenEndpoint = assurance, privateUseURL(t)
		if _, err := server.NewTokenRequestDPoPVerifier(cfg, deps); err == nil || !strings.Contains(err.Error(), "TokenRequestDPoPConfig.TokenEndpoint must be an https URL") {
			t.Errorf("NewTokenRequestDPoPVerifier under %v = %v, want the token endpoint refused", assurance, err)
		}
	}
}
