package client_test

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"

	fapi "go.idfoundry.dev/fapigo"
	"go.idfoundry.dev/fapigo/client"
	"go.idfoundry.dev/fapigo/fapihttp"
	"go.idfoundry.dev/fapigo/storage"
)

// loopbackHTTPSOrigins are https origins on a loopback host, with the
// host an error names: the transport AssuranceProduction requires
// (fapihttp.NewHTTPClient's, with no loopback exception) never dials one, so
// production refuses them at construction. They cover 127.0.0.0/8 and
// ::1 in their written forms, IPv4-mapped and zoned, and "localhost" and
// the names under it (RFC 6761 §6.3), each with a trailing dot too.
var loopbackHTTPSOrigins = []struct{ origin, host string }{
	{"https://127.0.0.1:9443", "127.0.0.1"},
	{"https://127.8.9.10:9443", "127.8.9.10"},
	{"https://[::1]:9443", "::1"},
	{"https://[0:0:0:0:0:0:0:1]:9443", "0:0:0:0:0:0:0:1"},
	{"https://[::ffff:127.0.0.1]:9443", "::ffff:127.0.0.1"},
	{"https://[::1%25lo0]:9443", "::1%lo0"},
	{"https://localhost:9443", "localhost"},
	{"https://LocalHost", "localhost"},
	{"https://localhost.:9443", "localhost."},
	{"https://as.localhost:9443", "as.localhost"},
	{"https://as.localhost.:9443", "as.localhost."},
}

// nonLoopbackHTTPSOrigins are https origins production accepts at
// construction: private addresses, which the transport dials once
// they're listed in fapihttp.TransportConfig.AllowedPrivateHosts, and
// names that only resemble localhost.
var nonLoopbackHTTPSOrigins = []string{
	"https://10.30.1.126:9443",
	"https://192.168.1.20",
	"https://[fd00::20]:9443",
	"https://128.0.0.1",
	"https://mylocalhost:9443",
	"https://localhost.example.com",
}

// parseOrigin parses origin as an issuer, and as an endpoint below it.
func parseOrigin(t *testing.T, origin string) (issuer, endpoint fapi.URL) {
	t.Helper()
	issuer, err := fapi.ParseIssuerURL(origin)
	if err != nil {
		t.Fatalf("ParseIssuerURL(%q): %v", origin, err)
	}
	return issuer, mustParseEndpointURL(t, origin+"/ep")
}

// productionURLFields set each Config URL client.New holds to
// AssuranceProduction's rules, by the name its errors give it.
var productionURLFields = map[string]func(c *client.Config, issuer, endpoint fapi.URL){
	"Config.Issuer":                               func(c *client.Config, issuer, _ fapi.URL) { c.Issuer = issuer },
	"Config.Endpoints.Authorization":              func(c *client.Config, _, e fapi.URL) { c.Endpoints.Authorization = e },
	"Config.Endpoints.Token":                      func(c *client.Config, _, e fapi.URL) { c.Endpoints.Token = e },
	"Config.Endpoints.PushedAuthorizationRequest": func(c *client.Config, _, e fapi.URL) { c.Endpoints.PushedAuthorizationRequest = e },
	"Config.Endpoints.UserInfo":                   func(c *client.Config, _, e fapi.URL) { c.Endpoints.UserInfo = e },
	"Config.Endpoints.BackchannelAuthentication":  func(c *client.Config, _, e fapi.URL) { c.Endpoints.BackchannelAuthentication = e },
	"Config.Endpoints.Revocation":                 func(c *client.Config, _, e fapi.URL) { c.Endpoints.Revocation = e },
}

// withEveryURLAt is validConfig with its issuer and every endpoint at
// origin, CIBA's settings included.
func withEveryURLAt(t *testing.T, origin string) client.Config {
	t.Helper()
	issuer, endpoint := parseOrigin(t, origin)
	cfg := validConfig(t)
	for _, set := range productionURLFields {
		set(&cfg, issuer, endpoint)
	}
	cfg.Algorithms.BackchannelAuthenticationRequest = fapi.ES256
	cfg.Limits.BackchannelAuthenticationRequestLifetime = time.Minute
	return cfg
}

// loopbackRefusal is the start of the error refusing name's loopback
// host under AssuranceProduction, name being the field's Go path
// (Config.Endpoints.Token, PublicClientConfig.Issuer).
func loopbackRefusal(name, host string) string {
	return fmt.Sprintf("client: %s's host %q is loopback, which is not permitted under AssuranceProduction", name, host)
}

// TestNewRefusesLoopbackHostsUnderProduction: under AssuranceProduction
// the issuer and every endpoint on a loopback host is refused by name,
// over https as over http, rather than failing at the first request,
// where the hardened transport won't dial it.
func TestNewRefusesLoopbackHostsUnderProduction(t *testing.T) {
	deps := productionDeps(t)
	for _, lo := range loopbackHTTPSOrigins {
		issuer, endpoint := parseOrigin(t, lo.origin)
		for name, set := range productionURLFields {
			t.Run(strings.TrimPrefix(lo.origin, "https://")+"/"+name, func(t *testing.T) {
				cfg := validConfig(t)
				asProduction(&cfg)
				cfg.AuthorizationResponseIssPolicy = client.RequireAuthorizationResponseIss
				set(&cfg, issuer, endpoint)
				_, err := client.New(cfg, deps)
				if want := loopbackRefusal(name, lo.host); err == nil || !strings.Contains(err.Error(), want) {
					t.Fatalf("New(production, %s at %s) = %v, want %q", name, lo.origin, err, want)
				}
			})
		}
	}
}

// TestNewAcceptsLoopbackHostsUnderDevelopment: AssuranceDevelopment,
// whose transport may allow loopback, accepts them all.
func TestNewAcceptsLoopbackHostsUnderDevelopment(t *testing.T) {
	deps := validDependencies(t)
	for _, lo := range loopbackHTTPSOrigins {
		t.Run(strings.TrimPrefix(lo.origin, "https://"), func(t *testing.T) {
			if _, err := client.New(withEveryURLAt(t, lo.origin), deps); err != nil {
				t.Fatalf("New(development, every URL at %s): %v", lo.origin, err)
			}
		})
	}
}

// TestNewAcceptsNonLoopbackHostsUnderProduction: a private address,
// which the transport reaches through AllowedPrivateHosts, and a name
// merely resembling localhost pass construction under production.
func TestNewAcceptsNonLoopbackHostsUnderProduction(t *testing.T) {
	deps := productionDeps(t)
	for _, origin := range nonLoopbackHTTPSOrigins {
		t.Run(strings.TrimPrefix(origin, "https://"), func(t *testing.T) {
			cfg := withEveryURLAt(t, origin)
			asProduction(&cfg)
			cfg.AuthorizationResponseIssPolicy = client.RequireAuthorizationResponseIss
			if _, err := client.New(cfg, deps); err != nil {
				t.Fatalf("New(production, every URL at %s): %v", origin, err)
			}
		})
	}
}

// TestNewFromDiscoveryRefusesLoopbackHostsUnderProduction: metadata from
// a loopback server, or naming a loopback mTLS endpoint alias, gives a
// production client URLs it could never reach, and NewFromDiscovery
// refuses them as New does. Development accepts the same metadata.
func TestNewFromDiscoveryRefusesLoopbackHostsUnderProduction(t *testing.T) {
	t.Run("discovered from a loopback server", func(t *testing.T) {
		discovered := discoverForAlgorithmTests(t)
		host := discovered.Issuer().URL()
		for _, production := range []bool{false, true} {
			cfg, deps := validConfig(t), validDependencies(t)
			cfg.Issuer, cfg.Endpoints = fapi.URL{}, client.Endpoints{}
			if production {
				asProduction(&cfg)
				cfg.AuthorizationResponseIssPolicy = client.RequireAuthorizationResponseIss
				deps = productionDeps(t)
			}
			_, err := client.NewFromDiscovery(discovered, cfg, deps)
			switch want := loopbackRefusal("Config.Issuer", host.Hostname()); {
			case production && (err == nil || !strings.Contains(err.Error(), want)):
				t.Fatalf("NewFromDiscovery(production, %s) = %v, want %q", host.Host, err, want)
			case !production && err != nil:
				t.Fatalf("NewFromDiscovery(development, %s): %v", host.Host, err)
			}
		}
	})

	t.Run("a loopback mTLS endpoint alias", func(t *testing.T) {
		discovered := client.DiscoveredMetadata{
			Endpoints:           validConfig(t).Endpoints,
			MTLSEndpointAliases: &client.MTLSEndpoints{Token: mustParseEndpointURL(t, "https://[::1]:9443/token")},
			IDTokenAlgorithms:   []fapi.SignatureAlgorithm{fapi.ES256},
		}
		cfg := validConfig(t)
		asProduction(&cfg)
		cfg.AuthorizationResponseIssPolicy = client.RequireAuthorizationResponseIss
		cfg.Endpoints, cfg.UseMTLSEndpointAliases = client.Endpoints{}, true
		_, err := client.NewFromDiscovery(discovered, cfg, productionDeps(t))
		if want := loopbackRefusal("Config.Endpoints.Token", "::1"); err == nil || !strings.Contains(err.Error(), want) {
			t.Fatalf("NewFromDiscovery(production, loopback mTLS token alias) = %v, want %q", err, want)
		}
	})
}

// TestNewPublicClientRefusesLoopbackHostsUnderProduction: a public
// client holds its issuer and endpoints to the same rule as New, by
// PublicClientConfig's field names, and development accepts them.
func TestNewPublicClientRefusesLoopbackHostsUnderProduction(t *testing.T) {
	fields := map[string]func(c *client.PublicClientConfig, issuer, endpoint fapi.URL){
		"PublicClientConfig.Issuer":               func(c *client.PublicClientConfig, issuer, _ fapi.URL) { c.Issuer = issuer },
		"PublicClientConfig.Endpoints.Token":      func(c *client.PublicClientConfig, _, e fapi.URL) { c.Endpoints.Token = e },
		"PublicClientConfig.Endpoints.Revocation": func(c *client.PublicClientConfig, _, e fapi.URL) { c.Endpoints.Revocation = e },
	}
	for _, lo := range loopbackHTTPSOrigins {
		issuer, endpoint := parseOrigin(t, lo.origin)
		origin := strings.TrimPrefix(lo.origin, "https://")
		for name, set := range fields {
			t.Run(origin+"/"+name, func(t *testing.T) {
				cfg, deps := productionPublicClientSetup(t)
				set(&cfg, issuer, endpoint)
				_, err := client.NewPublicClient(cfg, deps)
				if want := loopbackRefusal(name, lo.host); err == nil || !strings.Contains(err.Error(), want) {
					t.Fatalf("NewPublicClient(production, %s at %s) = %v, want %q", name, lo.origin, err, want)
				}
			})
		}
		t.Run(origin+"/development", func(t *testing.T) {
			cfg, deps := productionPublicClientSetup(t)
			cfg.Assurance = client.AssuranceDevelopment
			cfg.Issuer, cfg.Endpoints.Token, cfg.Endpoints.Revocation = issuer, endpoint, endpoint
			if _, err := client.NewPublicClient(cfg, deps); err != nil {
				t.Fatalf("NewPublicClient(development, every URL at %s): %v", lo.origin, err)
			}
		})
	}
	for _, origin := range nonLoopbackHTTPSOrigins {
		t.Run(strings.TrimPrefix(origin, "https://")+"/production", func(t *testing.T) {
			issuer, endpoint := parseOrigin(t, origin)
			cfg, deps := productionPublicClientSetup(t)
			cfg.Issuer, cfg.Endpoints.Token, cfg.Endpoints.Revocation = issuer, endpoint, endpoint
			if _, err := client.NewPublicClient(cfg, deps); err != nil {
				t.Fatalf("NewPublicClient(production, every URL at %s): %v", origin, err)
			}
		})
	}
}

// doResourceRequest sends a GET to rawURL through rc, returning Do's
// error. A response, which none of these tests expect, is closed.
func doResourceRequest(t *testing.T, rc *client.ResourceClient, rawURL string) error {
	t.Helper()
	req, err := http.NewRequestWithContext(context.Background(), http.MethodGet, rawURL, nil)
	if err != nil {
		t.Fatalf("NewRequestWithContext(%q): %v", rawURL, err)
	}
	res, err := rc.Do(context.Background(), req)
	if res != nil {
		_ = res.Body.Close()
	}
	return err
}

// resourceLoopbackRefusal is the error refusing a protected resource
// URL's loopback host under AssuranceProduction.
func resourceLoopbackRefusal(host string) string {
	return fmt.Sprintf("client: protected resource URL's host %q is loopback, which is not permitted under AssuranceProduction", host)
}

// TestProtectedResourceDoRefusesLoopbackHostsUnderProduction: under
// AssuranceProduction Do refuses an https URL on a loopback host with
// ErrorInvalidRequest naming the host, before building a proof or
// sending anything, rather than failing (ErrorInternal) when the
// hardened transport refuses to dial it. That holds for a DPoP token, a
// token sent as Bearer under SenderConstrainMTLS, a PublicClient's, and a
// stored token NewResourceClient presents, of either type.
func TestProtectedResourceDoRefusesLoopbackHostsUnderProduction(t *testing.T) {
	clients := map[string]func(t *testing.T) *client.ResourceClient{
		"DPoP": func(t *testing.T) *client.ResourceClient {
			return productionResourceClient(t, storage.SenderConstrainDPoP)
		},
		"Bearer under mTLS": func(t *testing.T) *client.ResourceClient {
			return productionResourceClient(t, storage.SenderConstrainMTLS)
		},
		"PublicClient": func(t *testing.T) *client.ResourceClient {
			cfg, deps := productionPublicClientSetup(t)
			pc, err := client.NewPublicClient(cfg, deps)
			if err != nil {
				t.Fatalf("NewPublicClient(production): %v", err)
			}
			return pc.ProtectedResource(client.TokenSet{AccessToken: fapi.NewSecret("test-access-token")})
		},
		"NewResourceClient, DPoP":   func(t *testing.T) *client.ResourceClient { return productionStoredTokenClient(t, "DPoP") },
		"NewResourceClient, Bearer": func(t *testing.T) *client.ResourceClient { return productionStoredTokenClient(t, "Bearer") },
	}
	for name, newResourceClient := range clients {
		rc := newResourceClient(t)
		for _, lo := range loopbackHTTPSOrigins {
			t.Run(name+"/"+strings.TrimPrefix(lo.origin, "https://"), func(t *testing.T) {
				err := doResourceRequest(t, rc, lo.origin+"/accounts")
				if clientErrorCode(t, err) != client.ErrorInvalidRequest {
					t.Fatalf("Do(production, %s) = %v, want %s", lo.origin, err, client.ErrorInvalidRequest)
				}
				if want := resourceLoopbackRefusal(lo.host); !strings.Contains(err.Error(), want) || !strings.Contains(err.Error(), "reach the resource server at another address") {
					t.Fatalf("Do(production, %s) = %v, want %q", lo.origin, err, want)
				}
			})
		}
	}
}

// productionStoredTokenClient is a production ResourceClient for a stored
// token of tokenType.
func productionStoredTokenClient(t *testing.T, tokenType string) *client.ResourceClient {
	t.Helper()
	cfg, deps := productionResourceClientSetup(t)
	cfg.BearerTokens = client.BearerTokensAccepted
	rc, err := client.NewResourceClient(cfg, deps, storedToken(tokenType))
	if err != nil {
		t.Fatalf("NewResourceClient(production, %s): %v", tokenType, err)
	}
	return rc
}

// TestProtectedResourceDoSendsToLoopbackHostsUnderDevelopment:
// AssuranceDevelopment, whose transport may allow loopback, sends the
// request.
func TestProtectedResourceDoSendsToLoopbackHostsUnderDevelopment(t *testing.T) {
	var calls int
	deps := validDependencies(t)
	deps.HTTP = countingHTTP{calls: &calls}
	c, err := client.New(validConfig(t), deps)
	if err != nil {
		t.Fatalf("New(development): %v", err)
	}
	rc := c.ProtectedResource(client.TokenSet{AccessToken: fapi.NewSecret("test-access-token")})
	for _, lo := range loopbackHTTPSOrigins {
		before := calls
		err := doResourceRequest(t, rc, lo.origin+"/accounts")
		if calls != before+1 || clientErrorCode(t, err) != client.ErrorTransport {
			t.Fatalf("Do(development, %s) = %v after %d request(s), want it sent once and failing in the HTTP client", lo.origin, err, calls-before)
		}
	}
}

// TestProtectedResourceDoPassesPrivateHostsUnderProduction: a private
// address isn't loopback, so Do hands the request to the transport,
// which refuses to dial it here only because it isn't listed in
// fapihttp.TransportConfig.AllowedPrivateHosts.
func TestProtectedResourceDoPassesPrivateHostsUnderProduction(t *testing.T) {
	rc := productionResourceClient(t, storage.SenderConstrainDPoP)
	for _, origin := range []string{"https://10.30.1.126:9443", "https://192.168.1.20", "https://[fd00::20]:9443"} {
		err := doResourceRequest(t, rc, origin+"/accounts")
		if clientErrorCode(t, err) != client.ErrorTransport || !errors.Is(err, fapihttp.ErrSSRFBlocked) {
			t.Fatalf("Do(production, %s) = %v, want the transport's fapihttp.ErrSSRFBlocked", origin, err)
		}
	}
}

// productionResourceClient is a production Client's ResourceClient for
// an access token sender-constrained by sc.
func productionResourceClient(t *testing.T, sc storage.SenderConstrain) *client.ResourceClient {
	t.Helper()
	cfg := validConfig(t)
	asProduction(&cfg)
	cfg.AuthorizationResponseIssPolicy = client.RequireAuthorizationResponseIss
	cfg.SenderConstrain = sc
	deps := productionDeps(t)
	if sc == storage.SenderConstrainMTLS {
		withCert := fapihttp.RecommendedTransportConfig()
		withCert.Certificates = []tls.Certificate{{}} // production requires one for mutual TLS
		deps.HTTP = hardenedHTTPClient(t, withCert)
	}
	c, err := client.New(cfg, deps)
	if err != nil {
		t.Fatalf("New(production, sender constraint %v): %v", sc, err)
	}
	return c.ProtectedResource(client.TokenSet{AccessToken: fapi.NewSecret("test-access-token")})
}
