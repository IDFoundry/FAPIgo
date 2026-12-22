package serverresource_test

import (
	"strings"
	"testing"
	"time"

	fapi "go.idfoundry.dev/fapigo"
	"go.idfoundry.dev/fapigo/server"
	"go.idfoundry.dev/fapigo/serverresource"
	"go.idfoundry.dev/fapigo/storage/memstore"
)

// TestNewVerifierNamesTheServersFields: NewVerifier names the field at
// fault by its path from the server.Config, server.Dependencies or
// Options it was passed, the resource package's refusals of the
// verifier configuration built from them included, never by the
// verifier's own (Config.ResourceURLs for Options.ResourceURLs, say).
func TestNewVerifierNamesTheServersFields(t *testing.T) {
	now := time.Now()
	mapping, _ := testDerivers(t)
	for _, tc := range []struct {
		name   string
		mutate func(*server.Config, *server.Dependencies, *serverresource.Options)
		want   string
	}{
		{"MaxDPoPProofAge", func(c *server.Config, _ *server.Dependencies, _ *serverresource.Options) {
			c.Limits.MaxDPoPProofAge = 0
		}, "serverresource: Config.Limits.MaxDPoPProofAge must be positive"},
		{"MaxClockSkew", func(c *server.Config, _ *server.Dependencies, _ *serverresource.Options) {
			c.Limits.MaxClockSkew = -time.Second
		}, "serverresource: Config.Limits.MaxClockSkew must not be negative"},
		{"invalid DPoP proof algorithm", func(c *server.Config, _ *server.Dependencies, _ *serverresource.Options) {
			c.Algorithms.DPoPProof = server.AlgorithmSet{fapi.SignatureAlgorithm(200)}
		}, "serverresource: Config.Algorithms.DPoPProof contains an invalid algorithm"},
		{"extension DPoP proof algorithm", func(c *server.Config, _ *server.Dependencies, _ *serverresource.Options) {
			c.Algorithms.DPoPProof = server.AlgorithmSet{fapi.ES384}
		}, "serverresource: Config.Algorithms.DPoPProof[0] is ES384, which FAPI 2.0 Security Profile §5.4.1 doesn't list: set Config.ExtensionAlgorithms to allow it"},
		{"restricted DPoP proof algorithm", func(c *server.Config, _ *server.Dependencies, _ *serverresource.Options) {
			c.ExtensionAlgorithms = true
			c.Algorithms.DPoPProof = server.AlgorithmSet{fapi.MLDSA65}
		}, "serverresource: Config.Algorithms.DPoPProof[0] is ML-DSA-65, which this module accepts for client assertions, request objects and ID tokens only"},
		{"nonce lifetime", func(_ *server.Config, _ *server.Dependencies, o *serverresource.Options) {
			o.Nonces, o.NonceLifetime = memstore.NewNonceStore(), -time.Second
		}, "serverresource: Options.NonceLifetime must be positive when Options.Nonces is set"},
		{"nonce lifetime from the server's", func(_ *server.Config, _ *server.Dependencies, o *serverresource.Options) {
			o.Nonces = memstore.NewNonceStore()
		}, "serverresource: Config.Limits.DPoPNonceLifetime must be positive when Options.Nonces is set"},
		{"pairwise prefix", func(c *server.Config, d *server.Dependencies, _ *serverresource.Options) {
			d.PairwiseSubjects = mapping
		}, "serverresource: Config.Subjects.Prefix is required with Dependencies.PairwiseSubjects"},
		{"resource URL", func(_ *server.Config, _ *server.Dependencies, o *serverresource.Options) {
			u, err := fapi.ParseEndpointURL("https://api.example.com/?x=1")
			if err != nil {
				t.Fatal(err)
			}
			o.ResourceURLs = []fapi.URL{u}
		}, "serverresource: Options.ResourceURLs[0] must not have a query"},
		{"replay", func(_ *server.Config, d *server.Dependencies, _ *serverresource.Options) {
			d.Replay = nil
		}, "serverresource: Dependencies.Replay is required"},
		{"typed nil replay", func(_ *server.Config, d *server.Dependencies, _ *serverresource.Options) {
			d.Replay = (*memstore.ReplayStore)(nil)
		}, "serverresource: Dependencies.Replay is a nil *memstore.ReplayStore"},
		{"clock", func(_ *server.Config, d *server.Dependencies, _ *serverresource.Options) {
			d.Clock = nil
		}, "serverresource: Dependencies.Clock is required"},
		{"random", func(_ *server.Config, d *server.Dependencies, o *serverresource.Options) {
			d.Random = nil
			o.Nonces, o.NonceLifetime = memstore.NewNonceStore(), time.Minute
		}, "serverresource: Dependencies.Random is required when Options.Nonces is set"},
		{"access token algorithm", func(_ *server.Config, d *server.Dependencies, _ *serverresource.Options) {
			jwt := jwtAccessTokens(t)
			jwt.Algorithm = 0
			d.AccessTokens = jwt
		}, "serverresource: Dependencies.AccessTokens: JWTAccessTokens.Algorithm is invalid"},
		{"access token keys", func(_ *server.Config, d *server.Dependencies, _ *serverresource.Options) {
			d.AccessTokens = server.JWTAccessTokens{Algorithm: fapi.ES256}
		}, "serverresource: Dependencies.AccessTokens: JWTAccessTokens.Keys is required"},
		{"issuer, JWT access tokens", func(c *server.Config, _ *server.Dependencies, _ *serverresource.Options) {
			c.Issuer = fapi.URL{}
		}, "serverresource: Config.Issuer is required"},
		{"issuer, opaque access tokens", func(c *server.Config, d *server.Dependencies, _ *serverresource.Options) {
			c.Issuer = fapi.URL{}
			d.AccessTokens = server.OpaqueAccessTokens{Store: memstore.NewAccessTokenStore()}
		}, "serverresource: Config.Issuer is required"},
		{"access token lifetime", func(c *server.Config, _ *server.Dependencies, _ *serverresource.Options) {
			c.Limits.AccessTokenLifetime = 0
		}, "serverresource: Config.Limits.AccessTokenLifetime must be positive"},
		{"access token store", func(_ *server.Config, d *server.Dependencies, _ *serverresource.Options) {
			d.AccessTokens = server.OpaqueAccessTokens{}
		}, "serverresource: Dependencies.AccessTokens: OpaqueAccessTokens.Store is required"},
		{"access token lifetime, declining revocation", func(c *server.Config, d *server.Dependencies, _ *serverresource.Options) {
			c.Limits.AccessTokenLifetime = 0
			d.AccessTokens = server.OpaqueAccessTokens{Store: memstore.NewAccessTokenStore()}
			d.Revocation = server.NoRevocation{}
		}, "serverresource: Config.Limits.AccessTokenLifetime, with Dependencies.Revocation NoRevocation, must be positive"},
		{"production clock skew", func(c *server.Config, d *server.Dependencies, _ *serverresource.Options) {
			c.Assurance, c.Deployment = server.AssuranceProduction, server.DeploymentSingleInstance
			c.Limits.MaxClockSkew = time.Hour
			d.Nonces = server.NoDPoPNonces{}
		}, "serverresource: Config.Limits.MaxClockSkew must be between"},
		{"production deployment", func(c *server.Config, _ *server.Dependencies, _ *serverresource.Options) {
			c.Assurance = server.AssuranceProduction
		}, "serverresource: Config.Deployment is required under AssuranceProduction"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg, deps, opts := serverConfig(t), serverDependencies(t, jwtAccessTokens(t), now), withURLs(t, serverresource.Options{})
			tc.mutate(&cfg, &deps, &opts)
			_, err := serverresource.NewVerifier(cfg, deps, opts)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("NewVerifier = %v, want an error naming %q", err, tc.want)
			}
			if strings.Contains(err.Error(), "resource: resource:") || strings.Contains(err.Error(), "serverresource: keys:") {
				t.Errorf("NewVerifier = %q, want no inner package's names", err)
			}
		})
	}
}
