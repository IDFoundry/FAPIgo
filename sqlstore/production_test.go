package sqlstore_test

import (
	"context"
	"crypto/rand"
	"net/http"
	"strings"
	"testing"
	"time"

	fapi "go.idfoundry.dev/fapigo"
	"go.idfoundry.dev/fapigo/client"
	"go.idfoundry.dev/fapigo/fapihttp"
	"go.idfoundry.dev/fapigo/keys"
	"go.idfoundry.dev/fapigo/keys/ephemeral"
	"go.idfoundry.dev/fapigo/pairwise"
	"go.idfoundry.dev/fapigo/server"
	"go.idfoundry.dev/fapigo/serverresource"
	"go.idfoundry.dev/fapigo/sqlstore"
	"go.idfoundry.dev/fapigo/storage/memstore"
)

// discardAudit is an AuditSink that records nothing: production
// requires one, and what it does isn't this package's concern.
type discardAudit struct{}

func (discardAudit) Record(context.Context, server.AuditEvent) error { return nil }

// fixtureSigningKeys supplies the test-only custody declaration required by
// the production configurations. These tests exercise the SQL stores.
type fixtureSigningKeys struct{ *ephemeral.KeyManager }

func (fixtureSigningKeys) KeyCustody() keys.KeyCustody {
	return keys.KeyCustody{Durable: true, CrossInstanceConsistent: true}
}

func fixtureKeys(t *testing.T, purposes ...keys.SigningPurpose) fixtureSigningKeys {
	t.Helper()
	algs := make(map[keys.SigningPurpose]fapi.SignatureAlgorithm, len(purposes))
	for _, p := range purposes {
		algs[p] = fapi.ES256
	}
	manager, err := ephemeral.NewKeyManager(algs)
	if err != nil {
		t.Fatal(err)
	}
	return fixtureSigningKeys{manager}
}

// productionServer builds a server.New configuration and dependencies
// under AssuranceProduction for deployment, with every store this
// package provides taken from d: CIBA on, with d's
// BackchannelAuthenticationStore; opaque access tokens in its
// AccessTokenStore; and pairwise subjects by default, mapped in its
// PairwiseSubjectStore; and clients' keys from d's clients table
// (ClientKeys, with no fetcher). What it doesn't provide — signing
// keys — uses a fixture that declares the required custody.
func productionServer(t *testing.T, d *sqlstore.DB, deployment server.Deployment) (server.Config, server.Dependencies) {
	t.Helper()
	url := func(raw string) fapi.URL { return mustURL(t, raw) }
	issuer, err := fapi.ParseIssuerURL(productionIssuer)
	if err != nil {
		t.Fatal(err)
	}
	km := fixtureKeys(t, keys.IDTokenSigning, keys.AccessTokenSigning, keys.UserInfoSigning)
	clientKeys, err := d.ClientKeys(nil)
	if err != nil {
		t.Fatal(err)
	}
	mapping, err := pairwise.NewMapping(d.PairwiseSubjects())
	if err != nil {
		t.Fatal(err)
	}
	prefix, err := pairwise.NewPrefix("")
	if err != nil {
		t.Fatal(err)
	}
	cfg := server.Config{
		Issuer:   issuer,
		Subjects: server.SubjectConfig{Default: fapi.SubjectTypePairwise, Enforcement: server.SubjectTypesPerClient, Prefix: prefix},
		Endpoints: server.Endpoints{
			Authorization: url("https://as.example/authorize"), Token: url("https://as.example/token"),
			PushedAuthorizationRequest: url("https://as.example/par"), JWKS: url("https://as.example/jwks"),
			BackchannelAuthentication: url("https://as.example/backchannel"),
		},
		Profile:    server.ProfileFAPISecurity,
		Algorithms: server.RecommendedAlgorithms(),
		Limits:     server.RecommendedLimits(),
		Assurance:  server.AssuranceProduction,
		Deployment: deployment,
	}
	cfg.Algorithms.BackchannelAuthenticationRequest = server.AlgorithmSet{fapi.ES256}
	cfg.Limits.BackchannelAuthenticationRequestLifetime = 2 * time.Minute
	cfg.Limits.MaxBackchannelAuthenticationRequestLifetime = 5 * time.Minute
	cfg.Limits.BackchannelAuthenticationPollInterval = 5 * time.Second
	deps := server.Dependencies{
		Clients:                d.Clients(),
		Transactions:           d.Transactions(),
		Grants:                 d.Grants(),
		Replay:                 d.Replay(),
		Nonces:                 d.Nonces(),
		Revocation:             d.Revocation(),
		ClientKeys:             clientKeys,
		Keys:                   km,
		AccessTokens:           server.OpaqueAccessTokens{Store: d.AccessTokens()},
		Backchannel:            d.Backchannel(),
		BackchannelNotifier:    server.NoBackchannelNotifications{},
		PairwiseSubjects:       mapping,
		Audit:                  discardAudit{},
		ClientCertificateTrust: server.ClientCertificateChainVerifiedUpstream{},
		Clock:                  server.SystemClock{},
		Random:                 rand.Reader,
	}
	return cfg, deps
}

// A server whose stores are all this package's passes
// AssuranceProduction's gate: horizontally scaled on PostgreSQL, single
// instance on SQLite. SQLite isn't CrossInstanceConsistent, so a
// horizontally scaled deployment on it is refused — as one on memstore
// is refused outright, which shows the gate is really checking.
func TestProductionServerAcceptsStores(t *testing.T) {
	forEachDialect(t, func(t *testing.T, dialect sqlstore.Dialect) {
		d := freshDB(t, dialect)
		deployment := server.DeploymentHorizontallyScaled
		if dialect == sqlstore.SQLite {
			deployment = server.DeploymentSingleInstance
		}
		cfg, deps := productionServer(t, d, deployment)
		if _, err := server.New(cfg, deps); err != nil {
			t.Fatalf("server.New(production, %v, %s stores): %v", deployment, dialect, err)
		}
		if dialect == sqlstore.SQLite {
			cfg.Deployment = server.DeploymentHorizontallyScaled
			_, err := server.New(cfg, deps)
			if err == nil || !strings.Contains(err.Error(), "CrossInstanceConsistent") {
				t.Fatalf("server.New(production, horizontally scaled, SQLite stores) = %v, want CrossInstanceConsistent refused", err)
			}
		}
		checkMemstoreRefused(t, d, deployment)
		checkClientKeysFetcherHardened(t, d, cfg, deps)
	})
}

// checkClientKeysFetcherHardened checks that AssuranceProduction's gate
// accepts d's ClientKeys fetching jwks_uris through a hardened
// fapihttp.Fetcher, and refuses one fetching through any other.
func checkClientKeysFetcherHardened(t *testing.T, d *sqlstore.DB, cfg server.Config, deps server.Dependencies) {
	t.Helper()
	cfg.Deployment = server.DeploymentSingleInstance
	hardened, err := fapihttp.NewHTTPClient(fapihttp.RecommendedTransportConfig())
	must(t, err)
	fetcher, err := fapihttp.NewFetcher(hardened, fapihttp.RecommendedFetcherConfig())
	must(t, err)
	deps.ClientKeys, err = d.ClientKeys(fetcher)
	must(t, err)
	if _, err := server.New(cfg, deps); err != nil {
		t.Fatalf("server.New(production, ClientKeys with a hardened fetcher): %v", err)
	}
	plain, err := fapihttp.NewFetcher(http.DefaultClient, fapihttp.RecommendedFetcherConfig())
	must(t, err)
	deps.ClientKeys, err = d.ClientKeys(plain)
	must(t, err)
	if _, err := server.New(cfg, deps); err == nil || !strings.Contains(err.Error(), "LiveFetchHardened") {
		t.Fatalf("server.New(production, ClientKeys with an unhardened fetcher) = %v, want it refused", err)
	}
}

// checkMemstoreRefused checks that swapping any one of the stores for
// memstore's, which declares nothing, fails AssuranceProduction's gate:
// it checks each of them.
func checkMemstoreRefused(t *testing.T, d *sqlstore.DB, deployment server.Deployment) {
	t.Helper()
	for name, swap := range map[string]func(*server.Dependencies){
		"Replay": func(deps *server.Dependencies) { deps.Replay = memstore.NewReplayStore() },
		"AccessTokens": func(deps *server.Dependencies) {
			deps.AccessTokens = server.OpaqueAccessTokens{Store: memstore.NewAccessTokenStore()}
		},
		"Backchannel": func(deps *server.Dependencies) { deps.Backchannel = memstore.NewBackchannelAuthenticationStore() },
		"PairwiseSubjects": func(deps *server.Dependencies) {
			mapping, err := pairwise.NewMapping(memstore.NewPairwiseSubjectStore())
			if err != nil {
				t.Fatal(err)
			}
			deps.PairwiseSubjects = mapping
		},
	} {
		cfg, deps := productionServer(t, d, deployment)
		swap(&deps)
		if _, err := server.New(cfg, deps); err == nil {
			t.Errorf("server.New(production, memstore %s) = nil error, want it refused", name)
		}
	}
}

// AssuranceProduction's gate checks the pushed request lookup as it
// checks the TransactionStore the lookup reads: it accepts this
// package's, plain or sealed, with DeploymentSingleInstance on either
// database and with DeploymentHorizontallyScaled on PostgreSQL, and
// refuses SQLite's with DeploymentHorizontallyScaled, which names the
// lookup: a file on one host isn't CrossInstanceConsistent.
func TestProductionServerAcceptsPushedRequestLookup(t *testing.T) {
	forEachDialect(t, func(t *testing.T, dialect sqlstore.Dialect) {
		p := newPlace(t, dialect)
		for _, d := range []*sqlstore.DB{p.migrated(), p.migratedWith(sqlstore.Options{Sealer: testSealer(t)})} {
			for _, deployment := range []server.Deployment{server.DeploymentSingleInstance, server.DeploymentHorizontallyScaled} {
				checkProductionPushedRequestLookup(t, d, deployment)
			}
		}
	})
}

// checkProductionPushedRequestLookup checks server.New under
// AssuranceProduction and deployment, with d's stores and d's pushed
// request lookup: accepted, but for SQLite's horizontally scaled, which
// is refused for the lookup's want of CrossInstanceConsistent.
func checkProductionPushedRequestLookup(t *testing.T, d *sqlstore.DB, deployment server.Deployment) {
	t.Helper()
	cfg, deps := productionServer(t, d, deployment)
	deps.PushedRequestLookup = d.PushedRequestLookup()
	_, err := server.New(cfg, deps)
	if d.Dialect() == sqlstore.SQLite && deployment == server.DeploymentHorizontallyScaled {
		// This checkout's FAPIgo names the field PushedRequestLookup; the
		// release go.mod requires, which CI also tests against, names it
		// pushed_request_lookup.
		if err == nil || (!strings.Contains(err.Error(), "PushedRequestLookup must declare CrossInstanceConsistent") &&
			!strings.Contains(err.Error(), "pushed_request_lookup must declare CrossInstanceConsistent")) {
			t.Fatalf("server.New(production, horizontally scaled, SQLite's lookup) = %v, want the lookup refused as not CrossInstanceConsistent", err)
		}
		return
	}
	if err != nil {
		t.Fatalf("server.New(production, %v, %s's lookup): %v", deployment, d.Dialect(), err)
	}
}

// productionClient builds a client.New configuration and dependencies
// under AssuranceProduction, with d's SessionStore as its sessions
// store and the library's own production-ready keys, issuer key source
// and HTTP client.
func productionClient(t *testing.T, d *sqlstore.DB) (client.Config, client.Dependencies) {
	t.Helper()
	url := func(raw string) fapi.URL { return mustURL(t, raw) }
	issuer, err := fapi.ParseIssuerURL(productionIssuer)
	if err != nil {
		t.Fatal(err)
	}
	km := fixtureKeys(t, keys.ClientAuthentication, keys.DPoPProofSigning)
	issuerKeys, err := keys.NewLocalIssuerKeys(issuer, km)
	if err != nil {
		t.Fatal(err)
	}
	httpClient, err := fapihttp.NewHTTPClient(fapihttp.RecommendedTransportConfig())
	if err != nil {
		t.Fatal(err)
	}
	algorithms := client.RecommendedAlgorithms()
	algorithms.IDToken = fapi.ES256
	cfg := client.Config{
		Issuer:      issuer,
		ClientID:    "rp",
		RedirectURI: "https://rp.example/callback",
		Endpoints: client.Endpoints{
			Authorization: url("https://as.example/authorize"), Token: url("https://as.example/token"),
			PushedAuthorizationRequest: url("https://as.example/par"),
		},
		Profile:                        client.ProfileFAPISecurity,
		Algorithms:                     algorithms,
		Limits:                         client.RecommendedLimits(),
		Assurance:                      client.AssuranceProduction,
		AuthorizationResponseIssPolicy: client.RequireAuthorizationResponseIss,
	}
	deps := client.Dependencies{
		Sessions:   d.Sessions(),
		Keys:       km,
		IssuerKeys: issuerKeys,
		HTTP:       httpClient,
		Clock:      client.SystemClock{},
		Random:     rand.Reader,
	}
	return cfg, deps
}

// A relying party whose sessions store is this package's passes
// client.New's AssuranceProduction gate on either database, sealed or
// not, where memstore's is refused. A native app binding callbacks to
// its own on-device store (CallbackBindingDeviceLocalStore) is accepted
// with SQLite's, and refused with PostgreSQL's, which declares
// CrossInstanceConsistent: a store shared between instances.
func TestProductionClientAcceptsSessions(t *testing.T) {
	forEachDialect(t, func(t *testing.T, dialect sqlstore.Dialect) {
		p := newPlace(t, dialect)
		for _, d := range []*sqlstore.DB{p.migrated(), p.migratedWith(sqlstore.Options{Sealer: testSealer(t)})} {
			cfg, deps := productionClient(t, d)
			if _, err := client.New(cfg, deps); err != nil {
				t.Fatalf("client.New(production, %s sessions): %v", dialect, err)
			}
		}
		cfg, deps := productionClient(t, p.migrated())
		cfg.RedirectURI = "http://127.0.0.1/callback"
		cfg.CallbackBinding = client.CallbackBindingDeviceLocalStore
		_, err := client.New(cfg, deps)
		if dialect == sqlstore.SQLite && err != nil {
			t.Fatalf("client.New(production, native app, SQLite sessions): %v", err)
		}
		if dialect == sqlstore.Postgres && (err == nil || !strings.Contains(err.Error(), "CrossInstanceConsistent")) {
			t.Fatalf("client.New(production, native app, PostgreSQL sessions) = %v, want CrossInstanceConsistent refused", err)
		}
		cfg, deps = productionClient(t, p.migrated())
		deps.Sessions = memstore.NewSessionStore()
		if _, err := client.New(cfg, deps); err == nil {
			t.Fatal("client.New(production, memstore sessions) = nil error, want it refused")
		}
	})
}

// A resource server's DPoP nonce store mustn't be the authorization
// server's: serverresource.NewVerifier refuses the server's own
// Nonces() from the same DB — the one value Nonces returns on every
// call — and accepts Nonces from a DB with a TablePrefix of its own,
// alongside the server's own tables for revocations and opaque access
// tokens.
func TestResourceServerNonces(t *testing.T) {
	forEachDialect(t, func(t *testing.T, dialect sqlstore.Dialect) {
		p := newPlace(t, dialect)
		d := p.migrated()
		deployment := server.DeploymentHorizontallyScaled
		if dialect == sqlstore.SQLite {
			deployment = server.DeploymentSingleInstance
		}
		cfg, deps := productionServer(t, d, deployment)
		resourceURLs := []fapi.URL{mustURL(t, "https://as.example/userinfo")}
		_, err := serverresource.NewVerifier(cfg, deps, serverresource.Options{ResourceURLs: resourceURLs, Nonces: d.Nonces()})
		if err == nil || !strings.Contains(err.Error(), "must not be the server's own") {
			t.Fatalf("NewVerifier(the server's own Nonces()) = %v, want it refused", err)
		}
		rs := newPlace(t, dialect)
		rs.path = p.path
		if _, err := serverresource.NewVerifier(cfg, deps, serverresource.Options{ResourceURLs: resourceURLs, Nonces: rs.migrated().Nonces()}); err != nil {
			t.Fatalf("NewVerifier(Nonces under another TablePrefix): %v", err)
		}
	})
}
