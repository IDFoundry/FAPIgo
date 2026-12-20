package sqlstore_test

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"strings"
	"testing"

	fapi "go.idfoundry.dev/fapigo"
	"go.idfoundry.dev/fapigo/fapihttp"
	"go.idfoundry.dev/fapigo/keys"
	"go.idfoundry.dev/fapigo/pairwise"
	"go.idfoundry.dev/fapigo/server"
	"go.idfoundry.dev/fapigo/sqlstore"
)

// The server GETTING_STARTED.md wires under "Durable storage: the
// sqlstore module" passes server.New's AssuranceProduction gate as
// printed: that snippet's Dependencies over a sealed DB, with step 2's
// Config (server.PublicSubjects()) under AssuranceProduction and the
// Deployment the dialect allows. What the snippet takes from elsewhere
// is built as its comments say (the signing keys and client keys), or
// discards (the audit sink). The sentence after the snippet holds too:
// adding PairwiseSubjects beside PublicSubjects, which sets no Prefix,
// is refused, and adding it with a pairwise Config.Subjects and its
// Prefix is accepted.
func TestGettingStartedProductionSnippet(t *testing.T) {
	forEachDialect(t, func(t *testing.T, dialect sqlstore.Dialect) {
		deployment := server.DeploymentHorizontallyScaled
		if dialect == sqlstore.SQLite {
			deployment = server.DeploymentSingleInstance
		}
		cfg := gettingStartedConfig(t, deployment)
		db := newPlace(t, dialect).migratedWith(sqlstore.Options{Sealer: testSealer(t)})
		keyManager := gettingStartedKeyManager(t)
		transport, err := fapihttp.NewClient(fapihttp.RecommendedTransportConfig())
		must(t, err)
		fetcher, err := fapihttp.New(transport, fapihttp.RecommendedConfig())
		must(t, err)
		clientKeys, err := db.ClientKeys(fetcher)
		must(t, err)
		auditSink := discardAudit{}

		accessTokens, err := server.NewOpaqueAccessTokens(db.AccessTokens()) // or JWTs, which need no store
		must(t, err)

		deps := server.Dependencies{
			Clients:                db.Clients(),
			Transactions:           db.Transactions(),
			PushedRequestLookup:    db.PushedRequestLookup(), // as in step 4
			Grants:                 db.BatchingGrants(),      // batching: one statement where a few would do
			Replay:                 db.Replay(),
			Nonces:                 db.Nonces(),
			Revocation:             db.BatchingRevocation(),
			AccessTokens:           accessTokens,
			ClientKeys:             clientKeys, // db.ClientKeys(fetcher): each client's jwks or jwks_uri in its clients row
			Keys:                   keyManager, // keys.NewKeyManagerFromSigners, with keys.DeclareCustody
			Audit:                  auditSink,
			ClientCertificateTrust: server.NoPKIClientAuthentication{},
			Clock:                  server.SystemClock{},
			Random:                 rand.Reader,
		}
		if _, err := server.New(cfg, deps); err != nil {
			t.Fatalf("server.New(GETTING_STARTED's sqlstore snippet, production, %v): %v", deployment, err)
		}

		mapping, err := pairwise.NewMapping(db.PairwiseSubjects())
		must(t, err)
		deps.PairwiseSubjects = mapping
		// Lower-cased, the refusal reads the same in this checkout's
		// FAPIgo (Config.Subjects.Prefix) and the release go.mod
		// requires (subjects.prefix), which CI also tests against.
		if _, err := server.New(cfg, deps); err == nil || !strings.Contains(strings.ToLower(err.Error()), "subjects.prefix is required") {
			t.Fatalf("server.New(snippet + PairwiseSubjects beside PublicSubjects) = %v, want subjects.prefix required", err)
		}
		prefix, err := pairwise.NewPrefix("ppid:")
		must(t, err)
		cfg.Subjects = server.SubjectConfig{
			Default:     fapi.SubjectTypePairwise,
			Enforcement: server.SubjectTypesPairwiseOnly,
			Prefix:      prefix,
		}
		if _, err := server.New(cfg, deps); err != nil {
			t.Fatalf("server.New(snippet + PairwiseSubjects with a pairwise Config.Subjects): %v", err)
		}
	})
}

// gettingStartedConfig is GETTING_STARTED.md step 2's Config under
// AssuranceProduction with deployment.
func gettingStartedConfig(t *testing.T, deployment server.Deployment) server.Config {
	t.Helper()
	issuer, err := fapi.ParseIssuerURL(productionIssuer)
	must(t, err)
	return server.Config{
		Issuer: issuer,
		Endpoints: server.Endpoints{
			Authorization:              mustURL(t, productionIssuer+"/authorize"),
			Token:                      mustURL(t, productionIssuer+"/token"),
			PushedAuthorizationRequest: mustURL(t, productionIssuer+"/par"),
			JWKS:                       mustURL(t, productionIssuer+"/jwks"),
		},
		Profile:    server.ProfileFAPISecurity,
		Algorithms: server.RecommendedAlgorithms(),
		Limits:     server.RecommendedLimits(),
		Assurance:  server.AssuranceProduction,
		Subjects:   server.PublicSubjects(),
		Deployment: deployment,
	}
}

// gettingStartedKeyManager is the snippet's keyManager as its comment
// says to build it: keys.NewKeyManagerFromSigners over an ES256 ID
// token signing key, with keys.DeclareCustody.
func gettingStartedKeyManager(t *testing.T) keys.KeyManager {
	t.Helper()
	signer, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	must(t, err)
	keyManager, err := keys.NewKeyManagerFromSigners([]keys.SignerSpec{{
		Purpose:   keys.IDTokenSigning,
		Algorithm: fapi.ES256,
		Signer:    keys.HoldSigner(signer),
		KeyID:     "id-token-1",
	}}, keys.DeclareCustody(keys.KeyCustody{Durable: true, CrossInstanceConsistent: true}))
	must(t, err)
	return keyManager
}
