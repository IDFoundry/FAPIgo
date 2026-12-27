package server_test

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"

	fapi "go.idfoundry.dev/fapigo"
	"go.idfoundry.dev/fapigo/keys"
	"go.idfoundry.dev/fapigo/server"
	"go.idfoundry.dev/fapigo/storage"
)

// This file covers AssuranceProduction's own coverage of the three
// stores it previously missed entirely (Dependencies.Nonces, the
// opaque-token store nested inside Dependencies.AccessTokens, and
// Dependencies.Revocation), plus Config.Deployment's own
// CrossInstanceConsistent requirement — see checkStoreAssurance's own
// doc comment. Mirrors the existing bareReplayStore/capReplayStore
// pattern in server_test.go for each store type.
//
// It also adds a negative test for each of the pre-existing
// checkStoreAssurance call sites (clients, transactions, grants,
// backchannel) that this change touched — by adding the new scaled
// argument — without previously having its own failure-path test;
// validDependencies' fakes for those stores already declare adequate
// capabilities, so nothing before this change exercised the "store
// implements the domain interface but not storage.StoreAssurance"
// branch for them. Each bare*Store embeds the plain storage interface
// so it satisfies that interface by delegation (its methods are never
// actually called — checkStoreAssurance only type-asserts for
// storage.StoreAssurance) while genuinely lacking a Capabilities
// method, unlike embedding one of validDependencies' own fakes would.

type bareClientRepository struct{ storage.ClientRepository }

type bareTransactionStore struct{ storage.TransactionStore }

type bareGrantStore struct{ storage.GrantStore }

type bareBackchannelAuthenticationStore struct {
	storage.BackchannelAuthenticationStore
}

func TestNewRejectsClientsStoreWithoutStoreAssuranceUnderProduction(t *testing.T) {
	cfg := validConfig(t)
	asProduction(&cfg)
	cfg.Deployment = server.DeploymentSingleInstance
	deps := validDependencies()
	deps.Audit = &fakeAuditSink{}
	deps.Clients = bareClientRepository{}

	if _, err := server.New(cfg, deps); err == nil {
		t.Fatal("New(production, clients store without StoreAssurance) = nil error, want error")
	}
}

func TestNewRejectsTransactionsStoreWithoutStoreAssuranceUnderProduction(t *testing.T) {
	cfg := validConfig(t)
	asProduction(&cfg)
	cfg.Deployment = server.DeploymentSingleInstance
	deps := validDependencies()
	deps.Audit = &fakeAuditSink{}
	deps.Transactions = bareTransactionStore{}

	if _, err := server.New(cfg, deps); err == nil {
		t.Fatal("New(production, transactions store without StoreAssurance) = nil error, want error")
	}
}

func TestNewRejectsGrantsStoreWithoutStoreAssuranceUnderProduction(t *testing.T) {
	cfg := validConfig(t)
	asProduction(&cfg)
	cfg.Deployment = server.DeploymentSingleInstance
	deps := validDependencies()
	deps.Audit = &fakeAuditSink{}
	deps.Grants = bareGrantStore{}

	if _, err := server.New(cfg, deps); err == nil {
		t.Fatal("New(production, grants store without StoreAssurance) = nil error, want error")
	}
}

func TestNewRejectsBackchannelStoreWithoutStoreAssuranceUnderProduction(t *testing.T) {
	cfg := validConfig(t)
	asProduction(&cfg)
	cfg.Deployment = server.DeploymentSingleInstance
	backchannelEndpoint, err := fapi.ParseEndpointURL(testBackchannelAuthenticationEndpoint)
	if err != nil {
		t.Fatalf("ParseEndpointURL: %v", err)
	}
	cfg.Endpoints.BackchannelAuthentication = backchannelEndpoint
	cfg.Algorithms.BackchannelAuthenticationRequest = server.AlgorithmSet{fapi.ES256}
	cfg.Limits.BackchannelAuthenticationRequestLifetime = 2 * time.Minute
	cfg.Limits.MaxBackchannelAuthenticationRequestLifetime = time.Minute
	cfg.Limits.BackchannelAuthenticationPollInterval = time.Second
	deps := validDependencies()
	deps.Audit = &fakeAuditSink{}
	deps.Backchannel = bareBackchannelAuthenticationStore{}
	deps.BackchannelNotifier = server.NoBackchannelNotifications{}

	if _, err := server.New(cfg, deps); err == nil {
		t.Fatal("New(production, backchannel store without StoreAssurance) = nil error, want error")
	}
}

type bareNonceStore struct{}

func (bareNonceStore) Issue(context.Context, storage.NonceIssuance) error { return nil }
func (bareNonceStore) Lookup(context.Context, storage.NonceLookup) (storage.NonceRecord, error) {
	return storage.NonceRecord{}, nil
}

type capNonceStore struct {
	bareNonceStore
	caps storage.Capabilities
}

func (s capNonceStore) Capabilities() storage.Capabilities { return s.caps }

func TestNewRejectsNonceStoreWithoutStoreAssuranceUnderProduction(t *testing.T) {
	cfg := validConfig(t)
	asProduction(&cfg)
	cfg.Deployment = server.DeploymentSingleInstance
	deps := validDependencies()
	deps.Audit = &fakeAuditSink{}
	deps.Nonces = bareNonceStore{}
	cfg.Limits.DPoPNonceLifetime = time.Minute

	if _, err := server.New(cfg, deps); err == nil {
		t.Fatal("New(production, nonce store without StoreAssurance) = nil error, want error")
	}
}

func TestNewAcceptsAdequateNonceStoreUnderProduction(t *testing.T) {
	cfg := validConfig(t)
	asProduction(&cfg)
	cfg.Deployment = server.DeploymentSingleInstance
	deps := validDependencies()
	deps.Audit = &fakeAuditSink{}
	// Durable alone: a nonce is looked up, never consumed, so there is no
	// AtomicConsume to declare.
	deps.Nonces = capNonceStore{caps: storage.Capabilities{Durable: true}}
	cfg.Limits.DPoPNonceLifetime = time.Minute

	if _, err := server.New(cfg, deps); err != nil {
		t.Fatalf("New(production, adequate nonce store): %v", err)
	}
}

// TestProductionRequiresNoncesOrNoDPoPNonces covers DPoP server nonces
// as AssuranceProduction's default: a nil Dependencies.Nonces is
// refused, naming both choices, while a nonce store and the explicit
// NoDPoPNonces{} decline, by value or pointer, are accepted.
func TestProductionRequiresNoncesOrNoDPoPNonces(t *testing.T) {
	cases := map[string]struct {
		nonces      storage.NonceStore
		wantRefused bool
	}{
		"nil":             {nil, true},
		"NoDPoPNonces":    {server.NoDPoPNonces{}, false},
		"*NoDPoPNonces":   {&server.NoDPoPNonces{}, false},
		"declaring store": {capNonceStore{caps: storage.Capabilities{Durable: true}}, false},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			cfg, deps := productionConfigAndDeps(t)
			cfg.Limits.DPoPNonceLifetime = time.Minute
			deps.Nonces = tc.nonces
			_, err := server.New(cfg, deps)
			assertNoncesRefusal(t, err, tc.wantRefused)
		})
	}
}

// assertNoncesRefusal checks err is the nil-Nonces refusal, naming both
// a nonce store and NoDPoPNonces, exactly when wantRefused.
func assertNoncesRefusal(t *testing.T, err error, wantRefused bool) {
	t.Helper()
	if !wantRefused {
		if err != nil {
			t.Fatalf("New(production) = %v, want accepted", err)
		}
		return
	}
	if err == nil {
		t.Fatal("New(production, nil Nonces) = nil, want refused")
	}
	for _, want := range []string{"Dependencies.Nonces is required under AssuranceProduction", "storage.NonceStore", "NoDPoPNonces{}"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("New(production, nil Nonces) = %q, want it to name %q", err, want)
		}
	}
}

// TestProductionRefusesNilPointerNoDPoPNonces covers a typed-nil
// *NoDPoPNonces, refused like any other typed nil.
func TestProductionRefusesNilPointerNoDPoPNonces(t *testing.T) {
	err := productionNew(t, func(d *server.Dependencies) { d.Nonces = (*server.NoDPoPNonces)(nil) })
	if err == nil || !strings.Contains(err.Error(), "Dependencies.Nonces is a nil *NoDPoPNonces") {
		t.Fatalf("New(production, nil *NoDPoPNonces) = %v, want the typed nil refused", err)
	}
}

// TestDevelopmentLeavesNoncesOptional covers AssuranceDevelopment, where
// a nil Dependencies.Nonces still disables nonce challenges.
func TestDevelopmentLeavesNoncesOptional(t *testing.T) {
	deps := validDependencies()
	deps.Nonces = nil
	if _, err := server.New(validConfig(t), deps); err != nil {
		t.Fatalf("New(development, nil Nonces): %v", err)
	}
}

// TestNoDPoPNoncesNeedsNoNonceLifetime covers NoDPoPNonces declining
// nonces as nil does: no Limits.DPoPNonceLifetime is required for it.
func TestNoDPoPNoncesNeedsNoNonceLifetime(t *testing.T) {
	cfg := validConfig(t)
	cfg.Limits.DPoPNonceLifetime = 0
	deps := validDependencies()
	for _, nonces := range []storage.NonceStore{server.NoDPoPNonces{}, &server.NoDPoPNonces{}} {
		deps.Nonces = nonces
		if _, err := server.New(cfg, deps); err != nil {
			t.Errorf("New(%T, no nonce lifetime): %v", nonces, err)
		}
	}
}

type bareAccessTokenStore struct{}

func (bareAccessTokenStore) CreateAccessToken(context.Context, storage.NewAccessToken) error {
	return nil
}
func (bareAccessTokenStore) LookupAccessToken(context.Context, storage.AccessTokenLookup) (storage.LookedUpAccessToken, error) {
	return storage.LookedUpAccessToken{}, nil
}

type capAccessTokenStore struct {
	bareAccessTokenStore
	caps storage.Capabilities
}

func (s capAccessTokenStore) Capabilities() storage.Capabilities { return s.caps }

func TestNewRejectsOpaqueAccessTokenStoreWithoutStoreAssuranceUnderProduction(t *testing.T) {
	cfg := validConfig(t)
	asProduction(&cfg)
	cfg.Deployment = server.DeploymentSingleInstance
	deps := validDependencies()
	deps.Audit = &fakeAuditSink{}
	deps.AccessTokens = server.OpaqueAccessTokens{Store: bareAccessTokenStore{}}

	if _, err := server.New(cfg, deps); err == nil {
		t.Fatal("New(production, opaque access-token store without StoreAssurance) = nil error, want error")
	}
}

func TestNewAcceptsAdequateOpaqueAccessTokenStoreUnderProduction(t *testing.T) {
	cfg := validConfig(t)
	asProduction(&cfg)
	cfg.Deployment = server.DeploymentSingleInstance
	deps := validDependencies()
	deps.Audit = &fakeAuditSink{}
	deps.AccessTokens = server.OpaqueAccessTokens{
		Store: capAccessTokenStore{caps: storage.Capabilities{Durable: true}},
	}

	if _, err := server.New(cfg, deps); err != nil {
		t.Fatalf("New(production, adequate opaque access-token store): %v", err)
	}
}

func TestNewSkipsAccessTokenCheckForJWTAccessTokens(t *testing.T) {
	cfg := validConfig(t)
	asProduction(&cfg)
	cfg.Deployment = server.DeploymentSingleInstance
	deps := validDependencies() // AccessTokens: server.JWTAccessTokens{...} by default — no separate store
	deps.Audit = &fakeAuditSink{}

	if _, err := server.New(cfg, deps); err != nil {
		t.Fatalf("New(production, JWTAccessTokens issuer): %v", err)
	}
}

type capRevocationSink struct {
	bareRevocationSink
	caps storage.Capabilities
}

func (s capRevocationSink) Capabilities() storage.Capabilities { return s.caps }

type bareRevocationSink struct{}

func (bareRevocationSink) Revoke(context.Context, string, time.Time) error { return nil }
func (bareRevocationSink) IsRevoked(context.Context, string) (bool, error) { return false, nil }

func TestNewRejectsRevocationWithoutStoreAssuranceUnderProduction(t *testing.T) {
	cfg := validConfig(t)
	asProduction(&cfg)
	cfg.Deployment = server.DeploymentSingleInstance
	deps := validDependencies()
	deps.Audit = &fakeAuditSink{}
	deps.Revocation = bareRevocationSink{}

	if _, err := server.New(cfg, deps); err == nil {
		t.Fatal("New(production, revocation sink without StoreAssurance) = nil error, want error")
	}
}

func TestNewAcceptsAdequateRevocationUnderProduction(t *testing.T) {
	cfg := validConfig(t)
	asProduction(&cfg)
	cfg.Deployment = server.DeploymentSingleInstance
	deps := validDependencies()
	deps.Audit = &fakeAuditSink{}
	deps.Revocation = capRevocationSink{caps: storage.Capabilities{Durable: true}}

	if _, err := server.New(cfg, deps); err != nil {
		t.Fatalf("New(production, adequate revocation sink): %v", err)
	}
}

func TestNewSkipsRevocationCheckWhenDeclined(t *testing.T) {
	cfg := validConfig(t)
	asProduction(&cfg)
	cfg.Deployment = server.DeploymentSingleInstance
	deps := validDependencies() // Revocation: server.NoRevocation{} by default
	deps.Audit = &fakeAuditSink{}

	if _, err := server.New(cfg, deps); err != nil {
		t.Fatalf("New(production, NoRevocation{}): %v", err)
	}
}

func TestNewRequiresCrossInstanceConsistentWhenHorizontallyScaled(t *testing.T) {
	cfg := validConfig(t)
	asProduction(&cfg)
	cfg.Deployment = server.DeploymentHorizontallyScaled
	deps := validDependencies()
	deps.Audit = &fakeAuditSink{}
	deps.Replay = capReplayStore{caps: storage.Capabilities{Durable: true, AtomicConsume: true, CrossInstanceConsistent: false}}

	if _, err := server.New(cfg, deps); err == nil {
		t.Fatal("New(production, horizontally scaled, replay store not cross-instance consistent) = nil error, want error")
	}
}

func TestNewAcceptsCrossInstanceConsistentStoreWhenHorizontallyScaled(t *testing.T) {
	cfg := validConfig(t)
	asProduction(&cfg)
	cfg.Deployment = server.DeploymentHorizontallyScaled
	deps := validDependencies()
	deps.Audit = &fakeAuditSink{}
	deps.Replay = capReplayStore{caps: storage.Capabilities{Durable: true, AtomicConsume: true, CrossInstanceConsistent: true}}

	if _, err := server.New(cfg, deps); err != nil {
		t.Fatalf("New(production, horizontally scaled, cross-instance consistent replay store): %v", err)
	}
}

func TestNewIgnoresCrossInstanceConsistentWhenNotHorizontallyScaled(t *testing.T) {
	cfg := validConfig(t)
	asProduction(&cfg)
	cfg.Deployment = server.DeploymentSingleInstance
	deps := validDependencies()
	deps.Audit = &fakeAuditSink{}
	deps.Replay = capReplayStore{caps: storage.Capabilities{Durable: true, AtomicConsume: true, CrossInstanceConsistent: false}}

	if _, err := server.New(cfg, deps); err != nil {
		t.Fatalf("New(production, not horizontally scaled, replay store not cross-instance consistent): %v", err)
	}
}

// bareClientKeySource/bareClientEncryptionKeySource embed the plain
// domain interface so each satisfies it by delegation (never actually
// called — checkKeySourceAssurance only type-asserts for
// keys.KeySourceAssurance) while genuinely lacking a Capabilities
// method, mirroring the bare*Store pattern above.
type bareClientKeySource struct{ keys.ClientKeySource }

type bareClientEncryptionKeySource struct{ keys.ClientEncryptionKeySource }

// capClientKeySource/capClientEncryptionKeySource declare an explicit
// keys.KeySourceCapabilities, for the declared-but-insufficient case.
type capClientKeySource struct {
	keys.ClientKeySource
	caps keys.KeySourceCapabilities
}

func (s capClientKeySource) KeySourceCapabilities() keys.KeySourceCapabilities { return s.caps }

type capClientEncryptionKeySource struct {
	keys.ClientEncryptionKeySource
	caps keys.KeySourceCapabilities
}

func (s capClientEncryptionKeySource) KeySourceCapabilities() keys.KeySourceCapabilities {
	return s.caps
}

func TestNewRejectsClientKeysWithoutKeySourceAssuranceUnderProduction(t *testing.T) {
	cfg := validConfig(t)
	asProduction(&cfg)
	cfg.Deployment = server.DeploymentSingleInstance
	deps := validDependencies()
	deps.Audit = &fakeAuditSink{}
	deps.ClientKeys = bareClientKeySource{}

	_, err := server.New(cfg, deps)
	if err == nil {
		t.Fatal("New(production, client keys without KeySourceAssurance) = nil error, want error")
	}
	// The error points at the bundled sources and at the contract test
	// for a source of the application's own.
	for _, want := range []string{"keys.StaticClientKeys", "keys.NewClientJWKSSource", "keystest.TestClientKeySourceContract"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("error %q doesn't mention %s", err, want)
		}
	}
}

// TestNewAcceptsBundledClientKeySourcesUnderProduction: both bundled
// production client key sources pass production assurance as client
// keys and client encryption keys — ClientJWKSSource when its fetcher
// is hardened for production, or when it has none.
func TestNewAcceptsBundledClientKeySourcesUnderProduction(t *testing.T) {
	static, err := keys.NewStaticClientKeys(map[fapi.ClientID]keys.ClientKeyMaterial{testClientID: {}})
	if err != nil {
		t.Fatalf("NewStaticClientKeys: %v", err)
	}
	inline, err := keys.NewClientJWKSSource(nil, func(context.Context, fapi.ClientID) (fapi.URL, []byte, error) {
		return fapi.URL{}, nil, nil
	})
	if err != nil {
		t.Fatalf("NewClientJWKSSource: %v", err)
	}
	for name, source := range map[string]interface {
		keys.ClientKeySource
		keys.ClientEncryptionKeySource
	}{"StaticClientKeys": static, "ClientJWKSSource": inline} {
		cfg := validConfig(t)
		asProduction(&cfg)
		cfg.Deployment = server.DeploymentSingleInstance
		cfg.Algorithms.IDTokenEncryptionKeyManagement = server.KeyManagementAlgorithmSet{fapi.RSAOAEP256}
		cfg.Algorithms.IDTokenEncryptionContentEncryption = server.ContentEncryptionAlgorithmSet{fapi.A256GCM}
		deps := validDependencies()
		deps.Audit = &fakeAuditSink{}
		deps.ClientKeys = source
		deps.ClientEncryptionKeys = source
		if _, err := server.New(cfg, deps); err != nil {
			t.Errorf("New(production, %s): %v", name, err)
		}
	}
}

func TestNewRejectsClientKeysNotLiveFetchHardenedUnderProduction(t *testing.T) {
	cfg := validConfig(t)
	asProduction(&cfg)
	cfg.Deployment = server.DeploymentSingleInstance
	deps := validDependencies()
	deps.Audit = &fakeAuditSink{}
	deps.ClientKeys = capClientKeySource{caps: keys.KeySourceCapabilities{LiveFetchHardened: false}}

	if _, err := server.New(cfg, deps); err == nil {
		t.Fatal("New(production, client keys declaring LiveFetchHardened=false) = nil error, want error")
	}
}

func TestNewAcceptsLiveFetchHardenedClientKeysUnderProduction(t *testing.T) {
	cfg := validConfig(t)
	asProduction(&cfg)
	cfg.Deployment = server.DeploymentSingleInstance
	deps := validDependencies()
	deps.Audit = &fakeAuditSink{}
	deps.ClientKeys = capClientKeySource{caps: keys.KeySourceCapabilities{LiveFetchHardened: true}}

	if _, err := server.New(cfg, deps); err != nil {
		t.Fatalf("New(production, LiveFetchHardened client keys): %v", err)
	}
}

// TestNewSkipsClientEncryptionKeysAssuranceCheckWhenNotConfigured
// confirms the gate only applies when ClientEncryptionKeys is actually
// set — validDependencies() leaves it nil by default, and no encryption
// algorithm is configured here, so New never requires it at all.
func TestNewSkipsClientEncryptionKeysAssuranceCheckWhenNotConfigured(t *testing.T) {
	cfg := validConfig(t)
	asProduction(&cfg)
	cfg.Deployment = server.DeploymentSingleInstance
	deps := validDependencies()
	deps.Audit = &fakeAuditSink{}

	if _, err := server.New(cfg, deps); err != nil {
		t.Fatalf("New(production, no client encryption keys configured): %v", err)
	}
}

func TestNewRejectsClientEncryptionKeysWithoutKeySourceAssuranceUnderProduction(t *testing.T) {
	cfg := validConfig(t)
	asProduction(&cfg)
	cfg.Deployment = server.DeploymentSingleInstance
	cfg.Algorithms.IDTokenEncryptionKeyManagement = server.KeyManagementAlgorithmSet{fapi.RSAOAEP256}
	cfg.Algorithms.IDTokenEncryptionContentEncryption = server.ContentEncryptionAlgorithmSet{fapi.A256GCM}
	deps := validDependencies()
	deps.Audit = &fakeAuditSink{}
	deps.ClientEncryptionKeys = bareClientEncryptionKeySource{}

	if _, err := server.New(cfg, deps); err == nil {
		t.Fatal("New(production, client encryption keys without KeySourceAssurance) = nil error, want error")
	}
}

func TestNewAcceptsLiveFetchHardenedClientEncryptionKeysUnderProduction(t *testing.T) {
	cfg := validConfig(t)
	asProduction(&cfg)
	cfg.Deployment = server.DeploymentSingleInstance
	cfg.Algorithms.IDTokenEncryptionKeyManagement = server.KeyManagementAlgorithmSet{fapi.RSAOAEP256}
	cfg.Algorithms.IDTokenEncryptionContentEncryption = server.ContentEncryptionAlgorithmSet{fapi.A256GCM}
	deps := validDependencies()
	deps.Audit = &fakeAuditSink{}
	deps.ClientEncryptionKeys = capClientEncryptionKeySource{caps: keys.KeySourceCapabilities{LiveFetchHardened: true}}

	if _, err := server.New(cfg, deps); err != nil {
		t.Fatalf("New(production, LiveFetchHardened client encryption keys): %v", err)
	}
}

// TestNewRequiresDeploymentUnderProduction: Deployment decides whether
// stores must be consistent across instances, so production refuses the
// zero value rather than checking a fleet as a single instance; it's
// ignored, and may be zero, under development. A value outside the two
// defined is refused under either level.
func TestNewRequiresDeploymentUnderProduction(t *testing.T) {
	t.Run("production refuses zero", func(t *testing.T) {
		cfg := validConfig(t)
		asProduction(&cfg)
		cfg.Deployment = 0
		deps := validDependencies()
		deps.Audit = &fakeAuditSink{}
		_, err := server.New(cfg, deps)
		if err == nil || !strings.Contains(err.Error(), "Config.Deployment is required under AssuranceProduction (DeploymentSingleInstance or DeploymentHorizontallyScaled)") {
			t.Fatalf("New(production, zero deployment) = %v, want the deployment-required refusal", err)
		}
	})
	t.Run("development accepts zero", func(t *testing.T) {
		cfg := validConfig(t)
		cfg.Assurance = server.AssuranceDevelopment
		cfg.Deployment = 0
		if _, err := server.New(cfg, validDependencies()); err != nil {
			t.Fatalf("New(development, zero deployment): %v", err)
		}
	})
	for _, level := range []server.AssuranceLevel{server.AssuranceDevelopment, server.AssuranceProduction} {
		t.Run(fmt.Sprintf("level %d refuses out of range", level), func(t *testing.T) {
			cfg := validConfig(t)
			cfg.Assurance = level
			cfg.Deployment = server.DeploymentHorizontallyScaled + 1
			deps := validDependencies()
			deps.Audit = &fakeAuditSink{}
			_, err := server.New(cfg, deps)
			if err == nil || !strings.Contains(err.Error(), "Config.Deployment is invalid") {
				t.Fatalf("New(out-of-range deployment) = %v, want the invalid refusal", err)
			}
		})
	}
}

// TestNewReportsEveryProductionRefusal: New reports every dependency
// production assurance refuses, not just the first, so moving a
// deployment to production takes one restart rather than one per
// missing declaration.
func TestNewReportsEveryProductionRefusal(t *testing.T) {
	cfg := validConfig(t)
	asProduction(&cfg)
	cfg.Deployment = server.DeploymentSingleInstance
	deps := validDependencies()
	deps.Audit = nil
	deps.Transactions = bareTransactionStore{deps.Transactions}
	deps.Keys = undeclaredKeyManager{inner: newTestKeyManager()}

	_, err := server.New(cfg, deps)
	if err == nil {
		t.Fatal("New(production, three refusals) = nil error, want error")
	}
	for _, want := range []string{
		"Dependencies.Audit is required under AssuranceProduction",
		"Dependencies.Transactions must implement storage.StoreAssurance",
		"Dependencies.Keys must implement keys.KeyCustodyAssurance",
	} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("New error = %q, want it to contain %q", err, want)
		}
	}
}

// TestProductionLimitsUnrevocableAccessTokens: with NoRevocation, nothing
// ends an access token before it expires, so production holds its
// lifetime to 15 minutes. With a revocation store, or in development, it
// is the operator's choice.
func TestProductionLimitsUnrevocableAccessTokens(t *testing.T) {
	store := capRevocationSink{caps: storage.Capabilities{Durable: true}}
	for name, tc := range map[string]struct {
		revocation  storage.RevocationStore
		lifetime    time.Duration
		development bool
		refused     bool
	}{
		"15 minutes":             {revocation: server.NoRevocation{}, lifetime: 15 * time.Minute},
		"longer":                 {revocation: server.NoRevocation{}, lifetime: 15*time.Minute + time.Second, refused: true},
		"longer, by pointer":     {revocation: &server.NoRevocation{}, lifetime: time.Hour, refused: true},
		"longer, with a store":   {revocation: store, lifetime: time.Hour},
		"longer, in development": {revocation: server.NoRevocation{}, lifetime: time.Hour, development: true},
	} {
		t.Run(name, func(t *testing.T) {
			cfg := validConfig(t)
			if !tc.development {
				asProduction(&cfg)
				cfg.Deployment = server.DeploymentSingleInstance
			}
			cfg.Limits.AccessTokenLifetime = tc.lifetime
			deps := validDependencies()
			deps.Audit = &fakeAuditSink{}
			deps.Revocation = tc.revocation
			_, err := server.New(cfg, deps)
			if (err != nil) != tc.refused {
				t.Fatalf("New = %v, want refused: %v", err, tc.refused)
			}
			if want := "server: Config.Limits.AccessTokenLifetime must be at most 15m0s under AssuranceProduction when Dependencies.Revocation is NoRevocation"; tc.refused && !strings.Contains(err.Error(), want) {
				t.Errorf("New = %v, want %q", err, want)
			}
		})
	}
}
