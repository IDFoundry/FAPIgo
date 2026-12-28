package server_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/url"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	fapi "go.idfoundry.dev/fapigo"
	"go.idfoundry.dev/fapigo/extension"
	"go.idfoundry.dev/fapigo/internal/clientassertion"
	"go.idfoundry.dev/fapigo/internal/dpop"
	"go.idfoundry.dev/fapigo/internal/requestobject"
	"go.idfoundry.dev/fapigo/keys"
	"go.idfoundry.dev/fapigo/server"
	"go.idfoundry.dev/fapigo/storage"
)

// --- fakes -----------------------------------------------------------

type fakeClientRepository struct {
	clients map[fapi.ClientID]storage.RegisteredClient
	// err, when set, is returned for every lookup — a store that can't
	// answer.
	err error
}

func (f *fakeClientRepository) ResolveClient(_ context.Context, id fapi.ClientID) (storage.RegisteredClient, error) {
	if f.err != nil {
		return storage.RegisteredClient{}, f.err
	}
	c, ok := f.clients[id]
	if !ok {
		return storage.RegisteredClient{}, fmt.Errorf("no such client %q", id)
	}
	return c, nil
}

// Capabilities is a test-only assertion so tests can exercise
// AssuranceProduction's storage.StoreAssurance check — it is not a real
// durability claim about this in-memory fake.
func (f *fakeClientRepository) Capabilities() storage.Capabilities {
	return storage.Capabilities{Durable: true, AtomicConsume: true, SerializableRedemption: true, CrossInstanceConsistent: true, EncryptedAtRest: true}
}

type fakeTransactionStore struct {
	mu                 sync.Mutex
	records            []storage.NewPARRecord
	byReference        map[string]storage.NewPARRecord
	referenceCompleted map[string]bool
	byHandle           map[string]fakePendingInteraction
	handleConsumed     map[string]bool
}

// fakePendingInteraction is what BeginAuthorization stashes per Handle:
// the reference it was minted from (needed at completion time to
// enforce single-use per Reference rather than per Handle — see
// storage.TransactionStore.BeginAuthorization's doc comment) alongside
// the data CompleteAuthorization ultimately returns.
type fakePendingInteraction struct {
	reference   string
	interaction storage.CompletedInteraction
}

func (f *fakeTransactionStore) CreatePAR(_ context.Context, record storage.NewPARRecord) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.records = append(f.records, record)
	if f.byReference == nil {
		f.byReference = make(map[string]storage.NewPARRecord)
	}
	f.byReference[record.Reference] = record
	return nil
}

func (f *fakeTransactionStore) BeginAuthorization(_ context.Context, txn storage.BeginAuthorizationTransaction) (storage.PushedAuthorizationRequest, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.referenceCompleted == nil {
		f.referenceCompleted = make(map[string]bool)
	}
	if f.referenceCompleted[txn.Reference] {
		return storage.PushedAuthorizationRequest{}, fmt.Errorf("request_uri already consumed")
	}
	record, ok := f.byReference[txn.Reference]
	if !ok {
		return storage.PushedAuthorizationRequest{}, fmt.Errorf("no such request_uri")
	}
	if !txn.Now.Before(record.ExpiresAt) {
		return storage.PushedAuthorizationRequest{}, fmt.Errorf("request_uri has expired")
	}

	if f.byHandle == nil {
		f.byHandle = make(map[string]fakePendingInteraction)
	}
	f.byHandle[txn.Handle] = fakePendingInteraction{
		reference: txn.Reference,
		interaction: storage.CompletedInteraction{
			ClientID:  record.ClientID,
			Request:   record.Request,
			ExpiresAt: txn.HandleExpiresAt,
		},
	}

	return storage.PushedAuthorizationRequest{
		ClientID:  record.ClientID,
		Request:   record.Request,
		ExpiresAt: record.ExpiresAt,
	}, nil
}

func (f *fakeTransactionStore) CompleteAuthorization(_ context.Context, txn storage.CompleteAuthorizationTransaction) (storage.CompletedInteraction, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.handleConsumed == nil {
		f.handleConsumed = make(map[string]bool)
	}
	if f.handleConsumed[txn.Handle] {
		return storage.CompletedInteraction{}, fmt.Errorf("interaction handle already consumed")
	}
	pending, ok := f.byHandle[txn.Handle]
	if !ok {
		return storage.CompletedInteraction{}, fmt.Errorf("no such interaction handle")
	}
	if f.referenceCompleted[pending.reference] {
		return storage.CompletedInteraction{}, fmt.Errorf("request_uri already consumed")
	}
	f.handleConsumed[txn.Handle] = true
	f.referenceCompleted[pending.reference] = true
	return pending.interaction, nil
}

// Capabilities is a test-only assertion — see fakeClientRepository.Capabilities.
func (f *fakeTransactionStore) Capabilities() storage.Capabilities {
	return storage.Capabilities{Durable: true, AtomicConsume: true, SerializableRedemption: true, CrossInstanceConsistent: true, EncryptedAtRest: true}
}

// fakeReplayStore keys its records by namespace and digest, as
// storage.ReplayStore requires, so a test sees exactly which uses the
// server's namespaces keep apart and which they share.
type fakeReplayStore struct {
	mu   sync.Mutex
	seen map[fakeReplayKey]bool
}

type fakeReplayKey struct {
	namespace storage.ReplayNamespace
	digest    [32]byte
}

func (f *fakeReplayStore) UseOnce(_ context.Context, use storage.ReplayUse) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.seen == nil {
		f.seen = make(map[fakeReplayKey]bool)
	}
	key := fakeReplayKey{namespace: use.Namespace, digest: use.Digest}
	if f.seen[key] {
		return fmt.Errorf("replay detected")
	}
	f.seen[key] = true
	return nil
}

// Capabilities is a test-only assertion — see fakeClientRepository.Capabilities.
func (f *fakeReplayStore) Capabilities() storage.Capabilities {
	return storage.Capabilities{Durable: true, AtomicConsume: true, SerializableRedemption: true, CrossInstanceConsistent: true, EncryptedAtRest: true}
}

// fakeClientKeySource declares keys.KeySourceAssurance with
// LiveFetchHardened true — it performs no live fetch at all (a plain
// in-memory map), so it's honestly safe under AssuranceProduction, and
// every other test using it that doesn't care about assurance (the
// overwhelming majority) keeps passing under either AssuranceLevel.
type fakeClientKeySource struct {
	keysByClient map[fapi.ClientID][]keys.VerificationKey
	err          error
}

func (f *fakeClientKeySource) ResolveVerificationKeys(_ context.Context, req keys.ClientKeyRequest) (keys.VerificationKeySet, error) {
	if f.err != nil {
		return keys.VerificationKeySet{}, f.err
	}
	return keys.VerificationKeySet{Keys: f.keysByClient[req.ClientID]}, nil
}

func (f *fakeClientKeySource) KeySourceCapabilities() keys.KeySourceCapabilities {
	return keys.KeySourceCapabilities{LiveFetchHardened: true}
}

type fakeGrantStore struct {
	mu              sync.Mutex
	codes           []storage.NewAuthorizationCode
	byHash          map[[32]byte]storage.NewAuthorizationCode
	redeemed        map[[32]byte]bool
	codeAccessKey   map[[32]byte]string
	codeRefreshHash map[[32]byte][32]byte
	refreshTokens   []storage.NewRefreshToken
	refreshByHash   map[[32]byte]storage.NewRefreshToken
	refreshRevoked  map[[32]byte]bool

	// failRevokeRefresh, if set, is what RevokeRefreshToken returns.
	failRevokeRefresh error

	// noTombstones makes RevokeRefreshToken of a hash no token is
	// stored under record nothing, so a token stored under it later is
	// live, as a store that revokes by deleting the token's row does.
	// Unset, the revocation is kept (a tombstone), as storage.GrantStore
	// requires.
	noTombstones bool

	// omitReuseClientID leaves AuthorizationCodeAlreadyRedeemedError's
	// ClientID empty, as a store that doesn't set it would.
	omitReuseClientID bool
}

func (f *fakeGrantStore) CreateAuthorizationCode(_ context.Context, code storage.NewAuthorizationCode) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.codes = append(f.codes, code)
	if f.byHash == nil {
		f.byHash = make(map[[32]byte]storage.NewAuthorizationCode)
	}
	f.byHash[code.CodeHash] = code
	return nil
}

func (f *fakeGrantStore) RedeemAuthorizationCode(_ context.Context, redemption storage.AuthorizationCodeRedemption) (storage.RedeemedAuthorizationCode, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.redeemed == nil {
		f.redeemed = make(map[[32]byte]bool)
	}
	if f.redeemed[redemption.CodeHash] {
		err := &storage.AuthorizationCodeAlreadyRedeemedError{
			IssuedAccessTokenKey: f.codeAccessKey[redemption.CodeHash],
			ClientID:             f.byHash[redemption.CodeHash].ClientID,
		}
		if f.omitReuseClientID {
			err.ClientID = ""
		}
		if hash, ok := f.codeRefreshHash[redemption.CodeHash]; ok {
			h := hash
			err.IssuedRefreshTokenHash = &h
		}
		return storage.RedeemedAuthorizationCode{}, err
	}
	code, ok := f.byHash[redemption.CodeHash]
	if !ok {
		return storage.RedeemedAuthorizationCode{}, fmt.Errorf("no such code")
	}
	if redemption.ClientID != "" && redemption.ClientID != code.ClientID {
		return storage.RedeemedAuthorizationCode{}, fmt.Errorf("code was issued to another client")
	}
	f.redeemed[redemption.CodeHash] = true
	return storage.RedeemedAuthorizationCode{
		ClientID:  code.ClientID,
		Grant:     code.Grant,
		ExpiresAt: code.ExpiresAt,
	}, nil
}

func (f *fakeGrantStore) all() []storage.NewAuthorizationCode {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := make([]storage.NewAuthorizationCode, len(f.codes))
	copy(out, f.codes)
	return out
}

func (f *fakeGrantStore) RecordIssuedTokens(_ context.Context, tokens storage.IssuedTokens) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.codeAccessKey == nil {
		f.codeAccessKey = make(map[[32]byte]string)
	}
	f.codeAccessKey[tokens.CodeHash] = tokens.AccessTokenKey
	if tokens.RefreshTokenHash == nil {
		return nil
	}
	if f.codeRefreshHash == nil {
		f.codeRefreshHash = make(map[[32]byte][32]byte)
	}
	f.codeRefreshHash[tokens.CodeHash] = *tokens.RefreshTokenHash
	return nil
}

func (f *fakeGrantStore) RevokeRefreshToken(_ context.Context, revocation storage.RefreshTokenRevocation) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.failRevokeRefresh != nil {
		return f.failRevokeRefresh
	}
	if _, stored := f.refreshByHash[revocation.TokenHash]; f.noTombstones && !stored {
		return nil
	}
	if f.refreshRevoked == nil {
		f.refreshRevoked = make(map[[32]byte]bool)
	}
	f.refreshRevoked[revocation.TokenHash] = true
	return nil
}

func (f *fakeGrantStore) CreateRefreshToken(_ context.Context, tok storage.NewRefreshToken) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.refreshTokens = append(f.refreshTokens, tok)
	if f.refreshByHash == nil {
		f.refreshByHash = make(map[[32]byte]storage.NewRefreshToken)
	}
	f.refreshByHash[tok.TokenHash] = tok
	return nil
}

// RedeemRefreshToken is not single-use — see storage.GrantStore's doc
// comment (FAPI2-SP-FINAL 5.3.2.1-9): a refresh token stays valid for
// repeated use until it expires.
func (f *fakeGrantStore) RedeemRefreshToken(_ context.Context, redemption storage.RefreshTokenRedemption) (storage.RedeemedRefreshToken, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.refreshRevoked[redemption.TokenHash] {
		return storage.RedeemedRefreshToken{}, fmt.Errorf("refresh token has been revoked")
	}
	tok, ok := f.refreshByHash[redemption.TokenHash]
	if !ok {
		return storage.RedeemedRefreshToken{}, fmt.Errorf("no such refresh token")
	}
	return storage.RedeemedRefreshToken{
		ClientID:  tok.ClientID,
		Grant:     tok.Grant,
		ExpiresAt: tok.ExpiresAt,
	}, nil
}

// Capabilities is a test-only assertion — see fakeClientRepository.Capabilities.
func (f *fakeGrantStore) Capabilities() storage.Capabilities {
	return storage.Capabilities{Durable: true, AtomicConsume: true, SerializableRedemption: true, CrossInstanceConsistent: true, EncryptedAtRest: true}
}

// fakeKeyManager signs with a fixed ECDSA P-256 key using the same
// fixed-width R||S encoding internal/jose produces, so a signature it
// returns verifies correctly against internal/jarm.Verify in tests.
type fakeKeyManager struct {
	key   *ecdsa.PrivateKey
	keyID string
	// federationKey, when set, is the keys.FederationEntitySigning key,
	// under the kid "fed-" + keyID: New refuses a federation entity key
	// that is also a protocol key.
	federationKey *ecdsa.PrivateKey
	// furtherFederationKeys, when set, serves the
	// keys.FederationEntitySigning key of each algorithm it is keyed by,
	// in place of key and federationKey: another federation algorithm's
	// key, as Config.Federation.AdditionalPublishedAlgorithms publishes.
	furtherFederationKeys map[fapi.SignatureAlgorithm]keys.KeyManager
}

// furtherFederationKey is the manager f holds for the federation
// signing key of algorithm, when purpose is that one.
func (f *fakeKeyManager) furtherFederationKey(purpose keys.SigningPurpose, algorithm fapi.SignatureAlgorithm) (keys.KeyManager, bool) {
	if purpose != keys.FederationEntitySigning {
		return nil, false
	}
	manager, ok := f.furtherFederationKeys[algorithm]
	return manager, ok
}

// keyFor is the key f holds for purpose.
func (f *fakeKeyManager) keyFor(purpose keys.SigningPurpose) (*ecdsa.PrivateKey, string) {
	if purpose == keys.FederationEntitySigning && f.federationKey != nil {
		return f.federationKey, "fed-" + f.keyID
	}
	return f.key, f.keyID
}

func (f *fakeKeyManager) Sign(ctx context.Context, req keys.SigningRequest) (keys.Signature, error) {
	if further, ok := f.furtherFederationKey(req.Purpose, req.Algorithm); ok {
		return further.Sign(ctx, req)
	}
	key, keyID := f.keyFor(req.Purpose)
	// keys.Signature.Value must match crypto.Signer's contract for the
	// key type — ASN.1 DER for ECDSA, exactly what *ecdsa.PrivateKey.Sign
	// would produce — not the fixed-width R||S JWS uses on the wire.
	der, err := ecdsa.SignASN1(rand.Reader, key, req.Digest)
	if err != nil {
		return keys.Signature{}, err
	}
	return keys.Signature{KeyID: keyID, Value: der}, nil
}

// KeyCustody is a test-only assertion — see fakeClientRepository.Capabilities.
func (f *fakeKeyManager) KeyCustody() keys.KeyCustody {
	return keys.KeyCustody{Durable: true, CrossInstanceConsistent: true}
}

func (f *fakeKeyManager) PublicKey(ctx context.Context, purpose keys.SigningPurpose, algorithm fapi.SignatureAlgorithm) (keys.PublicKeyInfo, error) {
	if further, ok := f.furtherFederationKey(purpose, algorithm); ok {
		return further.PublicKey(ctx, purpose, algorithm)
	}
	key, keyID := f.keyFor(purpose)
	return keys.PublicKeyInfo{KeyID: keyID, PublicKey: &key.PublicKey}, nil
}

type fakeAuditSink struct {
	mu     sync.Mutex
	events []server.AuditEvent
}

func (f *fakeAuditSink) Record(_ context.Context, event server.AuditEvent) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.events = append(f.events, event)
	return nil
}

func (f *fakeAuditSink) all() []server.AuditEvent {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := make([]server.AuditEvent, len(f.events))
	copy(out, f.events)
	return out
}

// fakeRevocationSink is a server.RevocationSink test double that
// records every jti it's asked to revoke, so a test can assert
// ExchangeAuthorizationCode's reuse-detection path called it with the
// right value.
type fakeRevocationSink struct {
	mu      sync.Mutex
	revoked []string
	until   map[string]time.Time

	// fail, if set, is what Revoke returns.
	fail error
}

func (f *fakeRevocationSink) Revoke(_ context.Context, jti string, expiresAt time.Time) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.fail != nil {
		return f.fail
	}
	f.revoked = append(f.revoked, jti)
	if f.until == nil {
		f.until = map[string]time.Time{}
	}
	f.until[jti] = expiresAt
	return nil
}

// IsRevoked lets the server check what it revoked, as a real
// revocation store (memstore.RevocationStore) does.
func (f *fakeRevocationSink) IsRevoked(_ context.Context, key string) (bool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Contains(f.revoked, key), nil
}

func (f *fakeRevocationSink) Capabilities() storage.Capabilities {
	return storage.Capabilities{Durable: true}
}

func (f *fakeRevocationSink) all() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := make([]string, len(f.revoked))
	copy(out, f.revoked)
	return out
}

type fixedClock struct{ now time.Time }

func (c fixedClock) Now() time.Time { return c.now }

// ReadsSystemTime declares server.ClockAssurance, so the tests running
// under AssuranceProduction with a fixedClock pinned at time.Now get
// past New's clock check; production_gate_test.go's clock tests use
// clocks that don't declare it.
func (fixedClock) ReadsSystemTime() bool { return true }

// --- test harness ------------------------------------------------------

const testClientID = fapi.ClientID("client-123")
const testIssuer = "https://as.example"

// testIssuerURL is testIssuer parsed, for resource.OpaqueAccessTokens.
var testIssuerURL = func() fapi.URL {
	u, err := fapi.ParseIssuerURL(testIssuer)
	if err != nil {
		panic(err)
	}
	return u
}()

const testRedirectURI = "https://rp.example/callback"
const testTokenEndpoint = "https://as.example/token"
const testAuthorizationEndpoint = "https://as.example/authorize"
const testPAREndpoint = "https://as.example/par"
const testJWKSEndpoint = "https://as.example/jwks"

// testRegisteredClient returns a storage.RegisteredClient matching the
// client every newHarness variant registers (ID testClientID, redirect
// URI testRedirectURI) — for tests that need to pass a
// storage.RegisteredClient directly (e.g. buildAuthorizationErrorRedirect)
// rather than going through a
// ClientRepository lookup.
func testRegisteredClient(t *testing.T) storage.RegisteredClient {
	t.Helper()
	client, err := storage.NewRegisteredClient(storage.RegisteredClientConfig{
		ID:                       testClientID,
		RedirectURIs:             []fapi.RegisteredRedirectURI{testRedirectURI},
		ClientAssertionAlgorithm: fapi.ES256,
		AllowedScopes:            []string{"openid", "accounts", "offline_access"},
	})
	if err != nil {
		t.Fatalf("NewRegisteredClient: %v", err)
	}
	return client
}

func testEndpoints(t *testing.T) server.Endpoints {
	t.Helper()
	authorization, err := fapi.ParseEndpointURL(testAuthorizationEndpoint)
	if err != nil {
		t.Fatalf("ParseEndpointURL: %v", err)
	}
	token, err := fapi.ParseEndpointURL(testTokenEndpoint)
	if err != nil {
		t.Fatalf("ParseEndpointURL: %v", err)
	}
	par, err := fapi.ParseEndpointURL(testPAREndpoint)
	if err != nil {
		t.Fatalf("ParseEndpointURL: %v", err)
	}
	jwks, err := fapi.ParseEndpointURL(testJWKSEndpoint)
	if err != nil {
		t.Fatalf("ParseEndpointURL: %v", err)
	}
	return server.Endpoints{
		Authorization:              authorization,
		Token:                      token,
		PushedAuthorizationRequest: par,
		JWKS:                       jwks,
	}
}

func generateKey(t *testing.T) *ecdsa.PrivateKey {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	return key
}

type harness struct {
	server       *server.Server
	clients      *fakeClientRepository
	key          *ecdsa.PrivateKey
	serverKey    *ecdsa.PrivateKey
	transactions *fakeTransactionStore
	grants       *fakeGrantStore
	audit        *fakeAuditSink
	revocation   *fakeRevocationSink
	now          time.Time

	// cfg and deps built server, when the constructor keeps them: a test
	// builds a second server over the same stores with a changed config.
	cfg  server.Config
	deps server.Dependencies
}

func newHarness(t *testing.T, profile server.Profile, allowRequestObjects bool) harness {
	t.Helper()
	return newHarnessWithRedirectURI(t, profile, allowRequestObjects, testRedirectURI, server.AssuranceDevelopment)
}

// newHarnessWithRedirectURI is newHarness with testClientID registered
// for redirectURI instead of testRedirectURI, under assurance — for
// exercising which redirect URIs each assurance level accepts.
func newHarnessWithRedirectURI(t *testing.T, profile server.Profile, allowRequestObjects bool, redirectURI string, assurance server.AssuranceLevel) harness {
	t.Helper()
	return newHarnessWithApplicationType(t, profile, allowRequestObjects, redirectURI, assurance, storage.ApplicationTypeWeb)
}

// newHarnessWithApplicationType is newHarnessWithRedirectURI for a
// client of the given application type.
func newHarnessWithApplicationType(t *testing.T, profile server.Profile, allowRequestObjects bool, redirectURI string, assurance server.AssuranceLevel, appType storage.ApplicationType) harness {
	t.Helper()
	now := time.Now()
	key := generateKey(t)
	serverKey := generateKey(t)

	reqObjAlg := fapi.ES256
	if !allowRequestObjects {
		reqObjAlg = 0
	}
	client, err := storage.NewRegisteredClient(storage.RegisteredClientConfig{
		ID:                       testClientID,
		RedirectURIs:             []fapi.RegisteredRedirectURI{fapi.RegisteredRedirectURI(redirectURI)},
		ClientAssertionAlgorithm: fapi.ES256,
		RequestObjectAlgorithm:   reqObjAlg,
		AllowedScopes:            []string{"openid", "accounts", "offline_access"},
		ApplicationType:          appType,
	})
	if err != nil {
		t.Fatalf("NewRegisteredClient: %v", err)
	}

	issuer, err := fapi.ParseIssuerURL(testIssuer)
	if err != nil {
		t.Fatalf("ParseIssuerURL: %v", err)
	}

	transactions := &fakeTransactionStore{}
	grants := &fakeGrantStore{}
	audit := &fakeAuditSink{}
	revocation := &fakeRevocationSink{}

	cfg := server.Config{
		Subjects:  server.PublicSubjects(),
		Issuer:    issuer,
		Endpoints: testEndpoints(t),
		Profile:   profile,
		Algorithms: server.AlgorithmPolicy{
			ClientAssertion: server.AlgorithmSet{fapi.ES256},
			RequestObject:   server.AlgorithmSet{fapi.ES256},
			JARM:            server.AlgorithmSet{fapi.ES256},
			IDToken:         server.AlgorithmSet{fapi.ES256},
		},
		Limits: server.Limits{
			PushedRequestLifetime:      90 * time.Second,
			MaxClientAssertionLifetime: time.Minute,
			MaxRequestObjectLifetime:   time.Minute,
			InteractionLifetime:        5 * time.Minute,
			AuthorizationCodeLifetime:  time.Minute,
			JARMResponseLifetime:       time.Minute,
			AccessTokenLifetime:        5 * time.Minute,
			IDTokenLifetime:            5 * time.Minute,
			MaxIDTokenClaimsBytes:      4096,
			MaxAccessTokenClaimsBytes:  6144,
			RefreshTokenLifetime:       5 * time.Minute,
			MaxDPoPProofAge:            time.Minute,
			MaxClockSkew:               5 * time.Second,
		},
		Assurance:  assurance,
		Deployment: server.DeploymentSingleInstance,
	}
	if assurance == server.AssuranceProduction {
		asProduction(&cfg)
	}
	serverKeyManager := &fakeKeyManager{key: serverKey, keyID: "as-key-1"}
	clients := &fakeClientRepository{clients: map[fapi.ClientID]storage.RegisteredClient{testClientID: client}}
	deps := server.Dependencies{
		Clients:      clients,
		Transactions: transactions,
		Grants:       grants,
		Replay:       &fakeReplayStore{},
		ClientKeys: &fakeClientKeySource{keysByClient: map[fapi.ClientID][]keys.VerificationKey{
			testClientID: {{Algorithm: fapi.ES256, PublicKey: &key.PublicKey}},
		}},
		Keys:                   serverKeyManager,
		AccessTokens:           server.JWTAccessTokens{Keys: serverKeyManager, Algorithm: fapi.ES256},
		Revocation:             revocation,
		ClientCertificateTrust: server.NoClientCertificateChainTrust{},
		Audit:                  audit,
		Clock:                  fixedClock{now: now},
		Random:                 rand.Reader,
	}
	if assurance == server.AssuranceProduction {
		deps.ClientCertificateTrust = server.ClientCertificateChainVerifiedUpstream{}
		deps.Nonces = server.NoDPoPNonces{}
	}

	srv, err := server.New(cfg, deps)
	if err != nil {
		t.Fatalf("server.New: %v", err)
	}
	return harness{server: srv, clients: clients, key: key, serverKey: serverKey, transactions: transactions, grants: grants, audit: audit, revocation: revocation, now: now, cfg: cfg, deps: deps}
}

// newHarnessOAuthOnly mirrors newHarness (baseline profile, request
// objects allowed) with Config.OAuthOnly set — Algorithms.IDToken and
// Limits.IDTokenLifetime deliberately left zero, since OAuthOnly is
// exactly what makes that valid (TestNewAcceptsOAuthOnlyConfigWithoutIDTokenRequirements
// covers that construction path on its own). testClientID keeps
// "openid" in its own AllowedScopes, same as every other newHarness
// variant — deliberately, so a PAR test using this harness proves
// OAuthOnly overrides what the client would otherwise be allowed to
// request, not merely that an unregistered scope is rejected the
// ordinary way.
func newHarnessOAuthOnly(t *testing.T) harness {
	t.Helper()
	now := time.Now()
	key := generateKey(t)
	serverKey := generateKey(t)

	client, err := storage.NewRegisteredClient(storage.RegisteredClientConfig{
		ID:                       testClientID,
		RedirectURIs:             []fapi.RegisteredRedirectURI{testRedirectURI},
		ClientAssertionAlgorithm: fapi.ES256,
		RequestObjectAlgorithm:   fapi.ES256,
		AllowedScopes:            []string{"openid", "accounts", "offline_access"},
	})
	if err != nil {
		t.Fatalf("NewRegisteredClient: %v", err)
	}

	issuer, err := fapi.ParseIssuerURL(testIssuer)
	if err != nil {
		t.Fatalf("ParseIssuerURL: %v", err)
	}

	transactions := &fakeTransactionStore{}
	grants := &fakeGrantStore{}
	audit := &fakeAuditSink{}
	revocation := &fakeRevocationSink{}

	cfg := server.Config{
		Subjects:  server.PublicSubjects(),
		Issuer:    issuer,
		Endpoints: testEndpoints(t),
		Profile:   server.ProfileFAPISecurity,
		Algorithms: server.AlgorithmPolicy{
			ClientAssertion: server.AlgorithmSet{fapi.ES256},
			RequestObject:   server.AlgorithmSet{fapi.ES256},
		},
		Limits: server.Limits{
			PushedRequestLifetime:      90 * time.Second,
			MaxClientAssertionLifetime: time.Minute,
			MaxRequestObjectLifetime:   time.Minute,
			InteractionLifetime:        5 * time.Minute,
			AuthorizationCodeLifetime:  time.Minute,
			AccessTokenLifetime:        5 * time.Minute,
			MaxAccessTokenClaimsBytes:  6144,
			RefreshTokenLifetime:       5 * time.Minute,
			MaxDPoPProofAge:            time.Minute,
			MaxClockSkew:               5 * time.Second,
		},
		Assurance: server.AssuranceDevelopment,
		OAuthOnly: true,
	}
	serverKeyManager := &fakeKeyManager{key: serverKey, keyID: "as-key-1"}
	deps := server.Dependencies{
		Clients:      &fakeClientRepository{clients: map[fapi.ClientID]storage.RegisteredClient{testClientID: client}},
		Transactions: transactions,
		Grants:       grants,
		Replay:       &fakeReplayStore{},
		ClientKeys: &fakeClientKeySource{keysByClient: map[fapi.ClientID][]keys.VerificationKey{
			testClientID: {{Algorithm: fapi.ES256, PublicKey: &key.PublicKey}},
		}},
		Keys:                   serverKeyManager,
		AccessTokens:           server.JWTAccessTokens{Keys: serverKeyManager, Algorithm: fapi.ES256},
		Revocation:             revocation,
		ClientCertificateTrust: server.NoClientCertificateChainTrust{},
		Audit:                  audit,
		Clock:                  fixedClock{now: now},
		Random:                 rand.Reader,
	}

	srv, err := server.New(cfg, deps)
	if err != nil {
		t.Fatalf("server.New: %v", err)
	}
	return harness{server: srv, key: key, serverKey: serverKey, transactions: transactions, grants: grants, audit: audit, revocation: revocation, now: now}
}

// newHarnessWithClientKeys mirrors newHarness but lets a test supply
// its own ClientKeySource — for exercising resolveClientKey's own
// candidate-matching logic (kid/algorithm skip-and-continue, upstream
// resolve failure) directly, none of which the default single-
// candidate-key harness ever needs to exercise.
func newHarnessWithClientKeys(t *testing.T, clientKeys keys.ClientKeySource) harness {
	t.Helper()
	now := time.Now()
	key := generateKey(t)
	serverKey := generateKey(t)

	client, err := storage.NewRegisteredClient(storage.RegisteredClientConfig{
		ID:                       testClientID,
		RedirectURIs:             []fapi.RegisteredRedirectURI{testRedirectURI},
		ClientAssertionAlgorithm: fapi.ES256,
		AllowedScopes:            []string{"openid", "accounts", "offline_access"},
	})
	if err != nil {
		t.Fatalf("NewRegisteredClient: %v", err)
	}

	issuer, err := fapi.ParseIssuerURL(testIssuer)
	if err != nil {
		t.Fatalf("ParseIssuerURL: %v", err)
	}

	cfg := server.Config{
		Subjects:  server.PublicSubjects(),
		Issuer:    issuer,
		Endpoints: testEndpoints(t),
		Profile:   server.ProfileFAPISecurity,
		Algorithms: server.AlgorithmPolicy{
			ClientAssertion: server.AlgorithmSet{fapi.ES256},
			RequestObject:   server.AlgorithmSet{fapi.ES256},
			JARM:            server.AlgorithmSet{fapi.ES256},
			IDToken:         server.AlgorithmSet{fapi.ES256},
		},
		Limits: server.Limits{
			PushedRequestLifetime:      90 * time.Second,
			MaxClientAssertionLifetime: time.Minute,
			MaxRequestObjectLifetime:   time.Minute,
			InteractionLifetime:        5 * time.Minute,
			AuthorizationCodeLifetime:  time.Minute,
			JARMResponseLifetime:       time.Minute,
			AccessTokenLifetime:        5 * time.Minute,
			IDTokenLifetime:            5 * time.Minute,
			MaxIDTokenClaimsBytes:      4096,
			MaxAccessTokenClaimsBytes:  6144,
			RefreshTokenLifetime:       5 * time.Minute,
			MaxDPoPProofAge:            time.Minute,
			MaxClockSkew:               5 * time.Second,
		},
		Assurance: server.AssuranceDevelopment,
	}
	serverKeyManager := &fakeKeyManager{key: serverKey, keyID: "as-key-1"}
	deps := server.Dependencies{
		Clients:                &fakeClientRepository{clients: map[fapi.ClientID]storage.RegisteredClient{testClientID: client}},
		Transactions:           &fakeTransactionStore{},
		Grants:                 &fakeGrantStore{},
		Replay:                 &fakeReplayStore{},
		ClientKeys:             clientKeys,
		Keys:                   serverKeyManager,
		AccessTokens:           server.JWTAccessTokens{Keys: serverKeyManager, Algorithm: fapi.ES256},
		Revocation:             &fakeRevocationSink{},
		ClientCertificateTrust: server.NoClientCertificateChainTrust{},
		Audit:                  &fakeAuditSink{},
		Clock:                  fixedClock{now: now},
		Random:                 rand.Reader,
	}

	srv, err := server.New(cfg, deps)
	if err != nil {
		t.Fatalf("server.New: %v", err)
	}
	return harness{server: srv, key: key, serverKey: serverKey, now: now}
}

// TestExchangeAuthorizationCodeRejectsTokenEndpointURLAsClientAssertionAudience
// covers FAPI 2.0 Security Profile Final §5.3.2.1: the authorization
// server "shall only accept its issuer identifier value ... as a string
// in the aud claim received in client authentication assertions" —
// including at the token endpoint, where RFC 7523 §3 alone would have
// permitted the token endpoint URL. Confirmed live via the OIDF suite's
// fapi2-security-profile-final-ensure-invalid-client-assertions-fail
// module. Only a CIBA-registered client keeps the URL audiences — see
// TestExchangeBackchannelAuthenticationAcceptsTokenEndpointURLAsClientAssertionAudience.
func TestExchangeAuthorizationCodeRejectsTokenEndpointURLAsClientAssertionAudience(t *testing.T) {
	h := newHarness(t, server.ProfileFAPISecurity, true)
	code := completeSuccessfulAuthorization(t, h, []string{"openid", "accounts"})
	assertion, err := clientassertion.CreateAssertion(clientassertion.AssertionRequest{
		Signer: h.key, Algorithm: fapi.ES256,
		ClientID: testClientID.String(), Audience: testTokenEndpoint,
		Now: h.now, Lifetime: 30 * time.Second,
	})
	if err != nil {
		t.Fatalf("CreateAssertion: %v", err)
	}
	dpopKey := generateKey(t)
	_, err = h.server.ExchangeAuthorizationCode(context.Background(), server.AuthorizationCodeExchangeRequest{
		HTTP:       server.FormRequest{Parameters: exchangeFormParams(assertion, code, testRedirectURI, testCodeVerifier)},
		DPoPProofs: []string{createDPoPProof(t, dpopKey, h.now)},
	})
	if code := serverErrorCode(t, err); code != server.ErrorInvalidClient {
		t.Fatalf("error code = %q, want %q", code, server.ErrorInvalidClient)
	}
}

// TestPushAuthorizationRequestRejectsTokenEndpointURLAsClientAssertionAudience
// and TestPushAuthorizationRequestRejectsPAREndpointURLAsClientAssertionAudience
// cover PAR's own, narrower audience acceptance — confirmed live against
// the OIDF conformance suite's own
// fapi2-security-profile-final-par-test-{token,par}-endpoint-url-as-audience-fails
// modules: PAR accepts only the issuer identifier for every client —
// not even its own endpoint URL, and not even for a CIBA-registered
// client (see acceptableClientAssertionAudiences's own doc comment).
func TestPushAuthorizationRequestRejectsTokenEndpointURLAsClientAssertionAudience(t *testing.T) {
	h := newHarness(t, server.ProfileFAPISecurity, true)
	assertion, err := clientassertion.CreateAssertion(clientassertion.AssertionRequest{
		Signer: h.key, Algorithm: fapi.ES256,
		ClientID: testClientID.String(), Audience: testTokenEndpoint,
		Now: h.now, Lifetime: 30 * time.Second,
	})
	if err != nil {
		t.Fatalf("CreateAssertion: %v", err)
	}
	_, err = h.server.PushAuthorizationRequest(context.Background(), server.PushAuthorizationRequest{
		HTTP: server.FormRequest{Parameters: plainFormParameters(t, assertion, nil)},
	})
	if err == nil {
		t.Fatalf("PushAuthorizationRequest = nil error, want error")
	}
	if code := serverErrorCode(t, err); code != server.ErrorInvalidClient {
		t.Fatalf("error code = %q, want %q", code, server.ErrorInvalidClient)
	}
	const wantDescription = "client assertion aud must be the authorization server's issuer identifier"
	if got := serverErrorDescription(t, err); got != wantDescription {
		t.Fatalf("error_description = %q, want %q", got, wantDescription)
	}
}

// TestPushAuthorizationRequestKeepsAssertionSignatureFailureGeneric: only
// an aud mismatch gets its own error_description; a bad signature keeps
// the generic one.
func TestPushAuthorizationRequestKeepsAssertionSignatureFailureGeneric(t *testing.T) {
	h := newHarness(t, server.ProfileFAPISecurity, true)
	assertion, err := clientassertion.CreateAssertion(clientassertion.AssertionRequest{
		Signer: generateKey(t), Algorithm: fapi.ES256,
		ClientID: testClientID.String(), Audience: testIssuer,
		Now: h.now, Lifetime: 30 * time.Second,
	})
	if err != nil {
		t.Fatalf("CreateAssertion: %v", err)
	}
	_, err = h.server.PushAuthorizationRequest(context.Background(), server.PushAuthorizationRequest{
		HTTP: server.FormRequest{Parameters: plainFormParameters(t, assertion, nil)},
	})
	if code := serverErrorCode(t, err); code != server.ErrorInvalidClient {
		t.Fatalf("error code = %q, want %q", code, server.ErrorInvalidClient)
	}
	const wantDescription = "client assertion verification failed"
	if got := serverErrorDescription(t, err); got != wantDescription {
		t.Fatalf("error_description = %q, want %q", got, wantDescription)
	}
}

func TestPushAuthorizationRequestRejectsPAREndpointURLAsClientAssertionAudience(t *testing.T) {
	h := newHarness(t, server.ProfileFAPISecurity, true)
	assertion, err := clientassertion.CreateAssertion(clientassertion.AssertionRequest{
		Signer: h.key, Algorithm: fapi.ES256,
		ClientID: testClientID.String(), Audience: testPAREndpoint,
		Now: h.now, Lifetime: 30 * time.Second,
	})
	if err != nil {
		t.Fatalf("CreateAssertion: %v", err)
	}
	_, err = h.server.PushAuthorizationRequest(context.Background(), server.PushAuthorizationRequest{
		HTTP: server.FormRequest{Parameters: plainFormParameters(t, assertion, nil)},
	})
	if err == nil {
		t.Fatalf("PushAuthorizationRequest = nil error, want error")
	}
	if code := serverErrorCode(t, err); code != server.ErrorInvalidClient {
		t.Fatalf("error code = %q, want %q", code, server.ErrorInvalidClient)
	}
}

// TestPushAuthorizationRequestClientAssertionSelectsMatchingKeyAmongCandidates
// proves resolveClientKey's candidate loop actually picks the right
// key by kid — not just that a lone key gets used, which is all
// newHarness's single-candidate setup can ever exercise. A decoy
// candidate (right algorithm, wrong kid) must be skipped in favor of
// the real one; if the loop instead picked the decoy, verifying a
// signature made by the real key against the decoy's public key would
// fail and this request would be rejected.
func TestPushAuthorizationRequestClientAssertionSelectsMatchingKeyAmongCandidates(t *testing.T) {
	decoyKey := generateKey(t)
	realKey := generateKey(t)
	h := newHarnessWithClientKeys(t, &fakeClientKeySource{keysByClient: map[fapi.ClientID][]keys.VerificationKey{
		testClientID: {
			{KeyID: "decoy-kid", Algorithm: fapi.ES256, PublicKey: &decoyKey.PublicKey},
			{KeyID: "real-kid", Algorithm: fapi.ES256, PublicKey: &realKey.PublicKey},
		},
	}})

	assertion, err := clientassertion.CreateAssertion(clientassertion.AssertionRequest{
		Signer: realKey, Algorithm: fapi.ES256, KeyID: "real-kid",
		ClientID: testClientID.String(), Audience: testIssuer,
		Now: h.now, Lifetime: 30 * time.Second,
	})
	if err != nil {
		t.Fatalf("CreateAssertion: %v", err)
	}

	if _, err := h.server.PushAuthorizationRequest(context.Background(), server.PushAuthorizationRequest{
		HTTP: server.FormRequest{Parameters: plainFormParameters(t, assertion, nil)},
	}); err != nil {
		t.Fatalf("PushAuthorizationRequest: %v", err)
	}
}

// TestPushAuthorizationRequestRejectsClientKeyResolutionFailures covers
// resolveClientKey's remaining paths — every one of them collapses to
// the same ErrorInvalidClient/401 "no matching client key" from
// PushAuthorizationRequest's own perspective (see par.go), so this
// only proves each scenario is correctly rejected, not which internal
// branch fired.
func TestPushAuthorizationRequestRejectsClientKeyResolutionFailures(t *testing.T) {
	registeredKey := generateKey(t)
	cases := map[string]*fakeClientKeySource{
		"no candidate keys at all": {},
		"candidate kid does not match the assertion's kid": {
			keysByClient: map[fapi.ClientID][]keys.VerificationKey{
				testClientID: {{KeyID: "other-kid", Algorithm: fapi.ES256, PublicKey: &registeredKey.PublicKey}},
			},
		},
		"candidate algorithm does not match the client's registered algorithm": {
			keysByClient: map[fapi.ClientID][]keys.VerificationKey{
				testClientID: {{KeyID: "assertion-kid", Algorithm: fapi.PS256, PublicKey: &registeredKey.PublicKey}},
			},
		},
		"ClientKeySource itself errors": {err: fmt.Errorf("boom")},
	}
	for name, clientKeys := range cases {
		t.Run(name, func(t *testing.T) {
			h := newHarnessWithClientKeys(t, clientKeys)
			assertion, err := clientassertion.CreateAssertion(clientassertion.AssertionRequest{
				Signer: registeredKey, Algorithm: fapi.ES256, KeyID: "assertion-kid",
				ClientID: testClientID.String(), Audience: testIssuer,
				Now: h.now, Lifetime: 30 * time.Second,
			})
			if err != nil {
				t.Fatalf("CreateAssertion: %v", err)
			}
			_, err = h.server.PushAuthorizationRequest(context.Background(), server.PushAuthorizationRequest{
				HTTP: server.FormRequest{Parameters: plainFormParameters(t, assertion, nil)},
			})
			if err == nil {
				t.Fatalf("PushAuthorizationRequest = nil error, want error")
			}
			if code := serverErrorCode(t, err); code != server.ErrorInvalidClient {
				t.Fatalf("error code = %q, want %q", code, server.ErrorInvalidClient)
			}
		})
	}
}

func (h harness) clientAssertion(t *testing.T) string {
	t.Helper()
	assertion, err := clientassertion.CreateAssertion(clientassertion.AssertionRequest{
		Signer: h.key, Algorithm: fapi.ES256,
		ClientID: testClientID.String(), Audience: testIssuer,
		Now: h.now, Lifetime: 30 * time.Second,
	})
	if err != nil {
		t.Fatalf("CreateAssertion: %v", err)
	}
	return assertion
}

func jsonRaw(t *testing.T, v any) json.RawMessage {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	return b
}

func standardAuthParams(t *testing.T) map[string]json.RawMessage {
	t.Helper()
	return map[string]json.RawMessage{
		"response_type":         jsonRaw(t, "code"),
		"redirect_uri":          jsonRaw(t, testRedirectURI),
		"scope":                 jsonRaw(t, "openid accounts"),
		"code_challenge":        jsonRaw(t, "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"),
		"code_challenge_method": jsonRaw(t, "S256"),
		"state":                 jsonRaw(t, "opaque-state"),
	}
}

// withClientID is params with testClientID's client_id added when it
// names none, as every client's request object does (RFC 9101 §5); a
// test of one without it signs its own.
func withClientID(t *testing.T, params map[string]json.RawMessage) map[string]json.RawMessage {
	t.Helper()
	if _, ok := params["client_id"]; ok {
		return params
	}
	out := maps.Clone(params)
	if out == nil {
		out = map[string]json.RawMessage{}
	}
	out["client_id"] = jsonRaw(t, testClientID.String())
	return out
}

func (h harness) requestObject(t *testing.T, params map[string]json.RawMessage) string {
	t.Helper()
	obj, err := requestobject.Create(requestobject.CreateParams{
		Signer: h.key, Algorithm: fapi.ES256,
		ClientID: testClientID.String(), Audience: testIssuer,
		Now: h.now, Lifetime: 30 * time.Second, Parameters: withClientID(t, params),
	})
	if err != nil {
		t.Fatalf("requestobject.Create: %v", err)
	}
	return obj
}

// storedParameters decodes the parameters out of a stored PAR record's
// opaque Request, as server wrote it.
func storedParameters(t *testing.T, record storage.NewPARRecord) map[string]json.RawMessage {
	t.Helper()
	var decoded struct {
		Parameters map[string]json.RawMessage `json:"parameters"`
	}
	if err := json.Unmarshal(record.Request, &decoded); err != nil {
		t.Fatalf("decode stored request: %v", err)
	}
	return decoded.Parameters
}

// storedGrantSubject decodes the subject out of a stored opaque Grant,
// as server wrote it.
func storedGrantSubject(t *testing.T, grant json.RawMessage) string {
	t.Helper()
	var decoded struct {
		Subject string `json:"sub"`
	}
	if err := json.Unmarshal(grant, &decoded); err != nil {
		t.Fatalf("decode stored grant: %v", err)
	}
	return decoded.Subject
}

func formParam(name, value string) server.FormParameter {
	return server.FormParameter{Name: name, Value: value}
}

func plainFormParameters(t *testing.T, assertion string, extra map[string]string) []server.FormParameter {
	t.Helper()
	params := []server.FormParameter{
		formParam("client_assertion", assertion),
		formParam("client_assertion_type", clientassertion.AssertionType),
		formParam("response_type", "code"),
		formParam("redirect_uri", testRedirectURI),
		formParam("scope", "openid accounts"),
		formParam("code_challenge", "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"),
		formParam("code_challenge_method", "S256"),
		formParam("state", "opaque-state"),
	}
	for k, v := range extra {
		params = append(params, formParam(k, v))
	}
	return params
}

func serverErrorCode(t *testing.T, err error) server.ErrorCode {
	t.Helper()
	var srvErr *server.Error
	if !errors.As(err, &srvErr) {
		t.Fatalf("error %v is not a *server.Error", err)
	}
	return srvErr.Code()
}

func serverErrorDescription(t *testing.T, err error) string {
	t.Helper()
	var srvErr *server.Error
	if !errors.As(err, &srvErr) {
		t.Fatalf("error %v is not a *server.Error", err)
	}
	return srvErr.PublicDescription()
}

// --- tests -------------------------------------------------------------

func TestPushAuthorizationRequestJARSuccess(t *testing.T) {
	h := newHarness(t, server.ProfileFAPISecurityWithMessageSigning, true)
	requestObj := h.requestObject(t, standardAuthParams(t))

	result, err := h.server.PushAuthorizationRequest(context.Background(), server.PushAuthorizationRequest{
		HTTP: server.FormRequest{Parameters: []server.FormParameter{
			formParam("client_assertion", h.clientAssertion(t)),
			formParam("client_assertion_type", clientassertion.AssertionType),
			formParam("request", requestObj),
		}},
	})
	if err != nil {
		t.Fatalf("PushAuthorizationRequest: %v", err)
	}
	if !strings.HasPrefix(result.RequestURI.String(), "urn:ietf:params:oauth:request_uri:") {
		t.Fatalf("RequestURI = %q, want urn:ietf:params:oauth:request_uri: prefix", result.RequestURI.String())
	}
	if result.ExpiresIn != 90*time.Second {
		t.Fatalf("ExpiresIn = %v, want 90s", result.ExpiresIn)
	}

	records := h.transactions.records
	if len(records) != 1 {
		t.Fatalf("len(records) = %d, want 1", len(records))
	}
	if records[0].ClientID != testClientID {
		t.Fatalf("records[0].ClientID = %q, want %q", records[0].ClientID, testClientID)
	}
	var scope string
	if err := json.Unmarshal(storedParameters(t, records[0])["scope"], &scope); err != nil || scope != "openid accounts" {
		t.Fatalf("storedParameters(t, records[0])[scope] = %q, want %q", scope, "openid accounts")
	}

	events := h.audit.all()
	if len(events) != 1 || events[0].Outcome != server.AuditOutcomeSuccess {
		t.Fatalf("audit events = %+v, want one success event", events)
	}
}

// TestPushAuthorizationRequestRejectsRequestObjectAlgorithmNotEnabledServerWide
// guards Algorithms.RequestObject: a client registered for ES256 request
// objects is refused when the operator has enabled only PS256, even
// though its key and signature would otherwise verify.
func TestPushAuthorizationRequestRejectsRequestObjectAlgorithmNotEnabledServerWide(t *testing.T) {
	h := newHarness(t, server.ProfileFAPISecurityWithMessageSigning, true)
	cfg := h.cfg
	cfg.Algorithms.RequestObject = server.AlgorithmSet{fapi.PS256}
	srv, err := server.New(cfg, h.deps)
	if err != nil {
		t.Fatalf("server.New: %v", err)
	}

	_, err = srv.PushAuthorizationRequest(context.Background(), server.PushAuthorizationRequest{
		HTTP: server.FormRequest{Parameters: []server.FormParameter{
			formParam("client_assertion", h.clientAssertion(t)),
			formParam("client_assertion_type", clientassertion.AssertionType),
			formParam("request", h.requestObject(t, standardAuthParams(t))),
		}},
	})
	if code := serverErrorCode(t, err); code != server.ErrorInvalidRequestObject {
		t.Fatalf("error code = %q, want %q", code, server.ErrorInvalidRequestObject)
	}
	if len(h.transactions.records) != 0 {
		t.Fatalf("stored %d PAR records, want 0", len(h.transactions.records))
	}
}

// RFC 9101 §5 (PAR-2.1): "request" and "request_uri" are mutually
// exclusive ways of conveying the same authorization request. PAR
// generates its own request_uri as this call's *result* — a client
// sending one as an *input* parameter here, alongside a valid signed
// "request", is never meaningful and must be rejected.
func TestPushAuthorizationRequestRejectsRequestUriAlongsideRequest(t *testing.T) {
	h := newHarness(t, server.ProfileFAPISecurityWithMessageSigning, true)
	requestObj := h.requestObject(t, standardAuthParams(t))

	_, err := h.server.PushAuthorizationRequest(context.Background(), server.PushAuthorizationRequest{
		HTTP: server.FormRequest{Parameters: []server.FormParameter{
			formParam("client_assertion", h.clientAssertion(t)),
			formParam("client_assertion_type", clientassertion.AssertionType),
			formParam("request", requestObj),
			formParam("request_uri", "urn:ietf:params:oauth:request_uri:bogus"),
		}},
	})
	if err == nil {
		t.Fatalf("PushAuthorizationRequest(request + request_uri) = nil error, want error")
	}
	if code := serverErrorCode(t, err); code != server.ErrorInvalidRequest {
		t.Fatalf("error code = %q, want %q", code, server.ErrorInvalidRequest)
	}
}

// A stray "request_uri" claim embedded inside the signed request object
// itself (as opposed to a sibling form parameter — see
// TestPushAuthorizationRequestRejectsRequestUriAlongsideRequest) is an
// unregistered parameter from inside the request object, so it must be
// reported as ErrorInvalidRequestObject (JAR-6.2), not the generic
// ErrorInvalidRequest a plain-form violation gets.
// TestPushAuthorizationRequestRefusesRequestObjectMembers: RFC 9101 §4
// forbids "request" inside a request object, as it does "request_uri",
// and a request object must name its client_id (RFC 9101 §5); each is
// refused with invalid_request_object rather than the nested object
// being dropped as an unrecognized parameter, or the client being
// taken from iss alone.
func TestPushAuthorizationRequestRefusesRequestObjectMembers(t *testing.T) {
	for name, tc := range map[string]struct {
		mutate func(params map[string]json.RawMessage, h harness)
		want   string
	}{
		"nested request": {func(params map[string]json.RawMessage, h harness) {
			params["request"] = jsonRaw(t, h.requestObject(t, standardAuthParams(t)))
		}, "must not contain request"},
		"no client_id": {func(params map[string]json.RawMessage, _ harness) {
			delete(params, "client_id")
		}, "must contain client_id"},
	} {
		t.Run(name, func(t *testing.T) {
			h := newHarness(t, server.ProfileFAPISecurityWithMessageSigning, true)
			params := standardAuthParams(t)
			tc.mutate(params, h)
			// Signed directly: the harness adds a missing client_id.
			obj, err := requestobject.Create(requestobject.CreateParams{
				Signer: h.key, Algorithm: fapi.ES256,
				ClientID: testClientID.String(), Audience: testIssuer,
				Now: h.now, Lifetime: 30 * time.Second, Parameters: params,
			})
			if err != nil {
				t.Fatalf("requestobject.Create: %v", err)
			}
			_, err = h.server.PushAuthorizationRequest(context.Background(), server.PushAuthorizationRequest{
				HTTP: server.FormRequest{Parameters: []server.FormParameter{
					formParam("client_assertion", h.clientAssertion(t)),
					formParam("client_assertion_type", clientassertion.AssertionType),
					formParam("request", obj),
				}},
			})
			if code := serverErrorCode(t, err); code != server.ErrorInvalidRequestObject || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("PushAuthorizationRequest = %v, want invalid_request_object %q", err, tc.want)
			}
		})
	}
}

func TestPushAuthorizationRequestRejectsRequestUriInsideRequestObject(t *testing.T) {
	h := newHarness(t, server.ProfileFAPISecurityWithMessageSigning, true)
	params := standardAuthParams(t)
	params["request_uri"] = jsonRaw(t, "urn:ietf:params:oauth:request_uri:bogus")
	requestObj := h.requestObject(t, params)

	_, err := h.server.PushAuthorizationRequest(context.Background(), server.PushAuthorizationRequest{
		HTTP: server.FormRequest{Parameters: []server.FormParameter{
			formParam("client_assertion", h.clientAssertion(t)),
			formParam("client_assertion_type", clientassertion.AssertionType),
			formParam("request", requestObj),
		}},
	})
	if err == nil {
		t.Fatalf("PushAuthorizationRequest(request_uri inside request object) = nil error, want error")
	}
	if code := serverErrorCode(t, err); code != server.ErrorInvalidRequestObject {
		t.Fatalf("error code = %q, want %q", code, server.ErrorInvalidRequestObject)
	}
}

// A "request_uri" form parameter sent alone (no "request" object at
// all — the plain-parameters flow) must be rejected too, not just the
// alongside-"request" case TestPushAuthorizationRequestRejectsRequestUriAlongsideRequest
// covers: confirmed live against the OIDF conformance suite's own
// fapi2-security-profile-final-par-authorization-request-containing-request_uri-form-param
// module, which this previously failed — resolveAuthorizationParameters
// only ran the request_uri check inside the "request present" branch,
// so a request_uri with no sibling "request" fell straight through to
// plainParamsToJSON unrejected.
func TestPushAuthorizationRequestRejectsRequestUriAlone(t *testing.T) {
	h := newHarness(t, server.ProfileFAPISecurity, true)
	assertion := h.clientAssertion(t)

	_, err := h.server.PushAuthorizationRequest(context.Background(), server.PushAuthorizationRequest{
		HTTP: server.FormRequest{Parameters: plainFormParameters(t, assertion, map[string]string{
			"request_uri": "urn:ietf:params:oauth:request_uri:bogus",
		})},
	})
	if err == nil {
		t.Fatalf("PushAuthorizationRequest(request_uri alone) = nil error, want error")
	}
	if code := serverErrorCode(t, err); code != server.ErrorInvalidRequest {
		t.Fatalf("error code = %q, want %q", code, server.ErrorInvalidRequest)
	}
}

// Same ignore-and-strip behavior as the plain-form-parameter case (see
// TestPushAuthorizationRequestIgnoresAndStripsUnregisteredExtensionParameter),
// but for an unrecognized claim carried inside a signed request object
// (extension.SourceRequestObject) instead — checkExtensions shares the
// same Registry.Parse mechanism for both sources.
func TestPushAuthorizationRequestIgnoresAndStripsUnregisteredParameterInsideRequestObject(t *testing.T) {
	h := newHarness(t, server.ProfileFAPISecurityWithMessageSigning, true)
	params := standardAuthParams(t)
	params["x_unknown"] = jsonRaw(t, "value")
	requestObj := h.requestObject(t, params)

	_, err := h.server.PushAuthorizationRequest(context.Background(), server.PushAuthorizationRequest{
		HTTP: server.FormRequest{Parameters: []server.FormParameter{
			formParam("client_assertion", h.clientAssertion(t)),
			formParam("client_assertion_type", clientassertion.AssertionType),
			formParam("request", requestObj),
		}},
	})
	if err != nil {
		t.Fatalf("PushAuthorizationRequest: %v", err)
	}
	if len(h.transactions.records) != 1 {
		t.Fatalf("len(records) = %d, want 1", len(h.transactions.records))
	}
	if _, present := storedParameters(t, h.transactions.records[0])["x_unknown"]; present {
		t.Errorf("persisted PAR record still contains x_unknown, want it stripped")
	}
}

func TestPushAuthorizationRequestPlainSuccessUnderSecurityProfile(t *testing.T) {
	h := newHarness(t, server.ProfileFAPISecurity, true)

	result, err := h.server.PushAuthorizationRequest(context.Background(), server.PushAuthorizationRequest{
		HTTP: server.FormRequest{Parameters: plainFormParameters(t, h.clientAssertion(t), nil)},
	})
	if err != nil {
		t.Fatalf("PushAuthorizationRequest: %v", err)
	}
	if result.RequestURI.String() == "" {
		t.Fatalf("RequestURI is empty")
	}
	if len(h.transactions.records) != 1 {
		t.Fatalf("len(records) = %d, want 1", len(h.transactions.records))
	}
}

func TestPushAuthorizationRequestPlainRejectedUnderMessageSigningProfile(t *testing.T) {
	h := newHarness(t, server.ProfileFAPISecurityWithMessageSigning, true)

	_, err := h.server.PushAuthorizationRequest(context.Background(), server.PushAuthorizationRequest{
		HTTP: server.FormRequest{Parameters: plainFormParameters(t, h.clientAssertion(t), nil)},
	})
	if err == nil {
		t.Fatalf("PushAuthorizationRequest(plain, message-signing profile) = nil error, want error")
	}
	if code := serverErrorCode(t, err); code != server.ErrorInvalidRequest {
		t.Fatalf("error code = %q, want %q", code, server.ErrorInvalidRequest)
	}
}

func TestPushAuthorizationRequestMissingClientAssertion(t *testing.T) {
	h := newHarness(t, server.ProfileFAPISecurity, true)
	params := plainFormParameters(t, "unused", nil)
	// Remove client_assertion.
	filtered := params[:0]
	for _, p := range params {
		if p.Name != "client_assertion" {
			filtered = append(filtered, p)
		}
	}

	_, err := h.server.PushAuthorizationRequest(context.Background(), server.PushAuthorizationRequest{
		HTTP: server.FormRequest{Parameters: filtered},
	})
	if err == nil {
		t.Fatalf("PushAuthorizationRequest(no client_assertion) = nil error, want error")
	}
	if code := serverErrorCode(t, err); code != server.ErrorInvalidClient {
		t.Fatalf("error code = %q, want %q", code, server.ErrorInvalidClient)
	}
}

func TestPushAuthorizationRequestWrongAssertionType(t *testing.T) {
	h := newHarness(t, server.ProfileFAPISecurity, true)
	params := plainFormParameters(t, h.clientAssertion(t), nil)
	for i := range params {
		if params[i].Name == "client_assertion_type" {
			params[i].Value = "urn:ietf:params:oauth:client-assertion-type:saml2-bearer"
		}
	}

	_, err := h.server.PushAuthorizationRequest(context.Background(), server.PushAuthorizationRequest{
		HTTP: server.FormRequest{Parameters: params},
	})
	if code := serverErrorCode(t, err); code != server.ErrorInvalidClient {
		t.Fatalf("error code = %q, want %q", code, server.ErrorInvalidClient)
	}
}

func TestPushAuthorizationRequestUnknownClient(t *testing.T) {
	h := newHarness(t, server.ProfileFAPISecurity, true)
	otherKey := generateKey(t)
	assertion, err := clientassertion.CreateAssertion(clientassertion.AssertionRequest{
		Signer: otherKey, Algorithm: fapi.ES256,
		ClientID: "unknown-client", Audience: testIssuer, Now: h.now, Lifetime: 30 * time.Second,
	})
	if err != nil {
		t.Fatalf("CreateAssertion: %v", err)
	}

	_, err = h.server.PushAuthorizationRequest(context.Background(), server.PushAuthorizationRequest{
		HTTP: server.FormRequest{Parameters: plainFormParameters(t, assertion, nil)},
	})
	if code := serverErrorCode(t, err); code != server.ErrorInvalidClient {
		t.Fatalf("error code = %q, want %q", code, server.ErrorInvalidClient)
	}
}

func TestPushAuthorizationRequestInvalidRedirectURI(t *testing.T) {
	h := newHarness(t, server.ProfileFAPISecurity, true)
	params := plainFormParameters(t, h.clientAssertion(t), nil)
	for i := range params {
		if params[i].Name == "redirect_uri" {
			params[i].Value = "https://attacker.example/callback"
		}
	}

	_, err := h.server.PushAuthorizationRequest(context.Background(), server.PushAuthorizationRequest{
		HTTP: server.FormRequest{Parameters: params},
	})
	if code := serverErrorCode(t, err); code != server.ErrorInvalidRequest {
		t.Fatalf("error code = %q, want %q", code, server.ErrorInvalidRequest)
	}
}

func TestPushAuthorizationRequestResponseTypeMustBeCode(t *testing.T) {
	h := newHarness(t, server.ProfileFAPISecurity, true)
	params := plainFormParameters(t, h.clientAssertion(t), nil)
	for i := range params {
		if params[i].Name == "response_type" {
			params[i].Value = "code id_token"
		}
	}

	_, err := h.server.PushAuthorizationRequest(context.Background(), server.PushAuthorizationRequest{
		HTTP: server.FormRequest{Parameters: params},
	})
	if code := serverErrorCode(t, err); code != server.ErrorUnsupportedResponseType {
		t.Fatalf("error code = %q, want %q", code, server.ErrorUnsupportedResponseType)
	}
}

func TestPushAuthorizationRequestMissingPKCE(t *testing.T) {
	h := newHarness(t, server.ProfileFAPISecurity, true)
	params := plainFormParameters(t, h.clientAssertion(t), nil)
	filtered := params[:0]
	for _, p := range params {
		if p.Name != "code_challenge" {
			filtered = append(filtered, p)
		}
	}

	_, err := h.server.PushAuthorizationRequest(context.Background(), server.PushAuthorizationRequest{
		HTTP: server.FormRequest{Parameters: filtered},
	})
	if code := serverErrorCode(t, err); code != server.ErrorInvalidRequest {
		t.Fatalf("error code = %q, want %q", code, server.ErrorInvalidRequest)
	}
}

func TestPushAuthorizationRequestRejectsPlainCodeChallengeMethod(t *testing.T) {
	h := newHarness(t, server.ProfileFAPISecurity, true)
	params := plainFormParameters(t, h.clientAssertion(t), nil)
	for i := range params {
		if params[i].Name == "code_challenge_method" {
			params[i].Value = "plain"
		}
	}

	_, err := h.server.PushAuthorizationRequest(context.Background(), server.PushAuthorizationRequest{
		HTTP: server.FormRequest{Parameters: params},
	})
	if code := serverErrorCode(t, err); code != server.ErrorInvalidRequest {
		t.Fatalf("error code = %q, want %q", code, server.ErrorInvalidRequest)
	}
}

func TestPushAuthorizationRequestScopeNotAllowed(t *testing.T) {
	h := newHarness(t, server.ProfileFAPISecurity, true)
	params := plainFormParameters(t, h.clientAssertion(t), nil)
	for i := range params {
		if params[i].Name == "scope" {
			params[i].Value = "openid payments"
		}
	}

	_, err := h.server.PushAuthorizationRequest(context.Background(), server.PushAuthorizationRequest{
		HTTP: server.FormRequest{Parameters: params},
	})
	if code := serverErrorCode(t, err); code != server.ErrorInvalidScope {
		t.Fatalf("error code = %q, want %q", code, server.ErrorInvalidScope)
	}
}

// TestPushAuthorizationRequestOAuthOnlyRejectsOpenIDScope confirms
// Config.OAuthOnly refuses "openid" even though newHarnessOAuthOnly's
// own testClientID has it in AllowedScopes — the deployment-wide switch
// overrides what an individual client is otherwise registered for, not
// merely a client-level restriction.
func TestPushAuthorizationRequestOAuthOnlyRejectsOpenIDScope(t *testing.T) {
	h := newHarnessOAuthOnly(t)
	params := plainFormParameters(t, h.clientAssertion(t), nil)
	for i := range params {
		if params[i].Name == "scope" {
			params[i].Value = "openid accounts"
		}
	}

	_, err := h.server.PushAuthorizationRequest(context.Background(), server.PushAuthorizationRequest{
		HTTP: server.FormRequest{Parameters: params},
	})
	if code := serverErrorCode(t, err); code != server.ErrorInvalidScope {
		t.Fatalf("error code = %q, want %q", code, server.ErrorInvalidScope)
	}
}

func TestPushAuthorizationRequestRejectsDuplicateParameter(t *testing.T) {
	h := newHarness(t, server.ProfileFAPISecurity, true)
	params := plainFormParameters(t, h.clientAssertion(t), nil)
	params = append(params, formParam("state", "second-value"))

	_, err := h.server.PushAuthorizationRequest(context.Background(), server.PushAuthorizationRequest{
		HTTP: server.FormRequest{Parameters: params},
	})
	if code := serverErrorCode(t, err); code != server.ErrorInvalidRequest {
		t.Fatalf("error code = %q, want %q", code, server.ErrorInvalidRequest)
	}
}

// TestPushAuthorizationRequestRejectsRepeatedEmptyParameter covers RFC
// 6749 §3.1's "MUST NOT be included more than once" for a repetition
// with an empty value: "state=&state=x" is refused, not read as "x".
func TestPushAuthorizationRequestRejectsRepeatedEmptyParameter(t *testing.T) {
	h := newHarness(t, server.ProfileFAPISecurity, true)
	for _, extra := range [][]server.FormParameter{
		{formParam("nonce", ""), formParam("nonce", "n-1")},
		{formParam("nonce", "n-1"), formParam("nonce", "")},
		{formParam("nonce", ""), formParam("nonce", "")},
	} {
		params := append(plainFormParameters(t, h.clientAssertion(t), nil), extra...)
		_, err := h.server.PushAuthorizationRequest(context.Background(), server.PushAuthorizationRequest{
			HTTP: server.FormRequest{Parameters: params},
		})
		if code := serverErrorCode(t, err); code != server.ErrorInvalidRequest {
			t.Fatalf("%v: error code = %q, want %q", extra, code, server.ErrorInvalidRequest)
		}
	}
}

// TestPushAuthorizationRequestRejectsMultipleDPoPProofs mirrors
// TestExchangeAuthorizationCodeRejectsMultipleDPoPProofs (see its own
// doc comment) for PAR, where a DPoP proof is optional (RFC 9449 §10)
// but still rejected outright once more than one is presented.
func TestPushAuthorizationRequestRejectsMultipleDPoPProofs(t *testing.T) {
	h := newHarness(t, server.ProfileFAPISecurity, true)
	dpopKey := generateKey(t)

	_, err := h.server.PushAuthorizationRequest(context.Background(), server.PushAuthorizationRequest{
		HTTP:       server.FormRequest{Parameters: plainFormParameters(t, h.clientAssertion(t), nil)},
		DPoPProofs: []string{createDPoPProofForPAR(t, dpopKey, h.now), createDPoPProofForPAR(t, dpopKey, h.now)},
	})
	if code := serverErrorCode(t, err); code != server.ErrorInvalidDPoPProof {
		t.Fatalf("error code = %q, want %q", code, server.ErrorInvalidDPoPProof)
	}
}

func TestPushAuthorizationRequestDetectsClientAssertionReplay(t *testing.T) {
	h := newHarness(t, server.ProfileFAPISecurity, true)
	assertion := h.clientAssertion(t)

	if _, err := h.server.PushAuthorizationRequest(context.Background(), server.PushAuthorizationRequest{
		HTTP: server.FormRequest{Parameters: plainFormParameters(t, assertion, nil)},
	}); err != nil {
		t.Fatalf("first PushAuthorizationRequest: %v", err)
	}

	_, err := h.server.PushAuthorizationRequest(context.Background(), server.PushAuthorizationRequest{
		HTTP: server.FormRequest{Parameters: plainFormParameters(t, assertion, nil)},
	})
	if err == nil {
		t.Fatalf("second PushAuthorizationRequest (replayed assertion) = nil error, want error")
	}
	if code := serverErrorCode(t, err); code != server.ErrorInvalidClient {
		t.Fatalf("error code = %q, want %q", code, server.ErrorInvalidClient)
	}
}

func TestPushAuthorizationRequestDetectsRequestObjectReplay(t *testing.T) {
	h := newHarness(t, server.ProfileFAPISecurityWithMessageSigning, true)
	requestObj := h.requestObject(t, standardAuthParams(t))

	buildParams := func() []server.FormParameter {
		return []server.FormParameter{
			formParam("client_assertion", h.clientAssertion(t)),
			formParam("client_assertion_type", clientassertion.AssertionType),
			formParam("request", requestObj),
		}
	}

	if _, err := h.server.PushAuthorizationRequest(context.Background(), server.PushAuthorizationRequest{
		HTTP: server.FormRequest{Parameters: buildParams()},
	}); err != nil {
		t.Fatalf("first PushAuthorizationRequest: %v", err)
	}

	_, err := h.server.PushAuthorizationRequest(context.Background(), server.PushAuthorizationRequest{
		HTTP: server.FormRequest{Parameters: buildParams()},
	})
	if err == nil {
		t.Fatalf("second PushAuthorizationRequest (replayed request object) = nil error, want error")
	}
	if code := serverErrorCode(t, err); code != server.ErrorInvalidRequestObject {
		t.Fatalf("error code = %q, want %q", code, server.ErrorInvalidRequestObject)
	}
}

func TestPushAuthorizationRequestClientNotPermittedRequestObject(t *testing.T) {
	h := newHarness(t, server.ProfileFAPISecurity, false) // request objects not permitted for this client
	requestObj := h.requestObject(t, standardAuthParams(t))

	_, err := h.server.PushAuthorizationRequest(context.Background(), server.PushAuthorizationRequest{
		HTTP: server.FormRequest{Parameters: []server.FormParameter{
			formParam("client_assertion", h.clientAssertion(t)),
			formParam("client_assertion_type", clientassertion.AssertionType),
			formParam("request", requestObj),
		}},
	})
	if code := serverErrorCode(t, err); code != server.ErrorInvalidRequestObject {
		t.Fatalf("error code = %q, want %q", code, server.ErrorInvalidRequestObject)
	}
}

func TestPushAuthorizationRequestAuditsFailure(t *testing.T) {
	h := newHarness(t, server.ProfileFAPISecurity, true)
	filtered := []server.FormParameter{formParam("response_type", "code")} // no client_assertion at all

	_, err := h.server.PushAuthorizationRequest(context.Background(), server.PushAuthorizationRequest{
		HTTP: server.FormRequest{Parameters: filtered},
	})
	if err == nil {
		t.Fatalf("PushAuthorizationRequest = nil error, want error")
	}
	events := h.audit.all()
	if len(events) != 1 || events[0].Outcome != server.AuditOutcomeFailure {
		t.Fatalf("audit events = %+v, want one failure event", events)
	}
}

// --- extension wiring --------------------------------------------------

func newHarnessWithExtensions(t *testing.T, profile server.Profile, registry *extension.Registry) harness {
	t.Helper()
	now := time.Now()
	key := generateKey(t)
	serverKey := generateKey(t)

	client, err := storage.NewRegisteredClient(storage.RegisteredClientConfig{
		ID:                       testClientID,
		RedirectURIs:             []fapi.RegisteredRedirectURI{testRedirectURI},
		ClientAssertionAlgorithm: fapi.ES256,
		RequestObjectAlgorithm:   fapi.ES256,
		AllowedScopes:            []string{"openid", "accounts"},
	})
	if err != nil {
		t.Fatalf("NewRegisteredClient: %v", err)
	}
	issuer, err := fapi.ParseIssuerURL(testIssuer)
	if err != nil {
		t.Fatalf("ParseIssuerURL: %v", err)
	}

	cfg := server.Config{
		Subjects:  server.PublicSubjects(),
		Issuer:    issuer,
		Endpoints: testEndpoints(t),
		Profile:   profile,
		Algorithms: server.AlgorithmPolicy{
			ClientAssertion: server.AlgorithmSet{fapi.ES256},
			RequestObject:   server.AlgorithmSet{fapi.ES256},
			JARM:            server.AlgorithmSet{fapi.ES256},
			IDToken:         server.AlgorithmSet{fapi.ES256},
		},
		Limits: server.Limits{
			PushedRequestLifetime:      90 * time.Second,
			MaxClientAssertionLifetime: time.Minute,
			MaxRequestObjectLifetime:   time.Minute,
			InteractionLifetime:        5 * time.Minute,
			AuthorizationCodeLifetime:  time.Minute,
			JARMResponseLifetime:       time.Minute,
			AccessTokenLifetime:        5 * time.Minute,
			IDTokenLifetime:            5 * time.Minute,
			MaxIDTokenClaimsBytes:      4096,
			MaxAccessTokenClaimsBytes:  6144,
			RefreshTokenLifetime:       5 * time.Minute,
			MaxDPoPProofAge:            time.Minute,
			MaxClockSkew:               5 * time.Second,
		},
		Assurance:  server.AssuranceDevelopment,
		Extensions: registry,
	}
	transactions := &fakeTransactionStore{}
	serverKeyManager := &fakeKeyManager{key: serverKey, keyID: "as-key-1"}
	deps := server.Dependencies{
		Clients:      &fakeClientRepository{clients: map[fapi.ClientID]storage.RegisteredClient{testClientID: client}},
		Transactions: transactions,
		Grants:       &fakeGrantStore{},
		Replay:       &fakeReplayStore{},
		ClientKeys: &fakeClientKeySource{keysByClient: map[fapi.ClientID][]keys.VerificationKey{
			testClientID: {{Algorithm: fapi.ES256, PublicKey: &key.PublicKey}},
		}},
		Keys:                   serverKeyManager,
		AccessTokens:           server.JWTAccessTokens{Keys: serverKeyManager, Algorithm: fapi.ES256},
		Revocation:             server.NoRevocation{},
		ClientCertificateTrust: server.NoClientCertificateChainTrust{},
		Clock:                  fixedClock{now: now},
		Random:                 rand.Reader,
	}
	srv, err := server.New(cfg, deps)
	if err != nil {
		t.Fatalf("server.New: %v", err)
	}
	return harness{server: srv, key: key, serverKey: serverKey, transactions: transactions, now: now}
}

// coreAuthorizationParameters didn't list acr_values until this package
// started ignoring (rather than rejecting on) unrecognized parameters —
// client/begin_authorization.go has sent it on the PAR path since it
// gained BeginAuthorizationRequest.ACRValues, so this exact request
// shape was previously rejected outright by FAPIgo's own client talking
// to FAPIgo's own server. Registering it as core keeps it in the
// persisted PAR record instead of merely not-rejecting the request.
func TestPushAuthorizationRequestKeepsACRValues(t *testing.T) {
	h := newHarness(t, server.ProfileFAPISecurity, false)
	params := plainFormParameters(t, h.clientAssertion(t), map[string]string{"acr_values": "urn:mace:incommon:iap:silver"})

	_, err := h.server.PushAuthorizationRequest(context.Background(), server.PushAuthorizationRequest{
		HTTP: server.FormRequest{Parameters: params},
	})
	if err != nil {
		t.Fatalf("PushAuthorizationRequest: %v", err)
	}
	if len(h.transactions.records) != 1 {
		t.Fatalf("len(records) = %d, want 1", len(h.transactions.records))
	}
	raw, present := storedParameters(t, h.transactions.records[0])["acr_values"]
	if !present {
		t.Fatalf("persisted PAR record is missing acr_values, want it kept")
	}
	var got string
	if err := json.Unmarshal(raw, &got); err != nil {
		t.Fatalf("unmarshal acr_values: %v", err)
	}
	if got != "urn:mace:incommon:iap:silver" {
		t.Errorf("acr_values = %q, want urn:mace:incommon:iap:silver", got)
	}
}

// RFC 6749 §3.1 / RFC 9126 §2.1: an unrecognized authorization request
// parameter must not fail an otherwise-valid PAR request — an OIDF HAIP
// conformance run against this package caught the previous reject-on-
// unregistered behavior as a spec violation. "Ignored" is not "silently
// preserved" though (see extension/doc.go): the unrecognized parameter
// must not reach the persisted PAR record either.
func TestPushAuthorizationRequestIgnoresAndStripsUnregisteredExtensionParameter(t *testing.T) {
	h := newHarnessWithExtensions(t, server.ProfileFAPISecurity, nil)
	params := plainFormParameters(t, h.clientAssertion(t), map[string]string{"x_custom": "hello"})

	_, err := h.server.PushAuthorizationRequest(context.Background(), server.PushAuthorizationRequest{
		HTTP: server.FormRequest{Parameters: params},
	})
	if err != nil {
		t.Fatalf("PushAuthorizationRequest: %v", err)
	}
	if len(h.transactions.records) != 1 {
		t.Fatalf("len(records) = %d, want 1", len(h.transactions.records))
	}
	if _, present := storedParameters(t, h.transactions.records[0])["x_custom"]; present {
		t.Errorf("persisted PAR record still contains x_custom, want it stripped")
	}
}

// The same request but with multiple unrecognized parameters, none of
// which is registered — all are ignored and stripped, not just the
// first one encountered.
func TestPushAuthorizationRequestIgnoresMultipleUnregisteredExtensionParameters(t *testing.T) {
	h := newHarnessWithExtensions(t, server.ProfileFAPISecurity, nil)
	params := plainFormParameters(t, h.clientAssertion(t), map[string]string{
		"x_custom_one": "hello", "x_custom_two": "world",
	})

	_, err := h.server.PushAuthorizationRequest(context.Background(), server.PushAuthorizationRequest{
		HTTP: server.FormRequest{Parameters: params},
	})
	if err != nil {
		t.Fatalf("PushAuthorizationRequest: %v", err)
	}
	if len(h.transactions.records) != 1 {
		t.Fatalf("len(records) = %d, want 1", len(h.transactions.records))
	}
	got := storedParameters(t, h.transactions.records[0])
	if _, present := got["x_custom_one"]; present {
		t.Errorf("persisted PAR record still contains x_custom_one, want it stripped")
	}
	if _, present := got["x_custom_two"]; present {
		t.Errorf("persisted PAR record still contains x_custom_two, want it stripped")
	}
}

// An unrecognized parameter alongside a recognized-but-invalid one is
// still rejected — for the invalid one, not the unrecognized one.
func TestPushAuthorizationRequestRejectsInvalidRegisteredParameterAlongsideUnregisteredOne(t *testing.T) {
	def := extension.Definition[string]{
		Sensitivity: extension.NotSensitive,
		Name:        "x_custom", Cardinality: extension.Single,
		AllowedSources: extension.SourcePlainParameter, MaxBytes: 4,
	}
	registry, err := extension.NewRegistry(def)
	if err != nil {
		t.Fatalf("NewRegistry: %v", err)
	}
	h := newHarnessWithExtensions(t, server.ProfileFAPISecurity, registry)
	params := plainFormParameters(t, h.clientAssertion(t), map[string]string{
		"x_custom": "this value exceeds the 4 byte limit", "x_unknown": "hello",
	})

	_, err = h.server.PushAuthorizationRequest(context.Background(), server.PushAuthorizationRequest{
		HTTP: server.FormRequest{Parameters: params},
	})
	if code := serverErrorCode(t, err); code != server.ErrorInvalidRequest {
		t.Fatalf("error code = %q, want %q", code, server.ErrorInvalidRequest)
	}
}

// TestPushAuthorizationRequestRejectsInvalidRegisteredParameterInsideRequestObject:
// a registered parameter failing its Definition inside a signed request
// object is invalid_request_object (JAR §6.2), not the
// invalid_request a plain form parameter gets.
func TestPushAuthorizationRequestRejectsInvalidRegisteredParameterInsideRequestObject(t *testing.T) {
	def := extension.Definition[string]{
		Sensitivity: extension.NotSensitive,
		Name:        "x_custom", Cardinality: extension.Single,
		AllowedSources: extension.SourceRequestObject, MaxBytes: 4,
	}
	registry, err := extension.NewRegistry(def)
	if err != nil {
		t.Fatalf("NewRegistry: %v", err)
	}
	h := newHarnessWithExtensions(t, server.ProfileFAPISecurity, registry)
	params := standardAuthParams(t)
	params["x_custom"] = jsonRaw(t, "this value exceeds the 4 byte limit")

	_, err = h.server.PushAuthorizationRequest(context.Background(), server.PushAuthorizationRequest{
		HTTP: server.FormRequest{Parameters: []server.FormParameter{
			formParam("client_assertion", h.clientAssertion(t)),
			formParam("client_assertion_type", clientassertion.AssertionType),
			formParam("request", h.requestObject(t, params)),
		}},
	})
	if code := serverErrorCode(t, err); code != server.ErrorInvalidRequestObject {
		t.Fatalf("error code = %q, want %q", code, server.ErrorInvalidRequestObject)
	}
}

// OIDC Core §3.1.2.1's "prompt" parameter must not be rejected as an
// unregistered extension parameter — it's core, not a
// deployment-specific extension (see coreAuthorizationParameters). A
// client requesting offline_access commonly sends prompt=consent to
// guarantee a fresh consent screen (and hence a refresh token); a
// conformance-suite regression once had this parameter rejected
// outright, failing the refresh-token test.
func TestPushAuthorizationRequestAcceptsPromptParameter(t *testing.T) {
	h := newHarness(t, server.ProfileFAPISecurity, false)
	params := plainFormParameters(t, h.clientAssertion(t), map[string]string{"prompt": "consent"})

	_, err := h.server.PushAuthorizationRequest(context.Background(), server.PushAuthorizationRequest{
		HTTP: server.FormRequest{Parameters: params},
	})
	if err != nil {
		t.Fatalf("PushAuthorizationRequest: %v", err)
	}
}

// TestPushAuthorizationRequestChecksResponseMode: response_mode never
// decides the encoding, which is Config.Profile's, but one naming
// another encoding than the profile answers in is refused, so a client
// isn't left waiting for a response in a mode it won't get. A
// conformance-suite regression once had response_mode rejected as an
// unregistered parameter, so the profile's own mode must pass.
func TestPushAuthorizationRequestChecksResponseMode(t *testing.T) {
	for mode, wantOK := range map[string]bool{"query": true, "jwt": false, "form_post": false, "fragment": false} {
		h := newHarness(t, server.ProfileFAPISecurity, false)
		_, err := h.server.PushAuthorizationRequest(context.Background(), server.PushAuthorizationRequest{
			HTTP: server.FormRequest{Parameters: plainFormParameters(t, h.clientAssertion(t), map[string]string{"response_mode": mode})},
		})
		if wantOK && err != nil {
			t.Errorf("response_mode=%q: %v, want accepted", mode, err)
		}
		if !wantOK && serverErrorCode(t, err) != server.ErrorInvalidRequest {
			t.Errorf("response_mode=%q: %v, want invalid_request", mode, err)
		}
	}
}

func TestPushAuthorizationRequestAcceptsRegisteredExtensionParameter(t *testing.T) {
	def := extension.Definition[string]{
		Sensitivity: extension.NotSensitive,
		Name:        "x_custom", Cardinality: extension.Single,
		AllowedSources: extension.SourcePlainParameter, MaxBytes: 64,
	}
	registry, err := extension.NewRegistry(def)
	if err != nil {
		t.Fatalf("NewRegistry: %v", err)
	}
	h := newHarnessWithExtensions(t, server.ProfileFAPISecurity, registry)
	params := plainFormParameters(t, h.clientAssertion(t), map[string]string{"x_custom": "hello"})

	if _, err := h.server.PushAuthorizationRequest(context.Background(), server.PushAuthorizationRequest{
		HTTP: server.FormRequest{Parameters: params},
	}); err != nil {
		t.Fatalf("PushAuthorizationRequest: %v", err)
	}
}

// --- DPoP proof at the PAR endpoint (RFC 9449 §10) ----------------------

func createDPoPProofForPAR(t *testing.T, key *ecdsa.PrivateKey, now time.Time) string {
	t.Helper()
	parURL, err := url.Parse(testPAREndpoint)
	if err != nil {
		t.Fatalf("url.Parse: %v", err)
	}
	proof, err := dpop.CreateProof(dpop.ProofRequest{
		Signer: key, Algorithm: fapi.ES256, Method: "POST", URL: parURL, Now: now,
	})
	if err != nil {
		t.Fatalf("dpop.CreateProof: %v", err)
	}
	return proof
}

// A DPoP proof presented to the PAR endpoint with no explicit dpop_jkt
// parameter implicitly binds the resulting authorization code to that
// proof's own key — not just whichever key later shows up at the token
// endpoint.
func TestPushAuthorizationRequestDerivesImplicitDPoPJKTFromPARProof(t *testing.T) {
	h := newHarness(t, server.ProfileFAPISecurity, true)
	dpopKey := generateKey(t)
	thumbprint, err := jwkThumbprintFor(dpopKey)
	if err != nil {
		t.Fatalf("thumbprint: %v", err)
	}
	params := plainFormParameters(t, h.clientAssertion(t), nil)

	_, err = h.server.PushAuthorizationRequest(context.Background(), server.PushAuthorizationRequest{
		HTTP:       server.FormRequest{Parameters: params},
		DPoPProofs: []string{createDPoPProofForPAR(t, dpopKey, h.now)},
	})
	if err != nil {
		t.Fatalf("PushAuthorizationRequest: %v", err)
	}
	if len(h.transactions.records) != 1 {
		t.Fatalf("len(records) = %d, want 1", len(h.transactions.records))
	}
	var storedJKT string
	if err := json.Unmarshal(storedParameters(t, h.transactions.records[0])["dpop_jkt"], &storedJKT); err != nil {
		t.Fatalf("dpop_jkt not stored as a string: %v", err)
	}
	if storedJKT != thumbprint.String() {
		t.Fatalf("stored dpop_jkt = %q, want %q (the PAR-time DPoP proof's own key)", storedJKT, thumbprint.String())
	}
}

func TestPushAuthorizationRequestAcceptsMatchingDPoPJKTAtPAR(t *testing.T) {
	h := newHarness(t, server.ProfileFAPISecurity, true)
	dpopKey := generateKey(t)
	thumbprint, err := jwkThumbprintFor(dpopKey)
	if err != nil {
		t.Fatalf("thumbprint: %v", err)
	}
	params := plainFormParameters(t, h.clientAssertion(t), map[string]string{"dpop_jkt": thumbprint.String()})

	_, err = h.server.PushAuthorizationRequest(context.Background(), server.PushAuthorizationRequest{
		HTTP:       server.FormRequest{Parameters: params},
		DPoPProofs: []string{createDPoPProofForPAR(t, dpopKey, h.now)},
	})
	if err != nil {
		t.Fatalf("PushAuthorizationRequest: %v", err)
	}
}

func TestPushAuthorizationRequestRejectsMismatchedDPoPJKTAtPAR(t *testing.T) {
	h := newHarness(t, server.ProfileFAPISecurity, true)
	declaredKey := generateKey(t)
	declaredThumbprint, err := jwkThumbprintFor(declaredKey)
	if err != nil {
		t.Fatalf("thumbprint: %v", err)
	}
	proofKey := generateKey(t) // a different key than the one declared via dpop_jkt
	params := plainFormParameters(t, h.clientAssertion(t), map[string]string{"dpop_jkt": declaredThumbprint.String()})

	_, err = h.server.PushAuthorizationRequest(context.Background(), server.PushAuthorizationRequest{
		HTTP:       server.FormRequest{Parameters: params},
		DPoPProofs: []string{createDPoPProofForPAR(t, proofKey, h.now)},
	})
	if code := serverErrorCode(t, err); code != server.ErrorInvalidRequest {
		t.Fatalf("error code = %q, want %q", code, server.ErrorInvalidRequest)
	}
}

// TestErrorAccessors verifies server.Error's own public contract —
// Code, PublicDescription, HTTPStatus, Error and Unwrap — which,
// despite being ARCHITECTURE.md design rule 16 ("errors carry their
// own exposure"), had no direct test of its own: existing tests only
// ever check Code(). A malformed client_assertion is the simplest
// trigger that carries a real underlying cause, exercising Unwrap for
// real rather than against a nil cause.
func TestErrorAccessors(t *testing.T) {
	h := newHarness(t, server.ProfileFAPISecurity, true)

	_, err := h.server.PushAuthorizationRequest(context.Background(), server.PushAuthorizationRequest{
		HTTP: server.FormRequest{Parameters: plainFormParameters(t, "not-a-jwt", nil)},
	})
	if err == nil {
		t.Fatalf("PushAuthorizationRequest(malformed client_assertion) = nil error, want error")
	}
	serr, ok := err.(*server.Error)
	if !ok {
		t.Fatalf("error type = %T, want *server.Error", err)
	}
	if serr.Code() != server.ErrorInvalidClient {
		t.Fatalf("Code() = %q, want %q", serr.Code(), server.ErrorInvalidClient)
	}
	if serr.PublicDescription() != "malformed client assertion" {
		t.Fatalf("PublicDescription() = %q, want %q", serr.PublicDescription(), "malformed client assertion")
	}
	if serr.HTTPStatus() != 401 {
		t.Fatalf("HTTPStatus() = %d, want 401", serr.HTTPStatus())
	}
	if !strings.Contains(serr.Error(), serr.PublicDescription()) {
		t.Fatalf("Error() = %q, want it to include PublicDescription() %q", serr.Error(), serr.PublicDescription())
	}
	if serr.Unwrap() == nil {
		t.Fatalf("Unwrap() = nil, want the underlying client-assertion parse error")
	}
}

// TestErrorAccessorsWithoutCause covers Error()'s other format branch —
// TestErrorAccessors above only ever exercises the with-cause branch.
// A request with no client_assertion at all is the simplest trigger
// for a server.Error that carries no underlying cause.
func TestErrorAccessorsWithoutCause(t *testing.T) {
	h := newHarness(t, server.ProfileFAPISecurity, true)

	_, err := h.server.PushAuthorizationRequest(context.Background(), server.PushAuthorizationRequest{
		HTTP: server.FormRequest{Parameters: []server.FormParameter{formParam("response_type", "code")}},
	})
	if err == nil {
		t.Fatalf("PushAuthorizationRequest(no client_assertion) = nil error, want error")
	}
	serr, ok := err.(*server.Error)
	if !ok {
		t.Fatalf("error type = %T, want *server.Error", err)
	}
	if serr.Unwrap() != nil {
		t.Fatalf("Unwrap() = %v, want nil", serr.Unwrap())
	}
	if serr.Error() != "server: invalid_client: client authentication is required" {
		t.Fatalf("Error() = %q, want %q", serr.Error(), "server: invalid_client: client authentication is required")
	}
}

func TestNarrowPARScopes(t *testing.T) {
	for _, signed := range []bool{false, true} {
		t.Run(fmt.Sprintf("signed=%t", signed), func(t *testing.T) { testNarrowPARScopes(t, signed) })
	}
}

// testNarrowPARScopes pushes "openid accounts other", in a request object
// if signed, to an OAuth-only server ignoring unregistered scopes, and
// checks only accounts reaches the consent and the token, and that a
// scope with nothing registered in it, or a malformed one, is refused.
func testNarrowPARScopes(t *testing.T, signed bool) {
	h := newHarness(t, server.ProfileFAPISecurity, true)
	h = rebuild(t, h, func(cfg *server.Config) {
		cfg.IgnoreUnregisteredPARScopes = true
		cfg.OAuthOnly = true
	}, h.deps)
	const scope = "openid accounts other"
	params := plainFormParametersWith(t, h.clientAssertion(t), map[string]string{"scope": scope})
	if signed {
		claims := standardAuthParams(t)
		claims["scope"], _ = json.Marshal(scope)
		params = []server.FormParameter{
			formParam("client_assertion", h.clientAssertion(t)),
			formParam("client_assertion_type", clientassertion.AssertionType),
			formParam("request", h.requestObject(t, claims)),
		}
	}
	pushed, err := h.server.PushAuthorizationRequest(t.Context(), server.PushAuthorizationRequest{HTTP: server.FormRequest{Parameters: params}})
	if err != nil {
		t.Fatal(err)
	}
	action, err := h.server.BeginAuthorization(t.Context(), server.BeginAuthorizationRequest{ClientID: testClientID, RequestURI: pushed.RequestURI.String()})
	if err != nil {
		t.Fatal(err)
	}
	interaction := action.(server.InteractionRequired)
	if got := strings.Join(interaction.Interaction.Scope, " "); got != "accounts" {
		t.Fatalf("consent scope = %q", got)
	}
	result, err := h.server.CompleteAuthorization(t.Context(), server.CompleteAuthorizationRequest{
		Handle: interaction.Handle,
		Result: server.Authorize(testAuthenticatedSubject(t), testAuthenticationContext(t, h), server.GrantedAuthorization{Scope: interaction.Interaction.Scope}),
	})
	if err != nil {
		t.Fatal(err)
	}
	dest := result.(server.AuthorizationRedirect).Destination().URL()
	tokens, err := exchangeCode(t, h, dest.Query().Get("code"), generateKey(t))
	if err != nil || tokens.Scope != "accounts" || tokens.HasIDToken {
		t.Fatalf("token scope = %q, ID token = %t, error = %v", tokens.Scope, tokens.HasIDToken, err)
	}
	for _, invalid := range []string{"other", "accounts invalid\tvalue"} {
		if code := serverErrorCode(t, pushScope(t, h, invalid)); code != server.ErrorInvalidScope {
			t.Errorf("scope %q: %s", invalid, code)
		}
	}
}

func TestClientRequiresSignedPAR(t *testing.T) {
	h := newHarness(t, server.ProfileFAPISecurity, true)
	cfg := storage.RegisteredClientConfig{
		ID: testClientID, RedirectURIs: []fapi.RegisteredRedirectURI{testRedirectURI},
		ClientAssertionAlgorithm: fapi.ES256, AllowedScopes: []string{"openid", "accounts"},
		RequireSignedRequestObject: true,
	}
	if _, err := storage.NewRegisteredClient(cfg); err == nil {
		t.Fatal("registration accepted a missing request object algorithm")
	}
	cfg.RequestObjectAlgorithm = fapi.ES256
	client, err := storage.NewRegisteredClient(cfg)
	if err != nil {
		t.Fatal(err)
	}
	h.clients.clients[testClientID] = client
	push := func(form []server.FormParameter) error {
		_, err := h.server.PushAuthorizationRequest(t.Context(), server.PushAuthorizationRequest{HTTP: server.FormRequest{Parameters: form}})
		return err
	}
	if err := push(plainFormParameters(t, h.clientAssertion(t), nil)); err == nil || serverErrorCode(t, err) != server.ErrorInvalidRequest {
		t.Fatalf("unsigned PAR = %v, want invalid_request", err)
	}
	if err := push([]server.FormParameter{
		formParam("client_assertion", h.clientAssertion(t)),
		formParam("client_assertion_type", clientassertion.AssertionType),
		formParam("request", h.requestObject(t, standardAuthParams(t))),
	}); err != nil {
		t.Fatalf("signed PAR: %v", err)
	}
}
