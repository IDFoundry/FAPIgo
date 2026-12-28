package server_test

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"testing"
	"time"

	fapi "go.idfoundry.dev/fapigo"
	"go.idfoundry.dev/fapigo/internal/clientattestation"
	"go.idfoundry.dev/fapigo/internal/jose"
	"go.idfoundry.dev/fapigo/internal/token"
	"go.idfoundry.dev/fapigo/keys"
	"go.idfoundry.dev/fapigo/server"
	"go.idfoundry.dev/fapigo/storage"
)

const testAttesterIssuer = "https://attester.example.com"

func createAttestationHeader(t *testing.T, attesterKey *ecdsa.PrivateKey, subject string, instancePub *ecdsa.PublicKey, now time.Time, lifetime time.Duration) string {
	t.Helper()
	jwk, err := jose.NewJWK(instancePub, fapi.ES256)
	if err != nil {
		t.Fatalf("NewJWK: %v", err)
	}
	jwkJSON, err := jwk.MarshalJSON()
	if err != nil {
		t.Fatalf("MarshalJSON: %v", err)
	}
	payload, err := json.Marshal(map[string]any{
		"iss": testAttesterIssuer,
		"sub": subject,
		"iat": now.Unix(),
		"exp": now.Add(lifetime).Unix(),
		"cnf": map[string]any{"jwk": json.RawMessage(jwkJSON)},
	})
	if err != nil {
		t.Fatalf("marshal payload: %v", err)
	}
	compact, err := jose.Sign(attesterKey, jose.Header{Algorithm: fapi.ES256, Type: clientattestation.TypHeader}, payload)
	if err != nil {
		t.Fatalf("jose.Sign: %v", err)
	}
	return compact
}

func createAttestationPoPHeader(t *testing.T, instanceKey *ecdsa.PrivateKey, clientID, audience, jti string, now time.Time) string {
	t.Helper()
	payload, err := json.Marshal(map[string]any{
		"iss": clientID,
		"aud": audience,
		"jti": jti,
		"iat": now.Unix(),
	})
	if err != nil {
		t.Fatalf("marshal payload: %v", err)
	}
	compact, err := jose.Sign(instanceKey, jose.Header{Algorithm: fapi.ES256, Type: clientattestation.PoPTypHeader}, payload)
	if err != nil {
		t.Fatalf("jose.Sign: %v", err)
	}
	return compact
}

// newHarnessWithAttestationClientCredentials mirrors
// newHarnessWithClientCredentialsGrant, except testClientID is
// registered with ClientAuthMethodAttestation (trusting
// testAttesterIssuer, signed with ES256) instead of private_key_jwt,
// and Config.AttestationBasedClientAuthentication is enabled.
// deps.ClientKeys resolves attesterKey's own public key for
// testClientID — fakeClientKeySource ignores req.Purpose entirely (see
// its own definition), the same way keys/ephemeral's real
// ClientKeySource does, which is exactly what lets a single per-client
// key list serve both keys.ClientAssertionVerification and
// keys.AttestationVerification lookups in tests without needing a
// second fake.
func newHarnessWithAttestationClientCredentials(t *testing.T, attesterKey *ecdsa.PrivateKey) harness {
	t.Helper()
	return newHarnessWithAttesterTrust(t, attesterKey, server.RegisteredAttesterKeys{})
}

// newHarnessWithAttesterTrust is newHarnessWithAttestationClientCredentials
// with trust as Dependencies.AttesterTrust; registeredKey, if non-nil, is
// registered through ClientKeys for keys.AttestationVerification.
func newHarnessWithAttesterTrust(t *testing.T, registeredKey *ecdsa.PrivateKey, trust server.AttesterTrust) harness {
	t.Helper()
	return newHarnessWithAttesterTrustAt(t, time.Now(), registeredKey, trust)
}

// newHarnessWithAttesterTrustAt is newHarnessWithAttesterTrust with the
// server's Clock fixed at now.
func newHarnessWithAttesterTrustAt(t *testing.T, now time.Time, registeredKey *ecdsa.PrivateKey, trust server.AttesterTrust) harness {
	t.Helper()
	return newAttestationHarness(t, now, registeredKey, trust, nil)
}

// newAttestationHarness is newHarnessWithAttesterTrustAt, with tweak, if
// non-nil, adjusting the server's Config and testClientID's registration
// before either is built.
func newAttestationHarness(t *testing.T, now time.Time, registeredKey *ecdsa.PrivateKey, trust server.AttesterTrust, tweak func(*server.Config, *storage.RegisteredClientConfig)) harness {
	t.Helper()
	h, err := newAttestationServer(t, now, registeredKey, trust, tweak)
	if err != nil {
		t.Fatalf("server.New: %v", err)
	}
	return h
}

// newAttestationServer is newAttestationHarness, returning server.New's
// error rather than failing t.
func newAttestationServer(t *testing.T, now time.Time, registeredKey *ecdsa.PrivateKey, trust server.AttesterTrust, tweak func(*server.Config, *storage.RegisteredClientConfig)) (harness, error) {
	t.Helper()
	// A zero RegisteredAttesterKeys means "trust registeredKey as the
	// test attester's key", so tests needn't build the source each time.
	if registered, ok := trust.(server.RegisteredAttesterKeys); ok && registered.Keys == nil && registeredKey != nil {
		trust = registeredAttesterTrust(fapi.ES256, &registeredKey.PublicKey)
	}
	serverKey := generateKey(t)

	clientConfig := storage.RegisteredClientConfig{
		ID:                           testClientID,
		RedirectURIs:                 []fapi.RegisteredRedirectURI{testRedirectURI},
		ClientAuthMethod:             storage.ClientAuthMethodAttestation,
		ExpectedAttesterIssuer:       testAttesterIssuer,
		ClientAttestationAlgorithm:   fapi.ES256,
		AllowedScopes:                []string{"accounts"},
		AllowsClientCredentialsGrant: true,
	}
	issuer, err := fapi.ParseIssuerURL(testIssuer)
	if err != nil {
		t.Fatalf("ParseIssuerURL: %v", err)
	}

	audit := &fakeAuditSink{}
	revocation := &fakeRevocationSink{}
	grants := &fakeGrantStore{}

	cfg := server.Config{
		Subjects:  server.PublicSubjects(),
		Issuer:    issuer,
		Endpoints: testEndpoints(t),
		Profile:   server.ProfileFAPISecurity,
		Algorithms: server.AlgorithmPolicy{
			ClientAssertion:      server.AlgorithmSet{fapi.ES256},
			RequestObject:        server.AlgorithmSet{fapi.ES256},
			JARM:                 server.AlgorithmSet{fapi.ES256},
			IDToken:              server.AlgorithmSet{fapi.ES256},
			ClientAttestation:    server.AlgorithmSet{fapi.ES256},
			ClientAttestationPoP: server.AlgorithmSet{fapi.ES256},
		},
		Limits: server.Limits{
			PushedRequestLifetime:        90 * time.Second,
			MaxClientAssertionLifetime:   time.Minute,
			MaxRequestObjectLifetime:     time.Minute,
			InteractionLifetime:          5 * time.Minute,
			AuthorizationCodeLifetime:    time.Minute,
			JARMResponseLifetime:         time.Minute,
			AccessTokenLifetime:          5 * time.Minute,
			IDTokenLifetime:              5 * time.Minute,
			MaxIDTokenClaimsBytes:        4096,
			MaxAccessTokenClaimsBytes:    6144,
			RefreshTokenLifetime:         5 * time.Minute,
			MaxDPoPProofAge:              time.Minute,
			MaxClockSkew:                 5 * time.Second,
			MaxClientAttestationLifetime: time.Hour,
			MaxClientAttestationPoPAge:   time.Minute,
		},
		Assurance:                            server.AssuranceDevelopment,
		ClientCredentialsGrant:               true,
		AttestationBasedClientAuthentication: true,
	}
	if tweak != nil {
		tweak(&cfg, &clientConfig)
	}
	client, err := storage.NewRegisteredClient(clientConfig)
	if err != nil {
		t.Fatalf("NewRegisteredClient: %v", err)
	}

	serverKeyManager := &fakeKeyManager{key: serverKey, keyID: "as-key-1"}
	clients := &fakeClientRepository{clients: map[fapi.ClientID]storage.RegisteredClient{testClientID: client}}
	deps := server.Dependencies{
		Clients:                clients,
		Transactions:           &fakeTransactionStore{},
		Grants:                 grants,
		Replay:                 &fakeReplayStore{},
		ClientKeys:             &fakeClientKeySource{keysByClient: registeredAttesterKeys(registeredKey)},
		Keys:                   serverKeyManager,
		AccessTokens:           server.JWTAccessTokens{Keys: serverKeyManager, Algorithm: fapi.ES256},
		Revocation:             revocation,
		ClientCertificateTrust: server.NoClientCertificateChainTrust{},
		AttesterTrust:          trust,
		Audit:                  audit,
		Clock:                  fixedClock{now: now},
		Random:                 rand.Reader,
	}

	srv, err := server.New(cfg, deps)
	if err != nil {
		return harness{}, err
	}
	return harness{server: srv, clients: clients, serverKey: serverKey, grants: grants, audit: audit, revocation: revocation, now: now, cfg: cfg, deps: deps}, nil
}

// registeredAttesterTrust is RegisteredAttesterKeys trusting pub, with
// algorithm alg, as testAttesterIssuer's key.
func registeredAttesterTrust(alg fapi.SignatureAlgorithm, pub crypto.PublicKey) server.RegisteredAttesterKeys {
	source, err := keys.NewStaticAttesterKeys(map[string][]keys.VerificationKey{
		testAttesterIssuer: {{Algorithm: alg, PublicKey: pub}},
	})
	if err != nil {
		panic(err) // a test fixture's key: never refused
	}
	return server.RegisteredAttesterKeys{Keys: source}
}

func registeredAttesterKeys(key *ecdsa.PrivateKey) map[fapi.ClientID][]keys.VerificationKey {
	if key == nil {
		return map[fapi.ClientID][]keys.VerificationKey{}
	}
	return map[fapi.ClientID][]keys.VerificationKey{
		testClientID: {{Algorithm: fapi.ES256, PublicKey: &key.PublicKey}},
	}
}

func attestationClientCredentialsFormParams(scope string) []server.FormParameter {
	return []server.FormParameter{
		formParam("grant_type", "client_credentials"),
		formParam("scope", scope),
	}
}

func TestRequestClientCredentialsToken_AttestationSuccess(t *testing.T) {
	attesterKey := generateKey(t)
	instanceKey := generateKey(t)
	dpopKey := generateKey(t)
	h := newHarnessWithAttestationClientCredentials(t, attesterKey)

	attestation := createAttestationHeader(t, attesterKey, testClientID.String(), &instanceKey.PublicKey, h.now, time.Hour)
	pop := createAttestationPoPHeader(t, instanceKey, testClientID.String(), testIssuer, "jti-1", h.now)

	result, err := h.server.RequestClientCredentialsToken(context.Background(), server.ClientCredentialsTokenRequest{
		HTTP:                  server.FormRequest{Parameters: attestationClientCredentialsFormParams("accounts")},
		ClientAttestations:    []string{attestation},
		ClientAttestationPoPs: []string{pop},
		DPoPProofs:            []string{createDPoPProof(t, dpopKey, h.now)},
	})
	if err != nil {
		t.Fatalf("RequestClientCredentialsToken: %v", err)
	}
	if result.AccessToken.Reveal() == "" {
		t.Fatalf("AccessToken is empty")
	}

	parsedAT, err := token.ParseAccessToken(result.AccessToken.Reveal())
	if err != nil {
		t.Fatalf("ParseAccessToken: %v", err)
	}
	validatedAT, err := parsedAT.Validate(&h.serverKey.PublicKey, token.AccessTokenValidatePolicy{
		ExpectedIssuer: testIssuer, ExpectedAudience: testIssuer,
		Algorithm: fapi.ES256, Now: h.now, MaxLifetime: 10 * time.Minute,
	})
	if err != nil {
		t.Fatalf("Validate access token: %v", err)
	}
	if validatedAT.ClientID != testClientID.String() {
		t.Fatalf("access token ClientID = %q, want %q", validatedAT.ClientID, testClientID)
	}
}

func TestRequestClientCredentialsToken_AttestationRejectsWhenDisabled(t *testing.T) {
	attesterKey := generateKey(t)
	instanceKey := generateKey(t)
	h := newHarnessWithAttestationClientCredentials(t, attesterKey)

	// Rebuild the same harness but with the feature disabled, to
	// confirm the deployment-wide switch is actually load-bearing, not
	// just checked once at server.New time.
	issuer, err := fapi.ParseIssuerURL(testIssuer)
	if err != nil {
		t.Fatalf("ParseIssuerURL: %v", err)
	}
	client, err := storage.NewRegisteredClient(storage.RegisteredClientConfig{
		ID: testClientID, RedirectURIs: []fapi.RegisteredRedirectURI{testRedirectURI},
		ClientAuthMethod: storage.ClientAuthMethodAttestation, ExpectedAttesterIssuer: testAttesterIssuer,
		ClientAttestationAlgorithm: fapi.ES256, AllowedScopes: []string{"accounts"}, AllowsClientCredentialsGrant: true,
	})
	if err != nil {
		t.Fatalf("NewRegisteredClient: %v", err)
	}
	serverKey := generateKey(t)
	serverKeyManager := &fakeKeyManager{key: serverKey, keyID: "as-key-1"}
	cfg := server.Config{
		Subjects: server.PublicSubjects(),
		Issuer:   issuer, Endpoints: testEndpoints(t), Profile: server.ProfileFAPISecurity,
		Algorithms: server.AlgorithmPolicy{ClientAssertion: server.AlgorithmSet{fapi.ES256}, RequestObject: server.AlgorithmSet{fapi.ES256}, JARM: server.AlgorithmSet{fapi.ES256}, IDToken: server.AlgorithmSet{fapi.ES256}},
		Limits: server.Limits{
			PushedRequestLifetime: 90 * time.Second, MaxClientAssertionLifetime: time.Minute, MaxRequestObjectLifetime: time.Minute,
			InteractionLifetime: 5 * time.Minute, AuthorizationCodeLifetime: time.Minute, JARMResponseLifetime: time.Minute,
			AccessTokenLifetime: 5 * time.Minute, IDTokenLifetime: 5 * time.Minute, MaxIDTokenClaimsBytes: 4096, MaxAccessTokenClaimsBytes: 6144, RefreshTokenLifetime: 5 * time.Minute,
			MaxDPoPProofAge: time.Minute, MaxClockSkew: 5 * time.Second,
		},
		Assurance: server.AssuranceDevelopment, ClientCredentialsGrant: true,
		// AttestationBasedClientAuthentication left false.
	}
	deps := server.Dependencies{
		Clients:      &fakeClientRepository{clients: map[fapi.ClientID]storage.RegisteredClient{testClientID: client}},
		Transactions: &fakeTransactionStore{}, Grants: &fakeGrantStore{}, Replay: &fakeReplayStore{},
		ClientKeys: &fakeClientKeySource{keysByClient: map[fapi.ClientID][]keys.VerificationKey{
			testClientID: {{Algorithm: fapi.ES256, PublicKey: &attesterKey.PublicKey}},
		}},
		Keys: serverKeyManager, AccessTokens: server.JWTAccessTokens{Keys: serverKeyManager, Algorithm: fapi.ES256},
		Revocation: &fakeRevocationSink{}, Audit: &fakeAuditSink{}, Clock: fixedClock{now: h.now}, Random: rand.Reader,
		ClientCertificateTrust: server.NoClientCertificateChainTrust{},
		AttesterTrust:          registeredAttesterTrust(fapi.ES256, &attesterKey.PublicKey),
	}
	srv, err := server.New(cfg, deps)
	if err != nil {
		t.Fatalf("server.New: %v", err)
	}

	attestation := createAttestationHeader(t, attesterKey, testClientID.String(), &instanceKey.PublicKey, h.now, time.Hour)
	pop := createAttestationPoPHeader(t, instanceKey, testClientID.String(), testIssuer, "jti-1", h.now)

	_, err = srv.RequestClientCredentialsToken(context.Background(), server.ClientCredentialsTokenRequest{
		HTTP:                  server.FormRequest{Parameters: attestationClientCredentialsFormParams("accounts")},
		ClientAttestations:    []string{attestation},
		ClientAttestationPoPs: []string{pop},
	})
	if err == nil {
		t.Fatalf("RequestClientCredentialsToken succeeded with AttestationBasedClientAuthentication disabled")
	}
}

func TestRequestClientCredentialsToken_AttestationRejectsWrongAttesterIssuer(t *testing.T) {
	attesterKey := generateKey(t)
	instanceKey := generateKey(t)
	h := newHarnessWithAttestationClientCredentials(t, attesterKey)

	payload, err := json.Marshal(map[string]any{
		"iss": "https://wrong-attester.example.com",
		"sub": testClientID.String(),
		"exp": h.now.Add(time.Hour).Unix(),
	})
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	jwk, err := jose.NewJWK(&instanceKey.PublicKey, fapi.ES256)
	if err != nil {
		t.Fatalf("NewJWK: %v", err)
	}
	jwkJSON, err := jwk.MarshalJSON()
	if err != nil {
		t.Fatalf("MarshalJSON: %v", err)
	}
	var m map[string]any
	if err := json.Unmarshal(payload, &m); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	m["cnf"] = map[string]any{"jwk": json.RawMessage(jwkJSON)}
	payload, err = json.Marshal(m)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	attestation, err := jose.Sign(attesterKey, jose.Header{Algorithm: fapi.ES256, Type: clientattestation.TypHeader}, payload)
	if err != nil {
		t.Fatalf("Sign: %v", err)
	}
	pop := createAttestationPoPHeader(t, instanceKey, testClientID.String(), testIssuer, "jti-1", h.now)

	_, err = h.server.RequestClientCredentialsToken(context.Background(), server.ClientCredentialsTokenRequest{
		HTTP:                  server.FormRequest{Parameters: attestationClientCredentialsFormParams("accounts")},
		ClientAttestations:    []string{attestation},
		ClientAttestationPoPs: []string{pop},
	})
	if err == nil {
		t.Fatalf("RequestClientCredentialsToken accepted an attestation from an untrusted attester")
	}
}

func TestRequestClientCredentialsToken_AttestationRejectsMultipleHeaders(t *testing.T) {
	attesterKey := generateKey(t)
	instanceKey := generateKey(t)
	h := newHarnessWithAttestationClientCredentials(t, attesterKey)

	attestation := createAttestationHeader(t, attesterKey, testClientID.String(), &instanceKey.PublicKey, h.now, time.Hour)
	pop := createAttestationPoPHeader(t, instanceKey, testClientID.String(), testIssuer, "jti-1", h.now)

	_, err := h.server.RequestClientCredentialsToken(context.Background(), server.ClientCredentialsTokenRequest{
		HTTP:                  server.FormRequest{Parameters: attestationClientCredentialsFormParams("accounts")},
		ClientAttestations:    []string{attestation, attestation},
		ClientAttestationPoPs: []string{pop},
	})
	if err == nil {
		t.Fatalf("RequestClientCredentialsToken accepted two OAuth-Client-Attestation headers")
	}
}

func TestRequestClientCredentialsToken_AttestationRejectsReplayedPoP(t *testing.T) {
	attesterKey := generateKey(t)
	instanceKey := generateKey(t)
	h := newHarnessWithAttestationClientCredentials(t, attesterKey)

	attestation := createAttestationHeader(t, attesterKey, testClientID.String(), &instanceKey.PublicKey, h.now, time.Hour)
	pop := createAttestationPoPHeader(t, instanceKey, testClientID.String(), testIssuer, "same-jti", h.now)

	// Each request gets its own fresh DPoP proof (DPoP has its own,
	// separate jti-based replay protection) so only the reused
	// attestation PoP jti can explain a second-request rejection.
	firstDPoPKey := generateKey(t)
	req := server.ClientCredentialsTokenRequest{
		HTTP:                  server.FormRequest{Parameters: attestationClientCredentialsFormParams("accounts")},
		ClientAttestations:    []string{attestation},
		ClientAttestationPoPs: []string{pop},
		DPoPProofs:            []string{createDPoPProof(t, firstDPoPKey, h.now)},
	}
	if _, err := h.server.RequestClientCredentialsToken(context.Background(), req); err != nil {
		t.Fatalf("first request: %v", err)
	}

	secondDPoPKey := generateKey(t)
	req.DPoPProofs = []string{createDPoPProof(t, secondDPoPKey, h.now)}
	if _, err := h.server.RequestClientCredentialsToken(context.Background(), req); err == nil {
		t.Fatalf("second request with the same PoP jti succeeded, want replay rejection")
	}
}

func TestMetadata_AttestationBasedClientAuthentication(t *testing.T) {
	attesterKey := generateKey(t)
	h := newHarnessWithAttestationClientCredentials(t, attesterKey)

	md := h.server.Metadata(context.Background())
	found := false
	for _, m := range md.TokenEndpointAuthMethodsSupported {
		if m == "attest_jwt_client_auth" {
			found = true
		}
	}
	if !found {
		t.Errorf("TokenEndpointAuthMethodsSupported = %v, want it to contain attest_jwt_client_auth", md.TokenEndpointAuthMethodsSupported)
	}
	if len(md.ClientAttestationSigningAlgValuesSupported) == 0 {
		t.Errorf("ClientAttestationSigningAlgValuesSupported is empty")
	}
	if len(md.ClientAttestationPoPSigningAlgValuesSupported) == 0 {
		t.Errorf("ClientAttestationPoPSigningAlgValuesSupported is empty")
	}
}

func TestMetadata_OmitsAttestationWhenDisabled(t *testing.T) {
	h := newHarnessWithClientCredentialsGrant(t, storage.SenderConstrainDPoP, true)

	md := h.server.Metadata(context.Background())
	for _, m := range md.TokenEndpointAuthMethodsSupported {
		if m == "attest_jwt_client_auth" {
			t.Errorf("TokenEndpointAuthMethodsSupported unexpectedly contains attest_jwt_client_auth")
		}
	}
	if md.ClientAttestationSigningAlgValuesSupported != nil {
		t.Errorf("ClientAttestationSigningAlgValuesSupported = %v, want nil", md.ClientAttestationSigningAlgValuesSupported)
	}
}

// validAttestationConfig is validConfig (server_test.go) plus
// AttestationBasedClientAuthentication and the fields it requires,
// already valid — the base case
// TestNewRejectsInvalidAttestationConfig mutates one field away from.
func validAttestationConfig(t *testing.T) server.Config {
	t.Helper()
	cfg := validConfig(t)
	cfg.AttestationBasedClientAuthentication = true
	cfg.Algorithms.ClientAttestation = server.AlgorithmSet{fapi.ES256}
	cfg.Algorithms.ClientAttestationPoP = server.AlgorithmSet{fapi.ES256}
	cfg.Limits.MaxClientAttestationLifetime = time.Hour
	cfg.Limits.MaxClientAttestationPoPAge = time.Minute
	return cfg
}

func TestNewAcceptsValidAttestationConfig(t *testing.T) {
	if _, err := server.New(validAttestationConfig(t), validDependencies()); err != nil {
		t.Fatalf("New: %v", err)
	}
}

func TestNewRejectsInvalidAttestationConfig(t *testing.T) {
	cases := map[string]func(*server.Config){
		"empty client attestation algs":        func(c *server.Config) { c.Algorithms.ClientAttestation = nil },
		"invalid client attestation alg":       func(c *server.Config) { c.Algorithms.ClientAttestation = server.AlgorithmSet{0} },
		"empty client attestation pop algs":    func(c *server.Config) { c.Algorithms.ClientAttestationPoP = nil },
		"invalid client attestation pop alg":   func(c *server.Config) { c.Algorithms.ClientAttestationPoP = server.AlgorithmSet{0} },
		"zero max client attestation lifetime": func(c *server.Config) { c.Limits.MaxClientAttestationLifetime = 0 },
		"zero max client attestation pop age":  func(c *server.Config) { c.Limits.MaxClientAttestationPoPAge = 0 },
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			cfg := validAttestationConfig(t)
			mutate(&cfg)
			if _, err := server.New(cfg, validDependencies()); err == nil {
				t.Fatalf("New(%s) = nil error, want error", name)
			}
		})
	}
}

func TestRequestClientCredentialsToken_AttestationRejectsMultiplePoPHeaders(t *testing.T) {
	attesterKey := generateKey(t)
	instanceKey := generateKey(t)
	dpopKey := generateKey(t)
	h := newHarnessWithAttestationClientCredentials(t, attesterKey)

	attestation := createAttestationHeader(t, attesterKey, testClientID.String(), &instanceKey.PublicKey, h.now, time.Hour)
	pop := createAttestationPoPHeader(t, instanceKey, testClientID.String(), testIssuer, "jti-1", h.now)

	_, err := h.server.RequestClientCredentialsToken(context.Background(), server.ClientCredentialsTokenRequest{
		HTTP:                  server.FormRequest{Parameters: attestationClientCredentialsFormParams("accounts")},
		ClientAttestations:    []string{attestation},
		ClientAttestationPoPs: []string{pop, pop},
		DPoPProofs:            []string{createDPoPProof(t, dpopKey, h.now)},
	})
	if err == nil {
		t.Fatalf("RequestClientCredentialsToken accepted two OAuth-Client-Attestation-PoP headers")
	}
}

func TestRequestClientCredentialsToken_AttestationRejectsMalformedAttestation(t *testing.T) {
	attesterKey := generateKey(t)
	instanceKey := generateKey(t)
	dpopKey := generateKey(t)
	h := newHarnessWithAttestationClientCredentials(t, attesterKey)

	pop := createAttestationPoPHeader(t, instanceKey, testClientID.String(), testIssuer, "jti-1", h.now)

	_, err := h.server.RequestClientCredentialsToken(context.Background(), server.ClientCredentialsTokenRequest{
		HTTP:                  server.FormRequest{Parameters: attestationClientCredentialsFormParams("accounts")},
		ClientAttestations:    []string{"not-a-jwt"},
		ClientAttestationPoPs: []string{pop},
		DPoPProofs:            []string{createDPoPProof(t, dpopKey, h.now)},
	})
	if err == nil {
		t.Fatalf("RequestClientCredentialsToken accepted a malformed client attestation")
	}
}

func TestRequestClientCredentialsToken_AttestationRejectsMalformedPoP(t *testing.T) {
	attesterKey := generateKey(t)
	instanceKey := generateKey(t)
	dpopKey := generateKey(t)
	h := newHarnessWithAttestationClientCredentials(t, attesterKey)

	attestation := createAttestationHeader(t, attesterKey, testClientID.String(), &instanceKey.PublicKey, h.now, time.Hour)

	_, err := h.server.RequestClientCredentialsToken(context.Background(), server.ClientCredentialsTokenRequest{
		HTTP:                  server.FormRequest{Parameters: attestationClientCredentialsFormParams("accounts")},
		ClientAttestations:    []string{attestation},
		ClientAttestationPoPs: []string{"not-a-jwt"},
		DPoPProofs:            []string{createDPoPProof(t, dpopKey, h.now)},
	})
	if err == nil {
		t.Fatalf("RequestClientCredentialsToken accepted a malformed client attestation pop")
	}
}

func TestRequestClientCredentialsToken_AttestationRejectsUnknownClient(t *testing.T) {
	attesterKey := generateKey(t)
	instanceKey := generateKey(t)
	dpopKey := generateKey(t)
	h := newHarnessWithAttestationClientCredentials(t, attesterKey)

	const unknownClientID = "some-other-client"
	attestation := createAttestationHeader(t, attesterKey, unknownClientID, &instanceKey.PublicKey, h.now, time.Hour)
	pop := createAttestationPoPHeader(t, instanceKey, unknownClientID, testIssuer, "jti-1", h.now)

	_, err := h.server.RequestClientCredentialsToken(context.Background(), server.ClientCredentialsTokenRequest{
		HTTP:                  server.FormRequest{Parameters: attestationClientCredentialsFormParams("accounts")},
		ClientAttestations:    []string{attestation},
		ClientAttestationPoPs: []string{pop},
		DPoPProofs:            []string{createDPoPProof(t, dpopKey, h.now)},
	})
	if err == nil {
		t.Fatalf("RequestClientCredentialsToken accepted an attestation naming an unregistered client")
	}
}

func TestRequestClientCredentialsToken_AttestationRejectsClientNotRegisteredForIt(t *testing.T) {
	// A client registered for private_key_jwt, not ClientAuthMethodAttestation,
	// must not be authenticatable via an attestation naming it — mirrors
	// authenticateClientViaAssertion's own symmetric check. Deliberately
	// NOT newHarnessWithClientCredentialsGrant: that harness leaves
	// AttestationBasedClientAuthentication false, which would make this
	// test pass for the wrong reason (already covered by
	// TestRequestClientCredentialsToken_AttestationRejectsWhenDisabled) —
	// this needs the switch on and the client registered for a
	// different method, to isolate the ClientAuthMethod check itself.
	attesterKey := generateKey(t)
	instanceKey := generateKey(t)
	dpopKey := generateKey(t)
	serverKey := generateKey(t)

	client, err := storage.NewRegisteredClient(storage.RegisteredClientConfig{
		ID: testClientID, RedirectURIs: []fapi.RegisteredRedirectURI{testRedirectURI},
		ClientAssertionAlgorithm: fapi.ES256, AllowedScopes: []string{"accounts"}, AllowsClientCredentialsGrant: true,
	})
	if err != nil {
		t.Fatalf("NewRegisteredClient: %v", err)
	}
	issuer, err := fapi.ParseIssuerURL(testIssuer)
	if err != nil {
		t.Fatalf("ParseIssuerURL: %v", err)
	}
	now := time.Now()
	serverKeyManager := &fakeKeyManager{key: serverKey, keyID: "as-key-1"}
	cfg := server.Config{
		Subjects: server.PublicSubjects(),
		Issuer:   issuer, Endpoints: testEndpoints(t), Profile: server.ProfileFAPISecurity,
		Algorithms: server.AlgorithmPolicy{
			ClientAssertion: server.AlgorithmSet{fapi.ES256}, RequestObject: server.AlgorithmSet{fapi.ES256},
			JARM: server.AlgorithmSet{fapi.ES256}, IDToken: server.AlgorithmSet{fapi.ES256},
			ClientAttestation: server.AlgorithmSet{fapi.ES256}, ClientAttestationPoP: server.AlgorithmSet{fapi.ES256},
		},
		Limits: server.Limits{
			PushedRequestLifetime: 90 * time.Second, MaxClientAssertionLifetime: time.Minute, MaxRequestObjectLifetime: time.Minute,
			InteractionLifetime: 5 * time.Minute, AuthorizationCodeLifetime: time.Minute, JARMResponseLifetime: time.Minute,
			AccessTokenLifetime: 5 * time.Minute, IDTokenLifetime: 5 * time.Minute, MaxIDTokenClaimsBytes: 4096, MaxAccessTokenClaimsBytes: 6144, RefreshTokenLifetime: 5 * time.Minute,
			MaxDPoPProofAge: time.Minute, MaxClockSkew: 5 * time.Second,
			MaxClientAttestationLifetime: time.Hour, MaxClientAttestationPoPAge: time.Minute,
		},
		Assurance: server.AssuranceDevelopment, ClientCredentialsGrant: true,
		AttestationBasedClientAuthentication: true,
	}
	deps := server.Dependencies{
		Clients:      &fakeClientRepository{clients: map[fapi.ClientID]storage.RegisteredClient{testClientID: client}},
		Transactions: &fakeTransactionStore{}, Grants: &fakeGrantStore{}, Replay: &fakeReplayStore{},
		ClientKeys: &fakeClientKeySource{keysByClient: map[fapi.ClientID][]keys.VerificationKey{
			testClientID: {{Algorithm: fapi.ES256, PublicKey: &attesterKey.PublicKey}},
		}},
		Keys: serverKeyManager, AccessTokens: server.JWTAccessTokens{Keys: serverKeyManager, Algorithm: fapi.ES256},
		Revocation: &fakeRevocationSink{}, Audit: &fakeAuditSink{}, Clock: fixedClock{now: now}, Random: rand.Reader,
		ClientCertificateTrust: server.NoClientCertificateChainTrust{},
		AttesterTrust:          registeredAttesterTrust(fapi.ES256, &attesterKey.PublicKey),
	}
	srv, err := server.New(cfg, deps)
	if err != nil {
		t.Fatalf("server.New: %v", err)
	}

	attestation := createAttestationHeader(t, attesterKey, testClientID.String(), &instanceKey.PublicKey, now, time.Hour)
	pop := createAttestationPoPHeader(t, instanceKey, testClientID.String(), testIssuer, "jti-1", now)

	_, err = srv.RequestClientCredentialsToken(context.Background(), server.ClientCredentialsTokenRequest{
		HTTP:                  server.FormRequest{Parameters: attestationClientCredentialsFormParams("accounts")},
		ClientAttestations:    []string{attestation},
		ClientAttestationPoPs: []string{pop},
		DPoPProofs:            []string{createDPoPProof(t, dpopKey, now)},
	})
	if err == nil {
		t.Fatalf("RequestClientCredentialsToken authenticated a private_key_jwt-registered client via attestation")
	}
}

func TestRequestClientCredentialsToken_AttestationRejectsDisallowedAttestationAlgorithm(t *testing.T) {
	// The client is registered to use EdDSA for its Client Attestation,
	// but the server-wide Algorithms.ClientAttestation allow-list only
	// permits ES256 — exercises that operator-override check
	// independent of the client's own (internally consistent)
	// registration, the same relationship AlgorithmPolicy.ClientAssertion
	// has with a client's own ClientAssertionAlgorithm.
	attesterKey := generateKey(t)
	instanceKey := generateKey(t)
	dpopKey := generateKey(t)
	serverKey := generateKey(t)
	// The attester's registered EdDSA key: New refuses one that doesn't
	// suit its algorithm.
	attesterEdKey, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}

	client, err := storage.NewRegisteredClient(storage.RegisteredClientConfig{
		ID: testClientID, RedirectURIs: []fapi.RegisteredRedirectURI{testRedirectURI},
		ClientAuthMethod: storage.ClientAuthMethodAttestation, ExpectedAttesterIssuer: testAttesterIssuer,
		ClientAttestationAlgorithm: fapi.EdDSA, AllowedScopes: []string{"accounts"}, AllowsClientCredentialsGrant: true,
	})
	if err != nil {
		t.Fatalf("NewRegisteredClient: %v", err)
	}
	issuer, err := fapi.ParseIssuerURL(testIssuer)
	if err != nil {
		t.Fatalf("ParseIssuerURL: %v", err)
	}
	now := time.Now()
	serverKeyManager := &fakeKeyManager{key: serverKey, keyID: "as-key-1"}
	cfg := server.Config{
		Subjects: server.PublicSubjects(),
		Issuer:   issuer, Endpoints: testEndpoints(t), Profile: server.ProfileFAPISecurity,
		Algorithms: server.AlgorithmPolicy{
			ClientAssertion: server.AlgorithmSet{fapi.ES256}, RequestObject: server.AlgorithmSet{fapi.ES256},
			JARM: server.AlgorithmSet{fapi.ES256}, IDToken: server.AlgorithmSet{fapi.ES256},
			// Deliberately does not include fapi.EdDSA.
			ClientAttestation: server.AlgorithmSet{fapi.ES256}, ClientAttestationPoP: server.AlgorithmSet{fapi.ES256},
		},
		Limits: server.Limits{
			PushedRequestLifetime: 90 * time.Second, MaxClientAssertionLifetime: time.Minute, MaxRequestObjectLifetime: time.Minute,
			InteractionLifetime: 5 * time.Minute, AuthorizationCodeLifetime: time.Minute, JARMResponseLifetime: time.Minute,
			AccessTokenLifetime: 5 * time.Minute, IDTokenLifetime: 5 * time.Minute, MaxIDTokenClaimsBytes: 4096, MaxAccessTokenClaimsBytes: 6144, RefreshTokenLifetime: 5 * time.Minute,
			MaxDPoPProofAge: time.Minute, MaxClockSkew: 5 * time.Second,
			MaxClientAttestationLifetime: time.Hour, MaxClientAttestationPoPAge: time.Minute,
		},
		Assurance: server.AssuranceDevelopment, ClientCredentialsGrant: true,
		AttestationBasedClientAuthentication: true,
	}
	deps := server.Dependencies{
		Clients:      &fakeClientRepository{clients: map[fapi.ClientID]storage.RegisteredClient{testClientID: client}},
		Transactions: &fakeTransactionStore{}, Grants: &fakeGrantStore{}, Replay: &fakeReplayStore{},
		ClientKeys: &fakeClientKeySource{keysByClient: map[fapi.ClientID][]keys.VerificationKey{
			testClientID: {{Algorithm: fapi.EdDSA, PublicKey: &attesterKey.PublicKey}},
		}},
		Keys: serverKeyManager, AccessTokens: server.JWTAccessTokens{Keys: serverKeyManager, Algorithm: fapi.ES256},
		Revocation: &fakeRevocationSink{}, Audit: &fakeAuditSink{}, Clock: fixedClock{now: now}, Random: rand.Reader,
		ClientCertificateTrust: server.NoClientCertificateChainTrust{},
		AttesterTrust:          registeredAttesterTrust(fapi.EdDSA, attesterEdKey),
	}
	srv, err := server.New(cfg, deps)
	if err != nil {
		t.Fatalf("server.New: %v", err)
	}

	attestation := createAttestationHeader(t, attesterKey, testClientID.String(), &instanceKey.PublicKey, now, time.Hour)
	pop := createAttestationPoPHeader(t, instanceKey, testClientID.String(), testIssuer, "jti-1", now)

	_, err = srv.RequestClientCredentialsToken(context.Background(), server.ClientCredentialsTokenRequest{
		HTTP:                  server.FormRequest{Parameters: attestationClientCredentialsFormParams("accounts")},
		ClientAttestations:    []string{attestation},
		ClientAttestationPoPs: []string{pop},
		DPoPProofs:            []string{createDPoPProof(t, dpopKey, now)},
	})
	if err == nil {
		t.Fatalf("RequestClientCredentialsToken accepted a client attestation algorithm the server-wide policy disallows")
	}
}

func TestRequestClientCredentialsToken_AttestationRejectsWrongAttesterKeySignature(t *testing.T) {
	attesterKey := generateKey(t)
	wrongKey := generateKey(t) // registered in deps.ClientKeys, but not what actually signs the attestation below
	instanceKey := generateKey(t)
	dpopKey := generateKey(t)
	h := newHarnessWithAttestationClientCredentials(t, attesterKey)

	// Signed by a key the harness's ClientKeySource has no record of at
	// all under this ClientID (as opposed to
	// TestRequestClientCredentialsToken_AttestationRejectsWrongAttesterIssuer,
	// which is signed by attesterKey but claims a different iss) — the
	// resolved key (attesterKey's own) is found, but the signature
	// doesn't verify against it.
	attestation := createAttestationHeader(t, wrongKey, testClientID.String(), &instanceKey.PublicKey, h.now, time.Hour)
	pop := createAttestationPoPHeader(t, instanceKey, testClientID.String(), testIssuer, "jti-1", h.now)

	_, err := h.server.RequestClientCredentialsToken(context.Background(), server.ClientCredentialsTokenRequest{
		HTTP:                  server.FormRequest{Parameters: attestationClientCredentialsFormParams("accounts")},
		ClientAttestations:    []string{attestation},
		ClientAttestationPoPs: []string{pop},
		DPoPProofs:            []string{createDPoPProof(t, dpopKey, h.now)},
	})
	if err == nil {
		t.Fatalf("RequestClientCredentialsToken accepted a signature that doesn't verify against the resolved attester key")
	}
}

func TestRequestClientCredentialsToken_AttestationRejectsNoAttesterKeyRegistered(t *testing.T) {
	// Distinct from the wrong-signature case above: here
	// deps.ClientKeys has no key at all registered for testClientID, so
	// resolveClientKey itself fails before any signature is checked.
	attesterKey := generateKey(t)
	instanceKey := generateKey(t)
	dpopKey := generateKey(t)
	serverKey := generateKey(t)

	client, err := storage.NewRegisteredClient(storage.RegisteredClientConfig{
		ID: testClientID, RedirectURIs: []fapi.RegisteredRedirectURI{testRedirectURI},
		ClientAuthMethod: storage.ClientAuthMethodAttestation, ExpectedAttesterIssuer: testAttesterIssuer,
		ClientAttestationAlgorithm: fapi.ES256, AllowedScopes: []string{"accounts"}, AllowsClientCredentialsGrant: true,
	})
	if err != nil {
		t.Fatalf("NewRegisteredClient: %v", err)
	}
	issuer, err := fapi.ParseIssuerURL(testIssuer)
	if err != nil {
		t.Fatalf("ParseIssuerURL: %v", err)
	}
	now := time.Now()
	serverKeyManager := &fakeKeyManager{key: serverKey, keyID: "as-key-1"}
	cfg := server.Config{
		Subjects: server.PublicSubjects(),
		Issuer:   issuer, Endpoints: testEndpoints(t), Profile: server.ProfileFAPISecurity,
		Algorithms: server.AlgorithmPolicy{
			ClientAssertion: server.AlgorithmSet{fapi.ES256}, RequestObject: server.AlgorithmSet{fapi.ES256},
			JARM: server.AlgorithmSet{fapi.ES256}, IDToken: server.AlgorithmSet{fapi.ES256},
			ClientAttestation: server.AlgorithmSet{fapi.ES256}, ClientAttestationPoP: server.AlgorithmSet{fapi.ES256},
		},
		Limits: server.Limits{
			PushedRequestLifetime: 90 * time.Second, MaxClientAssertionLifetime: time.Minute, MaxRequestObjectLifetime: time.Minute,
			InteractionLifetime: 5 * time.Minute, AuthorizationCodeLifetime: time.Minute, JARMResponseLifetime: time.Minute,
			AccessTokenLifetime: 5 * time.Minute, IDTokenLifetime: 5 * time.Minute, MaxIDTokenClaimsBytes: 4096, MaxAccessTokenClaimsBytes: 6144, RefreshTokenLifetime: 5 * time.Minute,
			MaxDPoPProofAge: time.Minute, MaxClockSkew: 5 * time.Second,
			MaxClientAttestationLifetime: time.Hour, MaxClientAttestationPoPAge: time.Minute,
		},
		Assurance: server.AssuranceDevelopment, ClientCredentialsGrant: true,
		AttestationBasedClientAuthentication: true,
	}
	deps := server.Dependencies{
		Clients:      &fakeClientRepository{clients: map[fapi.ClientID]storage.RegisteredClient{testClientID: client}},
		Transactions: &fakeTransactionStore{}, Grants: &fakeGrantStore{}, Replay: &fakeReplayStore{},
		// No entry for testClientID at all.
		ClientKeys: &fakeClientKeySource{keysByClient: map[fapi.ClientID][]keys.VerificationKey{}},
		Keys:       serverKeyManager, AccessTokens: server.JWTAccessTokens{Keys: serverKeyManager, Algorithm: fapi.ES256},
		Revocation: &fakeRevocationSink{}, Audit: &fakeAuditSink{}, Clock: fixedClock{now: now}, Random: rand.Reader,
		ClientCertificateTrust: server.NoClientCertificateChainTrust{},
		AttesterTrust:          server.RegisteredAttesterKeys{Keys: &keys.StaticAttesterKeys{}},
	}
	srv, err := server.New(cfg, deps)
	if err != nil {
		t.Fatalf("server.New: %v", err)
	}

	attestation := createAttestationHeader(t, attesterKey, testClientID.String(), &instanceKey.PublicKey, now, time.Hour)
	pop := createAttestationPoPHeader(t, instanceKey, testClientID.String(), testIssuer, "jti-1", now)

	_, err = srv.RequestClientCredentialsToken(context.Background(), server.ClientCredentialsTokenRequest{
		HTTP:                  server.FormRequest{Parameters: attestationClientCredentialsFormParams("accounts")},
		ClientAttestations:    []string{attestation},
		ClientAttestationPoPs: []string{pop},
		DPoPProofs:            []string{createDPoPProof(t, dpopKey, now)},
	})
	if err == nil {
		t.Fatalf("RequestClientCredentialsToken accepted an attestation when no attester key is registered for this client at all")
	}
}

func TestRequestClientCredentialsToken_AttestationRejectsDisallowedPoPAlgorithm(t *testing.T) {
	// ed25519 is a valid signature algorithm this module supports in
	// general, but this harness's Algorithms.ClientAttestationPoP only
	// permits ES256 — the PoP here is signed with a different (but
	// otherwise valid) algorithm to exercise that server-wide allow-list
	// check specifically, independent of any per-client registration
	// (ClientAttestationPoP has no per-client algorithm field at all —
	// see storage.RegisteredClient's own doc comment for why).
	attesterKey := generateKey(t)
	instanceKey := generateKey(t)
	dpopKey := generateKey(t)
	h := newHarnessWithAttestationClientCredentials(t, attesterKey)

	attestation := createAttestationHeader(t, attesterKey, testClientID.String(), &instanceKey.PublicKey, h.now, time.Hour)

	popPayload, err := json.Marshal(map[string]any{
		"iss": testClientID.String(), "aud": testIssuer, "jti": "jti-1", "iat": h.now.Unix(),
	})
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	_, edKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate ed25519 key: %v", err)
	}
	pop, err := jose.Sign(edKey, jose.Header{Algorithm: fapi.EdDSA, Type: clientattestation.PoPTypHeader}, popPayload)
	if err != nil {
		t.Fatalf("Sign: %v", err)
	}

	_, err = h.server.RequestClientCredentialsToken(context.Background(), server.ClientCredentialsTokenRequest{
		HTTP:                  server.FormRequest{Parameters: attestationClientCredentialsFormParams("accounts")},
		ClientAttestations:    []string{attestation},
		ClientAttestationPoPs: []string{pop},
		DPoPProofs:            []string{createDPoPProof(t, dpopKey, h.now)},
	})
	if err == nil {
		t.Fatalf("RequestClientCredentialsToken accepted a PoP signed with a disallowed algorithm")
	}
}

// TestAttestationWithClientAssertionRefused covers RFC 6749 §2.3's one
// client authentication method per request: attestation headers plus a
// client_assertion (or just its client_assertion_type) are refused with
// invalid_request, rather than authenticated as the attested client
// with the assertion ignored.
func TestAttestationWithClientAssertionRefused(t *testing.T) {
	for name, extra := range map[string][]server.FormParameter{
		"assertion and type": {
			formParam("client_assertion_type", "urn:ietf:params:oauth:client-assertion-type:jwt-bearer"),
			formParam("client_assertion", "x.y.z"),
		},
		"assertion only": {formParam("client_assertion", "x.y.z")},
		"type only":      {formParam("client_assertion_type", "urn:ietf:params:oauth:client-assertion-type:jwt-bearer")},
	} {
		t.Run(name, func(t *testing.T) {
			attesterKey := generateKey(t)
			instanceKey := generateKey(t)
			h := newHarnessWithAttestationClientCredentials(t, attesterKey)
			attestation := createAttestationHeader(t, attesterKey, testClientID.String(), &instanceKey.PublicKey, h.now, time.Hour)
			pop := createAttestationPoPHeader(t, instanceKey, testClientID.String(), testIssuer, "jti-1", h.now)
			_, err := h.server.RequestClientCredentialsToken(context.Background(), server.ClientCredentialsTokenRequest{
				HTTP:                  server.FormRequest{Parameters: append(attestationClientCredentialsFormParams("accounts"), extra...)},
				ClientAttestations:    []string{attestation},
				ClientAttestationPoPs: []string{pop},
				DPoPProofs:            []string{createDPoPProof(t, generateKey(t), h.now)},
			})
			if code := serverErrorCode(t, err); code != server.ErrorInvalidRequest {
				t.Fatalf("RequestClientCredentialsToken code %q, want invalid_request", code)
			}
			checkAttestationCombinedDescription(t, err)
		})
	}
}

// checkAttestationCombinedDescription checks err's error_description
// says why: an attestation as an additional signal beside another
// client authentication method (draft-12 §7.6) isn't supported.
func checkAttestationCombinedDescription(t *testing.T, err error) {
	t.Helper()
	var srvErr *server.Error
	if !errors.As(err, &srvErr) {
		t.Fatalf("error %v is not a *server.Error", err)
	}
	const want = "a client attestation cannot be combined with another client authentication method"
	if got := srvErr.PublicDescription(); got != want {
		t.Fatalf("error_description = %q, want %q", got, want)
	}
}

// TestAuthenticateAttestedClientWithClientAssertionRefused is
// TestAttestationWithClientAssertionRefused for AuthenticateAttestedClient,
// given a request from TokenEndpointRequest.AttestedClientAuthentication.
func TestAuthenticateAttestedClientWithClientAssertionRefused(t *testing.T) {
	attesterKey := generateKey(t)
	h := newHarnessWithAttestationClientCredentials(t, attesterKey)
	instance := generateKey(t)
	header := dpopHeader(dpopProofAt(t, generateKey(t), testTokenEndpoint, "", h.now))
	header.Set("OAuth-Client-Attestation", draft12Attestation(t, attesterKey, nil, &instance.PublicKey, h.now, time.Hour))
	header.Set("OAuth-Client-Attestation-PoP", draft12PoP(t, instance, testIssuer, h.now, nil))
	form := preAuthorizedForm()
	form.Set("client_assertion_type", "urn:ietf:params:oauth:client-assertion-type:jwt-bearer")
	form.Set("client_assertion", "x.y.z")
	req := extensionTokenRequest(t, form, header, nil)
	_, err := h.server.AuthenticateAttestedClient(context.Background(), req.AttestedClientAuthentication())
	if code := serverErrorCode(t, err); code != server.ErrorInvalidRequest {
		t.Fatalf("AuthenticateAttestedClient code %q, want invalid_request", code)
	}
	checkAttestationCombinedDescription(t, err)
}
