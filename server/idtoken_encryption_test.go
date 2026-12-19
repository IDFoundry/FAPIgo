package server_test

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"testing"
	"time"

	fapi "go.idfoundry.dev/fapigo"
	"go.idfoundry.dev/fapigo/internal/jwe"
	"go.idfoundry.dev/fapigo/internal/token"
	"go.idfoundry.dev/fapigo/keys"
	"go.idfoundry.dev/fapigo/server"
	"go.idfoundry.dev/fapigo/storage"
)

// fakeClientEncryptionKeys is a keys.ClientEncryptionKeySource backed by
// a fixed map, mirroring fakeClientKeySource's shape for the
// verification side.
type fakeClientEncryptionKeys struct {
	keysByClient map[fapi.ClientID][]keys.ClientEncryptionKey
	err          error
}

func (f *fakeClientEncryptionKeys) ResolveEncryptionKeys(_ context.Context, req keys.ClientEncryptionKeyRequest) (keys.ClientEncryptionKeySet, error) {
	if f.err != nil {
		return keys.ClientEncryptionKeySet{}, f.err
	}
	return keys.ClientEncryptionKeySet{Keys: f.keysByClient[req.ClientID]}, nil
}

// newHarnessWithIDTokenEncryption mirrors newHarness but registers the
// client for encrypted ID tokens (storage.RegisteredClient's own
// IDTokenEncryptionKeyManagement/ContentEncryption) and lets a test
// control the server-wide allow-list and ClientEncryptionKeys
// dependency independently — for exercising encryptIDToken's own
// checks, which the common-case newHarness callers never touch. Each
// of mutate, if any, adjusts the server's Config before New.
func newHarnessWithIDTokenEncryption(t *testing.T, serverKeyManagement server.KeyManagementAlgorithmSet, serverContentEncryption server.ContentEncryptionAlgorithmSet, clientEncryptionKeys keys.ClientEncryptionKeySource, mutate ...func(*server.Config)) harness {
	t.Helper()
	now := time.Now()
	key := generateKey(t)
	serverKey := generateKey(t)

	client := idTokenEncryptionClient(t, fapi.RSAOAEP256, fapi.A256GCM)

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
			ClientAssertion:                    server.AlgorithmSet{fapi.ES256},
			RequestObject:                      server.AlgorithmSet{fapi.ES256},
			JARM:                               server.AlgorithmSet{fapi.ES256},
			IDToken:                            server.AlgorithmSet{fapi.ES256},
			IDTokenEncryptionKeyManagement:     serverKeyManagement,
			IDTokenEncryptionContentEncryption: serverContentEncryption,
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
	audit := &fakeAuditSink{}
	clients := &fakeClientRepository{clients: map[fapi.ClientID]storage.RegisteredClient{testClientID: client}}
	grants := &fakeGrantStore{}
	deps := server.Dependencies{
		Clients:      clients,
		Transactions: &fakeTransactionStore{},
		Grants:       grants,
		Replay:       &fakeReplayStore{},
		ClientKeys: &fakeClientKeySource{keysByClient: map[fapi.ClientID][]keys.VerificationKey{
			testClientID: {{Algorithm: fapi.ES256, PublicKey: &key.PublicKey}},
		}},
		ClientEncryptionKeys:   clientEncryptionKeys,
		Keys:                   serverKeyManager,
		AccessTokens:           server.JWTAccessTokens{Keys: serverKeyManager, Algorithm: fapi.ES256},
		Revocation:             &fakeRevocationSink{},
		ClientCertificateTrust: server.NoClientCertificateChainTrust{},
		Audit:                  audit,
		Clock:                  fixedClock{now: now},
		Random:                 rand.Reader,
	}
	for _, m := range mutate {
		m(&cfg)
	}
	srv, err := server.New(cfg, deps)
	if err != nil {
		t.Fatalf("server.New: %v", err)
	}
	return harness{server: srv, clients: clients, grants: grants, key: key, serverKey: serverKey, now: now, audit: audit, cfg: cfg, deps: deps}
}

// idTokenEncryptionClient is newHarnessWithIDTokenEncryption's client,
// registered for ID tokens encrypted with keyManagement and
// contentEncryption — or, both zero, for unencrypted ones.
func idTokenEncryptionClient(t *testing.T, keyManagement fapi.KeyManagementAlgorithm, contentEncryption fapi.ContentEncryptionAlgorithm) storage.RegisteredClient {
	t.Helper()
	client, err := storage.NewRegisteredClient(storage.RegisteredClientConfig{
		ID:                                 testClientID,
		RedirectURIs:                       []fapi.RegisteredRedirectURI{testRedirectURI},
		ClientAssertionAlgorithm:           fapi.ES256,
		AllowedScopes:                      []string{"openid", "accounts", "offline_access"},
		IDTokenEncryptionKeyManagement:     keyManagement,
		IDTokenEncryptionContentEncryption: contentEncryption,
	})
	if err != nil {
		t.Fatalf("NewRegisteredClient: %v", err)
	}
	return client
}

// authorizeBeforeIDTokenEncryption authorizes h's client for scope while
// it's registered for unencrypted ID tokens, which the pushed
// authorization request's own check of its encryption pair passes, then
// registers it again for its harness's pair, RSA-OAEP-256 with A256GCM,
// as a change of registration between the request and the token
// request would: only the check made when the ID token is issued can
// then find a pair the server doesn't encrypt with.
func authorizeBeforeIDTokenEncryption(t *testing.T, h harness, scope []string) string {
	t.Helper()
	h.clients.clients[testClientID] = idTokenEncryptionClient(t, 0, 0)
	code := completeSuccessfulAuthorization(t, h, scope)
	h.clients.clients[testClientID] = idTokenEncryptionClient(t, fapi.RSAOAEP256, fapi.A256GCM)
	return code
}

// TestExchangeAuthorizationCodeIssuesEncryptedIDToken confirms that,
// once a client is registered for encrypted ID tokens and the server
// allows the algorithm pair, ExchangeAuthorizationCode's ID token comes
// back as a JWE (not a bare signed JWT), decrypts to a nested JWT
// (cty="JWT", OIDC Core §10.2), and the nested JWT verifies and carries
// the expected claims — sign-then-encrypt end to end.
func TestExchangeAuthorizationCodeIssuesEncryptedIDToken(t *testing.T) {
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("rsa.GenerateKey: %v", err)
	}
	encKeys := &fakeClientEncryptionKeys{keysByClient: map[fapi.ClientID][]keys.ClientEncryptionKey{
		testClientID: {{KeyID: "enc-key-1", Algorithm: fapi.RSAOAEP256, PublicKey: &rsaKey.PublicKey}},
	}}
	h := newHarnessWithIDTokenEncryption(t,
		server.KeyManagementAlgorithmSet{fapi.RSAOAEP256},
		server.ContentEncryptionAlgorithmSet{fapi.A256GCM},
		encKeys,
	)
	code := completeSuccessfulAuthorization(t, h, []string{"openid", "accounts"})

	result, err := h.server.ExchangeAuthorizationCode(context.Background(), server.AuthorizationCodeExchangeRequest{
		HTTP:       server.FormRequest{Parameters: exchangeFormParams(h.clientAssertion(t), code, testRedirectURI, testCodeVerifier)},
		DPoPProofs: []string{createDPoPProof(t, generateKey(t), h.now)},
	})
	if err != nil {
		t.Fatalf("ExchangeAuthorizationCode: %v", err)
	}
	if !result.HasIDToken || result.IDToken.Reveal() == "" {
		t.Fatalf("expected an ID token since scope included openid")
	}

	decrypted, err := jwe.Decrypt(context.Background(), jwe.DecryptRequest{
		Algorithm: fapi.RSAOAEP256, Encryption: fapi.A256GCM,
		RecipientKey: rsaKey,
		Compact:      result.IDToken.Reveal(),
	})
	if err != nil {
		t.Fatalf("jwe.Decrypt: %v", err)
	}
	if decrypted.Header.ContentType != "JWT" {
		t.Fatalf("ContentType = %q, want %q", decrypted.Header.ContentType, "JWT")
	}
	if decrypted.Header.KeyID != "enc-key-1" {
		t.Fatalf("KeyID = %q, want %q", decrypted.Header.KeyID, "enc-key-1")
	}

	parsedIDT, err := token.ParseIDToken(string(decrypted.Plaintext))
	if err != nil {
		t.Fatalf("ParseIDToken: %v", err)
	}
	validatedIDT, err := parsedIDT.Validate(&h.serverKey.PublicKey, token.IDTokenValidatePolicy{
		ExpectedIssuer: testIssuer, ExpectedAudience: testClientID.String(),
		Algorithm: fapi.ES256, Now: h.now, MaxLifetime: 10 * time.Minute,
		AccessToken: result.AccessToken.Reveal(),
	})
	if err != nil {
		t.Fatalf("Validate ID token: %v", err)
	}
	if validatedIDT.Subject != "user-1" {
		t.Fatalf("id token Subject = %q, want %q", validatedIDT.Subject, "user-1")
	}
}

// TestIDTokenEncryptionSkipsKeysForOtherAlgorithms: from a client key
// set mixing algorithms, the ID token is encrypted to the key for the
// registered key-management algorithm, not merely the first key listed.
func TestIDTokenEncryptionSkipsKeysForOtherAlgorithms(t *testing.T) {
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("rsa.GenerateKey: %v", err)
	}
	encKeys := &fakeClientEncryptionKeys{keysByClient: map[fapi.ClientID][]keys.ClientEncryptionKey{
		testClientID: {
			{KeyID: "enc-ec", Algorithm: fapi.ECDHESA256KW, PublicKey: &generateKey(t).PublicKey},
			{KeyID: "enc-rsa", Algorithm: fapi.RSAOAEP256, PublicKey: &rsaKey.PublicKey},
		},
	}}
	h := newHarnessWithIDTokenEncryption(t,
		server.KeyManagementAlgorithmSet{fapi.RSAOAEP256},
		server.ContentEncryptionAlgorithmSet{fapi.A256GCM},
		encKeys,
	)
	code := completeSuccessfulAuthorization(t, h, []string{"openid", "accounts"})

	result, err := h.server.ExchangeAuthorizationCode(context.Background(), server.AuthorizationCodeExchangeRequest{
		HTTP:       server.FormRequest{Parameters: exchangeFormParams(h.clientAssertion(t), code, testRedirectURI, testCodeVerifier)},
		DPoPProofs: []string{createDPoPProof(t, generateKey(t), h.now)},
	})
	if err != nil {
		t.Fatalf("ExchangeAuthorizationCode: %v", err)
	}
	decrypted, err := jwe.Decrypt(context.Background(), jwe.DecryptRequest{
		Algorithm: fapi.RSAOAEP256, Encryption: fapi.A256GCM,
		RecipientKey: rsaKey,
		Compact:      result.IDToken.Reveal(),
	})
	if err != nil {
		t.Fatalf("jwe.Decrypt: %v", err)
	}
	if decrypted.Header.KeyID != "enc-rsa" {
		t.Fatalf("KeyID = %q, want enc-rsa", decrypted.Header.KeyID)
	}
}

// TestRefreshAccessTokenIssuesEncryptedIDToken confirms the refresh
// grant's ID token issuance (server/refresh.go), a second call site
// sharing issueIDToken with ExchangeAuthorizationCode, also encrypts —
// this is a distinct code path, not exercised by the exchange-side
// test above.
func TestRefreshAccessTokenIssuesEncryptedIDToken(t *testing.T) {
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("rsa.GenerateKey: %v", err)
	}
	encKeys := &fakeClientEncryptionKeys{keysByClient: map[fapi.ClientID][]keys.ClientEncryptionKey{
		testClientID: {{KeyID: "enc-key-1", Algorithm: fapi.RSAOAEP256, PublicKey: &rsaKey.PublicKey}},
	}}
	h := newHarnessWithIDTokenEncryption(t,
		server.KeyManagementAlgorithmSet{fapi.RSAOAEP256},
		server.ContentEncryptionAlgorithmSet{fapi.A256GCM},
		encKeys,
	)
	first, dpopKey := exchangeForTokensWithOfflineAccess(t, h)

	result, err := h.server.RefreshAccessToken(context.Background(), server.RefreshTokenRequest{
		HTTP:       server.FormRequest{Parameters: refreshFormParams(h.clientAssertion(t), first.RefreshToken.Reveal(), "")},
		DPoPProofs: []string{createDPoPProof(t, dpopKey, h.now)},
	})
	if err != nil {
		t.Fatalf("RefreshAccessToken: %v", err)
	}
	if !result.HasIDToken || result.IDToken.Reveal() == "" {
		t.Fatalf("expected an ID token since scope included openid")
	}

	decrypted, err := jwe.Decrypt(context.Background(), jwe.DecryptRequest{
		Algorithm: fapi.RSAOAEP256, Encryption: fapi.A256GCM,
		RecipientKey: rsaKey,
		Compact:      result.IDToken.Reveal(),
	})
	if err != nil {
		t.Fatalf("jwe.Decrypt: %v", err)
	}
	if decrypted.Header.ContentType != "JWT" {
		t.Fatalf("ContentType = %q, want %q", decrypted.Header.ContentType, "JWT")
	}
}

// TestExchangeAuthorizationCodeRejectsIDTokenEncryptionNotPermittedByServer
// covers the downgrade-relevant misconfiguration case: a client
// registered for encrypted ID tokens, but the operator's server-wide
// allow-list doesn't include the algorithm — encryptIDToken must fail
// the exchange rather than silently falling back to a bare signed JWT.
// The pushed authorization request refuses such a client up front
// (TestIDTokenEncryptionPairCheckedBeforeTheEndUser); this one registers
// for the pair only after its request, so only the check made at
// issuance can find it.
func TestExchangeAuthorizationCodeRejectsIDTokenEncryptionNotPermittedByServer(t *testing.T) {
	h := newHarnessWithIDTokenEncryption(t, nil, nil, nil)
	code := authorizeBeforeIDTokenEncryption(t, h, []string{"openid", "accounts"})

	_, err := h.server.ExchangeAuthorizationCode(context.Background(), server.AuthorizationCodeExchangeRequest{
		HTTP:       server.FormRequest{Parameters: exchangeFormParams(h.clientAssertion(t), code, testRedirectURI, testCodeVerifier)},
		DPoPProofs: []string{createDPoPProof(t, generateKey(t), h.now)},
	})
	if err == nil {
		t.Fatalf("ExchangeAuthorizationCode(server disallows configured encryption) = nil error, want error")
	}
	if code := serverErrorCode(t, err); code != server.ErrorServerError {
		t.Fatalf("error code = %q, want %q", code, server.ErrorServerError)
	}
}

// TestExchangeAuthorizationCodeRejectsIDTokenContentEncryptionNotPermittedByServer
// is the content-encryption half of the case above: the client's
// key-management algorithm is enabled and its key resolves, but its
// registered "enc" (A256GCM) isn't in the server-wide allow-list, so
// the exchange fails rather than encrypting with it. As above, the
// client registers for the pair after its request.
func TestExchangeAuthorizationCodeRejectsIDTokenContentEncryptionNotPermittedByServer(t *testing.T) {
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("rsa.GenerateKey: %v", err)
	}
	encKeys := &fakeClientEncryptionKeys{keysByClient: map[fapi.ClientID][]keys.ClientEncryptionKey{
		testClientID: {{KeyID: "enc-key-1", Algorithm: fapi.RSAOAEP256, PublicKey: &rsaKey.PublicKey}},
	}}
	h := newHarnessWithIDTokenEncryption(t,
		server.KeyManagementAlgorithmSet{fapi.RSAOAEP256},
		server.ContentEncryptionAlgorithmSet{fapi.A256CBCHS512},
		encKeys,
	)
	code := authorizeBeforeIDTokenEncryption(t, h, []string{"openid", "accounts"})

	_, err = h.server.ExchangeAuthorizationCode(context.Background(), server.AuthorizationCodeExchangeRequest{
		HTTP:       server.FormRequest{Parameters: exchangeFormParams(h.clientAssertion(t), code, testRedirectURI, testCodeVerifier)},
		DPoPProofs: []string{createDPoPProof(t, generateKey(t), h.now)},
	})
	if err == nil {
		t.Fatalf("ExchangeAuthorizationCode(server disallows configured enc) = nil error, want error")
	}
	if code := serverErrorCode(t, err); code != server.ErrorServerError {
		t.Fatalf("error code = %q, want %q", code, server.ErrorServerError)
	}
}

// TestExchangeAuthorizationCodeRejectsIDTokenEncryptionKeyResolutionFailure
// covers the ClientEncryptionKeySource returning no matching key —
// e.g. a client mid-rotation with no key registered yet for the
// algorithm it declared.
func TestExchangeAuthorizationCodeRejectsIDTokenEncryptionKeyResolutionFailure(t *testing.T) {
	encKeys := &fakeClientEncryptionKeys{keysByClient: map[fapi.ClientID][]keys.ClientEncryptionKey{}}
	h := newHarnessWithIDTokenEncryption(t,
		server.KeyManagementAlgorithmSet{fapi.RSAOAEP256},
		server.ContentEncryptionAlgorithmSet{fapi.A256GCM},
		encKeys,
	)
	code := completeSuccessfulAuthorization(t, h, []string{"openid", "accounts"})

	_, err := h.server.ExchangeAuthorizationCode(context.Background(), server.AuthorizationCodeExchangeRequest{
		HTTP:       server.FormRequest{Parameters: exchangeFormParams(h.clientAssertion(t), code, testRedirectURI, testCodeVerifier)},
		DPoPProofs: []string{createDPoPProof(t, generateKey(t), h.now)},
	})
	if err == nil {
		t.Fatalf("ExchangeAuthorizationCode(no matching encryption key) = nil error, want error")
	}
	if code := serverErrorCode(t, err); code != server.ErrorServerError {
		t.Fatalf("error code = %q, want %q", code, server.ErrorServerError)
	}
}
