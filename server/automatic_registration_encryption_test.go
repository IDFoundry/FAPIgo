package server_test

import (
	"context"
	"crypto"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"strings"
	"testing"
	"time"

	fapi "go.idfoundry.dev/fapigo"
	"go.idfoundry.dev/fapigo/federation"
	"go.idfoundry.dev/fapigo/internal/jose"
	"go.idfoundry.dev/fapigo/internal/jwe"
	"go.idfoundry.dev/fapigo/internal/token"
	"go.idfoundry.dev/fapigo/keys"
	"go.idfoundry.dev/fapigo/server"
	"go.idfoundry.dev/fapigo/storage"
)

// TestAutomaticRegistrationRefusesEncryptionNotOffered: New passes the
// server's ID token and UserInfo encryption sets to automatic
// registration, so a federated Relying Party asking for either response
// encrypted with a pair outside them fails to register — its pushed
// authorization request is answered invalid_client, and
// OnResolutionFailure names the parameter — before any end user is
// asked anything, rather than registering and failing at every token
// request once its code is spent. With the pair in the sets it
// registers.
func TestAutomaticRegistrationRefusesEncryptionNotOffered(t *testing.T) {
	for _, tc := range []struct {
		name    string
		param   string
		offered bool
	}{
		{"ID token, not offered", "id_token", false},
		{"ID token, offered", "id_token", true},
		{"UserInfo, not offered", "userinfo", false},
		{"UserInfo, offered", "userinfo", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := setupAutomaticRegistrationFixtureWithKeys(t, testRedirectURI, []json.RawMessage{
				encryptionJWKFor(t, newECDHKey(t).PublicKey(), fapi.ECDHESA256KW, "rp-enc"),
			}, map[string]any{
				tc.param + "_encrypted_response_alg": "ECDH-ES+A256KW",
				tc.param + "_encrypted_response_enc": "A256GCM",
			})
			var failure error
			srv := newAutomaticRegistrationTestServer(t, f, func(cfg *server.Config, deps *server.Dependencies) {
				cfg.AutomaticRegistration.OnResolutionFailure = func(_ context.Context, _ fapi.ClientID, err error) { failure = err }
				if tc.offered {
					km, ce := server.KeyManagementAlgorithmSet{fapi.ECDHESA256KW}, server.ContentEncryptionAlgorithmSet{fapi.A256GCM}
					cfg.Algorithms.IDTokenEncryptionKeyManagement, cfg.Algorithms.IDTokenEncryptionContentEncryption = km, ce
					cfg.Algorithms.UserInfoEncryptionKeyManagement, cfg.Algorithms.UserInfoEncryptionContentEncryption = km, ce
					deps.ClientEncryptionKeys = &fakeClientEncryptionKeys{}
				}
			})
			want := ""
			if !tc.offered {
				want = tc.param + "_encrypted_response_alg ECDH-ES+A256KW is not one this OP encrypts"
			}
			checkRegistersOrFails(t, srv, f, &failure, want)
		})
	}
}

// newECDHKey is a new P-256 key to encrypt to.
func newECDHKey(t *testing.T) *ecdh.PrivateKey {
	t.Helper()
	key, err := ecdh.P256().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("ecdh.GenerateKey: %v", err)
	}
	return key
}

// newRSAKey is a new RSA key of bits bits.
func newRSAKey(t *testing.T, bits int) *rsa.PrivateKey {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, bits)
	if err != nil {
		t.Fatalf("rsa.GenerateKey: %v", err)
	}
	return key
}

// checkRegistersOrFails pushes an authorization request from f's Relying
// Party, which registers it, and fails t unless that succeeds when want
// is "", or is answered invalid_client with failure, what
// OnResolutionFailure was given, containing want.
func checkRegistersOrFails(t *testing.T, srv *server.Server, f *automaticRegistrationFixture, failure *error, want string) {
	t.Helper()
	_, err := srv.PushAuthorizationRequest(context.Background(), server.PushAuthorizationRequest{
		HTTP: server.FormRequest{Parameters: plainFormParameters(t, automaticRegistrationAssertion(t, f), nil)},
	})
	if want == "" {
		if err != nil {
			t.Fatalf("PushAuthorizationRequest: %v (resolution failure: %v)", err, *failure)
		}
		return
	}
	if code := serverErrorCode(t, err); code != server.ErrorInvalidClient {
		t.Fatalf("PushAuthorizationRequest = %q, want invalid_client", code)
	}
	if *failure == nil || !strings.Contains((*failure).Error(), want) {
		t.Fatalf("OnResolutionFailure = %v, want an error containing %q", *failure, want)
	}
}

// encryptionJWKFor is pub's JWK Set entry as a key to encrypt to with
// alg ("use":"enc"), under kid.
func encryptionJWKFor(t *testing.T, pub crypto.PublicKey, alg fapi.KeyManagementAlgorithm, kid string) json.RawMessage {
	t.Helper()
	jwk, err := jose.NewEncryptionJWK(pub, alg)
	if err != nil {
		t.Fatalf("jose.NewEncryptionJWK: %v", err)
	}
	raw, err := jwk.WithKeyID(kid).MarshalJSON()
	if err != nil {
		t.Fatalf("marshal jwk: %v", err)
	}
	return raw
}

// encryptingServer configures an automatic registration test server to
// encrypt ID tokens and UserInfo responses with ECDH-ES+A256KW or
// RSA-OAEP-256 and A256GCM, and to sign UserInfo responses with ES256,
// with encKeys as its ClientEncryptionKeys. serverKey receives the
// server's signing key.
func encryptingServer(encKeys keys.ClientEncryptionKeySource, serverKey **ecdsa.PublicKey) func(*server.Config, *server.Dependencies) {
	return func(cfg *server.Config, deps *server.Dependencies) {
		km := server.KeyManagementAlgorithmSet{fapi.ECDHESA256KW, fapi.RSAOAEP256}
		ce := server.ContentEncryptionAlgorithmSet{fapi.A256GCM}
		cfg.Algorithms.IDTokenEncryptionKeyManagement, cfg.Algorithms.IDTokenEncryptionContentEncryption = km, ce
		cfg.Algorithms.UserInfoEncryptionKeyManagement, cfg.Algorithms.UserInfoEncryptionContentEncryption = km, ce
		cfg.Algorithms.UserInfo = server.AlgorithmSet{fapi.ES256}
		deps.ClientEncryptionKeys = encKeys
		*serverKey = &deps.Keys.(*fakeKeyManager).key.PublicKey
	}
}

// authorizeAndExchange runs clientID's authorization code flow on srv:
// it pushes and begins an authorization request, has user-1 grant
// openid and accounts, and exchanges the code, authenticating the
// client with a fresh assertion() at each endpoint.
func authorizeAndExchange(t *testing.T, srv *server.Server, clientID fapi.ClientID, assertion func() string, now time.Time) (server.TokenResult, error) {
	t.Helper()
	ctx := context.Background()
	pushed, err := srv.PushAuthorizationRequest(ctx, server.PushAuthorizationRequest{
		HTTP: server.FormRequest{Parameters: plainFormParameters(t, assertion(), nil)},
	})
	if err != nil {
		t.Fatalf("PushAuthorizationRequest: %v", err)
	}
	action, err := srv.BeginAuthorization(ctx, server.BeginAuthorizationRequest{RequestURI: pushed.RequestURI.String(), ClientID: clientID})
	if err != nil {
		t.Fatalf("BeginAuthorization: %v", err)
	}
	required, ok := action.(server.InteractionRequired)
	if !ok {
		t.Fatalf("action = %T, want server.InteractionRequired", action)
	}
	subjectID, err := server.NewSubjectID("user-1")
	if err != nil {
		t.Fatalf("NewSubjectID: %v", err)
	}
	subject, err := server.NewAuthenticatedSubject(subjectID)
	if err != nil {
		t.Fatalf("NewAuthenticatedSubject: %v", err)
	}
	authCtx, err := server.NewAuthenticationContext(now, "urn:mace:incommon:iap:silver", []string{"pwd"})
	if err != nil {
		t.Fatalf("NewAuthenticationContext: %v", err)
	}
	result, err := srv.CompleteAuthorization(ctx, server.CompleteAuthorizationRequest{
		Handle: required.Handle,
		Result: server.Authorize(subject, authCtx, server.GrantedAuthorization{Scope: []string{"openid", "accounts"}}),
	})
	if err != nil {
		t.Fatalf("CompleteAuthorization: %v", err)
	}
	redirect, ok := result.(server.AuthorizationRedirect)
	if !ok {
		t.Fatalf("result = %T, want server.AuthorizationRedirect", result)
	}
	dest := redirect.Destination().URL()
	code := dest.Query().Get("code")
	if code == "" {
		t.Fatalf("redirect has no code: %q", dest.String())
	}
	return srv.ExchangeAuthorizationCode(ctx, server.AuthorizationCodeExchangeRequest{
		HTTP:       server.FormRequest{Parameters: exchangeFormParams(assertion(), code, testRedirectURI, testCodeVerifier)},
		DPoPProofs: []string{createDPoPProof(t, generateKey(t), now)},
	})
}

// decryptResponse decrypts compact, a JWE with alg and A256GCM, with
// recipient, checks it names kid and nests a JWT, and returns that JWT.
func decryptResponse(t *testing.T, compact string, alg fapi.KeyManagementAlgorithm, recipient any, kid string) string {
	t.Helper()
	decrypted, err := jwe.Decrypt(context.Background(), jwe.DecryptRequest{
		Algorithm: alg, Encryption: fapi.A256GCM, RecipientKey: recipient, Compact: compact,
	})
	if err != nil {
		t.Fatalf("jwe.Decrypt: %v", err)
	}
	if decrypted.Header.KeyID != kid || decrypted.Header.ContentType != "JWT" {
		t.Fatalf("JWE header kid %q, cty %q, want kid %q, cty JWT", decrypted.Header.KeyID, decrypted.Header.ContentType, kid)
	}
	return string(decrypted.Plaintext)
}

// checkIDToken checks idToken is user-1's ID token, issued to clientID
// with accessToken and signed with serverKey.
func checkIDToken(t *testing.T, idToken string, serverKey *ecdsa.PublicKey, clientID fapi.ClientID, accessToken string, now time.Time) {
	t.Helper()
	parsed, err := token.ParseIDToken(idToken)
	if err != nil {
		t.Fatalf("ParseIDToken: %v", err)
	}
	validated, err := parsed.Validate(serverKey, token.IDTokenValidatePolicy{
		ExpectedIssuer: testIssuer, ExpectedAudience: clientID.String(),
		Algorithm: fapi.ES256, Now: now, MaxLifetime: 10 * time.Minute,
		AccessToken: accessToken,
	})
	if err != nil {
		t.Fatalf("Validate ID token: %v", err)
	}
	if validated.Subject != "user-1" {
		t.Fatalf("ID token sub = %q, want user-1", validated.Subject)
	}
}

// federatedClient is f's Relying Party as an AutomaticClientRepository
// of the embedder's own registers it, as a UserInfo endpoint looking up
// the access token's client would find it.
func federatedClient(t *testing.T, f *automaticRegistrationFixture) storage.RegisteredClient {
	t.Helper()
	resolver, err := federation.NewResolver(federation.Config{
		TrustAnchors: []federation.TrustAnchor{{EntityID: f.taID, JWKS: f.taJWKS}},
		Limits:       federation.Limits{MaxPathLength: 5, MaxAuthorityHints: 5, MaxStatementLifetime: 2 * time.Hour, MaxClockSkew: 5 * time.Second},
	}, federation.Dependencies{HTTP: f.fetcher, Clock: fixedClock{now: f.now}})
	if err != nil {
		t.Fatalf("NewResolver: %v", err)
	}
	km := []fapi.KeyManagementAlgorithm{fapi.ECDHESA256KW, fapi.RSAOAEP256}
	ce := []fapi.ContentEncryptionAlgorithm{fapi.A256GCM}
	repo, err := federation.NewAutomaticClientRepository(&fakeClientRepository{}, resolver, f.fetcher, federation.AutomaticRegistrationConfig{
		AllowedScopes: []string{"openid", "accounts"}, MaxCacheAge: time.Hour,
		ClientAssertionAlgorithms: []fapi.SignatureAlgorithm{fapi.ES256}, RequestObjectAlgorithms: []fapi.SignatureAlgorithm{fapi.ES256},
		IDTokenSigningAlgorithms: []fapi.SignatureAlgorithm{fapi.ES256}, UserInfoSigningAlgorithms: []fapi.SignatureAlgorithm{fapi.ES256},
		IDTokenEncryptionKeyManagementAlgorithms: km, IDTokenEncryptionContentEncryptionAlgorithms: ce,
		UserInfoEncryptionKeyManagementAlgorithms: km, UserInfoEncryptionContentEncryptionAlgorithms: ce,
	}, fixedClock{now: f.now})
	if err != nil {
		t.Fatalf("NewAutomaticClientRepository: %v", err)
	}
	client, err := repo.ResolveClient(context.Background(), fapi.ClientID(f.rpID))
	if err != nil {
		t.Fatalf("ResolveClient: %v", err)
	}
	return client
}

// TestAutomaticRegistrationEncryptsToRelyingPartyMetadataKeys: New
// resolves a federated Relying Party's keys to encrypt to from its own
// metadata, so one asking for encrypted ID tokens and UserInfo
// responses with algorithms the server encrypts with gets each
// encrypted to the key its JWK Set publishes for that algorithm, and
// decrypts it with its own private key. Dependencies.ClientEncryptionKeys,
// which here answers for the Relying Party's Entity Identifier with a
// key of its own, is never asked: it serves statically registered
// clients only.
func TestAutomaticRegistrationEncryptsToRelyingPartyMetadataKeys(t *testing.T) {
	ecKey, err := ecdh.P256().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("ecdh.GenerateKey: %v", err)
	}
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("rsa.GenerateKey: %v", err)
	}
	f := setupAutomaticRegistrationFixtureWithKeys(t, testRedirectURI, []json.RawMessage{
		encryptionJWKFor(t, ecKey.PublicKey(), fapi.ECDHESA256KW, "rp-enc-ec"),
		encryptionJWKFor(t, &rsaKey.PublicKey, fapi.RSAOAEP256, "rp-enc-rsa"),
	}, map[string]any{
		"id_token_encrypted_response_alg": "ECDH-ES+A256KW",
		"id_token_encrypted_response_enc": "A256GCM",
		"userinfo_signed_response_alg":    "ES256",
		"userinfo_encrypted_response_alg": "RSA-OAEP-256",
		"userinfo_encrypted_response_enc": "A256GCM",
	})
	staticKey, err := ecdh.P256().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("ecdh.GenerateKey: %v", err)
	}
	static := &fakeClientEncryptionKeys{keysByClient: map[fapi.ClientID][]keys.ClientEncryptionKey{
		fapi.ClientID(f.rpID): {{KeyID: "static-enc", Algorithm: fapi.ECDHESA256KW, PublicKey: staticKey.PublicKey()}},
	}}
	var serverKey *ecdsa.PublicKey
	srv := newAutomaticRegistrationTestServer(t, f, encryptingServer(static, &serverKey))

	tokens, err := authorizeAndExchange(t, srv, fapi.ClientID(f.rpID), func() string { return automaticRegistrationAssertion(t, f) }, f.now)
	if err != nil {
		t.Fatalf("ExchangeAuthorizationCode: %v", err)
	}
	if !tokens.HasIDToken {
		t.Fatalf("no ID token, want one for scope openid")
	}
	idToken := decryptResponse(t, tokens.IDToken.Reveal(), fapi.ECDHESA256KW, ecKey, "rp-enc-ec")
	checkIDToken(t, idToken, serverKey, fapi.ClientID(f.rpID), tokens.AccessToken.Reveal(), f.now)

	signed, srvErr := srv.SignUserInfoResponse(context.Background(), federatedClient(t, f), testUserInfoClaims(t))
	if srvErr != nil {
		t.Fatalf("SignUserInfoResponse: %v", srvErr)
	}
	userInfo, err := jose.ParseCompact(decryptResponse(t, signed, fapi.RSAOAEP256, rsaKey, "rp-enc-rsa"))
	if err != nil {
		t.Fatalf("ParseCompact: %v", err)
	}
	if err := userInfo.Verify(serverKey, fapi.ES256); err != nil {
		t.Fatalf("Verify UserInfo response: %v", err)
	}
}

// TestAutomaticRegistrationKeepsStaticClientsEncryptionKeys: on a server
// with automatic registration, a statically registered client is still
// encrypted to the key Dependencies.ClientEncryptionKeys resolves for it.
func TestAutomaticRegistrationKeepsStaticClientsEncryptionKeys(t *testing.T) {
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("rsa.GenerateKey: %v", err)
	}
	f := setupAutomaticRegistrationFixture(t, testRedirectURI)
	clientKey := generateKey(t)
	static := &fakeClientEncryptionKeys{keysByClient: map[fapi.ClientID][]keys.ClientEncryptionKey{
		testClientID: {{KeyID: "static-enc", Algorithm: fapi.RSAOAEP256, PublicKey: &rsaKey.PublicKey}},
	}}
	var serverKey *ecdsa.PublicKey
	srv := newAutomaticRegistrationTestServer(t, f, encryptingServer(static, &serverKey), func(_ *server.Config, deps *server.Dependencies) {
		deps.Clients = &fakeClientRepository{clients: map[fapi.ClientID]storage.RegisteredClient{
			testClientID: idTokenEncryptionClient(t, fapi.RSAOAEP256, fapi.A256GCM),
		}}
		deps.ClientKeys = &fakeClientKeySource{keysByClient: map[fapi.ClientID][]keys.VerificationKey{
			testClientID: {{Algorithm: fapi.ES256, PublicKey: &clientKey.PublicKey}},
		}}
	})
	h := harness{key: clientKey, now: f.now}

	tokens, err := authorizeAndExchange(t, srv, testClientID, func() string { return h.clientAssertion(t) }, f.now)
	if err != nil {
		t.Fatalf("ExchangeAuthorizationCode: %v", err)
	}
	idToken := decryptResponse(t, tokens.IDToken.Reveal(), fapi.RSAOAEP256, rsaKey, "static-enc")
	checkIDToken(t, idToken, serverKey, testClientID, tokens.AccessToken.Reveal(), f.now)
}

// TestAutomaticRegistrationRelyingPartyWithoutEncryptionKey: a federated
// Relying Party asking for encrypted ID tokens whose JWK Set has no key
// the server would encrypt one to fails to register, so its pushed
// authorization request is answered invalid_client before an end user is
// asked anything, and OnResolutionFailure says why. That is so when the
// set's keys are for another algorithm, and when the only one for its
// own is shorter than Limits.MinRSAModulusBits. It is refused even when
// Dependencies.ClientEncryptionKeys, which serves statically registered
// clients, answers for its Entity Identifier.
func TestAutomaticRegistrationRelyingPartyWithoutEncryptionKey(t *testing.T) {
	rsaKey, staticEC, staticRSA := newRSAKey(t, 2048), newECDHKey(t), newRSAKey(t, 3072)
	for _, tc := range []struct {
		name, alg  string
		minRSABits int
		want       string // "" when the Relying Party registers
	}{
		{"no key for its algorithm", "ECDH-ES+A256KW", 0, "id_token_encrypted_response_alg ECDH-ES+A256KW: the Relying Party's JWK Set holds no key to encrypt ID tokens to"},
		{"only a key under the RSA floor", "RSA-OAEP-256", 3072, "id_token_encrypted_response_alg RSA-OAEP-256: no key in the Relying Party's JWK Set is long enough to encrypt ID tokens to"},
		{"a key at the RSA floor", "RSA-OAEP-256", 2048, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := setupAutomaticRegistrationFixtureWithKeys(t, testRedirectURI, []json.RawMessage{
				encryptionJWKFor(t, &rsaKey.PublicKey, fapi.RSAOAEP256, "rp-enc-rsa"),
			}, map[string]any{
				"id_token_encrypted_response_alg": tc.alg,
				"id_token_encrypted_response_enc": "A256GCM",
			})
			static := &fakeClientEncryptionKeys{keysByClient: map[fapi.ClientID][]keys.ClientEncryptionKey{
				fapi.ClientID(f.rpID): {
					{KeyID: "static-ec", Algorithm: fapi.ECDHESA256KW, PublicKey: staticEC.PublicKey()},
					{KeyID: "static-rsa", Algorithm: fapi.RSAOAEP256, PublicKey: &staticRSA.PublicKey},
				},
			}}
			var serverKey *ecdsa.PublicKey
			var failure error
			srv := newAutomaticRegistrationTestServer(t, f, encryptingServer(static, &serverKey), func(cfg *server.Config, _ *server.Dependencies) {
				cfg.Limits.MinRSAModulusBits = tc.minRSABits
				cfg.AutomaticRegistration.OnResolutionFailure = func(_ context.Context, _ fapi.ClientID, err error) { failure = err }
			})
			checkRegistersOrFails(t, srv, f, &failure, tc.want)
		})
	}
}
