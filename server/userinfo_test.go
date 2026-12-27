package server_test

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"testing"
	"time"

	fapi "go.idfoundry.dev/fapigo"
	"go.idfoundry.dev/fapigo/internal/jose"
	"go.idfoundry.dev/fapigo/internal/jwe"
	"go.idfoundry.dev/fapigo/keys"
	"go.idfoundry.dev/fapigo/server"
	"go.idfoundry.dev/fapigo/storage"
)

// newHarnessWithUserInfo mirrors newHarnessWithIDTokenEncryption but for
// UserInfo signing/encryption — server.Algorithms.UserInfo is always set
// to ES256 (so SignUserInfoResponse's own configured-check passes); the
// UserInfo encryption allow-list and the client's own
// UserInfoEncryptionKeyManagement/ContentEncryption registration are
// each independently controlled by a test, mirroring how the ID token
// encryption harness lets server-wide policy and client registration
// vary independently. The client is registered as testClientID.
func newHarnessWithUserInfo(t *testing.T, serverKeyManagement server.KeyManagementAlgorithmSet, serverContentEncryption server.ContentEncryptionAlgorithmSet, clientKeyManagement fapi.KeyManagementAlgorithm, clientContentEncryption fapi.ContentEncryptionAlgorithm, clientEncryptionKeys keys.ClientEncryptionKeySource) harness {
	t.Helper()
	now := time.Now()
	key := generateKey(t)
	serverKey := generateKey(t)

	client, err := storage.NewRegisteredClient(storage.RegisteredClientConfig{
		ID:                                  testClientID,
		RedirectURIs:                        []fapi.RegisteredRedirectURI{testRedirectURI},
		ClientAssertionAlgorithm:            fapi.ES256,
		AllowedScopes:                       []string{"openid", "accounts", "offline_access"},
		UserInfoEncryptionKeyManagement:     clientKeyManagement,
		UserInfoEncryptionContentEncryption: clientContentEncryption,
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
			ClientAssertion:                     server.AlgorithmSet{fapi.ES256},
			RequestObject:                       server.AlgorithmSet{fapi.ES256},
			JARM:                                server.AlgorithmSet{fapi.ES256},
			IDToken:                             server.AlgorithmSet{fapi.ES256},
			UserInfo:                            server.AlgorithmSet{fapi.ES256},
			UserInfoEncryptionKeyManagement:     serverKeyManagement,
			UserInfoEncryptionContentEncryption: serverContentEncryption,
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
		Clients:      &fakeClientRepository{clients: map[fapi.ClientID]storage.RegisteredClient{testClientID: client}},
		Transactions: &fakeTransactionStore{},
		Grants:       &fakeGrantStore{},
		Replay:       &fakeReplayStore{},
		ClientKeys: &fakeClientKeySource{keysByClient: map[fapi.ClientID][]keys.VerificationKey{
			testClientID: {{Algorithm: fapi.ES256, PublicKey: &key.PublicKey}},
		}},
		ClientEncryptionKeys:   clientEncryptionKeys,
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

func testUserInfoClaims(t *testing.T) map[string]json.RawMessage {
	t.Helper()
	sub, err := json.Marshal("user-1")
	if err != nil {
		t.Fatalf("json.Marshal: %v", err)
	}
	email, err := json.Marshal("user-1@example.com")
	if err != nil {
		t.Fatalf("json.Marshal: %v", err)
	}
	return map[string]json.RawMessage{"sub": sub, "email": email}
}

// TestSignUserInfoResponseProducesVerifiableJWS confirms the plain
// (unencrypted) case: a JWS signed under the configured algorithm,
// verifiable against the server's own signing key, carrying exactly the
// claims passed in.
func TestSignUserInfoResponseProducesVerifiableJWS(t *testing.T) {
	h := newHarnessWithUserInfo(t, nil, nil, 0, 0, nil)

	signed, srvErr := h.server.SignUserInfoResponse(context.Background(), testClientID, testUserInfoClaims(t))
	if srvErr != nil {
		t.Fatalf("SignUserInfoResponse: %v", srvErr)
	}

	compact, err := jose.ParseCompact(signed)
	if err != nil {
		t.Fatalf("ParseCompact: %v", err)
	}
	if err := compact.Verify(&h.serverKey.PublicKey, fapi.ES256); err != nil {
		t.Fatalf("Verify: %v", err)
	}
	var claims map[string]string
	if err := json.Unmarshal(compact.Payload, &claims); err != nil {
		t.Fatalf("Unmarshal payload: %v", err)
	}
	if claims["sub"] != "user-1" || claims["email"] != "user-1@example.com" {
		t.Fatalf("claims = %v, want sub=user-1 email=user-1@example.com", claims)
	}
	// OIDC Core §5.3.2: "If signed, the UserInfo Response MUST contain
	// the Claims iss (issuer) and aud (audience) as members" —
	// SignUserInfoResponse adds these itself, not left to the caller.
	if claims["iss"] != testIssuer {
		t.Fatalf(`claims["iss"] = %q, want %q`, claims["iss"], testIssuer)
	}
	if claims["aud"] != testClientID.String() {
		t.Fatalf(`claims["aud"] = %q, want %q`, claims["aud"], testClientID.String())
	}
}

// TestSignUserInfoResponseLooksTheClientUp: the server looks the
// client up itself. One it doesn't know is invalid_client, for the
// UserInfo handler to refuse the access token with; a lookup that
// couldn't be made, one that timed out included, is server_error, as it
// says nothing about the token.
func TestSignUserInfoResponseLooksTheClientUp(t *testing.T) {
	errNoRow := errors.New("no such row")
	for name, tc := range map[string]struct {
		id     fapi.ClientID
		err    error
		code   server.ErrorCode
		status int
	}{
		"registered":        {id: testClientID},
		"unknown":           {id: "someone-else", code: server.ErrorInvalidClient, status: http.StatusUnauthorized},
		"the store's error": {id: testClientID, err: errNoRow, code: server.ErrorInvalidClient, status: http.StatusUnauthorized},
		"store unavailable": {id: testClientID, err: fmt.Errorf("db: %w", storage.ErrStoreUnavailable), code: server.ErrorServerError, status: http.StatusInternalServerError},
		"lookup timed out":  {id: testClientID, err: fmt.Errorf("fetch: %w", context.DeadlineExceeded), code: server.ErrorServerError, status: http.StatusInternalServerError},
	} {
		t.Run(name, func(t *testing.T) {
			h := newHarness(t, server.ProfileFAPISecurity, true)
			h.cfg.Algorithms.UserInfo = server.AlgorithmSet{fapi.ES256}
			srv, err := server.New(h.cfg, h.deps)
			if err != nil {
				t.Fatalf("server.New: %v", err)
			}
			h.clients.err = tc.err
			signed, srvErr := srv.SignUserInfoResponse(context.Background(), tc.id, testUserInfoClaims(t))
			if tc.code != "" {
				wantClientLookupError(t, srvErr, tc.code, tc.status, tc.err)
				return
			}
			if srvErr != nil || signed == "" {
				t.Fatalf("SignUserInfoResponse = %q, %v, want it signed", signed, srvErr)
			}
		})
	}
}

// wantClientLookupError checks err is code with the HTTP status status, and
// keeps the store's error, if there was one.
func wantClientLookupError(t *testing.T, err error, code server.ErrorCode, status int, store error) {
	t.Helper()
	var refused *server.Error
	if !errors.As(err, &refused) || refused.Code() != code || refused.HTTPStatus() != status {
		t.Fatalf("SignUserInfoResponse error = %v, want %d %s", err, status, code)
	}
	if store != nil && !errors.Is(err, store) {
		t.Errorf("SignUserInfoResponse error = %v, want it to keep the store's %v", err, store)
	}
}

// TestSignUserInfoResponseRejectsReservedClaims confirms a caller
// cannot override iss/aud by setting them in its own claims map —
// SignUserInfoResponse owns those two — nor set a claim that would
// change how a relying party processes the response, make it pass for
// an ID token, or, carrying code, state or error, for a JARM response:
// the same reserved-claim policy ID tokens and access tokens follow.
func TestSignUserInfoResponseRejectsReservedClaims(t *testing.T) {
	h := newHarnessWithUserInfo(t, nil, nil, 0, 0, nil)

	for _, reserved := range []string{
		"iss", "aud", "events", "_claim_names", "_claim_sources", "sub_jwk",
		"azp", "nonce", "at_hash", "c_hash", "s_hash", "code", "state", "error",
		"ISS", "Aud", "Nonce", "\u017f_hash",
	} {
		claims := testUserInfoClaims(t)
		v, err := json.Marshal("attacker-supplied-value")
		if err != nil {
			t.Fatalf("json.Marshal: %v", err)
		}
		claims[reserved] = v
		if _, srvErr := h.server.SignUserInfoResponse(context.Background(), testClientID, claims); srvErr == nil {
			t.Fatalf("SignUserInfoResponse(claims setting %q) = nil error, want error", reserved)
		}
	}
}

// TestSignUserInfoResponseSuccessIsNoError: the method returns an error,
// not a *server.Error, so a success is nil wherever it is assigned. A
// nil *server.Error returned as one would be a non-nil error, and every
// signed response would look like a failure to a caller comparing with
// nil.
func TestSignUserInfoResponseSuccessIsNoError(t *testing.T) {
	h := newHarnessWithUserInfo(t, nil, nil, 0, 0, nil)
	var err error
	signed, err := h.server.SignUserInfoResponse(context.Background(), testClientID, testUserInfoClaims(t))
	if err != nil {
		t.Fatalf("SignUserInfoResponse = %v, want no error", err)
	}
	if signed == "" {
		t.Fatal("SignUserInfoResponse signed nothing")
	}
	sign := func() error {
		_, err := h.server.SignUserInfoResponse(context.Background(), testClientID, testUserInfoClaims(t))
		return err
	}
	if err := sign(); err != nil {
		t.Fatalf("SignUserInfoResponse through an error result = %v (%T), want nil", err, err)
	}
}

// TestSignUserInfoResponseRefusesConflictingMembers: a relying party,
// this module's client included, refuses a UserInfo response repeating
// a member with differing copies, or as a case variant, at any depth,
// so SignUserInfoResponse refuses claims that would make one — a
// claim's value or two claim names differing only in case — rather
// than sign a response its readers take different claims from. An
// identical repeat is signed.
func TestSignUserInfoResponseRefusesConflictingMembers(t *testing.T) {
	h := newHarnessWithUserInfo(t, nil, nil, 0, 0, nil)
	sign := func(extra map[string]json.RawMessage) error {
		claims := testUserInfoClaims(t)
		maps.Copy(claims, extra)
		_, srvErr := h.server.SignUserInfoResponse(context.Background(), testClientID, claims)
		return srvErr
	}
	if srvErr := sign(map[string]json.RawMessage{"address": json.RawMessage(`{"country":"A","country":"A"}`)}); srvErr != nil {
		t.Fatalf("SignUserInfoResponse with an identical repeat: %v", srvErr)
	}
	for name, extra := range map[string]map[string]json.RawMessage{
		"differing repeat": {"address": json.RawMessage(`{"country":"A","country":"B"}`)},
		"nested variant":   {"groups": json.RawMessage(`[{"id":"a","ID":"a"}]`)},
		"name variant":     {"Email": json.RawMessage(`"other@example.com"`)},
	} {
		srvErr := sign(extra)
		if srvErr == nil {
			t.Fatalf("%s: SignUserInfoResponse = nil error, want error", name)
		}
		if errorCodeOf(t, srvErr) != server.ErrorServerError {
			t.Fatalf("%s: error code = %q, want %q", name, errorCodeOf(t, srvErr), server.ErrorServerError)
		}
	}
}

// TestSignUserInfoResponseRequiresSub: OIDC Core §5.3.2, "The sub
// (subject) Claim MUST always be returned in the UserInfo Response" — a
// public-subject client's response without one, or with one that isn't
// a non-empty string, is refused rather than signed.
func TestSignUserInfoResponseRequiresSub(t *testing.T) {
	h := newHarnessWithUserInfo(t, nil, nil, 0, 0, nil)
	for name, sub := range map[string]json.RawMessage{
		"absent": nil, "empty": json.RawMessage(`""`), "null": json.RawMessage(`null`), "number": json.RawMessage(`42`),
	} {
		t.Run(name, func(t *testing.T) {
			claims := testUserInfoClaims(t)
			delete(claims, "sub")
			if sub != nil {
				claims["sub"] = sub
			}
			signed, srvErr := h.server.SignUserInfoResponse(context.Background(), testClientID, claims)
			if srvErr == nil {
				t.Fatalf("SignUserInfoResponse(sub %s) = %q, want an error", name, signed)
			}
			if errorCodeOf(t, srvErr) != server.ErrorServerError {
				t.Fatalf("error code = %q, want %q", errorCodeOf(t, srvErr), server.ErrorServerError)
			}
		})
	}
}

// TestSignUserInfoResponseAllowsAuthorizationAttributes: the embedder
// decides a user's roles and groups itself, so it may put them in a
// signed UserInfo response, unlike a client's extension value.
func TestSignUserInfoResponseAllowsAuthorizationAttributes(t *testing.T) {
	h := newHarnessWithUserInfo(t, nil, nil, 0, 0, nil)
	claims := testUserInfoClaims(t)
	claims["roles"] = json.RawMessage(`["admin"]`)
	claims["groups"] = json.RawMessage(`["staff"]`)
	if _, srvErr := h.server.SignUserInfoResponse(context.Background(), testClientID, claims); srvErr != nil {
		t.Fatalf("SignUserInfoResponse(roles, groups) = %v", srvErr)
	}
}

// TestSignUserInfoResponseEncryptsWhenClientRegistered confirms that
// once a client is registered for encrypted UserInfo responses and the
// server allows the algorithm pair, the result is a JWE that decrypts
// to a nested, verifiable JWT (cty="JWT", OIDC Core §5.3.2) — the same
// sign-then-encrypt shape ID token issuance already has.
func TestSignUserInfoResponseEncryptsWhenClientRegistered(t *testing.T) {
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("rsa.GenerateKey: %v", err)
	}
	encKeys := &fakeClientEncryptionKeys{keysByClient: map[fapi.ClientID][]keys.ClientEncryptionKey{
		testClientID: {{KeyID: "enc-key-1", Algorithm: fapi.RSAOAEP256, PublicKey: &rsaKey.PublicKey}},
	}}
	h := newHarnessWithUserInfo(t,
		server.KeyManagementAlgorithmSet{fapi.RSAOAEP256},
		server.ContentEncryptionAlgorithmSet{fapi.A256GCM},
		fapi.RSAOAEP256, fapi.A256GCM,
		encKeys,
	)

	signed, srvErr := h.server.SignUserInfoResponse(context.Background(), testClientID, testUserInfoClaims(t))
	if srvErr != nil {
		t.Fatalf("SignUserInfoResponse: %v", srvErr)
	}

	decrypted, err := jwe.Decrypt(context.Background(), jwe.DecryptRequest{
		Algorithm: fapi.RSAOAEP256, Encryption: fapi.A256GCM,
		RecipientKey: rsaKey,
		Compact:      signed,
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

	compact, err := jose.ParseCompact(string(decrypted.Plaintext))
	if err != nil {
		t.Fatalf("ParseCompact: %v", err)
	}
	if err := compact.Verify(&h.serverKey.PublicKey, fapi.ES256); err != nil {
		t.Fatalf("Verify nested JWS: %v", err)
	}
}

// TestSignUserInfoResponseFailsWhenNotConfigured confirms
// Algorithms.UserInfo unset produces a clear ErrorServerError, not a
// silent fall-through to plain JSON — this method has one job.
func TestSignUserInfoResponseFailsWhenNotConfigured(t *testing.T) {
	h := newHarness(t, server.ProfileFAPISecurity, true)

	_, srvErr := h.server.SignUserInfoResponse(context.Background(), testClientID, testUserInfoClaims(t))
	if srvErr == nil {
		t.Fatalf("SignUserInfoResponse(unconfigured) = nil error, want error")
	}
	if errorCodeOf(t, srvErr) != server.ErrorServerError {
		t.Fatalf("error code = %q, want %q", errorCodeOf(t, srvErr), server.ErrorServerError)
	}
}

// TestSignUserInfoResponseRejectsEncryptionNotPermittedByServer covers
// the downgrade-relevant misconfiguration case: a client registered for
// encrypted UserInfo responses, but the operator's server-wide allow-list
// doesn't include the algorithm — encryptUserInfoResponse must fail
// rather than silently falling back to a bare signed JWT.
func TestSignUserInfoResponseRejectsEncryptionNotPermittedByServer(t *testing.T) {
	h := newHarnessWithUserInfo(t, nil, nil, fapi.RSAOAEP256, fapi.A256GCM, nil)

	_, srvErr := h.server.SignUserInfoResponse(context.Background(), testClientID, testUserInfoClaims(t))
	if srvErr == nil {
		t.Fatalf("SignUserInfoResponse(server disallows configured encryption) = nil error, want error")
	}
	if errorCodeOf(t, srvErr) != server.ErrorServerError {
		t.Fatalf("error code = %q, want %q", errorCodeOf(t, srvErr), server.ErrorServerError)
	}
}

// TestSignUserInfoResponseRejectsContentEncryptionNotPermittedByServer
// is the content-encryption half of the case above: the key-management
// algorithm is enabled and the client's key resolves, but its registered
// "enc" (A256GCM) isn't in the server-wide allow-list.
func TestSignUserInfoResponseRejectsContentEncryptionNotPermittedByServer(t *testing.T) {
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("rsa.GenerateKey: %v", err)
	}
	encKeys := &fakeClientEncryptionKeys{keysByClient: map[fapi.ClientID][]keys.ClientEncryptionKey{
		testClientID: {{KeyID: "enc-key-1", Algorithm: fapi.RSAOAEP256, PublicKey: &rsaKey.PublicKey}},
	}}
	h := newHarnessWithUserInfo(t,
		server.KeyManagementAlgorithmSet{fapi.RSAOAEP256},
		server.ContentEncryptionAlgorithmSet{fapi.A256CBCHS512},
		fapi.RSAOAEP256, fapi.A256GCM,
		encKeys,
	)

	_, srvErr := h.server.SignUserInfoResponse(context.Background(), testClientID, testUserInfoClaims(t))
	if srvErr == nil {
		t.Fatalf("SignUserInfoResponse(server disallows configured enc) = nil error, want error")
	}
	if errorCodeOf(t, srvErr) != server.ErrorServerError {
		t.Fatalf("error code = %q, want %q", errorCodeOf(t, srvErr), server.ErrorServerError)
	}
}
