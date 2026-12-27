package server_test

import (
	"context"
	"errors"
	"strings"
	"testing"

	fapi "go.idfoundry.dev/fapigo"
	"go.idfoundry.dev/fapigo/keys"
	"go.idfoundry.dev/fapigo/server"
	"go.idfoundry.dev/fapigo/storage"
	"go.idfoundry.dev/fapigo/storage/memstore"
)

// encPair is an encryption pair: a client's registered key management
// and content encryption algorithms, zero for none.
type encPair struct {
	keyManagement     fapi.KeyManagementAlgorithm
	contentEncryption fapi.ContentEncryptionAlgorithm
}

// encSets are one response's Config.Algorithms encryption sets.
type encSets struct {
	keyManagement     server.KeyManagementAlgorithmSet
	contentEncryption server.ContentEncryptionAlgorithmSet
}

var (
	rsaOAEPA256GCM = encPair{fapi.RSAOAEP256, fapi.A256GCM}
	ecdhA256GCM    = encPair{fapi.ECDHESA256KW, fapi.A256GCM}
)

// newEncryptionHarness is newHarnessWithBackchannelOptions — the code
// flow and CIBA both enabled — with idToken and userInfo as the
// server's ID token and UserInfo encryption sets, and a
// ClientEncryptionKeys that resolves no key for anyone: the checks
// before a response is encrypted compare the client's registration with
// the sets, and never resolve a key.
func newEncryptionHarness(t *testing.T, idToken, userInfo encSets) harness {
	t.Helper()
	return newHarnessWithBackchannelOptions(t, memstore.NewBackchannelAuthenticationStore(), func(cfg *server.Config) {
		cfg.Algorithms.IDTokenEncryptionKeyManagement, cfg.Algorithms.IDTokenEncryptionContentEncryption = idToken.keyManagement, idToken.contentEncryption
		cfg.Algorithms.UserInfoEncryptionKeyManagement, cfg.Algorithms.UserInfoEncryptionContentEncryption = userInfo.keyManagement, userInfo.contentEncryption
	}, func(deps *server.Dependencies) {
		deps.ClientEncryptionKeys = &fakeClientEncryptionKeys{keysByClient: map[fapi.ClientID][]keys.ClientEncryptionKey{}}
	})
}

// encryptionClient is testClientID permitted the code flow and CIBA,
// registered for ID tokens encrypted with idToken and UserInfo
// responses encrypted with userInfo, and for scopes ("openid accounts
// offline_access" when none are given).
func encryptionClient(t *testing.T, idToken, userInfo encPair, scopes ...string) storage.RegisteredClient {
	t.Helper()
	if len(scopes) == 0 {
		scopes = []string{"openid", "accounts", "offline_access"}
	}
	client, err := storage.NewRegisteredClient(storage.RegisteredClientConfig{
		ID:                       testClientID,
		RedirectURIs:             []fapi.RegisteredRedirectURI{testRedirectURI},
		ClientAssertionAlgorithm: fapi.ES256,
		AllowedScopes:            scopes,
		BackchannelAuthenticationRequestAlgorithm: fapi.ES256,
		IDTokenEncryptionKeyManagement:            idToken.keyManagement,
		IDTokenEncryptionContentEncryption:        idToken.contentEncryption,
		UserInfoEncryptionKeyManagement:           userInfo.keyManagement,
		UserInfoEncryptionContentEncryption:       userInfo.contentEncryption,
	})
	if err != nil {
		t.Fatalf("NewRegisteredClient: %v", err)
	}
	return client
}

// idTokenPairCases are a client's ID token encryption pair against the
// server's sets: field is the client field the refusal names, "" for a
// pair the server encrypts with, or none.
var idTokenPairCases = []struct {
	name  string
	sets  encSets
	pair  encPair
	field string
}{
	{"pair in the sets", encSets{server.KeyManagementAlgorithmSet{fapi.ECDHESA256KW, fapi.RSAOAEP256}, server.ContentEncryptionAlgorithmSet{fapi.A256GCM}}, rsaOAEPA256GCM, ""},
	{"no pair, server encrypts none", encSets{}, encPair{}, ""},
	{"key management outside the set", encSets{server.KeyManagementAlgorithmSet{fapi.ECDHESA256KW}, server.ContentEncryptionAlgorithmSet{fapi.A256GCM}}, rsaOAEPA256GCM, "IDTokenEncryptionKeyManagement"},
	{"content encryption outside the set", encSets{server.KeyManagementAlgorithmSet{fapi.RSAOAEP256}, server.ContentEncryptionAlgorithmSet{fapi.A256CBCHS512}}, rsaOAEPA256GCM, "IDTokenEncryptionContentEncryption"},
	{"server encrypts no ID tokens", encSets{}, rsaOAEPA256GCM, "IDTokenEncryptionKeyManagement"},
}

// wantEncryptionServerError fails unless err is the server_error an
// ID token encryption pair the server doesn't encrypt with is refused
// with, its cause naming field.
func wantEncryptionServerError(t *testing.T, err error, field string) {
	t.Helper()
	wantSigningServerError(t, err, "ID token encryption")
	var srvErr *server.Error
	errors.As(err, &srvErr)
	if cause := srvErr.Unwrap(); cause == nil || !strings.Contains(cause.Error(), field) {
		t.Fatalf("cause = %v, want one naming %s", cause, field)
	}
}

// TestIDTokenEncryptionPairCheckedBeforeTheEndUser: a pushed
// authorization request asking for openid, and a CIBA request, from a
// client registered for an ID token encryption pair the server doesn't
// encrypt with are refused with server_error before the end user is
// asked anything — no pushed request is stored, no auth_req_id issued —
// rather than at the token endpoint once the code or auth_req_id would
// be spent.
func TestIDTokenEncryptionPairCheckedBeforeTheEndUser(t *testing.T) {
	for _, tc := range idTokenPairCases {
		t.Run("PAR/"+tc.name, func(t *testing.T) { testIDTokenPairAtPAR(t, tc.sets, tc.pair, tc.field) })
		t.Run("CIBA/"+tc.name, func(t *testing.T) { testIDTokenPairAtCIBA(t, tc.sets, tc.pair, tc.field) })
	}
	// A request without openid leads to no ID token, so its pair isn't
	// checked.
	t.Run("PAR/openid not requested", func(t *testing.T) {
		h := newEncryptionHarness(t, encSets{}, encSets{})
		h.clients.clients[testClientID] = encryptionClient(t, rsaOAEPA256GCM, encPair{})
		if _, err := rsPush(t, h, testClientID, "accounts", nil); err != nil {
			t.Fatalf("PushAuthorizationRequest(accounts): %v", err)
		}
	})
}

// testIDTokenPairAtPAR pushes an authorization request asking for openid
// from a client registered for pair, to a server encrypting ID tokens
// with sets, and checks it's accepted when field is "", and otherwise
// refused naming field, with nothing stored.
func testIDTokenPairAtPAR(t *testing.T, sets encSets, pair encPair, field string) {
	h := newEncryptionHarness(t, sets, encSets{})
	h.clients.clients[testClientID] = encryptionClient(t, pair, encPair{})
	_, err := rsPush(t, h, testClientID, "openid accounts", nil)
	if field == "" {
		if err != nil {
			t.Fatalf("PushAuthorizationRequest: %v", err)
		}
		return
	}
	wantEncryptionServerError(t, err, field)
	if n := len(h.deps.Transactions.(*fakeTransactionStore).records); n != 0 {
		t.Fatalf("%d pushed requests stored, want none", n)
	}
}

// testIDTokenPairAtCIBA is testIDTokenPairAtPAR for a CIBA request.
func testIDTokenPairAtCIBA(t *testing.T, sets encSets, pair encPair, field string) {
	h := newEncryptionHarness(t, sets, encSets{})
	h.clients.clients[testClientID] = encryptionClient(t, pair, encPair{})
	action := rsBeginCIBA(t, h, testClientID)
	if field == "" {
		if _, ok := action.(server.BackchannelInteractionRequired); !ok {
			t.Fatalf("action = %+v, want server.BackchannelInteractionRequired", action)
		}
		return
	}
	local, ok := action.(server.BackchannelAuthenticationLocalError)
	if !ok {
		t.Fatalf("action = %T, want server.BackchannelAuthenticationLocalError", action)
	}
	wantEncryptionServerError(t, local.Error, field)
}

// TestIDTokenEncryptionPairCheckedAgainForCIBA: a CIBA client that
// registers for an ID token encryption pair the server doesn't encrypt
// with after its request was approved is refused with server_error when
// the ID token is issued, as a code flow client is
// (TestExchangeAuthorizationCodeRejectsIDTokenEncryptionNotPermittedByServer).
func TestIDTokenEncryptionPairCheckedAgainForCIBA(t *testing.T) {
	h := newEncryptionHarness(t, encSets{server.KeyManagementAlgorithmSet{fapi.ECDHESA256KW}, server.ContentEncryptionAlgorithmSet{fapi.A256GCM}}, encSets{})
	h.clients.clients[testClientID] = encryptionClient(t, encPair{}, encPair{})
	required, ok := rsBeginCIBA(t, h, testClientID).(server.BackchannelInteractionRequired)
	if !ok {
		t.Fatalf("BeginBackchannelAuthentication didn't require an interaction")
	}
	h.clients.clients[testClientID] = encryptionClient(t, rsaOAEPA256GCM, encPair{})
	_, err := rsCIBATokens(t, h, testClientID, required)
	wantSigningServerError(t, err, "failed to issue ID token")
}

// TestCheckClientRegistrationReportsEncryptionPairs: a client registered
// for an ID token or UserInfo encryption pair outside the server's sets
// is reported, naming the field; one whose pairs the sets hold isn't,
// although no encryption key resolves for it (a comparison of the
// registration with the configuration, nothing more), nor is one never
// given ID tokens, whatever its ID token pair.
func TestCheckClientRegistrationReportsEncryptionPairs(t *testing.T) {
	h := newEncryptionHarness(t,
		encSets{server.KeyManagementAlgorithmSet{fapi.RSAOAEP256}, server.ContentEncryptionAlgorithmSet{fapi.A256GCM}},
		encSets{server.KeyManagementAlgorithmSet{fapi.ECDHESA256KW}, server.ContentEncryptionAlgorithmSet{fapi.A256GCM}},
	)
	none := newEncryptionHarness(t, encSets{}, encSets{})
	for _, tc := range []struct {
		name   string
		server *server.Server
		client storage.RegisteredClient
		field  string
	}{
		{"both pairs in the sets", h.server, encryptionClient(t, rsaOAEPA256GCM, ecdhA256GCM), ""},
		{"no pairs, server encrypts none", none.server, encryptionClient(t, encPair{}, encPair{}), ""},
		{"ID token key management outside", h.server, encryptionClient(t, ecdhA256GCM, encPair{}), "IDTokenEncryptionKeyManagement"},
		{"ID token content encryption outside", h.server, encryptionClient(t, encPair{fapi.RSAOAEP256, fapi.A256CBCHS512}, encPair{}), "IDTokenEncryptionContentEncryption"},
		{"server encrypts no ID tokens", none.server, encryptionClient(t, rsaOAEPA256GCM, encPair{}), "IDTokenEncryptionKeyManagement"},
		{"ID token pair outside, never given ID tokens", none.server, encryptionClient(t, rsaOAEPA256GCM, encPair{}, "accounts"), ""},
		{"UserInfo key management outside", h.server, encryptionClient(t, encPair{}, rsaOAEPA256GCM), "UserInfoEncryptionKeyManagement"},
		{"UserInfo content encryption outside", h.server, encryptionClient(t, encPair{}, encPair{fapi.ECDHESA256KW, fapi.A256CBCHS512}), "UserInfoEncryptionContentEncryption"},
		{"server encrypts no UserInfo responses", none.server, encryptionClient(t, encPair{}, ecdhA256GCM, "accounts"), "UserInfoEncryptionKeyManagement"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := tc.server.CheckClientRegistration(context.Background(), tc.client)
			switch {
			case tc.field == "" && err != nil:
				t.Fatalf("CheckClientRegistration = %v, want nil", err)
			case tc.field != "" && (err == nil || !strings.Contains(err.Error(), tc.field)):
				t.Fatalf("CheckClientRegistration = %v, want an error naming %s", err, tc.field)
			}
		})
	}
}
