package server_test

import (
	"context"
	"crypto"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	fapi "go.idfoundry.dev/fapigo"
	"go.idfoundry.dev/fapigo/internal/clientassertion"
	"go.idfoundry.dev/fapigo/internal/jarm"
	"go.idfoundry.dev/fapigo/internal/jose"
	"go.idfoundry.dev/fapigo/internal/requestobject"
	"go.idfoundry.dev/fapigo/internal/token"
	"go.idfoundry.dev/fapigo/keys"
	"go.idfoundry.dev/fapigo/keys/ephemeral"
	"go.idfoundry.dev/fapigo/server"
	"go.idfoundry.dev/fapigo/storage"
	"go.idfoundry.dev/fapigo/storage/memstore"
)

// Two clients of one server, each having chosen its own algorithm for
// every response the server signs for it.
const (
	rsClientES256 fapi.ClientID = "client-es256"
	rsClientPS256 fapi.ClientID = "client-ps256"
)

// rsKeyManager is a keys.KeyManager holding one key per algorithm, each
// serving ID token, JARM and UserInfo signing under the kid "as-" plus
// the algorithm: a server offering several algorithms for a purpose
// needs a key for each. withdraw takes an algorithm's key away after
// New, as a KMS losing it would.
type rsKeyManager struct {
	mu       sync.Mutex
	managers map[fapi.SignatureAlgorithm]keys.KeyManager
	public   map[fapi.SignatureAlgorithm]crypto.PublicKey
}

func newRSKeyManager(t *testing.T, algs ...fapi.SignatureAlgorithm) *rsKeyManager {
	t.Helper()
	m := &rsKeyManager{managers: map[fapi.SignatureAlgorithm]keys.KeyManager{}, public: map[fapi.SignatureAlgorithm]crypto.PublicKey{}}
	for _, alg := range algs {
		signer, err := ephemeral.GenerateSigner(alg)
		if err != nil {
			t.Fatalf("GenerateSigner(%v): %v", alg, err)
		}
		var specs []keys.SignerSpec
		for _, purpose := range []keys.SigningPurpose{keys.IDTokenSigning, keys.JARMSigning, keys.UserInfoSigning} {
			specs = append(specs, keys.SignerSpec{Purpose: purpose, Algorithm: alg, Signer: keys.HoldSigner(signer), KeyID: "as-" + alg.String()})
		}
		manager, err := keys.NewKeyManagerFromSigners(specs)
		if err != nil {
			t.Fatalf("NewKeyManagerFromSigners(%v): %v", alg, err)
		}
		m.managers[alg], m.public[alg] = manager, signer.Public()
	}
	return m
}

func (m *rsKeyManager) manager(purpose keys.SigningPurpose, alg fapi.SignatureAlgorithm) (keys.KeyManager, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	manager, ok := m.managers[alg]
	if !ok {
		return nil, fmt.Errorf("no %v key for %v", purpose, alg)
	}
	return manager, nil
}

func (m *rsKeyManager) Sign(ctx context.Context, req keys.SigningRequest) (keys.Signature, error) {
	manager, err := m.manager(req.Purpose, req.Algorithm)
	if err != nil {
		return keys.Signature{}, err
	}
	return manager.Sign(ctx, req)
}

func (m *rsKeyManager) PublicKey(ctx context.Context, purpose keys.SigningPurpose, alg fapi.SignatureAlgorithm) (keys.PublicKeyInfo, error) {
	manager, err := m.manager(purpose, alg)
	if err != nil {
		return keys.PublicKeyInfo{}, err
	}
	return manager.PublicKey(ctx, purpose, alg)
}

// withdraw removes alg's key.
func (m *rsKeyManager) withdraw(alg fapi.SignatureAlgorithm) {
	m.mu.Lock()
	defer m.mu.Unlock()
	delete(m.managers, alg)
}

// rsAlgorithms are a server's Config.Algorithms IDToken, JARM and
// UserInfo sets.
type rsAlgorithms struct {
	idToken, jarm, userInfo server.AlgorithmSet
}

// rsChoice is what a client chose for its storage.RegisteredClientConfig
// IDTokenSigningAlgorithm, AuthorizationResponseSigningAlgorithm and
// UserInfoSigningAlgorithm, zero for none.
type rsChoice struct {
	idToken, jarm, userInfo fapi.SignatureAlgorithm
}

// newRSHarness is newHarnessWithBackchannelOptions — the code flow and
// CIBA both enabled — under profile, with algs as the server's signing
// sets and km as its Dependencies.Keys.
func newRSHarness(t *testing.T, profile server.Profile, algs rsAlgorithms, km keys.KeyManager) harness {
	t.Helper()
	return newHarnessWithBackchannelOptions(t, memstore.NewBackchannelAuthenticationStore(), func(cfg *server.Config) {
		cfg.Profile = profile
		cfg.Algorithms.IDToken, cfg.Algorithms.JARM, cfg.Algorithms.UserInfo = algs.idToken, algs.jarm, algs.userInfo
	}, func(deps *server.Dependencies) { deps.Keys = km })
}

// rsClient is a registration for id, permitted the code flow and CIBA,
// that chose chosen.
func rsClient(t *testing.T, id fapi.ClientID, chosen rsChoice) storage.RegisteredClient {
	t.Helper()
	client, err := storage.NewRegisteredClient(storage.RegisteredClientConfig{
		ID:                       id,
		RedirectURIs:             []fapi.RegisteredRedirectURI{testRedirectURI},
		ClientAssertionAlgorithm: fapi.ES256,
		RequestObjectAlgorithm:   fapi.ES256,
		AllowedScopes:            []string{"openid", "accounts", "offline_access"},
		BackchannelAuthenticationRequestAlgorithm: fapi.ES256,
		IDTokenSigningAlgorithm:                   chosen.idToken,
		AuthorizationResponseSigningAlgorithm:     chosen.jarm,
		UserInfoSigningAlgorithm:                  chosen.userInfo,
	})
	if err != nil {
		t.Fatalf("NewRegisteredClient: %v", err)
	}
	return client
}

// rsRegister registers rsClient(id, chosen) with h's server, replacing
// any registration id had, authenticating and signing its requests with
// h.key.
func rsRegister(t *testing.T, h harness, id fapi.ClientID, chosen rsChoice) storage.RegisteredClient {
	t.Helper()
	client := rsClient(t, id, chosen)
	h.clients.clients[id] = client
	h.deps.ClientKeys.(*fakeClientKeySource).keysByClient[id] = []keys.VerificationKey{{Algorithm: fapi.ES256, PublicKey: &h.key.PublicKey}}
	return client
}

func rsAssertion(t *testing.T, h harness, id fapi.ClientID) string {
	t.Helper()
	assertion, err := clientassertion.CreateAssertion(clientassertion.AssertionRequest{
		Signer: h.key, Algorithm: fapi.ES256, ClientID: id.String(), Audience: testIssuer,
		Now: h.now, Lifetime: 30 * time.Second,
	})
	if err != nil {
		t.Fatalf("CreateAssertion: %v", err)
	}
	return assertion
}

// rsPush pushes an authorization request from id for scope, with extra
// parameters: a signed request object under
// ProfileFAPISecurityWithMessageSigning, plain parameters otherwise.
func rsPush(t *testing.T, h harness, id fapi.ClientID, scope string, extra map[string]string) (server.PushAuthorizationResult, error) {
	t.Helper()
	params := map[string]string{
		"response_type": "code", "redirect_uri": testRedirectURI, "scope": scope,
		"code_challenge": testCodeChallenge, "code_challenge_method": "S256", "state": "opaque-state",
	}
	maps.Copy(params, extra)
	form := []server.FormParameter{
		formParam("client_assertion", rsAssertion(t, h, id)),
		formParam("client_assertion_type", clientassertion.AssertionType),
	}
	if h.cfg.Profile == server.ProfileFAPISecurityWithMessageSigning {
		claims := map[string]json.RawMessage{"client_id": jsonRaw(t, id.String())}
		for name, value := range params {
			claims[name] = jsonRaw(t, value)
		}
		obj, err := requestobject.Create(requestobject.CreateParams{
			Signer: h.key, Algorithm: fapi.ES256, ClientID: id.String(), Audience: testIssuer,
			Now: h.now, Lifetime: 30 * time.Second, Parameters: claims,
		})
		if err != nil {
			t.Fatalf("requestobject.Create: %v", err)
		}
		form = append(form, formParam("request", obj))
	} else {
		for name, value := range params {
			form = append(form, formParam(name, value))
		}
	}
	return h.server.PushAuthorizationRequest(context.Background(), server.PushAuthorizationRequest{HTTP: server.FormRequest{Parameters: form}})
}

// rsAuthorize pushes an authorization request from id for "openid
// accounts" and completes it, the end user granting both.
func rsAuthorize(t *testing.T, h harness, id fapi.ClientID) server.AuthorizationResult {
	t.Helper()
	pushed, err := rsPush(t, h, id, "openid accounts", nil)
	if err != nil {
		t.Fatalf("PushAuthorizationRequest: %v", err)
	}
	return rsComplete(t, h, id, pushed)
}

// rsComplete begins the interaction pushed and completes it, the end
// user granting "openid accounts".
func rsComplete(t *testing.T, h harness, id fapi.ClientID, pushed server.PushAuthorizationResult) server.AuthorizationResult {
	t.Helper()
	action, err := h.server.BeginAuthorization(context.Background(), server.BeginAuthorizationRequest{RequestURI: pushed.RequestURI.String(), ClientID: id})
	if err != nil {
		t.Fatalf("BeginAuthorization: %v", err)
	}
	required, ok := action.(server.InteractionRequired)
	if !ok {
		t.Fatalf("action = %T, want server.InteractionRequired", action)
	}
	result, err := h.server.CompleteAuthorization(context.Background(), server.CompleteAuthorizationRequest{
		Handle: required.Handle, Result: rsAuthorizeResult(t, h),
	})
	if err != nil {
		t.Fatalf("CompleteAuthorization: %v", err)
	}
	return result
}

func rsAuthorizeResult(t *testing.T, h harness) server.InteractionResult {
	t.Helper()
	subjectID, err := server.NewSubjectID("user-1")
	if err != nil {
		t.Fatalf("NewSubjectID: %v", err)
	}
	subject, err := server.NewAuthenticatedSubject(subjectID)
	if err != nil {
		t.Fatalf("NewAuthenticatedSubject: %v", err)
	}
	authCtx, err := server.NewAuthenticationContext(h.now, "acr-1", []string{"pwd"})
	if err != nil {
		t.Fatalf("NewAuthenticationContext: %v", err)
	}
	return server.Authorize(subject, authCtx, server.GrantedAuthorization{Scope: []string{"openid", "accounts"}})
}

// rsRedirect is the query of result's destination, failing for any
// other result.
func rsRedirect(t *testing.T, result server.AuthorizationResult) url.Values {
	t.Helper()
	redirect, ok := result.(server.AuthorizationRedirect)
	if !ok {
		if local, isLocal := result.(server.AuthorizationLocalError); isLocal {
			t.Fatalf("result = AuthorizationLocalError %v, want a redirect", local.Error)
		}
		t.Fatalf("result = %T, want server.AuthorizationRedirect", result)
	}
	destination := redirect.Destination().URL()
	return destination.Query()
}

// rsCode is the authorization code a baseline-profile authorization for
// id redirects with.
func rsCode(t *testing.T, h harness, id fapi.ClientID) string {
	t.Helper()
	code := rsRedirect(t, rsAuthorize(t, h, id)).Get("code")
	if code == "" {
		t.Fatalf("redirect has no code")
	}
	return code
}

func rsExchange(t *testing.T, h harness, id fapi.ClientID, code string) (server.TokenResult, error) {
	t.Helper()
	return h.server.ExchangeAuthorizationCode(context.Background(), server.AuthorizationCodeExchangeRequest{
		HTTP:       server.FormRequest{Parameters: exchangeFormParams(rsAssertion(t, h, id), code, testRedirectURI, testCodeVerifier)},
		DPoPProofs: []string{createDPoPProof(t, generateKey(t), h.now)},
	})
}

// rsBeginCIBA begins a CIBA request from id for "openid accounts".
func rsBeginCIBA(t *testing.T, h harness, id fapi.ClientID) server.BackchannelAuthenticationAction {
	t.Helper()
	obj, err := requestobject.Create(requestobject.CreateParams{
		Signer: h.key, Algorithm: fapi.ES256, ClientID: id.String(), Audience: testIssuer,
		Now: h.now, Lifetime: 30 * time.Second, Parameters: standardBackchannelParams(t),
	})
	if err != nil {
		t.Fatalf("requestobject.Create: %v", err)
	}
	action, err := h.server.BeginBackchannelAuthentication(context.Background(), server.BeginBackchannelAuthenticationRequest{
		HTTP: server.FormRequest{Parameters: backchannelFormParams(rsAssertion(t, h, id), obj)},
	})
	if err != nil {
		t.Fatalf("BeginBackchannelAuthentication: %v", err)
	}
	return action
}

// rsCIBATokens approves required and redeems its auth_req_id for id.
func rsCIBATokens(t *testing.T, h harness, id fapi.ClientID, required server.BackchannelInteractionRequired) (server.TokenResult, error) {
	t.Helper()
	if err := h.server.CompleteBackchannelAuthentication(context.Background(), server.CompleteBackchannelAuthenticationRequest{
		Handle: required.Handle, Result: rsAuthorizeResult(t, h),
	}); err != nil {
		t.Fatalf("CompleteBackchannelAuthentication: %v", err)
	}
	return h.server.ExchangeBackchannelAuthentication(context.Background(), server.BackchannelTokenExchangeRequest{
		HTTP: server.FormRequest{Parameters: []server.FormParameter{
			formParam("client_assertion", rsAssertion(t, h, id)),
			formParam("client_assertion_type", clientassertion.AssertionType),
			formParam("grant_type", server.CIBAGrantType),
			formParam("auth_req_id", required.AuthReqID.String()),
		}},
		DPoPProofs: []string{createDPoPProof(t, generateKey(t), h.now)},
	})
}

// jwsAlgorithm is the "alg" a compact JWS's header names.
func jwsAlgorithm(t *testing.T, compact string) string {
	t.Helper()
	encoded, _, _ := strings.Cut(compact, ".")
	decoded, err := base64.RawURLEncoding.DecodeString(encoded)
	if err != nil {
		t.Fatalf("decode JWS header: %v", err)
	}
	var header struct {
		Algorithm string `json:"alg"`
	}
	if err := json.Unmarshal(decoded, &header); err != nil {
		t.Fatalf("parse JWS header: %v", err)
	}
	return header.Algorithm
}

// wantSigningServerError fails unless err is a 500 server_error whose
// public description names response.
func wantSigningServerError(t *testing.T, err error, response string) {
	t.Helper()
	var srvErr *server.Error
	if !errors.As(err, &srvErr) || srvErr == nil {
		t.Fatalf("error = %v, want a *server.Error", err)
	}
	if srvErr.Code() != server.ErrorServerError || srvErr.HTTPStatus() != http.StatusInternalServerError {
		t.Fatalf("error = %s (%d), want server_error (500): %v", srvErr.Code(), srvErr.HTTPStatus(), srvErr)
	}
	if !strings.Contains(srvErr.PublicDescription(), response) {
		t.Fatalf("description %q doesn't name the %s", srvErr.PublicDescription(), response)
	}
}

// rsRules are the three rules choosing a client's algorithm (see
// server.AlgorithmPolicy.IDToken), rule 1 both ways.
var rsRules = []struct {
	name   string
	set    server.AlgorithmSet
	chosen fapi.SignatureAlgorithm
	ok     bool
}{
	{"chosen, in the set", server.AlgorithmSet{fapi.ES256, fapi.PS256}, fapi.PS256, true},
	{"chosen, not in the set", server.AlgorithmSet{fapi.ES256}, fapi.PS256, false},
	{"none chosen, one in the set", server.AlgorithmSet{fapi.PS256}, 0, true},
	{"none chosen, several in the set", server.AlgorithmSet{fapi.ES256, fapi.PS256}, 0, false},
}

// TestResponseSigningAlgorithmChoiceAtPAR: a pushed authorization
// request is refused with server_error, before any end user is asked,
// when no algorithm can be chosen for the client to sign the ID token
// or JARM response it leads to.
func TestResponseSigningAlgorithmChoiceAtPAR(t *testing.T) {
	es256 := server.AlgorithmSet{fapi.ES256}
	km := newRSKeyManager(t, fapi.ES256, fapi.PS256)
	purposes := []struct {
		name     string
		profile  server.Profile
		algs     func(server.AlgorithmSet) rsAlgorithms
		choice   func(fapi.SignatureAlgorithm) rsChoice
		response string
	}{
		{
			"ID token", server.ProfileFAPISecurity,
			func(set server.AlgorithmSet) rsAlgorithms { return rsAlgorithms{idToken: set, jarm: es256} },
			func(alg fapi.SignatureAlgorithm) rsChoice { return rsChoice{idToken: alg} },
			"ID token",
		},
		{
			"JARM", server.ProfileFAPISecurityWithMessageSigning,
			func(set server.AlgorithmSet) rsAlgorithms { return rsAlgorithms{idToken: es256, jarm: set} },
			func(alg fapi.SignatureAlgorithm) rsChoice { return rsChoice{jarm: alg} },
			"authorization response",
		},
	}
	for _, purpose := range purposes {
		for _, rule := range rsRules {
			t.Run(purpose.name+"/"+rule.name, func(t *testing.T) {
				h := newRSHarness(t, purpose.profile, purpose.algs(rule.set), km)
				rsRegister(t, h, testClientID, purpose.choice(rule.chosen))
				_, err := rsPush(t, h, testClientID, "openid accounts", nil)
				if rule.ok {
					if err != nil {
						t.Fatalf("PushAuthorizationRequest: %v", err)
					}
					return
				}
				wantSigningServerError(t, err, purpose.response)
				if n := len(h.deps.Transactions.(*fakeTransactionStore).records); n != 0 {
					t.Fatalf("%d pushed requests stored, want none", n)
				}
			})
		}
	}
	// A request without openid leads to no ID token, so needs no
	// algorithm for one.
	t.Run("ID token/not requested", func(t *testing.T) {
		h := newRSHarness(t, server.ProfileFAPISecurity, rsAlgorithms{idToken: server.AlgorithmSet{fapi.ES256, fapi.PS256}, jarm: es256}, km)
		rsRegister(t, h, testClientID, rsChoice{})
		if _, err := rsPush(t, h, testClientID, "accounts", nil); err != nil {
			t.Fatalf("PushAuthorizationRequest(accounts): %v", err)
		}
	})
}

// TestResponseSigningAlgorithmChoiceAtCIBA: a CIBA request, which always
// leads to an ID token, is refused with server_error before its end
// user is asked when no ID token algorithm can be chosen for the client.
func TestResponseSigningAlgorithmChoiceAtCIBA(t *testing.T) {
	km := newRSKeyManager(t, fapi.ES256, fapi.PS256)
	for _, rule := range rsRules {
		t.Run(rule.name, func(t *testing.T) {
			h := newRSHarness(t, server.ProfileFAPISecurity, rsAlgorithms{idToken: rule.set, jarm: server.AlgorithmSet{fapi.ES256}}, km)
			rsRegister(t, h, testClientID, rsChoice{idToken: rule.chosen})
			action := rsBeginCIBA(t, h, testClientID)
			if rule.ok {
				if _, ok := action.(server.BackchannelInteractionRequired); !ok {
					t.Fatalf("action = %+v, want server.BackchannelInteractionRequired", action)
				}
				return
			}
			local, ok := action.(server.BackchannelAuthenticationLocalError)
			if !ok {
				t.Fatalf("action = %T, want server.BackchannelAuthenticationLocalError", action)
			}
			wantSigningServerError(t, local.Error, "ID token")
		})
	}
}

// TestUserInfoSigningAlgorithmChoice: SignUserInfoResponse, the only
// place a UserInfo algorithm is chosen, applies the three rules too, and
// still refuses to sign at all for a server with no UserInfo set.
func TestUserInfoSigningAlgorithmChoice(t *testing.T) {
	km := newRSKeyManager(t, fapi.ES256, fapi.PS256)
	claims := map[string]json.RawMessage{"sub": jsonRaw(t, "user-1")}
	for _, rule := range rsRules {
		t.Run(rule.name, func(t *testing.T) {
			h := newRSHarness(t, server.ProfileFAPISecurity, rsAlgorithms{idToken: server.AlgorithmSet{fapi.ES256}, jarm: server.AlgorithmSet{fapi.ES256}, userInfo: rule.set}, km)
			client := rsRegister(t, h, testClientID, rsChoice{userInfo: rule.chosen})
			signed, srvErr := h.server.SignUserInfoResponse(context.Background(), client, claims)
			if !rule.ok {
				wantSigningServerError(t, srvErr, "UserInfo response")
				return
			}
			if srvErr != nil {
				t.Fatalf("SignUserInfoResponse: %v", srvErr)
			}
			want := rule.chosen
			if want == 0 {
				want = rule.set[0]
			}
			if got := jwsAlgorithm(t, signed); got != want.String() {
				t.Fatalf("UserInfo response signed with %s, want %v", got, want)
			}
		})
	}
	t.Run("no UserInfo set", func(t *testing.T) {
		h := newRSHarness(t, server.ProfileFAPISecurity, rsAlgorithms{idToken: server.AlgorithmSet{fapi.ES256}, jarm: server.AlgorithmSet{fapi.ES256}}, km)
		client := rsRegister(t, h, testClientID, rsChoice{userInfo: fapi.ES256})
		_, srvErr := h.server.SignUserInfoResponse(context.Background(), client, claims)
		wantSigningServerError(t, srvErr, "userinfo signing is not configured")
	})
}

// TestResponseSigningAlgorithmChosenAgainWhenSigned: the algorithm is
// chosen again when each response is signed, from the client's
// registration as it is then, so one changed since the request was
// pushed (or the CIBA request made) to leave no algorithm to choose is
// refused with server_error rather than signed as first chosen.
func TestResponseSigningAlgorithmChosenAgainWhenSigned(t *testing.T) {
	both := server.AlgorithmSet{fapi.ES256, fapi.PS256}
	km := newRSKeyManager(t, fapi.ES256, fapi.PS256, fapi.EdDSA)
	for _, changed := range []struct {
		name   string
		chosen fapi.SignatureAlgorithm
	}{
		{"to none, several in the set", 0},
		{"to one not in the set", fapi.EdDSA},
	} {
		t.Run("code exchange ID token, changed "+changed.name, func(t *testing.T) {
			h := newRSHarness(t, server.ProfileFAPISecurity, rsAlgorithms{idToken: both, jarm: both}, km)
			rsRegister(t, h, testClientID, rsChoice{idToken: fapi.ES256})
			code := rsCode(t, h, testClientID)
			rsRegister(t, h, testClientID, rsChoice{idToken: changed.chosen})
			_, err := rsExchange(t, h, testClientID, code)
			wantSigningServerError(t, err, "ID token")
		})
		t.Run("CIBA ID token, changed "+changed.name, func(t *testing.T) {
			h := newRSHarness(t, server.ProfileFAPISecurity, rsAlgorithms{idToken: both, jarm: both}, km)
			rsRegister(t, h, testClientID, rsChoice{idToken: fapi.ES256})
			required, ok := rsBeginCIBA(t, h, testClientID).(server.BackchannelInteractionRequired)
			if !ok {
				t.Fatalf("BeginBackchannelAuthentication didn't require an interaction")
			}
			rsRegister(t, h, testClientID, rsChoice{idToken: changed.chosen})
			_, err := rsCIBATokens(t, h, testClientID, required)
			wantSigningServerError(t, err, "ID token")
		})
		t.Run("JARM response, changed "+changed.name, func(t *testing.T) {
			h := newRSHarness(t, server.ProfileFAPISecurityWithMessageSigning, rsAlgorithms{idToken: both, jarm: both}, km)
			rsRegister(t, h, testClientID, rsChoice{idToken: fapi.ES256, jarm: fapi.ES256})
			pushed, err := rsPush(t, h, testClientID, "openid accounts", nil)
			if err != nil {
				t.Fatalf("PushAuthorizationRequest: %v", err)
			}
			rsRegister(t, h, testClientID, rsChoice{idToken: fapi.ES256, jarm: changed.chosen})
			local, ok := rsComplete(t, h, testClientID, pushed).(server.AuthorizationLocalError)
			if !ok {
				t.Fatalf("CompleteAuthorization redirected, want a local error")
			}
			wantSigningServerError(t, local.Error, "authorization response")
		})
	}
}

// TestResponsesSignedWithEachClientsAlgorithm: two clients of one server
// offering ES256 and PS256 for every response each get their ID tokens
// (from the code flow and CIBA), JARM responses and UserInfo responses
// signed with the algorithm they chose, verifiable with that
// algorithm's key.
func TestResponsesSignedWithEachClientsAlgorithm(t *testing.T) {
	both := server.AlgorithmSet{fapi.ES256, fapi.PS256}
	km := newRSKeyManager(t, fapi.ES256, fapi.PS256)
	clients := map[fapi.ClientID]fapi.SignatureAlgorithm{rsClientES256: fapi.ES256, rsClientPS256: fapi.PS256}

	h := newRSHarness(t, server.ProfileFAPISecurity, rsAlgorithms{idToken: both, jarm: both, userInfo: both}, km)
	for id, alg := range clients {
		client := rsRegister(t, h, id, rsChoice{idToken: alg, jarm: alg, userInfo: alg})
		t.Run(id.String(), func(t *testing.T) {
			result, err := rsExchange(t, h, id, rsCode(t, h, id))
			if err != nil {
				t.Fatalf("ExchangeAuthorizationCode: %v", err)
			}
			checkIDTokenSignedWith(t, h, id, km, alg, result)

			required, ok := rsBeginCIBA(t, h, id).(server.BackchannelInteractionRequired)
			if !ok {
				t.Fatalf("BeginBackchannelAuthentication didn't require an interaction")
			}
			cibaResult, err := rsCIBATokens(t, h, id, required)
			if err != nil {
				t.Fatalf("ExchangeBackchannelAuthentication: %v", err)
			}
			checkIDTokenSignedWith(t, h, id, km, alg, cibaResult)

			signed, srvErr := h.server.SignUserInfoResponse(context.Background(), client, map[string]json.RawMessage{"sub": jsonRaw(t, "user-1")})
			if srvErr != nil {
				t.Fatalf("SignUserInfoResponse: %v", srvErr)
			}
			compact, err := jose.ParseCompact(signed)
			if err != nil {
				t.Fatalf("ParseCompact: %v", err)
			}
			if err := compact.Verify(km.public[alg], alg); err != nil {
				t.Fatalf("UserInfo response doesn't verify under %v: %v", alg, err)
			}
		})
	}

	jarmHarness := newRSHarness(t, server.ProfileFAPISecurityWithMessageSigning, rsAlgorithms{idToken: both, jarm: both}, km)
	for id, alg := range clients {
		rsRegister(t, jarmHarness, id, rsChoice{idToken: alg, jarm: alg})
		t.Run(id.String()+"/JARM", func(t *testing.T) {
			response := rsRedirect(t, rsAuthorize(t, jarmHarness, id)).Get("response")
			if got := jwsAlgorithm(t, response); got != alg.String() {
				t.Fatalf("JARM response signed with %s, want %v", got, alg)
			}
			parsed, err := jarm.Parse(response)
			if err != nil {
				t.Fatalf("jarm.Parse: %v", err)
			}
			if _, err := parsed.Verify(km.public[alg], jarm.VerifyPolicy{
				ExpectedIssuer: testIssuer, ExpectedAudience: id.String(),
				Algorithm: alg, Now: jarmHarness.now, MaxLifetime: time.Minute,
			}); err != nil {
				t.Fatalf("JARM response doesn't verify under %v: %v", alg, err)
			}
		})
	}
}

// checkIDTokenSignedWith checks result's ID token is signed with alg,
// under its key, for id.
func checkIDTokenSignedWith(t *testing.T, h harness, id fapi.ClientID, km *rsKeyManager, alg fapi.SignatureAlgorithm, result server.TokenResult) {
	t.Helper()
	if !result.HasIDToken {
		t.Fatalf("no ID token")
	}
	idToken := result.IDToken.Reveal()
	if got := jwsAlgorithm(t, idToken); got != alg.String() {
		t.Fatalf("ID token signed with %s, want %v", got, alg)
	}
	parsed, err := token.ParseIDToken(idToken)
	if err != nil {
		t.Fatalf("ParseIDToken: %v", err)
	}
	if _, err := parsed.Validate(km.public[alg], token.IDTokenValidatePolicy{
		ExpectedIssuer: testIssuer, ExpectedAudience: id.String(),
		Algorithm: alg, Now: h.now, MaxLifetime: 10 * time.Minute,
		AccessToken: result.AccessToken.Reveal(),
	}); err != nil {
		t.Fatalf("ID token doesn't verify under %v: %v", alg, err)
	}
}

// TestResponseSigningNeverFallsBack: with the key for one client's
// algorithm gone after New, that client's responses fail with
// server_error rather than being signed with another algorithm the
// server offers, while a client of the same server whose algorithm still
// has its key is unaffected.
func TestResponseSigningNeverFallsBack(t *testing.T) {
	both := server.AlgorithmSet{fapi.ES256, fapi.PS256}
	t.Run("ID token and UserInfo", func(t *testing.T) {
		km := newRSKeyManager(t, fapi.ES256, fapi.PS256)
		h := newRSHarness(t, server.ProfileFAPISecurity, rsAlgorithms{idToken: both, jarm: both, userInfo: both}, km)
		esClient := rsRegister(t, h, rsClientES256, rsChoice{idToken: fapi.ES256, userInfo: fapi.ES256})
		psClient := rsRegister(t, h, rsClientPS256, rsChoice{idToken: fapi.PS256, userInfo: fapi.PS256})
		esCode, psCode := rsCode(t, h, rsClientES256), rsCode(t, h, rsClientPS256)
		km.withdraw(fapi.PS256)

		_, err := rsExchange(t, h, rsClientPS256, psCode)
		wantSigningServerError(t, err, "ID token")
		result, err := rsExchange(t, h, rsClientES256, esCode)
		if err != nil {
			t.Fatalf("ExchangeAuthorizationCode(ES256 client): %v", err)
		}
		checkIDTokenSignedWith(t, h, rsClientES256, km, fapi.ES256, result)

		claims := map[string]json.RawMessage{"sub": jsonRaw(t, "user-1")}
		_, srvErr := h.server.SignUserInfoResponse(context.Background(), psClient, claims)
		wantSigningServerError(t, srvErr, "userinfo")
		if _, srvErr := h.server.SignUserInfoResponse(context.Background(), esClient, claims); srvErr != nil {
			t.Fatalf("SignUserInfoResponse(ES256 client): %v", srvErr)
		}
	})
	t.Run("JARM", func(t *testing.T) {
		km := newRSKeyManager(t, fapi.ES256, fapi.PS256)
		h := newRSHarness(t, server.ProfileFAPISecurityWithMessageSigning, rsAlgorithms{idToken: both, jarm: both}, km)
		rsRegister(t, h, rsClientES256, rsChoice{idToken: fapi.ES256, jarm: fapi.ES256})
		rsRegister(t, h, rsClientPS256, rsChoice{idToken: fapi.PS256, jarm: fapi.PS256})
		esPushed, err := rsPush(t, h, rsClientES256, "openid accounts", nil)
		if err != nil {
			t.Fatalf("PushAuthorizationRequest(ES256 client): %v", err)
		}
		psPushed, err := rsPush(t, h, rsClientPS256, "openid accounts", nil)
		if err != nil {
			t.Fatalf("PushAuthorizationRequest(PS256 client): %v", err)
		}
		km.withdraw(fapi.PS256)

		local, ok := rsComplete(t, h, rsClientPS256, psPushed).(server.AuthorizationLocalError)
		if !ok {
			t.Fatalf("CompleteAuthorization(PS256 client) redirected, want a local error")
		}
		wantSigningServerError(t, local.Error, "authorization response")
		response := rsRedirect(t, rsComplete(t, h, rsClientES256, esPushed)).Get("response")
		if got := jwsAlgorithm(t, response); got != "ES256" {
			t.Fatalf("ES256 client's JARM response signed with %s", got)
		}
	})
}

// TestNewRequiresSigningKeyForEveryAlgorithm: New resolves and
// test-signs a key for every algorithm in each signing set, so a server
// offering one its key manager has no key for fails at startup.
func TestNewRequiresSigningKeyForEveryAlgorithm(t *testing.T) {
	both := server.AlgorithmSet{fapi.ES256, fapi.PS256}
	for _, tc := range []struct {
		name    string
		purpose keys.SigningPurpose
		mutate  func(*server.Config)
	}{
		{"ID token", keys.IDTokenSigning, func(c *server.Config) { c.Algorithms.IDToken = both }},
		{"JARM", keys.JARMSigning, func(c *server.Config) {
			c.Profile = server.ProfileFAPISecurityWithMessageSigning
			c.Limits.JARMResponseLifetime = time.Minute
			c.Algorithms.JARM = both
		}},
		{"UserInfo", keys.UserInfoSigning, func(c *server.Config) { c.Algorithms.UserInfo = both }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := validConfig(t)
			cfg.Algorithms.JARM = server.AlgorithmSet{fapi.ES256}
			deps := validDependencies()
			deps.Keys = newRSKeyManager(t, fapi.ES256)
			tc.mutate(&cfg)
			_, err := server.New(cfg, deps)
			if err == nil || !strings.Contains(err.Error(), tc.purpose.String()) || !strings.Contains(err.Error(), "PS256") {
				t.Fatalf("New = %v, want an error naming %v and PS256", err, tc.purpose)
			}
			deps.Keys = newRSKeyManager(t, fapi.ES256, fapi.PS256)
			if _, err := server.New(cfg, deps); err != nil {
				t.Fatalf("New with both keys: %v", err)
			}
		})
	}
}

// TestSigningAlgorithmSetsPublished: discovery lists each signing set
// whole, in order — the JARM one only under
// ProfileFAPISecurityWithMessageSigning and the UserInfo one only when
// set — and the JWK Set publishes a key for every algorithm in them.
func TestSigningAlgorithmSetsPublished(t *testing.T) {
	km := newRSKeyManager(t, fapi.ES256, fapi.PS256)
	h := newRSHarness(t, server.ProfileFAPISecurityWithMessageSigning, rsAlgorithms{
		idToken: server.AlgorithmSet{fapi.PS256, fapi.ES256}, jarm: server.AlgorithmSet{fapi.ES256, fapi.PS256}, userInfo: server.AlgorithmSet{fapi.PS256},
	}, km)
	md := h.server.Metadata(context.Background())
	for _, field := range []struct {
		name      string
		got, want []string
	}{
		{"id_token_signing_alg_values_supported", md.IDTokenSigningAlgValuesSupported, []string{"PS256", "ES256"}},
		{"authorization_signing_alg_values_supported", md.AuthorizationSigningAlgValuesSupported, []string{"ES256", "PS256"}},
		{"userinfo_signing_alg_values_supported", md.UserinfoSigningAlgValuesSupported, []string{"PS256"}},
	} {
		if !slices.Equal(field.got, field.want) {
			t.Errorf("%s = %v, want %v", field.name, field.got, field.want)
		}
	}

	set, err := h.server.PublicJWKS(context.Background())
	if err != nil {
		t.Fatalf("PublicJWKS: %v", err)
	}
	published := map[string]string{}
	for _, k := range set.Keys {
		encoded, err := json.Marshal(k)
		if err != nil {
			t.Fatalf("marshal JWK: %v", err)
		}
		var jwk struct {
			KeyType string `json:"kty"`
		}
		if err := json.Unmarshal(encoded, &jwk); err != nil {
			t.Fatalf("unmarshal JWK: %v", err)
		}
		published[k.KeyID()] = jwk.KeyType
	}
	if published["as-ES256"] != "EC" || published["as-PS256"] != "RSA" {
		t.Fatalf("JWK Set kids and key types = %v, want as-ES256 (EC) and as-PS256 (RSA)", published)
	}

	baseline := newRSHarness(t, server.ProfileFAPISecurity, rsAlgorithms{idToken: server.AlgorithmSet{fapi.ES256}, jarm: server.AlgorithmSet{fapi.ES256, fapi.PS256}}, km)
	md = baseline.server.Metadata(context.Background())
	if md.AuthorizationSigningAlgValuesSupported != nil || md.UserinfoSigningAlgValuesSupported != nil {
		t.Fatalf("baseline metadata lists authorization %v and userinfo %v signing algorithms, want neither", md.AuthorizationSigningAlgValuesSupported, md.UserinfoSigningAlgValuesSupported)
	}
}

// TestIDTokenHintUnderAnyAlgorithmInSet: an id_token_hint names its end
// user whichever algorithm in Algorithms.IDToken it was signed with, so
// one signed under the algorithm a client chose before is still accepted
// once it has chosen another; a hint signed with an algorithm outside
// the set is the client's invalid_request, never a failure to find a key
// for it.
func TestIDTokenHintUnderAnyAlgorithmInSet(t *testing.T) {
	es256 := server.AlgorithmSet{fapi.ES256}
	km := newRSKeyManager(t, fapi.ES256, fapi.PS256)
	h := newRSHarness(t, server.ProfileFAPISecurity, rsAlgorithms{idToken: server.AlgorithmSet{fapi.ES256, fapi.PS256}, jarm: es256}, km)
	rsRegister(t, h, testClientID, rsChoice{idToken: fapi.PS256})
	result, err := rsExchange(t, h, testClientID, rsCode(t, h, testClientID))
	if err != nil {
		t.Fatalf("ExchangeAuthorizationCode: %v", err)
	}
	hint := result.IDToken.Reveal()
	if got := jwsAlgorithm(t, hint); got != "PS256" {
		t.Fatalf("hint signed with %s, want PS256", got)
	}

	rsRegister(t, h, testClientID, rsChoice{idToken: fapi.ES256})
	if sub, err := h.server.VerifyIDTokenHint(context.Background(), hint, testClientID); err != nil || sub != "user-1" {
		t.Fatalf("VerifyIDTokenHint = %q, %v; want user-1", sub, err)
	}
	if _, err := rsPush(t, h, testClientID, "openid accounts", map[string]string{"id_token_hint": hint}); err != nil {
		t.Fatalf("PushAuthorizationRequest with a PS256 id_token_hint: %v", err)
	}

	// Another server at the same issuer offering ES256 alone, with no
	// PS256 key at all.
	esOnly := newRSHarness(t, server.ProfileFAPISecurity, rsAlgorithms{idToken: es256, jarm: es256}, newRSKeyManager(t, fapi.ES256))
	rsRegister(t, esOnly, testClientID, rsChoice{})
	if _, err := esOnly.server.VerifyIDTokenHint(context.Background(), hint, testClientID); err == nil || serverErrorCode(t, err) != server.ErrorInvalidRequest {
		t.Fatalf("VerifyIDTokenHint(PS256 hint, ES256 server) = %v, want invalid_request", err)
	}
	if _, err := rsPush(t, esOnly, testClientID, "openid accounts", map[string]string{"id_token_hint": hint}); err == nil || serverErrorCode(t, err) != server.ErrorInvalidRequest {
		t.Fatalf("PushAuthorizationRequest(PS256 hint, ES256 server) = %v, want invalid_request", err)
	}
}

// TestCheckClientRegistrationReportsSigningAlgorithms: a client no
// algorithm can be chosen for, for a response this server would sign for
// it, is reported, naming its field; one that can be served isn't.
func TestCheckClientRegistrationReportsSigningAlgorithms(t *testing.T) {
	both := server.AlgorithmSet{fapi.ES256, fapi.PS256}
	km := newRSKeyManager(t, fapi.ES256, fapi.PS256)
	h := newRSHarness(t, server.ProfileFAPISecurity, rsAlgorithms{idToken: both, jarm: both, userInfo: server.AlgorithmSet{fapi.ES256}}, km)
	jarmServer := newRSHarness(t, server.ProfileFAPISecurityWithMessageSigning, rsAlgorithms{idToken: server.AlgorithmSet{fapi.ES256}, jarm: both}, km)
	noOpenID, err := storage.NewRegisteredClient(storage.RegisteredClientConfig{
		ID: "no-openid", RedirectURIs: []fapi.RegisteredRedirectURI{testRedirectURI},
		ClientAssertionAlgorithm: fapi.ES256, AllowedScopes: []string{"accounts"},
	})
	if err != nil {
		t.Fatalf("NewRegisteredClient: %v", err)
	}
	for _, tc := range []struct {
		name   string
		server *server.Server
		client storage.RegisteredClient
		field  string
	}{
		{"every algorithm chosen", h.server, rsClient(t, testClientID, rsChoice{idToken: fapi.PS256, userInfo: fapi.ES256}), ""},
		{"no ID token algorithm, several offered", h.server, rsClient(t, testClientID, rsChoice{userInfo: fapi.ES256}), "IDTokenSigningAlgorithm"},
		{"no ID token algorithm, never given ID tokens", h.server, noOpenID, ""},
		{"UserInfo algorithm not offered", h.server, rsClient(t, testClientID, rsChoice{idToken: fapi.ES256, userInfo: fapi.PS256}), "UserInfoSigningAlgorithm"},
		{"no JARM algorithm, several offered", jarmServer.server, rsClient(t, testClientID, rsChoice{}), "AuthorizationResponseSigningAlgorithm"},
		{"JARM algorithm chosen", jarmServer.server, rsClient(t, testClientID, rsChoice{jarm: fapi.PS256}), ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := tc.server.CheckClientRegistration(tc.client)
			switch {
			case tc.field == "" && err != nil:
				t.Fatalf("CheckClientRegistration = %v, want nil", err)
			case tc.field != "" && (err == nil || !strings.Contains(err.Error(), tc.field)):
				t.Fatalf("CheckClientRegistration = %v, want an error naming %s", err, tc.field)
			}
		})
	}
}

// TestNewLimitsAutomaticRegistrationToOneSigningAlgorithm: with
// automatic registration enabled, New refuses a signing set listing more
// than one algorithm for a response this server signs — an
// automatically registered client chooses none, so would be given none
// — and accepts one entry, an empty UserInfo set, and a JARM set this
// profile never signs with.
func TestNewLimitsAutomaticRegistrationToOneSigningAlgorithm(t *testing.T) {
	f := setupAutomaticRegistrationFixture(t, testRedirectURI)
	both := server.AlgorithmSet{fapi.ES256, fapi.PS256}
	for _, tc := range []struct {
		name   string
		mutate func(*server.Config)
		field  string
	}{
		{"one of each", func(c *server.Config) { c.Algorithms.UserInfo = server.AlgorithmSet{fapi.ES256} }, ""},
		{"several id token algorithms", func(c *server.Config) { c.Algorithms.IDToken = both }, "algorithms.id_token"},
		{"several userinfo algorithms", func(c *server.Config) { c.Algorithms.UserInfo = both }, "algorithms.user_info"},
		{"several jarm algorithms, unsigned responses", func(c *server.Config) { c.Algorithms.JARM = both }, ""},
		{"several jarm algorithms, signed responses", func(c *server.Config) {
			c.Profile = server.ProfileFAPISecurityWithMessageSigning
			c.Algorithms.JARM = both
		}, "algorithms.jarm"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg, deps := automaticRegistrationTestConfig(t, f, func(c *server.Config, d *server.Dependencies) {
				d.Keys = newRSKeyManager(t, fapi.ES256, fapi.PS256)
				tc.mutate(c)
			})
			_, err := server.New(cfg, deps)
			switch {
			case tc.field == "" && err != nil:
				t.Fatalf("New = %v, want nil", err)
			case tc.field != "" && (err == nil || !strings.Contains(err.Error(), tc.field) || !strings.Contains(err.Error(), "automatic registration")):
				t.Fatalf("New = %v, want %s refused for automatic registration", err, tc.field)
			}
		})
	}
}
