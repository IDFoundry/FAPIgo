package server_test

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	fapi "go.idfoundry.dev/fapigo"
	"go.idfoundry.dev/fapigo/extension"
	"go.idfoundry.dev/fapigo/internal/clientassertion"
	"go.idfoundry.dev/fapigo/internal/mtls"
	"go.idfoundry.dev/fapigo/internal/token"
	"go.idfoundry.dev/fapigo/keys"
	"go.idfoundry.dev/fapigo/server"
	"go.idfoundry.dev/fapigo/storage"
)

// newHarnessWithClientCredentialsGrant mirrors newHarness (baseline
// profile, request objects allowed) exactly, except
// Config.ClientCredentialsGrant is enabled, testClientID is registered
// with senderConstrain and AllowedScopes ["accounts"] (deliberately
// excluding "openid"/"offline_access" — neither ID tokens nor refresh
// tokens are ever relevant to this grant, so a test scope that could be
// mistaken for triggering either would be misleading), and
// AllowsClientCredentialsGrant is clientAllowsGrant.
func newHarnessWithClientCredentialsGrant(t *testing.T, senderConstrain storage.SenderConstrain, clientAllowsGrant bool) harness {
	t.Helper()
	now := time.Now()
	key := generateKey(t)
	serverKey := generateKey(t)

	client, err := storage.NewRegisteredClient(storage.RegisteredClientConfig{
		ID:                           testClientID,
		RedirectURIs:                 []fapi.RegisteredRedirectURI{testRedirectURI},
		ClientAssertionAlgorithm:     fapi.ES256,
		SenderConstrain:              senderConstrain,
		AllowedScopes:                []string{"accounts"},
		AllowsClientCredentialsGrant: clientAllowsGrant,
	})
	if err != nil {
		t.Fatalf("NewRegisteredClient: %v", err)
	}

	issuer, err := fapi.ParseIssuerURL(testIssuer)
	if err != nil {
		t.Fatalf("ParseIssuerURL: %v", err)
	}

	clients := &fakeClientRepository{clients: map[fapi.ClientID]storage.RegisteredClient{testClientID: client}}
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
		Assurance:              server.AssuranceDevelopment,
		ClientCredentialsGrant: true,
	}
	serverKeyManager := &fakeKeyManager{key: serverKey, keyID: "as-key-1"}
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

	srv, err := server.New(cfg, deps)
	if err != nil {
		t.Fatalf("server.New: %v", err)
	}
	return harness{server: srv, clients: clients, key: key, serverKey: serverKey, transactions: transactions, grants: grants, audit: audit, revocation: revocation, now: now, cfg: cfg, deps: deps}
}

func clientCredentialsFormParams(assertion, scope string) []server.FormParameter {
	return []server.FormParameter{
		formParam("client_assertion", assertion),
		formParam("client_assertion_type", clientassertion.AssertionType),
		formParam("grant_type", "client_credentials"),
		formParam("scope", scope),
	}
}

// fakeRARPolicy is a minimal, deterministic
// server.RARPolicy: it grants every requested detail
// object whose "type" member is in allow, up to maxGranted of them (0
// means unlimited — enough to test allow/deny-by-type and narrowing a
// multi-object request down to a subset), or returns authorizeErr
// verbatim if set. It records the request it was asked about in seen,
// when that is set.
type fakeRARPolicy struct {
	allow        map[string]bool
	maxGranted   int
	authorizeErr error
	seen         *server.RARPolicyRequest
}

func (p fakeRARPolicy) Authorize(_ context.Context, request server.RARPolicyRequest) ([]json.RawMessage, error) {
	requested := request.Requested
	if p.seen != nil {
		*p.seen = request
	}
	if p.authorizeErr != nil {
		return nil, p.authorizeErr
	}
	granted := make([]json.RawMessage, 0, len(requested))
	for _, raw := range requested {
		if p.maxGranted > 0 && len(granted) >= p.maxGranted {
			break
		}
		var head struct {
			Type string `json:"type"`
		}
		if err := json.Unmarshal(raw, &head); err != nil {
			continue
		}
		if p.allow[head.Type] {
			granted = append(granted, raw)
		}
	}
	return granted, nil
}

// newHarnessWithClientCredentialsGrantAndRAR mirrors
// newHarnessWithClientCredentialsGrant (client_credentials always
// enabled, testClientID always opted in) with Config.RAR set to
// registry and Dependencies.ClientCredentialsRARPolicy set to policy
// (nil is valid — several tests exercise the "no policy configured"
// rejection) — RFC 9396 §6's client_credentials authorization_details
// support has no resource-owner grant step of its own, so it doesn't
// need newHarnessWithRAR's heavier PAR/CIBA-shaped wiring (backchannel
// store, request-object algorithms, etc.).
func newHarnessWithClientCredentialsGrantAndRAR(t *testing.T, registry *extension.RARRegistry, policy server.RARPolicy) harness {
	t.Helper()
	return newHarnessWithClientCredentialsGrantAndRARTypes(t, registry, policy, []string{"payment"})
}

// newHarnessWithClientCredentialsGrantAndRARTypes is
// newHarnessWithClientCredentialsGrantAndRAR with testClientID registered
// for types instead of just "payment".
func newHarnessWithClientCredentialsGrantAndRARTypes(t *testing.T, registry *extension.RARRegistry, policy server.RARPolicy, types []string) harness {
	t.Helper()
	now := time.Now()
	key := generateKey(t)
	serverKey := generateKey(t)

	client, err := storage.NewRegisteredClient(storage.RegisteredClientConfig{
		ID:                           testClientID,
		RedirectURIs:                 []fapi.RegisteredRedirectURI{testRedirectURI},
		ClientAssertionAlgorithm:     fapi.ES256,
		SenderConstrain:              storage.SenderConstrainDPoP,
		AllowedScopes:                []string{"accounts"},
		AuthorizationDetailsTypes:    types,
		AllowsClientCredentialsGrant: true,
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
		Assurance:              server.AssuranceDevelopment,
		ClientCredentialsGrant: true,
		RAR:                    registry,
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
		Keys:                       serverKeyManager,
		AccessTokens:               server.JWTAccessTokens{Keys: serverKeyManager, Algorithm: fapi.ES256},
		Revocation:                 server.NoRevocation{},
		ClientCertificateTrust:     server.NoClientCertificateChainTrust{},
		Clock:                      fixedClock{now: now},
		Random:                     rand.Reader,
		ClientCredentialsRARPolicy: policy,
	}
	srv, err := server.New(cfg, deps)
	if err != nil {
		t.Fatalf("server.New: %v", err)
	}
	return harness{server: srv, key: key, serverKey: serverKey, now: now}
}

// TestRequestClientCredentialsTokenAuthorizationDetailsFlow covers RFC
// 9396 §6: an authorization_details token request parameter, checked
// against a Dependencies.ClientCredentialsRARPolicy (the client_credentials
// analogue of the resource-owner grant
// TestExchangeAuthorizationCodeMergesAuthorizationDetailsWithExistingTokenClaims's
// PAR/consent-shaped flow narrows against), then issued into the access
// token's own claim.
func TestRequestClientCredentialsTokenAuthorizationDetailsFlow(t *testing.T) {
	registry := newTestRARRegistry(t)
	policy := fakeRARPolicy{allow: map[string]bool{"payment": true}}
	h := newHarnessWithClientCredentialsGrantAndRAR(t, registry, policy)
	params := clientCredentialsFormParams(h.clientAssertion(t), "accounts")
	params = append(params, formParam("authorization_details", `[{"type":"payment","actions":["approve"],"amount":"SGD 10.00"}]`))

	result, err := h.server.RequestClientCredentialsToken(context.Background(), server.ClientCredentialsTokenRequest{
		HTTP:       server.FormRequest{Parameters: params},
		DPoPProofs: []string{createDPoPProof(t, generateKey(t), h.now)},
	})
	if err != nil {
		t.Fatalf("RequestClientCredentialsToken: %v", err)
	}
	if len(result.AuthorizationDetails) == 0 {
		t.Fatalf("TokenResult.AuthorizationDetails is empty")
	}
	values, err := registry.Parse(result.AuthorizationDetails)
	if err != nil {
		t.Fatalf("Parse granted authorization_details: %v", err)
	}
	details, err := extension.RARGet(values, paymentRARDef)
	if err != nil {
		t.Fatalf("RARGet: %v", err)
	}
	if len(details) != 1 || details[0].Fields.Amount != "SGD 10.00" {
		t.Fatalf("granted details = %+v, want one payment detail for SGD 10.00", details)
	}
	claim := authorizationDetailsAccessTokenClaim(t, result.AccessToken.Reveal(), &h.serverKey.PublicKey)
	if len(claim) == 0 {
		t.Fatalf("access token authorization_details claim is empty")
	}
}

// TestRequestClientCredentialsTokenAuthorizationDetailsPolicyNarrowsRequest
// covers a policy granting only a subset of a multi-object request —
// the client_credentials analogue of a resource owner approving less
// than a client asked for.
func TestRequestClientCredentialsTokenAuthorizationDetailsPolicyNarrowsRequest(t *testing.T) {
	registry := newTestRARRegistry(t)
	policy := fakeRARPolicy{allow: map[string]bool{"payment": true}, maxGranted: 1}
	h := newHarnessWithClientCredentialsGrantAndRAR(t, registry, policy)
	params := clientCredentialsFormParams(h.clientAssertion(t), "accounts")
	params = append(params, formParam("authorization_details", `[{"type":"payment","actions":["approve"],"amount":"SGD 10.00"},{"type":"payment","actions":["approve"],"amount":"SGD 20.00"}]`))

	result, err := h.server.RequestClientCredentialsToken(context.Background(), server.ClientCredentialsTokenRequest{
		HTTP:       server.FormRequest{Parameters: params},
		DPoPProofs: []string{createDPoPProof(t, generateKey(t), h.now)},
	})
	if err != nil {
		t.Fatalf("RequestClientCredentialsToken: %v", err)
	}
	values, err := registry.Parse(result.AuthorizationDetails)
	if err != nil {
		t.Fatalf("Parse granted authorization_details: %v", err)
	}
	details, err := extension.RARGet(values, paymentRARDef)
	if err != nil {
		t.Fatalf("RARGet: %v", err)
	}
	if len(details) != 1 || details[0].Fields.Amount != "SGD 10.00" {
		t.Fatalf("granted details = %+v, want only the first SGD 10.00 payment detail", details)
	}
}

func TestRequestClientCredentialsTokenRejectsMalformedAuthorizationDetails(t *testing.T) {
	h := newHarnessWithClientCredentialsGrantAndRAR(t, newTestRARRegistry(t), nil)
	params := clientCredentialsFormParams(h.clientAssertion(t), "accounts")
	params = append(params, formParam("authorization_details", `[{"type":"unregistered-type"}]`))

	_, err := h.server.RequestClientCredentialsToken(context.Background(), server.ClientCredentialsTokenRequest{
		HTTP:       server.FormRequest{Parameters: params},
		DPoPProofs: []string{createDPoPProof(t, generateKey(t), h.now)},
	})
	if err == nil {
		t.Fatalf("RequestClientCredentialsToken = nil error, want error")
	}
	if code := serverErrorCode(t, err); code != server.ErrorInvalidAuthorizationDetails {
		t.Fatalf("error code = %q, want %q", code, server.ErrorInvalidAuthorizationDetails)
	}
}

func TestRequestClientCredentialsTokenRejectsAuthorizationDetailsWithoutRARConfigured(t *testing.T) {
	h := newHarnessWithClientCredentialsGrant(t, storage.SenderConstrainDPoP, true) // Config.RAR left nil
	params := clientCredentialsFormParams(h.clientAssertion(t), "accounts")
	params = append(params, formParam("authorization_details", `[{"type":"payment","actions":["approve"]}]`))

	_, err := h.server.RequestClientCredentialsToken(context.Background(), server.ClientCredentialsTokenRequest{
		HTTP:       server.FormRequest{Parameters: params},
		DPoPProofs: []string{createDPoPProof(t, generateKey(t), h.now)},
	})
	if err == nil {
		t.Fatalf("RequestClientCredentialsToken = nil error, want error")
	}
	if code := serverErrorCode(t, err); code != server.ErrorInvalidAuthorizationDetails {
		t.Fatalf("error code = %q, want %q", code, server.ErrorInvalidAuthorizationDetails)
	}
}

// TestRequestClientCredentialsTokenRejectsAuthorizationDetailsWithoutPolicyConfigured
// covers Config.RAR being set (so authorization_details is structurally
// accepted) but Dependencies.ClientCredentialsRARPolicy left nil — the
// "unconfigured is not permissive" case ClientCredentialsRARPolicy's own
// doc comment describes, distinct from TestRequestClientCredentialsTokenRejectsAuthorizationDetailsWithoutRARConfigured
// above (which rejects earlier, at the structural-validation step,
// because Config.RAR itself is nil).
func TestRequestClientCredentialsTokenRejectsAuthorizationDetailsWithoutPolicyConfigured(t *testing.T) {
	h := newHarnessWithClientCredentialsGrantAndRAR(t, newTestRARRegistry(t), nil) // policy left nil
	params := clientCredentialsFormParams(h.clientAssertion(t), "accounts")
	params = append(params, formParam("authorization_details", `[{"type":"payment","actions":["approve"]}]`))

	_, err := h.server.RequestClientCredentialsToken(context.Background(), server.ClientCredentialsTokenRequest{
		HTTP:       server.FormRequest{Parameters: params},
		DPoPProofs: []string{createDPoPProof(t, generateKey(t), h.now)},
	})
	if err == nil {
		t.Fatalf("RequestClientCredentialsToken = nil error, want error")
	}
	if code := serverErrorCode(t, err); code != server.ErrorInvalidAuthorizationDetails {
		t.Fatalf("error code = %q, want %q", code, server.ErrorInvalidAuthorizationDetails)
	}
}

// TestRequestClientCredentialsTokenRejectsAuthorizationDetailsPolicyDeniesAll
// covers a configured policy that grants none of the requested detail
// objects — RFC 9396 §6's own "the AS refuses the request" framing,
// not a silent downgrade to no authorization_details.
func TestRequestClientCredentialsTokenRejectsAuthorizationDetailsPolicyDeniesAll(t *testing.T) {
	policy := fakeRARPolicy{allow: map[string]bool{}} // denies every type
	h := newHarnessWithClientCredentialsGrantAndRAR(t, newTestRARRegistry(t), policy)
	params := clientCredentialsFormParams(h.clientAssertion(t), "accounts")
	params = append(params, formParam("authorization_details", `[{"type":"payment","actions":["approve"]}]`))

	_, err := h.server.RequestClientCredentialsToken(context.Background(), server.ClientCredentialsTokenRequest{
		HTTP:       server.FormRequest{Parameters: params},
		DPoPProofs: []string{createDPoPProof(t, generateKey(t), h.now)},
	})
	if err == nil {
		t.Fatalf("RequestClientCredentialsToken = nil error, want error")
	}
	if code := serverErrorCode(t, err); code != server.ErrorInvalidAuthorizationDetails {
		t.Fatalf("error code = %q, want %q", code, server.ErrorInvalidAuthorizationDetails)
	}
}

// policyOutcomes are what a RARPolicy's error is answered with: a
// refusal, by ErrAuthorizationDetailsNotAllowed or an error wrapping
// it, is the request's fault, invalid_authorization_details; any other
// error is a policy that couldn't decide, server_error. Each keeps the
// policy's error as its cause.
func policyOutcomes() map[string]struct {
	err    error
	want   server.ErrorCode
	status int
} {
	return map[string]struct {
		err    error
		want   server.ErrorCode
		status int
	}{
		"refused":          {server.ErrAuthorizationDetailsNotAllowed, server.ErrorInvalidAuthorizationDetails, 400},
		"refused, wrapped": {fmt.Errorf("over the mandate's limit: %w", server.ErrAuthorizationDetailsNotAllowed), server.ErrorInvalidAuthorizationDetails, 400},
		"couldn't decide":  {errors.New("policy engine unreachable"), server.ErrorServerError, 500},
	}
}

// wantPolicyOutcome fails t unless err is the *server.Error with code
// want and status, keeping policyErr as its cause.
func wantPolicyOutcome(t *testing.T, err, policyErr error, want server.ErrorCode, status int) {
	t.Helper()
	var srvErr *server.Error
	if !errors.As(err, &srvErr) || srvErr.Code() != want || srvErr.HTTPStatus() != status {
		t.Fatalf("error = %v, want %d %s", err, status, want)
	}
	if !errors.Is(err, policyErr) {
		t.Errorf("error = %v, want it to keep the policy's %v", err, policyErr)
	}
}

// TestRequestClientCredentialsTokenTellsARefusalFromAFailedPolicy: at
// the token endpoint, ClientCredentialsRARPolicy refusing is
// invalid_authorization_details, and failing to decide (an unreachable
// policy engine, say) is server_error: the request wasn't at fault.
func TestRequestClientCredentialsTokenTellsARefusalFromAFailedPolicy(t *testing.T) {
	for name, tc := range policyOutcomes() {
		t.Run(name, func(t *testing.T) {
			h := newHarnessWithClientCredentialsGrantAndRAR(t, newTestRARRegistry(t), fakeRARPolicy{authorizeErr: tc.err})
			params := clientCredentialsFormParams(h.clientAssertion(t), "accounts")
			params = append(params, formParam("authorization_details", `[{"type":"payment","actions":["approve"]}]`))
			_, err := h.server.RequestClientCredentialsToken(context.Background(), server.ClientCredentialsTokenRequest{
				HTTP:       server.FormRequest{Parameters: params},
				DPoPProofs: []string{createDPoPProof(t, generateKey(t), h.now)},
			})
			wantPolicyOutcome(t, err, tc.err, tc.want, tc.status)
		})
	}
}

// TestRARPolicyIsToldTheClientAndTheGrant: the policy is given the
// registered client, the grant the details are requested under and the
// details, at each of the three places one is consulted, so one policy
// can serve several and decide by the client's registration.
func TestRARPolicyIsToldTheClientAndTheGrant(t *testing.T) {
	check := func(t *testing.T, seen server.RARPolicyRequest, grantType string) {
		t.Helper()
		if seen.Client.ID() != testClientID || seen.GrantType != grantType {
			t.Errorf("policy was asked about client %q under %q, want %q under %q", seen.Client.ID(), seen.GrantType, testClientID, grantType)
		}
		if len(seen.Requested) != 1 || !strings.Contains(string(seen.Requested[0]), `"payment"`) {
			t.Errorf("policy was asked about %s, want the one payment detail", seen.Requested)
		}
	}
	policy := func(seen *server.RARPolicyRequest) fakeRARPolicy {
		return fakeRARPolicy{allow: map[string]bool{"payment": true}, seen: seen}
	}
	t.Run("client credentials", func(t *testing.T) {
		var seen server.RARPolicyRequest
		h := newHarnessWithClientCredentialsGrantAndRAR(t, newTestRARRegistry(t), policy(&seen))
		params := clientCredentialsFormParams(h.clientAssertion(t), "accounts")
		params = append(params, formParam("authorization_details", `[{"type":"payment","actions":["approve"]}]`))
		if _, err := h.server.RequestClientCredentialsToken(context.Background(), server.ClientCredentialsTokenRequest{
			HTTP:       server.FormRequest{Parameters: params},
			DPoPProofs: []string{createDPoPProof(t, generateKey(t), h.now)},
		}); err != nil {
			t.Fatalf("RequestClientCredentialsToken: %v", err)
		}
		check(t, seen, "client_credentials")
	})
	t.Run("pushed authorization request", func(t *testing.T) {
		var seen, ciba server.RARPolicyRequest
		h := newHarnessWithRAR(t, server.ProfileFAPISecurity, newTestRARRegistry(t), policy(&seen), policy(&ciba))
		if _, err := h.server.PushAuthorizationRequest(context.Background(), server.PushAuthorizationRequest{
			HTTP: server.FormRequest{Parameters: plainFormParameters(t, h.clientAssertion(t), map[string]string{
				"authorization_details": `[{"type":"payment","actions":["approve"]}]`,
			})},
		}); err != nil {
			t.Fatalf("PushAuthorizationRequest: %v", err)
		}
		check(t, seen, "authorization_code")
		if ciba.GrantType != "" {
			t.Errorf("the CIBA policy was asked about a pushed authorization request: %+v", ciba)
		}
	})
	t.Run("backchannel authentication request", func(t *testing.T) {
		var seen, authCode server.RARPolicyRequest
		h := newHarnessWithRAR(t, server.ProfileFAPISecurity, newTestRARRegistry(t), policy(&authCode), policy(&seen))
		params := standardBackchannelParams(t)
		params["authorization_details"] = jsonRaw(t, []testPaymentDetail{{Type: "payment", Actions: []string{"approve"}}})
		beginBackchannel(t, h, params)
		check(t, seen, server.CIBAGrantType)
		if authCode.GrantType != "" {
			t.Errorf("the authorization code policy was asked about a backchannel request: %+v", authCode)
		}
	})
}

// TestPushAuthorizationRequestTellsARefusalFromAFailedPolicy: at the
// pushed authorization request endpoint too, a policy that couldn't
// decide is server_error, not the client's invalid_authorization_details.
func TestPushAuthorizationRequestTellsARefusalFromAFailedPolicy(t *testing.T) {
	for name, tc := range policyOutcomes() {
		t.Run(name, func(t *testing.T) {
			h := newHarnessWithRAR(t, server.ProfileFAPISecurity, newTestRARRegistry(t), fakeRARPolicy{authorizeErr: tc.err}, nil)
			_, err := h.server.PushAuthorizationRequest(context.Background(), server.PushAuthorizationRequest{
				HTTP: server.FormRequest{Parameters: plainFormParameters(t, h.clientAssertion(t), map[string]string{
					"authorization_details": `[{"type":"payment","actions":["approve"]}]`,
				})},
			})
			wantPolicyOutcome(t, err, tc.err, tc.want, tc.status)
		})
	}
}

func TestRequestClientCredentialsTokenSuccessDPoP(t *testing.T) {
	h := newHarnessWithClientCredentialsGrant(t, storage.SenderConstrainDPoP, true)
	dpopKey := generateKey(t)

	result, err := h.server.RequestClientCredentialsToken(context.Background(), server.ClientCredentialsTokenRequest{
		HTTP:       server.FormRequest{Parameters: clientCredentialsFormParams(h.clientAssertion(t), "accounts")},
		DPoPProofs: []string{createDPoPProof(t, dpopKey, h.now)},
	})
	if err != nil {
		t.Fatalf("RequestClientCredentialsToken: %v", err)
	}
	if result.AccessToken.Reveal() == "" {
		t.Fatalf("AccessToken is empty")
	}
	if result.TokenType != "DPoP" {
		t.Fatalf("TokenType = %q, want %q", result.TokenType, "DPoP")
	}
	if result.Scope != "accounts" {
		t.Fatalf("Scope = %q, want %q", result.Scope, "accounts")
	}
	if result.HasIDToken {
		t.Fatalf("HasIDToken = true, want false — client_credentials issues no ID token")
	}
	if result.HasRefreshToken {
		t.Fatalf("HasRefreshToken = true, want false — RFC 6749 §4.4.3")
	}

	parsedAT, err := token.ParseAccessToken(result.AccessToken.Reveal())
	if err != nil {
		t.Fatalf("ParseAccessToken: %v", err)
	}
	dpopJWK, err := jwkThumbprintFor(dpopKey)
	if err != nil {
		t.Fatalf("thumbprint: %v", err)
	}
	validatedAT, err := parsedAT.Validate(&h.serverKey.PublicKey, token.AccessTokenValidatePolicy{
		ExpectedIssuer: testIssuer, ExpectedAudience: testIssuer,
		Algorithm: fapi.ES256, Now: h.now, MaxLifetime: 10 * time.Minute,
	})
	if err != nil {
		t.Fatalf("Validate access token: %v", err)
	}
	if validatedAT.JKT != dpopJWK.String() {
		t.Fatalf("access token JKT = %q, want %q", validatedAT.JKT, dpopJWK.String())
	}
	if validatedAT.Subject != testClientID.String() {
		t.Fatalf("access token Subject = %q, want the client's own ID %q", validatedAT.Subject, testClientID)
	}
	if validatedAT.ClientID != testClientID.String() {
		t.Fatalf("access token ClientID = %q, want %q", validatedAT.ClientID, testClientID)
	}
	// RFC 9068 §5: marked as the client's own token, so a resource
	// server can tell it from a user token with the same subject.
	if got := string(validatedAT.Parameters["grant_type"]); got != `"client_credentials"` {
		t.Fatalf("access token grant_type = %s, want \"client_credentials\"", got)
	}
}

func TestRequestClientCredentialsTokenSuccessMTLS(t *testing.T) {
	h := newHarnessWithClientCredentialsGrant(t, storage.SenderConstrainMTLS, true)
	cert := selfSignedTestClientCert(t)

	result, err := h.server.RequestClientCredentialsToken(context.Background(), server.ClientCredentialsTokenRequest{
		HTTP:            server.FormRequest{Parameters: clientCredentialsFormParams(h.clientAssertion(t), "accounts")},
		PeerCertificate: cert,
	})
	if err != nil {
		t.Fatalf("RequestClientCredentialsToken: %v", err)
	}
	if result.TokenType != "Bearer" {
		t.Fatalf("TokenType = %q, want %q (RFC 8705 §3)", result.TokenType, "Bearer")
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
	if validatedAT.X5TS256 != mtls.Thumbprint(cert) {
		t.Fatalf("access token X5TS256 = %q, want %q", validatedAT.X5TS256, mtls.Thumbprint(cert))
	}
	if validatedAT.JKT != "" {
		t.Fatalf("access token JKT = %q, want empty (mTLS-bound, not DPoP-bound)", validatedAT.JKT)
	}
}

func TestRequestClientCredentialsTokenRejectsWhenServerGrantDisabled(t *testing.T) {
	h := newHarness(t, server.ProfileFAPISecurity, true) // ClientCredentialsGrant left false

	_, err := h.server.RequestClientCredentialsToken(context.Background(), server.ClientCredentialsTokenRequest{
		HTTP:       server.FormRequest{Parameters: clientCredentialsFormParams(h.clientAssertion(t), "accounts")},
		DPoPProofs: []string{createDPoPProof(t, generateKey(t), h.now)},
	})
	if err == nil {
		t.Fatalf("RequestClientCredentialsToken = nil error, want error")
	}
	if code := serverErrorCode(t, err); code != server.ErrorUnsupportedGrantType {
		t.Fatalf("error code = %q, want %q", code, server.ErrorUnsupportedGrantType)
	}
}

func TestRequestClientCredentialsTokenRejectsClientNotOptedIn(t *testing.T) {
	h := newHarnessWithClientCredentialsGrant(t, storage.SenderConstrainDPoP, false)

	_, err := h.server.RequestClientCredentialsToken(context.Background(), server.ClientCredentialsTokenRequest{
		HTTP:       server.FormRequest{Parameters: clientCredentialsFormParams(h.clientAssertion(t), "accounts")},
		DPoPProofs: []string{createDPoPProof(t, generateKey(t), h.now)},
	})
	if err == nil {
		t.Fatalf("RequestClientCredentialsToken = nil error, want error")
	}
	if code := serverErrorCode(t, err); code != server.ErrorUnauthorizedClient {
		t.Fatalf("error code = %q, want %q", code, server.ErrorUnauthorizedClient)
	}
}

func TestRequestClientCredentialsTokenRejectsMissingScope(t *testing.T) {
	h := newHarnessWithClientCredentialsGrant(t, storage.SenderConstrainDPoP, true)

	_, err := h.server.RequestClientCredentialsToken(context.Background(), server.ClientCredentialsTokenRequest{
		HTTP:       server.FormRequest{Parameters: clientCredentialsFormParams(h.clientAssertion(t), "")},
		DPoPProofs: []string{createDPoPProof(t, generateKey(t), h.now)},
	})
	if err == nil {
		t.Fatalf("RequestClientCredentialsToken = nil error, want error")
	}
	if code := serverErrorCode(t, err); code != server.ErrorInvalidScope {
		t.Fatalf("error code = %q, want %q", code, server.ErrorInvalidScope)
	}
}

func TestRequestClientCredentialsTokenRejectsDisallowedScope(t *testing.T) {
	h := newHarnessWithClientCredentialsGrant(t, storage.SenderConstrainDPoP, true)

	_, err := h.server.RequestClientCredentialsToken(context.Background(), server.ClientCredentialsTokenRequest{
		HTTP:       server.FormRequest{Parameters: clientCredentialsFormParams(h.clientAssertion(t), "openid")},
		DPoPProofs: []string{createDPoPProof(t, generateKey(t), h.now)},
	})
	if err == nil {
		t.Fatalf("RequestClientCredentialsToken = nil error, want error")
	}
	if code := serverErrorCode(t, err); code != server.ErrorInvalidScope {
		t.Fatalf("error code = %q, want %q", code, server.ErrorInvalidScope)
	}
}

// TestRequestClientCredentialsTokenRejectsUnregisteredScope guards the
// per-client scope allow-list: "payments" isn't in the client's
// AllowedScopes, so asking for it (alone or next to the registered
// "accounts") is refused with invalid_scope and audited as a failure.
func TestRequestClientCredentialsTokenRejectsUnregisteredScope(t *testing.T) {
	h := newHarnessWithClientCredentialsGrant(t, storage.SenderConstrainDPoP, true)

	for _, scope := range []string{"payments", "accounts payments"} {
		before := len(h.audit.events)
		_, err := h.server.RequestClientCredentialsToken(context.Background(), server.ClientCredentialsTokenRequest{
			HTTP:       server.FormRequest{Parameters: clientCredentialsFormParams(h.clientAssertion(t), scope)},
			DPoPProofs: []string{createDPoPProof(t, generateKey(t), h.now)},
		})
		if err == nil {
			t.Fatalf("scope %q: RequestClientCredentialsToken = nil error, want error", scope)
		}
		if code := serverErrorCode(t, err); code != server.ErrorInvalidScope {
			t.Fatalf("scope %q: error code = %q, want %q", scope, code, server.ErrorInvalidScope)
		}
		if len(h.audit.events) != before+1 {
			t.Fatalf("scope %q: recorded %d audit events, want 1", scope, len(h.audit.events)-before)
		}
		if ev := h.audit.events[before]; ev.Type != server.AuditEventRequestClientCredentialsToken || ev.Outcome != server.AuditOutcomeFailure {
			t.Fatalf("scope %q: audit event = %+v, want RequestClientCredentialsToken/Failure", scope, ev)
		}
	}
}

func TestRequestClientCredentialsTokenRejectsWrongGrantType(t *testing.T) {
	h := newHarnessWithClientCredentialsGrant(t, storage.SenderConstrainDPoP, true)
	params := clientCredentialsFormParams(h.clientAssertion(t), "accounts")
	for i := range params {
		if params[i].Name == "grant_type" {
			params[i].Value = "authorization_code"
		}
	}

	_, err := h.server.RequestClientCredentialsToken(context.Background(), server.ClientCredentialsTokenRequest{
		HTTP:       server.FormRequest{Parameters: params},
		DPoPProofs: []string{createDPoPProof(t, generateKey(t), h.now)},
	})
	if err == nil {
		t.Fatalf("RequestClientCredentialsToken = nil error, want error")
	}
	if code := serverErrorCode(t, err); code != server.ErrorUnsupportedGrantType {
		t.Fatalf("error code = %q, want %q", code, server.ErrorUnsupportedGrantType)
	}
}

// TestRequestClientCredentialsTokenRejectsMultipleDPoPProofs mirrors
// TestExchangeAuthorizationCodeRejectsMultipleDPoPProofs (see its own
// doc comment) for this grant.
func TestRequestClientCredentialsTokenRejectsMultipleDPoPProofs(t *testing.T) {
	h := newHarnessWithClientCredentialsGrant(t, storage.SenderConstrainDPoP, true)
	dpopKey := generateKey(t)

	_, err := h.server.RequestClientCredentialsToken(context.Background(), server.ClientCredentialsTokenRequest{
		HTTP:       server.FormRequest{Parameters: clientCredentialsFormParams(h.clientAssertion(t), "accounts")},
		DPoPProofs: []string{createDPoPProof(t, dpopKey, h.now), createDPoPProof(t, dpopKey, h.now)},
	})
	if code := serverErrorCode(t, err); code != server.ErrorInvalidDPoPProof {
		t.Fatalf("error code = %q, want %q", code, server.ErrorInvalidDPoPProof)
	}
}

func TestRequestClientCredentialsTokenRequiresDPoP(t *testing.T) {
	h := newHarnessWithClientCredentialsGrant(t, storage.SenderConstrainDPoP, true)

	_, err := h.server.RequestClientCredentialsToken(context.Background(), server.ClientCredentialsTokenRequest{
		HTTP: server.FormRequest{Parameters: clientCredentialsFormParams(h.clientAssertion(t), "accounts")},
	})
	if err == nil {
		t.Fatalf("RequestClientCredentialsToken = nil error, want error")
	}
	if code := serverErrorCode(t, err); code != server.ErrorInvalidRequest {
		t.Fatalf("error code = %q, want %q", code, server.ErrorInvalidRequest)
	}
}

func TestRequestClientCredentialsTokenMTLSRequiresPeerCertificate(t *testing.T) {
	h := newHarnessWithClientCredentialsGrant(t, storage.SenderConstrainMTLS, true)

	_, err := h.server.RequestClientCredentialsToken(context.Background(), server.ClientCredentialsTokenRequest{
		HTTP: server.FormRequest{Parameters: clientCredentialsFormParams(h.clientAssertion(t), "accounts")},
	})
	if err == nil {
		t.Fatalf("RequestClientCredentialsToken = nil error, want error")
	}
	if code := serverErrorCode(t, err); code != server.ErrorInvalidRequest {
		t.Fatalf("error code = %q, want %q", code, server.ErrorInvalidRequest)
	}
}

func TestRequestClientCredentialsTokenRejectsDuplicatedParameter(t *testing.T) {
	h := newHarnessWithClientCredentialsGrant(t, storage.SenderConstrainDPoP, true)
	params := clientCredentialsFormParams(h.clientAssertion(t), "accounts")
	params = append(params, formParam("scope", "accounts")) // duplicate

	_, err := h.server.RequestClientCredentialsToken(context.Background(), server.ClientCredentialsTokenRequest{
		HTTP:       server.FormRequest{Parameters: params},
		DPoPProofs: []string{createDPoPProof(t, generateKey(t), h.now)},
	})
	if err == nil {
		t.Fatalf("RequestClientCredentialsToken = nil error, want error")
	}
	if code := serverErrorCode(t, err); code != server.ErrorInvalidRequest {
		t.Fatalf("error code = %q, want %q", code, server.ErrorInvalidRequest)
	}
}

func TestRequestClientCredentialsTokenRejectsInvalidClientAssertion(t *testing.T) {
	h := newHarnessWithClientCredentialsGrant(t, storage.SenderConstrainDPoP, true)

	_, err := h.server.RequestClientCredentialsToken(context.Background(), server.ClientCredentialsTokenRequest{
		HTTP:       server.FormRequest{Parameters: clientCredentialsFormParams("not-a-valid-jwt", "accounts")},
		DPoPProofs: []string{createDPoPProof(t, generateKey(t), h.now)},
	})
	if err == nil {
		t.Fatalf("RequestClientCredentialsToken = nil error, want error")
	}
	if code := serverErrorCode(t, err); code != server.ErrorInvalidClient {
		t.Fatalf("error code = %q, want %q", code, server.ErrorInvalidClient)
	}
}

func TestRequestClientCredentialsTokenAuditsOutcomes(t *testing.T) {
	h := newHarnessWithClientCredentialsGrant(t, storage.SenderConstrainDPoP, true)

	if _, err := h.server.RequestClientCredentialsToken(context.Background(), server.ClientCredentialsTokenRequest{
		HTTP:       server.FormRequest{Parameters: clientCredentialsFormParams(h.clientAssertion(t), "openid")},
		DPoPProofs: []string{createDPoPProof(t, generateKey(t), h.now)},
	}); err == nil {
		t.Fatalf("expected disallowed-scope request to fail")
	}
	if _, err := h.server.RequestClientCredentialsToken(context.Background(), server.ClientCredentialsTokenRequest{
		HTTP:       server.FormRequest{Parameters: clientCredentialsFormParams(h.clientAssertion(t), "accounts")},
		DPoPProofs: []string{createDPoPProof(t, generateKey(t), h.now)},
	}); err != nil {
		t.Fatalf("RequestClientCredentialsToken: %v", err)
	}

	if len(h.audit.events) != 2 {
		t.Fatalf("recorded %d audit events, want 2", len(h.audit.events))
	}
	if h.audit.events[0].Type != server.AuditEventRequestClientCredentialsToken || h.audit.events[0].Outcome != server.AuditOutcomeFailure {
		t.Fatalf("first event = %+v, want RequestClientCredentialsToken/Failure", h.audit.events[0])
	}
	if h.audit.events[1].Type != server.AuditEventRequestClientCredentialsToken || h.audit.events[1].Outcome != server.AuditOutcomeSuccess {
		t.Fatalf("second event = %+v, want RequestClientCredentialsToken/Success", h.audit.events[1])
	}
}

// TestRequestClientCredentialsTokenRefusesEndUserScopes covers a client
// registered for openid and offline_access (as one also used for the
// authorization code flow would be): the client_credentials grant has no
// end user, so either scope is refused with invalid_scope, alone or
// alongside an ordinary scope, and an ordinary scope alone still works.
func TestRequestClientCredentialsTokenRefusesEndUserScopes(t *testing.T) {
	h := newHarnessWithClientCredentialsGrant(t, storage.SenderConstrainDPoP, true)
	client, err := storage.NewRegisteredClient(storage.RegisteredClientConfig{
		ID:                           testClientID,
		RedirectURIs:                 []fapi.RegisteredRedirectURI{testRedirectURI},
		ClientAssertionAlgorithm:     fapi.ES256,
		SenderConstrain:              storage.SenderConstrainDPoP,
		AllowedScopes:                []string{"openid", "offline_access", "accounts"},
		AllowsClientCredentialsGrant: true,
	})
	if err != nil {
		t.Fatalf("NewRegisteredClient: %v", err)
	}
	h.clients.clients[testClientID] = client

	for _, scope := range []string{"openid", "offline_access", "accounts openid", "offline_access accounts"} {
		_, err := h.server.RequestClientCredentialsToken(context.Background(), server.ClientCredentialsTokenRequest{
			HTTP:       server.FormRequest{Parameters: clientCredentialsFormParams(h.clientAssertion(t), scope)},
			DPoPProofs: []string{createDPoPProof(t, generateKey(t), h.now)},
		})
		if serverErrorCode(t, err) != server.ErrorInvalidScope {
			t.Fatalf("scope %q: %v, want invalid_scope", scope, err)
		}
	}
	result, err := h.server.RequestClientCredentialsToken(context.Background(), server.ClientCredentialsTokenRequest{
		HTTP:       server.FormRequest{Parameters: clientCredentialsFormParams(h.clientAssertion(t), "accounts")},
		DPoPProofs: []string{createDPoPProof(t, generateKey(t), h.now)},
	})
	if err != nil {
		t.Fatalf("scope accounts: %v", err)
	}
	if result.IDToken.Reveal() != "" || result.RefreshToken.Reveal() != "" {
		t.Fatalf("client_credentials result carries an ID token or refresh token")
	}
}
