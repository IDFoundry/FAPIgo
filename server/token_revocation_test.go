package server_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"sort"
	"strings"
	"testing"
	"time"

	fapi "go.idfoundry.dev/fapigo"
	"go.idfoundry.dev/fapigo/extension"
	"go.idfoundry.dev/fapigo/internal/clientassertion"
	"go.idfoundry.dev/fapigo/internal/jose"
	"go.idfoundry.dev/fapigo/internal/token"
	"go.idfoundry.dev/fapigo/keys"
	"go.idfoundry.dev/fapigo/server"
	"go.idfoundry.dev/fapigo/storage"
	"go.idfoundry.dev/fapigo/storage/memstore"
)

const testRevocationEndpoint = "https://as.example/revoke"

// newRevocationHarness is the attestation harness with the revocation
// endpoint enabled and testClientID allowed offline_access.
func newRevocationHarness(t *testing.T, attesterKey *ecdsa.PrivateKey) harness {
	t.Helper()
	return newRevocationHarnessWith(t, attesterKey, nil)
}

// newRevocationHarnessWith is newRevocationHarness with tweak, if
// non-nil, then adjusting the server's Config and testClientID's
// registration.
func newRevocationHarnessWith(t *testing.T, attesterKey *ecdsa.PrivateKey, tweak func(*server.Config, *storage.RegisteredClientConfig)) harness {
	t.Helper()
	revocation, err := fapi.ParseEndpointURL(testRevocationEndpoint)
	if err != nil {
		t.Fatal(err)
	}
	return newAttestationHarness(t, time.Now(), attesterKey, server.RegisteredAttesterKeys{}, func(cfg *server.Config, c *storage.RegisteredClientConfig) {
		cfg.Endpoints.Revocation = revocation
		cfg.AdditionalGrantTypes = []string{preAuthorizedCodeGrant}
		c.AllowedScopes = []string{"openid", "accounts", "offline_access"}
		if tweak != nil {
			tweak(cfg, c)
		}
	})
}

// revoke asks the revocation endpoint to revoke token, authenticated as
// instance.
func (i *attestedInstance) revoke(params ...server.FormParameter) error {
	_, err := i.revokeResult(params...)
	return err
}

// revokeResult is revoke, with what RevokeToken reports it revoked.
func (i *attestedInstance) revokeResult(params ...server.FormParameter) (server.TokenRevocationResult, error) {
	attestations, pops := i.headers()
	return i.h.server.RevokeToken(context.Background(), server.TokenRevocationRequest{
		HTTP:               server.FormRequest{Parameters: append([]server.FormParameter{formParam("client_id", testClientID.String())}, params...)},
		ClientAttestations: attestations, ClientAttestationPoPs: pops,
	})
}

func lastAudit(t *testing.T, h harness) server.AuditEvent {
	t.Helper()
	events := h.audit.all()
	return events[len(events)-1]
}

// TestRevokeTokenRevokesOnlyTheOwnersRefreshToken covers RFC 7009 for a
// client authenticated by Client Attestation: another installation's
// request is answered 200 but revokes nothing, the owning
// installation's revokes the token, and a repeat is still 200.
func TestRevokeTokenRevokesOnlyTheOwnersRefreshToken(t *testing.T) {
	attesterKey := generateKey(t)
	h := newRevocationHarness(t, attesterKey)
	owner := &attestedInstance{t: t, h: h, attesterKey: attesterKey, instanceKey: generateKey(t)}
	other := &attestedInstance{t: t, h: h, attesterKey: attesterKey, instanceKey: generateKey(t)}
	refreshToken := owner.issueRefreshToken()

	if err := other.revoke(formParam("token", refreshToken), formParam("token_type_hint", "refresh_token")); err != nil {
		t.Fatalf("revoke by another instance: %v, want 200", err)
	}
	if last := lastAudit(t, h); last.Outcome != server.AuditOutcomeSuccess || last.Description != "not revoked" {
		t.Errorf("audit for another instance's request = %+v, want a success described as not revoked", last)
	}
	if _, err := owner.refresh(refreshToken); err != nil {
		t.Fatalf("refresh after another instance's revocation: %v, want the token still live", err)
	}

	if err := owner.revoke(formParam("token", refreshToken)); err != nil {
		t.Fatalf("revoke by the owner: %v", err)
	}
	if last := lastAudit(t, h); last.Type != server.AuditEventRevokeToken || last.Outcome != server.AuditOutcomeSuccess || last.Description != "" {
		t.Errorf("last audit event = %+v, want a RevokeToken success that revoked the token", last)
	}
	if _, err := owner.refresh(refreshToken); serverErrorCode(t, err) != server.ErrorInvalidGrant {
		t.Fatalf("refresh after revocation: %v, want invalid_grant", err)
	}
	if err := owner.revoke(formParam("token", refreshToken)); err != nil {
		t.Fatalf("revoking an already revoked token: %v, want 200", err)
	}
	if err := owner.revoke(formParam("token", "unknown-token")); err != nil {
		t.Fatalf("revoking an unknown token: %v, want 200", err)
	}
	if last := lastAudit(t, h); last.Description != "not revoked" {
		t.Errorf("audit for an unknown token = %+v, want it described as not revoked", last)
	}
}

// TestRevokeTokenLeavesAnotherClientsRefreshTokenIntact covers
// RevokeToken's deliberate departure from RFC 7009 §2.1 for a client_id
// other than the one a refresh token was issued to: its request is
// answered 200, revokes nothing, and gets the same result and audit
// event as a request for a token that was never issued, so the endpoint
// is no oracle for whether another client's token is live. The token
// still refreshes for the client it was issued to.
func TestRevokeTokenLeavesAnotherClientsRefreshTokenIntact(t *testing.T) {
	const otherClientID fapi.ClientID = "rp-other"
	revocation, err := fapi.ParseEndpointURL(testRevocationEndpoint)
	if err != nil {
		t.Fatal(err)
	}
	h := rebuilt(t, newHarness(t, server.ProfileFAPISecurity, true), func(c *server.Config) { c.Endpoints.Revocation = revocation }, func(*server.Dependencies) {})
	issued, dpopKey := exchangeForTokensWithOfflineAccess(t, h)
	otherKey := generateKey(t)
	other, err := storage.NewRegisteredClient(storage.RegisteredClientConfig{
		ID:                       otherClientID,
		RedirectURIs:             []fapi.RegisteredRedirectURI{testRedirectURI},
		ClientAssertionAlgorithm: fapi.ES256,
		AllowedScopes:            []string{"openid", "accounts", "offline_access"},
	})
	if err != nil {
		t.Fatalf("NewRegisteredClient: %v", err)
	}
	h.clients.clients[otherClientID] = other
	h.deps.ClientKeys.(*fakeClientKeySource).keysByClient[otherClientID] = []keys.VerificationKey{{Algorithm: fapi.ES256, PublicKey: &otherKey.PublicKey}}

	// revokeAsOther asks to revoke refreshToken as otherClientID, and
	// returns the result and the audit event it recorded, without its
	// time.
	revokeAsOther := func(refreshToken string) (server.TokenRevocationResult, server.AuditEvent) {
		t.Helper()
		assertion, err := clientassertion.CreateAssertion(clientassertion.AssertionRequest{
			Signer: otherKey, Algorithm: fapi.ES256, ClientID: otherClientID.String(), Audience: testIssuer,
			Now: h.now, Lifetime: 30 * time.Second,
		})
		if err != nil {
			t.Fatalf("CreateAssertion: %v", err)
		}
		result, err := h.server.RevokeToken(context.Background(), server.TokenRevocationRequest{
			HTTP: server.FormRequest{Parameters: []server.FormParameter{
				formParam("client_assertion", assertion),
				formParam("client_assertion_type", clientassertion.AssertionType),
				formParam("token", refreshToken),
				formParam("token_type_hint", "refresh_token"),
			}},
		})
		if err != nil {
			t.Fatalf("RevokeToken as another client: %v, want 200", err)
		}
		event := lastAudit(t, h)
		event.Time = time.Time{}
		return result, event
	}

	unknownResult, unknownEvent := revokeAsOther("never-issued")
	result, event := revokeAsOther(issued.RefreshToken.Reveal())
	if result.Revoked || result != unknownResult {
		t.Errorf("another client's refresh token: result %+v, want %+v, as for a token never issued", result, unknownResult)
	}
	if event.Type != server.AuditEventRevokeToken || event.ClientID != otherClientID || event.Outcome != server.AuditOutcomeSuccess || event.Description != "not revoked" || event != unknownEvent {
		t.Errorf("another client's refresh token: audit event %+v, want %+v, a success described as not revoked, as for a token never issued", event, unknownEvent)
	}

	if _, err := h.server.RefreshAccessToken(context.Background(), server.RefreshTokenRequest{
		HTTP:       server.FormRequest{Parameters: refreshFormParams(h.clientAssertion(t), issued.RefreshToken.Reveal(), "")},
		DPoPProofs: []string{createDPoPProof(t, dpopKey, h.now)},
	}); err != nil {
		t.Fatalf("refresh by its own client after another client's revocation: %v, want the token still live", err)
	}
}

// TestRevokeTokenRevokesTheGrant covers a refresh token whose grant has
// a GrantID: revoking it revokes the grant, so the grant's access tokens
// stop working too (RFC 7009 §2.1).
func TestRevokeTokenRevokesTheGrant(t *testing.T) {
	attesterKey := generateKey(t)
	h := newRevocationHarness(t, attesterKey)
	owner := &attestedInstance{t: t, h: h, attesterKey: attesterKey, instanceKey: generateKey(t)}
	attested, binding := embedderTokenRequest(t, owner)
	refreshToken, err := issueRefreshToken(context.Background(), h.server, server.IssueAccessTokenRequest{
		GrantType: preAuthorizedCodeGrant, Client: attested, Binding: binding,
		Subject: mustSubjectID(t, "holder-1"), Scope: []string{"accounts"}, GrantID: "grant-1",
	})
	if err != nil {
		t.Fatalf("IssueAccessToken with a refresh token: %v", err)
	}
	if err := owner.revoke(formParam("token", refreshToken.Reveal())); err != nil {
		t.Fatalf("RevokeToken: %v", err)
	}
	h.revocation.mu.Lock()
	_, revoked := h.revocation.until["grant:grant-1@"+testIssuer]
	h.revocation.mu.Unlock()
	if !revoked {
		t.Error("the refresh token's grant wasn't revoked")
	}
}

// TestRevokeTokenRevokesTheCodeGrant covers a refresh token from the
// authorization code flow with no GrantID: revoking it revokes the code
// grant it came from, as code reuse does, so the access tokens issued
// under it stop working too (RFC 7009 §2.1).
func TestRevokeTokenRevokesTheCodeGrant(t *testing.T) {
	attesterKey := generateKey(t)
	h := newRevocationHarness(t, attesterKey)
	owner := &attestedInstance{t: t, h: h, attesterKey: attesterKey, instanceKey: generateKey(t)}
	refreshToken := owner.issueRefreshToken()
	if err := owner.revoke(formParam("token", refreshToken)); err != nil {
		t.Fatalf("RevokeToken: %v", err)
	}
	h.revocation.mu.Lock()
	defer h.revocation.mu.Unlock()
	var codeGrants int
	for key := range h.revocation.until {
		if strings.HasPrefix(key, "code-grant:") {
			codeGrants++
		}
	}
	if codeGrants != 1 {
		t.Errorf("revoked %d code grants, want the refresh token's one", codeGrants)
	}
}

// TestRevokeTokenRefusals covers every request RevokeToken answers with
// an error rather than 200, each recorded as a failure.
func TestRevokeTokenRefusals(t *testing.T) {
	attesterKey := generateKey(t)
	h := newRevocationHarness(t, attesterKey)
	owner := &attestedInstance{t: t, h: h, attesterKey: attesterKey, instanceKey: generateKey(t)}
	ctx := context.Background()

	cases := map[string]struct {
		revoke func() error
		want   server.ErrorCode
	}{
		"no token": {func() error { return owner.revoke() }, server.ErrorInvalidRequest},
		"own access token": {func() error {
			tokens, err := owner.refresh(owner.issueRefreshToken())
			if err != nil {
				t.Fatalf("refresh: %v", err)
			}
			return owner.revoke(formParam("token", tokens.AccessToken.Reveal()))
		}, server.ErrorUnsupportedTokenType},
		"repeated token": {func() error {
			return owner.revoke(formParam("token", "a"), formParam("token", "b"))
		}, server.ErrorInvalidRequest},
		"no client authentication": {func() error {
			_, err := h.server.RevokeToken(ctx, server.TokenRevocationRequest{HTTP: server.FormRequest{Parameters: []server.FormParameter{formParam("token", "x")}}})
			return err
		}, server.ErrorInvalidClient},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			if code := serverErrorCode(t, tc.revoke()); code != tc.want {
				t.Fatalf("error code = %q, want %q", code, tc.want)
			}
			if last := lastAudit(t, h); last.Type != server.AuditEventRevokeToken || last.Outcome != server.AuditOutcomeFailure {
				t.Errorf("last audit event = %+v, want a RevokeToken failure", last)
			}
		})
	}
}

// TestRevokeTokenRefusesOwnAccessTokensPast16KiB: the client's own live
// access token is refused with unsupported_token_type, and audited as a
// failure, at any size this server issues (Limits.MaxAccessTokenBytes),
// not only within the 16 KiB token.ParseAccessToken allows by default.
// With MaxAccessTokenClaimsBytes raised, the server issues tokens either
// side of 16 KiB, and both are answered alike.
func TestRevokeTokenRefusesOwnAccessTokensPast16KiB(t *testing.T) {
	registry, err := extension.NewRARRegistry(extension.RARLimits{MaxTotalBytes: 16 << 10, MaxDepth: 4}, extension.RARDefinition[testPaymentDetail]{Type: "payment", MaxObjects: 1, MaxBytesPerObject: 16 << 10})
	if err != nil {
		t.Fatal(err)
	}
	attesterKey := generateKey(t)
	h := newRevocationHarnessWith(t, attesterKey, func(cfg *server.Config, c *storage.RegisteredClientConfig) {
		cfg.Limits.MaxAccessTokenClaimsBytes = 16 << 10
		cfg.RAR = registry
		c.AuthorizationDetailsTypes = []string{"payment"}
	})
	owner := &attestedInstance{t: t, h: h, attesterKey: attesterKey, instanceKey: generateKey(t)}
	req := embedderAccessTokenRequest(t, owner, generateKey(t))
	// issue issues owner an access token for a payment whose amount is
	// digits long, so the token grows with digits.
	issue := func(digits int) string {
		req.AuthorizationDetails = []json.RawMessage{json.RawMessage(`{"type":"payment","actions":["approve"],"amount":"` + strings.Repeat("9", digits) + `"}`)}
		result, err := h.server.IssueAccessToken(context.Background(), req)
		if err != nil {
			t.Fatalf("IssueAccessToken with a %d-digit amount: %v", digits, err)
		}
		return result.AccessToken.Reveal()
	}
	// The longest token at most 16 KiB, and the next one up.
	digits := sort.Search(jose.DefaultMaxCompactBytes, func(n int) bool { return len(issue(n)) > jose.DefaultMaxCompactBytes })
	under, over := issue(digits-1), issue(digits)
	if len(under) > jose.DefaultMaxCompactBytes || len(over) <= jose.DefaultMaxCompactBytes {
		t.Fatalf("access tokens of %d and %d bytes, want one either side of %d", len(under), len(over), jose.DefaultMaxCompactBytes)
	}
	for name, accessToken := range map[string]string{"at most 16 KiB": under, "over 16 KiB": over} {
		t.Run(name, func(t *testing.T) {
			what := fmt.Sprintf("revoking the client's own %d-byte access token", len(accessToken))
			assertRequestErrorCode(t, what, owner.revoke(formParam("token", accessToken)), server.ErrorUnsupportedTokenType)
			if last := lastAudit(t, h); last.Type != server.AuditEventRevokeToken || last.Outcome != server.AuditOutcomeFailure || last.Description != string(server.ErrorUnsupportedTokenType) {
				t.Errorf("last audit event = %+v, want a RevokeToken failure for unsupported_token_type", last)
			}
		})
	}
}

// TestRevokeTokenNeedsTheEndpointConfigured covers a server without
// Config.Endpoints.Revocation: RevokeToken refuses, and Metadata has no
// revocation_endpoint.
func TestRevokeTokenNeedsTheEndpointConfigured(t *testing.T) {
	attesterKey := generateKey(t)
	h := newHarnessWithAttestationClientCredentials(t, attesterKey)
	instance := &attestedInstance{t: t, h: h, attesterKey: attesterKey, instanceKey: generateKey(t)}
	if code := serverErrorCode(t, instance.revoke(formParam("token", "x"))); code != server.ErrorServerError {
		t.Fatalf("RevokeToken without the endpoint: code %q, want server_error", code)
	}
	md := h.server.Metadata(context.Background())
	if md.RevocationEndpoint != nil || md.RevocationEndpointAuthMethodsSupported != nil || md.RevocationEndpointAuthSigningAlgValuesSupported != nil {
		t.Errorf("Metadata advertises revocation without the endpoint: %v %v %v", md.RevocationEndpoint, md.RevocationEndpointAuthMethodsSupported, md.RevocationEndpointAuthSigningAlgValuesSupported)
	}
}

func TestMetadataAdvertisesRevocationEndpoint(t *testing.T) {
	h := newRevocationHarness(t, generateKey(t))
	raw, err := json.Marshal(h.server.Metadata(context.Background()))
	if err != nil {
		t.Fatal(err)
	}
	var md struct {
		RevocationEndpoint string   `json:"revocation_endpoint"`
		AuthMethods        []string `json:"revocation_endpoint_auth_methods_supported"`
		TokenAuthMethods   []string `json:"token_endpoint_auth_methods_supported"`
		SigningAlgs        []string `json:"revocation_endpoint_auth_signing_alg_values_supported"`
		TokenSigningAlgs   []string `json:"token_endpoint_auth_signing_alg_values_supported"`
	}
	if err := json.Unmarshal(raw, &md); err != nil {
		t.Fatal(err)
	}
	if md.RevocationEndpoint != testRevocationEndpoint {
		t.Errorf("revocation_endpoint = %q, want %q", md.RevocationEndpoint, testRevocationEndpoint)
	}
	if strings.Join(md.AuthMethods, " ") != strings.Join(md.TokenAuthMethods, " ") || !strings.Contains(strings.Join(md.AuthMethods, " "), "attest_jwt_client_auth") {
		t.Errorf("revocation_endpoint_auth_methods_supported = %v, want the token endpoint's %v", md.AuthMethods, md.TokenAuthMethods)
	}
	// RFC 8414 §2: required when private_key_jwt is listed for the
	// revocation endpoint.
	if len(md.SigningAlgs) == 0 || strings.Join(md.SigningAlgs, " ") != strings.Join(md.TokenSigningAlgs, " ") {
		t.Errorf("revocation_endpoint_auth_signing_alg_values_supported = %v, want the token endpoint's %v", md.SigningAlgs, md.TokenSigningAlgs)
	}
}

func TestTokenRevocationRequestFromHTTP(t *testing.T) {
	form := url.Values{"token": {"rt-1"}, "token_type_hint": {"refresh_token"}, "client_id": {testClientID.String()}}
	r := httptest.NewRequest(http.MethodPost, testRevocationEndpoint, strings.NewReader(form.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.Header.Set("OAuth-Client-Attestation", "attestation")
	r.Header.Set("OAuth-Client-Attestation-PoP", "pop")
	req, err := server.TokenRevocationRequestFromHTTP(r)
	if err != nil {
		t.Fatalf("TokenRevocationRequestFromHTTP: %v", err)
	}
	if req.HTTP.Get("token") != "rt-1" || len(req.ClientAttestations) != 1 || len(req.ClientAttestationPoPs) != 1 {
		t.Errorf("request = %+v, want the form and attestation headers", req)
	}
}

// TestRevokeTokenFaults covers the server's own failures, which are
// reported rather than answered 200: a stored grant that won't decode,
// and a store that fails to revoke the token or the grant.
func TestRevokeTokenFaults(t *testing.T) {
	storeDown := errors.New("store unavailable")
	for name, tc := range map[string]struct {
		grantID string
		break_  func(h harness)
	}{
		"grant won't decode": {"", func(h harness) { h.grants.corruptAll() }},
		"token revoke fails": {"", func(h harness) { h.grants.failRevokeRefresh = storeDown }},
		"grant revoke fails": {"grant-1", func(h harness) { h.revocation.fail = storeDown }},
	} {
		t.Run(name, func(t *testing.T) {
			attesterKey := generateKey(t)
			h := newRevocationHarness(t, attesterKey)
			owner := &attestedInstance{t: t, h: h, attesterKey: attesterKey, instanceKey: generateKey(t)}
			attested, binding := embedderTokenRequest(t, owner)
			refreshToken, err := issueRefreshToken(context.Background(), h.server, server.IssueAccessTokenRequest{
				GrantType: preAuthorizedCodeGrant, Client: attested, Binding: binding,
				Subject: mustSubjectID(t, "holder-1"), Scope: []string{"accounts"}, GrantID: tc.grantID,
			})
			if err != nil {
				t.Fatalf("IssueAccessToken with a refresh token: %v", err)
			}
			tc.break_(h)
			if code := serverErrorCode(t, owner.revoke(formParam("token", refreshToken.Reveal()))); code != server.ErrorServerError {
				t.Fatalf("RevokeToken = code %q, want server_error", code)
			}
			if last := lastAudit(t, h); last.Type != server.AuditEventRevokeToken || last.Outcome != server.AuditOutcomeFailure {
				t.Errorf("last audit event = %+v, want a RevokeToken failure", last)
			}
		})
	}
}

// TestRevokeTokenRevokesEveryGrantSharingItsGrantID pins what
// GrantedAuthorization.GrantID's doc warns about: revoking a refresh
// token revokes its grant by ID, so a grant ID shared by two grants
// would let one client end the other's. Each grant needs its own.
func TestRevokeTokenRevokesEveryGrantSharingItsGrantID(t *testing.T) {
	attesterKey := generateKey(t)
	h := newRevocationHarness(t, attesterKey)
	a := &attestedInstance{t: t, h: h, attesterKey: attesterKey, instanceKey: generateKey(t)}
	b := &attestedInstance{t: t, h: h, attesterKey: attesterKey, instanceKey: generateKey(t)}
	issue := func(i *attestedInstance) string {
		attested, binding := embedderTokenRequest(t, i)
		rt, err := issueRefreshToken(context.Background(), h.server, server.IssueAccessTokenRequest{
			GrantType: preAuthorizedCodeGrant, Client: attested, Binding: binding,
			Subject: mustSubjectID(t, "holder-1"), Scope: []string{"accounts"}, GrantID: "shared-id",
		})
		if err != nil {
			t.Fatalf("IssueAccessToken with a refresh token: %v", err)
		}
		return rt.Reveal()
	}
	tokenA, tokenB := issue(a), issue(b)
	if err := a.revoke(formParam("token", tokenA)); err != nil {
		t.Fatalf("RevokeToken: %v", err)
	}
	if _, err := b.refresh(tokenB); serverErrorCode(t, err) != server.ErrorInvalidGrant {
		t.Fatalf("refresh of the other grant sharing the ID: %v, want invalid_grant", err)
	}
}

// TestRevokeTokenReportsTheGrantItEnded covers TokenRevocationResult: it
// names the grant a revocation ended, so the embedder can delete what it
// kept for it, and reports nothing when nothing was revoked.
func TestRevokeTokenReportsTheGrantItEnded(t *testing.T) {
	attesterKey := generateKey(t)
	h := newRevocationHarness(t, attesterKey)
	owner := &attestedInstance{t: t, h: h, attesterKey: attesterKey, instanceKey: generateKey(t)}
	other := &attestedInstance{t: t, h: h, attesterKey: attesterKey, instanceKey: generateKey(t)}
	issue := func(grantID string) string {
		attested, binding := embedderTokenRequest(t, owner)
		rt, err := issueRefreshToken(context.Background(), h.server, server.IssueAccessTokenRequest{
			GrantType: preAuthorizedCodeGrant, Client: attested, Binding: binding,
			Subject: mustSubjectID(t, "holder-1"), Scope: []string{"accounts"}, GrantID: grantID,
		})
		if err != nil {
			t.Fatalf("IssueAccessToken with a refresh token: %v", err)
		}
		return rt.Reveal()
	}
	withGrant, withoutGrant := issue("passport-grant-1"), issue("")

	for name, tc := range map[string]struct {
		revoke func() (server.TokenRevocationResult, error)
		want   server.TokenRevocationResult
	}{
		"another installation's token": {func() (server.TokenRevocationResult, error) {
			return other.revokeResult(formParam("token", withGrant))
		}, server.TokenRevocationResult{}},
		"unknown token": {func() (server.TokenRevocationResult, error) {
			return owner.revokeResult(formParam("token", "unknown-token"))
		}, server.TokenRevocationResult{}},
		"token without a grant ID": {func() (server.TokenRevocationResult, error) {
			return owner.revokeResult(formParam("token", withoutGrant))
		}, server.TokenRevocationResult{Revoked: true}},
	} {
		t.Run(name, func(t *testing.T) {
			got, err := tc.revoke()
			if err != nil || got != tc.want {
				t.Fatalf("RevokeToken = %+v, %v; want %+v", got, err, tc.want)
			}
		})
	}

	// Ordered: the owner revokes the grant's token, then again.
	got, err := owner.revokeResult(formParam("token", withGrant))
	if err != nil || got != (server.TokenRevocationResult{Revoked: true, GrantID: "passport-grant-1"}) {
		t.Fatalf("RevokeToken(owner) = %+v, %v; want the grant passport-grant-1 revoked", got, err)
	}
	if got, err := owner.revokeResult(formParam("token", withGrant)); err != nil || got != (server.TokenRevocationResult{}) {
		t.Fatalf("RevokeToken(already revoked) = %+v, %v; want nothing revoked", got, err)
	}
}

// TestRevokeTokenFailsClosed covers a failure part way through revoking
// a refresh token whose grant has a GrantID. The grant is revoked
// first: if that fails, the refresh token is left for a retry to find
// and finish; if deleting the token fails after it, the grant is
// already revoked, so the token is refused with it.
func TestRevokeTokenFailsClosed(t *testing.T) {
	storeDown := errors.New("store unavailable")
	issue := issueGrantOneRefreshToken

	t.Run("grant revocation fails", func(t *testing.T) {
		h, owner, refreshToken := issue(t)
		h.revocation.fail = storeDown
		assertRevokeServerError(t, owner, refreshToken)
		h.revocation.fail = nil
		result, err := owner.revokeResult(formParam("token", refreshToken))
		if err != nil || !result.Revoked || result.GrantID != "grant-1" {
			t.Fatalf("retry = %+v, %v; want the token found and grant-1 revoked", result, err)
		}
	})

	t.Run("token deletion fails", func(t *testing.T) {
		h, owner, refreshToken := issue(t)
		h.grants.failRevokeRefresh = storeDown
		assertRevokeServerError(t, owner, refreshToken)
		h.grants.failRevokeRefresh = nil
		h.revocation.mu.Lock()
		_, revoked := h.revocation.until["grant:grant-1@"+testIssuer]
		h.revocation.mu.Unlock()
		if !revoked {
			t.Fatal("the grant wasn't revoked before the token deletion failed")
		}
		if _, err := owner.refresh(refreshToken); serverErrorCode(t, err) != server.ErrorInvalidGrant {
			t.Fatalf("refresh after the partial revocation: %v, want invalid_grant", err)
		}
	})

	t.Run("code grant revocation fails", func(t *testing.T) {
		attesterKey := generateKey(t)
		h := newRevocationHarness(t, attesterKey)
		owner := &attestedInstance{t: t, h: h, attesterKey: attesterKey, instanceKey: generateKey(t)}
		refreshToken := owner.issueRefreshToken()
		h.revocation.fail = storeDown
		assertRevokeServerError(t, owner, refreshToken)
		if last := lastAudit(t, h); last.Type != server.AuditEventRevokeToken || last.Outcome != server.AuditOutcomeFailure {
			t.Errorf("last audit event = %+v, want a RevokeToken failure", last)
		}
		h.revocation.fail = nil
		// The token outlives the failure, so a retry can finish the job.
		if _, err := owner.refresh(refreshToken); err != nil {
			t.Fatalf("refresh after the failed revocation: %v, want the token still usable", err)
		}
	})
}

// issueGrantOneRefreshToken issues an attested instance a refresh token
// for grant-1 through IssueAccessToken, on a fresh revocation harness.
func issueGrantOneRefreshToken(t *testing.T) (harness, *attestedInstance, string) {
	t.Helper()
	attesterKey := generateKey(t)
	h := newRevocationHarness(t, attesterKey)
	owner := &attestedInstance{t: t, h: h, attesterKey: attesterKey, instanceKey: generateKey(t)}
	attested, binding := embedderTokenRequest(t, owner)
	rt, err := issueRefreshToken(context.Background(), h.server, server.IssueAccessTokenRequest{
		GrantType: preAuthorizedCodeGrant, Client: attested, Binding: binding,
		Subject: mustSubjectID(t, "holder-1"), Scope: []string{"accounts"}, GrantID: "grant-1",
	})
	if err != nil {
		t.Fatalf("IssueAccessToken with a refresh token: %v", err)
	}
	return h, owner, rt.Reveal()
}

// assertRevokeServerError checks that revoking refreshToken as owner
// fails with server_error.
func assertRevokeServerError(t *testing.T, owner *attestedInstance, refreshToken string) {
	t.Helper()
	if code := serverErrorCode(t, owner.revoke(formParam("token", refreshToken))); code != server.ErrorServerError {
		t.Fatalf("RevokeToken = code %q, want server_error", code)
	}
}

// TestRevokeTokenWithoutARevocationStore covers a refresh token whose
// code grant was named with a revocation store, sent to an instance that
// has none (NoRevocation): its grant's revocation can't be checked, so RevokeToken fails closed with server_error and deletes
// nothing, leaving the token for an instance that can check it.
func TestRevokeTokenWithoutARevocationStore(t *testing.T) {
	attesterKey := generateKey(t)
	h := newRevocationHarness(t, attesterKey)
	owner := &attestedInstance{t: t, h: h, attesterKey: attesterKey, instanceKey: generateKey(t)}
	refreshToken := owner.issueRefreshToken()

	deps := h.deps
	deps.Revocation = server.NoRevocation{}
	without, err := server.New(h.cfg, deps)
	if err != nil {
		t.Fatalf("server.New(NoRevocation): %v", err)
	}
	other := *owner
	other.h.server = without
	if code := serverErrorCode(t, other.revoke(formParam("token", refreshToken))); code != server.ErrorServerError {
		t.Fatalf("RevokeToken without a revocation store = code %q, want server_error", code)
	}
	if _, err := owner.refresh(refreshToken); err != nil {
		t.Fatalf("refresh after the refused revocation: %v, want the token still usable", err)
	}
	if err := owner.revoke(formParam("token", refreshToken)); err != nil {
		t.Fatalf("RevokeToken with the store: %v", err)
	}
}

// TestRevokeTokenSearchesPastTheHint covers RFC 7009 §2.1's "the hint
// is only a hint": a refresh token sent with token_type_hint
// access_token is still revoked, while a token that is neither a refresh
// token nor an access token is an invalid token, answered 200 (§2.2: the
// hint "does not influence the revocation response").
func TestRevokeTokenSearchesPastTheHint(t *testing.T) {
	attesterKey := generateKey(t)
	h := newRevocationHarness(t, attesterKey)
	owner := &attestedInstance{t: t, h: h, attesterKey: attesterKey, instanceKey: generateKey(t)}
	refreshToken := owner.issueRefreshToken()

	result, err := owner.revokeResult(formParam("token", refreshToken), formParam("token_type_hint", "access_token"))
	if err != nil || !result.Revoked {
		t.Fatalf("revoking a refresh token hinted as an access token = %+v, %v; want it revoked", result, err)
	}
	if _, err := owner.refresh(refreshToken); serverErrorCode(t, err) != server.ErrorInvalidGrant {
		t.Fatalf("refresh after revocation: %v, want invalid_grant", err)
	}
	if err := owner.revoke(formParam("token", "opaque-access-token"), formParam("token_type_hint", "access_token")); err != nil {
		t.Fatalf("revoking an unknown token hinted as an access token = %v, want 200", err)
	}
}

// RFC 7009 §2.2: "The authorization server responds with HTTP status
// code 200 if ... the client submitted an invalid token";
// unsupported_token_type (§2.2.1) is for a real access token. A token
// in JWT form this server didn't sign for the client, or another
// client's access token, is invalid to this client.
func TestRevokeTokenAnswersInvalidTokensWith200(t *testing.T) {
	attesterKey := generateKey(t)
	h := newRevocationHarness(t, attesterKey)
	owner := &attestedInstance{t: t, h: h, attesterKey: attesterKey, instanceKey: generateKey(t)}
	tokens, err := owner.refresh(owner.issueRefreshToken())
	if err != nil {
		t.Fatalf("refresh: %v", err)
	}
	accessToken := tokens.AccessToken.Reveal()
	tampered := accessToken[:len(accessToken)-4] + "AAAA"
	for name, params := range map[string][]server.FormParameter{
		"garbage with dots":     {formParam("token", "garbage.with.dots")},
		"unsigned JWT shape":    {formParam("token", "eyJhbGciOiJFUzI1NiJ9.e30.c2ln")},
		"tampered access token": {formParam("token", tampered)},
		"hinted garbage":        {formParam("token", "no-such-token"), formParam("token_type_hint", "access_token")},
	} {
		t.Run(name, func(t *testing.T) {
			result, err := owner.revokeResult(params...)
			if err != nil || result.Revoked {
				t.Fatalf("RevokeToken = %+v, %v; want 200 with nothing revoked", result, err)
			}
		})
	}
}

// TestRevokeTokenAnswersExpiredOwnAccessTokensWith200 covers the RFC
// 7009 reading RevokeToken documents for the client's own access token:
// unsupported_token_type (§2.2.1) while it's live, up to its expiry plus
// Limits.MaxClockSkew, and once it has expired the empty 200 of an
// invalid token (§2.2), with or without token_type_hint access_token.
// JWT and opaque access tokens are answered alike: the opaque token's
// record is still in the store after its expiry, which once had it
// answered unsupported_token_type for as long as the store kept it.
func TestRevokeTokenAnswersExpiredOwnAccessTokensWith200(t *testing.T) {
	attesterKey := generateKey(t)
	base := newRevocationHarness(t, attesterKey)
	skew := base.cfg.Limits.MaxClockSkew
	opaqueStore := memstore.NewAccessTokenStore()
	for _, format := range []struct {
		name   string
		change func(*server.Dependencies)
		// expiresAt reads the issued access token's own expiry.
		expiresAt func(t *testing.T, accessToken string) time.Time
	}{
		{"JWT", func(*server.Dependencies) {}, func(t *testing.T, accessToken string) time.Time {
			parsed, err := token.ParseAccessToken(accessToken)
			if err != nil {
				t.Fatalf("ParseAccessToken: %v", err)
			}
			claims, err := parsed.SignedClaims(&base.serverKey.PublicKey, parsed.Algorithm())
			if err != nil {
				t.Fatalf("SignedClaims: %v", err)
			}
			return claims.ExpiresAt
		}},
		{"opaque", func(d *server.Dependencies) {
			d.AccessTokens = server.OpaqueAccessTokens{Store: opaqueStore}
		}, func(t *testing.T, accessToken string) time.Time {
			looked, err := opaqueStore.LookupAccessToken(context.Background(), storage.AccessTokenLookup{TokenHash: sha256.Sum256([]byte(accessToken))})
			if err != nil {
				t.Fatalf("LookupAccessToken: %v", err)
			}
			return looked.ExpiresAt
		}},
	} {
		t.Run(format.name, func(t *testing.T) {
			h := withDependencies(t, base, format.change)
			owner := &attestedInstance{t: t, h: h, attesterKey: attesterKey, instanceKey: generateKey(t)}
			tokens, err := owner.refresh(owner.issueRefreshToken())
			if err != nil {
				t.Fatalf("refresh: %v", err)
			}
			accessToken := tokens.AccessToken.Reveal()
			expiresAt := format.expiresAt(t, accessToken)
			for _, at := range []struct {
				name string
				now  time.Time
				live bool
			}{
				{"when issued", h.now, true},
				{"past its expiry, within the clock skew", expiresAt.Add(skew - time.Nanosecond), true},
				{"at its expiry plus the clock skew", expiresAt.Add(skew), false},
				{"an hour past its expiry", expiresAt.Add(time.Hour), false},
			} {
				t.Run(at.name, func(t *testing.T) {
					// The same stores and client, on a server whose clock
					// reads at.now.
					later := withDependencies(t, h, func(d *server.Dependencies) { d.Clock = fixedClock{now: at.now} })
					later.now = at.now
					instance := &attestedInstance{t: t, h: later, attesterKey: attesterKey, instanceKey: owner.instanceKey}
					instance.checkOwnAccessTokenRevocation(format.name, accessToken, at.live)
				})
			}
		})
	}
}

// checkOwnAccessTokenRevocation revokes accessToken, one of format issued
// to this instance's client, with and without token_type_hint
// access_token. Either way it checks the answer is
// unsupported_token_type if the token is live, and otherwise 200 with
// nothing revoked, audited as such.
func (i *attestedInstance) checkOwnAccessTokenRevocation(format, accessToken string, live bool) {
	i.t.Helper()
	for _, hint := range []string{"", "access_token"} {
		params := []server.FormParameter{formParam("token", accessToken)}
		if hint != "" {
			params = append(params, formParam("token_type_hint", hint))
		}
		what := fmt.Sprintf("revoking the client's own %s access token with token_type_hint %q", format, hint)
		result, err := i.revokeResult(params...)
		if live {
			assertRequestErrorCode(i.t, what, err, server.ErrorUnsupportedTokenType)
			continue
		}
		if err != nil || result.Revoked {
			i.t.Fatalf("%s = %+v, %v; want 200 with nothing revoked", what, result, err)
		}
		if last := lastAudit(i.t, i.h); last.Type != server.AuditEventRevokeToken || last.Outcome != server.AuditOutcomeSuccess || last.Description != "not revoked" {
			i.t.Errorf("%s: last audit event = %+v, want a RevokeToken success described as not revoked", what, last)
		}
	}
}
