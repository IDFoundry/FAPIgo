package server_test

import (
	"context"
	"crypto/ecdsa"
	"encoding/json"
	"errors"
	"net/http/httptest"
	"slices"
	"strconv"
	"testing"
	"time"

	fapi "go.idfoundry.dev/fapigo"
	"go.idfoundry.dev/fapigo/extension"
	"go.idfoundry.dev/fapigo/internal/token"
	"go.idfoundry.dev/fapigo/server"
	"go.idfoundry.dev/fapigo/storage"
)

// testCredentialDetail is a second RAR type, registered with the server
// but not for testClientID.
type testCredentialDetail struct {
	Type string `json:"type"`
	ID   string `json:"credential_configuration_id"`
}

// issueRefreshToken issues req's grant with a refresh token, through
// IssueAccessToken, and returns the refresh token: what a test that is
// about the refresh token alone asks for.
func issueRefreshToken(ctx context.Context, srv *server.Server, req server.IssueAccessTokenRequest) (fapi.Secret, error) {
	req.IssueRefreshToken = true
	result, err := srv.IssueAccessToken(ctx, req)
	return result.RefreshToken, err
}

// newEmbedderRefreshHarness serves the pre-authorized code grant itself
// (Config.AdditionalGrantTypes), with testClientID authenticated by
// attestation and registered for the "payment" RAR type only.
func newEmbedderRefreshHarness(t *testing.T, attesterKey *ecdsa.PrivateKey) harness {
	t.Helper()
	registry, err := extension.NewRARRegistry(extension.RARLimits{MaxTotalBytes: 4096, MaxDepth: 4}, paymentRARDef,
		extension.RARDefinition[testCredentialDetail]{Type: "openid_credential", MaxObjects: 5, MaxBytesPerObject: 1024})
	if err != nil {
		t.Fatalf("NewRARRegistry: %v", err)
	}
	return newAttestationHarness(t, time.Now(), attesterKey, server.RegisteredAttesterKeys{}, func(cfg *server.Config, c *storage.RegisteredClientConfig) {
		cfg.AdditionalGrantTypes = []string{preAuthorizedCodeGrant}
		cfg.RAR = registry
		c.AllowedScopes = []string{"openid", "accounts"}
		c.AuthorizationDetailsTypes = []string{"payment"}
	})
}

// embedderTokenRequest authenticates a pre-authorized code token request
// from instance and verifies its DPoP binding, as an embedder serving
// the grant does before issuing tokens.
func embedderTokenRequest(t *testing.T, instance *attestedInstance) (server.AuthenticatedClient, server.TokenBinding) {
	t.Helper()
	return embedderTokenRequestBoundTo(t, instance, generateKey(t))
}

// embedderTokenRequestBoundTo is embedderTokenRequest with its DPoP
// proof signed by dpopKey, so tokens issued for it can be presented with
// proofs from the same key.
func embedderTokenRequestBoundTo(t *testing.T, instance *attestedInstance, dpopKey *ecdsa.PrivateKey) (server.AuthenticatedClient, server.TokenBinding) {
	t.Helper()
	attestations, pops := instance.headers()
	header := dpopHeader(dpopProofAt(t, dpopKey, testTokenEndpoint, "", instance.h.now))
	header.Set("OAuth-Client-Attestation", attestations[0])
	header.Set("OAuth-Client-Attestation-PoP", pops[0])
	req := extensionTokenRequest(t, preAuthorizedForm(), header, nil)
	ctx := context.Background()
	attested, err := instance.h.server.AuthenticateAttestedClient(ctx, req.AttestedClientAuthentication())
	if err != nil {
		t.Fatalf("AuthenticateAttestedClient: %v", err)
	}
	binding, err := instance.h.server.VerifyTokenRequestBinding(ctx, attested.Client(), req)
	if err != nil {
		t.Fatalf("VerifyTokenRequestBinding: %v", err)
	}
	return attested, binding
}

func mustSubjectID(t *testing.T, value string) server.SubjectID {
	t.Helper()
	id, err := server.NewSubjectID(value)
	if err != nil {
		t.Fatal(err)
	}
	return id
}

var testPaymentDetailJSON = json.RawMessage(`{"type":"payment","actions":["initiate"],"amount":"10.00"}`)

// TestIssueRefreshTokenForEmbedderGrant covers the refresh token an
// embedder issues for a grant it served itself: RefreshAccessToken
// redeems it for the grant's subject, scope and authorization details,
// with no ID token, and only for the instance it was issued to.
func TestIssueRefreshTokenForEmbedderGrant(t *testing.T) {
	attesterKey := generateKey(t)
	h := newEmbedderRefreshHarness(t, attesterKey)
	issuing := &attestedInstance{t: t, h: h, attesterKey: attesterKey, instanceKey: generateKey(t)}
	other := &attestedInstance{t: t, h: h, attesterKey: attesterKey, instanceKey: generateKey(t)}
	attested, binding := embedderTokenRequest(t, issuing)

	refreshToken, err := issueRefreshToken(context.Background(), h.server, server.IssueAccessTokenRequest{
		GrantType: preAuthorizedCodeGrant, Client: attested, Binding: binding,
		Subject: mustSubjectID(t, "holder-1"), Scope: []string{"accounts"},
		AuthorizationDetails: []json.RawMessage{testPaymentDetailJSON},
	})
	if err != nil {
		t.Fatalf("IssueAccessToken with a refresh token: %v", err)
	}
	if last := h.audit.all()[len(h.audit.all())-1]; last.Type != server.AuditEventIssueRefreshToken || last.Outcome != server.AuditOutcomeSuccess {
		t.Errorf("last audit event = %+v, want an IssueRefreshToken success", last)
	}

	result, err := issuing.refresh(refreshToken.Reveal())
	if err != nil {
		t.Fatalf("RefreshAccessToken: %v", err)
	}
	if result.HasIDToken {
		t.Error("refresh issued an ID token for a grant with no authenticated user")
	}
	if result.Scope != "accounts" {
		t.Errorf("Scope = %q, want accounts", result.Scope)
	}
	var details []json.RawMessage
	if err := json.Unmarshal(result.AuthorizationDetails, &details); err != nil || len(details) != 1 {
		t.Fatalf("AuthorizationDetails = %s (%v), want the one granted", result.AuthorizationDetails, err)
	}
	parsed, err := token.ParseAccessToken(result.AccessToken.Reveal())
	if err != nil {
		t.Fatal(err)
	}
	validated, err := parsed.Validate(&h.serverKey.PublicKey, token.AccessTokenValidatePolicy{
		ExpectedIssuer: testIssuer, ExpectedAudience: testIssuer, Algorithm: fapi.ES256, Now: h.now, MaxLifetime: 10 * time.Minute,
	})
	if err != nil {
		t.Fatalf("Validate access token: %v", err)
	}
	if validated.Subject != "holder-1" || validated.Parameters["authorization_details"] == nil {
		t.Errorf("access token sub = %q, authorization_details = %s; want holder-1 and the grant's details", validated.Subject, validated.Parameters["authorization_details"])
	}

	_, err = other.refresh(refreshToken.Reveal())
	var serverErr *server.Error
	if !errors.As(err, &serverErr) || serverErr.Code() != server.ErrorInvalidGrant {
		t.Fatalf("refresh by another instance: err = %v, want invalid_grant", err)
	}
}

// TestIssueRefreshTokenRevokedGrant covers GrantID: RevokeGrant stops
// the refresh token working.
func TestIssueRefreshTokenRevokedGrant(t *testing.T) {
	attesterKey := generateKey(t)
	h := newEmbedderRefreshHarness(t, attesterKey)
	issuing := &attestedInstance{t: t, h: h, attesterKey: attesterKey, instanceKey: generateKey(t)}
	attested, binding := embedderTokenRequest(t, issuing)
	refreshToken, err := issueRefreshToken(context.Background(), h.server, server.IssueAccessTokenRequest{
		GrantType: preAuthorizedCodeGrant, Client: attested, Binding: binding,
		Subject: mustSubjectID(t, "holder-1"), Scope: []string{"accounts"}, GrantID: "grant-1",
	})
	if err != nil {
		t.Fatalf("IssueAccessToken with a refresh token: %v", err)
	}
	if err := h.server.RevokeGrant(context.Background(), "grant-1"); err != nil {
		t.Fatalf("RevokeGrant: %v", err)
	}
	if _, err := issuing.refresh(refreshToken.Reveal()); err == nil {
		t.Fatal("refresh of a revoked grant succeeded")
	}
}

// TestIssueRefreshTokenGrantTypeRemoved covers the grant type recorded
// with an embedder's grant: once Config.AdditionalGrantTypes no longer
// lists it, RefreshAccessToken refuses the refresh token with
// unauthorized_client, as it does a code or CIBA grant once the client
// is no longer registered for it.
func TestIssueRefreshTokenGrantTypeRemoved(t *testing.T) {
	attesterKey := generateKey(t)
	h := newEmbedderRefreshHarness(t, attesterKey)
	issuing := &attestedInstance{t: t, h: h, attesterKey: attesterKey, instanceKey: generateKey(t)}
	attested, binding := embedderTokenRequest(t, issuing)
	refreshToken, err := issueRefreshToken(context.Background(), h.server, server.IssueAccessTokenRequest{
		GrantType: preAuthorizedCodeGrant, Client: attested, Binding: binding,
		Subject: mustSubjectID(t, "holder-1"), Scope: []string{"accounts"},
	})
	if err != nil {
		t.Fatalf("IssueAccessToken with a refresh token: %v", err)
	}
	cfg := h.cfg
	cfg.AdditionalGrantTypes = nil
	srv, err := server.New(cfg, h.deps)
	if err != nil {
		t.Fatalf("server.New: %v", err)
	}
	issuing.h.server = srv
	if _, err := issuing.refresh(refreshToken.Reveal()); serverErrorCode(t, err) != server.ErrorUnauthorizedClient {
		t.Fatalf("refresh after the grant type was removed: err = %v, want unauthorized_client", err)
	}
}

// TestIssueRefreshTokenRefusals covers every request IssueAccessToken
// refuses when a refresh token is asked for, each recorded as the
// call's failure, before any token is issued.
func TestIssueRefreshTokenRefusals(t *testing.T) {
	attesterKey := generateKey(t)
	h := newEmbedderRefreshHarness(t, attesterKey)
	instance := &attestedInstance{t: t, h: h, attesterKey: attesterKey, instanceKey: generateKey(t)}
	attested, binding := embedderTokenRequest(t, instance)
	otherClient, err := storage.NewRegisteredClient(storage.RegisteredClientConfig{
		ID: "other-client", RedirectURIs: []fapi.RegisteredRedirectURI{testRedirectURI},
		ClientAuthMethod: storage.ClientAuthMethodAttestation, ExpectedAttesterIssuer: testAttesterIssuer,
		ClientAttestationAlgorithm: fapi.ES256, AllowedScopes: []string{"accounts"},
	})
	if err != nil {
		t.Fatal(err)
	}
	otherClientBinding := bindingVerifiedFor(t, h, otherClient, generateKey(t))
	valid := func() server.IssueAccessTokenRequest {
		return server.IssueAccessTokenRequest{
			GrantType: preAuthorizedCodeGrant, Client: attested, Binding: binding,
			Subject: mustSubjectID(t, "holder-1"), Scope: []string{"accounts"},
		}
	}
	cases := map[string]struct {
		mutate func(*server.IssueAccessTokenRequest)
		want   server.ErrorCode
	}{
		"grant type not configured":  {func(r *server.IssueAccessTokenRequest) { r.GrantType = "authorization_code" }, server.ErrorServerError},
		"client not authenticated":   {func(r *server.IssueAccessTokenRequest) { r.Client = server.AuthenticatedClient{} }, server.ErrorServerError},
		"no binding":                 {func(r *server.IssueAccessTokenRequest) { r.Binding = server.TokenBinding{} }, server.ErrorServerError},
		"binding for another client": {func(r *server.IssueAccessTokenRequest) { r.Binding = otherClientBinding }, server.ErrorServerError},
		"no subject":                 {func(r *server.IssueAccessTokenRequest) { r.Subject = server.SubjectID{} }, server.ErrorServerError},
		"nothing granted":            {func(r *server.IssueAccessTokenRequest) { r.Scope = nil }, server.ErrorServerError},
		"openid":                     {func(r *server.IssueAccessTokenRequest) { r.Scope = []string{"openid", "accounts"} }, server.ErrorInvalidScope},
		"scope not allowed":          {func(r *server.IssueAccessTokenRequest) { r.Scope = []string{"payments"} }, server.ErrorInvalidScope},
		"unregistered detail type": {func(r *server.IssueAccessTokenRequest) {
			r.AuthorizationDetails = []json.RawMessage{json.RawMessage(`{"type":"unknown"}`)}
		}, server.ErrorInvalidAuthorizationDetails},
		"detail type not for client": {func(r *server.IssueAccessTokenRequest) {
			r.AuthorizationDetails = []json.RawMessage{json.RawMessage(`{"type":"openid_credential","credential_configuration_id":"x"}`)}
		}, server.ErrorInvalidAuthorizationDetails},
		"detail with case variant": {func(r *server.IssueAccessTokenRequest) {
			r.AuthorizationDetails = []json.RawMessage{json.RawMessage(`{"type":"payment","actions":["a"],"AMOUNT":"1"}`)}
		}, server.ErrorInvalidAuthorizationDetails},
		"invalid grant ID": {func(r *server.IssueAccessTokenRequest) { r.GrantID = "has space" }, server.ErrorServerError},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			req := valid()
			tc.mutate(&req)
			_, err := issueRefreshToken(context.Background(), h.server, req)
			if code := serverErrorCode(t, err); code != tc.want {
				t.Fatalf("error code = %q (%v), want %q", code, err, tc.want)
			}
			last := h.audit.all()[len(h.audit.all())-1]
			if last.Type != server.AuditEventIssueAccessToken || last.Outcome != server.AuditOutcomeFailure {
				t.Errorf("last audit event = %+v, want an IssueAccessToken failure", last)
			}
		})
	}
	if _, err := issueRefreshToken(context.Background(), h.server, valid()); err != nil {
		t.Fatalf("valid request refused: %v", err)
	}
}

// TestIssueAccessTokenIssuesARefreshTokenOnlyWhenAsked: the token
// response has a refresh token exactly when the request asked for one,
// and then it is in the response written, so an embedder can't issue
// one and leave it out. Without one asked for, none is created.
func TestIssueAccessTokenIssuesARefreshTokenOnlyWhenAsked(t *testing.T) {
	t.Run("asked for", func(t *testing.T) {
		result := issueEmbedderGrant(t, true, 1, []server.AuditEventType{server.AuditEventIssueAccessToken, server.AuditEventIssueRefreshToken})
		if !result.HasRefreshToken || result.RefreshToken.Reveal() == "" {
			t.Errorf("HasRefreshToken = %v, want the refresh token asked for", result.HasRefreshToken)
		}
		if written := string(writtenTokenResponse(t, result)["refresh_token"]); written != strconv.Quote(result.RefreshToken.Reveal()) {
			t.Errorf("token response's refresh_token = %s, want the one issued", written)
		}
	})
	t.Run("not asked for", func(t *testing.T) {
		result := issueEmbedderGrant(t, false, 0, []server.AuditEventType{server.AuditEventIssueAccessToken})
		if result.HasRefreshToken || result.RefreshToken.Reveal() != "" {
			t.Errorf("HasRefreshToken = %v, want no refresh token", result.HasRefreshToken)
		}
		if written, has := writtenTokenResponse(t, result)["refresh_token"]; has {
			t.Errorf("token response's refresh_token = %s, want none", written)
		}
	})
}

// issueEmbedderGrant issues an embedder's grant on a fresh harness, with
// a refresh token if asked, and returns the token response. It fails t
// unless the call created wantCreated refresh tokens and recorded
// wantEvents, each a success.
func issueEmbedderGrant(t *testing.T, refreshToken bool, wantCreated int, wantEvents []server.AuditEventType) server.TokenResult {
	t.Helper()
	attesterKey := generateKey(t)
	h := newEmbedderRefreshHarness(t, attesterKey)
	instance := &attestedInstance{t: t, h: h, attesterKey: attesterKey, instanceKey: generateKey(t)}
	req := embedderAccessTokenRequest(t, instance, generateKey(t))
	req.IssueRefreshToken = refreshToken
	before, recorded := snapshotStores(h), len(h.audit.all())

	result, err := h.server.IssueAccessToken(context.Background(), req)
	if err != nil {
		t.Fatalf("IssueAccessToken: %v", err)
	}
	if created := snapshotStores(h).refreshTokens - before.refreshTokens; created != wantCreated {
		t.Errorf("refresh tokens created = %d, want %d", created, wantCreated)
	}
	if events := successfulEventTypes(t, h.audit.all()[recorded:]); !slices.Equal(events, wantEvents) {
		t.Errorf("audit events = %v, want %v", events, wantEvents)
	}
	return result
}

// successfulEventTypes is the type of each of events, in order, failing
// t for one that isn't a success.
func successfulEventTypes(t *testing.T, events []server.AuditEvent) []server.AuditEventType {
	t.Helper()
	types := make([]server.AuditEventType, 0, len(events))
	for _, e := range events {
		if e.Outcome != server.AuditOutcomeSuccess {
			t.Errorf("audit event %+v, want a success", e)
		}
		types = append(types, e.Type)
	}
	return types
}

// writtenTokenResponse is the JSON object result.WriteJSON writes.
func writtenTokenResponse(t *testing.T, result server.TokenResult) map[string]json.RawMessage {
	t.Helper()
	w := httptest.NewRecorder()
	result.WriteJSON(w)
	var written map[string]json.RawMessage
	if err := json.Unmarshal(w.Body.Bytes(), &written); err != nil {
		t.Fatalf("token response %s: %v", w.Body.Bytes(), err)
	}
	return written
}

// refreshTokensDown is a GrantStore that can't create a refresh token.
type refreshTokensDown struct{ *fakeGrantStore }

func (refreshTokensDown) CreateRefreshToken(context.Context, storage.NewRefreshToken) error {
	return errStoreDown
}

// TestIssueAccessTokenRevokesTheAccessTokenWhenTheRefreshTokenFails: a
// refresh token that can't be issued fails the whole call. It returns
// no token, and the access token it had already issued and recorded is
// revoked, so no token is live for a response that was never sent. The
// failure is recorded as the refresh token's, saying so.
func TestIssueAccessTokenRevokesTheAccessTokenWhenTheRefreshTokenFails(t *testing.T) {
	attesterKey := generateKey(t)
	h := newEmbedderRefreshHarness(t, attesterKey)
	h = withDependencies(t, h, func(d *server.Dependencies) { d.Grants = refreshTokensDown{h.grants} })
	instance := &attestedInstance{t: t, h: h, attesterKey: attesterKey, instanceKey: generateKey(t)}
	req := embedderAccessTokenRequest(t, instance, generateKey(t))
	req.IssueRefreshToken = true
	before, recorded := snapshotStores(h), len(h.audit.all())

	result, err := h.server.IssueAccessToken(context.Background(), req)
	requireServerErrorCode(t, err, server.ErrorServerError)
	if !errors.Is(err, errStoreDown) {
		t.Errorf("error = %v, want it to keep the store's", err)
	}
	if result.AccessToken.Reveal() != "" || result.HasRefreshToken {
		t.Errorf("result = %+v, want no token", result)
	}
	requireRevokedSince(t, h, before, revokedIssued{accessToken: true})
	events := h.audit.all()[recorded:]
	if len(events) != 2 || events[0].Type != server.AuditEventIssueAccessToken || events[0].Outcome != server.AuditOutcomeSuccess {
		t.Fatalf("audit events = %+v, want the access token's success, then the refresh token's failure", events)
	}
	requireFailureAuditedLast(t, events, server.AuditEventIssueRefreshToken, issuedAndRevoked)

	// An embedder that would rather answer without a refresh token
	// calls again without one, with the same client and binding.
	req.IssueRefreshToken = false
	retried, err := h.server.IssueAccessToken(context.Background(), req)
	if err != nil || retried.AccessToken.Reveal() == "" || retried.HasRefreshToken {
		t.Errorf("IssueAccessToken again, without a refresh token = %+v, %v; want an access token alone", retried, err)
	}
}
