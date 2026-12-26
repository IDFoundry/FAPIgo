package server_test

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	fapi "go.idfoundry.dev/fapigo"
	"go.idfoundry.dev/fapigo/extension"
	"go.idfoundry.dev/fapigo/server"
	"go.idfoundry.dev/fapigo/storage"
)

// newReregistrationHarness serves the pre-authorized code grant itself,
// with resourceA and resourceB as Config.Resources and testClientID
// registered for the "accounts" scope, the "payment" RAR type, resourceA
// only and DPoP. It returns that registration too, for a test to build
// another registration from.
func newReregistrationHarness(t *testing.T) (harness, *attestedInstance, storage.RegisteredClientConfig) {
	t.Helper()
	registry, err := extension.NewRARRegistry(4096, 4, paymentRARDef,
		extension.RARDefinition[testCredentialDetail]{Type: "openid_credential", MaxObjects: 5, MaxBytesPerObject: 1024})
	if err != nil {
		t.Fatalf("NewRARRegistry: %v", err)
	}
	attesterKey := generateKey(t)
	var registered storage.RegisteredClientConfig
	h := newAttestationHarness(t, time.Now(), attesterKey, server.RegisteredAttesterKeys{}, func(cfg *server.Config, c *storage.RegisteredClientConfig) {
		cfg.AdditionalGrantTypes = []string{preAuthorizedCodeGrant}
		cfg.RAR = registry
		cfg.Resources = []string{resourceA, resourceB}
		c.AllowedScopes = []string{"openid", "accounts"}
		c.AuthorizationDetailsTypes = []string{"payment"}
		c.AllowedResources = []string{resourceA}
		registered = *c
	})
	return h, &attestedInstance{t: t, h: h, attesterKey: attesterKey, instanceKey: generateKey(t)}, registered
}

// reregistered is registered, changed by change, as a separate
// storage.RegisteredClient of the same client ID.
func reregistered(t *testing.T, registered storage.RegisteredClientConfig, change func(*storage.RegisteredClientConfig)) storage.RegisteredClient {
	t.Helper()
	change(&registered)
	client, err := storage.NewRegisteredClient(registered)
	if err != nil {
		t.Fatalf("NewRegisteredClient: %v", err)
	}
	return client
}

// TestEmbedderGrantChecksTheClientsRegistration: IssueAccessToken and
// IssueRefreshToken check a grant against the client's registration, as
// this server's own grants are: its scopes, authorization details types,
// resources and sender constraint.
func TestEmbedderGrantChecksTheClientsRegistration(t *testing.T) {
	cases := map[string]struct {
		request func(r *server.IssueAccessTokenRequest)
		want    server.ErrorCode
	}{
		"scope": {func(r *server.IssueAccessTokenRequest) { r.Scope = []string{"payments"} }, server.ErrorInvalidScope},
		"authorization details type": {func(r *server.IssueAccessTokenRequest) {
			r.AuthorizationDetails = []json.RawMessage{json.RawMessage(`{"type":"openid_credential","credential_configuration_id":"x"}`)}
		}, server.ErrorInvalidAuthorizationDetails},
		"resource": {func(r *server.IssueAccessTokenRequest) { r.Resources = []string{resourceB} }, server.ErrorInvalidTarget},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			h, instance, _ := newReregistrationHarness(t)
			req := embedderAccessTokenRequest(t, instance, generateKey(t))
			tc.request(&req)
			wantBothRefused(t, h, req, tc.want)
		})
	}
	t.Run("its single resource by default", func(t *testing.T) {
		h, instance, _ := newReregistrationHarness(t)
		result, err := h.server.IssueAccessToken(context.Background(), embedderAccessTokenRequest(t, instance, generateKey(t)))
		if err != nil {
			t.Fatalf("IssueAccessToken: %v", err)
		}
		wantAudience(t, result, resourceA)
	})
}

// wantBothRefused fails t unless IssueAccessToken and IssueRefreshToken
// both refuse req with want.
func wantBothRefused(t *testing.T, h harness, req server.IssueAccessTokenRequest, want server.ErrorCode) {
	t.Helper()
	_, err := h.server.IssueAccessToken(context.Background(), req)
	wantErrorCode(t, err, want)
	_, err = h.server.IssueRefreshToken(context.Background(), server.IssueRefreshTokenRequest(req))
	wantErrorCode(t, err, want)
}

// TestEmbedderGrantRefusesABindingForAnotherRegistration: a binding must
// be verified for the client that authenticated, as it is registered:
// not for another client, nor for a registration of the same client with
// another sender constraint.
func TestEmbedderGrantRefusesABindingForAnotherRegistration(t *testing.T) {
	h, instance, registered := newReregistrationHarness(t)
	cert := newTestCert(t, "client", certOptions{}).cert
	mtlsBinding, err := h.server.VerifyTokenRequestBinding(context.Background(),
		reregistered(t, registered, func(c *storage.RegisteredClientConfig) { c.SenderConstrain = storage.SenderConstrainMTLS }),
		extensionTokenRequest(t, preAuthorizedForm(), http.Header{}, cert))
	if err != nil {
		t.Fatalf("VerifyTokenRequestBinding: %v", err)
	}
	other := reregistered(t, registered, func(c *storage.RegisteredClientConfig) { c.ID = "other-client" })
	for name, binding := range map[string]server.TokenBinding{
		"none":                      {},
		"another client's":          bindingVerifiedFor(t, h, other, generateKey(t)),
		"another sender constraint": mtlsBinding,
	} {
		t.Run(name, func(t *testing.T) {
			req := embedderAccessTokenRequest(t, instance, generateKey(t))
			req.Binding = binding
			wantBothRefused(t, h, req, server.ErrorServerError)
		})
	}
}

// TestEmbedderGrantDerivesAPairwiseSub: the sub IssueAccessToken issues,
// and the one a refresh of IssueRefreshToken's token issues, are the same
// pairwise sub for a client registered for one.
func TestEmbedderGrantDerivesAPairwiseSub(t *testing.T) {
	attesterKey := generateKey(t)
	h := newAttestationHarness(t, time.Now(), attesterKey, server.RegisteredAttesterKeys{}, func(cfg *server.Config, c *storage.RegisteredClientConfig) {
		cfg.AdditionalGrantTypes = []string{preAuthorizedCodeGrant}
		c.SubjectType = fapi.SubjectTypePairwise
		c.Sector = "wallet.example"
	})
	h.cfg.Subjects = server.SubjectConfig{
		Default: fapi.SubjectTypePublic, Enforcement: server.SubjectTypesPerClient,
		Prefix: mustPrefix(t, testPairwisePrefix),
	}
	h.deps.PairwiseSubjects = reversiblePairwise(t)
	srv, err := server.New(h.cfg, h.deps)
	if err != nil {
		t.Fatalf("server.New: %v", err)
	}
	h.server = srv
	instance := &attestedInstance{t: t, h: h, attesterKey: attesterKey, instanceKey: generateKey(t)}
	req := embedderAccessTokenRequest(t, instance, generateKey(t))
	req.Subject = mustSubjectID(t, "alice")

	issued, err := h.server.IssueAccessToken(context.Background(), req)
	if err != nil {
		t.Fatalf("IssueAccessToken: %v", err)
	}
	sub := validatedAccessToken(t, h, issued.AccessToken.Reveal()).Subject
	if sub == "alice" || !strings.HasPrefix(sub, testPairwisePrefix) {
		t.Fatalf("IssueAccessToken sub = %q, want a pairwise sub", sub)
	}
	refreshToken, err := h.server.IssueRefreshToken(context.Background(), server.IssueRefreshTokenRequest(req))
	if err != nil {
		t.Fatalf("IssueRefreshToken: %v", err)
	}
	refreshed, err := instance.refresh(refreshToken.Reveal())
	if err != nil {
		t.Fatalf("RefreshAccessToken: %v", err)
	}
	if got := validatedAccessToken(t, h, refreshed.AccessToken.Reveal()).Subject; got != sub {
		t.Errorf("refreshed sub = %q, want %q", got, sub)
	}
}

// TestEmbedderGrantFailureNamesTheClient: a refused IssueAccessToken or
// IssueRefreshToken records the client that authenticated, and no client
// for the zero AttestedClient.
func TestEmbedderGrantFailureNamesTheClient(t *testing.T) {
	attesterKey := generateKey(t)
	h := newEmbedderRefreshHarness(t, attesterKey)
	instance := &attestedInstance{t: t, h: h, attesterKey: attesterKey, instanceKey: generateKey(t)}
	for name, tc := range map[string]struct {
		mutate func(*server.IssueAccessTokenRequest)
		want   fapi.ClientID
	}{
		"authenticated":     {func(r *server.IssueAccessTokenRequest) { r.Subject = server.SubjectID{} }, testClientID},
		"not authenticated": {func(r *server.IssueAccessTokenRequest) { r.Client = server.AttestedClient{} }, ""},
	} {
		t.Run(name, func(t *testing.T) {
			req := embedderAccessTokenRequest(t, instance, generateKey(t))
			tc.mutate(&req)
			if _, err := h.server.IssueAccessToken(context.Background(), req); serverErrorCode(t, err) != server.ErrorServerError {
				t.Fatalf("IssueAccessToken = %v, want server_error", err)
			}
			if last := lastAudit(t, h); last.Type != server.AuditEventIssueAccessToken || last.Outcome != server.AuditOutcomeFailure || last.ClientID != tc.want {
				t.Errorf("last audit event = %+v, want an IssueAccessToken failure for %q", last, tc.want)
			}
			if _, err := h.server.IssueRefreshToken(context.Background(), server.IssueRefreshTokenRequest(req)); serverErrorCode(t, err) != server.ErrorServerError {
				t.Fatalf("IssueRefreshToken = %v, want server_error", err)
			}
			if last := lastAudit(t, h); last.Type != server.AuditEventIssueRefreshToken || last.Outcome != server.AuditOutcomeFailure || last.ClientID != tc.want {
				t.Errorf("last audit event = %+v, want an IssueRefreshToken failure for %q", last, tc.want)
			}
		})
	}
}
