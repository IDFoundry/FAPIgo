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
// another registration of the same client from.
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

// TestEmbedderGrantChecksTheClientAsAuthenticated: IssueAccessToken and
// IssueRefreshToken check a grant against the registration
// AuthenticateAttestedClient authenticated, not against
// AttestedClient.Client. Another registration of the same client put in
// Client since widens no scope, authorization details type or resource,
// changes no sender constraint, and narrows nothing either.
func TestEmbedderGrantChecksTheClientAsAuthenticated(t *testing.T) {
	cert := newTestCert(t, "client", certOptions{}).cert
	cases := map[string]struct {
		change  func(*storage.RegisteredClientConfig)
		request func(t *testing.T, h harness, r *server.IssueAccessTokenRequest)
		want    server.ErrorCode // "" when both issue
		check   func(t *testing.T, result server.TokenResult)
	}{
		"wider scopes": {
			change:  func(c *storage.RegisteredClientConfig) { c.AllowedScopes = []string{"openid", "accounts", "payments"} },
			request: func(_ *testing.T, _ harness, r *server.IssueAccessTokenRequest) { r.Scope = []string{"payments"} },
			want:    server.ErrorInvalidScope,
		},
		"other authorization details types": {
			change: func(c *storage.RegisteredClientConfig) {
				c.AuthorizationDetailsTypes = []string{"payment", "openid_credential"}
			},
			request: func(_ *testing.T, _ harness, r *server.IssueAccessTokenRequest) {
				r.AuthorizationDetails = []json.RawMessage{json.RawMessage(`{"type":"openid_credential","credential_configuration_id":"x"}`)}
			},
			want: server.ErrorInvalidAuthorizationDetails,
		},
		"wider resources": {
			change:  func(c *storage.RegisteredClientConfig) { c.AllowedResources = []string{resourceA, resourceB} },
			request: func(_ *testing.T, _ harness, r *server.IssueAccessTokenRequest) { r.Resources = []string{resourceB} },
			want:    server.ErrorInvalidTarget,
		},
		"other sender constraint": {
			change: func(c *storage.RegisteredClientConfig) { c.SenderConstrain = storage.SenderConstrainMTLS },
			request: func(t *testing.T, h harness, r *server.IssueAccessTokenRequest) {
				// A binding VerifyTokenRequestBinding returned for the
				// other registration: a client certificate.
				binding, err := h.server.VerifyTokenRequestBinding(context.Background(), r.Client.Client,
					extensionTokenRequest(t, preAuthorizedForm(), http.Header{}, cert))
				if err != nil {
					t.Fatalf("VerifyTokenRequestBinding: %v", err)
				}
				r.Binding = binding
			},
			want: server.ErrorServerError,
		},
		"narrower scopes": {
			change:  func(c *storage.RegisteredClientConfig) { c.AllowedScopes = []string{"openid"} },
			request: func(*testing.T, harness, *server.IssueAccessTokenRequest) {},
			check: func(t *testing.T, result server.TokenResult) {
				if result.Scope != "accounts" || result.TokenType != "DPoP" {
					t.Errorf("Scope/TokenType = %q/%q, want accounts/DPoP", result.Scope, result.TokenType)
				}
			},
		},
		"unconfined resources": {
			change:  func(c *storage.RegisteredClientConfig) { c.AllowedResources = nil },
			request: func(*testing.T, harness, *server.IssueAccessTokenRequest) {},
			// The authenticated registration's single allowed resource,
			// not the issuer.
			check: func(t *testing.T, result server.TokenResult) { wantAudience(t, result, resourceA) },
		},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			h, instance, registered := newReregistrationHarness(t)
			req := embedderAccessTokenRequest(t, instance, generateKey(t))
			req.Client.Client = reregistered(t, registered, tc.change)
			tc.request(t, h, &req)

			result, err := h.server.IssueAccessToken(context.Background(), req)
			_, refreshErr := h.server.IssueRefreshToken(context.Background(), server.IssueRefreshTokenRequest(req))
			if tc.want != "" {
				wantErrorCode(t, err, tc.want)
				wantErrorCode(t, refreshErr, tc.want)
				return
			}
			if err != nil || refreshErr != nil {
				t.Fatalf("IssueAccessToken = %v, IssueRefreshToken = %v; want both issued", err, refreshErr)
			}
			tc.check(t, result)
		})
	}
}

// TestEmbedderGrantDerivesSubForTheClientAsAuthenticated: the sub
// IssueAccessToken issues, and the one a refresh of IssueRefreshToken's
// token issues, are derived for the registration AuthenticateAttestedClient
// authenticated: a pairwise client's, even with a public registration of
// the same client put in AttestedClient.Client since.
func TestEmbedderGrantDerivesSubForTheClientAsAuthenticated(t *testing.T) {
	attesterKey := generateKey(t)
	var registered storage.RegisteredClientConfig
	h := newAttestationHarness(t, time.Now(), attesterKey, server.RegisteredAttesterKeys{}, func(cfg *server.Config, c *storage.RegisteredClientConfig) {
		cfg.AdditionalGrantTypes = []string{preAuthorizedCodeGrant}
		c.SubjectType = fapi.SubjectTypePairwise
		c.Sector = "wallet.example"
		registered = *c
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
	req.Client.Client = reregistered(t, registered, func(c *storage.RegisteredClientConfig) {
		c.SubjectType, c.Sector = fapi.SubjectTypePublic, ""
	})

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

// TestEmbedderGrantFailureNamesTheClientAsAuthenticated: a refused
// IssueAccessToken or IssueRefreshToken records the client that
// authenticated, not the one AttestedClient.Client names since, and no
// client for an AttestedClient AuthenticateAttestedClient didn't return.
func TestEmbedderGrantFailureNamesTheClientAsAuthenticated(t *testing.T) {
	attesterKey := generateKey(t)
	h := newEmbedderRefreshHarness(t, attesterKey)
	instance := &attestedInstance{t: t, h: h, attesterKey: attesterKey, instanceKey: generateKey(t)}
	otherClient, err := storage.NewRegisteredClient(storage.RegisteredClientConfig{
		ID: "other-client", RedirectURIs: []fapi.RegisteredRedirectURI{testRedirectURI},
		ClientAuthMethod: storage.ClientAuthMethodAttestation, ExpectedAttesterIssuer: testAttesterIssuer,
		ClientAttestationAlgorithm: fapi.ES256, AllowedScopes: []string{"accounts"},
	})
	if err != nil {
		t.Fatal(err)
	}
	base := embedderAccessTokenRequest(t, instance, generateKey(t))
	for name, tc := range map[string]struct {
		client server.AttestedClient
		want   fapi.ClientID
	}{
		"client swapped after authentication": {func() server.AttestedClient { c := base.Client; c.Client = otherClient; return c }(), testClientID},
		"client not authenticated":            {server.AttestedClient{Client: base.Client.Client}, ""},
	} {
		t.Run(name, func(t *testing.T) {
			req := base
			req.Client = tc.client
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
