package server_test

import (
	"fmt"
	"slices"
	"testing"

	fapi "go.idfoundry.dev/fapigo"
	"go.idfoundry.dev/fapigo/server"
	"go.idfoundry.dev/fapigo/storage"
)

// TestCodeExchangeRefusedBeforeRedemptionKeepsTheCode covers a token
// request refused for something the code's record couldn't make
// acceptable: the client's registration, or a resource it may not
// request. It's refused before the store is asked to redeem the code,
// so the code stays unspent, and the client's own exchange, once the
// cause is gone, still succeeds.
func TestCodeExchangeRefusedBeforeRedemptionKeepsTheCode(t *testing.T) {
	for name, tc := range map[string]struct {
		reregister func(*testing.T, harness)
		want       server.ErrorCode
	}{
		"redirect_uri no longer registered": {func(t *testing.T, h harness) { reregisterRedirectURIs(t, h, "https://new-rp.example/cb") }, server.ErrorInvalidGrant},
		"no redirect URI registered":        {registerWithoutRedirectURIs, server.ErrorUnauthorizedClient},
	} {
		t.Run(name, func(t *testing.T) {
			h, grants := harnessCountingRedemptions(t)
			code := completeSuccessfulAuthorization(t, h, []string{"openid", "accounts"})
			tc.reregister(t, h)
			_, err := exchangeWithResources(t, h, code)
			wantErrorCode(t, err, tc.want)
			if calls := grants.redeemCalls(); calls != 0 {
				t.Fatalf("RedeemAuthorizationCode calls = %d, want none", calls)
			}
			reregisterRedirectURIs(t, h, testRedirectURI)
			if _, err := exchangeWithResources(t, h, code); err != nil {
				t.Fatalf("exchange once registered again: %v", err)
			}
		})
	}
}

// registerWithoutRedirectURIs re-registers testClientID for the client
// credentials grant only, so not for the authorization code grant.
func registerWithoutRedirectURIs(t *testing.T, h harness) {
	t.Helper()
	client, err := storage.NewRegisteredClient(storage.RegisteredClientConfig{
		ID: testClientID, ClientAssertionAlgorithm: fapi.ES256, RequestObjectAlgorithm: fapi.ES256,
		AllowedScopes: []string{"openid", "accounts"}, AllowsClientCredentialsGrant: true,
	})
	if err != nil {
		t.Fatalf("NewRegisteredClient: %v", err)
	}
	h.clients.clients[testClientID] = client
}

// TestCodeExchangeRefusedResourceKeepsTheCode covers a token request
// naming a resource this server doesn't serve: invalid_target before
// the code is redeemed, so an exchange naming the granted resource
// still succeeds.
func TestCodeExchangeRefusedResourceKeepsTheCode(t *testing.T) {
	h, grants := harnessCountingRedemptions(t)
	policy := &recordingResourcePolicy{}
	h = withResources(t, h, []string{resourceA}, policy)
	code := grantForResources(t, h, resourceA)
	policy.err = fmt.Errorf("not served: %w", server.ErrResourceNotAllowed)
	for name, resources := range map[string][]string{
		"not a URI":   {"not a uri"},
		"too many":    repeated(resourceA, 17),
		"not allowed": {resourceA, resourceC},
	} {
		_, err := exchangeWithResources(t, h, code, resources...)
		if serverErrorCode(t, err) != server.ErrorInvalidTarget {
			t.Fatalf("%s: %v, want invalid_target", name, err)
		}
	}
	if calls := grants.redeemCalls(); calls != 0 {
		t.Fatalf("RedeemAuthorizationCode calls = %d, want none", calls)
	}
	policy.err, policy.asked = nil, nil
	result, err := exchangeWithResources(t, h, code, resourceA)
	if err != nil {
		t.Fatalf("exchange naming the granted resource: %v", err)
	}
	wantAudience(t, result, resourceA)
	if len(policy.asked) != 0 {
		t.Fatalf("policy asked %v about a listed resource, want nothing", policy.asked)
	}
}

// TestCodeExchangeAsksResourcePolicyOnce covers a code exchange naming a
// resource only the ResourcePolicy accepts: the policy is asked once,
// before the code is redeemed, not again after.
func TestCodeExchangeAsksResourcePolicyOnce(t *testing.T) {
	policy := &recordingResourcePolicy{}
	h := withResources(t, newHarness(t, server.ProfileFAPISecurity, true), nil, policy)
	code := grantForResources(t, h, resourceB)
	policy.asked = nil
	result, err := exchangeWithResources(t, h, code, resourceB)
	if err != nil {
		t.Fatalf("ExchangeAuthorizationCode: %v", err)
	}
	wantAudience(t, result, resourceB)
	if len(policy.asked) != 1 {
		t.Fatalf("policy asked %v, want once", policy.asked)
	}
}

// TestCodeExchangeNamingResourcesRechecksTheGrant covers an exchange
// naming a resource after the client's registration has dropped a
// scope the code was granted: the resources pass the check made before
// redemption, but the grant itself is checked against the registration
// afterwards, as for an exchange naming none, and refused.
func TestCodeExchangeNamingResourcesRechecksTheGrant(t *testing.T) {
	h := withResources(t, newHarness(t, server.ProfileFAPISecurity, true), []string{resourceA}, nil)
	code := grantForResources(t, h, resourceA)
	client, err := storage.NewRegisteredClient(storage.RegisteredClientConfig{
		ID: testClientID, RedirectURIs: []fapi.RegisteredRedirectURI{testRedirectURI},
		ClientAssertionAlgorithm: fapi.ES256, RequestObjectAlgorithm: fapi.ES256,
		AllowedScopes: []string{"openid"},
	})
	if err != nil {
		t.Fatalf("NewRegisteredClient: %v", err)
	}
	h.clients.clients[testClientID] = client
	_, err = exchangeWithResources(t, h, code, resourceA)
	wantErrorCode(t, err, server.ErrorInvalidScope)
}

// TestCodeExchangeFailingAfterRedemptionSpendsTheCode covers the
// registration changing between the pushed authorization request and
// the code exchange in a way only issuance can find: an ID token
// signing algorithm, or an encryption pair, the server doesn't sign or
// encrypt with. Each was checked at the pushed request, but only the
// ID token's issuance, after the code is redeemed, sees the new
// registration, so the exchange answers server_error with the code
// spent. A retry of the code, once the registration is fixed, is a
// reuse: refused with invalid_grant, audited as a revoking reuse, and
// revoking the access token issued before the ID token failed, which
// was never delivered.
func TestCodeExchangeFailingAfterRedemptionSpendsTheCode(t *testing.T) {
	for name, reregister := range map[string]func(*testing.T, harness){
		"ID token signing algorithm": func(t *testing.T, h harness) {
			client, err := storage.NewRegisteredClient(storage.RegisteredClientConfig{
				ID: testClientID, RedirectURIs: []fapi.RegisteredRedirectURI{testRedirectURI},
				ClientAssertionAlgorithm: fapi.ES256, RequestObjectAlgorithm: fapi.ES256,
				AllowedScopes:           []string{"openid", "accounts", "offline_access"},
				IDTokenSigningAlgorithm: fapi.PS256,
			})
			if err != nil {
				t.Fatalf("NewRegisteredClient: %v", err)
			}
			h.clients.clients[testClientID] = client
		},
		"ID token encryption pair": func(t *testing.T, h harness) {
			h.clients.clients[testClientID] = idTokenEncryptionClient(t, fapi.RSAOAEP256, fapi.A256GCM)
		},
	} {
		t.Run(name, func(t *testing.T) {
			h := newHarness(t, server.ProfileFAPISecurity, true)
			registered := h.clients.clients[testClientID]
			code := completeSuccessfulAuthorization(t, h, []string{"openid", "accounts"})
			reregister(t, h)
			dpopKey := generateKey(t)
			_, err := exchangeCode(t, h, code, dpopKey)
			wantErrorCode(t, err, server.ErrorServerError)
			h.grants.mu.Lock()
			issued := h.grants.codeAccessKey[server.AuthorizationCodeHash(testIssuer, code, testCodeChallenge, testRedirectURI)]
			h.grants.mu.Unlock()
			if issued == "" {
				t.Fatal("the exchange recorded no access token against the code, want the one issued before its ID token failed")
			}
			if revoked := h.revocation.all(); len(revoked) != 0 {
				t.Fatalf("revoked %v before the retry, want nothing", revoked)
			}

			h.clients.clients[testClientID] = registered
			audited := len(h.audit.all())
			_, err = exchangeCode(t, h, code, dpopKey)
			requireInvalidGrant(t, err)
			requireRevokingReuseAudited(t, h.audit.all()[audited:], server.AuditEvent{Outcome: server.AuditOutcomeSuccess})
			if !slices.Contains(h.revocation.all(), storage.AccessTokenRevocationKey(testIssuer, issued)) {
				t.Errorf("revoked %v, want the undelivered access token %q among them", h.revocation.all(), issued)
			}
		})
	}
}
