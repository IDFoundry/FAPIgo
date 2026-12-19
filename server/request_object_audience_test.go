package server_test

import (
	"context"
	"encoding/json"
	"errors"
	"testing"
	"time"

	fapi "go.idfoundry.dev/fapigo"
	"go.idfoundry.dev/fapigo/internal/jose"
	"go.idfoundry.dev/fapigo/internal/requestobject"
	"go.idfoundry.dev/fapigo/server"
)

// otherAudience is an audience a request object names beside, or
// instead of, the issuer.
const otherAudience = "https://other-as.example"

// TestRequestObjectAudienceArrayThroughPAR: FAPI 2.0 Message Signing
// §5.3.1 item 2 has a request object's aud be the issuer or an array
// containing it, while OpenID Federation 1.0 §12.1.1 has an
// automatically registered RP's aud be the OP's Entity Identifier
// alone. So at the pushed authorization request endpoint the issuer
// among other audiences is accepted from a statically registered
// client, whose request then begins an interaction, and refused from an
// automatically registered one, which stores nothing. The issuer alone
// is accepted from both, and an array without it from neither.
func TestRequestObjectAudienceArrayThroughPAR(t *testing.T) {
	audiences := []struct {
		name              string
		aud               any
		static, automatic bool
	}{
		{"issuer", testIssuer, true, true},
		{"issuer among others", []string{otherAudience, testIssuer}, true, false},
		{"others only", []string{otherAudience}, false, false},
	}

	for _, tc := range audiences {
		t.Run("static client/"+tc.name, func(t *testing.T) {
			h := newHarness(t, server.ProfileFAPISecurity, true)
			claims := clientJWTClaims(h, "aud-"+tc.name, requestObjectClaims(t))
			claims["aud"] = tc.aud
			pushed, err := h.server.PushAuthorizationRequest(context.Background(), server.PushAuthorizationRequest{
				HTTP: server.FormRequest{Parameters: assertionParams(h.clientAssertion(t), formParam("request", signClientJWT(t, h, "oauth-authz-req+jwt", claims)))},
			})
			if !tc.static {
				wantAudienceRefused(t, err, len(h.transactions.records))
				return
			}
			if err != nil {
				t.Fatalf("PushAuthorizationRequest(aud %v) = %v, want success", tc.aud, err)
			}
			action, err := h.server.BeginAuthorization(context.Background(), server.BeginAuthorizationRequest{RequestURI: pushed.RequestURI.String(), ClientID: testClientID})
			if err != nil {
				t.Fatalf("BeginAuthorization: %v", err)
			}
			if _, ok := action.(server.InteractionRequired); !ok {
				t.Fatalf("BeginAuthorization of the pushed request = %T, want InteractionRequired", action)
			}
		})

		t.Run("automatically registered client/"+tc.name, func(t *testing.T) {
			f := setupAutomaticRegistrationFixture(t, testRedirectURI)
			transactions := &fakeTransactionStore{}
			srv := newAutomaticRegistrationTestServer(t, f, func(_ *server.Config, deps *server.Dependencies) {
				deps.Transactions = transactions
			})
			_, err := srv.PushAuthorizationRequest(context.Background(), server.PushAuthorizationRequest{
				HTTP: server.FormRequest{Parameters: assertionParams(automaticRegistrationAssertion(t, f), formParam("request", federatedRequestObject(t, f, tc.aud)))},
			})
			if !tc.automatic {
				wantAudienceRefused(t, err, len(transactions.records))
				return
			}
			if err != nil {
				t.Fatalf("PushAuthorizationRequest(aud %v) = %v, want success", tc.aud, err)
			}
		})
	}
}

// federatedRequestObject is a request object from f's RP with aud,
// carrying every claim OpenID Federation 1.0 §12.1.1 requires of an
// automatically registered RP's, signed by hand: requestobject.Create
// takes a single audience.
func federatedRequestObject(t *testing.T, f *automaticRegistrationFixture, aud any) string {
	t.Helper()
	claims := map[string]any{
		"iss": f.rpID, "client_id": f.rpID, "aud": aud, "jti": "federated-aud",
		"exp": f.now.Add(30 * time.Second).Unix(), "nbf": f.now.Unix(), "iat": f.now.Unix(),
	}
	for name, value := range standardAuthParams(t) {
		claims[name] = value
	}
	payload, err := json.Marshal(claims)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	obj, err := jose.Sign(f.rpOIDCKey, jose.Header{Algorithm: fapi.ES256, Type: "oauth-authz-req+jwt", KeyID: "rp-oidc"}, payload)
	if err != nil {
		t.Fatalf("jose.Sign: %v", err)
	}
	return obj
}

// wantAudienceRefused checks err refuses a request object for its aud,
// with nothing stored.
func wantAudienceRefused(t *testing.T, err error, stored int) {
	t.Helper()
	requireServerErrorCode(t, err, server.ErrorInvalidRequestObject)
	if !errors.Is(err, requestobject.ErrAudienceMismatch) {
		t.Fatalf("PushAuthorizationRequest = %v, want it refused for its aud", err)
	}
	if stored != 0 {
		t.Fatalf("stored %d pushed requests, want none", stored)
	}
}
