package server_test

import (
	"context"
	"encoding/json"
	"reflect"
	"slices"
	"testing"

	"go.idfoundry.dev/fapigo/internal/clientassertion"
	"go.idfoundry.dev/fapigo/server"
	"go.idfoundry.dev/fapigo/storage/memstore"
)

// fidelityClaimsRequest asks for claims in every form the "claims"
// parameter has (OIDC Core §5.5.1): null, essential, essential false,
// value, values, and essential with a value, with email in both
// locations.
const fidelityClaimsRequest = `{` +
	`"id_token":{"email":{"essential":true},"locale":{"values":["fr","en"]},"name":null,"nickname":{"value":"sam"}},` +
	`"userinfo":{"address":{"essential":false},"email":null,"phone_number":{"essential":true,"value":"+1 555 0100"}}}`

// fidelityRequestedClaims is what InteractionRequest.RequestedClaims
// shows for fidelityClaimsRequest: every name, by location, sorted.
var fidelityRequestedClaims = server.RequestedClaims{
	IDToken:  []string{"email", "locale", "name", "nickname"},
	UserInfo: []string{"address", "email", "phone_number"},
}

// TestRequestedClaimsShowWhatWasAsked: InteractionRequest.RequestedClaims,
// what a consent screen shows of the "claims" parameter, lists every
// claim it names, by location, however each is asked for — the same
// whether the parameter came as a form parameter or in a request object,
// from BeginAuthorization, LookupInteraction and the interaction's
// encoding, and for a CIBA request. It carries names only: whether a
// claim is essential, or asked for with a value, isn't shown. Neither
// decides what is released: only the application's approval does, with
// the requested values then holding each approved claim, so an essential
// claim left unapproved is left out and the authorization still
// succeeds. A copy of the interaction listing a claim never asked for
// can't have it approved.
func TestRequestedClaimsShowWhatWasAsked(t *testing.T) {
	h := withDependencies(t, newHarness(t, server.ProfileFAPISecurity, true), func(d *server.Dependencies) {
		transactions := memstore.NewTransactionStore()
		d.Transactions = transactions
		d.InteractionLookup = memstore.NewInteractionLookup(transactions)
		d.IdentityClaims = fakeIdentityClaims{subject: "user-1", claims: map[string]json.RawMessage{
			"email":        json.RawMessage(`"sam@example.com"`),
			"locale":       json.RawMessage(`"en"`),
			"name":         json.RawMessage(`"Sam Rivera"`),
			"nickname":     json.RawMessage(`"sammy"`),
			"address":      json.RawMessage(`{"country":"NZ"}`),
			"phone_number": json.RawMessage(`"+1 555 0100"`),
		}}
	})
	ctx := context.Background()

	viaForm := interactionFor(t, h, map[string]string{"claims": fidelityClaimsRequest})
	wantRequestedClaims(t, "BeginAuthorization", viaForm.Interaction.RequestedClaims)
	looked, err := h.server.LookupInteraction(ctx, viaForm.Handle)
	if err != nil {
		t.Fatalf("LookupInteraction: %v", err)
	}
	wantRequestedClaims(t, "LookupInteraction", looked.RequestedClaims)
	encoded, err := viaForm.Interaction.MarshalText()
	if err != nil {
		t.Fatalf("MarshalText: %v", err)
	}
	restored, err := server.ParseInteractionRequest(string(encoded))
	if err != nil {
		t.Fatalf("ParseInteractionRequest: %v", err)
	}
	wantRequestedClaims(t, "the restored encoding", restored.RequestedClaims)

	params := standardAuthParams(t)
	params["claims"] = json.RawMessage(fidelityClaimsRequest)
	push, err := h.server.PushAuthorizationRequest(ctx, server.PushAuthorizationRequest{
		HTTP: server.FormRequest{Parameters: []server.FormParameter{
			formParam("client_assertion", h.clientAssertion(t)),
			formParam("client_assertion_type", clientassertion.AssertionType),
			formParam("request", h.requestObject(t, params)),
		}},
	})
	if err != nil {
		t.Fatalf("PushAuthorizationRequest(request object): %v", err)
	}
	action, err := h.server.BeginAuthorization(ctx, server.BeginAuthorizationRequest{ClientID: testClientID, RequestURI: push.RequestURI.String()})
	if err != nil {
		t.Fatalf("BeginAuthorization(request object): %v", err)
	}
	viaRequestObject, ok := action.(server.InteractionRequired)
	if !ok {
		t.Fatalf("BeginAuthorization(request object) = %T, want InteractionRequired", action)
	}
	wantRequestedClaims(t, "a request object's interaction", viaRequestObject.Interaction.RequestedClaims)

	// A consent screen shown a copy widened by one claim: approving it
	// is refused against the request the server stored.
	widened := restored
	widened.RequestedClaims.IDToken = append(slices.Clone(widened.RequestedClaims.IDToken), "birthdate")
	refused, err := h.server.CompleteAuthorization(ctx, server.CompleteAuthorizationRequest{
		Handle: viaRequestObject.Handle, Result: approvingClaims(t, h, widened.RequestedClaims.Names()),
	})
	if err != nil {
		t.Fatalf("CompleteAuthorization(widened): %v", err)
	}
	if _, ok := refused.(server.AuthorizationLocalError); !ok {
		t.Fatalf("CompleteAuthorization approving a claim never asked for = %T, want AuthorizationLocalError", refused)
	}

	// Everything but the essential email approved.
	completed, err := h.server.CompleteAuthorization(ctx, server.CompleteAuthorizationRequest{
		Handle: viaForm.Handle, Result: approvingClaims(t, h, []string{"address", "locale", "name", "nickname", "phone_number"}),
	})
	if err != nil {
		t.Fatalf("CompleteAuthorization: %v", err)
	}
	redirect, ok := completed.(server.AuthorizationRedirect)
	if !ok {
		t.Fatalf("CompleteAuthorization with an essential claim unapproved = %T, want AuthorizationRedirect", completed)
	}
	dest := redirect.Destination().URL()
	result, err := exchangeCode(t, h, dest.Query().Get("code"), generateKey(t))
	if err != nil {
		t.Fatalf("ExchangeAuthorizationCode: %v", err)
	}
	wantClaims(t, "ID token", validateIDToken(t, h, result.IDToken.Reveal(), result.AccessToken.Reveal()).Parameters, map[string]string{
		"locale": `"en"`, "name": `"Sam Rivera"`,
	}, "email", "nickname")
	access := accessTokenParameters(t, h, result.AccessToken.Reveal())
	if raw := string(access[server.RequestedUserinfoClaimsKey]); raw != `["address","phone_number"]` {
		t.Errorf("access token %s = %s, want the approved userinfo claims", server.RequestedUserinfoClaimsKey, raw)
	}
	if raw := string(access[server.RequestedUserinfoClaimValuesKey]); raw != `{"phone_number":["+1 555 0100"]}` {
		t.Errorf("access token %s = %s, want the value asked of phone_number", server.RequestedUserinfoClaimValuesKey, raw)
	}

	ciba, _ := newHarnessWithBackchannel(t)
	cibaParams := standardBackchannelParams(t)
	cibaParams["claims"] = json.RawMessage(fidelityClaimsRequest)
	wantRequestedClaims(t, "a CIBA interaction", beginBackchannel(t, ciba, cibaParams).Interaction.RequestedClaims)
}

// wantRequestedClaims fails unless got is fidelityRequestedClaims.
func wantRequestedClaims(t *testing.T, where string, got server.RequestedClaims) {
	t.Helper()
	if !reflect.DeepEqual(got, fidelityRequestedClaims) {
		t.Errorf("%s RequestedClaims = %+v, want %+v", where, got, fidelityRequestedClaims)
	}
}

// approvingClaims is user-1's authorization of "openid accounts",
// approving claims.
func approvingClaims(t *testing.T, h harness, claims []string) server.InteractionResult {
	t.Helper()
	subjectID, err := server.NewSubjectID("user-1")
	if err != nil {
		t.Fatal(err)
	}
	subject, err := server.NewAuthenticatedSubject(subjectID)
	if err != nil {
		t.Fatal(err)
	}
	auth, err := server.NewAuthenticationContext(h.now, "", []string{"pwd"})
	if err != nil {
		t.Fatal(err)
	}
	return server.Authorize(subject, auth, server.GrantedAuthorization{Scope: []string{"openid", "accounts"}, ApprovedIdentityClaims: claims})
}
