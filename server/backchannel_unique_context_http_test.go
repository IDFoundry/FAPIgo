package server_test

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"testing"

	"go.idfoundry.dev/fapigo/server"
	"go.idfoundry.dev/fapigo/storage/memstore"
)

// TestBackchannelWithoutBindingMessageOrUniqueContextOverHTTP covers
// FAPI-CIBA §5.2.2 item 2 ("shall ensure unique authorization context
// exists in the authorization request or require a binding_message")
// for a server configured with neither: no Config.RequireBindingMessage
// and no authorization_details (Config.RAR) to make a request unique.
// The server can't judge uniqueness, so, as Config.RequireBindingMessage
// and docs/guides/ciba.md document, it leaves the decision to the
// embedder: two requests for the same user and scope, with no
// binding_message, are both acknowledged over HTTP, and the
// BackchannelInteractionRequest each hands the embedder shows nothing
// that tells them apart — no BindingMessage, no AuthorizationDetails.
// Answering one as a failed authentication, as BindingMessage's doc
// comment advises, reaches the client's poll as 400 access_denied, and
// no token is issued for it; the other can still be decided. With
// Config.RequireBindingMessage the same request is refused with 400
// invalid_request before it's acknowledged, and one carrying a
// binding_message is accepted, its message in the interaction.
func TestBackchannelWithoutBindingMessageOrUniqueContextOverHTTP(t *testing.T) {
	t.Run("neither configured", func(t *testing.T) {
		h := newHarnessWithBackchannelConfig(t, memstore.NewBackchannelAuthenticationStore(), nil)
		started := &backchannelRequests{}
		ts := serveOverHTTPWith(t, h.server, started.record)

		var interactions []server.BackchannelInteractionRequest
		var authReqIDs []string
		for range 2 {
			res := backchannelOverHTTP(t, h, ts, standardBackchannelParams(t))
			authReqID := acknowledgedAuthReqID(t, res)
			interaction, err := h.server.LookupBackchannelInteraction(context.Background(), started.handle(t, authReqID))
			if err != nil {
				t.Fatalf("LookupBackchannelInteraction: %v", err)
			}
			details, err := json.Marshal(interaction.AuthorizationDetails)
			if err != nil {
				t.Fatal(err)
			}
			if interaction.BindingMessage != "" || string(details) != "[]" {
				t.Fatalf("interaction shows binding message %q and authorization details %s, want neither", interaction.BindingMessage, details)
			}
			interactions = append(interactions, interaction)
			authReqIDs = append(authReqIDs, authReqID)
		}
		if authReqIDs[0] == authReqIDs[1] {
			t.Fatal("both requests have the same auth_req_id")
		}
		a, b := interactions[0], interactions[1]
		if a.ClientID != b.ClientID || a.BindingMessage != b.BindingMessage || !slices.Equal(a.Scope, b.Scope) {
			t.Fatalf("interactions differ in what the user is shown: %+v and %+v", a, b)
		}

		// The embedder can't tell the user which request is which, so it
		// answers the first as a failed authentication.
		if err := h.server.CompleteBackchannelAuthentication(context.Background(), server.CompleteBackchannelAuthenticationRequest{
			Handle: started.handle(t, authReqIDs[0]),
			Result: server.AuthenticationFailed("the request carries no context the user can recognise"),
		}); err != nil {
			t.Fatalf("CompleteBackchannelAuthentication: %v", err)
		}
		poll := func(authReqID string) wireResponse {
			return tokenRequestOverHTTP(t, h, ts, h.clientAssertion(t), url.Values{"grant_type": {server.CIBAGrantType}, "auth_req_id": {authReqID}})
		}
		poll(authReqIDs[0]).requireError(t, http.StatusBadRequest, server.ErrorAccessDenied)
		poll(authReqIDs[1]).requireError(t, http.StatusBadRequest, server.ErrorAuthorizationPending)
	})

	t.Run("RequireBindingMessage", func(t *testing.T) {
		h := newHarnessWithBackchannelConfig(t, memstore.NewBackchannelAuthenticationStore(), func(c *server.Config) { c.RequireBindingMessage = true })
		started := &backchannelRequests{}
		ts := serveOverHTTPWith(t, h.server, started.record)

		backchannelOverHTTP(t, h, ts, standardBackchannelParams(t)).requireError(t, http.StatusBadRequest, server.ErrorInvalidRequest)

		params := standardBackchannelParams(t)
		params["binding_message"] = jsonRaw(t, "W4SCT")
		authReqID := acknowledgedAuthReqID(t, backchannelOverHTTP(t, h, ts, params))
		interaction, err := h.server.LookupBackchannelInteraction(context.Background(), started.handle(t, authReqID))
		if err != nil {
			t.Fatalf("LookupBackchannelInteraction: %v", err)
		}
		if interaction.BindingMessage != "W4SCT" {
			t.Fatalf("BindingMessage = %q, want the request's", interaction.BindingMessage)
		}
	})
}

// backchannelOverHTTP posts a signed CIBA request carrying params to the
// backchannel authentication endpoint, authenticated by testClientID's
// client assertion.
func backchannelOverHTTP(t *testing.T, h harness, ts *httptest.Server, params map[string]json.RawMessage) wireResponse {
	t.Helper()
	return postWireForm(t, ts, "/backchannel-authenticate", withClientAssertion(h.clientAssertion(t), url.Values{"request": {h.backchannelRequestObject(t, params)}}), nil)
}
