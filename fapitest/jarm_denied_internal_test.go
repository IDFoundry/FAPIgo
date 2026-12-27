package fapitest

import (
	"context"
	"encoding/json"
	"errors"
	"net/url"
	"strings"
	"testing"

	fapi "go.idfoundry.dev/fapigo"
	"go.idfoundry.dev/fapigo/client"
	"go.idfoundry.dev/fapigo/internal/jarm"
	"go.idfoundry.dev/fapigo/internal/jose"
	"go.idfoundry.dev/fapigo/server"
)

// deniedDescription is the reason the embedder gives server.Deny below.
const deniedDescription = "user declined consent"

// beginAndDeny begins an authorization on h's client, has h's server
// deny it as an embedder's consent page would (server.Deny, after the
// user authenticated and declined), and returns the session with the raw
// query of the server's redirect back to the client.
func beginAndDeny(t *testing.T, h *Harness) (client.AuthorizationSession, string) {
	t.Helper()
	ctx := context.Background()
	session, err := h.Client.BeginAuthorization(ctx, client.BeginAuthorizationRequest{Scope: []string{"openid"}})
	if err != nil {
		t.Fatalf("BeginAuthorization: %v", err)
	}
	authorizeURL := session.URL().URL()
	q := authorizeURL.Query()
	action, err := h.authServer.srv.BeginAuthorization(ctx, server.BeginAuthorizationRequest{
		RequestURI: q.Get("request_uri"), ClientID: fapi.ClientID(q.Get("client_id")),
	})
	if err != nil {
		t.Fatalf("server BeginAuthorization: %v", err)
	}
	interaction, ok := action.(server.InteractionRequired)
	if !ok {
		t.Fatalf("server BeginAuthorization = %T, want InteractionRequired", action)
	}
	result, err := h.authServer.srv.CompleteAuthorization(ctx, server.CompleteAuthorizationRequest{
		Handle: interaction.Handle, Result: server.Deny(deniedDescription),
	})
	if err != nil {
		t.Fatalf("server CompleteAuthorization: %v", err)
	}
	redirect, ok := result.(server.AuthorizationRedirect)
	if !ok {
		t.Fatalf("server CompleteAuthorization = %T, want AuthorizationRedirect", result)
	}
	destination := redirect.Destination().URL()
	return session, destination.RawQuery
}

// signedState is the state the signed response in rawQuery carries.
func signedState(t *testing.T, rawQuery string) string {
	t.Helper()
	q, err := url.ParseQuery(rawQuery)
	if err != nil {
		t.Fatal(err)
	}
	response, err := jarm.Parse(q.Get("response"))
	if err != nil {
		t.Fatalf("jarm.Parse: %v", err)
	}
	raw, _ := response.Parameter("state")
	var state string
	if err := json.Unmarshal(raw, &state); err != nil || state == "" {
		t.Fatalf("signed response state = %s, want a string", raw)
	}
	return state
}

// handleCallback hands rawQuery to h's client as the callback for
// session.
func handleCallback(h *Harness, session client.AuthorizationSession, rawQuery string) (client.CallbackResult, error) {
	return h.Client.HandleAuthorizationResponse(context.Background(), client.AuthorizationCallback{RawQuery: rawQuery, Session: session.Handle()})
}

// wantServerDenial checks the callback rawQuery, for session, is
// reported as the denial beginAndDeny's server sent.
func wantServerDenial(t *testing.T, h *Harness, session client.AuthorizationSession, rawQuery string) {
	t.Helper()
	result, err := handleCallback(h, session, rawQuery)
	if err != nil {
		t.Fatalf("HandleAuthorizationResponse: %v", err)
	}
	denied, ok := result.(client.CallbackDenied)
	if !ok || denied.Code != "access_denied" || denied.Description != deniedDescription {
		t.Fatalf("HandleAuthorizationResponse = %#v, want CallbackDenied access_denied: %s", result, deniedDescription)
	}
}

// wantRefusedCallback checks HandleAuthorizationResponse refused a
// callback with code and, when it isn't empty, description.
func wantRefusedCallback(t *testing.T, result client.CallbackResult, err error, code client.ErrorCode, description string) {
	t.Helper()
	var cerr *client.Error
	if result != nil || !errors.As(err, &cerr) || cerr.Code() != code || (description != "" && cerr.PublicDescription() != description) {
		t.Fatalf("HandleAuthorizationResponse = %#v, %v; want no result and %s: %s", result, err, code, description)
	}
}

// TestJARMDenialEndToEnd: under Message Signing the server's Deny
// reaches the client as a signed authorization response (JARM), which
// the client reports as CallbackDenied, with the server's error and
// description, only once the response has passed the checks a code
// gets: its state against the browser's session, then its signature,
// iss, aud and exp (client's TestHandleAuthorizationResponseVerifiesJARMDenial
// breaks each with a response signed by hand). A callback failing them
// here, with another session's state or an altered signature, is
// refused and consumes nothing, so the genuine denial is still reported
// afterwards. A plain error in place of the signed response is refused,
// and one beside it is never reported.
func TestJARMDenialEndToEnd(t *testing.T) {
	forgedError := url.Values{"error": {"temporarily_unavailable"}, "error_description": {"forged"}}

	t.Run("denied", func(t *testing.T) {
		h := New(t, Config{Profile: server.ProfileFAPISecurityWithMessageSigning})
		session, denial := beginAndDeny(t, h)
		if q, err := url.ParseQuery(denial); err != nil || len(q) != 1 || q.Get("response") == "" {
			t.Fatalf("server's redirect query = %q, want the signed response alone", denial)
		}
		wantServerDenial(t, h, session, denial)
		result, err := handleCallback(h, session, denial)
		wantRefusedCallback(t, result, err, client.ErrorInvalidSession, "session is invalid, expired, or already used")
	})

	t.Run("signature altered", func(t *testing.T) {
		h := New(t, Config{Profile: server.ProfileFAPISecurityWithMessageSigning})
		session, denial := beginAndDeny(t, h)
		q, err := url.ParseQuery(denial)
		if err != nil {
			t.Fatal(err)
		}
		response := q.Get("response")
		signature := strings.LastIndexByte(response, '.') + 1
		mid := signature + (len(response)-signature)/2
		flipped := byte('A')
		if response[mid] == 'A' {
			flipped = 'B'
		}
		altered := url.Values{"response": {response[:mid] + string(flipped) + response[mid+1:]}}.Encode()
		result, err := handleCallback(h, session, altered)
		wantRefusedCallback(t, result, err, client.ErrorInvalidResponse, "")
		if !errors.Is(err, jose.ErrInvalidSignature) {
			t.Fatalf("HandleAuthorizationResponse(altered signature) = %v, want %v", err, jose.ErrInvalidSignature)
		}
		wantServerDenial(t, h, session, denial)
	})

	t.Run("another session's", func(t *testing.T) {
		h := New(t, Config{Profile: server.ProfileFAPISecurityWithMessageSigning})
		first, firstDenial := beginAndDeny(t, h)
		second, secondDenial := beginAndDeny(t, h)
		result, err := handleCallback(h, second, firstDenial)
		wantRefusedCallback(t, result, err, client.ErrorInvalidRequest, "callback state does not match this user agent's session")
		wantServerDenial(t, h, first, firstDenial)
		wantServerDenial(t, h, second, secondDenial)
	})

	t.Run("plain error in place of the signed response", func(t *testing.T) {
		h := New(t, Config{Profile: server.ProfileFAPISecurityWithMessageSigning})
		session, denial := beginAndDeny(t, h)
		plain := url.Values{"state": {signedState(t, denial)}, "iss": {h.authServer.ts.URL}}
		for name, values := range forgedError {
			plain[name] = values
		}
		result, err := handleCallback(h, session, plain.Encode())
		wantRefusedCallback(t, result, err, client.ErrorInvalidResponse, "callback is missing a signed response")
		wantServerDenial(t, h, session, denial)
	})

	t.Run("plain error beside the signed response", func(t *testing.T) {
		h := New(t, Config{Profile: server.ProfileFAPISecurityWithMessageSigning})
		session, denial := beginAndDeny(t, h)
		wantServerDenial(t, h, session, denial+"&"+forgedError.Encode())
	})
}
