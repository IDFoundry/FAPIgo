package client_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"errors"
	"net/url"
	"testing"
	"time"

	fapi "go.idfoundry.dev/fapigo"
	"go.idfoundry.dev/fapigo/client"
	"go.idfoundry.dev/fapigo/internal/jarm"
	"go.idfoundry.dev/fapigo/internal/jose"
)

// jarmCallback is the callback query of a JARM response from as
// carrying params, signed as as signs one after mutate changes it.
func jarmCallback(t *testing.T, as *fakeAS, params map[string]string, mutate func(*jarm.CreateParams)) string {
	t.Helper()
	claims := make(map[string]json.RawMessage, len(params))
	for name, value := range params {
		encoded, err := json.Marshal(value)
		if err != nil {
			t.Fatal(err)
		}
		claims[name] = encoded
	}
	create := jarm.CreateParams{
		Signer: as.jarmKey, Algorithm: fapi.ES256, KeyID: "as-jarm-kid",
		Issuer: as.issuer, Audience: testClientID,
		Now: time.Now(), Lifetime: time.Minute, Parameters: claims,
	}
	if mutate != nil {
		mutate(&create)
	}
	response, err := jarm.Create(create)
	if err != nil {
		t.Fatalf("jarm.Create: %v", err)
	}
	return url.Values{"response": {response}}.Encode()
}

// denialFor is the error response parameters for state.
func denialFor(state string) map[string]string {
	return map[string]string{"error": "access_denied", "error_description": "denied by test", "state": state}
}

// wantDenied checks the callback rawQuery, for session, is reported as
// the denial denialFor describes.
func wantDenied(t *testing.T, c *client.Client, session client.SessionHandle, rawQuery string) {
	t.Helper()
	result, err := c.HandleAuthorizationResponse(context.Background(), client.AuthorizationCallback{RawQuery: rawQuery, Session: session})
	if err != nil {
		t.Fatalf("HandleAuthorizationResponse: %v", err)
	}
	denied, ok := result.(client.CallbackDenied)
	if !ok || denied.Code != "access_denied" || denied.Description != "denied by test" {
		t.Fatalf("HandleAuthorizationResponse = %#v, want CallbackDenied access_denied: denied by test", result)
	}
}

// TestHandleAuthorizationResponseVerifiesJARMDenial: under Message
// Signing an error response is a JARM response like any other, and
// HandleAuthorizationResponse reports it as CallbackDenied only once it
// has checked it as it checks a code: the state bound to this browser's
// session, the signature, iss, aud and exp. One failing any of them is
// refused as a code would be, and consumes nothing: the session's
// genuine denial is reported afterwards.
func TestHandleAuthorizationResponseVerifiesJARMDenial(t *testing.T) {
	otherKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	for _, tc := range []struct {
		name     string
		mutate   func(*jarm.CreateParams)
		wantCode client.ErrorCode
		wantErr  error
		wantDesc string
	}{
		{"wrong signing key", func(p *jarm.CreateParams) { p.Signer = otherKey }, client.ErrorInvalidResponse, jose.ErrInvalidSignature, ""},
		{"wrong issuer", func(p *jarm.CreateParams) { p.Issuer = "https://other-as.example" }, client.ErrorInvalidResponse, jarm.ErrIssuerMismatch, ""},
		{"wrong audience", func(p *jarm.CreateParams) { p.Audience = "other-client" }, client.ErrorInvalidResponse, jarm.ErrAudienceMismatch, ""},
		{"expired", func(p *jarm.CreateParams) { p.Now = time.Now().Add(-10 * time.Minute) }, client.ErrorInvalidResponse, jarm.ErrExpired, ""},
		{"another session's state", func(p *jarm.CreateParams) {
			p.Parameters["state"] = json.RawMessage(`"another-session-state"`)
		}, client.ErrorInvalidRequest, nil, "callback state does not match this user agent's session"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c, as, _ := newTestClient(t, true)
			session, err := c.BeginAuthorization(context.Background(), client.BeginAuthorizationRequest{Scope: []string{"openid"}})
			if err != nil {
				t.Fatalf("BeginAuthorization: %v", err)
			}
			forged := jarmCallback(t, as, denialFor(as.lastState), tc.mutate)
			result, err := c.HandleAuthorizationResponse(context.Background(), client.AuthorizationCallback{RawQuery: forged, Session: session.Handle()})
			var cerr *client.Error
			if result != nil || !errors.As(err, &cerr) || cerr.Code() != tc.wantCode {
				t.Fatalf("HandleAuthorizationResponse = %#v, %v; want no result and a %s error", result, err, tc.wantCode)
			}
			if tc.wantErr != nil && !errors.Is(err, tc.wantErr) {
				t.Fatalf("HandleAuthorizationResponse error = %v, want %v", err, tc.wantErr)
			}
			if tc.wantDesc != "" && cerr.PublicDescription() != tc.wantDesc {
				t.Fatalf("HandleAuthorizationResponse error = %q, want %q", cerr.PublicDescription(), tc.wantDesc)
			}
			wantDenied(t, c, session.Handle(), jarmCallback(t, as, denialFor(as.lastState), nil))
		})
	}
}

// TestHandleAuthorizationResponseIgnoresPlainErrorUnderMessageSigning:
// under Message Signing the authorization response is the signed one
// alone. A plain error in its place is refused, consuming nothing; one
// beside it is never reported, whether the signed response grants the
// request or denies it with another error.
func TestHandleAuthorizationResponseIgnoresPlainErrorUnderMessageSigning(t *testing.T) {
	forgedError := url.Values{"error": {"temporarily_unavailable"}, "error_description": {"forged"}}

	t.Run("in place of the signed response", func(t *testing.T) {
		c, as, _ := newTestClient(t, true)
		session, err := c.BeginAuthorization(context.Background(), client.BeginAuthorizationRequest{Scope: []string{"openid"}})
		if err != nil {
			t.Fatalf("BeginAuthorization: %v", err)
		}
		plain := url.Values{"state": {as.lastState}, "iss": {as.issuer}}
		for name, values := range forgedError {
			plain[name] = values
		}
		result, err := c.HandleAuthorizationResponse(context.Background(), client.AuthorizationCallback{RawQuery: plain.Encode(), Session: session.Handle()})
		var cerr *client.Error
		if result != nil || !errors.As(err, &cerr) || cerr.Code() != client.ErrorInvalidResponse || cerr.PublicDescription() != "callback is missing a signed response" {
			t.Fatalf("HandleAuthorizationResponse(plain error) = %#v, %v; want invalid_response: callback is missing a signed response", result, err)
		}
		wantDenied(t, c, session.Handle(), jarmCallback(t, as, denialFor(as.lastState), nil))
	})

	t.Run("beside a signed denial", func(t *testing.T) {
		c, as, _ := newTestClient(t, true)
		session, err := c.BeginAuthorization(context.Background(), client.BeginAuthorizationRequest{Scope: []string{"openid"}})
		if err != nil {
			t.Fatalf("BeginAuthorization: %v", err)
		}
		wantDenied(t, c, session.Handle(), jarmCallback(t, as, denialFor(as.lastState), nil)+"&"+forgedError.Encode())
	})

	t.Run("beside a signed code", func(t *testing.T) {
		c, as, _ := newTestClient(t, true)
		session, err := c.BeginAuthorization(context.Background(), client.BeginAuthorizationRequest{Scope: []string{"openid"}})
		if err != nil {
			t.Fatalf("BeginAuthorization: %v", err)
		}
		granted := jarmCallback(t, as, map[string]string{"code": "auth-code-jarm", "state": as.lastState}, nil)
		result, err := c.HandleAuthorizationResponse(context.Background(), client.AuthorizationCallback{RawQuery: granted + "&" + forgedError.Encode(), Session: session.Handle()})
		if err != nil {
			t.Fatalf("HandleAuthorizationResponse: %v", err)
		}
		if _, ok := result.(client.CallbackSuccess); !ok {
			t.Fatalf("HandleAuthorizationResponse(signed code beside a plain error) = %#v, want CallbackSuccess", result)
		}
	})
}
