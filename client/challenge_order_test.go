package client_test

import (
	"context"
	"errors"
	"fmt"
	"testing"

	fapi "go.idfoundry.dev/fapigo"
	"go.idfoundry.dev/fapigo/client"
)

// TestDPoPNonceAndAttestationChallengesRetriedOnceEach: a server may ask
// one request for a DPoP nonce (RFC 9449 §8) and for an attestation
// Challenge (draft-12 §6.1), in either order. Each is retried once, the
// retry's proof and PoP carrying what the challenges supplied, so a
// request takes at most three attempts; a second challenge of a kind
// already answered is the error.
func TestDPoPNonceAndAttestationChallengesRetriedOnceEach(t *testing.T) {
	for _, tc := range []struct {
		script         []string
		wantErr        string // the server's error code; "" for success
		wantNonces     []string
		wantChallenges []string
	}{
		{[]string{"nonce", "challenge", "ok"}, "", []string{"", "nonce-1", "nonce-1"}, []string{"", "", "challenge-1"}},
		{[]string{"challenge", "nonce", "ok"}, "", []string{"", "", "nonce-1"}, []string{"", "challenge-1", "challenge-1"}},
		{[]string{"nonce", "nonce", "ok"}, "use_dpop_nonce", []string{"", "nonce-1"}, []string{"", ""}},
		{[]string{"challenge", "challenge", "ok"}, "use_attestation_challenge", []string{"", ""}, []string{"", "challenge-1"}},
		{[]string{"nonce", "challenge", "nonce", "ok"}, "use_dpop_nonce", []string{"", "nonce-1", "nonce-1"}, []string{"", "", "challenge-1"}},
		{[]string{"challenge", "nonce", "challenge", "ok"}, "use_attestation_challenge", []string{"", "", "nonce-1"}, []string{"", "challenge-1", "challenge-1"}},
	} {
		t.Run(fmt.Sprint(tc.script), func(t *testing.T) {
			as := &challengingAS{t: t, script: tc.script}
			c := newChallengedClient(t, as, fakeAttestationSource{attestation: testAttestationJWT}, nil)
			err := requestToken(c)
			if tc.wantErr == "" && err != nil {
				t.Fatalf("request: %v", err)
			}
			if tc.wantErr != "" {
				requireServerErrorCode(t, err, tc.wantErr)
			}
			if fmt.Sprint(as.dpopNonces) != fmt.Sprint(tc.wantNonces) || fmt.Sprint(as.challenges) != fmt.Sprint(tc.wantChallenges) {
				t.Fatalf("attempts: DPoP nonces %q, PoP challenges %q; want %q, %q", as.dpopNonces, as.challenges, tc.wantNonces, tc.wantChallenges)
			}
		})
	}
}

// requireServerErrorCode fails unless err is a *client.Error reporting
// the server's OAuth error code.
func requireServerErrorCode(t *testing.T, err error, code string) {
	t.Helper()
	var clientErr *client.Error
	if !errors.As(err, &clientErr) {
		t.Fatalf("err = %v, want the server's %s", err, code)
	}
	if resp, ok := clientErr.ServerResponse(); !ok || resp.Code != code {
		t.Fatalf("err = %v, want the server's %s", err, code)
	}
}

// TestBothChallengesAtEveryDPoPEndpoint: every DPoP-proofed request to
// the authorization server retries a nonce challenge and an attestation
// challenge, in either order: the token request of each grant, PAR with
// a DPoP proof, and CIBA's request and poll.
func TestBothChallengesAtEveryDPoPEndpoint(t *testing.T) {
	ctx := context.Background()
	for name, tc := range map[string]struct {
		before      []string // what an earlier call the test makes takes
		pollPending bool
		call        func(*client.Client) error
	}{
		"client credentials": {call: requestToken},
		"refresh": {call: func(c *client.Client) error {
			_, err := c.RefreshTokens(ctx, client.RefreshTokenRequest{Tokens: refreshTokenSet("refresh-token")})
			return err
		}},
		"PAR with a DPoP proof": {call: func(c *client.Client) error {
			_, err := c.BeginAuthorization(ctx, client.BeginAuthorizationRequest{Scope: []string{"accounts"}})
			return err
		}},
		"CIBA request": {call: beginBackchannel},
		"pre-authorized code": {call: func(c *client.Client) error {
			_, err := c.ExchangePreAuthorizedCode(ctx, client.PreAuthorizedCodeRequest{PreAuthorizedCode: fapi.NewSecret("code")})
			return err
		}},
		"CIBA poll": {before: []string{"ok"}, pollPending: true, call: func(c *client.Client) error {
			session, err := c.BeginBackchannelAuthentication(ctx, client.BeginBackchannelAuthenticationRequest{
				Scope: []string{"openid", "accounts"}, LoginHint: "user@example.com",
			})
			if err != nil {
				return fmt.Errorf("BeginBackchannelAuthentication: %w", err)
			}
			_, err = c.PollBackchannelAuthentication(ctx, session)
			return err
		}},
	} {
		for _, order := range [][]string{{"nonce", "challenge", "ok"}, {"challenge", "nonce", "ok"}} {
			t.Run(fmt.Sprint(name, order), func(t *testing.T) {
				as := &challengingAS{t: t, script: append(append([]string{}, tc.before...), order...), pollPending: tc.pollPending}
				c := newChallengedClient(t, as, fakeAttestationSource{attestation: testAttestationJWT}, nil)
				if err := tc.call(c); err != nil {
					t.Fatalf("call: %v", err)
				}
				if want := len(tc.before) + 3; as.requests != want {
					t.Fatalf("requests = %d, want %d", as.requests, want)
				}
				last := as.requests - 1
				if as.dpopNonces[last] != "nonce-1" || as.challenges[last] != "challenge-1" {
					t.Fatalf("last attempt: DPoP nonce %q, PoP challenge %q; want nonce-1, challenge-1", as.dpopNonces[last], as.challenges[last])
				}
			})
		}
	}
}
