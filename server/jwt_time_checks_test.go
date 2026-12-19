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

// pushWithAssertionClaims pushes an authorization request authenticated
// by a client assertion with claims.
func pushWithAssertionClaims(t *testing.T, h harness, claims map[string]any) error {
	t.Helper()
	payload, err := json.Marshal(claims)
	if err != nil {
		t.Fatal(err)
	}
	assertion, err := jose.Sign(h.key, jose.Header{Algorithm: fapi.ES256}, payload)
	if err != nil {
		t.Fatal(err)
	}
	_, err = h.server.PushAuthorizationRequest(context.Background(), server.PushAuthorizationRequest{
		HTTP: server.FormRequest{Parameters: plainFormParameters(t, assertion, nil)},
	})
	return err
}

// The client-assertion time rules, through PAR: FAPI 2.0 Security
// Profile §5.3.2.1 item 13 for iat and nbf, a full lifetime from a client
// whose clock runs ahead within the skew, and RFC 7519 §2's non-integer
// NumericDates.
func TestClientAssertionTimesAtPAR(t *testing.T) {
	for _, tc := range []struct {
		name   string
		claims func(h harness) map[string]any
		ok     bool
	}{
		{"iat an hour ahead", func(h harness) map[string]any {
			return map[string]any{"exp": h.now.Add(30 * time.Second).Unix(), "iat": h.now.Add(time.Hour).Unix()}
		}, false},
		{"nbf an hour ahead", func(h harness) map[string]any {
			return map[string]any{"exp": h.now.Add(30 * time.Second).Unix(), "nbf": h.now.Add(time.Hour).Unix()}
		}, false},
		{"full lifetime from a client within the skew ahead", func(h harness) map[string]any {
			ahead := h.now.Add(h.cfg.Limits.MaxClockSkew)
			return map[string]any{"exp": ahead.Add(h.cfg.Limits.MaxClientAssertionLifetime).Unix(), "iat": ahead.Unix()}
		}, true},
		{"fractional exp and iat", func(h harness) map[string]any {
			return map[string]any{"exp": float64(h.now.Add(30*time.Second).Unix()) + 0.5, "iat": float64(h.now.Unix()) + 0.25}
		}, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := newHarness(t, server.ProfileFAPISecurity, true)
			claims := tc.claims(h)
			claims["iss"], claims["sub"], claims["aud"], claims["jti"] = testClientID.String(), testClientID.String(), testIssuer, "time-checks"
			err := pushWithAssertionClaims(t, h, claims)
			switch {
			case tc.ok && err != nil:
				t.Errorf("PushAuthorizationRequest = %v, want success", err)
			case !tc.ok && serverErrorCode(t, err) != server.ErrorInvalidClient:
				t.Errorf("PushAuthorizationRequest = %v, want invalid_client", err)
			}
		})
	}
}

// messageSigningWindowHarness is a Message Signing harness accepting
// request objects for as long as AssuranceProduction allows, 60
// minutes: the window FAPI 2.0 Message Signing §5.3.1 bounds nbf and
// exp to.
func messageSigningWindowHarness(t *testing.T) harness {
	t.Helper()
	h := newHarness(t, server.ProfileFAPISecurityWithMessageSigning, true)
	h.cfg.Limits.MaxRequestObjectLifetime = time.Hour
	srv, err := server.New(h.cfg, h.deps)
	if err != nil {
		t.Fatalf("server.New: %v", err)
	}
	h.server = srv
	return h
}

// The request object time rules of FAPI 2.0 Message Signing §5.3.1,
// through PAR: nbf is required and no more than 60 minutes old, and exp
// no more than 60 minutes after it. The OIDF suite's 300-second objects
// and a full 60-minute window are accepted; each rule is broken alone,
// the others kept, in a refused case.
func TestMessageSigningRequestObjectTimesAtPAR(t *testing.T) {
	for _, tc := range []struct {
		name  string
		times func(h harness) map[string]any
		want  error
	}{
		{"300-second object", func(h harness) map[string]any {
			return map[string]any{"nbf": h.now.Unix(), "iat": h.now.Unix(), "exp": h.now.Add(300 * time.Second).Unix()}
		}, nil},
		{"60-minute window", func(h harness) map[string]any {
			nbf := h.now.Add(-30 * time.Minute)
			return map[string]any{"nbf": nbf.Unix(), "iat": nbf.Unix(), "exp": nbf.Add(time.Hour).Unix()}
		}, nil},
		{"window over 60 minutes", func(h harness) map[string]any {
			nbf := h.now.Add(-time.Minute)
			return map[string]any{"nbf": nbf.Unix(), "iat": nbf.Unix(), "exp": nbf.Add(time.Hour + time.Second).Unix()}
		}, requestobject.ErrLifetimeExceeded},
		{"nbf over 60 minutes old", func(h harness) map[string]any {
			// exp a second ago, within MaxClockSkew: not yet expired.
			nbf := h.now.Add(-time.Hour - time.Second)
			return map[string]any{"nbf": nbf.Unix(), "iat": nbf.Unix(), "exp": nbf.Add(time.Hour).Unix()}
		}, requestobject.ErrNotBeforeTooOld},
		{"no nbf", func(h harness) map[string]any {
			return map[string]any{"iat": h.now.Unix(), "exp": h.now.Add(300 * time.Second).Unix()}
		}, requestobject.ErrMissingNotBefore},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := messageSigningWindowHarness(t)
			claims := clientJWTClaims(h, "window-"+tc.name, requestObjectClaims(t))
			delete(claims, "nbf")
			for name, value := range tc.times(h) {
				claims[name] = value
			}
			err := pushRequestObject(t, h, signClientJWT(t, h, "oauth-authz-req+jwt", claims))
			if tc.want == nil {
				if err != nil {
					t.Fatalf("PushAuthorizationRequest = %v, want success", err)
				}
				return
			}
			requireServerErrorCode(t, err, server.ErrorInvalidRequestObject)
			if !errors.Is(err, tc.want) {
				t.Fatalf("PushAuthorizationRequest = %v, want it refused with %v", err, tc.want)
			}
			if stored := len(h.transactions.records); stored != 0 {
				t.Fatalf("stored %d pushed requests, want none", stored)
			}
		})
	}
}
