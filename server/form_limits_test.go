package server_test

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"go.idfoundry.dev/fapigo/server"
)

// TestPushAuthorizationRequestBoundsHandBuiltForm checks that a
// FormRequest built by hand — never passing through FormRequestFromHTTP's
// own body limit — is still bounded in parameter count and total size.
func TestPushAuthorizationRequestBoundsHandBuiltForm(t *testing.T) {
	h := newHarness(t, server.ProfileFAPISecurity, false)
	base := plainFormParameters(t, h.clientAssertion(t), nil)

	tooMany := append([]server.FormParameter{}, base...)
	for i := len(tooMany); i <= 100; i++ {
		tooMany = append(tooMany, formParam(fmt.Sprintf("x%d", i), "v"))
	}
	tooLarge := append(append([]server.FormParameter{}, base...), formParam("x_large", strings.Repeat("a", 1<<20)))

	for name, params := range map[string][]server.FormParameter{"too many parameters": tooMany, "too large": tooLarge} {
		t.Run(name, func(t *testing.T) {
			_, err := h.server.PushAuthorizationRequest(context.Background(), server.PushAuthorizationRequest{
				HTTP: server.FormRequest{Parameters: params},
			})
			if code := serverErrorCode(t, err); code != server.ErrorInvalidRequest {
				t.Fatalf("error code = %q, want %q", code, server.ErrorInvalidRequest)
			}
		})
	}

	// At the parameter-count limit, the request is still processed (an
	// unregistered extra parameter is ignored, not rejected).
	atLimit := append([]server.FormParameter{}, base...)
	for i := len(atLimit); i < 100; i++ {
		atLimit = append(atLimit, formParam(fmt.Sprintf("x%d", i), "v"))
	}
	if _, err := h.server.PushAuthorizationRequest(context.Background(), server.PushAuthorizationRequest{
		HTTP: server.FormRequest{Parameters: atLimit},
	}); err != nil {
		t.Fatalf("PushAuthorizationRequest(%d parameters): %v", len(atLimit), err)
	}
}

// encodedFormPOST is a POST of params, form-encoded and joined by sep.
func encodedFormPOST(t *testing.T, params []server.FormParameter, sep string) *http.Request {
	t.Helper()
	pairs := make([]string, len(params))
	for i, p := range params {
		pairs[i] = url.QueryEscape(p.Name) + "=" + url.QueryEscape(p.Value)
	}
	return newFormPOST(t, "application/x-www-form-urlencoded", strings.Join(pairs, sep))
}

// TestPushAuthorizationRequestFromHTTPHoldsTheParameterBound: over
// HTTP, at either assurance level, a pushed authorization request of
// 100 parameters, empty pairs between them, is read and pushed, while
// one of 101 is refused by PushAuthorizationRequestFromHTTP before the
// server sees it: the same bound the server holds a hand-built form to.
func TestPushAuthorizationRequestFromHTTPHoldsTheParameterBound(t *testing.T) {
	for _, assurance := range []server.AssuranceLevel{server.AssuranceDevelopment, server.AssuranceProduction} {
		t.Run(fmt.Sprintf("assurance %d", assurance), func(t *testing.T) {
			h := newHarnessWithRedirectURI(t, server.ProfileFAPISecurity, false, testRedirectURI, assurance)
			atLimit := plainFormParameters(t, h.clientAssertion(t), nil)
			for i := len(atLimit); i < 100; i++ {
				atLimit = append(atLimit, formParam(fmt.Sprintf("x%d", i), "v"))
			}
			req, err := server.PushAuthorizationRequestFromHTTP(encodedFormPOST(t, atLimit, "&&"))
			if err != nil {
				t.Fatalf("PushAuthorizationRequestFromHTTP(100 parameters): %v", err)
			}
			if _, err := h.server.PushAuthorizationRequest(context.Background(), req); err != nil {
				t.Fatalf("PushAuthorizationRequest(100 parameters): %v", err)
			}

			over := append(atLimit[:len(atLimit):len(atLimit)], formParam("x100", "v"))
			_, err = server.PushAuthorizationRequestFromHTTP(encodedFormPOST(t, over, "&"))
			if code := serverErrorCode(t, err); code != server.ErrorInvalidRequest {
				t.Fatalf("PushAuthorizationRequestFromHTTP(101 parameters): error code %q, want %q", code, server.ErrorInvalidRequest)
			}
		})
	}
}

// TestClientAssertionRejectsMismatchedClientID checks RFC 7521 §4.2: a
// client_id sent alongside a client assertion must name the assertion's
// own client.
func TestClientAssertionRejectsMismatchedClientID(t *testing.T) {
	h := newHarness(t, server.ProfileFAPISecurity, false)
	params := plainFormParameters(t, h.clientAssertion(t), nil)
	params = append(params, formParam("client_id", "some-other-client"))
	_, err := h.server.PushAuthorizationRequest(context.Background(), server.PushAuthorizationRequest{
		HTTP: server.FormRequest{Parameters: params},
	})
	if code := serverErrorCode(t, err); code != server.ErrorInvalidClient {
		t.Fatalf("error code = %q, want %q", code, server.ErrorInvalidClient)
	}
}

// TestBackchannelRequestedExpiry: a request lasts as long as its
// requested_expiry says, as a number or, as the OIDF suite also sends it,
// a numeric string; and no longer than the configured lifetime, however
// large the value, which isn't wrapped into a negative one.
func TestBackchannelRequestedExpiry(t *testing.T) {
	const longest = 5 * time.Minute
	for name, tc := range map[string]struct {
		requested string
		want      time.Duration
	}{
		"a number":                           {`30`, 30 * time.Second},
		"a string":                           {`"30"`, 30 * time.Second},
		"one second":                         {`1`, time.Second},
		"the configured lifetime":            {`300`, longest},
		"longer":                             {`301`, longest},
		"longer than a time.Duration":        {`9223372037`, longest},
		"the longest int64":                  {`9223372036854775807`, longest},
		"longer than an int64":               {`9223372036854775808`, longest},
		"longer than an int64, as a string":  {`"9223372036854775808"`, longest},
		"an empty one, which isn't sent one": {`""`, longest},
	} {
		t.Run(name, func(t *testing.T) {
			h, _ := newHarnessWithBackchannel(t)
			h.cfg.Limits.BackchannelAuthenticationRequestLifetime = longest
			srv, err := server.New(h.cfg, h.deps)
			if err != nil {
				t.Fatalf("server.New: %v", err)
			}
			h.server = srv
			params := standardBackchannelParams(t)
			params["requested_expiry"] = json.RawMessage(tc.requested)
			if got := beginBackchannel(t, h, params).ExpiresIn; got != tc.want {
				t.Errorf("ExpiresIn = %v, want %v", got, tc.want)
			}
		})
	}
}

// TestBackchannelRequestedExpiryRefused: CIBA §7.1 makes requested_expiry
// a positive integer, so anything else is the client's mistake, and it's
// told so rather than given a lifetime it didn't ask for.
func TestBackchannelRequestedExpiryRefused(t *testing.T) {
	for _, requested := range []string{`0`, `-30`, `"0"`, `"-30"`, `30.5`, `3e2`, `"5m"`, `" 30"`, `-9223372036854775809`} {
		t.Run(requested, func(t *testing.T) {
			h, _ := newHarnessWithBackchannel(t)
			local, ok := beginBackchannelWith(t, h, "requested_expiry", json.RawMessage(requested)).(server.BackchannelAuthenticationLocalError)
			if !ok {
				t.Fatal("the request was accepted")
			}
			err := local.Error
			if code := serverErrorCode(t, err); code != server.ErrorInvalidRequest {
				t.Fatalf("error code = %q, want %q", code, server.ErrorInvalidRequest)
			}
			if want := "requested_expiry must be a positive whole number of seconds"; !strings.Contains(err.Error(), want) {
				t.Errorf("error = %v, want it to say %q", err, want)
			}
		})
	}
}
