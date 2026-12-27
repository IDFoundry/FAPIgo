package server_test

import (
	"context"
	"encoding/base64"
	"strings"
	"testing"
	"time"

	fapi "go.idfoundry.dev/fapigo"
	"go.idfoundry.dev/fapigo/keys"
	"go.idfoundry.dev/fapigo/server"
)

// notificationTokenFloorCases are client_notification_tokens around the
// 22-character floor, the two-'=' padding limit and CIBA §7.1's
// 1024-character maximum, and whether a ping client sending each is
// accepted.
var notificationTokenFloorCases = []struct {
	name  string
	token string
	ok    bool
}{
	{"one character and 21 '='", "a" + strings.Repeat("=", 21), false},
	{"two characters and 20 '='", "ab" + strings.Repeat("=", 20), false},
	{"21 characters and '='", strings.Repeat("a", 21) + "=", false},
	{"21 characters and '=='", strings.Repeat("a", 21) + "==", false},
	{"22 '='", strings.Repeat("=", 22), false},
	{"22 characters", strings.Repeat("a", 22), true},
	{"22 characters and '='", strings.Repeat("a", 22) + "=", true},
	{"22 characters and '=='", strings.Repeat("a", 22) + "==", true},
	{"22 characters and '==='", strings.Repeat("a", 22) + "===", false},
	{"43 characters and 21 '='", strings.Repeat("a", 43) + strings.Repeat("=", 21), false},
	{"1022 characters and '=='", strings.Repeat("a", 1022) + "==", true},
	{"1023 characters and '=='", strings.Repeat("a", 1023) + "==", false},
	{"1024 characters and '='", strings.Repeat("a", 1024) + "=", false},
	{"padded base64 of 15 bytes", base64.StdEncoding.EncodeToString(notificationTokenBytes(15)), false},
	{"padded base64 of 16 bytes", base64.StdEncoding.EncodeToString(notificationTokenBytes(16)), true},
	{"unpadded base64url of 16 bytes", base64.RawURLEncoding.EncodeToString(notificationTokenBytes(16)), true},
}

// notificationTokenBytes returns n fixed bytes whose base64 encoding
// uses '+' and '/' as well as letters and digits.
func notificationTokenBytes(n int) []byte {
	b := make([]byte, n)
	for i := range b {
		b[i] = byte(0xf8 + i)
	}
	return b
}

// TestNotificationTokenFloorExcludesPadding covers the length floor on a
// ping client's client_notification_token at both assurance levels: the
// 22 characters it needs are counted before its '=' padding, which
// carries no entropy, so one character and 21 '=' is refused as 21
// unpadded characters are; more than two '=' pad nothing and are
// refused too; and CIBA §7.1's 1024-character maximum still counts the
// whole token.
func TestNotificationTokenFloorExcludesPadding(t *testing.T) {
	for _, level := range []struct {
		name       string
		newHarness func(*testing.T) harness
	}{
		{"development", func(t *testing.T) harness {
			h, _, _ := newHarnessWithBackchannelPing(t)
			return h
		}},
		{"production", newProductionPingHarness},
	} {
		for _, tc := range notificationTokenFloorCases {
			t.Run(level.name+"/"+tc.name, func(t *testing.T) {
				h := level.newHarness(t)
				params := standardBackchannelParams(t)
				params["client_notification_token"] = jsonRaw(t, tc.token)
				action, err := beginBackchannelAuthentication(context.Background(), h.server, server.BeginBackchannelAuthenticationRequest{
					HTTP: server.FormRequest{Parameters: backchannelFormParams(h.clientAssertion(t), h.backchannelRequestObject(t, params))},
				})
				if err != nil {
					t.Fatalf("BeginBackchannelAuthentication: %v", err)
				}
				assertNotificationTokenOutcome(t, action, tc.token, tc.ok)
			})
		}
	}
}

// TestPaddedNotificationTokenIsPresentedAsSent: a token accepted with
// its padding is handed to the notifier as the client sent it, and
// becomes the ping's bearer credential unchanged, so the client's
// constant-time comparison with what it sent succeeds.
func TestPaddedNotificationTokenIsPresentedAsSent(t *testing.T) {
	token := base64.StdEncoding.EncodeToString(notificationTokenBytes(16))
	h, _, notifier := newHarnessWithBackchannelPing(t)
	params := standardBackchannelParams(t)
	params["client_notification_token"] = jsonRaw(t, token)
	approveBackchannel(t, h, beginBackchannel(t, h, params).Handle)

	if notifier.callCount() != 1 {
		t.Fatalf("Notify call count = %d, want 1", notifier.callCount())
	}
	call := notifier.lastCall()
	if got := call.ClientNotificationToken.Reveal(); got != token {
		t.Fatalf("ClientNotificationToken = %q, want %q", got, token)
	}
	req, err := server.NewBackchannelNotificationRequest(context.Background(), call)
	if err != nil {
		t.Fatalf("NewBackchannelNotificationRequest: %v", err)
	}
	if got := req.Header.Get("Authorization"); got != "Bearer "+token {
		t.Fatalf("Authorization = %q, want %q", got, "Bearer "+token)
	}
}

// newProductionPingHarness is a harness under AssuranceProduction
// (cibaConfigAndDeps, with a notifier declaring OutboundHardened) whose
// testClientID is registered for ping delivery.
func newProductionPingHarness(t *testing.T) harness {
	t.Helper()
	cfg, deps := cibaConfigAndDeps(t, server.AssuranceProduction, declaringNotifier{hardened: true})
	now := time.Now()
	key := generateKey(t)
	deps.Clock = fixedClock{now: now}
	deps.Clients.(*fakeClientRepository).clients[testClientID] = pingClientForDeclinedNotifier(t)
	deps.ClientKeys = &fakeClientKeySource{keysByClient: map[fapi.ClientID][]keys.VerificationKey{
		testClientID: {{Algorithm: fapi.ES256, PublicKey: &key.PublicKey}},
	}}
	srv, err := server.New(cfg, deps)
	if err != nil {
		t.Fatalf("server.New(production): %v", err)
	}
	return harness{server: srv, key: key, now: now, cfg: cfg, deps: deps}
}
