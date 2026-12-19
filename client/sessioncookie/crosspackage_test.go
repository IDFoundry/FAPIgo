package sessioncookie_test

import (
	"crypto/rand"
	"encoding/base64"
	"errors"
	"net/http/httptest"
	"testing"
	"time"

	"go.idfoundry.dev/fapigo/client/sessioncookie"
	"go.idfoundry.dev/fapigo/server"
	"go.idfoundry.dev/fapigo/server/interactioncookie"
)

// TestCookiesOfTheOtherPackageAreRefused: an interactioncookie and a
// sessioncookie given the same key and the same cookie name (which both
// packages' docs tell operators not to do) still don't open each
// other's cookies. An authorization server's interaction cookie,
// carrying a handle of the form BeginAuthorization issues (32 random
// octets, base64url), offered to a client's session cookie Read is
// ErrNoSession; a session cookie offered to an interaction cookie Read
// is ErrNoInteraction, whatever tag the form sends.
func TestCookiesOfTheOtherPackageAreRefused(t *testing.T) {
	const name = "__Host-shared"
	key := newKey(t)
	now := time.Now()
	sessions, err := sessioncookie.New([][]byte{key}, sessioncookie.Options{Name: name})
	if err != nil {
		t.Fatalf("sessioncookie.New: %v", err)
	}
	interactions, err := interactioncookie.New([][]byte{key}, interactioncookie.Options{Name: name})
	if err != nil {
		t.Fatalf("interactioncookie.New: %v", err)
	}

	t.Run("an interaction cookie read as a session", func(t *testing.T) {
		raw := make([]byte, 32)
		if _, err := rand.Read(raw); err != nil {
			t.Fatal(err)
		}
		handle, err := server.ParseInteractionHandle(base64.RawURLEncoding.EncodeToString(raw))
		if err != nil {
			t.Fatalf("ParseInteractionHandle: %v", err)
		}
		w := httptest.NewRecorder()
		if _, err := interactions.Set(w, server.InteractionRequired{
			Handle:      handle,
			Interaction: server.InteractionRequest{ClientID: "shop", Scope: []string{"openid"}},
			ExpiresAt:   now.Add(10 * time.Minute),
		}, now); err != nil {
			t.Fatalf("interactioncookie Set: %v", err)
		}
		got, value, err := sessions.Read(callbackWith(w.Result().Cookies()[0]), now)
		if !errors.Is(err, sessioncookie.ErrNoSession) {
			t.Errorf("sessioncookie Read = (%q, %q, %v), want ErrNoSession", got.String(), value, err)
		}
	})

	t.Run("a session cookie read as an interaction", func(t *testing.T) {
		_, session := begin(t)
		ck := set(t, sessions, session, "order-1", now)
		for _, tag := range []string{"", "any-tag"} {
			if _, _, err := interactions.Read(callbackWith(ck), now, tag); !errors.Is(err, interactioncookie.ErrNoInteraction) {
				t.Errorf("interactioncookie Read with tag %q = %v, want ErrNoInteraction", tag, err)
			}
		}
	})
}
