package interactioncookie_test

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"go.idfoundry.dev/fapigo/extension"
	"go.idfoundry.dev/fapigo/server"
	"go.idfoundry.dev/fapigo/server/interactioncookie"
)

func newKey(t *testing.T) []byte {
	t.Helper()
	k := make([]byte, 32)
	if _, err := rand.Read(k); err != nil {
		t.Fatal(err)
	}
	return k
}

func newCookie(t *testing.T, keys [][]byte, opts interactioncookie.Options) *interactioncookie.Cookie {
	t.Helper()
	c, err := interactioncookie.New(keys, opts)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	return c
}

func interaction(t *testing.T) (server.InteractionHandle, server.InteractionRequest) {
	t.Helper()
	h, err := server.ParseInteractionHandle("handle-1")
	if err != nil {
		t.Fatal(err)
	}
	return h, server.InteractionRequest{ClientID: "shop", Scope: []string{"openid", "payments"}, Hints: server.AuthenticationHints{LoginHint: "sam@example.com"}}
}

// required is BeginAuthorization's InteractionRequired for h and in,
// expiring ten minutes after now.
func required(h server.InteractionHandle, in server.InteractionRequest, now time.Time) server.InteractionRequired {
	return server.InteractionRequired{Handle: h, Interaction: in, ExpiresAt: now.Add(10 * time.Minute)}
}

// set seals the interaction with c and returns the cookie it set and
// the form's tag.
func set(t *testing.T, c *interactioncookie.Cookie, now time.Time) (*http.Cookie, string) {
	t.Helper()
	h, in := interaction(t)
	w := httptest.NewRecorder()
	tag, err := c.Set(w, required(h, in, now), now)
	if err != nil {
		t.Fatalf("Set: %v", err)
	}
	cookies := w.Result().Cookies()
	if len(cookies) != 1 {
		t.Fatalf("Set set %d cookies, want 1", len(cookies))
	}
	return cookies[0], tag
}

func requestWith(ck *http.Cookie) *http.Request {
	r := httptest.NewRequest("POST", "/authorize", nil)
	r.AddCookie(&http.Cookie{Name: ck.Name, Value: ck.Value})
	return r
}

func TestRoundTrip(t *testing.T) {
	now := time.Now()
	c := newCookie(t, [][]byte{newKey(t)}, interactioncookie.Options{})
	ck, tag := set(t, c, now)

	if ck.Name != interactioncookie.DefaultName || ck.Path != "/" || !ck.HttpOnly || !ck.Secure || ck.SameSite != http.SameSiteLaxMode || ck.MaxAge != 600 {
		t.Errorf("cookie = %+v, want __Host- name, Path /, HttpOnly, Secure, SameSite=Lax, Max-Age 600", ck)
	}
	// Encrypted, not just signed: nothing of the interaction shows, in
	// the clear or base64url-encoded at any alignment. (Short strings
	// like the client ID can turn up in random ciphertext by chance.)
	if showsInClear(ck.Value, "sam@example.com") {
		t.Error("the cookie value shows the interaction in the clear")
	}

	h, in, err := c.Read(requestWith(ck), now.Add(time.Minute), tag)
	if err != nil {
		t.Fatalf("Read: %v", err)
	}
	if h.String() != "handle-1" || in.ClientID != "shop" || in.Hints.LoginHint != "sam@example.com" || len(in.Scope) != 2 {
		t.Errorf("Read = %q, %+v", h.String(), in)
	}
}

func TestReadRefuses(t *testing.T) {
	now := time.Now()
	key := newKey(t)
	c := newCookie(t, [][]byte{key}, interactioncookie.Options{})
	ck, tag := set(t, c, now)
	tampered := *ck
	// Change a character in the middle of the value, where every bit is
	// significant: replacing the last characters can leave the decoded
	// bytes unchanged, because unpadded base64's final character carries
	// unused bits (and they may already be the replacement).
	mid := len(ck.Value) / 2
	replacement := byte('A')
	if ck.Value[mid] == replacement {
		replacement = 'B'
	}
	tampered.Value = ck.Value[:mid] + string(replacement) + ck.Value[mid+1:]
	otherName := newCookie(t, [][]byte{key}, interactioncookie.Options{Name: "__Host-other"})

	for name, tc := range map[string]struct {
		c   *interactioncookie.Cookie
		r   *http.Request
		now time.Time
		tag string
	}{
		"no cookie":                 {c, httptest.NewRequest("POST", "/authorize", nil), now, tag},
		"expired":                   {c, requestWith(ck), now.Add(10 * time.Minute), tag},
		"tampered":                  {c, requestWith(&tampered), now, tag},
		"another key":               {newCookie(t, [][]byte{newKey(t)}, interactioncookie.Options{}), requestWith(ck), now, tag},
		"sealed for another cookie": {otherName, requestWith(&http.Cookie{Name: "__Host-other", Value: ck.Value}), now, tag},
		"not base64":                {c, requestWith(&http.Cookie{Name: ck.Name, Value: "!!"}), now, tag},
		"too short":                 {c, requestWith(&http.Cookie{Name: ck.Name, Value: "AQ"}), now, tag},
		"no tag":                    {c, requestWith(ck), now, ""},
		"another tag":               {c, requestWith(ck), now, tag + "x"},
	} {
		if _, _, err := tc.c.Read(tc.r, tc.now, tc.tag); !errors.Is(err, interactioncookie.ErrNoInteraction) {
			t.Errorf("%s: Read = %v, want ErrNoInteraction", name, err)
		}
	}
}

// TestKeyRotation covers the first key sealing and every key opening.
func TestKeyRotation(t *testing.T) {
	now := time.Now()
	oldKey, newKeyBytes := newKey(t), newKey(t)
	ck, tag := set(t, newCookie(t, [][]byte{oldKey}, interactioncookie.Options{}), now)

	rotated := newCookie(t, [][]byte{newKeyBytes, oldKey}, interactioncookie.Options{})
	if _, _, err := rotated.Read(requestWith(ck), now, tag); err != nil {
		t.Errorf("a cookie sealed with the old key doesn't open after rotation: %v", err)
	}
	fresh, freshTag := set(t, rotated, now)
	if _, _, err := newCookie(t, [][]byte{newKeyBytes}, interactioncookie.Options{}).Read(requestWith(fresh), now, freshTag); err != nil {
		t.Errorf("a cookie sealed after rotation doesn't open with the new key alone: %v", err)
	}
	if _, _, err := newCookie(t, [][]byte{newKeyBytes}, interactioncookie.Options{}).Read(requestWith(ck), now, tag); err == nil {
		t.Error("a cookie sealed with a dropped key still opens")
	}
}

func TestSetRefusesTooLarge(t *testing.T) {
	c := newCookie(t, [][]byte{newKey(t)}, interactioncookie.Options{})
	h, in := interaction(t)
	in.Scope = []string{strings.Repeat("s", interactioncookie.MaxValueBytes)}
	w := httptest.NewRecorder()
	if _, err := c.Set(w, required(h, in, time.Now()), time.Now()); !errors.Is(err, interactioncookie.ErrTooLarge) {
		t.Fatalf("Set(large) = %v, want ErrTooLarge", err)
	}
	if len(w.Result().Cookies()) != 0 {
		t.Error("Set set a cookie it refused")
	}
}

func TestClear(t *testing.T) {
	c := newCookie(t, [][]byte{newKey(t)}, interactioncookie.Options{})
	w := httptest.NewRecorder()
	c.Clear(w)
	cookies := w.Result().Cookies()
	if len(cookies) != 1 || cookies[0].MaxAge >= 0 || cookies[0].Name != interactioncookie.DefaultName {
		t.Errorf("Clear set %+v, want the cookie expired", cookies)
	}
}

func TestNewRefuses(t *testing.T) {
	key := newKey(t)
	for name, tc := range map[string]struct {
		keys    [][]byte
		opts    interactioncookie.Options
		wantErr string
	}{
		"no keys":             {nil, interactioncookie.Options{}, "interactioncookie: New: keys must hold at least one key"},
		"short key":           {[][]byte{bytes.Repeat([]byte{1}, 16)}, interactioncookie.Options{}, "interactioncookie: New: keys[0] is 16 bytes, want 32"},
		"__Host- with a path": {[][]byte{key}, interactioncookie.Options{Path: "/authorize"}, "interactioncookie: Options.Path is \"/authorize\", but the __Host- cookie"},
	} {
		if _, err := interactioncookie.New(tc.keys, tc.opts); err == nil || !strings.HasPrefix(err.Error(), tc.wantErr) {
			t.Errorf("%s: New error = %v, want one starting %q", name, err, tc.wantErr)
		}
	}
	if _, err := interactioncookie.New([][]byte{key}, interactioncookie.Options{Name: "app_interaction", Path: "/authorize"}); err != nil {
		t.Errorf("a non-__Host- name with a path: %v", err)
	}
}

// TestSetAndReadRefuseWhatCantRoundTrip covers an interaction that can't
// be encoded, refused by Set, and a sealed handle that isn't one, refused
// by Read.
func TestSetAndReadRefuseWhatCantRoundTrip(t *testing.T) {
	c := newCookie(t, [][]byte{newKey(t)}, interactioncookie.Options{})
	h, _ := interaction(t)
	if _, err := c.Set(httptest.NewRecorder(), required(h, server.InteractionRequest{}, time.Now()), time.Now()); err == nil {
		t.Error("Set(an interaction without a client) = nil error, want refusal")
	}

	_, in := interaction(t)
	w := httptest.NewRecorder()
	tag, err := c.Set(w, required(server.InteractionHandle{}, in, time.Now()), time.Now())
	if err != nil {
		t.Fatalf("Set: %v", err)
	}
	if _, _, err := c.Read(requestWith(w.Result().Cookies()[0]), time.Now(), tag); !errors.Is(err, interactioncookie.ErrNoInteraction) {
		t.Errorf("Read(an empty handle) = %v, want ErrNoInteraction", err)
	}
}

// TestReadRefusesAReplacedInteraction covers a second interaction in the
// same browser, replacing the first's cookie: the first page's form no
// longer completes anything, rather than completing the second.
func TestReadRefusesAReplacedInteraction(t *testing.T) {
	now := time.Now()
	c := newCookie(t, [][]byte{newKey(t)}, interactioncookie.Options{})
	_, firstTag := set(t, c, now)

	other, err := server.ParseInteractionHandle("handle-2")
	if err != nil {
		t.Fatal(err)
	}
	w := httptest.NewRecorder()
	secondTag, err := c.Set(w, required(other, server.InteractionRequest{ClientID: "elsewhere"}, now), now)
	if err != nil {
		t.Fatal(err)
	}
	replaced := w.Result().Cookies()[0]

	if _, _, err := c.Read(requestWith(replaced), now, firstTag); !errors.Is(err, interactioncookie.ErrNoInteraction) {
		t.Errorf("Read(the first page's tag) = %v, want ErrNoInteraction", err)
	}
	h, in, err := c.Read(requestWith(replaced), now, secondTag)
	if err != nil || h.String() != "handle-2" || in.ClientID != "elsewhere" {
		t.Errorf("Read(the second page's tag) = %q, %+v, %v", h.String(), in, err)
	}
	if firstTag == secondTag {
		t.Error("two interactions got the same tag")
	}
}

// TestCookieExpiresWithTheInteraction covers the cookie's lifetime: the
// interaction's own (InteractionRequired.ExpiresAt), not one configured
// apart from the server's.
func TestCookieExpiresWithTheInteraction(t *testing.T) {
	now := time.Now()
	c := newCookie(t, [][]byte{newKey(t)}, interactioncookie.Options{})
	h, in := interaction(t)
	a := server.InteractionRequired{Handle: h, Interaction: in, ExpiresAt: now.Add(90 * time.Second)}

	w := httptest.NewRecorder()
	tag, err := c.Set(w, a, now)
	if err != nil {
		t.Fatalf("Set: %v", err)
	}
	ck := w.Result().Cookies()[0]
	if ck.MaxAge != 90 {
		t.Errorf("Max-Age = %d, want 90, the interaction's remaining life", ck.MaxAge)
	}
	if _, _, err := c.Read(requestWith(ck), now.Add(89*time.Second), tag); err != nil {
		t.Errorf("Read(before ExpiresAt) = %v", err)
	}
	if _, _, err := c.Read(requestWith(ck), now.Add(90*time.Second), tag); !errors.Is(err, interactioncookie.ErrNoInteraction) {
		t.Errorf("Read(at ExpiresAt) = %v, want ErrNoInteraction", err)
	}

	for name, expiresAt := range map[string]time.Time{"expired": now.Add(-time.Second), "unset": {}, "under a second left": now.Add(500 * time.Millisecond)} {
		a.ExpiresAt = expiresAt
		if _, err := c.Set(httptest.NewRecorder(), a, now); err == nil {
			t.Errorf("Set(%s interaction) = nil error", name)
		}
	}
}

// showsInClear reports whether value contains secret, either as is or
// base64url-encoded at any of the three byte alignments.
func showsInClear(value, secret string) bool {
	if strings.Contains(value, secret) {
		return true
	}
	for pad := range 3 {
		enc := base64.RawURLEncoding.EncodeToString(append(make([]byte, pad), secret...))
		// Drop the characters the padding and the tail share with
		// neighbouring bytes; the middle is fixed by secret alone.
		if strings.Contains(value, enc[4:len(enc)-3]) {
			return true
		}
	}
	return false
}

// lookupFrom is an Options.Lookup answering for handle-1 with in, or
// with err when set.
func lookupFrom(in server.InteractionRequest, err error) func(context.Context, server.InteractionHandle) (server.InteractionRequest, error) {
	return func(_ context.Context, h server.InteractionHandle) (server.InteractionRequest, error) {
		if err != nil {
			return server.InteractionRequest{}, err
		}
		if h.String() != "handle-1" {
			return server.InteractionRequest{}, server.NewError(server.ErrorInvalidRequest, http.StatusBadRequest, "unknown handle")
		}
		return in, nil
	}
}

// TestLookupCarriesOnlyTheHandle: with Options.Lookup, the cookie
// carries the handle and tag alone, and Read returns what Lookup gives
// for the handle.
func TestLookupCarriesOnlyTheHandle(t *testing.T) {
	now := time.Now()
	key := newKey(t)
	_, in := interaction(t)
	looked := server.InteractionRequest{ClientID: "from-store", Scope: []string{"openid"}}
	c := newCookie(t, [][]byte{key}, interactioncookie.Options{Lookup: lookupFrom(looked, nil)})
	ck, tag := set(t, c, now)

	full, _ := set(t, newCookie(t, [][]byte{key}, interactioncookie.Options{}), now)
	if len(ck.Value) >= len(full.Value) {
		t.Errorf("cookie with Lookup is %d bytes, without %d: want it to leave the request out", len(ck.Value), len(full.Value))
	}
	h, got, err := c.Read(requestWith(ck), now.Add(time.Minute), tag)
	if err != nil {
		t.Fatalf("Read: %v", err)
	}
	if h.String() != "handle-1" || got.ClientID != "from-store" || got.Hints.LoginHint != "" {
		t.Errorf("Read = %q, %+v, want handle-1 and Lookup's request, not %+v", h.String(), got, in)
	}

	// With Lookup, no interaction is too large for the cookie.
	big := in
	big.Scope = []string{strings.Repeat("s", interactioncookie.MaxValueBytes)}
	h1, _ := interaction(t)
	if _, err := c.Set(httptest.NewRecorder(), required(h1, big, now), now); err != nil {
		t.Errorf("Set(large, Lookup) = %v, want nil", err)
	}
}

// TestLookupErrors: an interaction the server no longer holds reads as
// ErrNoInteraction, like an expired cookie, but a store outage doesn't:
// it isn't the user's session that's gone.
func TestLookupErrors(t *testing.T) {
	now := time.Now()
	key := newKey(t)
	outage := server.NewError(server.ErrorServerError, http.StatusInternalServerError, "failed to look up the interaction")
	for name, tc := range map[string]struct {
		err           error
		noInteraction bool
	}{
		"gone":        {server.NewError(server.ErrorInvalidRequest, http.StatusBadRequest, "interaction handle is invalid, expired, or already used"), true},
		"client gone": {server.NewError(server.ErrorUnauthorizedClient, http.StatusBadRequest, "client is no longer registered"), true},
		"outage":      {outage, false},
		"other error": {errors.New("boom"), false},
	} {
		t.Run(name, func(t *testing.T) {
			c := newCookie(t, [][]byte{key}, interactioncookie.Options{Lookup: lookupFrom(server.InteractionRequest{}, tc.err)})
			ck, tag := set(t, c, now)
			_, _, err := c.Read(requestWith(ck), now, tag)
			if got := errors.Is(err, interactioncookie.ErrNoInteraction); got != tc.noInteraction || err == nil {
				t.Fatalf("Read = %v, want ErrNoInteraction %v", err, tc.noInteraction)
			}
			if !tc.noInteraction && !errors.Is(err, tc.err) {
				t.Errorf("Read = %v, want it to wrap %v", err, tc.err)
			}
		})
	}
}

// TestLookupReadsACookieSealedWithTheRequest: a Cookie with Lookup
// reads one sealed without it, as during a rolling deploy turning it
// on, taking the request from Lookup; one without Lookup refuses a
// cookie that carries only the handle.
func TestLookupReadsACookieSealedWithTheRequest(t *testing.T) {
	now := time.Now()
	key := newKey(t)
	looked := server.InteractionRequest{ClientID: "from-store"}
	plain := newCookie(t, [][]byte{key}, interactioncookie.Options{})
	withLookup := newCookie(t, [][]byte{key}, interactioncookie.Options{Lookup: lookupFrom(looked, nil)})

	ck, tag := set(t, plain, now)
	if _, got, err := withLookup.Read(requestWith(ck), now, tag); err != nil || got.ClientID != "from-store" {
		t.Errorf("Read(sealed without Lookup) = %+v, %v, want Lookup's request", got, err)
	}
	ck, tag = set(t, withLookup, now)
	if _, _, err := plain.Read(requestWith(ck), now, tag); !errors.Is(err, interactioncookie.ErrNoInteraction) {
		t.Errorf("Read(handle only, no Lookup) = %v, want ErrNoInteraction", err)
	}
}

// TestRoundTripKeepsSensitiveExtensionValues checks the cookie carries a
// Sensitive extension value through its storage encoding intact, and
// encrypted: rendering an interaction prints no value, but storing one
// must keep them all.
func TestRoundTripKeepsSensitiveExtensionValues(t *testing.T) {
	const otp = "SENSITIVE-OTP-0420"
	def := extension.Definition[string]{
		Sensitivity: extension.Sensitive, Name: "x_otp", Cardinality: extension.Single,
		AllowedSources: extension.SourcePlainParameter, MaxBytes: 64,
	}
	h, in := interaction(t)
	if err := extension.Set(&in.Extensions, def, otp); err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	c := newCookie(t, [][]byte{newKey(t)}, interactioncookie.Options{})
	w := httptest.NewRecorder()
	tag, err := c.Set(w, required(h, in, now), now)
	if err != nil {
		t.Fatalf("Set: %v", err)
	}
	ck := w.Result().Cookies()[0]
	if showsInClear(ck.Value, otp) {
		t.Error("the cookie value shows the Sensitive value")
	}
	_, got, err := c.Read(requestWith(ck), now.Add(time.Minute), tag)
	if v, ok := extension.Get(got.Extensions, def); err != nil || !ok || v != otp {
		t.Errorf("Read restored %q, %v, %v; want the value set", v, ok, err)
	}
}
