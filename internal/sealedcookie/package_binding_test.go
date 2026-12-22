package sealedcookie

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

// TestJarsOfAnotherPackageDontOpen: a value one package's Jar seals
// doesn't open in another package's Jar, even under the same key and
// cookie name.
func TestJarsOfAnotherPackageDontOpen(t *testing.T) {
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	sealer, err := New("interactioncookie", "New", [][]byte{key}, "__Host-shared", "")
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	opener, err := New("sessioncookie", "New", [][]byte{key}, "__Host-shared", "")
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	w := httptest.NewRecorder()
	if err := sealer.Set(w, map[string]string{"handle": "h"}, now.Add(time.Minute), now); err != nil {
		t.Fatalf("Set: %v", err)
	}
	r := httptest.NewRequest("GET", "/", nil)
	r.AddCookie(w.Result().Cookies()[0])
	var got map[string]string
	if !sealer.Open(r, now, &got) {
		t.Fatalf("the sealing Jar doesn't open its own value")
	}
	got = nil
	if opener.Open(r, now, &got) {
		t.Errorf("another package's Jar opened the value: %v", got)
	}
}

// TestBindingsDontRunTogether: the package and cookie name are bound
// each length-prefixed, so package "ab" with cookie "c" doesn't open a
// value package "a" sealed for cookie "bc", under the same key.
func TestBindingsDontRunTogether(t *testing.T) {
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	sealer, err := New("a", "New", [][]byte{key}, "bc", "")
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	opener, err := New("ab", "New", [][]byte{key}, "c", "")
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	w := httptest.NewRecorder()
	if err := sealer.Set(w, "v", now.Add(time.Minute), now); err != nil {
		t.Fatalf("Set: %v", err)
	}
	r := httptest.NewRequest("GET", "/", nil)
	r.AddCookie(&http.Cookie{Name: "c", Value: w.Result().Cookies()[0].Value})
	var got string
	if opener.Open(r, now, &got) {
		t.Errorf("package %q's Jar for cookie %q opened a value package %q sealed for %q: %q", "ab", "c", "a", "bc", got)
	}
}

// TestFormatOneDoesntOpen: a value sealed in format 1 (FAPIgo v0.96.0
// and earlier), whose additional data was only the cookie's name and
// the version, doesn't open, even under the same key and name.
func TestFormatOneDoesntOpen(t *testing.T) {
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	jar, err := New("sessioncookie", "New", [][]byte{key}, "__Host-fapi-session", "")
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	plaintext, err := json.Marshal(envelope{ExpiresAt: now.Add(time.Minute).Unix(), Value: json.RawMessage(`"v"`)})
	if err != nil {
		t.Fatal(err)
	}
	k := jar.keys[0]
	box := append([]byte{1}, k.id[:]...)
	box = k.aead.Seal(box, nil, plaintext, append([]byte("__Host-fapi-session"), 1))
	r := httptest.NewRequest("GET", "/", nil)
	r.AddCookie(&http.Cookie{Name: "__Host-fapi-session", Value: base64.RawURLEncoding.EncodeToString(box)})
	var got string
	if jar.Open(r, now, &got) {
		t.Errorf("a format 1 value opened: %q", got)
	}
}
