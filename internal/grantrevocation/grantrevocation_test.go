package grantrevocation

import (
	"crypto/sha256"
	"testing"
)

// TestBackchannelGrantIDIsDomainSeparated: a CIBA grant's ID and a code
// grant's ID share CodeKey's namespace, so one derived from the same
// hash must never equal the other, and each is stable for its input.
func TestBackchannelGrantIDIsDomainSeparated(t *testing.T) {
	hash := sha256.Sum256([]byte("same input"))
	if BackchannelGrantID(hash) == CodeGrantID(hash) {
		t.Fatal("BackchannelGrantID equals CodeGrantID for the same hash")
	}
	again := sha256.Sum256([]byte("same input"))
	if BackchannelGrantID(hash) != BackchannelGrantID(again) {
		t.Fatal("BackchannelGrantID isn't deterministic")
	}
	if BackchannelGrantID(hash) == BackchannelGrantID(sha256.Sum256([]byte("other input"))) {
		t.Fatal("BackchannelGrantID ignores its input")
	}
}

// TestKeysAreNamespacedByIssuer: the key written for a grant ID names
// its issuer, so two issuers' grants of one ID get different keys.
func TestKeysAreNamespacedByIssuer(t *testing.T) {
	const a, b = "https://a.example.com", "https://b.example.com"
	for name, tc := range map[string]struct {
		key  func(issuer, id string) string
		want string
	}{
		"grant":      {Key, "grant:g1@" + a},
		"code grant": {CodeKey, "code-grant:g1@" + a},
	} {
		t.Run(name, func(t *testing.T) {
			if got := tc.key(a, "g1"); got != tc.want {
				t.Errorf("key = %q, want %q", got, tc.want)
			}
			if tc.key(a, "g1") == tc.key(b, "g1") {
				t.Error("two issuers' grants of one ID share a key")
			}
		})
	}
}

func TestAccessTokenKeysAreNamespacedByIssuer(t *testing.T) {
	const a, b = "https://a.example.com", "https://b.example.com"
	if got, want := AccessTokenKey(a, "jti-1"), "access-token:21:"+a+"jti-1"; got != want {
		t.Errorf("AccessTokenKey = %q, want %q", got, want)
	}
	if AccessTokenKey(a, "jti-1") == AccessTokenKey(b, "jti-1") {
		t.Error("two issuers' tokens of one key share a revocation key")
	}
	// The length prefix splits issuer and key one way only, whatever
	// either holds.
	if AccessTokenKey("https://a.example.com/x", "y") == AccessTokenKey("https://a.example.com/", "xy") {
		t.Error("two splits of the same text between issuer and key share a revocation key")
	}
	for _, other := range []string{Key(a, "jti-1"), CodeKey(a, "jti-1"), "jti-1"} {
		if AccessTokenKey(a, "jti-1") == other {
			t.Errorf("AccessTokenKey equals %q", other)
		}
	}
}
