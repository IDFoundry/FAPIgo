package server_test

import (
	"context"
	"strings"
	"testing"
	"time"
)

// TestTokenRequestDPoPChallengesAMalformedNonceWithoutALookup: a
// presented nonce that can't be one the verifier issued (RFC 9449 §8.1
// makes a nonce 1*NQCHAR; the client keeps none longer than 1024 bytes)
// is challenged as an unknown nonce is, without reaching
// NonceStore.Lookup, so a caller can't hand the store an arbitrary key
// of up to the proof's own size limit. A well-formed nonce of 1024
// bytes, the longest a client presents, is still looked up.
func TestTokenRequestDPoPChallengesAMalformedNonceWithoutALookup(t *testing.T) {
	now := time.Now()
	v, replay, nonces := newNonceRequiringTokenRequestDPoPVerifier(t, now)
	presented := map[string]string{
		"1025 bytes":        strings.Repeat("n", 1025),
		"11 KiB":            strings.Repeat("n", 11<<10),
		"control bytes":     "\x00\x01\x1f\x7f",
		"non-ASCII":         "nonce-é",
		"quotes and spaces": `a "quoted" nonce\ with spaces`,
	}
	for name, nonce := range presented {
		_, err := v.Verify(context.Background(), clientlessTokenRequest(t, dpopProofAt(t, generateKey(t), testTokenEndpoint, nonce, now)))
		if challenged := wantNonceChallenge(t, name+": Verify", err); challenged == nonce {
			t.Errorf("%s: the challenge carries the presented nonce back", name)
		}
	}
	for _, looked := range nonces.lookedUp() {
		for name, nonce := range presented {
			if looked == nonce {
				t.Errorf("NonceStore.Lookup was asked for the %s nonce (%d bytes)", name, len(nonce))
			}
		}
	}
	if got := replay.uses.Load(); got != 0 {
		t.Errorf("replay writes for proofs challenged for their nonce = %d, want 0", got)
	}

	longest := strings.Repeat("~", 1024)
	_, err := v.Verify(context.Background(), clientlessTokenRequest(t, dpopProofAt(t, generateKey(t), testTokenEndpoint, longest, now)))
	wantNonceChallenge(t, "Verify(unknown 1024-byte nonce)", err)
	if lookups := nonces.lookedUp(); len(lookups) == 0 || lookups[len(lookups)-1] != longest {
		t.Error("NonceStore.Lookup wasn't asked for a well-formed 1024-byte nonce")
	}
}
