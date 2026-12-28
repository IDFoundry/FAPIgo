package pairwisetest

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"strings"
	"testing"

	"go.idfoundry.dev/fapigo/pairwise"
)

// TestAlterBodyReachesAuthentication: the contract's altered body still
// decodes, for every base64url character at the altered position, so
// against NewReversible it fails authentication, not decoding.
func TestAlterBodyReachesAuthentication(t *testing.T) {
	r, err := pairwise.NewReversible(bytes.Repeat([]byte{1, 2}, 16), bytes.Repeat([]byte{3, 4}, 16))
	if err != nil {
		t.Fatal(err)
	}
	in, err := pairwise.NewInput("https://op.example", "rp.example", "user-1")
	if err != nil {
		t.Fatal(err)
	}
	body, err := r.DerivePairwiseSubject(context.Background(), in)
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []byte(base64URLAlphabet) {
		b := []byte(body)
		b[len(b)/2] = c
		checkAlteredBodyAuthenticates(t, r, in, body, string(b))
	}
	for _, c := range []byte("!~.") {
		if altered := alterBody(string([]byte{'a', c, 'a'})); altered[1] == c || altered[1] < 0x21 || altered[1] > 0x7e {
			t.Errorf("alterBody(%q) = %q, want another printable character", c, altered)
		}
	}
}

// checkAlteredBodyAuthenticates checks alterBody(start) changes start,
// still decodes, and (unless it rotated back to the genuine body) fails
// authentication.
func checkAlteredBodyAuthenticates(t *testing.T, r *pairwise.ReversibleDeriver, in pairwise.Input, genuine, start string) {
	t.Helper()
	altered := alterBody(start)
	if altered == start {
		t.Fatalf("alterBody left %q unchanged", start[len(start)/2])
	}
	if altered == genuine {
		return // this character rotates back to the genuine body
	}
	// What a reversible body is to its Deriver before it is
	// authenticated: canonical, unpadded base64url of that length.
	if _, err := base64.RawURLEncoding.Strict().DecodeString(altered); err != nil || len(altered) != pairwise.ReversibleBodyLength {
		t.Fatalf("alterBody turned %q into a body that doesn't decode", start[len(start)/2])
	}
	_, err := r.LookupInternalSubject(context.Background(), in.Issuer(), in.Sector(), altered)
	if !errors.Is(err, pairwise.ErrSubjectNotFound) || !strings.Contains(err.Error(), "authenticate") {
		t.Fatalf("altered %q: err = %v, want an authentication failure", start[len(start)/2], err)
	}
}
