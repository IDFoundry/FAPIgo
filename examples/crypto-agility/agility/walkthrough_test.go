package agility

import (
	"bytes"
	"context"
	"errors"
	"strings"
	"testing"

	fapi "go.idfoundry.dev/fapigo"
	"go.idfoundry.dev/fapigo/client"
)

// want is how a sign-in should end: signed in with an ID token and a
// client assertion under these algorithms, or refused with an error
// response from the server (serverCode) or by the relying party itself
// (rpCode).
type want struct {
	idToken, assertion fapi.SignatureAlgorithm
	serverCode         string
	rpCode             client.ErrorCode
}

func signedIn(idToken, assertion fapi.SignatureAlgorithm) want {
	return want{idToken: idToken, assertion: assertion}
}

func check(t *testing.T, where string, got Outcome, w want) {
	t.Helper()
	if w.serverCode == "" && w.rpCode == "" {
		if got.Err != nil || got.IDToken != w.idToken || got.Assertion != w.assertion {
			t.Errorf("%s: ID token %v, assertion %v, err %v; want signed in with an %v ID token and an %v assertion",
				where, got.IDToken, got.Assertion, got.Err, w.idToken, w.assertion)
		}
		return
	}
	var cerr *client.Error
	if !errors.As(got.Err, &cerr) {
		t.Errorf("%s: err %v, want a refusal", where, got.Err)
		return
	}
	resp, fromServer := cerr.ServerResponse()
	switch {
	case w.serverCode != "" && (!fromServer || resp.Code != w.serverCode):
		t.Errorf("%s: err %v, want the server to answer %s", where, got.Err, w.serverCode)
	case w.rpCode != "" && (fromServer || cerr.Code() != w.rpCode):
		t.Errorf("%s: err %v, want the relying party to refuse it with %s", where, got.Err, w.rpCode)
	}
}

// TestWalkThrough runs the eight steps and checks every sign-in, the
// variations' refusals, and the operator's notes.
func TestWalkThrough(t *testing.T) {
	steps, err := Run(context.Background())
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if len(steps) != 8 {
		t.Fatalf("Run returned %d steps, want 8", len(steps))
	}

	es, es384, ml := fapi.ES256, fapi.ES384, fapi.MLDSA65
	invalidClient := want{serverCode: "invalid_client"}
	serverError := want{serverCode: "server_error"}
	for _, tc := range []struct {
		step       int
		outcomes   map[string]want
		variations []want
		notes      []string // each a note must contain
	}{
		{1, map[string]want{standardRP: signedIn(es, es), migratingRP: signedIn(es, es), enforcedRP: invalidClient}, nil,
			[]string{`client "standard"`, "sets no IDTokenSigningAlgorithm"}},
		{2, map[string]want{standardRP: signedIn(es, es), migratingRP: signedIn(es, es), enforcedRP: signedIn(es384, es384)}, nil,
			[]string{"as-es384", "[ES256 ES384]"}},
		{3, map[string]want{standardRP: signedIn(es, es), migratingRP: signedIn(es, es), enforcedRP: signedIn(es384, es384)}, nil, nil},
		{4, map[string]want{standardRP: signedIn(es, es), migratingRP: signedIn(es384, es384), enforcedRP: signedIn(es384, es384)},
			// The P-384 key withdrawn: no fallback for the migrating
			// relying party, and no effect on the standard one.
			[]want{serverError, signedIn(es, es)}, nil},
		{5, map[string]want{standardRP: signedIn(es, es), migratingRP: signedIn(es384, es384), enforcedRP: signedIn(es384, es384)},
			// The record rolled back alone, then an ES256 assertion.
			[]want{{rpCode: client.ErrorInvalidResponse}, invalidClient}, nil},
		{6, map[string]want{standardRP: serverError, migratingRP: signedIn(es384, es384), enforcedRP: signedIn(es384, es384)}, nil,
			[]string{`client "standard"`, "isn't in Config.Algorithms.IDToken [ES384]"}},
		{7, map[string]want{standardRP: signedIn(es, es), migratingRP: signedIn(es384, es384), enforcedRP: signedIn(es384, ml)}, nil,
			[]string{"ES256 is back"}},
		{8, map[string]want{standardRP: signedIn(es, es), migratingRP: signedIn(es384, es384), enforcedRP: signedIn(ml, ml)}, nil,
			[]string{"as-mldsa65", "[ES256 ES384 ML-DSA-65]"}},
	} {
		s := steps[tc.step-1]
		if len(s.Outcomes) != len(tc.outcomes) {
			t.Errorf("step %d: %d sign-ins, want %d", tc.step, len(s.Outcomes), len(tc.outcomes))
		}
		for _, o := range s.Outcomes {
			check(t, s.Name+": "+o.RP, o, tc.outcomes[o.RP])
		}
		if len(s.Variations) != len(tc.variations) {
			t.Errorf("step %d: %d variations, want %d", tc.step, len(s.Variations), len(tc.variations))
		}
		for i, v := range s.Variations {
			if i < len(tc.variations) {
				check(t, s.Name+": "+v.What+": "+v.Outcome.RP, v.Outcome, tc.variations[i])
			}
		}
		notes := strings.Join(s.Notes, "\n")
		for _, n := range tc.notes {
			if !strings.Contains(notes, n) {
				t.Errorf("step %d: notes %q, want one mentioning %q", tc.step, notes, n)
			}
		}
	}

	var out bytes.Buffer
	if err := Print(&out, steps); err != nil {
		t.Fatalf("Print: %v", err)
	}
	for _, name := range []string{"Step 1: Pin", "Step 6: Retire", "Step 8: Post-quantum ID tokens", "signed in: ID token ES384 (kid as-es384)", "ID token ML-DSA-65 (kid as-mldsa65), client assertion ML-DSA-65", "refused: the server answered server_error"} {
		if !strings.Contains(out.String(), name) {
			t.Errorf("printed walk-through lacks %q", name)
		}
	}
}
