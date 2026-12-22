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

// want is how a sign-in should end: signed in with an ID token, a client
// assertion and a request object (zero for none) under these algorithms,
// or refused with an error response from the server (serverCode) or by
// the relying party itself (rpCode).
type want struct {
	idToken, assertion, requestObject fapi.SignatureAlgorithm
	serverCode                        string
	rpCode                            client.ErrorCode
}

func signedIn(idToken, assertion fapi.SignatureAlgorithm) want {
	return want{idToken: idToken, assertion: assertion}
}

// signedInWithRequestObject is signedIn for a relying party that also
// pushed a request object signed with requestObject.
func signedInWithRequestObject(idToken, assertion, requestObject fapi.SignatureAlgorithm) want {
	return want{idToken: idToken, assertion: assertion, requestObject: requestObject}
}

func check(t *testing.T, where string, got Outcome, w want) {
	t.Helper()
	if w.serverCode == "" && w.rpCode == "" {
		if got.Err != nil || got.IDToken != w.idToken || got.Assertion != w.assertion || got.RequestObject != w.requestObject {
			t.Errorf("%s: ID token %v, assertion %v, request object %v, err %v; want signed in with an %v ID token, an %v assertion and request object %v",
				where, got.IDToken, got.Assertion, got.RequestObject, got.Err, w.idToken, w.assertion, w.requestObject)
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

// stepWant is what one step of the walk-through should report: how each
// relying party's sign-in and each variation ends, and what its notes
// say.
type stepWant struct {
	step       int
	outcomes   map[string]want
	variations []want
	notes      []string // each a note must contain
}

func checkStep(t *testing.T, s Step, w stepWant) {
	t.Helper()
	if len(s.Outcomes) != len(w.outcomes) {
		t.Errorf("step %d: %d sign-ins, want %d", w.step, len(s.Outcomes), len(w.outcomes))
	}
	for _, o := range s.Outcomes {
		check(t, s.Name+": "+o.RP, o, w.outcomes[o.RP])
	}
	if len(s.Variations) != len(w.variations) {
		t.Errorf("step %d: %d variations, want %d", w.step, len(s.Variations), len(w.variations))
	}
	for i, v := range s.Variations {
		if i < len(w.variations) {
			check(t, s.Name+": "+v.What+": "+v.Outcome.RP, v.Outcome, w.variations[i])
		}
	}
	notes := strings.Join(s.Notes, "\n")
	for _, n := range w.notes {
		if !strings.Contains(notes, n) {
			t.Errorf("step %d: notes %q, want one mentioning %q", w.step, notes, n)
		}
	}
}

// TestWalkThrough runs the nine steps and checks every sign-in, the
// variations' refusals, and the operator's notes.
func TestWalkThrough(t *testing.T) {
	steps, err := Run(context.Background())
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if len(steps) != 9 {
		t.Fatalf("Run returned %d steps, want 9", len(steps))
	}

	es, es384, ml, ml87 := fapi.ES256, fapi.ES384, fapi.MLDSA65, fapi.MLDSA87
	// The enforced relying party signs request objects too.
	onES384 := signedInWithRequestObject(es384, es384, es384)
	invalidClient := want{serverCode: "invalid_client"}
	invalidRequestObject := want{serverCode: "invalid_request_object"}
	serverError := want{serverCode: "server_error"}
	for _, tc := range []stepWant{
		{1, map[string]want{standardRP: signedIn(es, es), migratingRP: signedIn(es, es), enforcedRP: invalidClient}, nil,
			[]string{`client "standard"`, "sets no IDTokenSigningAlgorithm"}},
		{2, map[string]want{standardRP: signedIn(es, es), migratingRP: signedIn(es, es), enforcedRP: onES384}, nil,
			[]string{"as-es384", "[ES256 ES384]"}},
		{3, map[string]want{standardRP: signedIn(es, es), migratingRP: signedIn(es, es), enforcedRP: onES384}, nil, nil},
		{4, map[string]want{standardRP: signedIn(es, es), migratingRP: signedIn(es384, es384), enforcedRP: onES384},
			// The P-384 key withdrawn: no fallback for the migrating
			// relying party, and no effect on the standard one.
			[]want{serverError, signedIn(es, es)}, nil},
		{5, map[string]want{standardRP: signedIn(es, es), migratingRP: signedIn(es384, es384), enforcedRP: onES384},
			// The record rolled back alone, then an ES256 assertion.
			[]want{{rpCode: client.ErrorInvalidResponse}, invalidClient}, nil},
		{6, map[string]want{standardRP: serverError, migratingRP: signedIn(es384, es384), enforcedRP: onES384}, nil,
			[]string{`client "standard"`, "isn't in Config.Algorithms.IDToken [ES384]"}},
		{7, map[string]want{standardRP: signedIn(es, es), migratingRP: signedIn(es384, es384), enforcedRP: signedInWithRequestObject(es384, ml, ml)},
			// An ES384 request object, which the record no longer names.
			[]want{invalidRequestObject},
			[]string{"ES256 is back"}},
		{8, map[string]want{standardRP: signedIn(es, es), migratingRP: signedIn(es384, es384), enforcedRP: signedInWithRequestObject(ml, ml, ml)}, nil,
			[]string{"as-mldsa65", "[ES256 ES384 ML-DSA-65]"}},
		{9, map[string]want{standardRP: signedIn(es, es), migratingRP: signedIn(es384, es384), enforcedRP: signedInWithRequestObject(ml87, ml87, ml87)},
			// An ML-DSA-65 assertion, which the record no longer names.
			[]want{invalidClient},
			[]string{"ML-DSA-87 requires an ML-DSA-87 key, got ML-DSA-65", "as-mldsa65, as-mldsa87", "[ES256 ES384 ML-DSA-65 ML-DSA-87]"}},
	} {
		checkStep(t, steps[tc.step-1], tc)
	}

	var out bytes.Buffer
	if err := Print(&out, steps); err != nil {
		t.Fatalf("Print: %v", err)
	}
	for _, name := range []string{
		"Step 1: Pin", "Step 6: Retire", "Step 8: Post-quantum ID tokens", "Step 9: ML-DSA-87",
		"signed in: ID token ES384 (kid as-es384)",
		"ID token ML-DSA-65 (kid as-mldsa65), client assertion ML-DSA-65, request object ML-DSA-65",
		"ID token ML-DSA-87 (kid as-mldsa87), client assertion ML-DSA-87, request object ML-DSA-87",
		"refused: the server answered server_error",
		"refused: the server answered invalid_request_object",
	} {
		if !strings.Contains(out.String(), name) {
			t.Errorf("printed walk-through lacks %q", name)
		}
	}
}
