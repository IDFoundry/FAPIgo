// Package agility walks one authorization server and three relying
// parties through moving ID tokens and client assertions from ES256 to
// ES384: the six-step migration in FAPIgo's crypto-agility guide
// (docs/guides/crypto-agility.md). The standard relying party stays on
// ES256, the migrating one moves, and the enforced one is held to ES384,
// for the request objects it signs too. Three more steps then move the
// enforced one to post-quantum signatures, as the guide's post-quantum
// section describes: to ML-DSA-65, its client assertions and request
// objects first, then its ID tokens, and then to ML-DSA-87, which CNSA
// 2.0 requires. At each step the walk-through changes the server's
// configuration, its client records and the relying parties' own
// configuration, then signs each relying party in for real, over HTTP,
// and reports what each one got. It also shows the refusals that keep a
// migration safe: a client naming no algorithm, a key gone missing, an
// ID token, client assertion or request object outside what was agreed,
// a key of the other ML-DSA parameter set, and an algorithm retired too
// early.
package agility

import (
	"context"
	"errors"
	"fmt"
	"io"
	"strings"

	fapi "go.idfoundry.dev/fapigo"
	"go.idfoundry.dev/fapigo/client"
	"go.idfoundry.dev/fapigo/keys"
	"go.idfoundry.dev/fapigo/server"
)

// The three relying parties.
const (
	standardRP  = "standard"
	migratingRP = "migrating"
	enforcedRP  = "enforced"
)

// Outcome is one sign-in: the relying party, its setup, and what the
// server signed its ID token with (algorithm and key), what it
// authenticated with and what its request object was signed with (zero
// for none), or Err, the refusal.
type Outcome struct {
	RP    string
	Setup setup

	IDToken       fapi.SignatureAlgorithm
	IDTokenKeyID  string
	Assertion     fapi.SignatureAlgorithm
	RequestObject fapi.SignatureAlgorithm
	Err           error
}

// Step is one step of the migration: what changed, the server's ID token
// algorithms and the algorithms it accepts for client assertions and
// request objects (ClientSigning, one set for both), notes on what the
// operator checks, and the sign-ins. Variations are sign-ins under
// deliberate deviations from the step, each described by what was
// changed for it.
type Step struct {
	Number        int
	Name, Summary string
	IDToken       []fapi.SignatureAlgorithm
	ClientSigning []fapi.SignatureAlgorithm
	Notes         []string
	Outcomes      []Outcome
	Variations    []Variation
}

// Variation is a sign-in under a deliberate deviation from its step,
// described by What, and how it ended.
type Variation struct {
	What    string
	Outcome Outcome
}

// walk is the state the walk-through carries from step to step.
type walk struct {
	as     *authServer
	rps    []*rp
	setups map[string]setup
}

var (
	onlyES256   = []fapi.SignatureAlgorithm{fapi.ES256}
	both        = []fapi.SignatureAlgorithm{fapi.ES256, fapi.ES384}
	onlyES384   = []fapi.SignatureAlgorithm{fapi.ES384}
	withMLDSA65 = []fapi.SignatureAlgorithm{fapi.ES256, fapi.ES384, fapi.MLDSA65}
	onlyMLDSA65 = []fapi.SignatureAlgorithm{fapi.MLDSA65}
	withMLDSA87 = []fapi.SignatureAlgorithm{fapi.ES256, fapi.ES384, fapi.MLDSA65, fapi.MLDSA87}
	onlyMLDSA87 = []fapi.SignatureAlgorithm{fapi.MLDSA87}
)

// Run performs the walk-through and returns its steps.
func Run(ctx context.Context) ([]Step, error) {
	var rps []*rp
	material := map[fapi.ClientID]keys.ClientKeyMaterial{}
	for _, name := range []string{standardRP, migratingRP, enforcedRP} {
		p, err := newRP(name)
		if err != nil {
			return nil, err
		}
		rps = append(rps, p)
		material[p.id] = keys.ClientKeyMaterial{VerificationKeys: p.verificationKeys}
	}
	clientKeys, err := keys.NewStaticClientKeys(material)
	if err != nil {
		return nil, err
	}
	as, err := newAuthServer(clientKeys)
	if err != nil {
		return nil, err
	}
	defer as.Close()

	w := &walk{as: as, rps: rps, setups: map[string]setup{
		standardRP: onES256(), migratingRP: onES256(), enforcedRP: onES384(),
	}}
	var steps []Step
	for _, step := range []func(context.Context) (Step, error){w.pin, w.prepare, w.transition, w.enforce, w.narrow, w.retire, w.postQuantumAssertions, w.postQuantumIDTokens, w.moveToMLDSA87} {
		s, err := step(ctx)
		if err != nil {
			return steps, fmt.Errorf("step %d: %w", len(steps)+1, err)
		}
		steps = append(steps, s)
	}
	return steps, nil
}

// apply writes every relying party's record for its current setup, then
// builds and serves the server with idToken and clientAssertion, holding
// a key for each ID token algorithm.
func (w *walk) apply(idToken, clientAssertion []fapi.SignatureAlgorithm) error {
	for _, p := range w.rps {
		record, err := p.record(w.setups[p.name])
		if err != nil {
			return err
		}
		w.as.records.set(record)
	}
	if err := w.as.keys.hold(idToken...); err != nil {
		return err
	}
	return w.as.serve(w.as.config(idToken, clientAssertion))
}

// signInAll signs each relying party in under its current setup.
func (w *walk) signInAll(ctx context.Context) ([]Outcome, error) {
	var out []Outcome
	for _, p := range w.rps {
		o, err := p.signIn(ctx, w.as, w.setups[p.name])
		if err != nil {
			return nil, err
		}
		out = append(out, o)
	}
	return out, nil
}

// vary signs name in under s, a deviation from its step described by
// what, and adds the outcome to step's variations.
func (w *walk) vary(ctx context.Context, step *Step, what, name string, s setup) error {
	o, err := w.rp(name).signIn(ctx, w.as, s)
	if err != nil {
		return err
	}
	step.Variations = append(step.Variations, Variation{What: what, Outcome: o})
	return nil
}

// rp is the relying party called name.
func (w *walk) rp(name string) *rp {
	for _, p := range w.rps {
		if p.name == name {
			return p
		}
	}
	panic("no relying party " + name)
}

// pin is step 1: every client names its ID token algorithm before the
// server offers a second one. The standard relying party's record named
// none, which a single-algorithm server reads as its one algorithm; the
// operator's check against the next step's configuration finds it. The
// enforced relying party is refused: the server offers no ES384 yet.
func (w *walk) pin(ctx context.Context) (Step, error) {
	step := Step{Number: 1, Name: "Pin", IDToken: onlyES256, ClientSigning: onlyES256,
		Summary: "Every client gets an explicit algorithm before the server offers a second one. Nothing visible changes."}

	// The check: CheckClientRegistration under the Prepare step's
	// configuration, against the standard relying party's record as it
	// was, naming no ID token algorithm.
	unpinned := w.setups[standardRP]
	unpinned.RecordIDToken = 0
	record, err := w.rp(standardRP).record(unpinned)
	if err != nil {
		return step, err
	}
	if err := w.as.keys.hold(both...); err != nil {
		return step, err
	}
	next, err := w.as.build(w.as.config(both, both))
	if err != nil {
		return step, err
	}
	if err := next.CheckClientRegistration(context.Background(), record); err != nil {
		step.Notes = append(step.Notes, "Before pinning, CheckClientRegistration under the Prepare step's configuration reports: "+err.Error())
	}

	if err := w.apply(onlyES256, onlyES256); err != nil {
		return step, err
	}
	step.Outcomes, err = w.signInAll(ctx)
	return step, err
}

// prepare is step 2: the server adds a P-384 key and offers ES384, with
// ExtensionAlgorithms on, but no client is moved yet.
func (w *walk) prepare(ctx context.Context) (Step, error) {
	step := Step{Number: 2, Name: "Prepare", IDToken: both, ClientSigning: both,
		Summary: "A P-384 key is added. The JWKS and discovery now list ES384, but no client that names ES256 uses it."}
	if err := w.apply(both, both); err != nil {
		return step, err
	}
	notes, err := w.published(ctx)
	if err != nil {
		return step, err
	}
	step.Notes = append(step.Notes, notes...)
	step.Outcomes, err = w.signInAll(ctx)
	return step, err
}

// published describes what the server publishes: its JWKS's keys, and
// the ID token algorithms discovery lists.
func (w *walk) published(ctx context.Context) ([]string, error) {
	srv := w.as.current()
	set, err := srv.PublicJWKS(ctx)
	if err != nil {
		return nil, err
	}
	var kids []string
	for _, k := range set.Keys {
		kids = append(kids, k.KeyID())
	}
	return []string{
		fmt.Sprintf("The JWKS publishes %s.", strings.Join(kids, ", ")),
		fmt.Sprintf("Discovery lists id_token_signing_alg_values_supported %v.", srv.Metadata(ctx).IDTokenSigningAlgValuesSupported),
	}, nil
}

// transition is step 3: the migrating relying party accepts either
// algorithm, and its record allows either for its client assertions,
// while both stay ES256.
func (w *walk) transition(ctx context.Context) (Step, error) {
	step := Step{Number: 3, Name: "Transition", IDToken: both, ClientSigning: both,
		Summary: "The migrating relying party accepts either algorithm. Audit events still show ES256."}
	s := w.setups[migratingRP]
	s.Accepts = both
	s.RecordAssertions = both
	w.setups[migratingRP] = s
	if err := w.apply(both, both); err != nil {
		return step, err
	}
	var err error
	step.Outcomes, err = w.signInAll(ctx)
	return step, err
}

// enforce is step 4: the server signs the migrating relying party's ID
// tokens with ES384, and it signs its client assertions with ES384.
// With the P-384 key withdrawn, issuance fails rather than falling back
// to ES256, while the standard relying party carries on.
func (w *walk) enforce(ctx context.Context) (Step, error) {
	step := Step{Number: 4, Name: "Enforce", IDToken: both, ClientSigning: both,
		Summary: "The server signs the migrating relying party's ID tokens with ES384. A missing P-384 key now fails issuance rather than falling back."}
	s := w.setups[migratingRP]
	s.RecordIDToken, s.Expects, s.SignsWith = fapi.ES384, fapi.ES384, fapi.ES384
	w.setups[migratingRP] = s
	if err := w.apply(both, both); err != nil {
		return step, err
	}
	var err error
	if step.Outcomes, err = w.signInAll(ctx); err != nil {
		return step, err
	}

	w.as.keys.withdraw(true)
	defer w.as.keys.withdraw(false)
	for _, name := range []string{migratingRP, standardRP} {
		if err := w.vary(ctx, &step, "with the P-384 key withdrawn", name, w.setups[name]); err != nil {
			return step, err
		}
	}
	return step, nil
}

// narrow is step 5: the migrating relying party accepts ES384 only, and
// its record allows ES384 only for client assertions. An ES256 ID token
// is then refused, even one the server signed: rolling back the record
// alone, without the relying party, shows it. So is an ES256 client
// assertion.
func (w *walk) narrow(ctx context.Context) (Step, error) {
	step := Step{Number: 5, Name: "Narrow", IDToken: both, ClientSigning: both,
		Summary: "The migrating relying party refuses an ES256 ID token, even one validly signed by the server."}
	s := w.setups[migratingRP]
	s.Accepts = onlyES384
	s.RecordAssertions = onlyES384
	w.setups[migratingRP] = s
	if err := w.apply(both, both); err != nil {
		return step, err
	}
	var err error
	if step.Outcomes, err = w.signInAll(ctx); err != nil {
		return step, err
	}

	// The server's record goes back to ES256 ID tokens; the relying
	// party's own setup, accepting ES384 only, doesn't.
	rolledBack := s
	rolledBack.RecordIDToken = fapi.ES256
	record, err := w.rp(migratingRP).record(rolledBack)
	if err != nil {
		return step, err
	}
	w.as.records.set(record)
	if err := w.vary(ctx, &step, "with the server's record rolled back to ES256 ID tokens, but not the relying party", migratingRP, rolledBack); err != nil {
		return step, err
	}

	// The record as the step left it, and the relying party signing
	// its client assertion with ES256 again.
	if err := w.apply(both, both); err != nil {
		return step, err
	}
	es256Assertion := s
	es256Assertion.SignsWith = fapi.ES256
	if err := w.vary(ctx, &step, "with the relying party signing its client assertion with ES256 again", migratingRP, es256Assertion); err != nil {
		return step, err
	}
	return step, nil
}

// retire is step 6: the server drops ES256 from its ID token algorithms
// once no client names it. The standard relying party still does, so
// CheckClientRegistration reports it, and retiring anyway leaves it
// unable to sign in while the others carry on.
func (w *walk) retire(ctx context.Context) (Step, error) {
	step := Step{Number: 6, Name: "Retire", IDToken: onlyES384, ClientSigning: both,
		Summary: "ES256 leaves the server's ID token algorithms only once no client names it. One still does, so retiring now strands it: move it first."}
	if err := w.as.keys.hold(onlyES384...); err != nil {
		return step, err
	}
	next, err := w.as.build(w.as.config(onlyES384, both))
	if err != nil {
		return step, err
	}
	for _, p := range w.rps {
		if err := next.CheckClientRegistration(context.Background(), w.as.records.get(p.id)); err != nil {
			step.Notes = append(step.Notes, "CheckClientRegistration under the Retire configuration reports: "+err.Error())
		}
	}
	if err := w.apply(onlyES384, both); err != nil {
		return step, err
	}
	step.Outcomes, err = w.signInAll(ctx)
	return step, err
}

// postQuantumAssertions is step 7: the enforced relying party signs its
// client assertions and request objects with ML-DSA-65, which the server
// accepts, behind ExtensionAlgorithms, for both. Its ID tokens stay
// ES384. ES256 goes back into the server's ID token algorithms first:
// the standard relying party still names it (step 6). A request object
// signed with ES384 is then refused, though the server still accepts
// ES384 from other clients: the record names one algorithm.
func (w *walk) postQuantumAssertions(ctx context.Context) (Step, error) {
	step := Step{Number: 7, Name: "Post-quantum assertions", IDToken: both, ClientSigning: withMLDSA65,
		Summary: "The enforced relying party signs its client assertions and request objects with ML-DSA-65. Its ID tokens stay ES384.",
		Notes:   []string{"ES256 is back in the server's ID token algorithms: the standard relying party still names it, so ES256 stays until that client moves (step 6)."}}
	s := w.setups[enforcedRP]
	s.RecordAssertions, s.SignsWith = onlyMLDSA65, fapi.MLDSA65
	s.RecordRequestObject, s.SignsRequestsWith = fapi.MLDSA65, fapi.MLDSA65
	w.setups[enforcedRP] = s
	if err := w.apply(both, withMLDSA65); err != nil {
		return step, err
	}
	var err error
	if step.Outcomes, err = w.signInAll(ctx); err != nil {
		return step, err
	}

	es384Request := s
	es384Request.SignsRequestsWith = fapi.ES384
	if err := w.vary(ctx, &step, "with the relying party signing its request object with ES384 again", enforcedRP, es384Request); err != nil {
		return step, err
	}
	return step, nil
}

// postQuantumIDTokens is step 8: the server adds an ML-DSA-65 key, which
// its JWKS publishes as an AKP key beside the EC ones, and signs the
// enforced relying party's ID tokens with it. The other relying parties
// keep their algorithms. The relying parties here are FAPIgo clients
// reading the server's keys directly; one that fetches the JWKS must
// accept a set holding a key type it doesn't use (the guide's
// "Post-quantum signatures" section).
func (w *walk) postQuantumIDTokens(ctx context.Context) (Step, error) {
	step := Step{Number: 8, Name: "Post-quantum ID tokens", IDToken: withMLDSA65, ClientSigning: withMLDSA65,
		Summary: "An ML-DSA-65 key is added, and the server signs the enforced relying party's ID tokens with it. The other relying parties are unaffected."}
	s := w.setups[enforcedRP]
	s.RecordIDToken, s.Expects, s.Accepts = fapi.MLDSA65, fapi.MLDSA65, onlyMLDSA65
	w.setups[enforcedRP] = s
	if err := w.apply(withMLDSA65, withMLDSA65); err != nil {
		return step, err
	}
	notes, err := w.published(ctx)
	if err != nil {
		return step, err
	}
	step.Notes = append(step.Notes, notes...)
	step.Outcomes, err = w.signInAll(ctx)
	return step, err
}

// moveToMLDSA87 is step 9: the enforced relying party moves on to
// ML-DSA-87, FIPS 204's largest parameter set, which CNSA 2.0 requires.
// Its client assertions, request objects and ID tokens move together,
// since the walk-through changes both sides at once; a deployment moving
// many clients stages it as steps 3 to 5 do. The server adds an ML-DSA-87
// key, and keeps ML-DSA-65 in its sets until no client names it (step
// 6). A key of one parameter set is refused for the other: the server
// can't sign ML-DSA-87 ID tokens with its ML-DSA-65 key, and an ML-DSA-65
// client assertion is refused once the record names ML-DSA-87 alone.
func (w *walk) moveToMLDSA87(ctx context.Context) (Step, error) {
	step := Step{Number: 9, Name: "ML-DSA-87", IDToken: withMLDSA87, ClientSigning: withMLDSA87,
		Summary: "For CNSA 2.0, the enforced relying party moves to ML-DSA-87 for its client assertions, request objects and ID tokens. ML-DSA-65 stays in the server's sets until no client names it."}

	_, err := keys.NewKeyManagerFromSigners([]keys.SignerSpec{
		{Purpose: keys.IDTokenSigning, Algorithm: fapi.MLDSA87, Signer: keys.HoldSigner(w.as.keys.mldsa65), KeyID: kidMLDSA87},
	})
	if err == nil {
		return step, errors.New("a SignerSpec pairing ML-DSA-87 with an ML-DSA-65 key was accepted")
	}
	step.Notes = append(step.Notes, "A SignerSpec pairing ML-DSA-87 with the ML-DSA-65 key is refused: "+err.Error())

	s := w.setups[enforcedRP]
	s.RecordIDToken, s.RecordAssertions, s.RecordRequestObject = fapi.MLDSA87, onlyMLDSA87, fapi.MLDSA87
	s.Expects, s.Accepts, s.SignsWith, s.SignsRequestsWith = fapi.MLDSA87, onlyMLDSA87, fapi.MLDSA87, fapi.MLDSA87
	w.setups[enforcedRP] = s
	if err := w.apply(withMLDSA87, withMLDSA87); err != nil {
		return step, err
	}
	notes, err := w.published(ctx)
	if err != nil {
		return step, err
	}
	step.Notes = append(step.Notes, notes...)
	if step.Outcomes, err = w.signInAll(ctx); err != nil {
		return step, err
	}

	mldsa65Assertion := s
	mldsa65Assertion.SignsWith = fapi.MLDSA65
	if err := w.vary(ctx, &step, "with the relying party signing its client assertion with ML-DSA-65 again", enforcedRP, mldsa65Assertion); err != nil {
		return step, err
	}
	return step, nil
}

// Print writes steps as the walk-through's report, returning the first
// error writing to out.
func Print(out io.Writer, steps []Step) error {
	p := &printer{w: out}
	for _, s := range steps {
		p.printf("Step %d: %s\n  %s\n", s.Number, s.Name, s.Summary)
		p.printf("  Server: ID tokens %v, client assertions and request objects %v\n", s.IDToken, s.ClientSigning)
		for _, n := range s.Notes {
			p.printf("  - %s\n", n)
		}
		for _, o := range s.Outcomes {
			p.printf("  %s\n", describe(o))
		}
		for i, v := range s.Variations {
			if i == 0 || s.Variations[i-1].What != v.What {
				p.printf("  %s:\n", capitalize(v.What))
			}
			p.printf("    %s\n", describe(v.Outcome))
		}
		p.printf("\n")
	}
	return p.err
}

// printer writes to w until a write fails, keeping that error.
type printer struct {
	w   io.Writer
	err error
}

func (p *printer) printf(format string, args ...any) {
	if p.err == nil {
		_, p.err = fmt.Fprintf(p.w, format, args...)
	}
}

// describe is one line about o: the relying party's setup, then what it
// got.
func describe(o Outcome) string {
	s := o.Setup
	recordID := "none"
	if s.RecordIDToken != 0 {
		recordID = s.RecordIDToken.String()
	}
	accepts := s.Accepts
	if len(accepts) == 0 {
		accepts = []fapi.SignatureAlgorithm{s.Expects}
	}
	record := fmt.Sprintf("ID tokens %s, assertions %v", recordID, s.RecordAssertions)
	signs := s.SignsWith.String()
	if s.RecordRequestObject != 0 {
		record += ", request objects " + s.RecordRequestObject.String()
	}
	if s.SignsRequestsWith != 0 {
		signs += ", request objects " + s.SignsRequestsWith.String()
	}
	setupText := fmt.Sprintf("%-9s record: %s; accepts %v, signs %s", o.RP, record, accepts, signs)
	if o.Err != nil {
		return setupText + "\n      refused: " + refusal(o.Err)
	}
	got := fmt.Sprintf("signed in: ID token %v (kid %s), client assertion %v", o.IDToken, o.IDTokenKeyID, o.Assertion)
	if o.RequestObject != 0 {
		got += ", request object " + o.RequestObject.String()
	}
	return setupText + "\n      " + got
}

// refusal describes err: an error response from the server, or the
// relying party's own refusal.
func refusal(err error) string {
	var cerr *client.Error
	if errors.As(err, &cerr) {
		if resp, ok := cerr.ServerResponse(); ok {
			return fmt.Sprintf("the server answered %s: %s", resp.Code, resp.Description)
		}
		return fmt.Sprintf("the relying party refused it (%s): %v", cerr.Code(), err)
	}
	var serr *server.Error
	if errors.As(err, &serr) {
		return fmt.Sprintf("%s: %v", serr.Code(), err)
	}
	return err.Error()
}

func capitalize(s string) string {
	if s == "" {
		return s
	}
	return strings.ToUpper(s[:1]) + s[1:]
}
