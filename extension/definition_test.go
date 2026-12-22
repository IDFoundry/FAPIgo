package extension_test

import (
	"encoding/json"
	"errors"
	"testing"

	"go.idfoundry.dev/fapigo/extension"
)

type accountHint struct {
	AccountID string `json:"account_id"`
}

var accountHintDef = extension.Definition[accountHint]{
	Sensitivity:    extension.NotSensitive,
	Name:           "x_account_hint",
	Cardinality:    extension.Single,
	AllowedSources: extension.SourcePlainParameter | extension.SourceRequestObject,
	MaxBytes:       256,
}

func TestSetGetRoundTrip(t *testing.T) {
	var values extension.Values
	if err := extension.Set(&values, accountHintDef, accountHint{AccountID: "acc-1"}); err != nil {
		t.Fatalf("Set: %v", err)
	}
	got, ok := extension.Get(values, accountHintDef)
	if !ok {
		t.Fatalf("Get: ok = false, want true")
	}
	if got.AccountID != "acc-1" {
		t.Errorf("AccountID = %q, want acc-1", got.AccountID)
	}
}

func TestGetMissingValueReturnsFalse(t *testing.T) {
	var values extension.Values
	_, ok := extension.Get(values, accountHintDef)
	if ok {
		t.Fatalf("Get(unset) ok = true, want false")
	}
}

func TestSetRejectsOversizedValue(t *testing.T) {
	var values extension.Values
	huge := accountHint{AccountID: string(make([]byte, 1024))}
	if err := extension.Set(&values, accountHintDef, huge); err == nil {
		t.Fatalf("Set(oversized) = nil error, want error")
	}
}

func TestSetRejectsValidatorFailure(t *testing.T) {
	def := accountHintDef
	def.Validate = func(v accountHint) error {
		if v.AccountID == "" {
			return errors.New("account_id is required")
		}
		return nil
	}
	var values extension.Values
	if err := extension.Set(&values, def, accountHint{}); err == nil {
		t.Fatalf("Set(invalid) = nil error, want error")
	}
}

func TestNewRegistryRejectsDuplicateName(t *testing.T) {
	dup := extension.Definition[string]{
		Sensitivity: extension.NotSensitive,
		Name:        "x_account_hint", Cardinality: extension.Single,
		AllowedSources: extension.SourcePlainParameter, MaxBytes: 64,
	}
	_, err := extension.NewRegistry(accountHintDef, dup)
	if err == nil {
		t.Fatalf("NewRegistry(duplicate name) = nil error, want error")
	}
}

func TestNewRegistryRejectsEmptyName(t *testing.T) {
	unnamed := extension.Definition[string]{
		Sensitivity: extension.NotSensitive,
		Name:        "", Cardinality: extension.Single,
		AllowedSources: extension.SourcePlainParameter, MaxBytes: 64,
	}
	if _, err := extension.NewRegistry(unnamed); err == nil || err.Error() != "extension: NewRegistry: defs[0].Name is empty" {
		t.Fatalf("NewRegistry(empty name) = %v, want defs[0].Name named", err)
	}
}

func TestNewRegistryRejectsCardinalityMismatch(t *testing.T) {
	bad := extension.Definition[accountHint]{
		Sensitivity: extension.NotSensitive,
		Name:        "x_bad", Cardinality: extension.Multiple, // accountHint is not a slice
		AllowedSources: extension.SourcePlainParameter, MaxBytes: 64,
	}
	_, err := extension.NewRegistry(bad)
	if err == nil {
		t.Fatalf("NewRegistry(cardinality mismatch) = nil error, want error")
	}

	badSlice := extension.Definition[[]string]{
		Name: "x_bad_slice", Cardinality: extension.Single, // []string is a slice
		AllowedSources: extension.SourcePlainParameter, MaxBytes: 64,
	}
	if _, err := extension.NewRegistry(badSlice); err == nil {
		t.Fatalf("NewRegistry(cardinality mismatch, slice) = nil error, want error")
	}
}

func rawJSON(t *testing.T, v any) json.RawMessage {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	return b
}

func TestRegistryParseAcceptsRegisteredParameter(t *testing.T) {
	reg, err := extension.NewRegistry(accountHintDef)
	if err != nil {
		t.Fatalf("NewRegistry: %v", err)
	}
	params := map[string]json.RawMessage{
		"x_account_hint": rawJSON(t, accountHint{AccountID: "acc-2"}),
	}
	values, err := reg.Parse(params, nil, extension.SourcePlainParameter)
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	got, ok := extension.Get(values, accountHintDef)
	if !ok || got.AccountID != "acc-2" {
		t.Errorf("Get after Parse = %+v, %v; want acc-2, true", got, ok)
	}
}

// RFC 6749 §3.1 / RFC 9126 §2.1: an unrecognized parameter must not
// fail an otherwise-valid request. Parse also deletes it from params in
// place — "ignored" is not "silently preserved" (see doc.go) — so a
// caller persisting params afterward never sees it either.
func TestRegistryParseIgnoresAndStripsUnregisteredParameter(t *testing.T) {
	reg, err := extension.NewRegistry(accountHintDef)
	if err != nil {
		t.Fatalf("NewRegistry: %v", err)
	}
	params := map[string]json.RawMessage{
		"x_account_hint": rawJSON(t, accountHint{AccountID: "acc-2"}),
		"x_unknown":      rawJSON(t, "value"),
	}
	values, err := reg.Parse(params, nil, extension.SourcePlainParameter)
	if err != nil {
		t.Fatalf("Parse(unregistered) error = %v, want nil", err)
	}
	if got, ok := extension.Get(values, accountHintDef); !ok || got.AccountID != "acc-2" {
		t.Errorf("Get after Parse = %+v, %v; want acc-2, true", got, ok)
	}
	if _, present := params["x_unknown"]; present {
		t.Errorf("params still contains x_unknown after Parse, want it stripped")
	}
	if _, present := params["x_account_hint"]; !present {
		t.Errorf("params no longer contains x_account_hint after Parse, want it kept")
	}
}

func TestRegistryParseSkipsCoreParameters(t *testing.T) {
	reg, err := extension.NewRegistry(accountHintDef)
	if err != nil {
		t.Fatalf("NewRegistry: %v", err)
	}
	params := map[string]json.RawMessage{
		"response_type":  rawJSON(t, "code"),
		"x_account_hint": rawJSON(t, accountHint{AccountID: "acc-3"}),
	}
	core := map[string]struct{}{"response_type": {}}
	values, err := reg.Parse(params, core, extension.SourcePlainParameter)
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	if _, ok := extension.Get(values, accountHintDef); !ok {
		t.Errorf("Get(x_account_hint) ok = false, want true")
	}
}

func TestRegistryParseRejectsDisallowedSource(t *testing.T) {
	requestObjectOnly := extension.Definition[accountHint]{
		Sensitivity: extension.NotSensitive,
		Name:        "x_sensitive", Cardinality: extension.Single,
		AllowedSources: extension.SourceRequestObject, MaxBytes: 256,
	}
	reg, err := extension.NewRegistry(requestObjectOnly)
	if err != nil {
		t.Fatalf("NewRegistry: %v", err)
	}
	params := map[string]json.RawMessage{"x_sensitive": rawJSON(t, accountHint{AccountID: "acc-4"})}
	if _, err := reg.Parse(params, nil, extension.SourcePlainParameter); !errors.Is(err, extension.ErrSourceNotAllowed) {
		t.Fatalf("Parse(disallowed source) error = %v, want ErrSourceNotAllowed", err)
	}
	if _, err := reg.Parse(params, nil, extension.SourceRequestObject); err != nil {
		t.Fatalf("Parse(allowed source): %v", err)
	}
}

func TestRegistryParseRejectsUnknownFields(t *testing.T) {
	reg, err := extension.NewRegistry(accountHintDef)
	if err != nil {
		t.Fatalf("NewRegistry: %v", err)
	}
	params := map[string]json.RawMessage{
		"x_account_hint": json.RawMessage(`{"account_id":"acc-5","extra":"field"}`),
	}
	if _, err := reg.Parse(params, nil, extension.SourcePlainParameter); err == nil {
		t.Fatalf("Parse(unknown field) = nil error, want error")
	}
}

func TestAsParametersFiltersByReturnInTokenClaims(t *testing.T) {
	inClaims := extension.Definition[string]{
		Sensitivity: extension.NotSensitive,
		Name:        "x_in_claims", Cardinality: extension.Single,
		AllowedSources: extension.SourcePlainParameter, MaxBytes: 64,
		ReturnInTokenClaims: true,
	}
	notInClaims := extension.Definition[string]{
		Sensitivity: extension.NotSensitive,
		Name:        "x_not_in_claims", Cardinality: extension.Single,
		AllowedSources: extension.SourcePlainParameter, MaxBytes: 64,
	}
	var values extension.Values
	if err := extension.Set(&values, inClaims, "a"); err != nil {
		t.Fatalf("Set: %v", err)
	}
	if err := extension.Set(&values, notInClaims, "b"); err != nil {
		t.Fatalf("Set: %v", err)
	}

	params := extension.AsParameters(values, inClaims, notInClaims)
	if _, ok := params["x_in_claims"]; !ok {
		t.Errorf("params missing x_in_claims")
	}
	if _, ok := params["x_not_in_claims"]; ok {
		t.Errorf("params unexpectedly contains x_not_in_claims")
	}
}

// TestSnapshotReturnsRawValuesByWireName covers Snapshot, which is used
// by client.BeginAuthorization to enumerate a caller-populated Values
// without knowing each entry's Definition ahead of time, but had no
// direct test of its own in this package.
func TestSnapshotReturnsRawValuesByWireName(t *testing.T) {
	other := extension.Definition[string]{
		Sensitivity: extension.NotSensitive,
		Name:        "x_other", Cardinality: extension.Single,
		AllowedSources: extension.SourcePlainParameter, MaxBytes: 64,
	}
	var values extension.Values
	if err := extension.Set(&values, accountHintDef, accountHint{AccountID: "acc-6"}); err != nil {
		t.Fatalf("Set: %v", err)
	}
	if err := extension.Set(&values, other, "hello"); err != nil {
		t.Fatalf("Set: %v", err)
	}

	snapshot := extension.Snapshot(values)
	if len(snapshot) != 2 {
		t.Fatalf("Snapshot returned %d entries, want 2", len(snapshot))
	}
	if string(snapshot["x_account_hint"]) != `{"account_id":"acc-6"}` {
		t.Errorf("Snapshot[x_account_hint] = %s, want {\"account_id\":\"acc-6\"}", snapshot["x_account_hint"])
	}
	if string(snapshot["x_other"]) != `"hello"` {
		t.Errorf("Snapshot[x_other] = %s, want \"hello\"", snapshot["x_other"])
	}
}

// TestRegistryDefinitionsReturnsAllRegistered covers Definitions, which
// server.PushAuthorizationRequest uses (via AsParameters) to enumerate
// every registered Definition, but had no direct test of its own.
func TestRegistryDefinitionsReturnsAllRegistered(t *testing.T) {
	other := extension.Definition[string]{
		Sensitivity: extension.NotSensitive,
		Name:        "x_other", Cardinality: extension.Single,
		AllowedSources: extension.SourcePlainParameter, MaxBytes: 64,
	}
	reg, err := extension.NewRegistry(accountHintDef, other)
	if err != nil {
		t.Fatalf("NewRegistry: %v", err)
	}

	defs := reg.Definitions()
	if len(defs) != 2 {
		t.Fatalf("Definitions() returned %d entries, want 2", len(defs))
	}
	names := map[string]bool{}
	for _, d := range defs {
		switch typed := d.(type) {
		case extension.Definition[accountHint]:
			names[typed.Name] = true
		case extension.Definition[string]:
			names[typed.Name] = true
		default:
			t.Fatalf("Definitions() entry has unexpected type %T", d)
		}
	}
	if !names["x_account_hint"] || !names["x_other"] {
		t.Errorf("Definitions() = %+v, want both x_account_hint and x_other", defs)
	}
}

// TestNewRegistryRequiresSensitivity: Sensitivity has no valid zero
// value, so a Definition can't be registered without saying whether its
// value may be logged.
func TestNewRegistryRequiresSensitivity(t *testing.T) {
	base := extension.Definition[string]{
		Name: "x_flag", Cardinality: extension.Single,
		AllowedSources: extension.SourcePlainParameter, MaxBytes: 64,
	}
	for _, s := range []extension.Sensitivity{0, extension.Sensitive + 1} {
		def := base
		def.Sensitivity = s
		if _, err := extension.NewRegistry(def); err == nil || err.Error() != `extension: NewRegistry: defs[0].Sensitivity is required (NotSensitive or Sensitive), for "x_flag"` {
			t.Fatalf("NewRegistry(sensitivity %d) = %v, want it refused, naming defs[0].Sensitivity", s, err)
		}
	}
	for _, s := range []extension.Sensitivity{extension.NotSensitive, extension.Sensitive} {
		def := base
		def.Sensitivity = s
		if _, err := extension.NewRegistry(def); err != nil {
			t.Fatalf("NewRegistry(sensitivity %d): %v", s, err)
		}
	}
}
