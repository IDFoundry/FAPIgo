package extension_test

import (
	"encoding/json"
	"errors"
	"math"
	"strings"
	"testing"

	"go.idfoundry.dev/fapigo/extension"
)

type paymentDetail struct {
	Type          string `json:"type"`
	InstructedAmt string `json:"instructed_amount"`
}

var paymentDef = extension.RARDefinition[paymentDetail]{
	Type: "payment_initiation", MaxObjects: 2, MaxBytesPerObject: 512,
}

func TestRARRegistryParseAcceptsValidDetails(t *testing.T) {
	reg, err := extension.NewRARRegistry(extension.RARLimits{MaxTotalBytes: 4096, MaxDepth: 4}, paymentDef)
	if err != nil {
		t.Fatalf("NewRARRegistry: %v", err)
	}
	raw := json.RawMessage(`[{"type":"payment_initiation","instructed_amount":"100.00"}]`)
	values, err := reg.Parse(raw)
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	details, err := extension.RARGet(values, paymentDef)
	if err != nil {
		t.Fatalf("RARGet: %v", err)
	}
	if len(details) != 1 || details[0].Fields.InstructedAmt != "100.00" {
		t.Errorf("details = %+v", details)
	}
}

func TestRARRegistryParseRejectsUnregisteredType(t *testing.T) {
	reg, err := extension.NewRARRegistry(extension.RARLimits{MaxTotalBytes: 4096, MaxDepth: 4}, paymentDef)
	if err != nil {
		t.Fatalf("NewRARRegistry: %v", err)
	}
	raw := json.RawMessage(`[{"type":"unknown_type"}]`)
	if _, err := reg.Parse(raw); !errors.Is(err, extension.ErrRARUnregisteredType) {
		t.Fatalf("Parse(unregistered type) error = %v, want ErrRARUnregisteredType", err)
	}
}

func TestRARRegistryParseRejectsTooManyObjects(t *testing.T) {
	reg, err := extension.NewRARRegistry(extension.RARLimits{MaxTotalBytes: 4096, MaxDepth: 4}, paymentDef)
	if err != nil {
		t.Fatalf("NewRARRegistry: %v", err)
	}
	raw := json.RawMessage(`[
		{"type":"payment_initiation","instructed_amount":"1"},
		{"type":"payment_initiation","instructed_amount":"2"},
		{"type":"payment_initiation","instructed_amount":"3"}
	]`)
	if _, err := reg.Parse(raw); !errors.Is(err, extension.ErrRARTooManyObjects) {
		t.Fatalf("Parse(too many objects) error = %v, want ErrRARTooManyObjects", err)
	}
}

func TestRARRegistryParseRejectsOversizedObject(t *testing.T) {
	tiny := extension.RARDefinition[paymentDetail]{Type: "payment_initiation", MaxObjects: 5, MaxBytesPerObject: 32}
	reg, err := extension.NewRARRegistry(extension.RARLimits{MaxTotalBytes: 4096, MaxDepth: 4}, tiny)
	if err != nil {
		t.Fatalf("NewRARRegistry: %v", err)
	}
	raw := json.RawMessage(`[{"type":"payment_initiation","instructed_amount":"a very long amount string that exceeds the tiny per-object byte limit"}]`)
	if _, err := reg.Parse(raw); !errors.Is(err, extension.ErrRARObjectTooLarge) {
		t.Fatalf("Parse(oversized object) error = %v, want ErrRARObjectTooLarge", err)
	}
}

func TestRARRegistryParseRejectsTotalSizeOverLimit(t *testing.T) {
	reg, err := extension.NewRARRegistry(extension.RARLimits{MaxTotalBytes: 16, MaxDepth: 4}, paymentDef)
	if err != nil {
		t.Fatalf("NewRARRegistry: %v", err)
	}
	raw := json.RawMessage(`[{"type":"payment_initiation","instructed_amount":"100.00"}]`)
	if _, err := reg.Parse(raw); !errors.Is(err, extension.ErrRARTooLarge) {
		t.Fatalf("Parse(total too large) error = %v, want ErrRARTooLarge", err)
	}
}

func TestRARRegistryParseRejectsExcessiveDepth(t *testing.T) {
	reg, err := extension.NewRARRegistry(extension.RARLimits{MaxTotalBytes: 4096, MaxDepth: 2}, paymentDef)
	if err != nil {
		t.Fatalf("NewRARRegistry: %v", err)
	}
	// Depth 3: the array (1), the object (2), a nested object value (3).
	raw := json.RawMessage(`[{"type":"payment_initiation","instructed_amount":{"nested":"oops"}}]`)
	if _, err := reg.Parse(raw); !errors.Is(err, extension.ErrRARTooDeep) {
		t.Fatalf("Parse(too deep) error = %v, want ErrRARTooDeep", err)
	}
}

func TestRARRegistryParseRejectsDuplicateTopLevelMember(t *testing.T) {
	reg, err := extension.NewRARRegistry(extension.RARLimits{MaxTotalBytes: 4096, MaxDepth: 4}, paymentDef)
	if err != nil {
		t.Fatalf("NewRARRegistry: %v", err)
	}
	raw := json.RawMessage(`[{"type":"payment_initiation","instructed_amount":"1","instructed_amount":"2"}]`)
	_, err = reg.Parse(raw)
	if !errors.Is(err, extension.ErrDuplicateMember) {
		t.Fatalf("Parse(duplicate member) error = %v, want ErrDuplicateMember", err)
	}
}

func TestRARRegistryParseRejectsUnknownFieldWithinObject(t *testing.T) {
	reg, err := extension.NewRARRegistry(extension.RARLimits{MaxTotalBytes: 4096, MaxDepth: 4}, paymentDef)
	if err != nil {
		t.Fatalf("NewRARRegistry: %v", err)
	}
	raw := json.RawMessage(`[{"type":"payment_initiation","instructed_amount":"1","unexpected_field":"x"}]`)
	if _, err := reg.Parse(raw); err == nil {
		t.Fatalf("Parse(unknown field) = nil error, want error")
	}
}

func TestNewRARRegistryRejectsDuplicateType(t *testing.T) {
	dup := extension.RARDefinition[paymentDetail]{Type: "payment_initiation", MaxObjects: 1, MaxBytesPerObject: 64}
	if _, err := extension.NewRARRegistry(extension.RARLimits{MaxTotalBytes: 4096, MaxDepth: 4}, paymentDef, dup); err == nil {
		t.Fatalf("NewRARRegistry(duplicate type) = nil error, want error")
	}
}

// TestNewRARRegistryTakesAListOfDefinitions: definitions with different
// field types, as different packages would each offer one, go in one
// []RegisteredRAR and are spread into NewRARRegistry. The handle's type
// had no exported name, so no such list could be declared.
func TestNewRARRegistryTakesAListOfDefinitions(t *testing.T) {
	accountDef := extension.RARDefinition[struct {
		Type string `json:"type"`
	}]{Type: "account_information", MaxObjects: 2, MaxBytesPerObject: 256}
	defs := []extension.RegisteredRAR{paymentDef}
	defs = append(defs, accountDef)
	reg, err := extension.NewRARRegistry(extension.RARLimits{MaxTotalBytes: 4096, MaxDepth: 4}, defs...)
	if err != nil {
		t.Fatalf("NewRARRegistry(a list of two definitions): %v", err)
	}
	if _, err := reg.Parse(json.RawMessage(`[{"type":"account_information"}]`)); err != nil {
		t.Errorf("Parse of the second definition's type: %v", err)
	}
}

func TestNewRARRegistryRejectsInvalidBounds(t *testing.T) {
	zeroObjects := extension.RARDefinition[paymentDetail]{Type: "x", MaxObjects: 0, MaxBytesPerObject: 64}
	zeroBytes := extension.RARDefinition[paymentDetail]{Type: "x", MaxObjects: 1, MaxBytesPerObject: 0}
	emptyType := extension.RARDefinition[paymentDetail]{Type: "", MaxObjects: 1, MaxBytesPerObject: 64}
	for name, tc := range map[string]struct {
		call func() error
		want string
	}{
		"zero max total bytes": {func() error {
			_, err := extension.NewRARRegistry(extension.RARLimits{MaxTotalBytes: 0, MaxDepth: 4}, paymentDef)
			return err
		}, "RARLimits.MaxTotalBytes must be positive"},
		"zero max depth": {func() error {
			_, err := extension.NewRARRegistry(extension.RARLimits{MaxTotalBytes: 4096, MaxDepth: 0}, paymentDef)
			return err
		}, "RARLimits.MaxDepth must be positive"},
		"zero max objects": {func() error {
			_, err := extension.NewRARRegistry(extension.RARLimits{MaxTotalBytes: 4096, MaxDepth: 4}, paymentDef, zeroObjects)
			return err
		},
			`defs[1].MaxObjects must be positive, for type "x"`},
		"zero max bytes per object": {func() error {
			_, err := extension.NewRARRegistry(extension.RARLimits{MaxTotalBytes: 4096, MaxDepth: 4}, zeroBytes)
			return err
		},
			`defs[0].MaxBytesPerObject must be positive, for type "x"`},
		"empty type": {func() error {
			_, err := extension.NewRARRegistry(extension.RARLimits{MaxTotalBytes: 4096, MaxDepth: 4}, emptyType)
			return err
		}, "defs[0].Type is empty"},
	} {
		if err := tc.call(); err == nil || err.Error() != "extension: NewRARRegistry: "+tc.want {
			t.Errorf("NewRARRegistry(%s) = %v, want %q", name, err, tc.want)
		}
	}
}

// RFC 9396 §10's "authorization_details_types_supported" metadata field
// just needs the registered type strings, sorted for a deterministic
// wire value.
func TestRARRegistryTypesReturnsSortedRegisteredTypes(t *testing.T) {
	accountAccessDef := extension.RARDefinition[paymentDetail]{Type: "account_access", MaxObjects: 1, MaxBytesPerObject: 64}
	reg, err := extension.NewRARRegistry(extension.RARLimits{MaxTotalBytes: 4096, MaxDepth: 4}, paymentDef, accountAccessDef)
	if err != nil {
		t.Fatalf("NewRARRegistry: %v", err)
	}
	got := reg.Types()
	want := []string{"account_access", "payment_initiation"}
	if len(got) != len(want) || got[0] != want[0] || got[1] != want[1] {
		t.Fatalf("Types() = %v, want %v", got, want)
	}
}

func TestRARRegistryParseRejectsNonArrayTopLevel(t *testing.T) {
	reg, err := extension.NewRARRegistry(extension.RARLimits{MaxTotalBytes: 4096, MaxDepth: 4}, paymentDef)
	if err != nil {
		t.Fatalf("NewRARRegistry: %v", err)
	}
	raw := json.RawMessage(`{"type":"payment_initiation"}`)
	if _, err := reg.Parse(raw); err == nil {
		t.Fatalf("Parse(non-array) = nil error, want error")
	}
}

// A json.Decoder stops after the first value, so "[A] [B]" must not
// pass as A while the stored parameter carries B too.
func TestRARRegistryParseRejectsTrailingValue(t *testing.T) {
	reg, err := extension.NewRARRegistry(extension.RARLimits{MaxTotalBytes: 4096, MaxDepth: 4}, paymentDef)
	if err != nil {
		t.Fatalf("NewRARRegistry: %v", err)
	}
	for _, raw := range []string{
		`[{"type":"payment_initiation","instructed_amount":"1.00"}] [{"type":"payment_initiation","instructed_amount":"999.00"}]`,
		`[{"type":"payment_initiation","instructed_amount":"1.00"}]]`,
		`[] x`,
	} {
		if _, err := reg.Parse(json.RawMessage(raw)); err == nil {
			t.Errorf("Parse(%s) = nil error, want trailing-value rejection", raw)
		}
	}
	if _, err := reg.Parse(json.RawMessage(" [] \n")); err != nil {
		t.Fatalf("Parse(surrounding whitespace): %v", err)
	}
}

func TestRARRegistryParseRejectsMultipleTypesIndependently(t *testing.T) {
	accountDef := extension.RARDefinition[struct {
		Type string `json:"type"`
	}]{Type: "account_information", MaxObjects: 1, MaxBytesPerObject: 128}
	reg, err := extension.NewRARRegistry(extension.RARLimits{MaxTotalBytes: 4096, MaxDepth: 4}, paymentDef, accountDef)
	if err != nil {
		t.Fatalf("NewRARRegistry: %v", err)
	}
	raw := json.RawMessage(`[
		{"type":"payment_initiation","instructed_amount":"1"},
		{"type":"account_information"}
	]`)
	values, err := reg.Parse(raw)
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	payments, err := extension.RARGet(values, paymentDef)
	if err != nil || len(payments) != 1 {
		t.Fatalf("RARGet(payment): %v, %d results", err, len(payments))
	}
	accounts, err := extension.RARGet(values, accountDef)
	if err != nil || len(accounts) != 1 {
		t.Fatalf("RARGet(account): %v, %d results", err, len(accounts))
	}
}

func TestRARRegistryParseRejectsValidatorFailure(t *testing.T) {
	strict := extension.RARDefinition[paymentDetail]{
		Type: "payment_initiation", MaxObjects: 5, MaxBytesPerObject: 512,
		Validate: func(p paymentDetail) error {
			if !strings.HasPrefix(p.InstructedAmt, "$") {
				return errors.New("instructed_amount must start with $")
			}
			return nil
		},
	}
	reg, err := extension.NewRARRegistry(extension.RARLimits{MaxTotalBytes: 4096, MaxDepth: 4}, strict)
	if err != nil {
		t.Fatalf("NewRARRegistry: %v", err)
	}
	raw := json.RawMessage(`[{"type":"payment_initiation","instructed_amount":"100.00"}]`)
	if _, err := reg.Parse(raw); err == nil {
		t.Fatalf("Parse(validator failure) = nil error, want error")
	}
}

// --- RARRegistry.ValidateGrant -------------------------------------------

func TestRARRegistryValidateGrantAcceptsExactMatchByDefault(t *testing.T) {
	reg, err := extension.NewRARRegistry(extension.RARLimits{MaxTotalBytes: 4096, MaxDepth: 4}, paymentDef)
	if err != nil {
		t.Fatalf("NewRARRegistry: %v", err)
	}
	requested, err := reg.Parse(json.RawMessage(`[{"type":"payment_initiation","instructed_amount":"100.00"}]`))
	if err != nil {
		t.Fatalf("Parse(requested): %v", err)
	}
	granted, err := reg.Parse(json.RawMessage(`[{"type":"payment_initiation","instructed_amount":"100.00"}]`))
	if err != nil {
		t.Fatalf("Parse(granted): %v", err)
	}
	if err := reg.ValidateGrant(requested, granted); err != nil {
		t.Fatalf("ValidateGrant(identical objects) = %v, want nil", err)
	}
}

func TestRARRegistryValidateGrantAcceptsSubsetByDroppingObjects(t *testing.T) {
	reg, err := extension.NewRARRegistry(extension.RARLimits{MaxTotalBytes: 4096, MaxDepth: 4}, paymentDef)
	if err != nil {
		t.Fatalf("NewRARRegistry: %v", err)
	}
	requested, err := reg.Parse(json.RawMessage(`[{"type":"payment_initiation","instructed_amount":"100.00"},{"type":"payment_initiation","instructed_amount":"10.00"}]`))
	if err != nil {
		t.Fatalf("Parse(requested): %v", err)
	}
	granted, err := reg.Parse(json.RawMessage(`[{"type":"payment_initiation","instructed_amount":"10.00"}]`))
	if err != nil {
		t.Fatalf("Parse(granted): %v", err)
	}
	if err := reg.ValidateGrant(requested, granted); err != nil {
		t.Fatalf("ValidateGrant(dropped one object) = %v, want nil", err)
	}
}

func TestRARRegistryValidateGrantRejectsUnrequestedObjectByDefault(t *testing.T) {
	reg, err := extension.NewRARRegistry(extension.RARLimits{MaxTotalBytes: 4096, MaxDepth: 4}, paymentDef)
	if err != nil {
		t.Fatalf("NewRARRegistry: %v", err)
	}
	requested, err := reg.Parse(json.RawMessage(`[{"type":"payment_initiation","instructed_amount":"100.00"}]`))
	if err != nil {
		t.Fatalf("Parse(requested): %v", err)
	}
	// A different amount than what was requested — not a subset, and
	// with no ValidateGrant hook this type has no narrowing allowance at
	// all, so this must be rejected.
	granted, err := reg.Parse(json.RawMessage(`[{"type":"payment_initiation","instructed_amount":"999999.00"}]`))
	if err != nil {
		t.Fatalf("Parse(granted): %v", err)
	}
	if err := reg.ValidateGrant(requested, granted); !errors.Is(err, extension.ErrRARGrantExceedsRequest) {
		t.Fatalf("ValidateGrant(unrequested amount) = %v, want errors.Is ErrRARGrantExceedsRequest", err)
	}
}

func TestRARRegistryValidateGrantRejectsMoreObjectsThanRequested(t *testing.T) {
	reg, err := extension.NewRARRegistry(extension.RARLimits{MaxTotalBytes: 4096, MaxDepth: 4}, paymentDef)
	if err != nil {
		t.Fatalf("NewRARRegistry: %v", err)
	}
	requested, err := reg.Parse(json.RawMessage(`[{"type":"payment_initiation","instructed_amount":"100.00"}]`))
	if err != nil {
		t.Fatalf("Parse(requested): %v", err)
	}
	// Two identical objects granted, but only one was ever requested.
	granted, err := reg.Parse(json.RawMessage(`[{"type":"payment_initiation","instructed_amount":"100.00"},{"type":"payment_initiation","instructed_amount":"100.00"}]`))
	if err != nil {
		t.Fatalf("Parse(granted): %v", err)
	}
	if err := reg.ValidateGrant(requested, granted); !errors.Is(err, extension.ErrRARGrantExceedsRequest) {
		t.Fatalf("ValidateGrant(more objects than requested) = %v, want errors.Is ErrRARGrantExceedsRequest", err)
	}
}

func TestRARRegistryValidateGrantHonorsPerTypeNarrowingHook(t *testing.T) {
	// narrowable permits a granted InstructedAmt that is numerically no
	// greater than what was requested — real field-level narrowing,
	// beyond exact match.
	narrowable := extension.RARDefinition[paymentDetail]{
		Type: "payment_initiation", MaxObjects: 5, MaxBytesPerObject: 512,
		ValidateGrant: func(requested, granted paymentDetail) error {
			if granted.InstructedAmt > requested.InstructedAmt {
				return errors.New("granted amount exceeds requested amount")
			}
			return nil
		},
		NarrowsExactly: true,
	}
	reg, err := extension.NewRARRegistry(extension.RARLimits{MaxTotalBytes: 4096, MaxDepth: 4}, narrowable)
	if err != nil {
		t.Fatalf("NewRARRegistry: %v", err)
	}
	requested, err := reg.Parse(json.RawMessage(`[{"type":"payment_initiation","instructed_amount":"500.00"}]`))
	if err != nil {
		t.Fatalf("Parse(requested): %v", err)
	}

	granted, err := reg.Parse(json.RawMessage(`[{"type":"payment_initiation","instructed_amount":"100.00"}]`))
	if err != nil {
		t.Fatalf("Parse(granted): %v", err)
	}
	if err := reg.ValidateGrant(requested, granted); err != nil {
		t.Fatalf("ValidateGrant(narrowed amount) = %v, want nil", err)
	}

	tooMuch, err := reg.Parse(json.RawMessage(`[{"type":"payment_initiation","instructed_amount":"900.00"}]`))
	if err != nil {
		t.Fatalf("Parse(tooMuch): %v", err)
	}
	if err := reg.ValidateGrant(requested, tooMuch); !errors.Is(err, extension.ErrRARGrantExceedsRequest) {
		t.Fatalf("ValidateGrant(amount exceeding request) = %v, want errors.Is ErrRARGrantExceedsRequest", err)
	}
}

func TestRARRegistryValidateGrantRejectsTypeNeverRequested(t *testing.T) {
	accountDef := extension.RARDefinition[struct {
		Type string `json:"type"`
	}]{Type: "account_information", MaxObjects: 1, MaxBytesPerObject: 128}
	reg, err := extension.NewRARRegistry(extension.RARLimits{MaxTotalBytes: 4096, MaxDepth: 4}, paymentDef, accountDef)
	if err != nil {
		t.Fatalf("NewRARRegistry: %v", err)
	}
	requested, err := reg.Parse(json.RawMessage(`[{"type":"payment_initiation","instructed_amount":"100.00"}]`))
	if err != nil {
		t.Fatalf("Parse(requested): %v", err)
	}
	granted, err := reg.Parse(json.RawMessage(`[{"type":"account_information"}]`))
	if err != nil {
		t.Fatalf("Parse(granted): %v", err)
	}
	if err := reg.ValidateGrant(requested, granted); err == nil {
		t.Fatalf("ValidateGrant(type never requested) = nil error, want error")
	}
}

// TestRARRegistryValidateRefusesUnregisteredGrantedType: RARValues
// decoded from JSON (a stored grant, say) never went through this
// registry's Parse, so ValidateGrant and ValidateNarrowing themselves
// refuse a type it never registered.
func TestRARRegistryValidateRefusesUnregisteredGrantedType(t *testing.T) {
	reg, err := extension.NewRARRegistry(extension.RARLimits{MaxTotalBytes: 4096, MaxDepth: 4}, paymentDef)
	if err != nil {
		t.Fatalf("NewRARRegistry: %v", err)
	}
	requested, err := reg.Parse(json.RawMessage(`[{"type":"payment_initiation","instructed_amount":"100.00"}]`))
	if err != nil {
		t.Fatalf("Parse(requested): %v", err)
	}
	var unregistered extension.RARValues
	if err := json.Unmarshal([]byte(`[{"type":"unregistered_x"}]`), &unregistered); err != nil {
		t.Fatalf("json.Unmarshal: %v", err)
	}
	if err := reg.ValidateGrant(requested, unregistered); !errors.Is(err, extension.ErrRARUnregisteredType) {
		t.Errorf("ValidateGrant(granted holds an unregistered type) = %v, want ErrRARUnregisteredType", err)
	}
	if err := reg.ValidateNarrowing(requested, unregistered, nil); !errors.Is(err, extension.ErrRARUnregisteredType) {
		t.Errorf("ValidateNarrowing(narrowed holds an unregistered type) = %v, want ErrRARUnregisteredType", err)
	}
}

// --- RAREncode ---------------------------------------------------------------

// bareInstructedAmount deliberately has no "type" field at all, to prove
// RAREncode adds the discriminator itself rather than requiring the
// caller's struct to declare and keep it in sync.
type bareInstructedAmount struct {
	InstructedAmt string `json:"instructed_amount"`
}

func TestRAREncodeStampsTypeOnStructWithoutOwnTypeField(t *testing.T) {
	def := extension.RARDefinition[bareInstructedAmount]{
		Type: "payment_initiation", MaxObjects: 5, MaxBytesPerObject: 512,
	}
	raw, err := extension.RAREncode(def, bareInstructedAmount{InstructedAmt: "100.00"})
	if err != nil {
		t.Fatalf("RAREncode: %v", err)
	}
	var got struct {
		Type          string `json:"type"`
		InstructedAmt string `json:"instructed_amount"`
	}
	if err := json.Unmarshal(raw, &got); err != nil {
		t.Fatalf("unmarshal RAREncode output: %v", err)
	}
	if got.Type != "payment_initiation" || got.InstructedAmt != "100.00" {
		t.Fatalf("RAREncode output = %+v, want type=payment_initiation instructed_amount=100.00", got)
	}
}

func TestRAREncodeOverridesMismatchedTypeField(t *testing.T) {
	// paymentDef.Type is "payment_initiation" — construct a value that
	// disagrees with it and confirm RAREncode's own def.Type wins.
	raw, err := extension.RAREncode(paymentDef, paymentDetail{Type: "wrong_type", InstructedAmt: "50.00"})
	if err != nil {
		t.Fatalf("RAREncode: %v", err)
	}
	var got paymentDetail
	if err := json.Unmarshal(raw, &got); err != nil {
		t.Fatalf("unmarshal RAREncode output: %v", err)
	}
	if got.Type != "payment_initiation" {
		t.Fatalf("Type = %q, want %q (RAREncode must override the value's own mismatched type)", got.Type, "payment_initiation")
	}
}

func TestRAREncodeRoundTripsThroughRegistryParseAndRARGet(t *testing.T) {
	reg, err := extension.NewRARRegistry(extension.RARLimits{MaxTotalBytes: 4096, MaxDepth: 4}, paymentDef)
	if err != nil {
		t.Fatalf("NewRARRegistry: %v", err)
	}
	raw, err := extension.RAREncode(paymentDef, paymentDetail{InstructedAmt: "250.00"})
	if err != nil {
		t.Fatalf("RAREncode: %v", err)
	}
	array, err := json.Marshal([]json.RawMessage{raw})
	if err != nil {
		t.Fatalf("marshal array: %v", err)
	}
	values, err := reg.Parse(array)
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	details, err := extension.RARGet(values, paymentDef)
	if err != nil {
		t.Fatalf("RARGet: %v", err)
	}
	if len(details) != 1 || details[0].Fields.InstructedAmt != "250.00" {
		t.Fatalf("RARGet = %+v, want one object with instructed_amount=250.00", details)
	}
}

// TestRAREncodeDoesNotEscapeHTML: RAREncode keeps '<', '>' and '&' as they
// are, in the value's members and in def.Type alike, rather than growing
// each to a six-byte \u003c-style escape as json.Marshal does — an
// object read with RARGet and re-encoded with RAREncode must stay within
// the bounds it was validated against.
func TestRAREncodeDoesNotEscapeHTML(t *testing.T) {
	def := extension.RARDefinition[bareInstructedAmount]{Type: "a<b>&c", MaxObjects: 1, MaxBytesPerObject: 128}
	raw, err := extension.RAREncode(def, bareInstructedAmount{InstructedAmt: "<1&2>"})
	if err != nil {
		t.Fatalf("RAREncode: %v", err)
	}
	if want := `{"instructed_amount":"<1&2>","type":"a<b>&c"}`; string(raw) != want {
		t.Fatalf("RAREncode = %s, want %s", raw, want)
	}
}

func TestRAREncodeRejectsNonObjectValue(t *testing.T) {
	def := extension.RARDefinition[string]{Type: "payment_initiation", MaxObjects: 1, MaxBytesPerObject: 128}
	if _, err := extension.RAREncode(def, "not an object"); err == nil {
		t.Fatalf("RAREncode(string) = nil error, want error (a bare string is not a JSON object)")
	}
}

func TestRAREncodeRejectsValueThatCannotMarshal(t *testing.T) {
	type withNaN struct {
		Amount float64 `json:"amount"`
	}
	def := extension.RARDefinition[withNaN]{Type: "payment_initiation", MaxObjects: 1, MaxBytesPerObject: 128}
	// encoding/json cannot represent NaN/Inf float values at all — the
	// most realistic way a caller's own value fails to marshal.
	if _, err := extension.RAREncode(def, withNaN{Amount: math.NaN()}); err == nil {
		t.Fatalf("RAREncode(NaN) = nil error, want error")
	}
}

func TestRAREncodeRejectsNilPointerValue(t *testing.T) {
	def := extension.RARDefinition[*paymentDetail]{Type: "payment_initiation", MaxObjects: 1, MaxBytesPerObject: 128}
	if _, err := extension.RAREncode(def, nil); err == nil {
		t.Fatalf("RAREncode(nil *paymentDetail) = nil error, want error (encodes as JSON null, not an object)")
	}
}

// TestRARSetIsRAREncode: the earlier name encodes exactly as RAREncode
// does, so code that still calls it sends the same detail object.
func TestRARSetIsRAREncode(t *testing.T) {
	type payment struct {
		Amount string `json:"amount"`
		Note   string `json:"note"`
	}
	def := extension.RARDefinition[payment]{Type: "payment", MaxObjects: 1, MaxBytesPerObject: 256}
	v := payment{Amount: "12.50", Note: "a < b & c"}
	want, err := extension.RAREncode(def, v)
	if err != nil {
		t.Fatalf("RAREncode: %v", err)
	}
	got, err := extension.RARSet(def, v)
	if err != nil {
		t.Fatalf("RARSet: %v", err)
	}
	if string(got) != string(want) {
		t.Errorf("RARSet = %s, want what RAREncode returns: %s", got, want)
	}
}
