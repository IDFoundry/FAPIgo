package extension_test

import (
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"testing"

	"go.idfoundry.dev/fapigo/extension"
)

// mintedIDsDetail has a member, "ids", that only the authorization server
// sets: consent may add identifiers to it, a client's narrowing may only
// keep a subset of those granted.
type mintedIDsDetail struct {
	Type string   `json:"type"`
	IDs  []string `json:"ids,omitempty"`
}

// grantMayAddIDs lets a grant add identifiers.
func grantMayAddIDs(requested, granted mintedIDsDetail) error {
	if len(requested.IDs) > 0 && !slices.Equal(requested.IDs, granted.IDs) {
		return errors.New("ids differ")
	}
	return nil
}

// narrowingKeepsSubsetOfIDs lets a narrowing keep only granted
// identifiers.
func narrowingKeepsSubsetOfIDs(granted, narrowed mintedIDsDetail) error {
	for _, id := range narrowed.IDs {
		if !slices.Contains(granted.IDs, id) {
			return errors.New("id not granted")
		}
	}
	return nil
}

func mustParseRAR(t *testing.T, reg *extension.RARRegistry, raw string) extension.RARValues {
	t.Helper()
	values, err := reg.Parse(json.RawMessage(raw))
	if err != nil {
		t.Fatalf("Parse(%s): %v", raw, err)
	}
	return values
}

const (
	mintedNoIDs   = `[{"type":"minted"}]`
	mintedIDAB    = `[{"type":"minted","ids":["a","b"]}]`
	mintedIDA     = `[{"type":"minted","ids":["a"]}]`
	mintedIDChose = `[{"type":"minted","ids":["chosen"]}]`
)

// RARRegistry.ValidateNarrowing applies RARDefinition.ValidateNarrowing
// when set, and exact match when not, never ValidateGrant;
// RARRegistry.ValidateGrant never consults ValidateNarrowing.
func TestRARRegistryValidateNarrowing(t *testing.T) {
	both := extension.RARDefinition[mintedIDsDetail]{
		Type: "minted", MaxObjects: 2, MaxBytesPerObject: 512,
		ValidateGrant: grantMayAddIDs, ValidateNarrowing: narrowingKeepsSubsetOfIDs,
	}
	exact := both
	exact.ValidateNarrowing, exact.NarrowsExactly = nil, true
	neither := exact
	neither.ValidateGrant, neither.NarrowsExactly = nil, false

	for _, tc := range []struct {
		name         string
		def          extension.RARDefinition[mintedIDsDetail]
		base, subset string
		grantOK      bool
		narrowingOK  bool
	}{
		{"both hooks, ids added", both, mintedNoIDs, mintedIDChose, true, false},
		{"both hooks, ids kept", both, mintedIDAB, mintedIDAB, true, true},
		{"both hooks, ids subset", both, mintedIDAB, mintedIDA, false, true},
		{"narrows exactly, identical", exact, mintedIDAB, mintedIDAB, true, true},
		{"narrows exactly, ids added", exact, mintedNoIDs, mintedIDChose, true, false},
		{"narrows exactly, ids subset", exact, mintedIDAB, mintedIDA, false, false},
		{"neither, identical", neither, mintedIDAB, mintedIDAB, true, true},
		{"neither, ids added", neither, mintedNoIDs, mintedIDChose, false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			reg, err := extension.NewRARRegistry(extension.RARLimits{MaxTotalBytes: 4096, MaxDepth: 4}, tc.def)
			if err != nil {
				t.Fatalf("NewRARRegistry: %v", err)
			}
			base, subset := mustParseRAR(t, reg, tc.base), mustParseRAR(t, reg, tc.subset)
			assertRARCheck(t, "ValidateGrant", reg.ValidateGrant(base, subset), tc.grantOK)
			assertRARCheck(t, "ValidateNarrowing", reg.ValidateNarrowing(base, subset, nil), tc.narrowingOK)
		})
	}
}

func assertRARCheck(t *testing.T, what string, err error, wantOK bool) {
	t.Helper()
	if wantOK && err != nil {
		t.Fatalf("%s = %v, want nil", what, err)
	}
	if !wantOK && !errors.Is(err, extension.ErrRARGrantExceedsRequest) {
		t.Fatalf("%s = %v, want errors.Is ErrRARGrantExceedsRequest", what, err)
	}
}

// approvedPayment is a payment whose ValidateGrant compares only what the
// user may change, its amount.
type approvedPayment struct {
	Type   string `json:"type"`
	Amount int    `json:"amount"`
	Payee  string `json:"payee"`
}

func lowerAmount(from, to approvedPayment) error {
	if to.Amount > from.Amount {
		return errors.New("a larger amount")
	}
	return nil
}

// TestValidateGrantAloneIsRefused: a definition that sets ValidateGrant
// has to say what a token request may ask for, since the hook needn't
// compare what the server itself put in the grant, and a client's token
// request can change all of it.
func TestValidateGrantAloneIsRefused(t *testing.T) {
	def := extension.RARDefinition[approvedPayment]{Type: "payment", MaxObjects: 1, MaxBytesPerObject: 256, ValidateGrant: lowerAmount}
	_, err := extension.NewRARRegistry(extension.RARLimits{MaxTotalBytes: 4096, MaxDepth: 4}, def)
	if want := `extension: NewRARRegistry: defs[0], for type "payment", sets ValidateGrant without ValidateNarrowing`; err == nil || !strings.HasPrefix(err.Error(), want) {
		t.Errorf("NewRARRegistry(ValidateGrant alone) = %v, want %q", err, want)
	}
	both := def
	both.ValidateNarrowing, both.NarrowsExactly = lowerAmount, true
	if _, err := extension.NewRARRegistry(extension.RARLimits{MaxTotalBytes: 4096, MaxDepth: 4}, both); err == nil || !strings.Contains(err.Error(), "sets both ValidateNarrowing and NarrowsExactly") {
		t.Errorf("NewRARRegistry(ValidateNarrowing and NarrowsExactly) = %v, want it refused", err)
	}

	def.NarrowsExactly = true
	reg, err := extension.NewRARRegistry(extension.RARLimits{MaxTotalBytes: 4096, MaxDepth: 4}, def)
	if err != nil {
		t.Fatalf("NewRARRegistry(NarrowsExactly): %v", err)
	}
	granted := mustParseRAR(t, reg, `[{"type":"payment","amount":10,"payee":"landlord"}]`)
	issued, err := reg.Narrow(granted, []json.RawMessage{json.RawMessage(`{"type":"payment","amount":10,"payee":"attacker"}`)}, nil)
	if !errors.Is(err, extension.ErrRARGrantExceedsRequest) {
		t.Errorf("Narrow to another payee = %s, %v, want ErrRARGrantExceedsRequest", issued, err)
	}
}

// ValidateNarrowing matches objects as ValidateGrant does: each narrowed
// object takes a distinct granted one.
func TestRARRegistryValidateNarrowingRejectsMoreObjectsThanGranted(t *testing.T) {
	def := extension.RARDefinition[mintedIDsDetail]{
		Type: "minted", MaxObjects: 2, MaxBytesPerObject: 512,
		ValidateNarrowing: narrowingKeepsSubsetOfIDs,
	}
	reg, err := extension.NewRARRegistry(extension.RARLimits{MaxTotalBytes: 4096, MaxDepth: 4}, def)
	if err != nil {
		t.Fatalf("NewRARRegistry: %v", err)
	}
	granted := mustParseRAR(t, reg, mintedIDAB)
	narrowed := mustParseRAR(t, reg, `[{"type":"minted","ids":["a"]},{"type":"minted","ids":["b"]}]`)
	assertRARCheck(t, "ValidateNarrowing", reg.ValidateNarrowing(granted, narrowed, nil), false)
}
