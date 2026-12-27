package enumtext_test

import (
	"fmt"
	"testing"

	"go.idfoundry.dev/fapigo/internal/enumtext"
	"go.idfoundry.dev/fapigo/internal/enumtext/enumtexttest"
)

// unset is an enum whose zero value is none of its values.
type unset uint8

func (u unset) String() string { return map[unset]string{1: "one", 2: "two"}[u] }

func (u unset) MarshalText() ([]byte, error) { return []byte(u.String()), nil }

func (u *unset) UnmarshalText(text []byte) error { return enumtext.Unmarshal(u, text, parseUnset) }

func (u *unset) UnmarshalJSON(data []byte) error {
	return enumtext.UnmarshalJSON(u, data, "enumtext_test.unset", parseUnset)
}

func parseUnset(name string) (unset, error) {
	for _, u := range []unset{1, 2} {
		if u.String() == name {
			return u, nil
		}
	}
	return 0, fmt.Errorf("no unset %q", name)
}

// counted is an enum whose zero value is one of its values, and whose
// type is an int.
type counted int

func (c counted) String() string { return map[counted]string{0: "none", 1: "some"}[c] }

func (c counted) MarshalText() ([]byte, error) { return []byte(c.String()), nil }

func (c *counted) UnmarshalText(text []byte) error { return enumtext.Unmarshal(c, text, parseCounted) }

func (c *counted) UnmarshalJSON(data []byte) error {
	return enumtext.UnmarshalJSON(c, data, "enumtext_test.counted", parseCounted)
}

func parseCounted(name string) (counted, error) {
	for _, c := range []counted{0, 1} {
		if c.String() == name {
			return c, nil
		}
	}
	return 0, fmt.Errorf("no counted %q", name)
}

// TestBothKindsOfEnum: an enum whose zero is unset reads "" and 0 as
// unset, and one whose zero is a value reads 0 as that value and
// refuses "", which names nothing.
func TestBothKindsOfEnum(t *testing.T) {
	t.Run("zero is unset", func(t *testing.T) {
		enumtexttest.Check(t, []enumtexttest.Case[unset]{{Value: 1, Number: 1, Name: "one"}, {Value: 2, Number: 2, Name: "two"}})
	})
	t.Run("zero is a value", func(t *testing.T) {
		enumtexttest.Check(t, []enumtexttest.Case[counted]{{Value: 0, Number: 0, Name: "none"}, {Value: 1, Number: 1, Name: "some"}})
	})
}

// TestErrorsNameTheType: a value that can't be read says which type it
// was for.
func TestErrorsNameTheType(t *testing.T) {
	var u unset
	for data, want := range map[string]string{
		`7`:    "enumtext_test.unset: 7 isn't one of its values",
		`300`:  "enumtext_test.unset: 300 isn't one of its values",
		`{}`:   "enumtext_test.unset: {} is neither a name nor a number",
		`"no"`: `no unset "no"`,
	} {
		if err := u.UnmarshalJSON([]byte(data)); err == nil || err.Error() != want {
			t.Errorf("UnmarshalJSON(%s) = %v, want %q", data, err, want)
		}
	}
}
