// Package enumtexttest checks the text and JSON form of an enum that
// uses enumtext: one check for every enum, so they stay alike.
package enumtexttest

import (
	"encoding"
	"encoding/json"
	"reflect"
	"strconv"
	"testing"
)

// Case is one value of an enum: its number, which releases before
// v0.103.0 wrote and which must never change, and its name.
type Case[T comparable] struct {
	Value  T
	Number int
	Name   string
}

// Check fails t unless the enum behind cases, which must list every
// value, is written by name and read back from its name and from its
// number, and anything else is refused, leaving the value it was read
// into alone. An enum with no value numbered 0 must also write its zero
// value as "" and read it back from "" and from 0; one with a value
// numbered 0 has no name for nothing, and must refuse "".
func Check[T comparable](t *testing.T, cases []Case[T]) {
	t.Helper()
	var zero T
	highest, zeroIsAValue := 0, false
	for _, c := range cases {
		highest, zeroIsAValue = max(highest, c.Number), zeroIsAValue || c.Number == 0
		// Decoded over another value, so that reading nothing shows.
		checkCase(t, c, cases[(c.Number+1)%len(cases)].Value)
		checkText(t, c)
	}
	last := cases[len(cases)-1].Value
	// 256 more than a value's number is that number again in a uint8.
	wrapped := strconv.Itoa(cases[len(cases)-1].Number + 256)
	refused := []string{`"no such name"`, strconv.Itoa(highest + 1), `-1`, wrapped, `1.5`, `{}`, `[1]`, `true`}
	if zeroIsAValue {
		refused = append(refused, `""`)
	} else {
		checkUnsetZero(t, zero, last)
	}
	if got, err := decode(`null`, last); err != nil || got != last {
		t.Errorf("decoding null = %v, %v, want the value left as it was", got, err)
	}
	for _, data := range refused {
		if got, err := decode(data, last); err == nil || got != last {
			t.Errorf("decoding %s = %v, %v, want an error and the value left as it was", data, got, err)
		}
	}
}

// checkCase checks that c has its number, is written as its name, and is
// read from both, over the value other.
func checkCase[T comparable](t *testing.T, c Case[T], other T) {
	t.Helper()
	if got := numberOf(c.Value); got != int64(c.Number) {
		t.Errorf("%s is %d, want %d: an enum's numbers are in stored data and never change", c.Name, got, c.Number)
	}
	if got := encode(t, c.Value); got != strconv.Quote(c.Name) {
		t.Errorf("%s encodes as %s, want its name", c.Name, got)
	}
	for _, data := range []string{strconv.Quote(c.Name), strconv.Itoa(c.Number)} {
		if got, err := decode(data, other); err != nil || got != c.Value {
			t.Errorf("decoding %s = %v, %v, want %s", data, got, err, c.Name)
		}
	}
}

// checkUnsetZero checks an enum whose zero value is none of its values:
// zero is written as "", and read back from "" and from 0, over set.
func checkUnsetZero[T comparable](t *testing.T, zero, set T) {
	t.Helper()
	if got := encode(t, zero); got != `""` {
		t.Errorf(`the zero value encodes as %s, want ""`, got)
	}
	for _, data := range []string{`""`, `0`} {
		if got, err := decode(data, set); err != nil || got != zero {
			t.Errorf("decoding %s = %v, %v, want the zero value", data, got, err)
		}
	}
}

// checkText checks c through encoding.TextMarshaler and TextUnmarshaler,
// which a map key and log/slog's text handler use.
func checkText[T comparable](t *testing.T, c Case[T]) {
	t.Helper()
	marshaler, ok := any(c.Value).(encoding.TextMarshaler)
	if !ok {
		t.Fatalf("%T has no MarshalText", c.Value)
	}
	if text, err := marshaler.MarshalText(); err != nil || string(text) != c.Name {
		t.Errorf("MarshalText(%s) = %q, %v", c.Name, text, err)
	}
	var got T
	unmarshaler, ok := any(&got).(encoding.TextUnmarshaler)
	if !ok {
		t.Fatalf("%T has no UnmarshalText", &got)
	}
	if err := unmarshaler.UnmarshalText([]byte(c.Name)); err != nil || got != c.Value {
		t.Errorf("UnmarshalText(%q) = %v, %v", c.Name, got, err)
	}
	key, err := json.Marshal(map[T]int{c.Value: 1})
	if want := `{` + strconv.Quote(c.Name) + `:1}`; err != nil || string(key) != want {
		t.Errorf("as a map key, %s encodes as %s, %v, want %s", c.Name, key, err, want)
	}
}

// numberOf is the integer an enum value is.
func numberOf(v any) int64 {
	value := reflect.ValueOf(v)
	if value.CanUint() {
		return int64(value.Uint()) // #nosec G115 -- an enum's values are few
	}
	return value.Int()
}

func encode[T any](t *testing.T, v T) string {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatalf("encoding %v: %v", v, err)
	}
	return string(b)
}

// decode decodes data into a value that starts as from.
func decode[T any](data string, from T) (T, error) {
	err := json.Unmarshal([]byte(data), &from)
	return from, err
}
