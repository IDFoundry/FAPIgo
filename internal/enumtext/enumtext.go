// Package enumtext is the text and JSON form this module's enums share:
// written by name, and read by name or, from a release that wrote
// numbers, by number.
package enumtext

import (
	"encoding/json"
	"fmt"
)

// Enum is an enum of this module: an integer type whose String is a
// value's name, and "" for a number that is none of its values.
type Enum interface {
	~uint8 | ~int
	String() string
}

// named reports whether v is one of its enum's values.
func named[T Enum](v T) bool { return v.String() != "" }

// Unmarshal sets *value to the enum text names, through parse.
//
// Empty text is the zero value for an enum whose zero is no value of
// it, since that is what a field left unset marshals as. An enum whose
// zero is a value has no name for nothing: parse refuses empty text.
func Unmarshal[T Enum](value *T, text []byte, parse func(string) (T, error)) error {
	if len(text) == 0 && !named(T(0)) {
		*value = 0
		return nil
	}
	parsed, err := parse(string(text))
	if err != nil {
		return err
	}
	*value = parsed
	return nil
}

// UnmarshalJSON sets *value from data, one JSON value. A string is the
// enum's name, read as Unmarshal reads it. A number is how releases
// before v0.103.0 wrote an enum, and is taken when it is one of the
// enum's values, or 0. JSON null leaves *value as it is. typ names the
// type in an error, as "fapi.SignatureAlgorithm".
func UnmarshalJSON[T Enum](value *T, data []byte, typ string, parse func(string) (T, error)) error {
	var name *string
	if err := json.Unmarshal(data, &name); err == nil {
		if name == nil {
			return nil
		}
		return Unmarshal(value, []byte(*name), parse)
	}
	var number int64
	if err := json.Unmarshal(data, &number); err != nil {
		return fmt.Errorf("%s: %s is neither a name nor a number", typ, data)
	}
	legacy := T(number)
	if int64(legacy) != number || (number != 0 && !named(legacy)) {
		return fmt.Errorf("%s: %d isn't one of its values", typ, number)
	}
	*value = legacy
	return nil
}
