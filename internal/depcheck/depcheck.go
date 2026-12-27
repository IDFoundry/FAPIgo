// Package depcheck holds the checks server.New, client.New and
// resource.NewVerifier apply alike to their Dependencies: that no
// interface-typed field holds a typed nil, and, under production
// assurance, that the Clock reads the system's time.
package depcheck

import (
	"reflect"
	"time"
)

// TypedNil is a Dependencies field holding a non-nil interface value
// whose dynamic value is nil — a nil pointer, map, slice, func or
// channel — which a nil check (field == nil) doesn't catch, and which
// fails only once a method is called on it.
type TypedNil struct {
	// Name is the field's Go selector from the struct that declares
	// it, as constructor errors name a field: Dependencies.Grants, say.
	Name string

	// Type is the value's dynamic type: unqualified when it's declared
	// in the same package as deps' own type, as that package's own
	// error messages name its types, and package-qualified otherwise.
	Type string
}

// FindTypedNil returns the first interface-typed field of deps, a
// struct, holding a typed nil, in declaration order.
func FindTypedNil(deps any) (TypedNil, bool) {
	v := reflect.ValueOf(deps)
	t := v.Type()
	for i := range t.NumField() {
		field := t.Field(i)
		if field.Type.Kind() != reflect.Interface || !field.IsExported() {
			continue
		}
		value := v.Field(i)
		if value.IsNil() || !isNilValue(value.Elem()) {
			continue
		}
		return TypedNil{Name: t.Name() + "." + field.Name, Type: typeName(value.Elem().Type(), t.PkgPath())}, true
	}
	return TypedNil{}, false
}

// IsNil reports whether v is nil or holds a typed nil dependency.
func IsNil(v any) bool {
	return v == nil || isNilValue(reflect.ValueOf(v))
}

// isNilValue reports whether v is of a kind that can be nil, and is.
func isNilValue(v reflect.Value) bool {
	switch v.Kind() {
	case reflect.Pointer, reflect.Map, reflect.Slice, reflect.Func, reflect.Chan, reflect.Interface:
		return v.IsNil()
	}
	return false
}

// typeName names t, unqualified when it's declared in local.
func typeName(t reflect.Type, local string) string {
	if t.Kind() == reflect.Pointer {
		return "*" + typeName(t.Elem(), local)
	}
	if t.Name() != "" && t.PkgPath() == local {
		return t.Name()
	}
	return t.String()
}

// ReadsSystemTime reports whether clock declares, through a
// ReadsSystemTime method returning true, that it reads the system's
// current time. server.ClockAssurance, client.ClockAssurance and
// resource.ClockAssurance are each that one method, so one clock type
// declaring it satisfies all three.
func ReadsSystemTime(clock any) bool {
	declared, ok := clock.(interface{ ReadsSystemTime() bool })
	return ok && declared.ReadsSystemTime()
}

// ClockOffset returns how far now, a Clock's reading, is from the
// system's time, as a non-negative duration.
func ClockOffset(now time.Time) time.Duration {
	offset := time.Since(now)
	if offset < 0 {
		return -offset
	}
	return offset
}

// RenamedMethod reports whether v still declares itself through
// method, the name an assurance interface's method had before it was
// renamed: a method of that name taking nothing and returning one value
// of type result. Such a value no longer implements the interface, and
// nothing fails to build, so the check that refuses it says what to
// rename.
func RenamedMethod(v any, method string, result reflect.Type) bool {
	if v == nil {
		return false
	}
	m, ok := reflect.TypeOf(v).MethodByName(method)
	// A method's type counts its receiver as the first argument.
	return ok && m.Type.NumIn() == 1 && m.Type.NumOut() == 1 && m.Type.Out(0) == result
}
