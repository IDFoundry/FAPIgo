// Package fieldpath keeps the fields a constructor's error names apart
// from the rest of its message, so a constructor that builds another
// package's configuration from its own (server.New a federation
// Resolver, serverresource.NewVerifier a resource.Verifier) can report
// that package's refusal by the fields its own caller set, once, rather
// than by the other package's.
//
// Each package names a field by its Go selector path from the struct
// its caller passed (Config.Limits.MaxClockSkew), and a value set in an
// interface field by its own type from there on
// ("Dependencies.AccessTokens: JWTAccessTokens.Keys"), after the
// package's name ("resource: ").
package fieldpath

import (
	"errors"
	"fmt"
	"reflect"
	"slices"
	"strings"
)

// Path is a field's path as an Error names it:
// Config.Limits.MaxClockSkew, Config.ResourceURLs[1], or
// "Dependencies.AccessTokens: JWTAccessTokens.Keys". It formats as
// written.
type Path string

// Error is a constructor's error naming the fields it is about as Path
// arguments of its message, which Rename can rename.
type Error struct {
	pkg    string
	format string
	args   []any
	msg    error // fmt.Errorf(format, args...)
}

// Errorf returns the error whose message is pkg, ": " and
// fmt.Errorf(format, args...)'s, with each Path among args naming a
// field, or, with pkg "resource: NewJWTAccessTokens", a parameter of
// that function. As with fmt.Errorf, the operands of format's %w verbs
// are what it wraps, and errors.Unwrap returns the operand of a single
// %w, as it does for fmt.Errorf's error.
func Errorf(pkg, format string, args ...any) error {
	e := &Error{pkg: pkg, format: format, args: args, msg: fmt.Errorf(format, args...)}
	if _, single := e.msg.(interface{ Unwrap() error }); single {
		return &wrapError{e: e}
	}
	return e
}

func (e *Error) Error() string { return e.pkg + ": " + e.msg.Error() }

// Unwrap returns the errors format's %w verbs wrap, when there are
// several (with one, Errorf returns a wrapError instead).
func (e *Error) Unwrap() []error {
	if u, ok := e.msg.(interface{ Unwrap() []error }); ok {
		return u.Unwrap()
	}
	return nil
}

// wrapError is Errorf's Error when format has a single %w: it unwraps
// to that one error, as fmt.Errorf's does, so errors.Unwrap finds it.
type wrapError struct {
	e *Error
}

func (w *wrapError) Error() string { return w.e.Error() }

// Unwrap returns the operand of format's %w.
func (w *wrapError) Unwrap() error {
	return w.e.msg.(interface{ Unwrap() error }).Unwrap()
}

// asError is err's Error, if Errorf made it.
func asError(err error) (*Error, bool) {
	switch e := err.(type) {
	case *Error:
		return e, true
	case *wrapError:
		return e.e, true
	}
	return nil, false
}

// joinedType is the type of errors.Join's errors.
var joinedType = reflect.TypeOf(errors.Join(errors.New("")))

// Rename returns err as package pkg reports it, naming each field by the
// path rename gives for it:
//
//   - an Error whose every Path rename renames (ok true) with pkg in
//     place of its own package's name, and each Path p in place of
//     rename(p);
//   - errors.Join's errors each renamed, and joined again;
//   - any other error, an Error naming a field rename can't, among
//     them, prefixed with pkg and ": ", as fmt.Errorf("%s: %w", pkg,
//     err) would: it keeps the other package's name, and the paths it
//     names fields by.
//
// The errors each wraps are the same, so errors.Is and errors.As find
// what they found in err.
func Rename(err error, pkg string, rename func(Path) (Path, bool)) error {
	if err == nil {
		return nil
	}
	if reflect.TypeOf(err) == joinedType {
		errs := err.(interface{ Unwrap() []error }).Unwrap()
		renamed := make([]error, len(errs))
		for i, e := range errs {
			renamed[i] = Rename(e, pkg, rename)
		}
		return errors.Join(renamed...)
	}
	if e, ok := asError(err); ok {
		args := make([]any, len(e.args))
		for i, arg := range e.args {
			p, isPath := arg.(Path)
			if !isPath {
				args[i] = arg
				continue
			}
			renamed, ok := rename(p)
			if !ok {
				return fmt.Errorf("%s: %w", pkg, err)
			}
			args[i] = renamed
		}
		return Errorf(pkg, e.format, args...)
	}
	return fmt.Errorf("%s: %w", pkg, err)
}

// Annotate returns err with the note note gives for each Path it names
// after that path, in parentheses, for a reader who knows the field by
// another name; note returns "" for a path to leave as it is. An error
// Errorf didn't make is returned unchanged. As for Rename, the errors
// err wraps are the same.
func Annotate(err error, note func(Path) string) error {
	e, ok := asError(err)
	if !ok {
		return err
	}
	args := slices.Clone(e.args)
	for i, arg := range args {
		p, isPath := arg.(Path)
		if !isPath {
			continue
		}
		if n := note(p); n != "" {
			args[i] = p + Path(" ("+n+")")
		}
	}
	return Errorf(e.pkg, e.format, args...)
}

// Renames returns a rename function for Rename that renames a path
// under one of renames' keys (the key itself, or the key followed by
// ".", "[" or ": " and more) to the same path under that key's value,
// the longest key matching. A path under none isn't renamed (ok false).
func Renames(renames map[Path]Path) func(Path) (Path, bool) {
	return func(p Path) (Path, bool) {
		var from, to Path
		found := false
		for k, v := range renames {
			if under(p, k) && (!found || len(k) > len(from)) {
				from, to, found = k, v, true
			}
		}
		if !found {
			return "", false
		}
		return to + p[len(from):], true
	}
}

// under reports whether p is key, or a path within it.
func under(p, key Path) bool {
	rest, ok := strings.CutPrefix(string(p), string(key))
	return ok && (rest == "" || rest[0] == '.' || rest[0] == '[' || strings.HasPrefix(rest, ": "))
}
