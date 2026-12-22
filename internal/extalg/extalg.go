// Package extalg finds a signature algorithm outside FAPI 2.0 in a
// role's configuration, for the ExtensionAlgorithms switch each role's
// config has (server, client, resource, federation): with the switch
// off, New refuses such an algorithm wherever the config names it. It
// also finds an algorithm this module accepts for some purposes only
// (Restricted) anywhere else, which New refuses whatever the switch
// says.
package extalg

import (
	"fmt"
	"reflect"
	"slices"
	"strings"

	fapi "go.idfoundry.dev/fapigo"
	"go.idfoundry.dev/fapigo/internal/fieldpath"
)

// modulePath is this module's path. Find descends only into struct
// types declared under it, so it never walks a foreign type (a
// tls.Config, an x509.CertPool) a config happens to hold.
const modulePath = "go.idfoundry.dev/fapigo"

var algorithmType = reflect.TypeFor[fapi.SignatureAlgorithm]()

// Find returns the path (Algorithms.IDToken[1], say, relative to v's
// own type: a caller names that type in its error) and value of the
// first fapi.SignatureAlgorithm reachable from v that is valid and
// outside FAPI 2.0 (fapi.SignatureAlgorithm.InFAPIProfile): through
// exported struct fields of this module's types, non-nil pointers to
// them, and slices and arrays. found is false when there is none. An
// invalid value isn't reported: each config's own validation refuses
// that with a message of its own.
func Find(v any) (path string, alg fapi.SignatureAlgorithm, found bool) {
	w := walker{match: func(alg fapi.SignatureAlgorithm) bool { return !alg.InFAPIProfile() }, seen: map[uintptr]bool{}}
	return w.find(reflect.ValueOf(v), "")
}

// Restricted reports whether this module accepts alg for client
// assertions, request objects and ID tokens only. ML-DSA-65 and ML-DSA-87
// are, for now: their signatures (3,309 and 4,627 bytes) and AKP public
// keys (1,952 and 2,592 bytes) are measured to fit the POST bodies and
// token responses those travel in, and the relying parties the interop
// suites run accept an AKP key in a JWK Set. DPoP proofs wait on header sizes through proxies, access
// tokens on resource servers, and JARM and UserInfo responses and
// federation statements on a need for them.
func Restricted(alg fapi.SignatureAlgorithm) bool {
	return alg == fapi.MLDSA65 || alg == fapi.MLDSA87
}

// FindRestricted returns the path and value of the first Restricted
// algorithm reachable from v, walked as Find walks it, outside the
// fields allowed names. Each allowed entry is a field's path as Find
// reports one, without an index ("Algorithms.ClientAssertion"), and
// covers everything under it. found is false when there is none.
func FindRestricted(v any, allowed ...string) (path string, alg fapi.SignatureAlgorithm, found bool) {
	w := walker{match: Restricted, allowed: allowed, seen: map[uintptr]bool{}}
	return w.find(reflect.ValueOf(v), "")
}

// walker walks a config for the first valid algorithm match reports,
// skipping the fields allowed names.
type walker struct {
	match   func(fapi.SignatureAlgorithm) bool
	allowed []string
	seen    map[uintptr]bool
}

func (w walker) find(v reflect.Value, path string) (string, fapi.SignatureAlgorithm, bool) {
	if !v.IsValid() {
		return "", 0, false
	}
	if v.Type() == algorithmType {
		// Find reads only exported fields, so the value can be had.
		alg, _ := v.Interface().(fapi.SignatureAlgorithm)
		if alg.IsValid() && w.match(alg) {
			return path, alg, true
		}
		return "", 0, false
	}
	switch v.Kind() {
	case reflect.Pointer:
		if v.IsNil() || !ownType(v.Type().Elem()) || w.seen[v.Pointer()] {
			return "", 0, false
		}
		w.seen[v.Pointer()] = true
		return w.find(v.Elem(), path)
	case reflect.Struct:
		return w.findInStruct(v, path)
	case reflect.Slice, reflect.Array:
		return w.findInList(v, path)
	}
	return "", 0, false
}

// findInStruct is find for a struct: its exported fields, in order, if
// this module declares its type.
func (w walker) findInStruct(v reflect.Value, path string) (string, fapi.SignatureAlgorithm, bool) {
	if !ownType(v.Type()) {
		return "", 0, false
	}
	for i := range v.NumField() {
		field := v.Type().Field(i)
		if !field.IsExported() {
			continue
		}
		fieldPath := join(path, field.Name)
		if slices.Contains(w.allowed, fieldPath) {
			continue
		}
		if p, alg, ok := w.find(v.Field(i), fieldPath); ok {
			return p, alg, true
		}
	}
	return "", 0, false
}

// findInList is find for a slice or array: its elements, in order.
func (w walker) findInList(v reflect.Value, path string) (string, fapi.SignatureAlgorithm, bool) {
	if !mayHold(v.Type().Elem()) {
		return "", 0, false
	}
	for i := range v.Len() {
		if p, alg, ok := w.find(v.Index(i), fmt.Sprintf("%s[%d]", path, i)); ok {
			return p, alg, true
		}
	}
	return "", 0, false
}

// mayHold reports whether a value of type t can be or contain a
// fapi.SignatureAlgorithm Find reports, so a []byte (a JWK Set held as
// json.RawMessage, say) isn't walked byte by byte.
func mayHold(t reflect.Type) bool {
	switch t.Kind() {
	case reflect.Struct, reflect.Pointer, reflect.Slice, reflect.Array:
		return true
	default:
		return t == algorithmType
	}
}

// ownType reports whether t is declared in this module.
func ownType(t reflect.Type) bool {
	return t.PkgPath() == modulePath || strings.HasPrefix(t.PkgPath(), modulePath+"/")
}

func join(path, name string) string {
	if path == "" {
		return name
	}
	return path + "." + name
}

// TypeName is the name of v's type, through any pointers: what a caller
// roots a path Find returns for v at when v is a value set in an
// interface field (JWTAccessTokens, say).
func TypeName(v any) string {
	t := reflect.TypeOf(v)
	for t != nil && t.Kind() == reflect.Pointer {
		t = t.Elem()
	}
	if t == nil {
		return ""
	}
	return t.Name()
}

// Refused is the error a role's New returns for alg at path, with its
// config's ExtensionAlgorithms off. role, the package's name, prefixes
// it ("server"); path is the field's full Go path
// (Config.Algorithms.IDToken[1]), and optIn the switch's
// (Config.ExtensionAlgorithms), both fieldpath.Paths of the error.
func Refused(role, path, optIn string, alg fapi.SignatureAlgorithm) error {
	return fieldpath.Errorf(role, "%v is %v, which FAPI 2.0 Security Profile §5.4.1 doesn't list: set %v to allow it", fieldpath.Path(path), alg, fieldpath.Path(optIn))
}

// RestrictedRefused is the error a role's New returns for alg, a
// Restricted algorithm, at path, the field's full Go path and a
// fieldpath.Path of the error. role, the package's name, prefixes it
// ("server").
func RestrictedRefused(role, path string, alg fapi.SignatureAlgorithm) error {
	return fieldpath.Errorf(role, "%v is %v, which this module accepts for client assertions, request objects and ID tokens only", fieldpath.Path(path), alg)
}
