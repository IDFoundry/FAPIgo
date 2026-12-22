package extension

import (
	"encoding/json"
	"fmt"
	"slices"

	"go.idfoundry.dev/fapigo/internal/claimnames"
)

// Registry is an immutable set of registered Definitions, built once via
// NewRegistry (typically at server startup) and reused to validate every
// incoming request against the same rules.
type Registry struct {
	byName map[string]Registered
}

// NewRegistry validates and indexes defs. It fails if any Definition
// has an empty wire name, if two Definitions share a wire name, if any
// Definition's declared Cardinality does not match its Go type, if any
// Definition leaves Sensitivity unset, if any Sensitive Definition sets
// ReturnInTokenClaims (ErrSensitiveTokenClaim), or if any Definition
// sets ReturnInTokenClaims under a reserved token claim name
// (ErrReservedTokenClaim).
func NewRegistry(defs ...Registered) (*Registry, error) {
	byName := make(map[string]Registered, len(defs))
	for i, d := range defs {
		if err := checkDefinition(i, d); err != nil {
			return nil, err
		}
		if _, exists := byName[d.name()]; exists {
			return nil, definitionError(ErrDuplicateDefinition, d)
		}
		byName[d.name()] = d
	}
	return &Registry{byName: byName}, nil
}

// checkDefinition is NewRegistry's check of one Definition on its own,
// defs[i].
func checkDefinition(i int, d Registered) error {
	if d.name() == "" {
		return fmt.Errorf("extension: NewRegistry: defs[%d].Name is empty", i)
	}
	if !d.cardinalityOK() {
		return definitionError(ErrCardinalityMismatch, d)
	}
	if !d.sensitivityOK() {
		return fmt.Errorf("extension: NewRegistry: defs[%d].Sensitivity is required (NotSensitive or Sensitive), for %q", i, d.name())
	}
	if d.returnInTokenClaims() && d.sensitive() {
		return definitionError(ErrSensitiveTokenClaim, d)
	}
	if d.returnInTokenClaims() && claimnames.ReservedInTokens(claimnames.Client, d.name()) {
		return definitionError(ErrReservedTokenClaim, d)
	}
	return nil
}

// definitionError is NewRegistry's refusal of d, wrapping sentinel and
// naming d.
func definitionError(sentinel error, d Registered) error {
	return fmt.Errorf("%w: %q", sentinel, d.name())
}

// Parse validates params against the registry: every name not present
// in core (the caller's own set of standard protocol parameter names,
// already handled elsewhere) must have a registered Definition to be
// parsed and validated. A name with neither is an unrecognized
// authorization request parameter — RFC 6749 §3.1 and RFC 9126 §2.1
// require an authorization server to accept an otherwise-valid request
// in spite of one (OIDC Core §3.1.2.2 asks the same of an OIDC request),
// so Parse does not fail the request over it. It also does not merely
// tolerate it: Parse deletes the name from params in place before
// returning, so an unrecognized parameter's value never reaches
// storage, an audit sink, or a token claim — "ignored" and "silently
// preserved" are different things, and this package only does the
// former (see doc.go). params is therefore mutated as a side effect;
// callers that need the original request as submitted must copy it
// first. source identifies where params came from (a plain parameter or
// a signed request object), checked against each matching Definition's
// AllowedSources.
//
// This is authorization-request-parameter scoped, not a general
// extensibility stance: an authorization_details array (RFC 9396) is a
// structurally distinct, closed schema validated by RARRegistry.Parse
// instead, which does reject an unknown "type" or unknown JSON member —
// RFC 9396 defines it as a bounded array of typed detail objects, not an
// open parameter list, so RFC 6749 §3.1's rule doesn't apply to it.
func (r *Registry) Parse(params map[string]json.RawMessage, core map[string]struct{}, source Source) (Values, error) {
	var values Values
	for name, raw := range params {
		if _, isCore := core[name]; isCore {
			continue
		}
		def, ok := r.byName[name]
		if !ok {
			delete(params, name)
			continue
		}
		if err := def.validate(raw, source, &values); err != nil {
			return Values{}, err
		}
	}
	return values, nil
}

// Sensitive reports whether the Definition r holds for name is
// Sensitive, and whether r holds one for name at all: for code that
// logs extension values it read back with Get, which must leave a
// Sensitive one out. A name r holds no Definition for is reported as
// neither; Parse drops such a parameter, so no Values it returns holds
// one.
func (r *Registry) Sensitive(name string) (sensitive, registered bool) {
	d, ok := r.byName[name]
	if !ok {
		return false, false
	}
	return d.sensitive(), true
}

// TokenClaimNames returns the wire names of every Definition registered
// with ReturnInTokenClaims — the names under which a validated value
// is copied into issued tokens, for a token issuer to check against the
// claim names it assigns itself.
func (r *Registry) TokenClaimNames() []string {
	var out []string
	for name, d := range r.byName {
		if d.returnInTokenClaims() {
			out = append(out, name)
		}
	}
	slices.Sort(out)
	return out
}

// Definitions returns every Definition r was built with, for use with
// AsParameters.
func (r *Registry) Definitions() []Registered {
	out := make([]Registered, 0, len(r.byName))
	for _, d := range r.byName {
		out = append(out, d)
	}
	return out
}
