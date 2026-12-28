// Package fedaccess is what package federation and this module's
// automatic client registration (internal/fedregistration) share
// outside federation's API: a Resolver's limits, the metadata policy an
// entity was resolved with and what it lets a parameter hold, and how
// an Entity Identifier is quoted in an error.
//
// Automatic registration imports package federation, so federation
// can't import it back, and it is no part of federation's API either.
// Package federation sets the function variables here when it is
// initialized: importing federation, which naming a Resolver takes, is
// all a caller needs. For the same reason nothing here names a type of
// package federation: a metadata parameter's policy operators, a
// federation.PolicyOperators, are passed as the map of operator name to
// JSON operand that type is.
package fedaccess

import (
	"context"
	"encoding/json"
	"strconv"
	"time"
	"unicode/utf8"
)

// ResolverInternals is what automatic registration uses of a
// *federation.Resolver beyond its exported methods.
type ResolverInternals interface {
	// WithResolutionDeadline returns ctx ending, at the latest, the
	// Resolver's Limits.MaxResolutionDuration from now, with the cause
	// Resolve recognizes as its own deadline.
	WithResolutionDeadline(ctx context.Context) (context.Context, context.CancelFunc)

	// CheckChainUnexpired refuses subjectID's Trust Chain, expiring at
	// expiresAt, if it has expired at now by more than the Resolver's
	// Limits.MaxClockSkew.
	CheckChainUnexpired(subjectID string, expiresAt, now time.Time) error

	// ExtensionAlgorithms is the Resolver's Config.ExtensionAlgorithms.
	ExtensionAlgorithms() bool
}

// ResolverInternalsOf returns the ResolverInternals of resolver, which
// must be a non-nil *federation.Resolver: it panics for anything else.
// Set by package federation.
var ResolverInternalsOf func(resolver any) ResolverInternals

// ResolvedParameterPolicies returns the policy operators resolved,
// which must be a federation.ResolvedEntity, was resolved with for
// entityType's metadata, by metadata parameter: every superior's
// policy, merged (OpenID Federation 1.0 §6.1.4.1). It is nil when none
// applies to that Entity Type, as for a Trust Anchor resolved as
// itself, and panics for anything but a ResolvedEntity. Each
// parameter's operators are the ResolvedEntity's own, not a copy: read
// them only. Set by package federation.
var ResolvedParameterPolicies func(resolved any, entityType string) map[string]map[string]json.RawMessage

// PermittedStrings, PermittedArrayStrings and
// PermittedSpaceDelimitedStrings are what ops, the merged policy
// operators for one metadata parameter (as ResolvedParameterPolicies
// returns them), let that parameter hold: a single-valued parameter, an
// array-valued one, and a space-delimited one (scope). constrained is
// false when ops doesn't restrict the parameter. Package federation
// documents each on the function it sets here.
var (
	PermittedStrings               func(ops map[string]json.RawMessage) (permitted []string, constrained bool, err error)
	PermittedArrayStrings          func(ops map[string]json.RawMessage) (permitted []string, constrained bool, err error)
	PermittedSpaceDelimitedStrings func(ops map[string]json.RawMessage) (permitted []string, constrained bool, err error)
)

// MaxQuotedEntityIDBytes bounds how much of an Entity Identifier
// QuoteEntityID quotes: enough for a usual one whole.
const MaxQuotedEntityIDBytes = 128

// QuoteEntityID quotes id for error text, as %q does, cut to its first
// MaxQuotedEntityIDBytes bytes (at a character boundary) and marked "…"
// when longer. Automatic registration resolves whatever client_id a
// caller names, and its errors reach logs and OnResolutionFailure, so
// they quote only this much of it.
func QuoteEntityID(id string) string {
	if len(id) <= MaxQuotedEntityIDBytes {
		return strconv.Quote(id)
	}
	cut := MaxQuotedEntityIDBytes
	for cut > 0 && !utf8.RuneStart(id[cut]) {
		cut--
	}
	return strconv.Quote(id[:cut] + "…")
}
