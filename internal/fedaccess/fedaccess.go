// Package fedaccess is what package federation and this module's
// automatic client registration (internal/fedregistration) share
// outside federation's API: a Resolver's limits, the metadata policy an
// entity was resolved with, and how an Entity Identifier is quoted in an
// error.
//
// Automatic registration imports package federation, so federation
// can't import it back, and it is no part of federation's API either.
// Package federation sets ResolverInternalsOf and ResolvedPolicy when it
// is initialized: importing federation, which naming a Resolver takes,
// is all a caller needs.
package fedaccess

import (
	"context"
	"strconv"
	"time"
	"unicode/utf8"

	intfed "go.idfoundry.dev/fapigo/internal/federation"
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

// ResolvedPolicy returns the metadata policy resolved, which must be a
// federation.ResolvedEntity, was resolved with: every superior's,
// merged (OpenID Federation 1.0 §6.1.4.1), and nil for a Trust Anchor
// resolved as itself. It panics for anything else. The policy is the
// ResolvedEntity's own, not a copy: read it only. Set by package
// federation.
var ResolvedPolicy func(resolved any) intfed.MetadataPolicy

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
