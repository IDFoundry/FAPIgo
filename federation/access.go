package federation

import (
	"context"
	"time"

	"go.idfoundry.dev/fapigo/internal/fedaccess"
	intfed "go.idfoundry.dev/fapigo/internal/federation"
)

// Automatic client registration lives outside this package
// (internal/fedregistration, wired by package server) and needs two
// things this package keeps out of its API: a Resolver's limits, and
// the metadata policy an entity was resolved with. It reaches them
// through internal/fedaccess, which this sets up.
func init() {
	fedaccess.ResolverInternalsOf = func(resolver any) fedaccess.ResolverInternals {
		return resolverInternals{resolver: resolver.(*Resolver)}
	}
	fedaccess.ResolvedPolicy = func(resolved any) intfed.MetadataPolicy {
		return resolved.(ResolvedEntity).policy
	}
}

// resolverInternals is a Resolver as fedaccess.ResolverInternals.
type resolverInternals struct {
	resolver *Resolver
}

func (i resolverInternals) WithResolutionDeadline(ctx context.Context) (context.Context, context.CancelFunc) {
	return i.resolver.withResolutionDeadline(ctx)
}

func (i resolverInternals) CheckChainUnexpired(subjectID string, expiresAt, now time.Time) error {
	return i.resolver.checkChainUnexpired(subjectID, expiresAt, now)
}

func (i resolverInternals) ExtensionAlgorithms() bool {
	return i.resolver.cfg.ExtensionAlgorithms
}
