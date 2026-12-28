package federation

import (
	"context"
	"encoding/json"
	"time"

	"go.idfoundry.dev/fapigo/internal/fedaccess"
	intfed "go.idfoundry.dev/fapigo/internal/federation"
)

// Automatic client registration lives outside this package
// (internal/fedregistration, wired by package server) and needs three
// things this package keeps out of its API: a Resolver's limits, the
// metadata policy an entity was resolved with, and what a parameter's
// policy operators let it hold. It reaches them through
// internal/fedaccess, which this sets up.
func init() {
	fedaccess.ResolverInternalsOf = func(resolver any) fedaccess.ResolverInternals {
		return resolverInternals{resolver: resolver.(*Resolver)}
	}
	fedaccess.ResolvedParameterPolicies = func(resolved any, entityType string) map[string]map[string]json.RawMessage {
		params := resolved.(ResolvedEntity).policy[entityType]
		if params == nil {
			return nil
		}
		out := make(map[string]map[string]json.RawMessage, len(params))
		for param, ops := range params {
			out[param] = ops
		}
		return out
	}
	fedaccess.PermittedStrings = func(ops map[string]json.RawMessage) ([]string, bool, error) {
		return intfed.PermittedStrings(ops)
	}
	fedaccess.PermittedArrayStrings = func(ops map[string]json.RawMessage) ([]string, bool, error) {
		return intfed.PermittedArrayStrings(ops)
	}
	fedaccess.PermittedSpaceDelimitedStrings = func(ops map[string]json.RawMessage) ([]string, bool, error) {
		return intfed.PermittedSpaceDelimitedStrings(ops)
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
