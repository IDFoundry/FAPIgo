package federation

import (
	"encoding/json"
	"time"

	fapi "go.idfoundry.dev/fapigo"
)

// CachedChainPosition reports where id's cached registration sits in its
// Trust Chain (see chainPosition), for tests in package federation_test.
func CachedChainPosition(r *AutomaticClientRepository, id fapi.ClientID) (superior, branch string, ok bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	slot, ok := r.cache.entries[id]
	if !ok {
		return "", "", false
	}
	return slot.entry.superior, slot.entry.branch, true
}

// MaxFailedResolutions is maxFailedResolutions, for tests in package
// federation_test.
const MaxFailedResolutions = maxFailedResolutions

// MaxEntityIDBytes is maxEntityIDBytes, for tests in package
// federation_test.
const MaxEntityIDBytes = maxEntityIDBytes

// RetainedStrings returns every string r keeps for the client_ids it
// was asked to resolve: the keys of its in-flight resolutions,
// remembered failures (and their messages) and cached registrations, its
// superiors' lists of those, and each cached registration's own client
// ID and Trust Chain position, for tests in package federation_test.
func RetainedStrings(r *AutomaticClientRepository) []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	var kept []string
	for id := range r.inflight {
		kept = append(kept, string(id))
	}
	for id, failed := range r.failures {
		kept = append(kept, string(id), failed.err.Error())
	}
	for id, slot := range r.cache.entries {
		kept = append(kept, string(id), string(slot.entry.client.ID()), slot.entry.superior, slot.entry.branch)
	}
	for superior, own := range r.cache.bySuperior {
		kept = append(kept, superior)
		for e := own.Front(); e != nil; e = e.Next() {
			kept = append(kept, string(e.Value.(fapi.ClientID)))
		}
	}
	for branch := range r.cache.branchCounts {
		kept = append(kept, branch)
	}
	return kept
}

// ResolutionState is what r holds for its Trust Chain resolutions, for
// tests in package federation_test: how many are running, how many are
// in flight, how many callers wait on id's, and whether a failure is
// remembered for id.
func ResolutionState(r *AutomaticClientRepository, id fapi.ClientID) (running, inflight, waiters int, remembered bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if call, ok := r.inflight[id]; ok {
		waiters = call.waiters
	}
	_, remembered = r.failures[id]
	return r.running, len(r.inflight), waiters, remembered
}

// ResolvedEntityFields is what a test's own ResolvedEntity holds: see
// NewResolvedEntityForTest.
type ResolvedEntityFields struct {
	EntityID         string
	TrustAnchor      string
	Chain            []string
	Metadata         map[string]json.RawMessage
	ExpiresAt        time.Time
	JWKS             json.RawMessage
	TrustMarks       []RawTrustMark
	TrustMarkOwners  map[string]TrustMarkOwner
	TrustMarkIssuers map[string][]string
	Tokens           []string
}

// NewResolvedEntityForTest returns a ResolvedEntity holding f, which no
// Resolver verified, for tests in package federation_test of what a
// ResolvedEntity is handed to. Nothing outside this package's tests can
// build one.
func NewResolvedEntityForTest(f ResolvedEntityFields) ResolvedEntity {
	return ResolvedEntity{
		entityID: f.EntityID, trustAnchor: f.TrustAnchor, chain: f.Chain, metadata: f.Metadata,
		expiresAt: f.ExpiresAt, jwks: f.JWKS, trustMarks: f.TrustMarks,
		trustMarkOwners: f.TrustMarkOwners, trustMarkIssuers: f.TrustMarkIssuers, tokens: f.Tokens,
	}
}

// WithMetadataForTest returns e with its Resolved Metadata replaced, for
// tests in package federation_test.
func WithMetadataForTest(e ResolvedEntity, metadata map[string]json.RawMessage) ResolvedEntity {
	e.metadata = metadata
	return e
}
