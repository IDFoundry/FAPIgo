package client_test

import (
	"context"
	"strings"
	"sync"
	"testing"
	"time"

	fapi "go.idfoundry.dev/fapigo"
	"go.idfoundry.dev/fapigo/client"
	"go.idfoundry.dev/fapigo/keys"
)

// recordingIssuerKeys is a fakeIssuerKeySource that records every
// request it's asked.
type recordingIssuerKeys struct {
	*fakeIssuerKeySource
	mu       sync.Mutex
	requests []keys.IssuerKeyRequest
}

func (r *recordingIssuerKeys) ResolveIssuerKeys(ctx context.Context, req keys.IssuerKeyRequest) (keys.IssuerKeySet, error) {
	r.mu.Lock()
	r.requests = append(r.requests, req)
	r.mu.Unlock()
	return r.fakeIssuerKeySource.ResolveIssuerKeys(ctx, req)
}

// algorithmsAsked returns the algorithms r was asked keys for under
// purpose, in order.
func (r *recordingIssuerKeys) algorithmsAsked(purpose keys.IssuerVerificationPurpose) []fapi.SignatureAlgorithm {
	r.mu.Lock()
	defer r.mu.Unlock()
	var algs []fapi.SignatureAlgorithm
	for _, req := range r.requests {
		if req.Purpose == purpose {
			algs = append(algs, req.Algorithm)
		}
	}
	return algs
}

// recordIssuerKeys wraps deps.IssuerKeys, a *fakeIssuerKeySource, in a
// recordingIssuerKeys it stores in *into.
func recordIssuerKeys(t *testing.T, deps *client.Dependencies, into **recordingIssuerKeys) {
	t.Helper()
	fake, ok := deps.IssuerKeys.(*fakeIssuerKeySource)
	if !ok {
		t.Fatalf("deps.IssuerKeys is %T, want *fakeIssuerKeySource", deps.IssuerKeys)
	}
	*into = &recordingIssuerKeys{fakeIssuerKeySource: fake}
	deps.IssuerKeys = *into
}

// TestIDTokenAlgorithmsAcceptsListedAlgorithm: with IDTokenAlgorithms
// set, an ID token signed with any listed algorithm is accepted, not
// only IDToken's, and verified under the algorithm it was signed with:
// the issuer key is resolved for it.
func TestIDTokenAlgorithmsAcceptsListedAlgorithm(t *testing.T) {
	var rec *recordingIssuerKeys
	c, as, _ := newTestClientWith(t, false, func(cfg *client.Config, deps *client.Dependencies) {
		cfg.Algorithms.IDToken = fapi.PS256
		cfg.Algorithms.IDTokenAlgorithms = []fapi.SignatureAlgorithm{fapi.PS256, fapi.ES256}
		recordIssuerKeys(t, deps, &rec)
	})
	if err := completeAuthorization(t, c, as); err != nil {
		t.Fatalf("CompleteAuthorization: %v", err)
	}
	if got := rec.algorithmsAsked(keys.IDTokenVerification); len(got) != 1 || got[0] != fapi.ES256 {
		t.Errorf("ID token keys resolved for %v, want [ES256]", got)
	}
}

// TestIDTokenAlgorithmsRefusesUnlistedAlgorithm: an ID token signed
// with an algorithm IDTokenAlgorithms doesn't list is refused, naming
// the list, before any issuer key is resolved, although the issuer has
// a key for it.
func TestIDTokenAlgorithmsRefusesUnlistedAlgorithm(t *testing.T) {
	var rec *recordingIssuerKeys
	c, as, _ := newTestClientWith(t, false, func(cfg *client.Config, deps *client.Dependencies) {
		cfg.Algorithms.IDToken = fapi.PS256
		cfg.Algorithms.IDTokenAlgorithms = []fapi.SignatureAlgorithm{fapi.PS256, fapi.EdDSA}
		recordIssuerKeys(t, deps, &rec)
	})
	assertNamesAlgorithms(t, completeAuthorization(t, c, as), "ID token is signed with ES256, which Config.Algorithms.IDTokenAlgorithms [PS256 EdDSA] doesn't list")
	if got := rec.algorithmsAsked(keys.IDTokenVerification); len(got) != 0 {
		t.Errorf("ID token keys resolved for %v, want none", got)
	}
}

// TestJARMAlgorithmsAcceptsListedAlgorithm is the JARM counterpart of
// TestIDTokenAlgorithmsAcceptsListedAlgorithm.
func TestJARMAlgorithmsAcceptsListedAlgorithm(t *testing.T) {
	var rec *recordingIssuerKeys
	c, as, _ := newTestClientWith(t, true, func(cfg *client.Config, deps *client.Dependencies) {
		cfg.Algorithms.JARM = fapi.PS256
		cfg.Algorithms.JARMAlgorithms = []fapi.SignatureAlgorithm{fapi.PS256, fapi.ES256}
		recordIssuerKeys(t, deps, &rec)
	})
	if err := completeAuthorization(t, c, as); err != nil {
		t.Fatalf("CompleteAuthorization: %v", err)
	}
	if got := rec.algorithmsAsked(keys.JARMVerification); len(got) != 1 || got[0] != fapi.ES256 {
		t.Errorf("JARM keys resolved for %v, want [ES256]", got)
	}
}

// TestJARMAlgorithmsRefusesUnlistedAlgorithm is the JARM counterpart of
// TestIDTokenAlgorithmsRefusesUnlistedAlgorithm.
func TestJARMAlgorithmsRefusesUnlistedAlgorithm(t *testing.T) {
	var rec *recordingIssuerKeys
	c, as, _ := newTestClientWith(t, true, func(cfg *client.Config, deps *client.Dependencies) {
		cfg.Algorithms.JARM = fapi.PS256
		cfg.Algorithms.JARMAlgorithms = []fapi.SignatureAlgorithm{fapi.PS256}
		recordIssuerKeys(t, deps, &rec)
	})
	assertNamesAlgorithms(t, completeAuthorization(t, c, as), "authorization response is signed with ES256, which Config.Algorithms.JARMAlgorithms [PS256] doesn't list")
	if got := rec.algorithmsAsked(keys.JARMVerification); len(got) != 0 {
		t.Errorf("JARM keys resolved for %v, want none", got)
	}
}

// TestNewRefusesInvalidAcceptedAlgorithms: New refuses an
// IDTokenAlgorithms or JARMAlgorithms list with an entry that isn't an
// algorithm, an entry listed twice, or that leaves out its single
// counterpart.
func TestNewRefusesInvalidAcceptedAlgorithms(t *testing.T) {
	for _, tc := range []struct {
		name   string
		mutate func(*client.Algorithms)
		want   string
	}{
		{"id token: not an algorithm", func(a *client.Algorithms) {
			a.IDTokenAlgorithms = []fapi.SignatureAlgorithm{fapi.ES256, 0}
		}, "Config.Algorithms.IDTokenAlgorithms[1] is not a signature algorithm"},
		{"id token: repeated", func(a *client.Algorithms) {
			a.IDTokenAlgorithms = []fapi.SignatureAlgorithm{fapi.ES256, fapi.PS256, fapi.ES256}
		}, "Config.Algorithms.IDTokenAlgorithms lists ES256 twice"},
		{"id token: leaves out IDToken", func(a *client.Algorithms) {
			a.IDTokenAlgorithms = []fapi.SignatureAlgorithm{fapi.PS256}
		}, "Config.Algorithms.IDToken must be one of Config.Algorithms.IDTokenAlgorithms [PS256]"},
		{"jarm: not an algorithm", func(a *client.Algorithms) {
			a.JARMAlgorithms = []fapi.SignatureAlgorithm{0}
		}, "Config.Algorithms.JARMAlgorithms[0] is not a signature algorithm"},
		{"jarm: repeated", func(a *client.Algorithms) {
			a.JARMAlgorithms = []fapi.SignatureAlgorithm{fapi.ES256, fapi.ES256}
		}, "Config.Algorithms.JARMAlgorithms lists ES256 twice"},
		{"jarm: leaves out JARM", func(a *client.Algorithms) {
			a.JARMAlgorithms = []fapi.SignatureAlgorithm{fapi.PS256, fapi.EdDSA}
		}, "Config.Algorithms.JARM must be one of Config.Algorithms.JARMAlgorithms [PS256 EdDSA]"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := validConfig(t)
			cfg.Profile = client.ProfileFAPISecurityWithMessageSigning
			cfg.Algorithms.RequestObject = fapi.ES256
			cfg.Algorithms.JARM = fapi.ES256
			cfg.Limits.RequestObjectLifetime = time.Minute
			cfg.Limits.MaxJARMResponseLifetime = time.Minute
			if _, err := client.New(cfg, validDependencies(t)); err != nil {
				t.Fatalf("New before the change: %v", err)
			}
			tc.mutate(&cfg.Algorithms)
			_, err := client.New(cfg, validDependencies(t))
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("New = %v, want an error saying %q", err, tc.want)
			}
		})
	}
}

// TestSupportsAlgorithmsIgnoresAcceptedLists: SupportsAlgorithms checks
// IDToken and JARM, never the algorithms IDTokenAlgorithms and
// JARMAlgorithms add, which the issuer may not advertise yet.
func TestSupportsAlgorithmsIgnoresAcceptedLists(t *testing.T) {
	d := client.DiscoveredMetadata{
		IDTokenAlgorithms: []fapi.SignatureAlgorithm{fapi.ES256},
		JARMAlgorithms:    []fapi.SignatureAlgorithm{fapi.ES256},
	}
	err := d.SupportsAlgorithms(client.Algorithms{
		IDToken: fapi.ES256, IDTokenAlgorithms: []fapi.SignatureAlgorithm{fapi.ES256, fapi.PS256},
		JARM: fapi.ES256, JARMAlgorithms: []fapi.SignatureAlgorithm{fapi.ES256, fapi.PS256},
	})
	if err != nil {
		t.Errorf("SupportsAlgorithms = %v, want nil", err)
	}
}
