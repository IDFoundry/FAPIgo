package federation_test

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"encoding/json"
	"errors"
	"io"
	"slices"
	"testing"
	"time"

	fapi "go.idfoundry.dev/fapigo"
	"go.idfoundry.dev/fapigo/federation"
	"go.idfoundry.dev/fapigo/keys"
)

// issuingContextKey marks the context a test issues under.
type issuingContextKey struct{}

// contextSigner is a keys.ContextSigner over a key: it records the
// contexts it signed under, and how often Sign was called instead.
type contextSigner struct {
	crypto.Signer
	under     []context.Context
	plainSign int
}

func (s *contextSigner) Sign(random io.Reader, digest []byte, opts crypto.SignerOpts) ([]byte, error) {
	s.plainSign++
	return s.Signer.Sign(random, digest, opts)
}

func (s *contextSigner) SignContext(ctx context.Context, random io.Reader, digest []byte, opts crypto.SignerOpts) ([]byte, error) {
	s.under = append(s.under, ctx)
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return s.Signer.Sign(random, digest, opts)
}

// TestIssuersSignUnderTheContext: every issuing method hands its context
// to its key manager, for the key and for the signature, so a KMS call
// behind either can be cancelled: a signer that takes a context sees
// the caller's, never signs without one, and a cancelled context fails
// the call with context.Canceled. Each asks for the federation signing
// key of its configured algorithm, and for nothing else.
func TestIssuersSignUnderTheContext(t *testing.T) {
	key := generateKey(t)
	signer := &contextSigner{Signer: key}
	manager := &scriptedKeys{KeyManager: issuerKeys(t, signer, fapi.ES256, "k1")}
	for name, issue := range issuingCalls(t, manager, key) {
		t.Run(name, func(t *testing.T) {
			signer.under, signer.plainSign = nil, 0
			manager.publicKeyContexts, manager.signContexts, manager.purposes, manager.algorithms = nil, nil, nil, nil
			ctx := context.WithValue(context.Background(), issuingContextKey{}, name)
			if _, err := issue(ctx); err != nil {
				t.Fatalf("issuing: %v", err)
			}
			if signer.plainSign != 0 || len(signer.under) != 1 {
				t.Fatalf("signed %d times under a context and %d times without one, want once under one", len(signer.under), signer.plainSign)
			}
			checkAskedUnder(t, manager, name, signer.under)

			cancelled, cancel := context.WithCancel(ctx)
			cancel()
			if token, err := issue(cancelled); !errors.Is(err, context.Canceled) {
				t.Fatalf("issuing under a cancelled context = %q, %v, want context.Canceled", token, err)
			}
		})
	}
}

// checkAskedUnder fails t unless manager was asked for its key and to
// sign once, every time for the ES256 federation signing key, and each
// of those calls and the signer's (signed) carried the context of the
// issuing call name.
func checkAskedUnder(t *testing.T, manager *scriptedKeys, name string, signed []context.Context) {
	t.Helper()
	if len(manager.publicKeyContexts) == 0 || len(manager.signContexts) != 1 {
		t.Fatalf("the key manager was asked for its key %d times and to sign %d times, want at least once and once", len(manager.publicKeyContexts), len(manager.signContexts))
	}
	for _, got := range slices.Concat(signed, manager.publicKeyContexts, manager.signContexts) {
		if got, _ := got.Value(issuingContextKey{}).(string); got != name {
			t.Fatalf("the key manager's context carries %q, want the caller's (%q)", got, name)
		}
	}
	for i, purpose := range manager.purposes {
		if purpose != keys.FederationEntitySigning || manager.algorithms[i] != fapi.ES256 {
			t.Fatalf("the key manager was asked for %v at %v, want %v at ES256", purpose, manager.algorithms[i], keys.FederationEntitySigning)
		}
	}
}

// issuingCalls builds each issuer over manager, whose current ES256
// federation key is key, and returns one call of every method that
// signs, by name.
func issuingCalls(t *testing.T, manager keys.KeyManager, key *ecdsa.PrivateKey) map[string]func(context.Context) (string, error) {
	t.Helper()
	const (
		id       = "https://ta.example.org"
		subject  = "https://rp.example.org"
		markType = "https://ta.example.org/marks/member"
	)
	jwks := jwksFor(t, "subject-key", key)
	clock := fixedClock{now: time.Now()}
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatalf("building an issuer: %v", err)
		}
	}

	self, err := federation.NewSelfIssuer(federation.SelfIssueConfig{EntityID: id, Lifetime: time.Hour, Algorithm: fapi.ES256},
		federation.SelfIssueDependencies{Keys: manager, Clock: clock})
	must(err)
	subordinates, err := federation.NewSubordinateIssuer(federation.SubordinateIssueConfig{EntityID: id, Lifetime: time.Hour, Algorithm: fapi.ES256},
		federation.SubordinateIssueDependencies{Keys: manager, Clock: clock})
	must(err)
	marks, err := federation.NewTrustMarkIssuer(federation.TrustMarkIssueConfig{EntityID: id, Algorithm: fapi.ES256},
		federation.TrustMarkIssueDependencies{Keys: manager, Clock: clock})
	must(err)
	resolves, err := federation.NewResolveIssuer(federation.ResolveIssueConfig{EntityID: id, Algorithm: fapi.ES256},
		federation.ResolveIssueDependencies{Keys: manager, Clock: clock})
	must(err)
	historical, err := federation.NewHistoricalKeysIssuer(federation.HistoricalKeysIssueConfig{EntityID: id, Algorithm: fapi.ES256},
		federation.HistoricalKeysIssueDependencies{Keys: manager, Clock: clock})
	must(err)
	resolved := federation.NewResolvedEntityForTest(federation.ResolvedEntityFields{
		EntityID: subject, TrustAnchor: id, Tokens: []string{"a.b.c"},
		Metadata:  map[string]json.RawMessage{"federation_entity": json.RawMessage(`{}`)},
		ExpiresAt: clock.now.Add(time.Hour),
	})

	return map[string]func(context.Context) (string, error){
		"SelfIssuer.EntityConfiguration": func(ctx context.Context) (string, error) {
			return self.EntityConfiguration(ctx, federation.EntityConfigurationParams{})
		},
		"SubordinateIssuer.SubordinateStatement": func(ctx context.Context) (string, error) {
			return subordinates.SubordinateStatement(ctx, federation.SubordinateStatementParams{Subject: subject, JWKS: jwks})
		},
		"TrustMarkIssuer.TrustMark": func(ctx context.Context) (string, error) {
			return marks.TrustMark(ctx, federation.TrustMarkParams{Subject: subject, TrustMarkType: markType, Lifetime: time.Hour})
		},
		"TrustMarkIssuer.Delegation": func(ctx context.Context) (string, error) {
			return marks.Delegation(ctx, federation.DelegationParams{Subject: subject, TrustMarkType: markType})
		},
		"TrustMarkIssuer.StatusResponse": func(ctx context.Context) (string, error) {
			return marks.StatusResponse(ctx, federation.StatusResponseParams{TrustMark: "a.b.c", Status: federation.TrustMarkStatusActive})
		},
		"ResolveIssuer.Response": func(ctx context.Context) (string, error) {
			return resolves.Response(ctx, federation.ResolveResponseParams{Resolved: resolved, TrustAnchors: []string{id}})
		},
		"HistoricalKeysIssuer.Response": func(ctx context.Context) (string, error) {
			return historical.Response(ctx, nil)
		},
	}
}
