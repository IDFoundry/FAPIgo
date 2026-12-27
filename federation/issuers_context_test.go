package federation_test

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"encoding/json"
	"errors"
	"io"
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
// to a signer that takes one, so a KMS call behind it can be cancelled:
// the signer sees the caller's context, never signs without one, and a
// cancelled context fails the call with context.Canceled.
func TestIssuersSignUnderTheContext(t *testing.T) {
	signer := &contextSigner{Signer: generateKey(t)}
	for name, issue := range issuingCalls(t, signer) {
		t.Run(name, func(t *testing.T) {
			signer.under, signer.plainSign = nil, 0
			ctx := context.WithValue(context.Background(), issuingContextKey{}, name)
			if _, err := issue(ctx); err != nil {
				t.Fatalf("issuing: %v", err)
			}
			if signer.plainSign != 0 || len(signer.under) != 1 {
				t.Fatalf("signed %d times under a context and %d times without one, want once under one", len(signer.under), signer.plainSign)
			}
			if got, _ := signer.under[0].Value(issuingContextKey{}).(string); got != name {
				t.Fatalf("the signer's context carries %q, want the caller's (%q)", got, name)
			}

			cancelled, cancel := context.WithCancel(ctx)
			cancel()
			if token, err := issue(cancelled); !errors.Is(err, context.Canceled) {
				t.Fatalf("issuing under a cancelled context = %q, %v, want context.Canceled", token, err)
			}
		})
	}
}

// issuingCalls builds each issuer over signer and returns one call of
// every method that signs, by name.
func issuingCalls(t *testing.T, signer *contextSigner) map[string]func(context.Context) (string, error) {
	t.Helper()
	const (
		id       = "https://ta.example.org"
		subject  = "https://rp.example.org"
		kid      = "k1"
		markType = "https://ta.example.org/marks/member"
	)
	key, ok := signer.Signer.(*ecdsa.PrivateKey)
	if !ok {
		t.Fatalf("the signer holds a %T, want an *ecdsa.PrivateKey", signer.Signer)
	}
	jwks := jwksFor(t, kid, key)
	handle, clock := keys.HoldSigner(signer), fixedClock{now: time.Now()}
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatalf("building an issuer: %v", err)
		}
	}

	self, err := federation.NewSelfIssuer(federation.SelfIssueConfig{EntityID: id, Lifetime: time.Hour},
		federation.SelfIssueDependencies{Signer: handle, Algorithm: fapi.ES256, KeyID: kid, JWKS: jwks, Clock: clock})
	must(err)
	subordinates, err := federation.NewSubordinateIssuer(federation.SubordinateIssueConfig{EntityID: id, Lifetime: time.Hour},
		federation.SubordinateIssueDependencies{Signer: handle, Algorithm: fapi.ES256, KeyID: kid, Clock: clock})
	must(err)
	marks, err := federation.NewTrustMarkIssuer(federation.TrustMarkIssueConfig{EntityID: id},
		federation.TrustMarkIssueDependencies{Signer: handle, Algorithm: fapi.ES256, KeyID: kid, Clock: clock})
	must(err)
	resolves, err := federation.NewResolveIssuer(federation.ResolveIssueConfig{EntityID: id},
		federation.ResolveIssueDependencies{Signer: handle, Algorithm: fapi.ES256, KeyID: kid, Clock: clock})
	must(err)
	historical, err := federation.NewHistoricalKeysIssuer(federation.HistoricalKeysIssueConfig{EntityID: id},
		federation.HistoricalKeysIssueDependencies{Signer: handle, Algorithm: fapi.ES256, KeyID: kid, Clock: clock})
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
