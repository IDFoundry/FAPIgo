package federation_test

import (
	"encoding/json"
	"testing"
	"time"

	"go.idfoundry.dev/fapigo/federation"
)

// resolvedSnapshot is everything e returns, as JSON.
func resolvedSnapshot(t *testing.T, e federation.ResolvedEntity) string {
	t.Helper()
	b, err := json.Marshal([]any{
		e.EntityID(), e.TrustAnchor(), e.Chain(), e.Metadata(), e.ExpiresAt(), e.JWKS(),
		e.TrustMarks(), e.TrustMarkOwners(), e.TrustMarkIssuers(), e.Tokens(),
	})
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// TestResolvedEntityReturnsCopies: nothing a ResolvedEntity returns
// reaches back into it, so a caller can't change what was resolved
// before handing the entity to VerifyTrustMark or ResolveIssuer.Response.
func TestResolvedEntityReturnsCopies(t *testing.T) {
	const markType = "https://ta.example.org/marks/member"
	e := federation.NewResolvedEntityForTest(federation.ResolvedEntityFields{
		EntityID: "https://rp.example.org", TrustAnchor: "https://ta.example.org",
		Chain:            []string{"https://rp.example.org", "https://ta.example.org"},
		Metadata:         map[string]json.RawMessage{"openid_relying_party": json.RawMessage(`{"a":1}`)},
		ExpiresAt:        time.Date(2030, 1, 2, 3, 4, 5, 0, time.UTC),
		JWKS:             json.RawMessage(`{"keys":[]}`),
		TrustMarks:       []federation.RawTrustMark{{TrustMarkType: markType, TrustMark: "a.b.c"}},
		TrustMarkOwners:  map[string]federation.TrustMarkOwner{markType: {Subject: "https://owner.example.org", JWKS: json.RawMessage(`{"keys":[]}`)}},
		TrustMarkIssuers: map[string][]string{markType: {"https://issuer.example.org"}},
		Tokens:           []string{"a.b.c", "d.e.f"},
	})
	before := resolvedSnapshot(t, e)

	e.Chain()[0] = "https://changed.example.org"
	metadata := e.Metadata()
	metadata["openid_relying_party"][2] = 'b'
	metadata["openid_provider"] = json.RawMessage(`{}`)
	e.JWKS()[2] = 'x'
	e.TrustMarks()[0].TrustMark = "x.y.z"
	owners := e.TrustMarkOwners()
	owners[markType].JWKS[2] = 'x'
	owners["https://ta.example.org/marks/other"] = federation.TrustMarkOwner{}
	issuers := e.TrustMarkIssuers()
	issuers[markType][0] = "https://changed.example.org"
	issuers["https://ta.example.org/marks/other"] = nil
	e.Tokens()[0] = "x.y.z"

	if after := resolvedSnapshot(t, e); after != before {
		t.Fatalf("the entity changed through what it returned:\n got %s\nwant %s", after, before)
	}
}

// TestResolvedEntityZeroValue: the zero value is no entity, says so, and
// returns nothing.
func TestResolvedEntityZeroValue(t *testing.T) {
	var zero federation.ResolvedEntity
	if !zero.IsZero() {
		t.Fatal("IsZero() = false for the zero value")
	}
	if got := resolvedSnapshot(t, zero); got != `["","",null,null,"0001-01-01T00:00:00Z",null,null,null,null,null]` {
		t.Fatalf("the zero value returns %s, want nothing", got)
	}
	resolved := federation.NewResolvedEntityForTest(federation.ResolvedEntityFields{EntityID: "https://rp.example.org"})
	if resolved.IsZero() {
		t.Fatal("IsZero() = true for an entity with an identifier")
	}
}
