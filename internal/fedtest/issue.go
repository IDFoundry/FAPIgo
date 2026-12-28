package fedtest

import (
	"context"
	"crypto"
	"encoding/json"
	"testing"
	"time"

	fapi "go.idfoundry.dev/fapigo"
	"go.idfoundry.dev/fapigo/federation"
	"go.idfoundry.dev/fapigo/keys"
)

// Statement is one valid Entity Statement for Issue to issue: an Entity
// Configuration when Issuer equals Subject, a Subordinate Statement
// otherwise.
type Statement struct {
	// Signer, Algorithm and KeyID are the issuer's federation signing
	// key, the algorithm it signs with and its kid.
	Signer    crypto.Signer
	Algorithm fapi.SignatureAlgorithm
	KeyID     string

	Issuer, Subject string

	// Now is the statement's "iat", and Lifetime how long after it the
	// statement expires.
	Now      time.Time
	Lifetime time.Duration

	// JWKS is the subject's federation keys. A Subordinate Statement
	// needs it. An Entity Configuration publishes its signing key, as
	// federation.SelfIssuer does, so there JWKS may be left out, and
	// when given must hold exactly that key under KeyID: use Sign for an
	// Entity Configuration that publishes anything else.
	JWKS json.RawMessage

	// Metadata is the "metadata" claim, by Entity Type.
	Metadata map[string]json.RawMessage

	// AuthorityHints, TrustMarks and TrustMarkIssuers are claims of an
	// Entity Configuration only.
	AuthorityHints   []string
	TrustMarks       []federation.RawTrustMark
	TrustMarkIssuers map[string][]string

	// MetadataPolicy, MetadataPolicyCritical, Constraints and
	// SourceEndpoint are claims of a Subordinate Statement only.
	MetadataPolicy         federation.MetadataPolicy
	MetadataPolicyCritical []string
	Constraints            *federation.Constraints
	SourceEndpoint         string
}

// issueFailed reports an error from one of the issuers Issue builds or
// signs with.
const issueFailed = "fedtest.Issue: %v"

// Issue returns s issued by federation's own issuers: a SelfIssuer's
// Entity Configuration when s.Issuer equals s.Subject, and a
// SubordinateIssuer's Subordinate Statement otherwise. It fails t when
// they refuse s, or when s sets a claim the kind of statement it is
// can't carry.
func Issue(t testing.TB, s Statement) string {
	t.Helper()
	deps := issuerKeys(t, s.Signer, s.Algorithm, s.KeyID)
	clock := at(s.Now)
	if s.Issuer != s.Subject {
		if s.AuthorityHints != nil || s.TrustMarks != nil || s.TrustMarkIssuers != nil {
			t.Fatalf("fedtest.Issue: authority hints, Trust Marks and Trust Mark issuers are an Entity Configuration's, and %s isn't %s", s.Issuer, s.Subject)
		}
		issuer, err := federation.NewSubordinateIssuer(
			federation.SubordinateIssueConfig{EntityID: s.Issuer, Lifetime: s.Lifetime, Algorithm: s.Algorithm},
			federation.SubordinateIssueDependencies{Keys: deps, Clock: clock})
		if err != nil {
			t.Fatalf(issueFailed, err)
		}
		token, err := issuer.SubordinateStatement(context.Background(), federation.SubordinateStatementParams{
			Subject: s.Subject, JWKS: s.JWKS, Metadata: s.Metadata,
			MetadataPolicy: s.MetadataPolicy, MetadataPolicyCritical: s.MetadataPolicyCritical,
			Constraints: s.Constraints, SourceEndpoint: s.SourceEndpoint,
		})
		if err != nil {
			t.Fatalf(issueFailed, err)
		}
		return token
	}
	if s.MetadataPolicy != nil || s.MetadataPolicyCritical != nil || s.Constraints != nil || s.SourceEndpoint != "" {
		t.Fatalf("fedtest.Issue: a metadata policy, constraints and a source endpoint are a Subordinate Statement's, and %s is issuer and subject", s.Issuer)
	}
	if s.JWKS != nil {
		requireOnlySigningKey(t, s)
	}
	issuer, err := federation.NewSelfIssuer(
		federation.SelfIssueConfig{
			EntityID: s.Issuer, AuthorityHints: s.AuthorityHints, TrustMarkIssuers: s.TrustMarkIssuers,
			Lifetime: s.Lifetime, Algorithm: s.Algorithm,
		},
		federation.SelfIssueDependencies{Keys: deps, Clock: clock})
	if err != nil {
		t.Fatalf(issueFailed, err)
	}
	token, err := issuer.EntityConfiguration(context.Background(), federation.EntityConfigurationParams{Metadata: s.Metadata, TrustMarks: s.TrustMarks})
	if err != nil {
		t.Fatalf(issueFailed, err)
	}
	return token
}

// requireOnlySigningKey fails t unless s.JWKS, an Entity
// Configuration's, holds exactly s's signing key under s.KeyID: what
// the SelfIssuer publishes whatever s.JWKS says.
func requireOnlySigningKey(t testing.TB, s Statement) {
	t.Helper()
	published := JWT{Claims: map[string]json.RawMessage{"jwks": s.JWKS}}.Keys(t)
	public, ok := s.Signer.Public().(interface{ Equal(crypto.PublicKey) bool })
	if len(published) != 1 || published[0].KeyID != s.KeyID || !ok || !public.Equal(published[0].PublicKey) {
		t.Fatalf("fedtest.Issue: the Entity Configuration of %s is to publish a jwks other than its signing key %q, which federation.SelfIssuer doesn't: build it with fedtest.Sign", s.Issuer, s.KeyID)
	}
}

// TrustMark is one valid Trust Mark for IssueTrustMark to issue.
type TrustMark struct {
	// Signer, Algorithm and KeyID are the Trust Mark Issuer's federation
	// signing key, the algorithm it signs with and its kid.
	Signer    crypto.Signer
	Algorithm fapi.SignatureAlgorithm
	KeyID     string

	Issuer, Subject, TrustMarkType string

	// Now is the Trust Mark's "iat". Lifetime is how long after it the
	// Trust Mark expires: zero for one that doesn't.
	Now      time.Time
	Lifetime time.Duration
}

// IssueTrustMark returns m issued by a federation.TrustMarkIssuer,
// failing t when it refuses m.
func IssueTrustMark(t testing.TB, m TrustMark) string {
	t.Helper()
	issuer, err := federation.NewTrustMarkIssuer(
		federation.TrustMarkIssueConfig{EntityID: m.Issuer, Algorithm: m.Algorithm},
		federation.TrustMarkIssueDependencies{Keys: issuerKeys(t, m.Signer, m.Algorithm, m.KeyID), Clock: at(m.Now)})
	if err != nil {
		t.Fatalf("fedtest.IssueTrustMark: %v", err)
	}
	token, err := issuer.TrustMark(context.Background(), federation.TrustMarkParams{Subject: m.Subject, TrustMarkType: m.TrustMarkType, Lifetime: m.Lifetime})
	if err != nil {
		t.Fatalf("fedtest.IssueTrustMark: %v", err)
	}
	return token
}

// TrustMarks is the JWT's "trust_marks" claim, an Entity
// Configuration's own, in order, or nil when it has none.
func (j JWT) TrustMarks(t testing.TB) []federation.RawTrustMark {
	t.Helper()
	if _, ok := j.Claims["trust_marks"]; !ok {
		return nil
	}
	var entries []struct {
		TrustMarkType string `json:"trust_mark_type"`
		TrustMark     string `json:"trust_mark"`
	}
	j.Decode(t, "trust_marks", &entries)
	marks := make([]federation.RawTrustMark, len(entries))
	for i, e := range entries {
		marks[i] = federation.RawTrustMark{TrustMarkType: e.TrustMarkType, TrustMark: e.TrustMark}
	}
	return marks
}

// issuerKeys is a key manager holding signer as the federation signing
// key of algorithm under keyID, which is how an issuer of package
// federation takes its key.
func issuerKeys(t testing.TB, signer crypto.Signer, algorithm fapi.SignatureAlgorithm, keyID string) keys.KeyManager {
	t.Helper()
	manager, err := keys.NewKeyManagerFromSigners([]keys.SignerSpec{
		{Purpose: keys.FederationEntitySigning, Algorithm: algorithm, Signer: keys.HoldSigner(signer), KeyID: keyID},
	})
	if err != nil {
		t.Fatalf("fedtest: a key manager over the issuer's key: %v", err)
	}
	return manager
}

// at is a federation.Clock that stands still.
type at time.Time

func (a at) Now() time.Time { return time.Time(a) }
