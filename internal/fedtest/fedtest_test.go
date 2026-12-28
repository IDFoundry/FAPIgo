package fedtest_test

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	fapi "go.idfoundry.dev/fapigo"
	"go.idfoundry.dev/fapigo/federation"
	"go.idfoundry.dev/fapigo/internal/fedtest"
	"go.idfoundry.dev/fapigo/internal/jose"
)

// failing is a testing.TB that records the Fatalf a helper of this
// package ends on, and stops the helper there as the real one does.
type failing struct {
	testing.TB
	message string
}

func (f *failing) Helper() {}

func (f *failing) Fatalf(format string, args ...any) {
	f.message = fmt.Sprintf(format, args...)
	panic(f)
}

// refusal runs check with a testing.TB of its own and returns what it
// failed with, or "" when it didn't.
func refusal(t *testing.T, check func(tb testing.TB)) (message string) {
	t.Helper()
	f := &failing{TB: t}
	defer func() {
		if r := recover(); r != nil {
			if r != f {
				panic(r)
			}
			message = f.message
		}
	}()
	check(f)
	return ""
}

const entity = "https://rp.example.org"

func key(t *testing.T) *ecdsa.PrivateKey {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func jwks(t *testing.T, kid string, k *ecdsa.PrivateKey) json.RawMessage {
	t.Helper()
	jwk, err := jose.NewJWK(&k.PublicKey, fapi.ES256)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := jwk.WithKeyID(kid).MarshalJSON()
	if err != nil {
		t.Fatal(err)
	}
	return json.RawMessage(`{"keys":[` + string(raw) + `]}`)
}

// TestIssueAndVerifiedStatement: what Issue issues through
// federation's issuers is what VerifiedStatement and the JWT's readers
// read back, for an Entity Configuration and a Subordinate Statement.
func TestIssueAndVerifiedStatement(t *testing.T) {
	k, now := key(t), time.Now()
	mark := federation.RawTrustMark{
		TrustMarkType: "https://ta.example.org/marks/member",
		TrustMark: fedtest.IssueTrustMark(t, fedtest.TrustMark{
			Signer: key(t), Algorithm: fapi.ES256, KeyID: "tmi", Issuer: "https://tmi.example.org", Subject: entity,
			TrustMarkType: "https://ta.example.org/marks/member", Now: now,
		}),
	}
	configuration := fedtest.Issue(t, fedtest.Statement{
		Signer: k, Algorithm: fapi.ES256, KeyID: "rp", Issuer: entity, Subject: entity, Now: now, Lifetime: time.Hour,
		JWKS:           jwks(t, "rp", k),
		Metadata:       map[string]json.RawMessage{"openid_relying_party": json.RawMessage(`{"redirect_uris":["https://rp.example.org/cb"]}`)},
		AuthorityHints: []string{"https://ta.example.org"}, TrustMarks: []federation.RawTrustMark{mark},
	})
	policy := fedtest.StatementPolicy{Issuer: entity, Subject: entity, Algorithm: fapi.ES256, Now: now, MaxLifetime: 2 * time.Hour}
	jwt := fedtest.VerifiedStatement(t, configuration, &k.PublicKey, policy)
	if got := jwt.Strings(t, "authority_hints"); len(got) != 1 || got[0] != "https://ta.example.org" {
		t.Errorf("authority_hints = %v", got)
	}
	if got := jwt.TrustMarks(t); len(got) != 1 || got[0] != mark {
		t.Errorf("TrustMarks = %v, want [%v]", got, mark)
	}
	if _, ok := jwt.Metadata(t)["openid_relying_party"]; !ok {
		t.Errorf("Metadata = %v, want the Relying Party's", jwt.Metadata(t))
	}
	if published := jwt.Keys(t); len(published) != 1 || published[0].KeyID != "rp" {
		t.Errorf("Keys = %v, want the signing key alone", published)
	}
	if read := fedtest.ReadStatement(t, configuration); read.String(t, "iss") != entity || read.Header.KeyID != "rp" {
		t.Errorf("ReadStatement = %+v", read)
	}

	subject := key(t)
	subordinate := fedtest.Issue(t, fedtest.Statement{
		Signer: k, Algorithm: fapi.ES256, KeyID: "rp", Issuer: entity, Subject: "https://leaf.example.org", Now: now, Lifetime: time.Hour,
		JWKS:           jwks(t, "leaf", subject),
		MetadataPolicy: federation.MetadataPolicy{"openid_relying_party": {"scope": {"subset_of": json.RawMessage(`["openid"]`)}}},
	})
	about := fedtest.VerifiedStatement(t, subordinate, &k.PublicKey, fedtest.StatementPolicy{
		Issuer: entity, Subject: "https://leaf.example.org", Algorithm: fapi.ES256, Now: now, MaxLifetime: 2 * time.Hour,
	})
	if published := about.Keys(t); len(published) != 1 || published[0].KeyID != "leaf" {
		t.Errorf("the Subordinate Statement's Keys = %v, want the subject's", published)
	}
	if _, ok := about.Claims["metadata_policy"]; !ok {
		t.Error("the Subordinate Statement carries no metadata_policy")
	}
	if got := about.Strings(t, "authority_hints"); got != nil {
		t.Errorf("Strings(an absent claim) = %v, want nil", got)
	}
	if got := about.TrustMarks(t); got != nil || about.Metadata(t) != nil {
		t.Errorf("TrustMarks and Metadata of a statement with neither = %v, %v, want nil", got, about.Metadata(t))
	}
}

// TestVerifiedStatementRefusals: VerifiedStatement fails the test for
// each thing it says it holds a statement to, so a test relying on it
// asserts all of them.
func TestVerifiedStatementRefusals(t *testing.T) {
	k, other, now := key(t), key(t), time.Now()
	policy := fedtest.StatementPolicy{Issuer: entity, Subject: entity, Algorithm: fapi.ES256, Now: now, MaxLifetime: 2 * time.Hour}
	claims := func(edit func(map[string]any)) map[string]any {
		c := map[string]any{"iss": entity, "sub": entity, "iat": now.Unix(), "exp": now.Add(time.Hour).Unix(), "jwks": jwks(t, "rp", k)}
		if edit != nil {
			edit(c)
		}
		return c
	}
	statement := func(c map[string]any) string { return fedtest.SignStatement(t, k, fapi.ES256, "rp", c) }

	if msg := refusal(t, func(tb testing.TB) { fedtest.VerifiedStatement(tb, statement(claims(nil)), &k.PublicKey, policy) }); msg != "" {
		t.Fatalf("a statement that holds to the policy is refused: %s", msg)
	}
	for name, tc := range map[string]struct {
		token  string
		key    *ecdsa.PublicKey
		policy fedtest.StatementPolicy
		want   string
	}{
		"another key":        {statement(claims(nil)), &other.PublicKey, policy, "signature doesn't verify"},
		"another algorithm":  {statement(claims(nil)), &k.PublicKey, fedtest.StatementPolicy{Issuer: entity, Subject: entity, Algorithm: fapi.PS256, Now: now, MaxLifetime: time.Hour}, "signature doesn't verify"},
		"another typ":        {fedtest.Sign(t, k, jose.Header{Algorithm: fapi.ES256, Type: fedtest.TrustMarkType, KeyID: "rp"}, claims(nil)), &k.PublicKey, policy, "typ is"},
		"no kid":             {fedtest.Sign(t, k, jose.Header{Algorithm: fapi.ES256, Type: fedtest.EntityStatementType}, claims(nil)), &k.PublicKey, policy, "names no kid"},
		"another issuer":     {statement(claims(func(c map[string]any) { c["iss"] = "https://other.example.org" })), &k.PublicKey, policy, "iss/sub"},
		"another subject":    {statement(claims(func(c map[string]any) { c["sub"] = "https://other.example.org" })), &k.PublicKey, policy, "iss/sub"},
		"no iss":             {statement(claims(func(c map[string]any) { delete(c, "iss") })), &k.PublicKey, policy, `no "iss" claim`},
		"no exp":             {statement(claims(func(c map[string]any) { delete(c, "exp") })), &k.PublicKey, policy, `no "exp" claim`},
		"no jwks":            {statement(claims(func(c map[string]any) { delete(c, "jwks") })), &k.PublicKey, policy, `no "jwks" claim`},
		"an empty jwks":      {statement(claims(func(c map[string]any) { c["jwks"] = json.RawMessage(`{"keys":[]}`) })), &k.PublicKey, policy, "no usable key"},
		"expired":            {statement(claims(func(c map[string]any) { c["exp"] = now.Add(-time.Minute).Unix() })), &k.PublicKey, policy, "expired"},
		"too long a life":    {statement(claims(func(c map[string]any) { c["exp"] = now.Add(3 * time.Hour).Unix() })), &k.PublicKey, policy, "more than"},
		"issued later":       {statement(claims(func(c map[string]any) { c["iat"] = now.Add(time.Minute).Unix() })), &k.PublicKey, policy, "was issued at"},
		"not a compact JWT":  {"not.a.jwt", &k.PublicKey, policy, "not a compact JWT"},
		"a string for a iat": {statement(claims(func(c map[string]any) { c["iat"] = "now" })), &k.PublicKey, policy, `"iat" claim`},
	} {
		msg := refusal(t, func(tb testing.TB) { fedtest.VerifiedStatement(tb, tc.token, tc.key, tc.policy) })
		if !strings.Contains(msg, tc.want) {
			t.Errorf("%s: VerifiedStatement failed with %q, want it to fail naming %q", name, msg, tc.want)
		}
	}
	// ReadStatement makes the same checks of shape, and none of the
	// signature.
	if msg := refusal(t, func(tb testing.TB) {
		fedtest.ReadStatement(tb, statement(claims(func(c map[string]any) { delete(c, "sub") })))
	}); !strings.Contains(msg, `no "sub" claim`) {
		t.Errorf("ReadStatement(no sub) failed with %q", msg)
	}
}

// TestIssueRefusals: Issue fails the test rather than issue something
// other than what it was asked for.
func TestIssueRefusals(t *testing.T) {
	k, now := key(t), time.Now()
	base := fedtest.Statement{Signer: k, Algorithm: fapi.ES256, KeyID: "rp", Issuer: entity, Subject: entity, Now: now, Lifetime: time.Hour}
	for name, tc := range map[string]struct {
		edit func(*fedtest.Statement)
		want string
	}{
		"an Entity Configuration publishing another key": {func(s *fedtest.Statement) { s.JWKS = jwks(t, "rp", key(t)) }, "build it with fedtest.Sign"},
		"an Entity Configuration with a metadata policy": {func(s *fedtest.Statement) { s.MetadataPolicy = federation.MetadataPolicy{} }, "a Subordinate Statement's"},
		"a Subordinate Statement with authority hints": {func(s *fedtest.Statement) {
			s.Subject, s.JWKS, s.AuthorityHints = "https://leaf.example.org", jwks(t, "leaf", key(t)), []string{entity}
		}, "an Entity Configuration's"},
		"a Subordinate Statement without the subject's keys": {func(s *fedtest.Statement) { s.Subject = "https://leaf.example.org" }, "fedtest.Issue"},
		"no lifetime": {func(s *fedtest.Statement) { s.Lifetime = 0 }, "fedtest.Issue"},
	} {
		s := base
		tc.edit(&s)
		if msg := refusal(t, func(tb testing.TB) { fedtest.Issue(tb, s) }); !strings.Contains(msg, tc.want) {
			t.Errorf("%s: Issue failed with %q, want it to fail naming %q", name, msg, tc.want)
		}
	}
	if msg := refusal(t, func(tb testing.TB) {
		fedtest.IssueTrustMark(tb, fedtest.TrustMark{Signer: k, Algorithm: fapi.ES256, KeyID: "tmi", Issuer: entity, Subject: entity, Now: now})
	}); !strings.Contains(msg, "fedtest.IssueTrustMark") {
		t.Errorf("IssueTrustMark(no type) failed with %q", msg)
	}
}
