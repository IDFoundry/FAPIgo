package federation_test

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	fapi "go.idfoundry.dev/fapigo"
	"go.idfoundry.dev/fapigo/federation"
)

func validTrustMarkIssueConfig() federation.TrustMarkIssueConfig {
	return federation.TrustMarkIssueConfig{EntityID: "https://issuer.example.org", Algorithm: fapi.ES256}
}

func validTrustMarkIssueDeps(t *testing.T) federation.TrustMarkIssueDependencies {
	t.Helper()
	return federation.TrustMarkIssueDependencies{
		Keys: issuerKeys(t, generateKey(t), fapi.ES256, "issuer-kid"), Clock: federation.SystemClock{},
	}
}

func TestNewTrustMarkIssuerRejectsInvalidConfig(t *testing.T) {
	validCfg := validTrustMarkIssueConfig()

	cases := map[string]func(*federation.TrustMarkIssueConfig, *federation.TrustMarkIssueDependencies){
		"empty entity ID": func(c *federation.TrustMarkIssueConfig, d *federation.TrustMarkIssueDependencies) {
			c.EntityID = ""
		},
		"non-https entity ID": func(c *federation.TrustMarkIssueConfig, d *federation.TrustMarkIssueDependencies) {
			c.EntityID = "http://issuer.example.org"
		},
		"no algorithm": func(c *federation.TrustMarkIssueConfig, d *federation.TrustMarkIssueDependencies) {
			c.Algorithm = 0
		},
		"nil key manager": func(c *federation.TrustMarkIssueConfig, d *federation.TrustMarkIssueDependencies) {
			d.Keys = nil
		},
		"nil clock": func(c *federation.TrustMarkIssueConfig, d *federation.TrustMarkIssueDependencies) {
			d.Clock = nil
		},
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			cfg := validCfg
			deps := validTrustMarkIssueDeps(t)
			mutate(&cfg, &deps)
			if _, err := federation.NewTrustMarkIssuer(cfg, deps); err == nil {
				t.Fatalf("NewTrustMarkIssuer(%s) = nil error, want error", name)
			}
		})
	}
	if _, err := federation.NewTrustMarkIssuer(validCfg, validTrustMarkIssueDeps(t)); err != nil {
		t.Fatalf("NewTrustMarkIssuer(valid) = %v", err)
	}
}

func TestTrustMarkRoundTrips(t *testing.T) {
	key := generateKey(t)
	now := time.Now()

	i, err := federation.NewTrustMarkIssuer(validTrustMarkIssueConfig(), federation.TrustMarkIssueDependencies{
		Keys: issuerKeys(t, key, fapi.ES256, "issuer-kid"), Clock: fixedClock{now: now},
	})
	if err != nil {
		t.Fatalf("NewTrustMarkIssuer: %v", err)
	}

	token, err := i.TrustMark(context.Background(), federation.TrustMarkParams{
		Subject: "https://rp.example.org", TrustMarkType: "https://federation.example.org/marks/certified",
		Lifetime: time.Hour,
	})
	if err != nil {
		t.Fatalf("TrustMark: %v", err)
	}

	tm, err := federation.ParseTrustMark(token)
	if err != nil {
		t.Fatalf("federation.ParseTrustMark: %v", err)
	}
	if tm.ClaimedIssuer() != "https://issuer.example.org" || tm.ClaimedSubject() != "https://rp.example.org" {
		t.Errorf("iss/sub = %q/%q, want issuer/rp", tm.ClaimedIssuer(), tm.ClaimedSubject())
	}
	if tm.KeyID() != "issuer-kid" {
		t.Errorf("KeyID = %q, want \"issuer-kid\"", tm.KeyID())
	}
	claims, err := tm.Verify(&key.PublicKey, federation.TrustMarkVerifyPolicy{
		ExpectedSubject: "https://rp.example.org", ExpectedTrustMarkType: "https://federation.example.org/marks/certified",
		Algorithm: fapi.ES256, Now: now,
	})
	if err != nil {
		t.Fatalf("Verify: %v", err)
	}
	if claims.ExpiresAt.Unix() != now.Add(time.Hour).Unix() {
		t.Errorf("ExpiresAt = %v, want %v", claims.ExpiresAt, now.Add(time.Hour))
	}
}

func TestTrustMarkRejectsInvalidParams(t *testing.T) {
	i, err := federation.NewTrustMarkIssuer(validTrustMarkIssueConfig(), validTrustMarkIssueDeps(t))
	if err != nil {
		t.Fatalf("NewTrustMarkIssuer: %v", err)
	}
	cases := map[string]federation.TrustMarkParams{
		"empty subject":   {TrustMarkType: "https://federation.example.org/marks/certified"},
		"invalid subject": {Subject: "not-a-url", TrustMarkType: "https://federation.example.org/marks/certified"},
		"empty type":      {Subject: "https://rp.example.org"},
	}
	for name, p := range cases {
		t.Run(name, func(t *testing.T) {
			if _, err := i.TrustMark(context.Background(), p); err == nil {
				t.Fatalf("TrustMark(%s) = nil error, want error", name)
			}
		})
	}
}

func TestTrustMarkIncludesDelegation(t *testing.T) {
	i, err := federation.NewTrustMarkIssuer(validTrustMarkIssueConfig(), validTrustMarkIssueDeps(t))
	if err != nil {
		t.Fatalf("NewTrustMarkIssuer: %v", err)
	}
	token, err := i.TrustMark(context.Background(), federation.TrustMarkParams{
		Subject: "https://rp.example.org", TrustMarkType: "https://federation.example.org/marks/certified",
		Delegation: "a.b.c",
	})
	if err != nil {
		t.Fatalf("TrustMark: %v", err)
	}
	tm, err := federation.ParseTrustMark(token)
	if err != nil {
		t.Fatalf("federation.ParseTrustMark: %v", err)
	}
	if tm.ClaimedDelegation() != "a.b.c" {
		t.Errorf("ClaimedDelegation = %q, want \"a.b.c\"", tm.ClaimedDelegation())
	}
}

func TestDelegationRoundTrips(t *testing.T) {
	key := generateKey(t)
	now := time.Now()

	i, err := federation.NewTrustMarkIssuer(federation.TrustMarkIssueConfig{
		EntityID: "https://owner.example.org", Algorithm: fapi.ES256,
	}, federation.TrustMarkIssueDependencies{
		Keys: issuerKeys(t, key, fapi.ES256, "owner-kid"), Clock: fixedClock{now: now},
	})
	if err != nil {
		t.Fatalf("NewTrustMarkIssuer: %v", err)
	}

	token, err := i.Delegation(context.Background(), federation.DelegationParams{
		Subject: "https://issuer.example.org", TrustMarkType: "https://federation.example.org/marks/certified",
		Lifetime: time.Hour,
	})
	if err != nil {
		t.Fatalf("Delegation: %v", err)
	}

	d, err := federation.ParseTrustMarkDelegation(token)
	if err != nil {
		t.Fatalf("federation.ParseTrustMarkDelegation: %v", err)
	}
	if d.ClaimedIssuer() != "https://owner.example.org" || d.ClaimedSubject() != "https://issuer.example.org" {
		t.Errorf("iss/sub = %q/%q, want owner/issuer", d.ClaimedIssuer(), d.ClaimedSubject())
	}
	if d.KeyID() != "owner-kid" {
		t.Errorf("KeyID = %q, want \"owner-kid\"", d.KeyID())
	}
	claims, err := d.Verify(&key.PublicKey, federation.TrustMarkDelegationVerifyPolicy{
		ExpectedIssuer: "https://owner.example.org", ExpectedSubject: "https://issuer.example.org",
		ExpectedTrustMarkType: "https://federation.example.org/marks/certified",
		Algorithm:             fapi.ES256, Now: now,
	})
	if err != nil {
		t.Fatalf("Verify: %v", err)
	}
	if claims.ExpiresAt.Unix() != now.Add(time.Hour).Unix() {
		t.Errorf("ExpiresAt = %v, want %v", claims.ExpiresAt, now.Add(time.Hour))
	}
}

func TestDelegationRejectsInvalidParams(t *testing.T) {
	i, err := federation.NewTrustMarkIssuer(validTrustMarkIssueConfig(), validTrustMarkIssueDeps(t))
	if err != nil {
		t.Fatalf("NewTrustMarkIssuer: %v", err)
	}
	cases := map[string]federation.DelegationParams{
		"empty subject":     {TrustMarkType: "https://federation.example.org/marks/certified"},
		"invalid subject":   {Subject: "not-a-url", TrustMarkType: "https://federation.example.org/marks/certified"},
		"subject == issuer": {Subject: "https://issuer.example.org", TrustMarkType: "https://federation.example.org/marks/certified"},
		"empty type":        {Subject: "https://delegate.example.org"},
	}
	for name, p := range cases {
		t.Run(name, func(t *testing.T) {
			if _, err := i.Delegation(context.Background(), p); err == nil {
				t.Fatalf("Delegation(%s) = nil error, want error", name)
			}
		})
	}
}

func TestTrustMarkAndDelegationWrapCreateFailure(t *testing.T) {
	// Every input TrustMark/Delegation themselves check is validated
	// before federation.Create{TrustMark,TrustMarkDelegation} is ever
	// called — the way to reach either's own failure path is a key
	// manager that fails to sign (see the identical reasoning in
	// TestSubordinateStatementWrapsCreateFailure).
	failing := errors.New("the HSM is unreachable")
	i, err := federation.NewTrustMarkIssuer(validTrustMarkIssueConfig(), federation.TrustMarkIssueDependencies{
		Keys:  &scriptedKeys{KeyManager: issuerKeys(t, generateKey(t), fapi.ES256, "k"), signErr: failing},
		Clock: federation.SystemClock{},
	})
	if err != nil {
		t.Fatalf("NewTrustMarkIssuer: %v", err)
	}
	_, err = i.TrustMark(context.Background(), federation.TrustMarkParams{
		Subject: "https://rp.example.org", TrustMarkType: "https://federation.example.org/marks/certified",
	})
	if !errors.Is(err, failing) || !strings.Contains(err.Error(), `federation: issue trust mark for "https://rp.example.org"`) {
		t.Fatalf("TrustMark(a key manager that can't sign) = %v, want its error, wrapped with the subject", err)
	}
	_, err = i.Delegation(context.Background(), federation.DelegationParams{
		Subject: "https://delegate.example.org", TrustMarkType: "https://federation.example.org/marks/certified",
	})
	if !errors.Is(err, failing) || !strings.Contains(err.Error(), `federation: issue trust mark delegation for "https://delegate.example.org"`) {
		t.Fatalf("Delegation(a key manager that can't sign) = %v, want its error, wrapped with the subject", err)
	}
	_, err = i.StatusResponse(context.Background(), federation.StatusResponseParams{
		TrustMark: "a.b.c", Status: federation.TrustMarkStatusActive,
	})
	if !errors.Is(err, failing) || !strings.Contains(err.Error(), "federation: issue trust mark status response") {
		t.Fatalf("StatusResponse(a key manager that can't sign) = %v, want its error, wrapped", err)
	}
}

func TestStatusResponseRoundTrips(t *testing.T) {
	key := generateKey(t)
	now := time.Now()

	i, err := federation.NewTrustMarkIssuer(validTrustMarkIssueConfig(), federation.TrustMarkIssueDependencies{
		Keys: issuerKeys(t, key, fapi.ES256, "issuer-kid"), Clock: fixedClock{now: now},
	})
	if err != nil {
		t.Fatalf("NewTrustMarkIssuer: %v", err)
	}

	token, err := i.StatusResponse(context.Background(), federation.StatusResponseParams{
		TrustMark: "a.b.c", Status: federation.TrustMarkStatusRevoked,
	})
	if err != nil {
		t.Fatalf("StatusResponse: %v", err)
	}

	r, err := federation.ParseTrustMarkStatusResponse(token)
	if err != nil {
		t.Fatalf("federation.ParseTrustMarkStatusResponse: %v", err)
	}
	if r.ClaimedIssuer() != "https://issuer.example.org" || r.ClaimedTrustMark() != "a.b.c" {
		t.Errorf("iss/trust_mark = %q/%q", r.ClaimedIssuer(), r.ClaimedTrustMark())
	}
	if r.KeyID() != "issuer-kid" {
		t.Errorf("KeyID = %q, want \"issuer-kid\"", r.KeyID())
	}
	claims, err := r.Verify(&key.PublicKey, federation.TrustMarkStatusResponseVerifyPolicy{
		ExpectedIssuer: "https://issuer.example.org", ExpectedTrustMark: "a.b.c",
		Algorithm: fapi.ES256, Now: now, MaxAge: time.Minute,
	})
	if err != nil {
		t.Fatalf("Verify: %v", err)
	}
	if claims.Status != federation.TrustMarkStatusRevoked {
		t.Errorf("claims.Status = %q, want revoked", claims.Status)
	}
}

func TestStatusResponseRejectsInvalidParams(t *testing.T) {
	i, err := federation.NewTrustMarkIssuer(validTrustMarkIssueConfig(), validTrustMarkIssueDeps(t))
	if err != nil {
		t.Fatalf("NewTrustMarkIssuer: %v", err)
	}
	cases := map[string]federation.StatusResponseParams{
		"empty trust mark": {Status: federation.TrustMarkStatusActive},
		"empty status":     {TrustMark: "a.b.c"},
	}
	for name, p := range cases {
		t.Run(name, func(t *testing.T) {
			if _, err := i.StatusResponse(context.Background(), p); err == nil {
				t.Fatalf("StatusResponse(%s) = nil error, want error", name)
			}
		})
	}
}
