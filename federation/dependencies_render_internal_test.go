package federation

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"encoding/xml"
	"errors"
	"fmt"
	"log/slog"
	"reflect"
	"strings"
	"testing"

	fapi "go.idfoundry.dev/fapigo"
	"go.idfoundry.dev/fapigo/internal/rendertest"
	"go.idfoundry.dev/fapigo/keys"
)

// signerKeys is a key manager holding signer as the federation signing
// key of alg, or no key manager for a nil signer.
func signerKeys(t *testing.T, signer crypto.Signer, alg fapi.SignatureAlgorithm) keys.KeyManager {
	t.Helper()
	if signer == nil {
		return nil
	}
	manager, err := keys.NewKeyManagerFromSigners([]keys.SignerSpec{
		{Purpose: keys.FederationEntitySigning, Algorithm: alg, Signer: keys.HoldSigner(signer), KeyID: "k1"},
	})
	if err != nil {
		t.Fatalf("NewKeyManagerFromSigners: %v", err)
	}
	return manager
}

// printingKeys is a key manager that prints its key: an exported field
// of raw key bytes, with no Format, String or LogValue method of its
// own. It signs nothing.
type printingKeys struct {
	keys.KeyManager
	Seed []byte
}

// checkAllDependencies runs check on one of each issuer's dependencies,
// holding manager.
func checkAllDependencies(manager keys.KeyManager, check func(name string, deps any, run func(func(any)))) {
	h := HistoricalKeysIssueDependencies{Keys: manager, Clock: SystemClock{}}
	r := ResolveIssueDependencies{Keys: manager, Clock: SystemClock{}}
	s := SelfIssueDependencies{Keys: manager, Clock: SystemClock{}}
	sub := SubordinateIssueDependencies{Keys: manager, Clock: SystemClock{}}
	tm := TrustMarkIssueDependencies{Keys: manager, Clock: SystemClock{}}
	check("HistoricalKeysIssueDependencies", h, func(f func(any)) { f(h); f(&h) })
	check("ResolveIssueDependencies", r, func(f func(any)) { f(r); f(&r) })
	check("SelfIssueDependencies", s, func(f func(any)) { f(s); f(&s) })
	check("SubordinateIssueDependencies", sub, func(f func(any)) { f(sub); f(&sub) })
	check("TrustMarkIssueDependencies", tm, func(f func(any)) { f(tm); f(&tm) })
}

// TestIssueDependenciesPrintNoKey: each issuer's dependencies print
// [REDACTED] for their Keys, and the encoders refuse them, under every
// rendering the matrix makes. That includes fmt's reflection fallback,
// which calls none of their methods, for a key manager made by
// keys.NewKeyManagerFromSigners over an ed25519.PrivateKey, a byte slice
// fmt would print whole.
func TestIssueDependenciesPrintNoKey(t *testing.T) {
	ec, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	_, ed, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	ecSecrets, ecKeys := []string{string(ec.D.FillBytes(make([]byte, 32))), ec.D.String()}, signerKeys(t, ec, fapi.ES256)
	rendertest.Check(t, HistoricalKeysIssueDependencies{Keys: ecKeys}, ecSecrets)
	rendertest.Check(t, ResolveIssueDependencies{Keys: ecKeys}, ecSecrets)
	rendertest.Check(t, SelfIssueDependencies{Keys: ecKeys}, ecSecrets)
	rendertest.Check(t, SubordinateIssueDependencies{Keys: ecKeys}, ecSecrets)
	rendertest.Check(t, TrustMarkIssueDependencies{Keys: ecKeys}, ecSecrets)

	edSecrets, edKeys, quick := []string{string(ed.Seed())}, signerKeys(t, ed, fapi.EdDSA), rendertest.Quick()
	rendertest.Check(t, HistoricalKeysIssueDependencies{Keys: edKeys}, edSecrets, quick)
	rendertest.Check(t, ResolveIssueDependencies{Keys: edKeys}, edSecrets, quick)
	rendertest.Check(t, SelfIssueDependencies{Keys: edKeys}, edSecrets, quick)
	rendertest.Check(t, SubordinateIssueDependencies{Keys: edKeys}, edSecrets, quick)
	rendertest.Check(t, TrustMarkIssueDependencies{Keys: edKeys}, edSecrets, quick)
}

// TestIssueDependenciesMaskAKeyManagerThatPrintsItsKey: the mask is the
// dependencies' own, not the key manager's. A manager that prints its
// key under every verb is still only [REDACTED] wherever fmt, log/slog
// or an encoder calls the dependencies' methods. fmt's reflection
// fallback calls none, and prints such a manager as it is.
func TestIssueDependenciesMaskAKeyManagerThatPrintsItsKey(t *testing.T) {
	_, ed, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	manager, secrets := printingKeys{Seed: ed.Seed()}, []string{string(ed.Seed())}
	if !strings.Contains(fmt.Sprintf("%v", manager), fmt.Sprint(ed.Seed()[0])) {
		t.Fatalf("the manager prints %v, want it to print its key for this test to mean anything", manager)
	}
	quick, fallback := rendertest.Quick(), rendertest.Allow(rendertest.Fallback)
	rendertest.Check(t, HistoricalKeysIssueDependencies{Keys: manager}, secrets, quick, fallback)
	rendertest.Check(t, ResolveIssueDependencies{Keys: manager}, secrets, quick, fallback)
	rendertest.Check(t, SelfIssueDependencies{Keys: manager}, secrets, quick, fallback)
	rendertest.Check(t, SubordinateIssueDependencies{Keys: manager}, secrets, quick, fallback)
	rendertest.Check(t, TrustMarkIssueDependencies{Keys: manager}, secrets, quick, fallback)
}

// TestIssueDependenciesPrintTheirFields: under %+v and %#v each
// issuer's dependencies print every field but Keys as fmt would, and a
// dependencies value without a key manager prints no placeholder.
func TestIssueDependenciesPrintTheirFields(t *testing.T) {
	ec, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	checkAllDependencies(signerKeys(t, ec, fapi.ES256), func(name string, deps any, _ func(func(any))) {
		if got, want := fmt.Sprintf("%+v", deps), "{Keys:[REDACTED] Clock:{}}"; got != want {
			t.Errorf("%s: %%+v = %q, want %q", name, got, want)
		}
		if got := fmt.Sprintf("%#v", deps); !strings.HasPrefix(got, "federation."+name+"{") || strings.Contains(got, "Shadow") {
			t.Errorf("%s: %%#v = %q, want the real type's name", name, got)
		}
	})
	checkAllDependencies(nil, func(name string, deps any, _ func(func(any))) {
		if got := fmt.Sprint(deps); strings.Contains(got, "REDACTED") {
			t.Errorf("%s without a key manager prints %q, want no placeholder", name, got)
		}
	})
}

// TestIssueDependenciesLogNoKey: log/slog's JSON handler logs each
// issuer's dependencies' fields, with [REDACTED] for Keys.
func TestIssueDependenciesLogNoKey(t *testing.T) {
	ec, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	checkAllDependencies(signerKeys(t, ec, fapi.ES256), func(name string, deps any, _ func(func(any))) {
		var buf bytes.Buffer
		slog.New(slog.NewJSONHandler(&buf, nil)).Info("deps", "v", deps)
		if got, want := buf.String(), `"v":{"Keys":"[REDACTED]","Clock":{}}`; !strings.Contains(got, want) {
			t.Errorf("%s: slog JSON logged %s, want it to hold %s", name, got, want)
		}
	})
}

// TestIssueDependenciesShadowsMatch keeps each issuer's dependencies'
// shadow in step with it.
func TestIssueDependenciesShadowsMatch(t *testing.T) {
	shadow := reflect.TypeFor[issueDependenciesShadow]()
	rendertest.CheckShadow(t, reflect.TypeFor[HistoricalKeysIssueDependencies](), shadow)
	rendertest.CheckShadow(t, reflect.TypeFor[ResolveIssueDependencies](), shadow)
	rendertest.CheckShadow(t, reflect.TypeFor[SelfIssueDependencies](), shadow)
	rendertest.CheckShadow(t, reflect.TypeFor[SubordinateIssueDependencies](), shadow)
	rendertest.CheckShadow(t, reflect.TypeFor[TrustMarkIssueDependencies](), shadow)
}

// xmlHolder holds dependencies in a field, as a configuration struct
// encoding/xml can name would.
type xmlHolder struct{ Deps any }

// TestIssueDependenciesRefuseEncoding: encoding/json and encoding/xml,
// given each issuer's dependencies as a value, a pointer, or a field of
// a struct, and the dependencies' own MarshalText and MarshalJSON, all
// fail with ErrIssueDependenciesSerialization rather than writing the
// key manager.
func TestIssueDependenciesRefuseEncoding(t *testing.T) {
	ec, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	checkAllDependencies(signerKeys(t, ec, fapi.ES256), func(name string, deps any, run func(func(any))) {
		run(func(v any) { checkEncodersRefuse(t, name, v) })
		m := deps.(interface {
			MarshalText() ([]byte, error)
			MarshalJSON() ([]byte, error)
		})
		if out, err := m.MarshalText(); !errors.Is(err, ErrIssueDependenciesSerialization) || out != nil {
			t.Errorf("%s.MarshalText = %q, %v; want ErrIssueDependenciesSerialization", name, out, err)
		}
		if out, err := m.MarshalJSON(); !errors.Is(err, ErrIssueDependenciesSerialization) || out != nil {
			t.Errorf("%s.MarshalJSON = %q, %v; want ErrIssueDependenciesSerialization", name, out, err)
		}
	})
}

// checkEncodersRefuse fails t unless encoding/json refuses v, name's
// dependencies, alone, in a struct and in a slice, and encoding/xml
// refuses it alone and in a struct.
func checkEncodersRefuse(t *testing.T, name string, v any) {
	t.Helper()
	for _, shape := range []any{v, struct{ Deps any }{v}, []any{v}} {
		if out, err := json.Marshal(shape); !errors.Is(err, ErrIssueDependenciesSerialization) {
			t.Errorf("json.Marshal(%T holding %s) = %s, %v; want ErrIssueDependenciesSerialization", shape, name, out, err)
		}
	}
	for _, shape := range []any{v, xmlHolder{Deps: v}} {
		if out, err := xml.Marshal(shape); !errors.Is(err, ErrIssueDependenciesSerialization) {
			t.Errorf("xml.Marshal(%T holding %s) = %s, %v; want ErrIssueDependenciesSerialization", shape, name, out, err)
		}
	}
}
