package keys_test

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"errors"
	"io"
	"testing"

	fapi "go.idfoundry.dev/fapigo"
	"go.idfoundry.dev/fapigo/keys"
)

// contextKey marks the context a test signs under.
type contextKey struct{}

// contextSigner is a keys.ContextSigner over a key: it records the
// context SignContext was given, and how often Sign was called instead.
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

// checkSignedUnder fails t unless signer signed exactly once, through
// SignContext, under a context carrying want.
func checkSignedUnder(t *testing.T, signer *contextSigner, want string) {
	t.Helper()
	if signer.plainSign != 0 {
		t.Fatalf("Sign was called %d times, want SignContext only", signer.plainSign)
	}
	if len(signer.under) != 1 {
		t.Fatalf("SignContext was called %d times, want 1", len(signer.under))
	}
	if got, _ := signer.under[0].Value(contextKey{}).(string); got != want {
		t.Fatalf("SignContext's context carries %q, want %q", got, want)
	}
}

// TestSignerHandleSignsUnderTheContext: SignContext hands its context to
// a held ContextSigner, so a cancelled one stops the signature, and
// signs with Sign for a signer that takes no context, whatever the
// context's state.
func TestSignerHandleSignsUnderTheContext(t *testing.T) {
	digest := sha256.Sum256([]byte("message"))
	ctx := context.WithValue(context.Background(), contextKey{}, "request")

	held := &contextSigner{Signer: newP256(t)}
	if _, err := keys.HoldSigner(held).SignContext(ctx, rand.Reader, digest[:], crypto.SHA256); err != nil {
		t.Fatalf("SignContext: %v", err)
	}
	checkSignedUnder(t, held, "request")

	cancelled, cancel := context.WithCancel(ctx)
	cancel()
	if _, err := keys.HoldSigner(&contextSigner{Signer: newP256(t)}).SignContext(cancelled, rand.Reader, digest[:], crypto.SHA256); !errors.Is(err, context.Canceled) {
		t.Fatalf("SignContext under a cancelled context = %v, want context.Canceled", err)
	}

	plain := newP256(t)
	sig, err := keys.HoldSigner(plain).SignContext(cancelled, rand.Reader, digest[:], crypto.SHA256)
	if err != nil {
		t.Fatalf("SignContext with a signer that takes no context: %v", err)
	}
	if !ecdsa.VerifyASN1(&plain.PublicKey, digest[:], sig) {
		t.Fatal("the signature doesn't verify with the held key")
	}

	if _, err := (keys.SignerHandle{}).SignContext(ctx, rand.Reader, digest[:], crypto.SHA256); err == nil {
		t.Fatal("the zero SignerHandle signed, want an error")
	}
}

// TestSignerKeyManagerSignsUnderTheContext: a KeyManager over signers
// hands each Sign call's context to a ContextSigner, under every family
// of algorithm.
func TestSignerKeyManagerSignsUnderTheContext(t *testing.T) {
	ps, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	_, ed, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	// A digest for ES256 and PS256, which sign one; EdDSA signs the
	// message itself, of any length.
	digest := sha256.Sum256([]byte("header.payload"))
	for alg, key := range map[fapi.SignatureAlgorithm]crypto.Signer{fapi.ES256: newP256(t), fapi.PS256: ps, fapi.EdDSA: ed} {
		t.Run(alg.String(), func(t *testing.T) {
			signer := &contextSigner{Signer: key}
			km, err := keys.NewKeyManagerFromSigners([]keys.SignerSpec{
				{Purpose: keys.IDTokenSigning, Algorithm: alg, Signer: keys.HoldSigner(signer)},
			})
			if err != nil {
				t.Fatalf("NewKeyManagerFromSigners: %v", err)
			}
			ctx := context.WithValue(context.Background(), contextKey{}, alg.String())
			if _, err := km.Sign(ctx, keys.NewSigningRequest(keys.IDTokenSigning, alg, digest[:])); err != nil {
				t.Fatalf("Sign: %v", err)
			}
			checkSignedUnder(t, signer, alg.String())

			cancelled, cancel := context.WithCancel(ctx)
			cancel()
			if _, err := km.Sign(cancelled, keys.NewSigningRequest(keys.IDTokenSigning, alg, digest[:])); !errors.Is(err, context.Canceled) {
				t.Fatalf("Sign under a cancelled context = %v, want context.Canceled", err)
			}
		})
	}
}
