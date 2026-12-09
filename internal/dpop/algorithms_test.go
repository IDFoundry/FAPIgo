package dpop

import (
	"context"
	"crypto"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"errors"
	"strings"
	"testing"
	"time"

	fapi "go.idfoundry.dev/fapigo"
)

// allAlgorithms is every algorithm a test proof may be signed with,
// for tests about something other than VerifyRequest.Algorithms.
var allAlgorithms = []fapi.SignatureAlgorithm{fapi.ES256, fapi.PS256, fapi.EdDSA}

// proofSignedWith returns a proof for POST https://as.example/token
// signed with a fresh key for alg.
func proofSignedWith(t *testing.T, alg fapi.SignatureAlgorithm, now time.Time) string {
	t.Helper()
	var signer crypto.Signer
	switch alg {
	case fapi.ES256:
		signer = generateKey(t)
	case fapi.PS256:
		key, err := rsa.GenerateKey(rand.Reader, 2048)
		if err != nil {
			t.Fatalf("rsa.GenerateKey: %v", err)
		}
		signer = key
	case fapi.EdDSA:
		_, key, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatalf("ed25519.GenerateKey: %v", err)
		}
		signer = key
	default:
		t.Fatalf("no test key for %v", alg)
	}
	proof, err := CreateProof(ProofRequest{
		Signer:    signer,
		Algorithm: alg,
		Method:    "POST",
		URL:       mustURL(t, "https://as.example/token"),
		Now:       now,
	})
	if err != nil {
		t.Fatalf("CreateProof(%v): %v", alg, err)
	}
	return proof
}

func verifyWithAlgorithms(t *testing.T, proof string, now time.Time, algs []fapi.SignatureAlgorithm) error {
	t.Helper()
	_, err := Verify(context.Background(), VerifyRequest{
		Proof:       proof,
		Algorithms:  algs,
		Method:      "POST",
		URL:         mustURL(t, "https://as.example/token"),
		Now:         now,
		MaxProofAge: time.Minute,
		Replay:      newMemoryReplayChecker(),
	})
	return err
}

func TestVerifyAcceptsOnlyListedAlgorithms(t *testing.T) {
	now := time.Now()
	for _, alg := range allAlgorithms {
		proof := proofSignedWith(t, alg, now)
		if err := verifyWithAlgorithms(t, proof, now, []fapi.SignatureAlgorithm{alg}); err != nil {
			t.Errorf("%v proof, Algorithms {%v}: %v", alg, alg, err)
		}
		for _, other := range allAlgorithms {
			if other == alg {
				continue
			}
			err := verifyWithAlgorithms(t, proof, now, []fapi.SignatureAlgorithm{other})
			if !errors.Is(err, ErrAlgorithmNotAllowed) {
				t.Errorf("%v proof, Algorithms {%v}: err = %v, want ErrAlgorithmNotAllowed", alg, other, err)
			}
		}
	}
}

// The algorithm is refused before the signature is checked: a proof
// with a broken signature under an unlisted algorithm reports the
// algorithm, not the signature.
func TestVerifyRefusesUnlistedAlgorithmBeforeSignature(t *testing.T) {
	now := time.Now()
	proof := proofSignedWith(t, fapi.PS256, now)
	cut := strings.LastIndexByte(proof, '.')
	broken := proof[:cut+1] + strings.Repeat("A", len(proof)-cut-1)
	err := verifyWithAlgorithms(t, broken, now, []fapi.SignatureAlgorithm{fapi.ES256})
	if !errors.Is(err, ErrAlgorithmNotAllowed) {
		t.Fatalf("err = %v, want ErrAlgorithmNotAllowed", err)
	}
	if err := verifyWithAlgorithms(t, broken, now, []fapi.SignatureAlgorithm{fapi.PS256}); err == nil || errors.Is(err, ErrAlgorithmNotAllowed) {
		t.Fatalf("broken PS256 signature with PS256 listed: err = %v, want a signature failure", err)
	}
}

func TestVerifyRequiresAlgorithms(t *testing.T) {
	now := time.Now()
	proof := proofSignedWith(t, fapi.ES256, now)
	if err := verifyWithAlgorithms(t, proof, now, nil); err == nil {
		t.Fatal("Verify with no Algorithms succeeded")
	}
}
