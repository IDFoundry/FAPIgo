package dpop

import (
	"context"
	"crypto"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"errors"
	"fmt"
	"math/big"
	"strings"
	"testing"
	"time"

	fapi "go.idfoundry.dev/fapigo"
	"go.idfoundry.dev/fapigo/internal/jose"
)

// allAlgorithms is every algorithm a test proof may be signed with,
// for tests about something other than VerifyRequest.Algorithms.
var allAlgorithms = []fapi.SignatureAlgorithm{fapi.ES256, fapi.PS256, fapi.EdDSA, fapi.Ed25519}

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
	case fapi.EdDSA, fapi.Ed25519:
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

// proofWithHeaderJWK is a DPoP proof for POST https://as.example/token
// whose header names alg and carries jwk verbatim as its "jwk", with
// valid claims and a junk signature.
func proofWithHeaderJWK(alg fapi.SignatureAlgorithm, jwk string, now time.Time) string {
	b64 := base64.RawURLEncoding
	header := fmt.Sprintf(`{"alg":%q,"typ":"dpop+jwt","jwk":%s}`, alg, jwk)
	payload := fmt.Sprintf(`{"jti":"x","htm":"POST","htu":"https://as.example/token","iat":%d}`, now.Unix())
	return b64.EncodeToString([]byte(header)) + "." + b64.EncodeToString([]byte(payload)) + "." + b64.EncodeToString([]byte("junk"))
}

// The algorithm is refused before the proof's key is parsed: a proof
// under an unlisted algorithm whose "jwk" jose.ParseJWK would refuse
// reports the algorithm, not the key, and no work is done on a key the
// verifier would never use. Listing the algorithm, the same proof is
// still refused for its key, with the error it always had.
func TestVerifyRefusesUnlistedAlgorithmBeforeParsingItsKey(t *testing.T) {
	now := time.Now()
	modulus := func(bits uint) string {
		n := new(big.Int).Sub(new(big.Int).Lsh(big.NewInt(1), bits), big.NewInt(1))
		return base64.RawURLEncoding.EncodeToString(n.Bytes())
	}
	for name, c := range map[string]struct {
		jwk  string
		want error
	}{
		"8192-bit modulus":   {fmt.Sprintf(`{"kty":"RSA","n":%q,"e":"AQAB"}`, modulus(8192)), jose.ErrRSAKeyTooLarge},
		"private key member": {fmt.Sprintf(`{"kty":"RSA","n":%q,"e":"AQAB","d":"AQAB"}`, modulus(2048)), jose.ErrPrivateKeyMaterial},
		"null":               {`null`, nil},
	} {
		t.Run(name, func(t *testing.T) {
			proof := proofWithHeaderJWK(fapi.PS256, c.jwk, now)
			err := verifyWithAlgorithms(t, proof, now, []fapi.SignatureAlgorithm{fapi.ES256})
			if !errors.Is(err, ErrAlgorithmNotAllowed) || strings.Contains(err.Error(), "jwk") {
				t.Errorf("PS256 proof, Algorithms {ES256}: err = %v, want ErrAlgorithmNotAllowed, its key unparsed", err)
			}
			err = verifyWithAlgorithms(t, proof, now, []fapi.SignatureAlgorithm{fapi.PS256})
			if err == nil || !strings.HasPrefix(err.Error(), "dpop: jose: parse header jwk: ") || c.want != nil && !errors.Is(err, c.want) {
				t.Errorf("PS256 proof, Algorithms {PS256}: err = %v, want the key refused as it is parsed (%v)", err, c.want)
			}
		})
	}
}

func TestVerifyRequiresAlgorithms(t *testing.T) {
	now := time.Now()
	proof := proofSignedWith(t, fapi.ES256, now)
	if err := verifyWithAlgorithms(t, proof, now, nil); err == nil {
		t.Fatal("Verify with no Algorithms succeeded")
	}
}

// TestVerifyEd25519ProofOptIn: a proof signed under Ed25519 (RFC 9864)
// verifies only where Algorithms lists Ed25519 — not under the three
// algorithms resource and server accept when theirs is empty, which
// include EdDSA, the same signature under its RFC 8037 name — and binds
// to the same RFC 7638 thumbprint an EdDSA proof with that key does.
func TestVerifyEd25519ProofOptIn(t *testing.T) {
	now := time.Now()
	proof := proofSignedWith(t, fapi.Ed25519, now)
	defaults := []fapi.SignatureAlgorithm{fapi.ES256, fapi.PS256, fapi.EdDSA}
	if err := verifyWithAlgorithms(t, proof, now, defaults); !errors.Is(err, ErrAlgorithmNotAllowed) {
		t.Fatalf("Ed25519 proof, Algorithms %v: err = %v, want ErrAlgorithmNotAllowed", defaults, err)
	}
	if err := verifyWithAlgorithms(t, proof, now, []fapi.SignatureAlgorithm{fapi.ES256, fapi.Ed25519}); err != nil {
		t.Fatalf("Ed25519 proof, Ed25519 listed: %v", err)
	}

	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("ed25519.GenerateKey: %v", err)
	}
	var thumbprints []string
	for _, alg := range []fapi.SignatureAlgorithm{fapi.EdDSA, fapi.Ed25519} {
		signed, err := CreateProof(ProofRequest{Signer: key, Algorithm: alg, Method: "POST", URL: mustURL(t, "https://as.example/token"), Now: now})
		if err != nil {
			t.Fatalf("CreateProof(%v): %v", alg, err)
		}
		verified, err := Verify(context.Background(), VerifyRequest{
			Proof: signed, Algorithms: []fapi.SignatureAlgorithm{alg},
			Method: "POST", URL: mustURL(t, "https://as.example/token"),
			Now: now, MaxProofAge: time.Minute, Replay: newMemoryReplayChecker(),
		})
		if err != nil {
			t.Fatalf("Verify(%v proof): %v", alg, err)
		}
		thumbprints = append(thumbprints, verified.Thumbprint.String())
	}
	if thumbprints[0] != thumbprints[1] {
		t.Fatalf("EdDSA proof bound to %s, Ed25519 proof with the same key to %s; want the same thumbprint", thumbprints[0], thumbprints[1])
	}
}

// TestVerifyRefusesNonCanonicalEd25519S: an EdDSA or Ed25519 proof whose
// signature's S has L, the order of the Ed25519 base point, added to it
// satisfies the verification equation as the original does (RFC 8032
// §5.1.7 has a verifier refuse S at or above L), so accepting it would
// give whoever saw one proof another with different bytes. Verify
// refuses it as an invalid signature, with a replay store that has
// never seen the proof, while the proof it came from verifies.
func TestVerifyRefusesNonCanonicalEd25519S(t *testing.T) {
	l, _ := new(big.Int).SetString("7237005577332262213973186563042994240857116359379907606001950938285454250989", 10)
	now := time.Now()
	for _, alg := range []fapi.SignatureAlgorithm{fapi.EdDSA, fapi.Ed25519} {
		t.Run(alg.String(), func(t *testing.T) {
			proof := proofSignedWith(t, alg, now)
			cut := strings.LastIndexByte(proof, '.')
			sig, err := base64.RawURLEncoding.DecodeString(proof[cut+1:])
			if err != nil || len(sig) != 64 {
				t.Fatalf("decode signature: %d octets, %v", len(sig), err)
			}
			// S is little-endian; big.Int wants big-endian.
			le := func(b []byte) []byte {
				out := make([]byte, len(b))
				for i, v := range b {
					out[len(b)-1-i] = v
				}
				return out
			}
			s := new(big.Int).SetBytes(le(sig[32:]))
			malleated := append(append([]byte(nil), sig[:32]...), le(new(big.Int).Add(s, l).FillBytes(make([]byte, 32)))...)
			bad := proof[:cut+1] + base64.RawURLEncoding.EncodeToString(malleated)

			if err := verifyWithAlgorithms(t, bad, now, []fapi.SignatureAlgorithm{alg}); !errors.Is(err, jose.ErrInvalidSignature) {
				t.Errorf("Verify(S + L) = %v, want jose.ErrInvalidSignature", err)
			}
			if err := verifyWithAlgorithms(t, proof, now, []fapi.SignatureAlgorithm{alg}); err != nil {
				t.Errorf("Verify(the original proof) = %v", err)
			}
		})
	}
}
