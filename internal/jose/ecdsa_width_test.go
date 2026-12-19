package jose

import (
	"crypto/ecdsa"
	"crypto/rand"
	"encoding/asn1"
	"errors"
	"fmt"
	"math/big"
	"testing"

	fapi "go.idfoundry.dev/fapigo"
)

// rsAt encodes r and s each as width big-endian octets, r first.
func rsAt(r, s *big.Int, width int) []byte {
	out := make([]byte, 2*width)
	r.FillBytes(out[:width])
	s.FillBytes(out[width:])
	return out
}

// TestVerifyECDSARefusesOtherWidths: RFC 7518 §3.4 encodes an ES256,
// ES384 or ES512 signature as R and S at exactly the curve's width (32,
// 48 or 66 octets each), so a signature has one encoding. Each case here
// carries a token's own valid R and S, only encoded as a reader that
// splits the signature in half, strips leading zeros or reads DER would
// accept: S with a leading zero octet (which verifies if only the length
// check is dropped, since R and S are split at the curve's width), R and
// S each a zero octet wider, R and S at a wider algorithm's width, the
// ASN.1 DER form a crypto.Signer returns, and, for ES512, R and S at 65
// octets, P-521's commonest miscount. Every one is refused with
// ErrInvalidSignature, while the fixed-width signature beside them
// verifies.
func TestVerifyECDSARefusesOtherWidths(t *testing.T) {
	widths := map[fapi.SignatureAlgorithm]int{fapi.ES256: 32, fapi.ES384: 48, fapi.ES512: 66}
	for _, alg := range []fapi.SignatureAlgorithm{fapi.ES256, fapi.ES384, fapi.ES512} {
		t.Run(alg.String(), func(t *testing.T) {
			p, _ := ecdsaParamsFor(alg)
			key, err := ecdsa.GenerateKey(p.curve, rand.Reader)
			if err != nil {
				t.Fatalf("generate %v key: %v", alg, err)
			}
			width := widths[alg]
			var token string
			var r, s *big.Int
			// ES512's 65-octet case needs R and S both below 2^520, a
			// zero first octet at 66 each: about one signature in four.
			for range 64 {
				token, err = Sign(key, Header{Algorithm: alg}, []byte(`{"sub":"width"}`))
				if err != nil {
					t.Fatalf("Sign: %v", err)
				}
				_, sig := splitCompact(t, token)
				if len(sig) != 2*width {
					t.Fatalf("signature is %d octets, want %d", len(sig), 2*width)
				}
				r, s = new(big.Int).SetBytes(sig[:width]), new(big.Int).SetBytes(sig[width:])
				if alg != fapi.ES512 || (r.BitLen() <= 520 && s.BitLen() <= 520) {
					break
				}
			}
			c, err := ParseCompact(token)
			if err != nil {
				t.Fatalf("ParseCompact: %v", err)
			}
			if err := c.Verify(&key.PublicKey, alg); err != nil {
				t.Fatalf("Verify of the fixed-width signature: %v", err)
			}

			der, err := asn1.Marshal(struct{ R, S *big.Int }{r, s})
			if err != nil {
				t.Fatalf("asn1.Marshal: %v", err)
			}
			cases := map[string][]byte{
				"S with a leading zero octet":            append(append(r.FillBytes(make([]byte, width)), 0), s.FillBytes(make([]byte, width))...),
				"R and S each with a leading zero octet": rsAt(r, s, width+1),
				"ASN.1 DER":                              der,
			}
			for _, wider := range []fapi.SignatureAlgorithm{fapi.ES384, fapi.ES512} {
				if widths[wider] > width {
					cases[fmt.Sprintf("R and S at %v's %d octets", wider, widths[wider])] = rsAt(r, s, widths[wider])
				}
			}
			if alg == fapi.ES512 {
				if r.BitLen() > 520 || s.BitLen() > 520 {
					t.Fatalf("no ES512 signature with R and S both below 2^520 in 64 tries")
				}
				cases["R and S at 65 octets"] = rsAt(r, s, 65)
			}
			for name, sig := range cases {
				t.Run(name, func(t *testing.T) {
					if len(sig) == 2*width {
						// Only DER, by a chance of about 2^-24, could be.
						t.Skipf("the encoding is %d octets, the algorithm's own width", len(sig))
					}
					c, err := ParseCompact(withSignature(token, sig))
					if err != nil {
						t.Fatalf("ParseCompact: %v", err)
					}
					if err := c.Verify(&key.PublicKey, alg); !errors.Is(err, ErrInvalidSignature) {
						t.Errorf("Verify = %v, want ErrInvalidSignature", err)
					}
				})
			}
		})
	}
}
