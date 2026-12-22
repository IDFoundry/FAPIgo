package jose

import (
	"crypto/ecdsa"
	"encoding/base64"
	"errors"
	"strings"
	"testing"

	fapi "go.idfoundry.dev/fapigo"
	"go.idfoundry.dev/fapigo/internal/strictjson"
)

// TestJWKSetRefusesDuplicateMembers covers RFC 7517 §4: a JWK's member
// names are unique, and a JWK Set's are too. encoding/json keeps the
// last copy of a repeated member, where a first-wins reader of the same
// JWK Set keeps the first, so the two would verify with different keys,
// or under different key IDs or algorithms. An entry repeating a member
// yields no key, from ParseJWKSet, ParseTrustedJWKSet or
// ParseJWKSetWithSkips, whether the entry is skipped or the set refused;
// the same entry without the repeat yields one.
func TestJWKSetRefusesDuplicateMembers(t *testing.T) {
	first, second := generateEC(t), generateEC(t)
	b64 := base64.RawURLEncoding.EncodeToString
	// coords is a P-256 key's "x" and "y" members, from its uncompressed
	// point (0x04, X, Y).
	coords := func(key *ecdsa.PrivateKey) string {
		point, err := key.PublicKey.Bytes()
		if err != nil {
			t.Fatalf("PublicKey.Bytes: %v", err)
		}
		return `"x":"` + b64(point[1:33]) + `","y":"` + b64(point[33:]) + `"`
	}
	firstXY, secondXY := coords(first), coords(second)
	entry := func(members string) string { return `{"kty":"EC","crv":"P-256",` + members + `}` }

	valid := `{"keys":[` + entry(`"kid":"k1",`+firstXY) + `]}`
	for name, parse := range map[string]func([]byte) ([]ParsedJWK, error){
		"ParseJWKSet":        ParseJWKSet,
		"ParseTrustedJWKSet": ParseTrustedJWKSet,
		"ParseJWKSetWithSkips": func(b []byte) ([]ParsedJWK, error) {
			keys, _, err := ParseJWKSetWithSkips(b)
			return keys, err
		},
	} {
		t.Run(name, func(t *testing.T) {
			if keys, err := parse([]byte(valid)); err != nil || len(keys) != 1 {
				t.Fatalf("%s(no repeats) = %d keys, %v; want one", name, len(keys), err)
			}
			for desc, set := range map[string]string{
				"x and y twice":           `{"keys":[` + entry(`"kid":"k1",`+firstXY+`,`+secondXY) + `]}`,
				"kid twice":               `{"keys":[` + entry(`"kid":"k1","kid":"k2",`+firstXY) + `]}`,
				"alg twice":               `{"keys":[` + entry(`"kid":"k1","alg":"ES384","alg":"ES256",`+firstXY) + `]}`,
				"use enc, then use sig":   `{"keys":[` + entry(`"kid":"k1","use":"enc","use":"sig",`+firstXY) + `]}`,
				"key_ops twice":           `{"keys":[` + entry(`"kid":"k1","key_ops":["encrypt"],"key_ops":["verify"],`+firstXY) + `]}`,
				"a repeat once escaped":   `{"keys":[` + entry(`"kid":"k1","\u006bid":"k2",`+firstXY) + `]}`,
				"keys twice":              `{"keys":[` + entry(`"kid":"k2",`+secondXY) + `],"keys":[` + entry(`"kid":"k1",`+firstXY) + `]}`,
				"identical copies of kid": `{"keys":[` + entry(`"kid":"k1","kid":"k1",`+firstXY) + `]}`,
			} {
				t.Run(desc, func(t *testing.T) {
					keys, err := parse([]byte(set))
					if err == nil && len(keys) != 0 {
						t.Errorf("%s(%s) = %d keys (kid %q, %v), nil error; want the entry refused", name, strings.ReplaceAll(set, `"`, "'"), len(keys), keys[0].KeyID, keys[0].Algorithm)
					}
				})
			}
		})
	}
	if _, err := ParseJWK([]byte(entry(firstXY+`,`+secondXY)), fapi.ES256); err == nil {
		t.Errorf("ParseJWK(x and y twice) = nil error, want a refusal")
	}
}

// ecEntryMembers is key's "kty", "crv", "x" and "y" members, without the
// braces around them, for building a JWK Set entry by hand.
func ecEntryMembers(t *testing.T, key *ecdsa.PublicKey) string {
	t.Helper()
	point, err := key.Bytes()
	if err != nil {
		t.Fatalf("PublicKey.Bytes: %v", err)
	}
	b64 := base64.RawURLEncoding.EncodeToString
	return `"kty":"EC","crv":"P-256","x":"` + b64(point[1:33]) + `","y":"` + b64(point[33:]) + `"`
}

// TestJWKSetSkipsAnEntryRepeatingAMember: an entry repeating a member
// name, at any depth, is skipped with a reason wrapping
// ErrDuplicateMember and no kid, before its "use" or "key_ops" is read,
// and the set's other entries are still used.
func TestJWKSetSkipsAnEntryRepeatingAMember(t *testing.T) {
	good := `{"kid":"good",` + ecEntryMembers(t, &generateEC(t).PublicKey) + `}`
	other := ecEntryMembers(t, &generateEC(t).PublicKey)
	for desc, entry := range map[string]string{
		// Read as last-wins, this one is an encryption key, skipped
		// with no reason at all.
		"use sig, then use enc": `{"kid":"dup","use":"sig","use":"enc",` + other + `}`,
		// And this one is skipped for its key_ops.
		"key_ops verify, then key_ops encrypt": `{"kid":"dup","key_ops":["verify"],"key_ops":["encrypt"],` + other + `}`,
		"kid twice":                            `{"kid":"dup","kid":"good",` + other + `}`,
		"a repeat nested in a member":          `{"kid":"dup","ext":{"a":1,"a":2},` + other + `}`,
		"names differing only in case":         `{"kid":"dup","ext":1,"EXT":2,` + other + `}`,
	} {
		t.Run(desc, func(t *testing.T) {
			set := []byte(`{"keys":[` + good + `,` + entry + `]}`)
			keys, skipped, err := ParseJWKSetWithSkips(set)
			if err != nil {
				t.Fatalf("ParseJWKSetWithSkips = %v, want the entry skipped, not the set refused", err)
			}
			if len(keys) != 1 || keys[0].KeyID != "good" {
				t.Fatalf("keys = %+v, want only the entry with kid good", keys)
			}
			if len(skipped) != 1 || skipped[0].KeyID != "" || !errors.Is(skipped[0].Reason, strictjson.ErrDuplicateMember) {
				t.Fatalf("skipped = %+v, want one entry, with no kid, skipped for ErrDuplicateMember", skipped)
			}
			checkOnlyGoodKeyParsed(t, set)
		})
	}
}

// checkOnlyGoodKeyParsed fails the test unless the JWK Set parsers that
// report no skipped entries each give set's entry with kid good and no
// other.
func checkOnlyGoodKeyParsed(t *testing.T, set []byte) {
	t.Helper()
	for name, parse := range map[string]func([]byte) ([]ParsedJWK, error){"ParseJWKSet": ParseJWKSet, "ParseTrustedJWKSet": ParseTrustedJWKSet} {
		if keys, err := parse(set); err != nil || len(keys) != 1 || keys[0].KeyID != "good" {
			t.Errorf("%s = %+v, %v; want only the entry with kid good", name, keys, err)
		}
	}
}

// TestJWKSetRefusedForARepeatOutsideItsEntries: a JWK Set whose own
// object repeats a member name, or whose member other than "keys"
// repeats one at any depth, is refused with an error wrapping
// ErrDuplicateMember by every JWK Set parser: there is no entry to skip.
func TestJWKSetRefusedForARepeatOutsideItsEntries(t *testing.T) {
	entry := `{"kid":"k1",` + ecEntryMembers(t, &generateEC(t).PublicKey) + `}`
	for desc, set := range map[string]string{
		"keys twice":                   `{"keys":[` + entry + `],"keys":[]}`,
		"keys twice, once escaped":     `{"keys":[],"\u006beys":[` + entry + `]}`,
		"keys and a case variant":      `{"KEYS":[],"keys":[` + entry + `]}`,
		"another member twice":         `{"keys":[` + entry + `],"ext":1,"ext":2}`,
		"a repeat nested in a member":  `{"keys":[` + entry + `],"ext":[{"a":1,"a":2}]}`,
		"names differing only in case": `{"ext":1,"keys":[` + entry + `],"Ext":2}`,
		"identical copies of a member": `{"ext":1,"keys":[` + entry + `],"ext":1}`,
	} {
		t.Run(desc, func(t *testing.T) {
			for name, parse := range map[string]func([]byte) (int, error){
				"ParseJWKSet": func(b []byte) (int, error) { keys, err := ParseJWKSet(b); return len(keys), err },
				"ParseTrustedJWKSet": func(b []byte) (int, error) {
					keys, err := ParseTrustedJWKSet(b)
					return len(keys), err
				},
				"ParseJWKSetWithSkips": func(b []byte) (int, error) {
					keys, _, err := ParseJWKSetWithSkips(b)
					return len(keys), err
				},
				"ParseEncryptionJWKSet": func(b []byte) (int, error) {
					keys, err := ParseEncryptionJWKSet(b)
					return len(keys), err
				},
			} {
				if n, err := parse([]byte(set)); !errors.Is(err, strictjson.ErrDuplicateMember) {
					t.Errorf("%s(%s) = %d keys, %v; want ErrDuplicateMember", name, set, n, err)
				}
			}
		})
	}
	if keys, err := ParseJWKSet([]byte(`{"ext":{"a":1,"b":[1,1]},"keys":[` + entry + `]}`)); err != nil || len(keys) != 1 {
		t.Fatalf("ParseJWKSet(no repeats) = %d keys, %v; want one", len(keys), err)
	}
}

// TestParseEncryptionJWKSetSkipsAnEntryRepeatingAMember: an encryption
// key entry repeating a member name yields no key, whichever copy
// would have made it one, and the set's other entries are still used.
func TestParseEncryptionJWKSetSkipsAnEntryRepeatingAMember(t *testing.T) {
	good := `{"kid":"good","use":"enc",` + ecEntryMembers(t, &generateEC(t).PublicKey) + `}`
	other := ecEntryMembers(t, &generateEC(t).PublicKey)
	for desc, entry := range map[string]string{
		"use sig, then use enc":        `{"kid":"dup","use":"sig","use":"enc",` + other + `}`,
		"use enc twice":                `{"kid":"dup","use":"enc","use":"enc",` + other + `}`,
		"alg twice":                    `{"kid":"dup","alg":"ES256","alg":"ECDH-ES+A256KW",` + other + `}`,
		"key_ops twice":                `{"kid":"dup","use":"enc","key_ops":["verify"],"key_ops":["wrapKey"],` + other + `}`,
		"names differing only in case": `{"kid":"dup","use":"enc","ext":1,"EXT":2,` + other + `}`,
	} {
		t.Run(desc, func(t *testing.T) {
			keys, err := ParseEncryptionJWKSet([]byte(`{"keys":[` + good + `,` + entry + `]}`))
			if err != nil {
				t.Fatalf("ParseEncryptionJWKSet = %v, want the entry skipped, not the set refused", err)
			}
			if len(keys) != 1 || keys[0].KeyID != "good" {
				t.Fatalf("keys = %+v, want only the entry with kid good", keys)
			}
		})
	}
}

// TestParseJWKRefusesRepeatedMembers: ParseJWK refuses a JWK repeating
// a member name at any depth, identical copies and case variants
// included, with an error wrapping ErrDuplicateMember.
func TestParseJWKRefusesRepeatedMembers(t *testing.T) {
	members := ecEntryMembers(t, &generateEC(t).PublicKey)
	if _, err := ParseJWK([]byte(`{`+members+`}`), fapi.ES256); err != nil {
		t.Fatalf("ParseJWK(no repeats) = %v", err)
	}
	for desc, jwk := range map[string]string{
		"kty twice":                    `{"kty":"EC",` + members + `}`,
		"kid twice, identical":         `{"kid":"k1","kid":"k1",` + members + `}`,
		"a repeat nested in a member":  `{"ext":[{"a":1,"a":2}],` + members + `}`,
		"names differing only in case": `{"ext":1,"Ext":2,` + members + `}`,
	} {
		if _, err := ParseJWK([]byte(jwk), fapi.ES256); !errors.Is(err, strictjson.ErrDuplicateMember) {
			t.Errorf("ParseJWK(%s) = %v, want ErrDuplicateMember", desc, err)
		}
	}
}
