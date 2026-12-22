// Package sealkeys checks the AES-256 key lists the sealers take
// (client.TokenSetSealer, client.BackchannelSessionSealer and the
// sealed cookies), so an obvious placeholder key is refused at
// construction instead of sealing everything under a key anyone can
// guess.
package sealkeys

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"fmt"
)

// Size is the length of every key: AES-256.
const Size = 32

// CheckList refuses keys, a constructor's key-list argument named
// param, unless it holds at least one key, each Size bytes, none of
// them a single byte repeated (all zeros, say: a placeholder, not a
// random key) or made entirely of printable text (a passphrase, or a
// hex or base64 key not yet decoded), and no key twice. fn prefixes the
// errors, as the package and the constructor ("client: NewTokenSetSealer"),
// and each key is named as an element of param ("keys[1]"). It can't
// tell a random key from any other: it only catches the keys that are
// certainly not random. 32 random bytes are all printable with
// probability (98/256)^32, about 4e-14, so a real key is never refused.
func CheckList(fn, param string, keys [][]byte) error {
	if len(keys) == 0 {
		return fmt.Errorf("%s: %s must hold at least one key", fn, param)
	}
	return check(fn, keys, func(i int) string { return fmt.Sprintf("%s[%d]", param, i) })
}

// CheckEach is CheckList for keys a constructor takes as separate
// arguments, names[i] naming keys[i] ("macKey"). It refuses the same
// keys, and keys holding the same key twice.
func CheckEach(fn string, names []string, keys [][]byte) error {
	return check(fn, keys, func(i int) string { return names[i] })
}

// check is CheckList's and CheckEach's check of each key, name(i)
// naming keys[i] in the errors.
func check(fn string, keys [][]byte, name func(int) string) error {
	for i, k := range keys {
		if len(k) != Size {
			return fmt.Errorf("%s: %s is %d bytes, want %d", fn, name(i), len(k), Size)
		}
		if bytes.Count(k, k[:1]) == Size {
			return fmt.Errorf("%s: %s is one byte repeated, not a random key", fn, name(i))
		}
		if isText(k) {
			return fmt.Errorf("%s: %s is all printable text (a passphrase, or a hex or base64 key not yet decoded), not %d random bytes: generate it with crypto/rand, and decode an encoded key before passing it", fn, name(i), Size)
		}
		for j := range i {
			if bytes.Equal(keys[j], k) {
				return fmt.Errorf("%s: %s repeats %s", fn, name(i), name(j))
			}
		}
	}
	return nil
}

// isText reports whether k is made entirely of printable ASCII and
// whitespace.
func isText(k []byte) bool {
	for _, c := range k {
		if (c < 0x20 || c > 0x7e) && c != '\t' && c != '\n' && c != '\r' {
			return false
		}
	}
	return true
}

// NewGCM builds the AEAD that stores its random 96-bit nonce before the ciphertext.
func NewGCM(key []byte) (cipher.AEAD, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCMWithRandomNonce(block)
}
