package client

import (
	"crypto/cipher"
	"crypto/sha256"
	"encoding/binary"

	"go.idfoundry.dev/fapigo/internal/sealkeys"
)

// sealKeyring is the AES-256-GCM key list TokenSetSealer and
// BackchannelSessionSealer seal with: keys[0] seals, any key opens, and
// each sealed value names its key by the first four bytes of the key's
// SHA-256, so rotating in a new key first keeps older values readable.
//
// keys[0] seals under a random 96-bit nonce, so NIST SP 800-38D (§8.3)
// bounds it to 2^32 seals, past which a repeated nonce becomes too
// likely; the exported sealers' constructors say to rotate before then.
type sealKeyring struct {
	keys []sealKey
}

type sealKey struct {
	id   [4]byte
	aead cipher.AEAD
}

// newSealKeyring builds a keyring from keys, as sealkeys.CheckList
// requires them; fn names the constructor whose keys argument keys is
// ("NewTokenSetSealer", say), as its errors do.
func newSealKeyring(fn string, keys [][]byte) (sealKeyring, error) {
	if err := sealkeys.CheckList("client: "+fn, "keys", keys); err != nil {
		return sealKeyring{}, err
	}
	var r sealKeyring
	for _, k := range keys {
		aead, err := sealkeys.NewGCM(k)
		if err != nil {
			return sealKeyring{}, err
		}
		sum := sha256.Sum256(k)
		r.keys = append(r.keys, sealKey{id: [4]byte(sum[:4]), aead: aead})
	}
	return r, nil
}

// seal encrypts plaintext with keys[0] under additionalData, as
// version, then the key's ID, the nonce and the ciphertext.
func (r sealKeyring) seal(version byte, plaintext, additionalData []byte) []byte {
	key := r.keys[0]
	out := append([]byte{version}, key.id[:]...)
	return key.aead.Seal(out, nil, plaintext, additionalData) //nolint:gosec // G407: NewGCMWithRandomNonce's Seal takes a nil nonce and draws a random one
}

// open reverses seal: the plaintext, and the index of the key that
// opened it (above zero means an older key: seal again). ok is false
// for anything that isn't a value one of these keys sealed, as version,
// under additionalData.
func (r sealKeyring) open(version byte, sealed, additionalData []byte) (plaintext []byte, keyIndex int, ok bool) {
	if len(sealed) < 5 || sealed[0] != version {
		return nil, 0, false
	}
	id, rest := [4]byte(sealed[1:5]), sealed[5:]
	for i, key := range r.keys {
		if key.id != id {
			continue
		}
		plaintext, err := key.aead.Open(nil, nil, rest, additionalData)
		if err != nil {
			return nil, 0, false
		}
		return plaintext, i, true
	}
	return nil, 0, false
}

// sealAdditionalData is domain, version and then each of parts
// length-prefixed, so no two bindings differ only in where one part
// ends and the next begins.
func sealAdditionalData(domain string, version byte, parts ...string) []byte {
	ad := append([]byte(domain), version)
	for _, part := range parts {
		ad = binary.BigEndian.AppendUint32(ad, uint32(len(part))) //nolint:gosec // G115: lengths of in-memory strings
		ad = append(ad, part...)
	}
	return ad
}
