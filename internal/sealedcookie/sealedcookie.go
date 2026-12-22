// Package sealedcookie seals a value into one browser cookie and opens
// it again, for server/interactioncookie and client/sessioncookie:
// AES-256-GCM under a key ring (the first key seals, every key opens,
// each sealed value naming its key), the expiry sealed in with the
// value, and the format, the package sealing it and the cookie's name
// bound in as additional data, so a value sealed for one cookie, or by
// one package, doesn't open as another. The cookie is HttpOnly, Secure
// and SameSite=Lax.
//
// Each value is sealed under a random 96-bit nonce, which bounds how
// many values one key may seal: NIST SP 800-38D (§8.3) allows at most
// 2^32 encryptions with random nonces under one key, past which a
// repeated nonce, and with it forgery of values under that key, becomes
// too likely. Every Set is one encryption. The exported constructors
// tell callers to rotate the first key well before then.
package sealedcookie

import (
	"crypto/cipher"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"go.idfoundry.dev/fapigo/internal/sealkeys"
)

// version prefixes every sealed value, so a later format can be told
// apart, and is bound into its additional data. Version 1 (FAPIgo
// v0.96.0 and earlier) bound only the cookie's name, so a value one
// package sealed opened in another's Jar under the same key and name;
// Open refuses it.
const version byte = 2

// MaxValueBytes bounds a sealed cookie value. A browser stores about
// 4096 bytes per cookie, its name and attributes included.
const MaxValueBytes = 3800

// ErrTooLarge is Set's answer for a value too large for a cookie.
var ErrTooLarge = errors.New("sealedcookie: too large for a cookie")

// Jar seals values into the cookie it names.
type Jar struct {
	pkg, name, path string
	keys            []key // keys[0] seals
}

type key struct {
	id   [4]byte
	aead cipher.AEAD
}

// New returns a Jar for the cookie name at path ("/" if empty), sealing
// with keys[0] and opening with any of keys, each 32 bytes, as
// sealkeys.CheckList requires. pkg names the package using the Jar: it
// prefixes the Jar's errors, and is bound into every value the Jar
// seals, so another package's Jar doesn't open them even under the same
// key and name. Give each package its own. fn names the package's
// constructor that calls New with its own keys argument as keys and its
// Options.Path as path; New's errors name them so.
func New(pkg, fn string, keys [][]byte, name, path string) (*Jar, error) {
	if err := sealkeys.CheckList(pkg+": "+fn, "keys", keys); err != nil {
		return nil, err
	}
	if path == "" {
		path = "/"
	}
	if strings.HasPrefix(name, "__Host-") && path != "/" {
		return nil, fmt.Errorf("%s: Options.Path is %q, but the __Host- cookie %q must have Path /", pkg, path, name)
	}
	j := &Jar{pkg: pkg, name: name, path: path}
	for _, k := range keys {
		aead, err := sealkeys.NewGCM(k)
		if err != nil {
			return nil, err
		}
		sum := sha256.Sum256(k)
		j.keys = append(j.keys, key{id: [4]byte(sum[:4]), aead: aead})
	}
	return j, nil
}

// envelope is the plaintext a cookie value encrypts.
type envelope struct {
	ExpiresAt int64           `json:"exp"`
	Value     json.RawMessage `json:"v"`
}

// Set seals value, as JSON, into the cookie on w, as of now, to be
// opened until expiresAt; it refuses a value already expired, and one
// too large for a cookie (ErrTooLarge), setting nothing.
func (j *Jar) Set(w http.ResponseWriter, value any, expiresAt, now time.Time) error {
	// Max-Age counts whole seconds, and 0 would make a session cookie:
	// less than a second left is as good as expired.
	if expiresAt.Sub(now) < time.Second {
		return fmt.Errorf("%s: already expired", j.pkg)
	}
	encoded, err := json.Marshal(value)
	if err != nil {
		return err
	}
	// An integer and valid JSON: encoding can't fail.
	plaintext, _ := json.Marshal(envelope{ExpiresAt: expiresAt.Unix(), Value: encoded})
	k := j.keys[0]
	box := append([]byte{version}, k.id[:]...)
	box = k.aead.Seal(box, nil, plaintext, j.additionalData()) //nolint:gosec // G407: NewGCMWithRandomNonce's Seal takes a nil nonce and draws a random one
	sealed := base64.RawURLEncoding.EncodeToString(box)
	if len(sealed) > MaxValueBytes {
		return ErrTooLarge
	}
	http.SetCookie(w, j.cookie(sealed, int(expiresAt.Sub(now)/time.Second)))
	return nil
}

// Open decodes the value the cookie r carries into v, as of now. It
// reports false for no cookie, one no key opens, a tampered, expired or
// malformed one, or one that doesn't decode into v.
func (j *Jar) Open(r *http.Request, now time.Time, v any) bool {
	ck, err := r.Cookie(j.name)
	if err != nil {
		return false
	}
	box, err := base64.RawURLEncoding.DecodeString(ck.Value)
	if err != nil || len(box) < 5 || box[0] != version {
		return false
	}
	id, rest := [4]byte(box[1:5]), box[5:]
	for _, k := range j.keys {
		if k.id != id {
			continue
		}
		plaintext, err := k.aead.Open(nil, nil, rest, j.additionalData())
		if err != nil {
			return false
		}
		var e envelope
		if json.Unmarshal(plaintext, &e) != nil || !now.Before(time.Unix(e.ExpiresAt, 0)) {
			return false
		}
		return json.Unmarshal(e.Value, v) == nil
	}
	return false
}

// Clear expires the cookie on w.
func (j *Jar) Clear(w http.ResponseWriter) {
	http.SetCookie(w, j.cookie("", -1))
}

func (j *Jar) cookie(value string, maxAge int) *http.Cookie {
	return &http.Cookie{Name: j.name, Value: value, Path: j.path, MaxAge: maxAge, HttpOnly: true, Secure: true, SameSite: http.SameSiteLaxMode}
}

// additionalData binds a sealed value to the format, the package that
// sealed it and this cookie's name: a domain, version, and then pkg and
// name, each length-prefixed, so no two bindings differ only in where
// pkg ends and name begins.
func (j *Jar) additionalData() []byte {
	ad := append([]byte("fapigo sealed cookie"), version)
	for _, part := range []string{j.pkg, j.name} {
		ad = binary.BigEndian.AppendUint32(ad, uint32(len(part))) //nolint:gosec // G115: lengths of in-memory strings
		ad = append(ad, part...)
	}
	return ad
}
