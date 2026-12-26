// Package resourceindicator checks RFC 8707 resource indicators: the
// "resource" parameter's syntax, shared by the server (which accepts it)
// and storage (which registers the resources a client may name).
package resourceindicator

import (
	"errors"
	"fmt"
	"net/url"
	"strings"
	"unicode/utf8"
)

// MaxLength bounds one resource indicator, so a value stored with a
// request or grant, and carried in every access token's "aud", stays
// small.
const MaxLength = 2048

// MaxPerRequest bounds how many resource indicators one request may
// name.
const MaxPerRequest = 16

// Check reports whether s is a resource indicator RFC 8707 §2 allows:
// an absolute URI (RFC 3986 §4.3) without a fragment component. A query
// component is allowed, as §2 recognises it may be needed.
func Check(s string) error {
	switch {
	case s == "":
		return errors.New("resource is empty")
	case len(s) > MaxLength:
		return fmt.Errorf("resource is longer than %d bytes", MaxLength)
	case !utf8.ValidString(s):
		return errors.New("resource is not valid UTF-8")
	}
	for i := 0; i < len(s); i++ {
		if c := s[i]; c <= 0x20 || c == 0x7f {
			return errors.New("resource contains whitespace or a control character")
		}
	}
	if !isURIText(s) {
		return errors.New("resource contains a character RFC 3986 doesn't allow in a URI, or a % without two hex digits: percent-encode it")
	}
	u, err := url.Parse(s)
	switch {
	case err != nil:
		return fmt.Errorf("resource is not a URI: %w", err)
	case u.Scheme == "":
		return errors.New("resource is not an absolute URI")
	case u.Fragment != "" || u.RawFragment != "" || containsHash(s):
		return errors.New("resource must not include a fragment")
	}
	return nil
}

func containsHash(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] == '#' {
			return true
		}
	}
	return false
}

// isURIText reports whether s holds only what RFC 3986 §2 allows in a
// URI: unreserved and reserved characters, and "%" with two hex digits.
// url.Parse, which reads s next, takes many others as they are.
func isURIText(s string) bool {
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c == '%':
			if i+2 >= len(s) || !isHex(s[i+1]) || !isHex(s[i+2]) {
				return false
			}
			i += 2
		case 'a' <= c && c <= 'z', 'A' <= c && c <= 'Z', '0' <= c && c <= '9':
		case strings.IndexByte("-._~:/?#[]@!$&'()*+,;=", c) >= 0:
		default:
			return false
		}
	}
	return true
}

func isHex(c byte) bool {
	return '0' <= c && c <= '9' || 'a' <= c && c <= 'f' || 'A' <= c && c <= 'F'
}
