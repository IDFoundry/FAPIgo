// Package subjectdn parses the RFC 4514 string a client registers for
// its certificate's subject (RFC 8705 §2.1.2's
// tls_client_auth_subject_dn) and compares it with a certificate's.
package subjectdn

import (
	"bytes"
	"cmp"
	"encoding/asn1"
	"encoding/hex"
	"errors"
	"fmt"
	"slices"
	"strings"
	"unicode/utf8"

	"go.idfoundry.dev/fapigo/internal/canonical"
)

// Name is a distinguished name, as Parse read it from a string or
// FromDER from a certificate. Two are the same name when Equal.
type Name struct {
	// rdns is in the string's order: a certificate's last RDN first.
	rdns [][]attribute
}

// attribute is one attribute of a Name. An RDN's are sorted, since RFC
// 4514 §2.2 lets a string list them in any order.
type attribute struct {
	oid string
	// value is the value as String writes it: escaped text for an ASN.1
	// string, whichever string type the certificate encodes it as, since
	// RFC 4514's text form doesn't say, or "#" and the hexadecimal of its
	// DER for anything else. Text that starts with "#" has it escaped, so
	// equal values are the same value.
	value string
}

// descriptors names the attribute types a string may name, lower-cased
// (RFC 4514 §2.3: "case insensitive"). RFC 4514 §3 requires the first
// nine. The rest are what openssl's RFC 2253 form and Go's crypto/x509
// write for the attributes a client certificate's subject has: any other
// is written as its dotted OID.
var descriptors = map[string]string{
	"cn":     "2.5.4.3",
	"l":      "2.5.4.7",
	"st":     "2.5.4.8",
	"o":      "2.5.4.10",
	"ou":     "2.5.4.11",
	"c":      "2.5.4.6",
	"street": "2.5.4.9",
	"dc":     "0.9.2342.19200300.100.1.25",
	"uid":    "0.9.2342.19200300.100.1.1",

	"serialnumber":           "2.5.4.5",
	"postalcode":             "2.5.4.17",
	"businesscategory":       "2.5.4.15",
	"title":                  "2.5.4.12",
	"sn":                     "2.5.4.4",
	"gn":                     "2.5.4.42",
	"givenname":              "2.5.4.42",
	"organizationidentifier": "2.5.4.97",
	"emailaddress":           "1.2.840.113549.1.9.1",
	"jurisdictionl":          "1.3.6.1.4.1.311.60.2.1.1",
	"jurisdictionst":         "1.3.6.1.4.1.311.60.2.1.2",
	"jurisdictionc":          "1.3.6.1.4.1.311.60.2.1.3",
}

// names is how String writes the attribute types it names.
var names = map[string]string{
	"2.5.4.3":                    "CN",
	"2.5.4.7":                    "L",
	"2.5.4.8":                    "ST",
	"2.5.4.10":                   "O",
	"2.5.4.11":                   "OU",
	"2.5.4.6":                    "C",
	"2.5.4.9":                    "STREET",
	"0.9.2342.19200300.100.1.25": "DC",
	"0.9.2342.19200300.100.1.1":  "UID",
}

// Equal reports whether n and other are the same name: the same RDNs in
// the same order, each with the same attributes. Values are compared
// exactly, case included.
func (n Name) Equal(other Name) bool {
	return slices.EqualFunc(n.rdns, other.rdns, slices.Equal[[]attribute])
}

// String is n as Parse reads it.
func (n Name) String() string {
	var b strings.Builder
	for i, rdn := range n.rdns {
		if i > 0 {
			b.WriteByte(',')
		}
		for j, a := range rdn {
			if j > 0 {
				b.WriteByte('+')
			}
			b.WriteString(cmp.Or(names[a.oid], a.oid))
			b.WriteByte('=')
			b.WriteString(a.value)
		}
	}
	return b.String()
}

// escape is text as a value of an RFC 4514 string (§2.4).
func escape(text string) string {
	var b strings.Builder
	for i := range len(text) {
		c := text[i]
		switch {
		case c == 0:
			b.WriteString(`\00`)
			continue
		case strings.IndexByte(`"+,;<>\`, c) >= 0,
			c == '#' && i == 0,
			c == ' ' && (i == 0 || i == len(text)-1):
			b.WriteByte('\\')
		}
		b.WriteByte(c)
	}
	return b.String()
}

// newRDN is an RDN of attributes, in the order Equal compares.
func newRDN(attributes []attribute) []attribute {
	slices.SortFunc(attributes, func(a, b attribute) int {
		return cmp.Or(cmp.Compare(a.oid, b.oid), cmp.Compare(a.value, b.value))
	})
	return attributes
}

// newAttribute is an attribute of type oid whose value is der.
func newAttribute(oid string, der []byte) attribute {
	var value any
	if rest, err := asn1.Unmarshal(der, &value); err == nil && len(rest) == 0 {
		if text, ok := value.(string); ok && utf8.ValidString(text) {
			return attribute{oid: oid, value: escape(text)}
		}
	}
	return attribute{oid: oid, value: "#" + hex.EncodeToString(der)}
}

type (
	encodedAttribute struct {
		Type  asn1.ObjectIdentifier
		Value asn1.RawValue
	}
	// encoding/asn1 reads a slice type whose name ends in "SET" as a SET.
	encodedSET []encodedAttribute
)

// FromDER is the name der encodes: a certificate's RawSubject.
func FromDER(der []byte) (Name, error) {
	var sequence []encodedSET
	rest, err := asn1.Unmarshal(der, &sequence)
	switch {
	case err != nil:
		return Name{}, fmt.Errorf("subject: %w", err)
	case len(rest) != 0:
		return Name{}, errors.New("subject: trailing data")
	}
	n := Name{rdns: make([][]attribute, 0, len(sequence))}
	for _, set := range slices.Backward(sequence) {
		rdn := make([]attribute, 0, len(set))
		for _, a := range set {
			rdn = append(rdn, newAttribute(a.Type.String(), a.Value.FullBytes))
		}
		n.rdns = append(n.rdns, newRDN(rdn))
	}
	return n, nil
}

// Parse reads s, a distinguished name in RFC 4514's string form: the
// certificate's last RDN first, separated by ",". Its errors say what to
// write instead, since the forms other tools print, with spaces around
// the separators or "/" between the RDNs, aren't this one.
func Parse(s string) (Name, error) {
	if s == "" {
		return Name{}, errors.New("is empty")
	}
	p := parser{rest: s}
	var n Name
	for {
		rdn, err := p.rdn()
		if err != nil {
			return Name{}, err
		}
		n.rdns = append(n.rdns, rdn)
		if !p.skip(',') {
			return n, nil
		}
	}
}

// excerpt is s, quoted, or its start if it is long: a federated client's
// string comes from its own metadata, and an error quoting it is logged.
func excerpt(s string) string {
	const longest = 80
	if len(s) > longest {
		return fmt.Sprintf("%q...", s[:longest])
	}
	return fmt.Sprintf("%q", s)
}

// parser reads a string from the front of rest.
type parser struct{ rest string }

// skip drops c from the front of rest, reporting whether it was there.
func (p *parser) skip(c byte) bool {
	if p.rest == "" || p.rest[0] != c {
		return false
	}
	p.rest = p.rest[1:]
	return true
}

// rdn reads one RDN: its attributes, separated by "+".
func (p *parser) rdn() ([]attribute, error) {
	var attributes []attribute
	for {
		a, err := p.attribute()
		if err != nil {
			return nil, err
		}
		attributes = append(attributes, a)
		if !p.skip('+') {
			return newRDN(attributes), nil
		}
	}
}

// attribute reads one type=value.
func (p *parser) attribute() (attribute, error) {
	name, rest, found := strings.Cut(p.rest, "=")
	if !found {
		return attribute{}, fmt.Errorf(`%s isn't an attribute: write type=value, and "," or "+" inside a value as "\," or "\+"`, excerpt(p.rest))
	}
	oid, err := attributeType(name)
	if err != nil {
		return attribute{}, err
	}
	p.rest = rest
	if p.skip('#') {
		return p.hexValue(oid)
	}
	value, err := p.textValue()
	if err != nil {
		return attribute{}, fmt.Errorf("the value of %s %w", excerpt(name), err)
	}
	return attribute{oid: oid, value: escape(value)}, nil
}

// attributeType is the dotted OID of the attribute type name, itself a
// dotted OID or one of descriptors.
func attributeType(name string) (string, error) {
	if oid, ok := descriptors[canonical.LowerASCII(name)]; ok {
		return oid, nil
	}
	switch {
	case isDottedOID(name):
		return name, nil
	case strings.TrimSpace(name) != name:
		return "", fmt.Errorf(`there is a space beside the attribute type in %s: write none around ",", "+" or "="`, excerpt(name))
	case strings.HasPrefix(name, "/"):
		return "", fmt.Errorf(`%s starts with "/": write the last attribute first, separated by "," (CN=client,O=Example)`, excerpt(name))
	case strings.ContainsAny(name, ",+"):
		return "", fmt.Errorf(`%s isn't an attribute type: write "," or "+" inside a value as "\," or "\+"`, excerpt(name))
	}
	return "", fmt.Errorf("%s isn't an attribute type known here: write its dotted OID", excerpt(name))
}

// isDottedOID reports whether s is an OID in RFC 4512 §1.4's numericoid
// form: numbers without leading zeros, separated by dots.
func isDottedOID(s string) bool {
	arcs := strings.Split(s, ".")
	for _, arc := range arcs {
		if arc == "" || strings.Trim(arc, "0123456789") != "" || (arc[0] == '0' && arc != "0") {
			return false
		}
	}
	return len(arcs) > 1
}

// hexValue reads the rest of a value written as "#" and the hexadecimal
// of its DER.
func (p *parser) hexValue(oid string) (attribute, error) {
	end := strings.IndexAny(p.rest, ",+")
	if end < 0 {
		end = len(p.rest)
	}
	encoded := p.rest[:end]
	der, err := hex.DecodeString(encoded)
	if err != nil {
		return attribute{}, fmt.Errorf(`%s isn't hexadecimal: write a value that starts with "#" as "\#..."`, excerpt("#"+encoded))
	}
	var raw asn1.RawValue
	if rest, err := asn1.Unmarshal(der, &raw); err != nil || len(rest) != 0 || !bytes.Equal(raw.FullBytes, der) {
		return attribute{}, fmt.Errorf(`%s isn't the DER of one value`, excerpt("#"+encoded))
	}
	p.rest = p.rest[end:]
	return newAttribute(oid, der), nil
}

// textValue reads a value written as text, up to the "," or "+" that
// ends it, or the string's end.
func (p *parser) textValue() (string, error) {
	var b strings.Builder
	if strings.HasPrefix(p.rest, " ") {
		return "", errors.New(`starts with a space: write "\ " if it is part of the value`)
	}
	trailingSpace := false
	for p.rest != "" && p.rest[0] != ',' && p.rest[0] != '+' {
		trailingSpace = p.rest[0] == ' '
		c, err := p.character()
		if err != nil {
			return "", err
		}
		b.WriteByte(c)
	}
	switch value := b.String(); {
	case trailingSpace:
		return "", errors.New(`ends with a space: write "\ " if it is part of the value`)
	case !utf8.ValidString(value):
		return "", errors.New("isn't UTF-8")
	default:
		return value, nil
	}
}

// character reads one byte of a value: itself, or escaped with "\"
// before it or before its two hexadecimal digits.
func (p *parser) character() (byte, error) {
	c := p.rest[0]
	switch {
	case c == 0 || strings.IndexByte(`";<>`, c) >= 0:
		return 0, fmt.Errorf(`has an unescaped %q: write "\" before it`, string(c))
	case c != '\\':
		p.rest = p.rest[1:]
		return c, nil
	case len(p.rest) >= 2 && strings.IndexByte(`"+,;<>\ #=`, p.rest[1]) >= 0:
		c = p.rest[1]
		p.rest = p.rest[2:]
		return c, nil
	case len(p.rest) >= 3:
		if decoded, err := hex.DecodeString(p.rest[1:3]); err == nil {
			p.rest = p.rest[3:]
			return decoded[0], nil
		}
	}
	return 0, errors.New(`has a "\" that escapes nothing: write "\\" for one`)
}
