package subjectdn

import (
	"crypto/x509/pkix"
	"encoding/asn1"
	"strings"
	"testing"
	"unicode/utf8"
)

// FuzzParseSubjectDN: whatever Parse accepts, it accepts again as String writes
// it, as the same name.
func FuzzParseSubjectDN(f *testing.F) {
	for _, s := range []string{
		"CN=client", `CN=client+OU=a\+b,O=Acme\, Ltd,C=GB`, "CN=#0c06636c69656e74", "2.5.4.97=#020107,DC=a", `CN=\#\ \00\C3\a9\ `, "CN=", "O=a=b", "CN=a, O=b", "/CN=a",
	} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		n, err := Parse(s)
		if err != nil {
			return
		}
		again, err := Parse(n.String())
		if err != nil {
			t.Fatalf("Parse(%q) = %q, which Parse refuses: %v", s, n, err)
		}
		if !again.Equal(n) || again.String() != n.String() {
			t.Fatalf("Parse(%q) = %q, read again as %q", s, n, again)
		}
	})
}

// FuzzSubjectForms: a certificate's subject is named by this package's
// string for it and by Go's (pkix.RDNSequence's String), the one earlier
// versions told operators to register, and by neither once an attribute
// is changed.
func FuzzSubjectForms(f *testing.F) {
	f.Add("GB", "Acme, Ltd", "client", "x", true)
	f.Add(" a ", "#b", `"+;<>\`, "=", false)
	f.Add("", "\x00", "é", "é", true)
	f.Fuzz(func(t *testing.T, country, organization, commonName, id string, oneRDN bool) {
		rdns := pkix.RDNSequence{rdn(oidC, country), rdn(oidO, organization), rdn(oidCN, commonName, oidOrgID, id)}
		if !oneRDN {
			rdns = append(rdns[:2], rdn(oidCN, commonName), rdn(oidOrgID, id))
		}
		der, err := asn1.Marshal(rdns)
		if err != nil {
			return
		}
		subject, err := FromDER(der)
		if err != nil {
			t.Fatalf("FromDER: %v", err)
		}
		other := fromRDNs(t, append(pkix.RDNSequence{rdn(oidC, country+"x")}, rdns[1:]...))
		checkNamesOnly(t, subject.String(), subject, other)
		if s := rdns.String(); utf8.ValidString(s) && !strings.Contains(s, "\x00") {
			checkNamesOnly(t, s, subject, other)
		}
	})
}

// checkNamesOnly fails t unless Parse reads s as subject and not as other.
func checkNamesOnly(t *testing.T, s string, subject, other Name) {
	t.Helper()
	n, err := Parse(s)
	if err != nil {
		t.Fatalf("Parse(%q): %v", s, err)
	}
	if !n.Equal(subject) || n.Equal(other) {
		t.Fatalf("%q names %q: %v, and %q: %v, want only the first", s, subject, n.Equal(subject), other, n.Equal(other))
	}
}
