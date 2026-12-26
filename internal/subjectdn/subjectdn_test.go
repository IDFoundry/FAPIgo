package subjectdn

import (
	"crypto/x509/pkix"
	"encoding/asn1"
	"strings"
	"testing"
)

var (
	oidCN    = asn1.ObjectIdentifier{2, 5, 4, 3}
	oidO     = asn1.ObjectIdentifier{2, 5, 4, 10}
	oidOU    = asn1.ObjectIdentifier{2, 5, 4, 11}
	oidC     = asn1.ObjectIdentifier{2, 5, 4, 6}
	oidDC    = asn1.ObjectIdentifier{0, 9, 2342, 19200300, 100, 1, 25}
	oidEmail = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 1}
	oidOrgID = asn1.ObjectIdentifier{2, 5, 4, 97}
)

// rdn is one RDN of the attributes given as type, value pairs.
func rdn(typesAndValues ...any) pkix.RelativeDistinguishedNameSET {
	var set pkix.RelativeDistinguishedNameSET
	for i := 0; i < len(typesAndValues); i += 2 {
		set = append(set, pkix.AttributeTypeAndValue{Type: typesAndValues[i].(asn1.ObjectIdentifier), Value: typesAndValues[i+1]})
	}
	return set
}

func fromRDNs(t testing.TB, rdns pkix.RDNSequence) Name {
	t.Helper()
	der, err := asn1.Marshal(rdns)
	if err != nil {
		t.Fatalf("Marshal: %v", err)
	}
	n, err := FromDER(der)
	if err != nil {
		t.Fatalf("FromDER: %v", err)
	}
	return n
}

// TestParseNamesTheCertificatesSubject: a string names a certificate's
// subject in any spelling RFC 4514 gives it, and no other subject.
func TestParseNamesTheCertificatesSubject(t *testing.T) {
	client := pkix.RDNSequence{rdn(oidC, "GB"), rdn(oidO, "Acme, Ltd"), rdn(oidCN, "client")}
	domain := pkix.RDNSequence{rdn(oidDC, "example"), rdn(oidDC, "acme"), rdn(oidCN, "client")}
	organization := pkix.RDNSequence{rdn(oidC, "GB"), rdn(oidOrgID, "PSDGB-FCA-1"), rdn(oidCN, "client")}
	multi := pkix.RDNSequence{rdn(oidO, "Bank"), rdn(oidCN, "client", oidOU, "Pay+Go")}
	number := pkix.RDNSequence{rdn(oidO, "Bank"), rdn(oidOU, 7)}
	text := pkix.RDNSequence{rdn(oidCN, "#020107")}
	hash := pkix.RDNSequence{rdn(oidCN, "#1 é ")}
	for name, tc := range map[string]struct {
		subject pkix.RDNSequence
		s       string
		want    bool
	}{
		"as RFC 4514 writes it":                {client, `CN=client,O=Acme\, Ltd,C=GB`, true},
		"types in another case":                {client, `cn=client,o=Acme\, Ltd,c=GB`, true},
		"a type as its OID":                    {client, `2.5.4.3=client,O=Acme\, Ltd,C=GB`, true},
		"a character as its hex":               {client, `CN=client,O=Acme\2C\20Ltd,C=GB`, true},
		"a value as its DER":                   {client, `CN=#0c06636c69656e74,O=Acme\, Ltd,C=GB`, true},
		"a value as DER of another type":       {client, `CN=#1306636c69656e74,O=Acme\, Ltd,C=GB`, true},
		"RDNs in another order":                {client, `C=GB,O=Acme\, Ltd,CN=client`, false},
		"a value in another case":              {client, `CN=Client,O=Acme\, Ltd,C=GB`, false},
		"another value":                        {client, `CN=other,O=Acme\, Ltd,C=GB`, false},
		"another type":                         {client, `OU=client,O=Acme\, Ltd,C=GB`, false},
		"without its last RDN":                 {client, `O=Acme\, Ltd,C=GB`, false},
		"without its first RDN":                {client, `CN=client,O=Acme\, Ltd`, false},
		"with an RDN it hasn't":                {client, `CN=client,O=Acme\, Ltd,C=GB,O=x`, false},
		"DC by name":                           {domain, `CN=client,DC=acme,DC=example`, true},
		"DC as Go writes it":                   {domain, `CN=client,0.9.2342.19200300.100.1.25=acme,0.9.2342.19200300.100.1.25=example`, true},
		"DCs swapped":                          {domain, `CN=client,DC=example,DC=acme`, false},
		"organizationIdentifier by name":       {organization, `CN=client,organizationIdentifier=PSDGB-FCA-1,C=GB`, true},
		"organizationIdentifier as RFC 4514's": {organization, `CN=client,2.5.4.97=#130b50534447422d4643412d31,C=GB`, true},
		"an RDN of two attributes":             {multi, `CN=client+OU=Pay\+Go,O=Bank`, true},
		"its attributes in another order":      {multi, `OU=Pay\+Go+CN=client,O=Bank`, true},
		"one of its two attributes":            {multi, `CN=client,O=Bank`, false},
		"its two attributes as two RDNs":       {multi, `CN=client,OU=Pay\+Go,O=Bank`, false},
		"a number as its DER":                  {number, `OU=#020107,O=Bank`, true},
		"a number as text":                     {number, `OU=7,O=Bank`, false},
		"another number":                       {number, `OU=#020108,O=Bank`, false},
		"a number left out":                    {number, `O=Bank`, false},
		"text that looks like DER, as DER":     {text, `CN=#020107`, false},
		"text that looks like DER, escaped":    {text, `CN=\#020107`, true},
		"escaped # and space, a byte in hex":   {hash, `CN=\#1 \C3\a9\ `, true},
	} {
		t.Run(name, func(t *testing.T) {
			parsed, err := Parse(tc.s)
			if err != nil {
				t.Fatalf("Parse(%q): %v", tc.s, err)
			}
			subject := fromRDNs(t, tc.subject)
			if got := parsed.Equal(subject); got != tc.want {
				t.Errorf("%q names %q: %v, want %v", tc.s, subject, got, tc.want)
			}
		})
	}
}

// TestParseRefusesWhatRFC4514DoesNotAllow: and says what to write. Each
// would otherwise be a registration that no certificate matches.
func TestParseRefusesWhatRFC4514DoesNotAllow(t *testing.T) {
	for s, want := range map[string]string{
		"":                        "is empty",
		"client":                  "write type=value",
		"CN=client,":              "write type=value",
		"CN=client+":              "write type=value",
		"CN=Acme, Ltd,O=x":        "space beside the attribute type",
		"CN=client, O=Acme":       "space beside the attribute type",
		"CN = client":             "space beside the attribute type",
		"CN= client":              "starts with a space",
		"CN=client ,O=Acme":       "ends with a space",
		"CN=Acme,Ltd,O=x":         `isn't an attribute type: write "," or "+"`,
		"/O=Acme/CN=client":       "write the last attribute first",
		"FOO=client":              "write its dotted OID",
		"=client":                 "write its dotted OID",
		"2.5.04.3=client":         "write its dotted OID",
		"2=client":                "write its dotted OID",
		`CN="client"`:             "unescaped",
		"CN=client;O=Acme":        "unescaped",
		"CN=a<b":                  "unescaped",
		"CN=a\x00b":               "unescaped",
		`CN=client\`:              "escapes nothing",
		`CN=client\x`:             "escapes nothing",
		`CN=client\zz`:            "escapes nothing",
		`CN=\c3`:                  "isn't UTF-8",
		"CN=\xff":                 "isn't UTF-8",
		"CN=#client":              "isn't hexadecimal",
		"CN=#":                    "isn't the DER of one value",
		"CN=#0c06":                "isn't the DER of one value",
		"CN=#0c06636c69656e7400":  "isn't the DER of one value",
		"CN=#0c06636c69656e74 ,O": "isn't hexadecimal",
	} {
		t.Run(s, func(t *testing.T) {
			n, err := Parse(s)
			if err == nil {
				t.Fatalf("Parse(%q) = %q, want an error", s, n)
			}
			if !strings.Contains(err.Error(), want) {
				t.Errorf("Parse(%q): %v, want it to say %q", s, err, want)
			}
		})
	}
}

// TestParseErrorsAreShort: they quote a string a federated client may
// have written, however long it is.
func TestParseErrorsAreShort(t *testing.T) {
	long := strings.Repeat("x", 10_000)
	for _, s := range []string{long, long + "=a", " " + long + "=a", "/" + long + "=a", "a," + long + "=a", "CN=#" + long, "2.5.4." + strings.Repeat("1", 10_000) + "= a"} {
		if _, err := Parse(s); err == nil || len(err.Error()) > 250 {
			t.Errorf("Parse(%.10q...): an error of %d characters, want a short one", s, len(err.Error()))
		}
	}
}

// TestParseReadsWhatOpenSSLPrints: "openssl x509 -subject -nameopt
// RFC2253" is how a client's string is usually made. These are its
// output, by OpenSSL 3.6.5, for the subjects beside them.
func TestParseReadsWhatOpenSSLPrints(t *testing.T) {
	for s, subject := range map[string]pkix.RDNSequence{
		`CN=client-1,OU=Clients,DC=acme,DC=example`:                           {rdn(oidDC, "example"), rdn(oidDC, "acme"), rdn(oidOU, "Clients"), rdn(oidCN, "client-1")},
		`emailAddress=ops@acme.example,CN=client-1,O=Acme\, Ltd,C=GB`:         {rdn(oidC, "GB"), rdn(oidO, "Acme, Ltd"), rdn(oidCN, "client-1"), rdn(oidEmail, "ops@acme.example")},
		`CN=client-1,organizationIdentifier=PSDGB-FCA-123456,O=Acme Ltd,C=GB`: {rdn(oidC, "GB"), rdn(oidO, "Acme Ltd"), rdn(oidOrgID, "PSDGB-FCA-123456"), rdn(oidCN, "client-1")},
	} {
		parsed, err := Parse(s)
		if err != nil {
			t.Errorf("Parse(%q): %v", s, err)
		} else if want := fromRDNs(t, subject); !parsed.Equal(want) {
			t.Errorf("Parse(%q) = %q, want %q", s, parsed, want)
		}
	}
}

// TestDescriptorsReadTheNamesStringWrites: the two tables agree.
func TestDescriptorsReadTheNamesStringWrites(t *testing.T) {
	for oid, name := range names {
		if got, err := attributeType(name); err != nil || got != oid {
			t.Errorf("attributeType(%q) = %q, %v, want %s", name, got, err, oid)
		}
	}
}

func TestFromDERRefusesWhatIsNotOneName(t *testing.T) {
	der, err := asn1.Marshal(pkix.RDNSequence{rdn(oidCN, "client")})
	if err != nil {
		t.Fatal(err)
	}
	for name, der := range map[string][]byte{"nothing": nil, "trailing data": append(der, 0), "cut short": der[:len(der)-1], "a number": {2, 1, 7}} {
		if n, err := FromDER(der); err == nil {
			t.Errorf("FromDER(%s) = %q, want an error", name, n)
		}
	}
}
