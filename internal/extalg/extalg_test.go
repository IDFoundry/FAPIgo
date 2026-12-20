package extalg

import (
	"crypto/tls"
	"encoding/json"
	"testing"

	fapi "go.idfoundry.dev/fapigo"
)

type set []fapi.SignatureAlgorithm

type inner struct {
	Algorithm fapi.SignatureAlgorithm
	List      set
}

type config struct {
	Name       string
	Algorithms inner
	Federation *inner
	Anchors    []inner
	JWKS       json.RawMessage
	TLS        *tls.Config
	hidden     fapi.SignatureAlgorithm
}

func TestFind(t *testing.T) {
	for name, tc := range map[string]struct {
		cfg   any
		path  string
		alg   fapi.SignatureAlgorithm
		found bool
	}{
		"FAPI 2.0 only": {config{Algorithms: inner{Algorithm: fapi.ES256, List: set{fapi.PS256, fapi.EdDSA, fapi.Ed25519}}}, "", 0, false},
		"a field":       {config{Algorithms: inner{Algorithm: fapi.ES384}}, "Algorithms.Algorithm", fapi.ES384, true},
		"a set entry":   {config{Algorithms: inner{List: set{fapi.ES256, fapi.ES512}}}, "Algorithms.List[1]", fapi.ES512, true},
		"through a pointer": {
			config{Federation: &inner{Algorithm: fapi.ES384}}, "Federation.Algorithm", fapi.ES384, true,
		},
		"in a slice of structs": {
			config{Anchors: []inner{{}, {List: set{fapi.ES512}}}}, "Anchors[1].List[0]", fapi.ES512, true,
		},
		"an unexported field":    {config{hidden: fapi.ES384}, "", 0, false},
		"an invalid value":       {config{Algorithms: inner{Algorithm: 99}}, "", 0, false},
		"a foreign type":         {config{TLS: &tls.Config{}}, "", 0, false},
		"a byte slice":           {config{JWKS: json.RawMessage(`{"keys":[]}`)}, "", 0, false},
		"a pointer to a config":  {&config{Algorithms: inner{Algorithm: fapi.ES512}}, "Algorithms.Algorithm", fapi.ES512, true},
		"an algorithm by itself": {fapi.ES384, "", fapi.ES384, true},
		"nil":                    {nil, "", 0, false},
	} {
		t.Run(name, func(t *testing.T) {
			path, alg, found := Find(tc.cfg)
			if path != tc.path || alg != tc.alg || found != tc.found {
				t.Errorf("Find = %q, %v, %v; want %q, %v, %v", path, alg, found, tc.path, tc.alg, tc.found)
			}
		})
	}
}

// TestFindRestricted: ML-DSA-65 and ML-DSA-87 are found anywhere but the
// fields allowed names, which cover everything under them; other
// extension algorithms aren't restricted.
func TestFindRestricted(t *testing.T) {
	for _, ml := range []fapi.SignatureAlgorithm{fapi.MLDSA65, fapi.MLDSA87} {
		t.Run(ml.String(), func(t *testing.T) {
			for name, tc := range map[string]struct {
				cfg     any
				allowed []string
				path    string
				found   bool
			}{
				"in an allowed set":             {config{Algorithms: inner{List: set{fapi.ES256, ml}}}, []string{"Algorithms.List"}, "", false},
				"in an allowed field":           {config{Algorithms: inner{Algorithm: ml}}, []string{"Algorithms.Algorithm"}, "", false},
				"under an allowed struct":       {config{Algorithms: inner{Algorithm: ml}}, []string{"Algorithms"}, "", false},
				"beside an allowed field":       {config{Algorithms: inner{Algorithm: ml}}, []string{"Algorithms.List"}, "Algorithms.Algorithm", true},
				"nothing allowed":               {config{Algorithms: inner{List: set{ml}}}, nil, "Algorithms.List[0]", true},
				"an allowed name further down":  {config{Federation: &inner{Algorithm: ml}}, []string{"Algorithm"}, "Federation.Algorithm", true},
				"other extensions aren't found": {config{Algorithms: inner{Algorithm: fapi.ES384, List: set{fapi.ES512}}}, nil, "", false},
			} {
				t.Run(name, func(t *testing.T) {
					path, alg, found := FindRestricted(tc.cfg, tc.allowed...)
					if path != tc.path || found != tc.found || (found && alg != ml) {
						t.Errorf("FindRestricted = %q, %v, %v; want %q, %v", path, alg, found, tc.path, tc.found)
					}
				})
			}
		})
	}
}

func TestTypeName(t *testing.T) {
	c := &config{}
	for name, tc := range map[string]struct {
		v    any
		want string
	}{
		"a value":             {inner{}, "inner"},
		"a pointer":           {&inner{}, "inner"},
		"a pointer's pointer": {&c, "config"},
		"nil":                 {nil, ""},
	} {
		if got := TypeName(tc.v); got != tc.want {
			t.Errorf("%s: TypeName = %q, want %q", name, got, tc.want)
		}
	}
}

func TestRefusedNamesThePathAndTheSwitch(t *testing.T) {
	got := Refused("server", "Config.Algorithms.IDToken[1]", "Config.ExtensionAlgorithms", fapi.ES384).Error()
	want := "server: Config.Algorithms.IDToken[1] is ES384, which FAPI 2.0 Security Profile §5.4.1 doesn't list: set Config.ExtensionAlgorithms to allow it"
	if got != want {
		t.Errorf("Refused = %q, want %q", got, want)
	}
}
