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
