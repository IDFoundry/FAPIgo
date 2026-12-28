package validation_test

import (
	"testing"

	fapi "go.idfoundry.dev/fapigo"
	"go.idfoundry.dev/fapigo/internal/validation"
)

// TestAdditionalAlgorithms: a list of further algorithms is accepted
// when each is defined, differs from the signing algorithm and occurs
// once, an empty list included; the first entry at fault is named by
// the field and its index.
func TestAdditionalAlgorithms(t *testing.T) {
	const field = "Config.Further"
	for name, tc := range map[string]struct {
		additional []fapi.SignatureAlgorithm
		want       string
	}{
		"none":             {nil, ""},
		"empty":            {[]fapi.SignatureAlgorithm{}, ""},
		"two others":       {[]fapi.SignatureAlgorithm{fapi.PS256, fapi.EdDSA}, ""},
		"unset entry":      {[]fapi.SignatureAlgorithm{fapi.PS256, 0}, "Config.Further[1] is not a signature algorithm"},
		"undefined entry":  {[]fapi.SignatureAlgorithm{255}, "Config.Further[0] is not a signature algorithm"},
		"the signing one":  {[]fapi.SignatureAlgorithm{fapi.PS256, fapi.ES256}, "Config.Further[1] is ES256, the algorithm signed with: list only further algorithms"},
		"a repeated entry": {[]fapi.SignatureAlgorithm{fapi.PS256, fapi.EdDSA, fapi.PS256}, "Config.Further[2] repeats PS256"},
	} {
		err := validation.AdditionalAlgorithms(field, fapi.ES256, tc.additional)
		if got := errorText(err); got != tc.want {
			t.Errorf("AdditionalAlgorithms(%s) = %q, want %q", name, got, tc.want)
		}
	}
}

func errorText(err error) string {
	if err == nil {
		return ""
	}
	return err.Error()
}
