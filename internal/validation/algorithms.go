package validation

import (
	"fmt"
	"slices"

	fapi "go.idfoundry.dev/fapigo"
)

// AdditionalAlgorithms checks additional, the signature algorithms a
// configuration lists beside the one it signs with: each must be a
// defined algorithm, none may be signing itself, and none may occur
// twice. field names the list in the error, which names the entry at
// fault by its index.
func AdditionalAlgorithms(field string, signing fapi.SignatureAlgorithm, additional []fapi.SignatureAlgorithm) error {
	for i, alg := range additional {
		switch {
		case !alg.IsValid():
			return fmt.Errorf("%s[%d] is not a signature algorithm", field, i)
		case alg == signing:
			return fmt.Errorf("%s[%d] is %v, the algorithm signed with: list only further algorithms", field, i, alg)
		case slices.Contains(additional[:i], alg):
			return fmt.Errorf("%s[%d] repeats %v", field, i, alg)
		}
	}
	return nil
}
