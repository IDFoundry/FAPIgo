package keys

import (
	"testing"

	fapi "go.idfoundry.dev/fapigo"
)

// NewURISourceForContract is a ClientJWKSSource fetching each of
// documents' clients from a test server, as newURISource builds it, for
// the contract test: keystest imports this package, so the test that
// runs its suite can't be one of this package's internal ones.
func NewURISourceForContract(t *testing.T, documents map[fapi.ClientID][]byte) *ClientJWKSSource {
	t.Helper()
	src, _, _ := newURISource(t, documents)
	return src
}
