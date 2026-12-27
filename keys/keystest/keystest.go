// Package keystest holds the contract test suite for a
// keys.ClientKeySource: what a source of clients' keys of your own must
// do. It is in a package of its own so that importing keys doesn't put
// package testing into a program. In this release it runs the suite of
// the same name in package keys, where the contract is documented; the
// suite itself moves here in the next release, and keys' is removed.
package keystest

import (
	"testing"

	fapi "go.idfoundry.dev/fapigo"
	"go.idfoundry.dev/fapigo/keys"
)

// TestClientKeySourceContract checks the source newSource returns
// against the contract of keys.ClientKeySource. See
// keys.TestClientKeySourceContract for what it checks, and what
// newSource is given and must return.
func TestClientKeySourceContract(t *testing.T, newSource func(t *testing.T, clients map[fapi.ClientID][]byte) keys.ClientKeySource) {
	t.Helper()
	keys.TestClientKeySourceContract(t, newSource)
}
