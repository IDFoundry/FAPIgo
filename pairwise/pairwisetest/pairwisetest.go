// Package pairwisetest holds the contract test suite for a
// pairwise.Deriver: what a deriver of pairwise subjects of your own
// must do. It is in a package of its own so that importing pairwise
// doesn't put package testing into a program. In this release it runs
// the suite of the same name in package pairwise, where the contract is
// documented; the suite itself moves here in the next release, and
// pairwise's is removed.
package pairwisetest

import (
	"testing"

	"go.idfoundry.dev/fapigo/pairwise"
)

// TestDeriverContract checks the deriver factory returns against the
// contract of pairwise.Deriver. See pairwise.TestDeriverContract for
// what it checks, and what factory must return.
func TestDeriverContract(t *testing.T, factory func(t *testing.T) pairwise.Deriver) {
	t.Helper()
	pairwise.TestDeriverContract(t, factory)
}
