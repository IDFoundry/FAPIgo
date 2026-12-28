// Package storagetest holds the contract test suites for package
// storage's store interfaces: what a store of your own must do to be
// used by a server, a client or a resource server. Run the suite for
// each interface your store implements, from one of its tests:
//
//	func TestGrantStore(t *testing.T) {
//		storagetest.TestGrantStoreContract(t, func() storage.GrantStore { return newMyStore(t) })
//	}
//
// The suites are in a package of their own so that importing storage
// doesn't put package testing into a program. Each suite's
// documentation says what it checks, and what its factory must return.
// See ARCHITECTURE.md design rule 13 and storage.StoreAssurance for what
// passing a suite does and doesn't establish.
package storagetest
