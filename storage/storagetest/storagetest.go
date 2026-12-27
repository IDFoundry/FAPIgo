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
// doesn't put package testing into a program. In this release each one
// here runs the suite of the same name in package storage, where its
// contract is documented; the suites themselves move here in the next
// release, and storage's are removed.
package storagetest

import (
	"testing"

	"go.idfoundry.dev/fapigo/storage"
)

// TestGrantStoreContract checks the store factory returns against the
// contract of storage.GrantStore. See storage.TestGrantStoreContract
// for what it checks, and what factory must return.
func TestGrantStoreContract(t *testing.T, factory func() storage.GrantStore) {
	t.Helper()
	storage.TestGrantStoreContract(t, factory)
}

// TestTransactionStoreContract checks the store factory returns against the
// contract of storage.TransactionStore. See storage.TestTransactionStoreContract
// for what it checks, and what factory must return.
func TestTransactionStoreContract(t *testing.T, factory func() storage.TransactionStore) {
	t.Helper()
	storage.TestTransactionStoreContract(t, factory)
}

// TestReplayStoreContract checks the store factory returns against the
// contract of storage.ReplayStore. See storage.TestReplayStoreContract
// for what it checks, and what factory must return.
func TestReplayStoreContract(t *testing.T, factory func() storage.ReplayStore) {
	t.Helper()
	storage.TestReplayStoreContract(t, factory)
}

// TestSessionStoreContract checks the store factory returns against the
// contract of storage.SessionStore. See storage.TestSessionStoreContract
// for what it checks, and what factory must return.
func TestSessionStoreContract(t *testing.T, factory func() storage.SessionStore) {
	t.Helper()
	storage.TestSessionStoreContract(t, factory)
}

// TestNonceStoreContract checks the store factory returns against the
// contract of storage.NonceStore. See storage.TestNonceStoreContract
// for what it checks, and what factory must return.
func TestNonceStoreContract(t *testing.T, factory func() storage.NonceStore) {
	t.Helper()
	storage.TestNonceStoreContract(t, factory)
}

// TestAccessTokenStoreContract checks the store factory returns against the
// contract of storage.AccessTokenStore. See storage.TestAccessTokenStoreContract
// for what it checks, and what factory must return.
func TestAccessTokenStoreContract(t *testing.T, factory func() storage.AccessTokenStore) {
	t.Helper()
	storage.TestAccessTokenStoreContract(t, factory)
}

// TestBackchannelAuthenticationStoreContract checks the store factory returns against the
// contract of storage.BackchannelAuthenticationStore. See storage.TestBackchannelAuthenticationStoreContract
// for what it checks, and what factory must return.
func TestBackchannelAuthenticationStoreContract(t *testing.T, factory func() storage.BackchannelAuthenticationStore) {
	t.Helper()
	storage.TestBackchannelAuthenticationStoreContract(t, factory)
}

// TestRevocationStoreContract checks the store factory returns against the
// contract of storage.RevocationStore. See storage.TestRevocationStoreContract
// for what it checks, and what factory must return.
func TestRevocationStoreContract(t *testing.T, factory func() storage.RevocationStore) {
	t.Helper()
	storage.TestRevocationStoreContract(t, factory)
}

// TestClientRepositoryContract checks the store factory returns against the
// contract of storage.ClientRepository. See storage.TestClientRepositoryContract
// for what it checks, and what factory must return.
func TestClientRepositoryContract(t *testing.T, factory func(clients []storage.RegisteredClient) storage.ClientRepository) {
	t.Helper()
	storage.TestClientRepositoryContract(t, factory)
}

// TestPairwiseSubjectStoreContract checks the store factory returns against the
// contract of storage.PairwiseSubjectStore. See storage.TestPairwiseSubjectStoreContract
// for what it checks, and what factory must return.
func TestPairwiseSubjectStoreContract(t *testing.T, factory func() storage.PairwiseSubjectStore) {
	t.Helper()
	storage.TestPairwiseSubjectStoreContract(t, factory)
}

// TestInteractionLookupContract checks the store factory returns against the
// contract of storage.InteractionLookup. See storage.TestInteractionLookupContract
// for what it checks, and what factory must return.
func TestInteractionLookupContract(t *testing.T, factory func() (storage.TransactionStore, storage.InteractionLookup)) {
	t.Helper()
	storage.TestInteractionLookupContract(t, factory)
}

// TestPushedRequestLookupContract checks the store factory returns against the
// contract of storage.PushedRequestLookup. See storage.TestPushedRequestLookupContract
// for what it checks, and what factory must return.
func TestPushedRequestLookupContract(t *testing.T, factory func() (storage.TransactionStore, storage.PushedRequestLookup)) {
	t.Helper()
	storage.TestPushedRequestLookupContract(t, factory)
}

// TestGrantRegistryContract checks the store factory returns against the
// contract of storage.GrantRegistry. See storage.TestGrantRegistryContract
// for what it checks, and what factory must return.
func TestGrantRegistryContract(t *testing.T, factory func() storage.GrantRegistry) {
	t.Helper()
	storage.TestGrantRegistryContract(t, factory)
}

// TestBackchannelInboxContract checks the store factory returns against the
// contract of storage.BackchannelInbox. See storage.TestBackchannelInboxContract
// for what it checks, and what factory must return.
func TestBackchannelInboxContract(t *testing.T, factory func() storage.BackchannelInbox) {
	t.Helper()
	storage.TestBackchannelInboxContract(t, factory)
}

// TestPairwiseSubjectEraserContract checks the store factory returns against the
// contract of storage.PairwiseSubjectEraser. See storage.TestPairwiseSubjectEraserContract
// for what it checks, and what factory must return.
func TestPairwiseSubjectEraserContract(t *testing.T, factory func() storage.PairwiseSubjectEraser) {
	t.Helper()
	storage.TestPairwiseSubjectEraserContract(t, factory)
}
