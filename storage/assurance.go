package storage

// StoreAssurance is a self-asserted declaration of a storage backend's
// operational guarantees. A storage implementation (ClientRepository,
// TransactionStore, GrantStore, ReplayStore, SessionStore, NonceStore,
// AccessTokenStore, RevocationStore, BackchannelAuthenticationStore,
// PairwiseSubjectStore, and the optional InteractionLookup,
// PushedRequestLookup, GrantRegistry and BackchannelInbox) optionally
// implements it by exposing a Capabilities method; server, client and
// resource each check the stores they're given under their production
// assurance level rather than trusting that a store meant for a quick
// prototype (e.g. an in-memory map) is safe to run in production.
//
// Because these properties are self-asserted, not verified, a
// downstream (or first-party) implementation should also run the
// reusable contract test suite package storagetest provides — the
// Test*Contract function for its interface (storagetest.TestGrantStoreContract,
// storagetest.TestTransactionStoreContract, storagetest.TestReplayStoreContract,
// storagetest.TestSessionStoreContract, storagetest.TestNonceStoreContract,
// storagetest.TestAccessTokenStoreContract, storagetest.TestBackchannelAuthenticationStoreContract,
// storagetest.TestRevocationStoreContract, storagetest.TestClientRepositoryContract,
// storagetest.TestPairwiseSubjectStoreContract, storagetest.TestInteractionLookupContract,
// storagetest.TestPushedRequestLookupContract, storagetest.TestGrantRegistryContract,
// storagetest.TestBackchannelInboxContract, storagetest.TestPairwiseSubjectEraserContract)
// — against its own factory, rather than
// relying on the capability declaration alone. The contract suite
// verifies what's observable through the public interface (the
// single-use/atomic-consume guarantee under concurrency, faithful
// round-tripping of stored fields, replay/duplicate rejection,
// namespace isolation); it cannot verify claims that are specific to a
// backend's own storage technology and invisible at this interface
// (encryption at rest, cross-instance consistency, transactional
// rollback behavior) — verifying those remains the implementation's own
// responsibility.
//
// A declaration is the operator's promise about the implementation, not
// something this library verifies: production assurance trusts it, so
// declare only what the implementation actually provides.
//
// A declaration describes the declaring type's own behaviour. A type
// embedding a store that declares it (any sqlstore store, say) inherits
// the declaration through Go's method promotion, and production
// assurance can't tell it from one the wrapper made itself. A wrapper
// that changes what the declaration covers must override Capabilities
// with what the wrapper provides: a per-process cache in front of a
// shared store isn't CrossInstanceConsistent, and a copy of records kept
// unencrypted isn't EncryptedAtRest.
type StoreAssurance interface {
	Capabilities() Capabilities
}

// Capabilities describes what a storage backend's implementer asserts
// about its operational guarantees.
type Capabilities struct {
	// Durable means state survives a process restart — an in-memory map
	// is not durable.
	Durable bool

	// AtomicConsume means every Consume/Redeem/CompleteAuthorization/
	// UseOnce-style method (and DecideBackchannelAuthentication and an
	// approved PollBackchannelAuthentication) is a single atomic
	// check-and-retire operation: two concurrent calls for the same key
	// can never both succeed. BeginAuthorization isn't one: it's
	// repeatable until an interaction completes. For a store used by one process only — a
	// native app's own session store — a mutex around the read and the
	// delete gives that. A store other processes also open (an app
	// extension or widget sharing the app's data container) needs what
	// holds across processes: a file lock, or the database's own
	// transaction.
	AtomicConsume bool

	// SerializableRedemption means concurrent operations on *different*
	// keys do not observe each other's partial effects — the backend
	// provides at least SERIALIZABLE (or equivalent) isolation for the
	// operations this package's interfaces define.
	//
	// Deprecated: nothing in this module reads it, so declaring it
	// changes nothing. It is removed in a later release; stop setting
	// it.
	SerializableRedemption bool

	// CrossInstanceConsistent means the store is safe to share across
	// multiple server processes/instances (e.g. a shared database, not a
	// per-process in-memory map) — required for any horizontally scaled
	// deployment.
	CrossInstanceConsistent bool

	// EncryptedAtRest means persisted data is encrypted at rest.
	//
	// Deprecated: nothing in this module reads it, so declaring it
	// changes nothing. It is removed in a later release; stop setting
	// it.
	EncryptedAtRest bool
}
