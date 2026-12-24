// Package sqlstore holds durable implementations of the storage
// interfaces a FAPIgo Authorization Server (server.Dependencies) needs,
// and of a relying party's session store (client.Dependencies.Sessions),
// in a PostgreSQL or SQLite database reached through database/sql. It
// is a Go module of its own, go.idfoundry.dev/fapigo/sqlstore, so
// FAPIgo itself takes no database driver: bring the driver you use.
// Every store passes its storage.Test*Contract suite on both databases.
//
// # Setup
//
// Open the database with your driver, wrap it with New, and create its
// tables with Migrate:
//
//	sqlDB, err := sql.Open("pgx", dsn) // github.com/jackc/pgx/v5/stdlib
//	db, err := sqlstore.New(sqlDB, sqlstore.Postgres, sqlstore.Options{})
//	err = db.Migrate(ctx) // or db.CheckSchema(ctx), where a deployment step migrates
//
// Then take each store from the DB, one method per server.Dependencies
// field:
//
//	deps := server.Dependencies{
//		Clients:             db.Clients(),
//		Transactions:        db.Transactions(),
//		PushedRequestLookup: db.PushedRequestLookup(),
//		Grants:              db.BatchingGrants(),
//		Replay:              db.Replay(),
//		Nonces:              db.Nonces(),
//		Revocation:          db.BatchingRevocation(),
//		// ...
//	}
//
// (BatchingGrants and BatchingRevocation add the batch methods the
// server looks for — see Performance and scaling; db.Grants() and
// db.Revocation() alone work too, a few statements a request slower.
// Either Grants store revokes a revoked grant's refresh tokens — see
// Grant revocation.)
//
// and, for the features that need one, its store:
//
//	deps.AccessTokens = server.OpaqueAccessTokens{Store: db.AccessTokens()} // opaque access tokens; JWTs need none
//	deps.Backchannel = db.Backchannel()                                    // CIBA
//	deps.InteractionLookup = db.InteractionLookup()                        // Server.LookupInteraction
//	deps.GrantRegistry = db.GrantRegistry()                                // Server.ListGrants, RevokeListedGrant
//	deps.BackchannelInbox = db.BackchannelInbox()                          // Server.ListBackchannelInteractions
//	deps.PairwiseSubjects, err = pairwise.NewMapping(db.PairwiseSubjects()) // pairwise subs (Config.Subjects), random and mapped
//
// PushedRequestLookup is optional, but set it. Nobody authenticates at
// the authorization endpoint, and without the lookup the server claims
// an interaction slot in Replay for any request_uri of its form
// presented there, with any client_id, before Transactions says whether
// it exists: anyone who can reach the endpoint can have it write a
// replay row, kept for Limits.PushedRequestLifetime plus twice
// Limits.MaxClockSkew, for each request_uri they make up, and on SQLite
// each is a durable commit on the one writer, which the replay checks
// of pushed requests, token requests and DPoP proofs then queue behind.
// With it, a request_uri that is unknown, expired, already used or
// presented with another client_id is refused after one read, with
// nothing written. It declares the TransactionStore's capabilities, so
// server.New accepts it wherever it accepts Transactions. It needs
// FAPIgo v0.80.0 or later, which this module's own requirement covers.
//
// A relying party (package client) takes its session store from a DB
// the same way, for client.Dependencies.Sessions:
//
//	deps := client.Dependencies{
//		Sessions: db.Sessions(),
//		// ...
//	}
//
// Revocation and AccessTokens also serve a resource server
// (resource.Dependencies.Revocation and resource.OpaqueAccessTokens'
// store), as does Replay (resource.Dependencies.Replay, whose digests
// each role keeps in a namespace of its own): give it the same tables,
// through a DB with the same TablePrefix and Sealer, so a revocation or
// an access token the server records is seen there. Its DPoP nonce
// store (resource.Dependencies.Nonces, serverresource.Options.Nonces)
// is the exception: never the server's, whose nonces it would then
// accept (RFC 9449 §8, §9), but Nonces from a DB with a TablePrefix of
// its own:
//
//	rsDB, err := sqlstore.New(sqlDB, sqlstore.Postgres, sqlstore.Options{TablePrefix: "fapigo_rs_"})
//	err = rsDB.Migrate(ctx)
//	verifier, err := serverresource.NewVerifier(cfg, deps, serverresource.Options{
//		ResourceURLs: resourceURLs,
//		Nonces:       rsDB.Nonces(),
//	})
//
// (serverresource.NewVerifier refuses the server's own db.Nonces(), but
// can't tell two DBs with one TablePrefix apart.)
//
// A resource server in a process of its own, which builds
// resource.Dependencies itself, needs both DBs, and the shortest path
// is the wrong one: the same rsDB for everything, whose Revocation reads
// a table the server never writes, so a grant the server revokes is
// never revoked there, with nothing failing. Take its stores from
// ResourceServer instead, which takes each from the right DB and
// refuses two on one TablePrefix:
//
//	serverDB, err := sqlstore.New(sqlDB, sqlstore.Postgres, sqlstore.Options{Sealer: sealer}) // the server's tables
//	rsDB, err := sqlstore.New(sqlDB, sqlstore.Postgres, sqlstore.Options{TablePrefix: "fapigo_rs_"})
//	err = rsDB.Migrate(ctx)
//	stores, err := sqlstore.ResourceServer(serverDB, rsDB)
//	deps := resource.Dependencies{
//		AccessTokens: resource.OpaqueAccessTokens{Store: stores.AccessTokens, Issuer: issuer, Audience: audience}, // or JWTAccessTokens
//		Replay:       stores.Replay,
//		Revocation:   stores.BatchingRevocation,
//		Nonces:       stores.Nonces,
//		// ...
//	}
//
// A resource server needs far less of the database than the server
// does, and is often run in more places, so give it a database role of
// its own with just that, rather than the server's: SELECT on the
// server's access_tokens, revocations and schema_migrations (for
// CheckSchema) tables, SELECT and INSERT on its replay table, and its
// own TablePrefix's tables (which its Migrate creates, so that once,
// with CREATE on the schema, or by a deployment step). With the
// server's role, a resource server that's compromised could delete a
// revocation or rewrite the server's codes and refresh tokens. Only the
// server sweeps the tables they share: a resource server runs Sweep on
// its own DB alone, since a Sweep with a clock ahead of the server's
// would drop replay digests and revocations the server still needs.
//
// For SQLite, with a driver such as modernc.org/sqlite (pure Go, no
// cgo), open the file in WAL mode with a busy timeout, so readers don't
// wait on writers and a connection waits its turn for the write lock
// instead of failing:
//
//	sql.Open("sqlite", "file:fapigo.db?_pragma=busy_timeout(10000)&_pragma=journal_mode(WAL)")
//
// Migrate and CheckSchema refuse a database that isn't in WAL mode:
// without it, a read made while a write commits fails with SQLITE_BUSY
// unless its connection has a busy timeout, and under concurrent
// requests most of them would fail as outages. Options.SQLiteBusyTimeout
// covers this package's writes, which set it on their connection;
// reads get the DSN's busy_timeout, so give the DSN both.
// List busy_timeout first, so it applies to the pragmas after it. On a
// new file, the first connection switches the file to WAL mode (which
// lasts) as it opens, holding the write lock without waiting the busy
// timeout, so a connection another process opens at that moment fails
// with SQLITE_BUSY. Migrate retries that, so every process can run it at
// startup; but run Migrate before anything else uses a new file — or
// create and migrate the file once, from a deployment step, before
// starting the processes that share it.
//
// # Migrations
//
// The schema is versioned, its migrations embedded in the package.
// Nothing migrates implicitly — New doesn't touch the database: Migrate
// applies the migrations the database lacks, each in a transaction,
// once between any number of processes running it at once (a Postgres
// advisory lock; SQLite's write lock, waiting out a new file's switch
// to WAL mode — see Setup). Run it from a deployment step
// with a role that may create tables, or at startup; CheckSchema, at
// startup, fails fast where the schema is behind. Both refuse a schema
// a newer release of this package has migrated further, whose changes
// this one doesn't know. Options.TablePrefix ("fapigo_" by default)
// prefixes every table, schema_migrations included, so several DBs —
// OID4VCgo's sqlstore among them ("oid4vc_") — can share one database
// and one *sql.DB.
//
// Migration 0005, new in sqlstore v0.10, adds the refresh_token_grants
// table (see Grant revocation) and a revoked column, defaulting to 0, to
// refresh_tokens (see Revoked refresh tokens). It only adds: an instance
// of v0.9 still running keeps working on a database migrated to it,
// never reading the new table or column, so a rolling deploy can run
// Migrate first and then replace the instances. But v0.9's Migrate and
// CheckSchema refuse the newer schema, as every release's refuse one
// migrated further: once it's migrated, a v0.9 instance that starts —
// restarted, scaled out, or rolled back to — fails at startup. So
// migrate from a deployment step, or let the first v0.10 instance do it,
// and then finish the deploy rather than start v0.9 instances. On
// PostgreSQL the new column, whose default is a constant, rewrites no
// rows, but adding it takes refresh_tokens' exclusive lock: Migrate
// waits for the transactions using the table to end, and holds up those
// that come after until it's added. A lock_timeout on the role running
// Migrate makes it give up, to be run again, rather than wait behind a
// long transaction. It also bounds how long a Migrate waits for another
// instance's to finish: with a short one, instances migrating at once
// can fail too, to be run again.
//
// # Atomicity
//
// Every consume-once operation is one statement or one transaction,
// atomic across every process sharing the database, not just within
// one:
//
//   - a replay digest is one INSERT … ON CONFLICT DO NOTHING;
//   - an authorization code's redemption is one UPDATE … RETURNING that
//     matches only an unredeemed code (and, given the redeeming
//     client's ID, only one issued to that client);
//   - BeginAuthorization's UPDATE … RETURNING finds the pushed request
//     unconsumed and unexpired at the server's time and locks its row,
//     in the transaction that inserts the new interaction;
//     CompleteAuthorization deletes the interaction (DELETE …
//     RETURNING) and marks its pushed request consumed only if it
//     wasn't already, in one transaction, so exactly one interaction
//     per pushed request ever completes;
//   - a CIBA decision is an UPDATE … RETURNING that matches only a
//     pending request, so exactly one is recorded; a poll locks the
//     request's row (SELECT … FOR UPDATE on PostgreSQL), then checks
//     it, records the poll and, for an approval, marks it redeemed, in
//     one transaction, so exactly one poll observes an approval, and
//     the poll interval (slow_down) is checked and recorded atomically;
//   - a relying party's session is consumed by one DELETE … RETURNING,
//     in a transaction that also opens its record, so exactly one
//     Consume of a state returns it;
//   - a pairwise subject is one INSERT … ON CONFLICT DO NOTHING,
//     against the table's primary key (issuer, sector, subject) and its
//     unique (issuer, sector, body), then read back: of concurrent
//     calls for one user and sector exactly one stores its body, and a
//     body is never another user's in the same issuer and sector (a
//     returning user's body, which never changes, is read without the
//     INSERT).
//
// On PostgreSQL a write that is one statement runs on its own, in the
// implicit transaction PostgreSQL commits it in (autocommit): if its
// context is cancelled while the reply is in flight, the change may be
// committed though the caller sees an error. That fails closed: the
// request fails with server_error, and a code the statement spent, or
// a replay digest it recorded, refuses a retry (a revocation it
// recorded stays recorded); nothing is ever applied twice.
//
// On SQLite every write runs in a transaction started with BEGIN
// IMMEDIATE. Expiry is compared against the time the server passes
// (storage.BeginAuthorizationTransaction.Now), never the database's
// clock; elsewhere the server compares the expiry a store returns
// itself. Times are kept as Unix nanoseconds, so they round-trip
// exactly.
//
// Keys are case- and byte-exact: digests are binary columns, and text
// keys compare with the "C" collation on Postgres and bytewise on
// SQLite. A text key PostgreSQL's text type can't hold (NUL or invalid
// UTF-8) is answered as unknown by a lookup, and refused by a write.
//
// The stores keep what the server hands them: the digests of codes,
// refresh tokens, access tokens, auth_req_ids, request_uri references
// and interaction handles, never the values themselves, and the
// server's request and grant records as opaque blobs.
//
// # Grant revocation
//
// GrantStore, and what BatchingGrants returns, are
// storage.GrantRefreshTokenRevokers. CreateRefreshToken writes a row to
// the refresh_token_grants table for each of a refresh token's grant
// keys (storage.NewRefreshToken.GrantKeys: digests the server derives
// from its issuer and a grant's ID), in the transaction that stores the
// token, so a failure stores neither. RevokeGrantRefreshTokens deletes
// every token a key indexes in one DELETE … RETURNING, revoking all of
// them or none. So server.Server.RevokeGrant, and the reuse of an
// authorization code, end the grant's refresh tokens in the store, and
// don't leave them to the grant's revocation record alone: a refresh
// token lifetime raised after the revocation, or applied by another
// instance with other Limits, finds nothing to redeem once that record
// has been swept, unless an issuance raced the revocation. A token whose
// CreateRefreshToken commits after the DELETE has read the index is left
// to the record, as the interface allows, like the tokens below.
//
// A refresh token stored before migration 0005, or by a v0.9 instance
// while the deploy that applies it rolls out, has no index row, so
// RevokeGrant leaves it to the grant's revocation record, which lasts at
// least 400 days, as before: the token is refused while the record
// lasts, and revoked when it's next presented or revoked by
// RevokeListedGrant or RevokeToken. Sweep removes a token's index rows
// once the token expires.
//
// # Revoked refresh tokens
//
// RevokeRefreshToken deletes the token or, finding none to delete,
// writes a tombstone under its hash: a row marked revoked, which
// RedeemRefreshToken treats as an unknown token and CreateRefreshToken
// can't store a token over, as it holds the hash's primary key. The
// server can revoke a refresh token before storing it: a revocation
// through the grant registry (RevokeListedGrant, RevokeSubjectGrants)
// reads the token's hash from the entry its issuance records first. So
// once RevokeRefreshToken returns nil, a token stored under its hash
// before or while the revocation ran is never redeemable, and one whose
// CreateRefreshToken runs afterwards fails while the tombstone lasts
// (an hour, below, which outlasts any issuance in flight): the
// tombstone is an upsert, which turns a token stored since the DELETE
// into the tombstone, and waits for one being stored meanwhile before
// turning it into the tombstone too, or makes it fail. That holds at
// every isolation level (see Capabilities); on SQLite, whose writes are
// serialized, a token is stored before the DELETE, between the two, or
// not at all.
//
// A tombstone lasts an hour by the instance's clock, then Sweep removes
// it: longer, many times over, than an issuance takes between recording
// its grant and storing its token, which only waits on the store. Each
// is the hash of a refresh token the server issued, or was issuing,
// written when it revokes one there's no row for: a token the registry
// revokes (whose second revocation, after deleting the entry, finds the
// token gone), one RevokeToken revokes after RevokeGrant has revoked it
// through its grant, a reused code's token, or one the server withdraws
// or cleans up after a race. None is a hash a caller chooses, and a
// client can only revoke the tokens issued to it, so the table holds at
// most one tombstone for each refresh token revoked in the last hour. A
// tombstone's record is the byte a sealed record starts with, 3, and
// nothing else: RedeemRefreshToken never opens it, and SealRecords leaves
// it alone.
//
// While a deploy applying migration 0005 rolls out, a v0.9 instance
// still running reads a tombstone's record as a sealed record it can't
// open, with a Sealer or without, and answers a refresh presenting its
// hash as an outage (500 server_error), never with a token; its
// CreateRefreshToken fails on a tombstone as on a stored token; and its
// RevokeRefreshToken deletes a tombstone as it deletes a token, so a
// revocation made by a v0.9 instance has v0.9's guarantee only.
//
// # PostgreSQL schema selection
//
// Options.Schema binds each PostgreSQL table reference to one existing
// schema, including migrations, sweeping and sealing. Use the same schema
// on all handles meant to share tables. An empty Schema retains search_path
// lookup. Schema does not modify sealing keys, additional data or privileges.
//
// # Sealing
//
// Options.Sealer seals every record blob the stores write with an AEAD
// — AESGCMSealer (AES-256-GCM), or a Sealer of your own, local and fast
// (see Performance and scaling); OID4VCgo's verifier.TransactionSealer
// is the same interface, so one sealer value serves both:
//
//	sealer, err := sqlstore.AESGCMSealer(key) // 32 bytes from crypto/rand, kept outside the database
//	db, err := sqlstore.New(sqlDB, sqlstore.Postgres, sqlstore.Options{Sealer: sealer})
//
// AESGCMSealer refuses a key that's certainly not random, as FAPIgo's
// other sealers do: one byte repeated (an all-zero placeholder), or all
// printable text (a passphrase, or a hex or base64 key not yet decoded:
// decode it first).
//
// Sealed are the blobs that hold what a copy of the database mustn't
// reveal: pushed requests and interactions' copies of them (the
// authorization request, its claims and PKCE challenge), authorization
// codes' and refresh tokens' grants (the end user, scope, claims and
// consent), opaque access tokens' records (subject, scope, binding and
// claims), and CIBA requests and decisions (the request, a ping
// request's auth_req_id and client notification token — a bearer
// secret the server presents — and the approved grant), the grant
// registry's entries (a user's grant: its client, scope and consent),
// the CIBA inbox's (a pending request's backchannel authentication
// handle), and a relying party's sessions (the PKCE verifier and nonce
// it later presents and checks). Each is bound, as AEAD additional data, to its table,
// column, row key, client_id (the empty string for a session, whose
// row has none) and the DB's TablePrefix, so a sealed blob copied to
// another row, client, table or prefix fails to open; and to the
// columns of its row that change what it means but never change once
// it's written: its expires_at, an interaction's reference (the pushed
// request completing it consumes), and a CIBA request's handle_hash,
// delivery_mode and poll_interval. So a database writer without the key
// can't make a token or code outlive its expiry, have a user's
// approval through one CIBA handle land on another request, or have an
// interaction consume another pushed request: the blob no longer
// opens. A sealed blob starts with a format byte (3) that no JSON
// record starts with.
//
// The binding stops at the TablePrefix: the additional data names no
// schema, database or file. A blob copied into another schema or SQLite
// file whose tables have the same TablePrefix, and read by a DB with
// the same key, opens there. A record moved to another issuer's tables
// is still refused, as the server of that issuer treats a record another
// issuer stamped as unknown (see package storage), and a relying party
// a session begun with another issuer or client_id. But copies served
// under one issuer, such as a blue/green, regional or staging copy, can
// exchange rows, as putting back a row can (below). To keep such copies
// apart too, give each its own key or TablePrefix.
//
// Not sealed, since the stores look rows up, consume and sweep them by
// them: keys and digests (which reveal nothing of the values they're
// digests of, though a session's state is the value itself, which the
// authorization request carried in the clear), client IDs, expiry and sweep times, CIBA status, delivery
// mode and poll bookkeeping, replay digests, DPoP nonces, revoked keys,
// the grant keys refresh tokens are indexed by, pairwise subjects (the
// issuer, sector, internal subject and body are every lookup's keys),
// and the clients table (public client metadata,
// which the operator edits with SQL; it holds no secret). A grant key is
// the server's own digest, unkeyed, of its issuer and a grant's ID, so
// someone who can read the table and guesses a grant ID can confirm it,
// and tell which of the refresh tokens' rows belong to that grant; the
// revocations table names each revoked grant's ID outright. A Sealer
// can't key them: its seals of one value all differ, and a lookup needs
// the same key every time. Sealing gives
// confidentiality, and integrity for each blob and the columns bound to
// it; it doesn't make the database tamper-proof: anyone who can write
// to it can still delete rows (a revocation, or a pending request),
// change the columns that do change — whether a code is redeemed, a
// pushed request consumed, a CIBA request's status — or put back a row
// it held before, such as a refresh token deleted when it was revoked.
// Keep write access to the database as tight as read access.
//
// sqlstore v0.2 and earlier sealed blobs with format byte 2 and
// additional data that bound neither the expiry nor those other
// columns. A store still opens them, without that binding, so a
// database upgraded from v0.2 keeps working. Run DB.SealRecords once
// after upgrading every instance: it re-seals them in the current
// format, binding them like the rest. (Until it has, or they've
// expired, a database writer can still change those columns of their
// rows.) A store of v0.2 can't open a blob sealed in the current format,
// so upgrade every instance sharing a database together: a record one
// upgraded instance seals is unreadable (an outage) to one that isn't
// yet, and rolling back to v0.2 makes the records sealed since
// unreadable.
//
// With a Sealer, a store refuses a blob that isn't sealed, and without
// one, a sealed blob: either is an error wrapping ErrRecordFormat and
// storage.ErrStoreUnavailable, as is a blob sealed under another key or
// altered. To start sealing a database already in use, deploy with
// Options.ReadUnsealed set too, which reads the blobs written before,
// run DB.SealRecords, which seals them in place, then deploy without
// ReadUnsealed. SealRecords reads each table in key order, so a row an
// instance still without the Sealer writes during a pass (in a rolling
// deploy, say) can land behind its cursor and stay unsealed, and once
// ReadUnsealed is cleared it is refused (failing closed): run a final
// SealRecords after every instance seals, before clearing ReadUnsealed.
// While ReadUnsealed is set, anyone who can write to the database
// could plant a blob the Sealer never sealed, so it's for that
// migration only. SealRecords seals every unsealed blob it finds, one
// planted before it ran included, which from then on opens as if the
// server had written it: run it on a database whose contents you
// trust.
//
// Keep the key outside the database — in a secrets manager or a KMS —
// and away from its backups, which is what makes them unreadable
// without it. Losing it makes every sealed record unreadable, which
// the server and a resource server answer as an outage (500
// server_error, see Errors) until the record expires: delete those
// records to have their clients authorize again sooner.
// Changing it does the same for the records sealed under the old one;
// to rotate without that, use RotatingSealer, in three deploys: first
// RotatingSealer(oldSealer, newSealer), which still seals with the old
// key and opens with either; once every instance runs that,
// RotatingSealer(newSealer, oldSealer); and newSealer alone once the
// longest-lived record (a refresh token) sealed under the old key
// expires. Making the new key current in one deploy leaves the
// instances not yet redeployed unable to open what the others seal,
// until it completes. AESGCMSealer's random nonces
// allow 2^32 seals per key (NIST SP 800-38D), which a busy server can
// reach in weeks, or days: rotate before then — see AESGCMSealer, and
// Performance and scaling for the cadence. The budget is the key's,
// not an instance's: every instance sealing with the key, and every
// other store or service sealing with it too (a relying party's
// sessions, a co-hosted service given the same key), draws on the one
// 2^32, so count their seals together. A resource server reading
// opaque access tokens needs the same Sealer.
//
// # Errors
//
// A store that couldn't answer — the database unreachable, a timeout, a
// cancelled context — returns an error wrapping
// storage.ErrStoreUnavailable (and the database's own error, so
// errors.Is still finds context.Canceled), which the server and a
// resource server answer with 500 server_error. An unknown key is an
// error wrapping ErrNotFound instead, a replayed digest ErrReplayed, and
// a reused authorization code *storage.AuthorizationCodeAlreadyRedeemedError,
// as the interfaces require.
//
// # Capabilities
//
// Every store declares storage.StoreAssurance capabilities, which
// server.New, and client.New for Sessions, check under
// AssuranceProduction:
//
//   - Postgres: Durable, AtomicConsume and CrossInstanceConsistent. Rows
//     are committed to the database, the consumes above are atomic
//     statements or row-locked transactions, and every instance sharing
//     the database sees the same rows, except that with
//     Options.ClientCacheTTL set, Clients and ClientKeys serve a
//     client as they last read it for up to that TTL, which New holds
//     to MaxClientCacheTTL. Not SerializableRedemption: the
//     stores write at READ COMMITTED isolation, relying on row locks for
//     each key rather than on SERIALIZABLE isolation between keys. Each
//     write of several statements is a transaction that asks for READ
//     COMMITTED explicitly, so a database, role or DSN whose
//     default_transaction_isolation is REPEATABLE READ or SERIALIZABLE
//     doesn't turn a lost race (a reused code, a consumed session) into
//     a serialization failure, answered as an outage. A write of one
//     statement runs on its own, without BEGIN and COMMIT; one that
//     fails with a serialization failure has changed nothing, and is run
//     again in such a transaction. Where Migrate or CheckSchema finds a
//     default other than READ COMMITTED, every write runs in one from
//     the start.
//   - SQLite: Durable, AtomicConsume and SerializableRedemption, since
//     SQLite's transactions are serializable. Not
//     CrossInstanceConsistent: a database file on one host can't back a
//     horizontally scaled deployment, so server.New refuses these stores
//     with server.DeploymentHorizontallyScaled; use them with
//     server.DeploymentSingleInstance.
//
// client.New requires only Durable and AtomicConsume of a session
// store, so it accepts Sessions on either database — except that a
// native app's CallbackBindingDeviceLocalStore refuses a store that
// declares CrossInstanceConsistent, which PostgreSQL's does: use
// SQLite, a file on the device, there.
//
// With Options.Sealer set, the stores whose records it seals —
// Transactions, Grants, AccessTokens, Backchannel, Sessions,
// GrantRegistry and BackchannelInbox — and InteractionLookup and
// PushedRequestLookup, which read the TransactionStore's, also
// declare EncryptedAtRest (but not while ReadUnsealed lets unsealed
// records be read); Clients, Replay, Nonces, Revocation and PairwiseSubjects,
// whose rows are their lookup keys, never do. Nothing in FAPIgo
// requires EncryptedAtRest; encrypting the database's storage as well
// is still worth it.
//
// # Reading from the primary
//
// Give New a *sql.DB that sends every statement, reads as well as
// writes, to the database the writes commit on — on PostgreSQL the
// primary — never to a replica. Several of the storage contracts hold
// only because a read sees every write committed before it began, and
// CrossInstanceConsistent says so. A pooler or proxy that routes plain
// SELECTs to a lagging replica (read/write splitting), or a DSN that can
// connect to a standby, breaks them without an error, for as long as the
// replica lags:
//
//   - RedeemRefreshToken could redeem a refresh token revoked a moment
//     before, deleted or tombstoned, and IsRevoked and IsAnyRevoked could
//     miss a revocation, so a revoked token or grant would be accepted
//     again, by the server and by resource servers reading the same
//     tables;
//   - GrantRegistry's ListGrants could miss an entry just recorded, so
//     RevokeSubjectGrants leaves a grant just issued unrevoked, or list
//     one just deleted, so the server's check, after storing a refresh
//     token, that its grant is still recorded passes once a revocation
//     has removed it;
//   - BackchannelInbox's ListBackchannelRequests could miss an add that
//     had returned, which storage.BackchannelInbox requires it to
//     include, so the server could admit CIBA requests past its caps on
//     a user's pending requests;
//   - a reused authorization code could read as unknown rather than as
//     redeemed (RedeemAuthorizationCode reads its row once its UPDATE
//     matched nothing), so the tokens its first redemption issued aren't
//     revoked (RFC 6749 §4.1.2);
//   - PairwiseSubjects' Lookup could still find the user of a pairwise
//     subject ForgetSubject has just retired, and GetOrCreate, whose
//     first SELECT answers a returning user, could go on giving a user
//     ForgetSubject has just forgotten the retired body rather than a
//     new one, so the user's relying parties could link them to their
//     old identifier again;
//   - ClientRepository and ClientKeys could go on serving a client the
//     clients table no longer holds, or keys it has replaced, as
//     Options.ClientCacheTTL does by design, but for as long as the
//     replica lags.
//
// A read that misses a row just written — a pushed request, an
// interaction, a DPoP nonce, an opaque access token or a CIBA request
// the replica hasn't received yet — fails closed, as an unknown key or
// an outage, and costs only availability. PushedRequestLookup finds a
// pushed request the replica hasn't seen consumed yet, so the server
// writes an interaction slot for it, as it would without the lookup,
// before BeginAuthorization, on the primary, refuses it. Every write,
// and every read a consume makes inside its write, already runs on the
// database the writes go to. PgBouncer in transaction mode (see
// Performance and scaling) sends each transaction to the one database
// it pools. Keep tenant pools isolated as described under Performance and scaling. A SQLite file has no replicas.
//
// # Clients
//
// Options.ClientIssuer binds the operator-managed registrations and their
// verification and encryption keys to one authorization server. Use its
// exact issuer on every registry handle. The empty value selects legacy
// registrations. An issuer-bound handle lists and reads only its own rows,
// and refuses to replace a registration belonging to a different issuer.
// A client ID is still unique within the table. The platform provisioning
// clients must control writes to the issuer column. This check complements
// the independent database, schema or backend-role isolation of each tenant.
//
// Migration 0006 adds the issuer column with an empty default. Deploy the
// migration and the new binary everywhere first. To turn binding on for an
// existing registry, pause client provisioning and serving, verify each
// registration against its issuer's independent inventory, set issuer on
// those rows and start every handle with that ClientIssuer. Rows left
// unassigned are unavailable to bound handles. Old binaries ignore the
// column, so drain them before relying on the check.
//
// ClientRepository reads the clients table, which the operator manages:
// a client_id column and a config column holding the client's
// storage.RegisteredClientConfig, less its ID and
// AutomaticFederationRegistration (never a stored client's: Put refuses
// it), as a versioned JSON document (ClientConfigVersion), for example:
//
//	{"version":1,
//	 "redirect_uris":["https://rp.example/callback"],
//	 "client_assertion_algorithm":"ES256",
//	 "sender_constrain":"dpop",
//	 "allowed_scopes":["openid","accounts"]}
//
// Each member is a RegisteredClientConfig field in snake_case
// (client_auth_methods, expected_san_dns, backchannel_token_delivery_mode,
// display with name, logo_uri, policy_uri and tos_uri, and so on); each
// enumeration is its wire value (what its type's String returns and its
// Parse function reads: "private_key_jwt", "PS256", "pairwise"); each
// URL a string. An omitted member is the field's zero value. Nothing in
// the document is silently dropped or altered: a member the version
// doesn't define is refused, as are a member given twice in one object
// (encoding/json would keep the last; a reviewer, or another JSON
// parser, may read the first), a member spelt in another case
// ("ALLOWED_SCOPES", which encoding/json would read as allowed_scopes),
// and text that isn't valid UTF-8 or escapes an unpaired surrogate
// (which would read back as U+FFFD). MarshalClientConfig writes the document from a
// RegisteredClientConfig, ParseClientConfig reads it, and Put and
// Delete manage rows, Put refusing a configuration
// storage.NewRegisteredClient refuses. ResolveClient reads the row on
// every call, so a change takes effect on the next request (unless
// Options.ClientCacheTTL is set: see there), and builds the client
// again only when the row has changed; a row
// that doesn't make a valid client is answered as an outage
// (ErrClientConfig, wrapping storage.ErrStoreUnavailable), not as an
// unknown client.
//
// Set require_signed_request_object to true for a client that requires
// signed requests at PAR. Upgrade every registration reader and writer before
// enabling the field. For existing registrations that require signing,
// reapply the requirement from the provisioning inventory. Older documents
// omit the field and decode with the requirement disabled.
//
// The members id_token_signing_algorithm,
// authorization_response_signing_algorithm and userinfo_signing_algorithm
// hold IDTokenSigningAlgorithm, AuthorizationResponseSigningAlgorithm and
// UserInfoSigningAlgorithm: the algorithm, from the matching set in
// server.Config.Algorithms, that the client's ID tokens, JARM responses
// and UserInfo responses are signed with. With one omitted, the server
// signs that response for the client only while its set holds a single
// algorithm. These members are new in sqlstore v0.16: an earlier release
// leaves them out of the documents it writes and refuses a row that has
// them.
//
// The document holds the client's keys too, so the clients table is the
// one registry of clients and their keys: a jwks_uri member (an https
// URL) or an inline jwks member (a JWK Set), never both (RFC 7591 §2),
// which PutWithKeys and MarshalClientConfigWithKeys write
// (ClientKeyRegistration) and DB.ClientKeys serves as
// server.Dependencies.ClientKeys:
//
//	clientKeys, err := db.ClientKeys(fetcher) // fapihttp.Client, hardened for production; nil if no client has a jwks_uri
//	deps.ClientKeys = clientKeys
//	err = db.Clients().PutWithKeys(ctx, cfg, sqlstore.ClientKeyRegistration{JWKS: jwks})
//
// A client added or rekeyed at runtime authenticates with its new keys
// on its next request, with no restart (with Options.ClientCacheTTL
// set, a rekey through another DB takes up to the TTL). Put registers a client with no
// keys, replacing any (for a client that signs nothing, such as one
// authenticating with a TLS client certificate). These members are
// new in sqlstore v0.4: an earlier release refuses a row that has them.
//
// Put checks a client only as storage.NewRegisteredClient does. What
// only the server can check — Rich Authorization Request types its
// Config.RAR doesn't register, AllowedResources while it accepts no
// resource indicators, CIBA ping delivery without a notifier, a signed
// response it can choose no algorithm for, an encryption pair it
// doesn't offer — is
// server.Server.CheckClientRegistration's: run it on each client after
// Put, and on every client at startup, since the operator's tooling
// writing the table may hold no *server.Server. All lists them:
//
//	for client, err := range db.Clients().All(ctx) {
//		if err == nil {
//			err = srv.CheckClientRegistration(client)
//		}
//		if err != nil {
//			return err
//		}
//	}
//
// # Sweeping
//
// The stores never delete an expired row themselves: the server refuses
// an expired record it reads. Call Sweep periodically (every few
// minutes, say) with the server's time to delete them, so the tables
// don't grow without bound. A row is kept as long as something may
// still need it: a pushed request until the last interaction begun from
// it expires, a redeemed authorization code until the tokens its
// redemption issued expire (so reusing the code still revokes them),
// and at least RedeemedCodeRetention (an hour) past its own expiry, so
// that a Sweep running while the server issues those tokens can't
// remove it before the server records them, and a revocation until the
// latest expiry it was recorded with. A refresh token's grant keys are
// kept until the token expires, revoked or not, and a revoked refresh
// token's tombstone an hour (see Revoked refresh tokens). An opaque
// access token is kept until it expires, and a CIBA request until
// BackchannelExpiredRetention (an hour) after it does, so a client that
// polls it late gets expired_token rather than an unknown auth_req_id's
// invalid_grant. A relying party's session is kept until it's consumed
// or expires. Pairwise subjects are never swept: a user's identifier
// for a sector must stay the same for as long as relying parties may
// hold it.
//
// Sweep deletes in batches, each a short transaction of its own, so a
// large backlog doesn't hold up the stores' writes; on PostgreSQL,
// instances sweeping the same tables at once leave each other's batches
// alone (an advisory lock, keyed by the TablePrefix and the schema the
// tables are in, so tenants with a schema each in one database don't
// share it), and on SQLite a Sweep that deleted rows
// then truncates the write-ahead log, when nothing is using it: best
// effort, never waiting on a reader or writer, so a backup or a
// long-running read doesn't hold up writes behind it.
//
// # Performance and scaling
//
// The figures here are indicative, not a benchmark: measured on
// sqlstore v0.7 with fapigo v0.71 (and, where they're compared, on v0.4
// with the same harness, in interleaved runs), on one 8-core Xeon host
// whose CPU clock throttled under sustained load, so a rate can differ
// by up to 2x between runs and the comparisons are the firmer figures,
// with PostgreSQL 17 limited to 4 vCPUs and 2 GB in a Docker VM, SQLite
// through modernc.org/sqlite, Go 1.26 and pgx through database/sql, and
// a FAPI 2.0 login with private_key_jwt, DPoP with server nonces, opaque
// access tokens and a refresh token. Measure your own deployment;
// pg_stat_statements counts what each request runs.
//
// On PostgreSQL the database is the limit, not the server instances,
// which keep nothing between requests: under load the database's CPU
// saturated first in every scenario, and adding instances added nothing
// (about 560, 520 and 450 logins a second at 128 concurrent with 1, 2
// and 4 of them). Its cost is statements and commits, not query plans:
// every hot statement is an index lookup by key, touching a few pages.
// A write that is one statement runs on its own, without BEGIN and
// COMMIT, on a database whose default isolation is READ COMMITTED (see
// Capabilities), which v0.4 didn't. What a request costs:
//
//   - a pushed authorization request: 6 statements (12 on v0.4), 3 of
//     them writes;
//   - a whole login (pushed request, authorization and code exchange):
//     31 statements (55 on v0.4) and 14 write transactions, 7 of the
//     statements reads of the client's row and 5 writes of replay
//     digests; 29 statements and 13 write transactions with the
//     Batching stores below;
//   - a refresh: 9 statements (15 on v0.4; 8 with Batching), 3 of them
//     writes (refresh tokens aren't rotated, as FAPI 2.0 requires);
//   - a resource server's check of an opaque access token: 5
//     statements, 4 reads (the token and its three revocation keys) and
//     one write for a DPoP proof's replay digest; 3 with Batching;
//   - a CIBA poll of a pending request: 4 statements, 1 write
//     transaction.
//
// From v0.10 a refresh token is stored with its grant keys (see Grant
// revocation), an INSERT for each: with a revocation store the server
// can read, a code exchange's refresh token has one, and two with an
// application's grant ID. So a login issuing one runs one or two more
// statements on SQLite and, on PostgreSQL, three or four more, the
// token's single statement becoming a transaction of its own; it's
// still one write transaction.
//
// PushedRequestLookup (see Setup), which those figures predate, adds
// one statement to each authorization request, and so to a login: a
// SELECT of the pushed request's row by its primary key, before any
// write, and no write transaction.
//
// Two later changes in fapigo add reads. From v0.80.0 the server reads
// a grant's revocation keys again once it has stored its refresh token:
// two more SELECTs for a login issuing one, one with Batching. From
// v0.85.0 an access token has two revocation keys of its own, the
// second naming its issuer, so a resource server's check without
// Batching reads one more: 6 statements, and still 3 with it.
//
// Two methods beyond the storage interfaces take a little more off,
// with a fapigo that looks for them (storage.RevocationBatchChecker and
// storage.IssuedTokensRecorder) and makes the separate calls otherwise.
// They're on what DB.BatchingRevocation and DB.BatchingGrants return,
// not on the stores, so a deployment's own wrapper that embeds a store
// and overrides its single-key methods can't inherit them, or a way to
// them, by accident and have the server bypass its overrides; wire
// those for them (as Setup does). IsAnyRevoked checks all of a token's or
// grant's revocation keys, current and legacy forms, in one statement
// rather than one each, on every token request and resource-server
// check; and RecordIssuedTokens records a code exchange's access and
// refresh tokens in one UPDATE of the code's row rather than two. A
// wrapper of your own over a store gets neither unless it implements
// them itself. Measured, they matter most to resource servers: a check
// went from 5 statements to 3, with about 30% less of the database's
// CPU per check and about 40% more checks a second at saturation. A
// login (31 statements to 29) and a refresh (9 to 8) got a few percent
// faster.
//
// Options.ClientCacheTTL takes the client's row out of most of those:
// with 5 seconds, a login was 24 statements, a pushed request 4 and a
// refresh 7 (22, 4 and 6 with Batching), at the cost of a client's
// change made through another instance (or outside this package)
// taking up to that long to reach this one. Without it, the row is
// still read on every lookup, but parsed again only when it changed.
//
// The 4-vCPU database saturated at about 740 logins, 3,500 pushed
// requests, 2,300 refreshes or 4,500 resource-server checks a second
// (760, 3,500, 2,400 and 6,200 with Batching), at about 5.5 ms of its
// CPU per login, 1.7 per refresh, 1 per pushed request and 0.9 per
// check (0.6 with Batching), inflated by the VM's costly system calls:
// dedicated hardware should need less per statement. Against v0.4 in
// interleaved runs on the same setup, v0.5's changes took a fifth to a
// quarter off the database's CPU per login, and raised logins a second
// by a fifth to a third, pushed requests by up to a third and refreshes
// by about 40%. Size the database's CPU from your request rates and
// those costs; it scales with cores, not with server instances.
//
// Size the connection pool explicitly, on every instance: database/sql's
// defaults are wrong for this load. Its MaxIdleConns of 2 keeps at most
// two connections idle, closing any other a request gives back, so most
// requests open a new one (a new backend process, and pgx preparing its
// statements again): at 32 concurrent logins that cut throughput from
// 417 to 70 a second and raised the database's CPU per login from 10 to
// 57 ms. Its unlimited MaxOpenConns let 128 concurrent callers exceed
// max_connections (100), and about one call in ten failed as an outage.
// So:
//
//	sqlDB.SetMaxOpenConns(n)
//	sqlDB.SetMaxIdleConns(n)                   // the same n: never fewer idle than open
//	sqlDB.SetConnMaxLifetime(30 * time.Minute) // so connections move after a failover
//	sqlDB.SetConnMaxIdleTime(5 * time.Minute)  // so a quiet instance gives them back
//
// with n times the instances, plus every other client of the database
// and headroom for maintenance, below max_connections. n needn't be
// large: the connections busy at once are about the requests a second
// times the round trips each makes times the round-trip time (plus the
// database's own time), so 2,000 code exchanges a second at about a
// dozen round trips of 0.4 ms keep about 10 busy. Once the database's CPU
// saturates, a larger pool only moves the queue into the database: 50
// and 200 connections per instance did the same, while 10 capped logins
// at about 110 a second. (A pool of one never deadlocks; it serializes.)
//
// Many instances, or many processes with a pool each (resource servers
// too), can exceed max_connections however each is sized: put PgBouncer
// in front in transaction mode. Nothing here depends on a session:
// statements that must run together share one transaction, and every
// other stands alone. If tenants have separate schemas,
// each needs its own backend login role with that schema as its default
// search_path, or its own database. PgBouncer must keep a separate pool
// per (database, backend role). A forced shared backend user defeats
// role isolation. On PostgreSQL 13–17, selecting a tenant schema through
// the client's DSN search_path or options on a shared transaction pool
// can direct an ordinary read or write to another tenant. Use separate
// roles or databases on PostgreSQL 18 as well. Run Migrate and SealRecords
// over direct tenant connections. See the production checklist for recovery.
// pgx's default prepares and caches named statements per connection,
// which transaction pooling breaks; set default_query_exec_mode in the
// DSN to exec, or cache_describe, neither of which names statements:
//
//	postgres://fapigo@pgbouncer:6432/fapigo?default_query_exec_mode=exec
//
// The package's tests pass that way through PgBouncer 1.26 in
// transaction mode, but not with pgx's default and PgBouncer's own
// prepared-statement support (max_prepared_statements), where a
// statement that once failed to prepare (CheckSchema before Migrate)
// kept its name taken. (statement_cache_capacity sizes only the default
// mode's cache.) PgBouncer refuses startup parameters it doesn't track,
// so set default_transaction_isolation and the like on the role or
// database. Parameter tracking is insufficient for tenant isolation.
//
// A login writes roughly 70 KB of WAL (45 KB for its pushed request and
// authorization, 27 KB for the code exchange, measured with the stores'
// SQL replayed by pgbench), mostly full-page images: digests as primary
// keys scatter writes across each index. wal_compression (lz4 or zstd)
// shrinks those images, and a longer checkpoint_timeout writes fewer of
// them. Keep the hot tables (replay, access_tokens, refresh_tokens and
// their indexes) in memory if you can: with 5 GB of rows against 512 MB
// of shared_buffers, throughput fell by 6–25%, with no change of plan.
// The tables are delete-heavy, so a lower autovacuum_vacuum_scale_factor
// on replay, access_tokens and interactions keeps them vacuumed.
//
// Sweep's cost grows with the rows it deletes, so run it often enough
// that each run deletes a modest number, thousands or tens of thousands
// per table rather than millions: a login leaves four or five replay
// digests, so at 300 logins a second a five-minute interval leaves
// about 400,000 replay rows for each run. The costly case is a backlog,
// the first Sweep after sweeping was off or failing. v0.4 deleted each
// table in one statement: on PostgreSQL, 6.9 million expired rows took
// 135 s, stalling every other writer on the WAL for 2 to 4 s at a time;
// on SQLite, 500,000 rows in one table held the write lock for 9 s.
// Sweep now deletes in batches, which takes longer in all but leaves
// the other writes running: with 2 million expired rows on PostgreSQL,
// the slowest 1% of concurrent writes took 23 to 99 ms rather than
// about 300, and with 400,000 on SQLite 64 ms rather than 3.5 s. One
// instance, or one scheduled job, is enough to sweep: a run deletes
// what every instance wrote, and on PostgreSQL a run that finds another
// instance's batch on the same tables in progress stops, leaving the
// rest to that one (see DB.Sweep for what that leaves).
//
// SQLite has one writer, and with the DSN in Setup each write
// transaction waits for an fsync: synchronous is FULL, SQLite's default
// (and modernc.org/sqlite's), and SQLite has no group commit. A login
// is 13 write transactions (12 with Batching), a refresh 3, a resource
// server's check of a DPoP-bound token 1, so the ceiling is roughly one
// write transaction per fsync latency (plus about 0.1 ms), from every
// process and DB on the file together: on a Linux VM's disk, about 850
// to 1,050 a second, which made about 55 logins a second, one at a time
// or 32 concurrent (p99 0.63 s at 32), 220 refreshes or 590
// resource-server checks. Faster storage raises that in proportion; a
// larger pool doesn't (DB serializes its writes; reads scale with
// cores, so keep MaxOpenConns at GOMAXPROCS or more). Don't size it on
// macOS: fsync there doesn't flush the drive's cache, so the same test
// ran thousands of writes a second, and 52 a second with fullfsync,
// which does (4 logins a second).
//
// synchronous(NORMAL) in the DSN takes the fsync off each commit (in
// WAL mode, SQLite syncs at checkpoints instead): measured, 241 logins
// a second where FULL made 56. A process crash then loses nothing and
// the database is never corrupted, but an operating-system crash or a
// power loss loses the last commits before it, and here a lost commit
// can be a security event, not just lost data: a replay digest (a DPoP
// proof or client assertion accepted again while it's fresh), a code's
// redemption (the code redeemed again), a consumed pushed request or
// session, or a revocation the server reported done (a revoked grant's
// tokens accepted again). Whether that window is acceptable is the
// operator's call; the stores declare Durable whatever the DSN says.
//
// Keep to one writing process per file. Writes from another — a
// resource server in a process of its own, say, recording DPoP proofs'
// replay digests in the server's file — wait on SQLite's busy handler,
// which polls rather than queues: on v0.4, two and four processes
// added no throughput (3,235, 3,188 and 2,851 writes a second in all),
// took p99 latency from 22 ms to as much as 1.2 s and starved one
// process to half its share, and a long Sweep can outlast another
// process's busy timeout, failing its requests with server_error.
// Several DBs writing to one file in one process behave the same way,
// since each queues only its own writes (one that writes rarely, such
// as a resource server's DB for its DPoP nonces, costs little). Run a
// resource server in the server's process (serverresource.NewVerifier),
// or use PostgreSQL.
//
// Under continuous reads the WAL file grows past the database (58 MB
// for a 15.5 MB database in 20 s), and a large Sweep left one of
// 157 MB; SQLite reuses the file but never shrinks it, unless the DSN
// sets journal_size_limit, to which it truncates the file after a
// checkpoint:
//
//	sql.Open("sqlite", "file:fapigo.db?_pragma=busy_timeout(10000)&_pragma=journal_mode(WAL)&_pragma=journal_size_limit(67108864)")
//
// Move to PostgreSQL for more than one server instance (server.New
// refuses SQLite with server.DeploymentHorizontallyScaled), for a
// writer in another process, or for more write transactions than the
// disk's fsync allows.
//
// The Sealer runs on the request path for every sealed record: Seal for
// each one written, Open for each one read, some of them inside a write
// transaction (the Open in a consume, while it holds the row's lock,
// and on SQLite the one write lock). It must be local and fast:
// AESGCMSealer seals and opens a 600-byte record in about 1.2 µs, and
// turning sealing on made no measurable difference. Don't call a key
// management service per record, which would hold a pooled connection
// and its locks for the call, and on SQLite every other write too (2 ms
// a call inside the write lock is at most 500 writes a second): take
// the key from the KMS, or unwrap it with one, once at startup, and
// pass it to AESGCMSealer.
//
// AESGCMSealer's random nonces allow 2^32 seals per key (about 4.3
// billion; see AESGCMSealer), so rotate with RotatingSealer (in the
// three deploys Sealing describes) at a cadence set by your seal rate. A login seals five records (its pushed
// request, the interaction's copy, the code's grant, an opaque access
// token and a refresh token; fewer with JWT access tokens or no refresh
// token), a refresh one (its opaque access token), a CIBA request two
// and its decision one, and a relying party's session one, if it shares
// the key. Count every instance's seals, and any other service's that
// uses the key, against the one budget. So 2,000 logins a second are 10,000 seals a second, which
// reach 2^32 in five days, and 1,000 seals a second in seven weeks;
// rotating at a quarter of the budget, as AESGCMSealer suggests, is
// every 30 hours or so at 10,000 seals a second, and every 12 days at
// 1,000. Each previous key stays in the RotatingSealer until the
// refresh tokens it sealed expire, and an old record's Open tries the
// current key and then each previous one in turn: cheap with AES-GCM,
// but daily rotation under a 90-day refresh token lifetime keeps 90
// keys.
package sqlstore
