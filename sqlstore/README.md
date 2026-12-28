# sqlstore

Durable stores for a FAPIgo Authorization Server's `server.Dependencies`,
and for a relying party's `client.Dependencies.Sessions`, in PostgreSQL
or SQLite through `database/sql`. It's a Go module of its
own, `go.idfoundry.dev/fapigo/sqlstore`, so FAPIgo itself takes no
database driver: bring the one you use.

The package documentation ([doc.go](doc.go)) is the reference: setup,
migrations, atomicity, sealing, capabilities, the clients table,
sweeping, and performance and scaling. This page is the short version. For a running deployment,
[examples/linked-accounts](../examples/linked-accounts) keeps an
Authorization Server's, a resource server's and two relying parties'
stores in one SQLite file, each under its own table prefix.

## Setup

```go
import (
	"database/sql"

	_ "github.com/jackc/pgx/v5/stdlib" // or _ "modernc.org/sqlite"

	"go.idfoundry.dev/fapigo/pairwise"
	"go.idfoundry.dev/fapigo/server"
	"go.idfoundry.dev/fapigo/sqlstore"
)

sqlDB, err := sql.Open("pgx", os.Getenv("DATABASE_URL"))
db, err := sqlstore.New(sqlDB, sqlstore.Postgres, sqlstore.Options{})
if err := db.Migrate(ctx); err != nil { … } // or CheckSchema, if a deployment step migrates

deps := server.Dependencies{
	Clients:             db.Clients(),
	Transactions:        db.Transactions(),
	PushedRequestLookup: db.PushedRequestLookup(), // see below
	Grants:              db.Grants(),
	Replay:              db.Replay(),
	Nonces:              db.Nonces(),
	Revocation:          db.BatchingRevocation(),
	// …
}

// For the features that need one:
deps.AccessTokens = server.OpaqueAccessTokens{Store: db.AccessTokens()} // opaque access tokens (JWTs need none)
deps.Backchannel = db.Backchannel()                                    // CIBA
deps.InteractionLookup = db.InteractionLookup()                        // Server.LookupInteraction: the login UI keeps only the handle
deps.GrantRegistry = db.GrantRegistry()                                // Server.ListGrants: a "connected apps" page
deps.BackchannelInbox = db.BackchannelInbox()                          // Server.ListBackchannelInteractions (seal it: entries hold handles)
deps.PairwiseSubjects, err = pairwise.NewMapping(db.PairwiseSubjects()) // random, mapped pairwise subs

// A relying party (package client):
clientDeps := client.Dependencies{
	Sessions: db.Sessions(),
	// …
}
```

Set `PushedRequestLookup`. Nobody authenticates at the authorization
endpoint, and without the lookup the server writes an interaction slot
to the replay table for any `request_uri` of its form presented there,
with any `client_id`, before it knows whether the `request_uri`
exists: anyone who can reach the endpoint can add a row, kept a little
longer than a pushed request lives, for each `request_uri` they make
up. On SQLite each is a durable commit on the one writer, which the
replay checks of real requests then queue behind. With the lookup, a
`request_uri` that is unknown, expired, already used or presented with
another `client_id` is refused after one read, and nothing is written.
It needs FAPIgo v0.80.0 or later, which this module's own requirement
covers.

SQLite (for example [modernc.org/sqlite](https://pkg.go.dev/modernc.org/sqlite),
pure Go, no cgo) needs WAL mode and a busy timeout:

```go
sql.Open("sqlite", "file:fapigo.db?_pragma=busy_timeout(10000)&_pragma=journal_mode(WAL)")
```

`Migrate` and `CheckSchema` refuse a SQLite database that isn't in WAL
mode: without it, a read made while a write commits fails with
`SQLITE_BUSY`, and under concurrent requests most fail as outages.
`Options.SQLiteBusyTimeout` covers sqlstore's writes; reads get the
DSN's `busy_timeout`, so give the DSN both.

On a new file, the first connection switches it to WAL mode as it
opens, and a connection another process opens at that moment fails with
`SQLITE_BUSY`. `Migrate` waits that out, so run it first in each
process (or once, from a deployment step, before starting them) before
anything else uses the file.

## Sealing records

Set `Options.Sealer` to encrypt every record blob the stores write —
pushed requests and interactions, grants behind codes and refresh
tokens, opaque access tokens, CIBA requests and decisions, grant
registry and CIBA inbox entries, a relying party's sessions — with an
AEAD bound to its row:

```go
sealer, err := sqlstore.AESGCMSealer(key) // 32 random bytes, from a secrets manager or KMS, never the database
db, err := sqlstore.New(sqlDB, sqlstore.Postgres, sqlstore.Options{Sealer: sealer})
```

`AESGCMSealer` refuses a key that's certainly not random: one byte
repeated (an all-zero placeholder), or all printable text (a
passphrase, or a hex or base64 key not yet decoded: decode it first).

A sealed blob moved to another row, client, table or table prefix,
altered, or opened under another key is refused (`ErrRecordFormat`, as
an outage), as is one whose row's expiry (or an interaction's pushed
request, or a CIBA request's handle, delivery mode or interval) was
changed. Lookup keys and digests, client IDs, times, CIBA status,
replay digests, nonces, revocations, refresh tokens' grant keys,
pairwise subjects and the clients table stay readable: the stores look
rows up by them. A grant key is the server's unkeyed digest of its
issuer and a grant's ID, so a reader who guesses a grant ID can confirm
it, as the revocations table names revoked grants' IDs outright. The `Sealer`
interface is OID4VCgo's `verifier.TransactionSealer`, so one sealer
serves both.

To start sealing a database in use: deploy with `Sealer` and
`ReadUnsealed: true`, run `db.SealRecords(ctx)`, then deploy without
`ReadUnsealed`. A row an instance still without the `Sealer` writes
during a `SealRecords` pass (in a rolling deploy) can be missed, and is
refused once `ReadUnsealed` is cleared, so run a final `SealRecords`
after every instance seals, before clearing it. `SealRecords` trusts
what it finds, so run it on a database whose contents you trust.
Losing the key makes sealed records unreadable. In a user's grant or
CIBA inbox listing, an unreadable record doesn't hide the others: its
entry is listed without it, and the server reports it. `AESGCMSealer`
allows 2^32 seals per key (random nonces, NIST SP 800-38D), which a busy
server reaches in weeks, or days (see
[Performance and scaling](#performance-and-scaling)). The budget is
shared by every instance and every other store or service sealing with
the same key, so count their seals together. Rotate before then with
`sqlstore.RotatingSealer`, in three deploys:

1. `RotatingSealer(oldSealer, newSealer)` on every instance: it still
   seals with the old key, and opens with either.
2. Once every instance runs that, `RotatingSealer(newSealer, oldSealer)`:
   it seals with the new key, which every instance can now open.
3. `newSealer` alone, once the longest-lived record sealed under the old
   key (a refresh token) has expired.

Making the new key current in one deploy leaves the instances not yet
redeployed unable to open what the redeployed ones seal, and those
requests fail until the deploy completes. See the package
documentation's Sealing section.

### Upgrading from v0.2

Blobs sealed by v0.2 and earlier (format byte 2) didn't bind their
row's expiry and the other columns above. They still open, so an
upgraded database keeps working; run `db.SealRecords(ctx)` once after
upgrading every instance to re-seal them in the current format (byte 3)
and bind them too. Upgrade every instance sharing a database at once: a
v0.2 instance can't open what an upgraded one seals, and rolling back
to v0.2 leaves the records sealed since unreadable.

## Upgrading from v0.18

v0.19 removes `db.BatchingGrants()`, deprecated in v0.18: wire
`db.Grants()`, which is what it returned. The stores no longer declare
`SerializableRedemption` or `EncryptedAtRest`: FAPIgo v0.104.0 removes
both from `storage.Capabilities`, and nothing ever read them. v0.19
still requires FAPIgo v0.103.0, and builds with v0.104.0, which v0.18
doesn't. There is no migration; see
[UPGRADING.md](../UPGRADING.md#sqlstore-v0190).

## Upgrading from v0.17

v0.18 follows the `storage` interfaces of FAPIgo v0.103.0, and requires
that release. `GrantStore.RecordIssuedTokens` replaces
`RecordIssuedAccessToken` and `RecordIssuedRefreshToken`, and
`RevokeRefreshToken`, `LookupBackchannelAuthentication`,
`PairwiseSubjectStore.Lookup` and `ForgetSubject` each take a struct.
Nothing changes for stores wired into `server.Dependencies`. Code that
calls these methods itself, or wraps a store and overrides one, changes
as [UPGRADING.md](../UPGRADING.md#sqlstore-v0180) shows.
`db.BatchingGrants()` is deprecated: `db.Grants()` now records a code
exchange's tokens in one statement. There is no migration.

## Upgrading from v0.9

v0.10 adds migration 0005, a table indexing each refresh token by the
grants it was issued from, so `RevokeGrant`, and the reuse of an
authorization code, revoke the grant's refresh tokens in the store
(`db.Grants()` and `db.BatchingGrants()` are
`storage.GrantRefreshTokenRevoker`s) rather than leaving them to the
grant's revocation record alone. It requires FAPIgo v0.79.0, which
hands the store each refresh token's grant keys. The migration also
adds a `revoked` column to `refresh_tokens`: revoking a refresh token
that isn't stored yet, as a grant registry revocation racing the
token's issuance can, leaves a tombstone under its hash for an hour,
so the token is refused when it's stored, and never redeemed.

- **Run `Migrate` before instances start v0.10**, from a deployment step
  or the first upgraded instance: v0.10's `CheckSchema` refuses a schema
  without migration 0005. The migration only adds, so v0.9 instances
  still running keep working on the migrated database while the deploy
  rolls out. But v0.9's `Migrate` and `CheckSchema`, like every
  release's, refuse a schema migrated further than they know: a v0.9
  instance that starts after the migration (restarted, scaled out, or
  rolled back to) fails at startup, so finish the deploy. On PostgreSQL,
  adding the column takes `refresh_tokens`' exclusive lock for a moment
  (it rewrites no rows), waiting for the transactions using the table:
  a `lock_timeout` on the migrating role keeps it from queueing traffic
  behind a long one. It also bounds how long one `Migrate` waits for
  another instance's: with a short one, instances migrating at once can
  fail too, to be run again.
- **Refresh tokens stored before the migration**, or by a v0.9 instance
  during the deploy, aren't indexed: `RevokeGrant` leaves them to the
  grant's revocation record, which lasts at least 400 days, as before.
- **During the deploy**, a v0.9 instance can't open a tombstone's record
  and answers a refresh presenting a tombstoned token with
  `server_error` (500) rather than `invalid_grant`, never with tokens;
  its `CreateRefreshToken` fails on one, and its `RevokeRefreshToken`
  deletes one, as it deletes a token.

## Upgrading from v0.7

v0.8 removes `RevocationStore.Batching` and `GrantStore.Batching`: a
wrapper embedding a store inherited them, and `wrapper.Batching()`
returned the inner store's adapter, bypassing the wrapper's overrides.
Wire `db.BatchingRevocation()` and `db.BatchingGrants()` instead, and
`stores.BatchingRevocation` on a standalone resource server; see
[UPGRADING.md](../UPGRADING.md#sqlstore-v080).

## Upgrading from v0.6

v0.7 moves `RevocationStore.IsAnyRevoked` and
`GrantStore.RecordIssuedTokens` onto batching adapters, so a wrapper
embedding a store can't inherit them and have the server bypass its
overrides. Wire `db.BatchingRevocation()` and `db.BatchingGrants()`
(v0.8; v0.7's `Batching()` methods are removed) to keep the batched
calls; see [UPGRADING.md](../UPGRADING.md#sqlstore-v070).

## Upgrading from v0.3

v0.4 refuses configurations v0.3 accepted:

- **A sealing key that isn't random.** `AESGCMSealer` returns an error
  for a key that's one byte repeated (all zeros, say) or all printable
  text: a passphrase, or a hex or base64 key passed without decoding
  it. Such a key gave no confidentiality, and let anyone who could
  guess it and write to the database forge sealed records. Generate 32
  bytes with `crypto/rand`, and decode an encoded key before passing
  it:

  ```go
  key, err := hex.DecodeString(os.Getenv("FAPIGO_SEAL_KEY")) // `openssl rand -hex 32`
  sealer, err := sqlstore.AESGCMSealer(key)
  ```

  The records sealed under the old key open only under it, and
  `AESGCMSealer` no longer takes it. Either let them go (as with a lost
  key, clients authorize again), or open them with a `Sealer` of your
  own over the old key, in `RotatingSealer(newSealer, oldKeySealer)`,
  until the longest-lived of them (a refresh token) expires. It reads
  `AESGCMSealer`'s format, a 12-byte nonce then the ciphertext:

  ```go
  type oldKeySealer struct{ aead cipher.AEAD } // cipher.NewGCM(aes.NewCipher(oldKey))

  func (s oldKeySealer) Seal(plaintext, additionalData []byte) ([]byte, error) {
  	return nil, errors.New("the old key only opens")
  }

  func (s oldKeySealer) Open(sealed, additionalData []byte) ([]byte, error) {
  	if len(sealed) < s.aead.NonceSize() {
  		return nil, errors.New("sealed data is too short")
  	}
  	n := s.aead.NonceSize()
  	return s.aead.Open(nil, sealed[:n], sealed[n:], additionalData)
  }
  ```

  `RotatingSealer` also refuses two `AESGCMSealer`s over the same key.
- **A SQLite database not in WAL mode.** `Migrate` and `CheckSchema`
  return an error unless `PRAGMA journal_mode` is `wal`. Without it, a
  read made while a write commits failed with `SQLITE_BUSY`, answered
  as an outage: under concurrent requests, most of them. Open the file
  with both pragmas, `busy_timeout` first:

  ```go
  sql.Open("sqlite", "file:fapigo.db?_pragma=busy_timeout(10000)&_pragma=journal_mode(WAL)")
  ```

  The first connection opened that way switches the file to WAL mode,
  which lasts.

## What each database declares

| | Durable | AtomicConsume | CrossInstanceConsistent |
|---|---|---|---|
| PostgreSQL | yes | yes | yes |
| SQLite | yes | yes | no: one host's file |

Every store of a database declares the same, with a `Sealer` or
without one.

So `server.New` accepts the PostgreSQL stores under
`AssuranceProduction` with either `Deployment`, and the SQLite stores
with `DeploymentSingleInstance` only. `client.New` accepts `Sessions` on
either under `AssuranceProduction`, except that a native app's
`CallbackBindingDeviceLocalStore` refuses PostgreSQL's, a store shared
between instances: use SQLite there.

## Running it

- **Reads go to the primary.** Give `New` a `*sql.DB` that sends reads,
  not just writes, to the database the writes commit on, never to a
  replica: several storage contracts hold only because a read sees
  every write committed before it. A proxy or pooler routing `SELECT`s
  to a lagging replica would let a refresh token or grant just revoked
  be accepted again (here and on resource servers), the grant registry
  miss a grant just issued when `RevokeSubjectGrants` lists it, a CIBA
  inbox listing miss a completed add (letting requests past the
  per-user caps), a reused authorization code read as unknown (so its
  tokens aren't revoked), a pairwise subject just forgotten still
  resolve, or a forgotten user get their old pairwise subject back, and
  a removed or rekeyed client still be served. With PgBouncer, also apply the tenant isolation below. See the package documentation's "Reading from the
  primary" section.
- **Migrations** are embedded and versioned. `Migrate` applies the
  missing ones and is safe to run from several processes at once; nothing
  migrates implicitly. `Options.TablePrefix` (default `fapigo_`)
  prefixes every table, so these tables can share a database, and a
  `*sql.DB`, with OID4VCgo's sqlstore (`oid4vc_`).
- **PostgreSQL tenant schema.** Set `Options.Schema` on every FAPIgo store
  handle for the tenant, including Authorization Server and resource server
  handles sharing the tenant's tables. For example, pass
  `sqlstore.Options{Schema: "tenant_a", Sealer: sealer}` to `New`.
  This qualifies table names for reads, writes, migrations and maintenance
  regardless of the connection's search path. Provision the schema and grant
  the database role the required privileges first. Existing tables, prefixes,
  keys and sealed records can be used in place. Empty `Schema` retains the
  previous lookup rules. Other libraries sharing the pool need their own
  tenant isolation.
- **Sweeping**: stores never delete expired rows. Call
  `db.Sweep(ctx, time.Now())` every few minutes. CIBA requests are kept
  an hour past their expiry, so a late poll gets `expired_token`;
  sessions until they're consumed or expire; pairwise subjects are
  never swept.
- **Resource servers** reading opaque access tokens or revocations use
  the server's tables (`AccessTokens()`, `Revocation()`, and `Replay()`,
  whose digests each role namespaces), through a DB with the same
  `TablePrefix` and `Sealer`. Their DPoP nonce store is the exception:
  `Nonces()` from a DB with a `TablePrefix` of its own, never the
  server's, whose nonces it would then accept. A resource server in a
  process of its own takes all four from
  `sqlstore.ResourceServer(serverDB, rsDB)`, which reads each from the
  right DB: one whose `Revocation()` came from its own prefix, as its
  `Nonces()` must, never sees the server's revocations, and nothing
  fails.

  ```go
  stores, err := sqlstore.ResourceServer(serverDB, rsDB) // rsDB: TablePrefix "fapigo_rs_", say
  deps := resource.Dependencies{
  	AccessTokens: resource.OpaqueAccessTokens{Store: stores.AccessTokens, Issuer: issuer, Audience: audience}, // or JWTs
  	Replay:       stores.Replay,
  	Revocation:   stores.BatchingRevocation,
  	Nonces:       stores.Nonces,
  	// …
  }
  ```

  Give a resource server a database role of its own: `SELECT` on the
  server's `access_tokens`, `revocations` and `schema_migrations`,
  `SELECT`/`INSERT` on `replay`, and its own prefix's tables; and let
  only the server `Sweep` the tables they share.
- **Clients** are rows the operator manages: a `client_id` and a
  versioned JSON configuration, written with `Clients().Put` or
  `MarshalClientConfig`. See the package documentation's Clients
  section for the document's members. For issuer-bound registrations, set
  `Options.ClientIssuer` to the authorization server's exact issuer on every
  handle. Migration 0006 leaves existing rows unbound. Deploy the migration
  and new binary first, then quiesce the registry, verify each row against
  the provisioning inventory and assign its issuer before enabling the
  option. Restrict writes to the issuer column to the provisioning service.
  Keep each tenant's database isolation in place.
- **Client keys** live in the same document, as a `jwks_uri` or an
  inline `jwks`, so the clients table is the one registry: write them
  with `Clients().PutWithKeys` (or `MarshalClientConfigWithKeys`) and
  serve them with `db.ClientKeys(fetcher)` as
  `server.Dependencies.ClientKeys`. A client added or rekeyed at
  runtime authenticates on its next request, without a restart. Each
  lookup reads the row but parses it again only when it has changed;
  `Options.ClientCacheTTL` skips the read too, at the cost of a
  removed or rekeyed client working on each other instance for up to
  the TTL.

  ```go
  deps.ClientKeys, err = db.ClientKeys(fetcher) // a hardened fapihttp.Fetcher; nil if no client has a jwks_uri
  err = db.Clients().PutWithKeys(ctx, cfg, sqlstore.ClientKeyRegistration{JWKS: jwks})
  ```
- **Check each client against the server**: `Put` checks only what
  `storage.NewRegisteredClient` does. Run
  `srv.CheckClientRegistration` on every client at startup and after
  each `Put`, for what only the server knows (RAR types it doesn't
  register, `AllowedResources` without resource indicators, CIBA ping
  without a notifier, a signing or encryption algorithm it doesn't
  offer); `Clients().All(ctx)` lists them.

## Performance and scaling

The package documentation's "Performance and scaling" section has the
detail and the measurements behind this summary. They were taken on
sqlstore v0.7 with fapigo v0.71, compared with v0.4 in interleaved
runs, on one host whose CPU clock throttled under sustained load
(PostgreSQL 17 on 4 vCPUs in a Docker VM), so read them as indicative
and measure your own deployment.

- **PostgreSQL is the limit, not the server instances.** A whole login
  (PAR, authorization, code exchange) is 31 statements and 14 write
  transactions (55 statements on v0.4, which wrapped each one-statement
  write in BEGIN and COMMIT); a refresh 9 and 3. The 4-vCPU database
  saturated at about 740 logins, 2,300 refreshes or 4,500
  resource-server checks of an opaque, DPoP-bound token a second, and 2
  or 4 server instances didn't add to that; against v0.4, logins a
  second rose by a fifth to a third and refreshes by about 40%. Size
  the database's CPU for your request rates.
- **Wire `db.BatchingRevocation()`.** It adds the batch method the
  server and resource servers look for
  (`storage.RevocationBatchChecker`): a token's or grant's revocation
  keys are checked in one statement rather than one each. With it, and
  with a code exchange's tokens recorded in one `UPDATE` (which
  `db.Grants()` does since v0.18), a resource server's check dropped
  from 5 statements to 3 (about 40% more checks a second, and 30% less
  database CPU each; since FAPIgo v0.85.0 an unbatched check is 6), a
  login from 31 to 29 and a refresh from 9 to 8.
  It's a method of `DB`, kept off the store itself, so that a wrapper
  of your own embedding `*RevocationStore` and overriding its
  single-key methods can't inherit it, or a way to it, and have the
  server bypass its overrides.
- **`Options.ClientCacheTTL`** skips re-reading a client's row within
  the TTL (a login drops to 24 statements with 5 s), at the cost of a
  change made through another instance taking up to the TTL to apply.
  Without it the row is still read each time, but only re-parsed when
  it changed.
- **Size the pool on every instance.** `database/sql`'s default
  `MaxIdleConns` of 2 churns connections: in testing it cut logins from
  417 to 70 a second. Set `SetMaxIdleConns` equal to `SetMaxOpenConns`,
  plus `SetConnMaxLifetime` and `SetConnMaxIdleTime`, and keep
  `MaxOpenConns` × instances (plus headroom) below `max_connections`. A
  modest pool is enough: busy connections ≈ requests/s × round trips ×
  round-trip time.
- **PgBouncer and tenants.** Isolate schema-based tenants by backend login
  role (with a fixed default `search_path`) or by database. Each tenant must
  have its own PgBouncer (database, backend role) pool. A client DSN setting
  on a shared pool can route revocation and replay records to the wrong tenant.
  Run migrations and record sealing over direct connections to the tenant.
  See the [production checklist](../docs/PRODUCTION_CHECKLIST.md). Set `default_query_exec_mode=exec` (or
  `cache_describe`) in the pgx DSN, since pgx's default named prepared
  statements don't survive transaction pooling, and set
  `default_transaction_isolation` and similar on the role, not the DSN.
- **WAL**: digests as primary keys make most WAL full-page images
  (roughly 70 KB per login): turn on `wal_compression`.
- **Sweep** often enough that each run deletes a modest number of rows
  (thousands to tens of thousands per table, not millions), from one
  instance or a scheduled job. It deletes in short batches, so even a
  large backlog no longer stalls other writers for seconds as it did on
  v0.4; on PostgreSQL a concurrent run from another instance on the
  same tables (the same schema and `TablePrefix`) stops rather than
  repeating the work.
- **SQLite** has one writer, and with the documented DSN
  (`synchronous=FULL`) every write transaction waits for an fsync. A
  login is 13 of them, so on a Linux VM
  disk it managed about 55 logins a second. Don't size it on macOS,
  whose `fsync` doesn't flush the drive.
  `_pragma=synchronous(NORMAL)` reached 241 a second, but an OS crash or
  power loss then drops the last commits, which here can mean a replay
  digest, a code's redemption or a revocation forgotten: your call. Keep
  one writing process per file (a resource server in its own process
  recording DPoP replay digests counts), add
  `_pragma=journal_size_limit(67108864)` to cap the WAL file, and move to
  PostgreSQL for more instances or more writes than the disk allows.
- **Sealing latency** affects every sealed read and write, sometimes inside
  a transaction. A local `AESGCMSealer` can use a key unwrapped at startup.
  A remote key service can implement `SealerContext` to receive cancellation
  and deadlines from store operations, key rotation and `SealRecords`.
- **Rotate the key by seal volume.** `AESGCMSealer` allows 2^32 seals
  per key. A login seals five records and a refresh one, so 2,000
  logins a second (10,000 seals) reach the limit in five days; rotating
  with `RotatingSealer` at a quarter of it is every 30 hours or so.
  Count every instance's seals, and any other service's using the key,
  against the one budget.

## Tests

The tests run each store's `storage` contract suite against SQLite, and
against PostgreSQL too when `FAPIGO_SQLSTORE_POSTGRES_DSN` is set (in
CI, where the `CI` environment variable is set, it must be):

```sh
docker run --rm -d --name sqlstore-pg -p 127.0.0.1:55432:5432 -e POSTGRES_PASSWORD=x postgres:17-alpine
FAPIGO_SQLSTORE_POSTGRES_DSN='postgres://postgres:x@127.0.0.1:55432/postgres?sslmode=disable' go test -race ./...
docker stop sqlstore-pg
```

Each run works in a schema of its own, dropped when it ends, and each
test in tables of its own.

## Versioning

This module is released and tagged on its own (`sqlstore/vX.Y.Z`). Its
`go.mod` requires the FAPIgo release it's built against; the `replace`
there serves development in this repository only, and CI also tests the
module against the required release with it dropped.

Unless your project asks for a newer FAPIgo, it builds with the release
`sqlstore` requires, which may not be the latest. To get the latest of
both, name both:

```sh
go get go.idfoundry.dev/fapigo@latest go.idfoundry.dev/fapigo/sqlstore@latest
```
