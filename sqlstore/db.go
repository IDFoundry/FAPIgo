package sqlstore

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"errors"
	"fmt"
	"math"
	"reflect"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode/utf8"

	fapi "go.idfoundry.dev/fapigo"
	"go.idfoundry.dev/fapigo/storage"
)

// Dialect is the SQL database a DB talks to.
type Dialect int

const (
	_ Dialect = iota

	// Postgres is PostgreSQL, 13 or later, through any database/sql
	// driver (github.com/jackc/pgx/v5/stdlib, say). Each consume is one
	// statement, or a transaction whose UPDATE locks the row it checks.
	Postgres

	// SQLite is SQLite, 3.35 or later (for RETURNING), through any
	// database/sql driver (modernc.org/sqlite, say, which needs no cgo).
	// Every write runs in a transaction started with BEGIN IMMEDIATE,
	// taking the database's write lock up front. Open it with a busy
	// timeout and in WAL mode — see the package documentation; Migrate
	// and CheckSchema refuse a database that isn't in WAL mode.
	SQLite
)

// String names d.
func (d Dialect) String() string {
	switch d {
	case Postgres:
		return "postgres"
	case SQLite:
		return "sqlite"
	}
	return "Dialect(" + strconv.Itoa(int(d)) + ")"
}

// Options configures a DB.
type Options struct {
	// TablePrefix is put before every table name, so several DBs — or
	// another application's tables, OID4VCgo's sqlstore among them — can
	// share one database or schema: lower-case letters, digits and
	// underscores, starting with a letter, at most 32 characters. Empty
	// means "fapigo_".
	TablePrefix string

	// Schema names an existing PostgreSQL schema for all of this DB's
	// tables, including migration and maintenance operations. Set it on
	// every handle for a schema-based tenant. Empty preserves lookup by
	// search_path. SQLite requires it to be empty. Use lower-case ASCII
	// letters, digits or underscores, starting with a letter, at most
	// 63 bytes. PostgreSQL system schema names are reserved.
	Schema string

	// ClientIssuer binds this handle's client registrations and keys to the
	// authorization server's exact issuer. A zero value selects legacy rows
	// with an empty issuer. Before enabling it, bind existing registrations
	// to their verified owner as described in the Clients section.
	ClientIssuer fapi.URL

	// SQLiteBusyTimeout is how long a SQLite write waits for another
	// connection's write lock before failing. Zero means 10 seconds.
	// Ignored for Postgres. It applies to this package's writes only,
	// which set it on their connection, the first time they use it: a
	// read waits as long as the busy_timeout in the DSN says, which is
	// why the DSN needs one too.
	// In WAL mode, which Migrate and CheckSchema require, a read doesn't
	// wait for a write at all; it waits only on the rare moments WAL
	// mode can't serve it, such as a new file's switch to WAL.
	SQLiteBusyTimeout time.Duration

	// Sealer, if set, seals every record blob the stores write — the
	// server's pushed requests, interactions, authorization codes' and
	// refresh tokens' grants, opaque access tokens' records, CIBA
	// requests and decisions, grant registry and CIBA inbox entries, and
	// a relying party's sessions — each
	// bound to its table, column, row key, client and TablePrefix, and
	// its row's expiry, so a copy of the database reveals none of them,
	// a sealed blob can't be moved to another row of this TablePrefix's
	// tables, and its row's expiry can't be changed. It binds no schema,
	// database or file: see the package documentation's Sealing section
	// for copies that share the TablePrefix and key. AESGCMSealer
	// is one, with a key kept outside the database. The columns the
	// stores look rows up, consume and sweep them by stay readable — see
	// the package documentation's Sealing section.
	//
	// With a Sealer, a store refuses a blob that isn't sealed (ErrRecordFormat),
	// unless ReadUnsealed is set; without one, it refuses a sealed blob.
	Sealer Sealer

	// ReadUnsealed lets a DB with a Sealer read blobs written before it
	// had one, while SealRecords seals them: set it only for that
	// migration, then clear it, since while it's set anyone who can write
	// to the database can plant a blob the Sealer never sealed. It
	// requires Sealer.
	ReadUnsealed bool

	// ClientCacheTTL, if set, is how long ClientRepository.ResolveClient
	// and ClientKeys go on using a client's row, once read, without
	// reading it again: a request within it costs no query for its
	// client. Zero, the default, reads the row on every call, so a
	// change to the clients table takes effect on the next request. Its
	// cost is staleness: a client deleted, reconfigured or rekeyed by
	// anything but this DB's own Put, PutWithKeys or Delete — another
	// DB, another instance of the server, SQL run on the table — goes on
	// being served as it was, by this DB, for up to the TTL after the
	// start of its last read: a removed client still authenticates,
	// and a rekeyed one's old keys are still accepted (a client added is
	// seen at once, as an unknown client is never kept); a read that
	// began before another never replaces what the other read. This
	// DB's own writes drop
	// their client at once; nothing reaches another DB. Set it only as
	// short as an emergency revocation can wait — seconds, not minutes.
	// New refuses one over MaxClientCacheTTL: the stores of a
	// PostgreSQL DB declare CrossInstanceConsistent, which holds for
	// the clients table only up to this staleness.
	//
	// With or without it, a client's parsed configuration and keys are
	// kept, for a few thousand clients, and reused while its row reads
	// back the same, so the TTL saves the query alone.
	ClientCacheTTL time.Duration
}

// DB holds FAPIgo's stores' tables in one SQL database: an
// Authorization Server's, and a relying party's sessions. Make one with
// New, create its tables with Migrate, and take its stores from its
// methods, one per server.Dependencies field, and Sessions for
// client.Dependencies.Sessions. It's safe for concurrent use.
type DB struct {
	db           *sql.DB
	dialect      Dialect
	prefix       string
	schema       string
	clientIssuer string
	busy         time.Duration

	// sqliteWrites serializes this DB's own SQLite write transactions,
	// which would otherwise only wait on SQLite's busy handler for each
	// other. Other processes, and other DBs on the same file, still do.
	// It's a semaphore of one slot, rather than a mutex, so a write
	// whose context ends while it waits stops waiting; and a slot freed
	// goes to the longest waiter, so a Sweep's batches queue behind the
	// writes waiting when each one ends.
	sqliteWrites chan struct{}

	// busyConns are the SQLite connections whose busy timeout is set.
	busyConns busyConns

	// pinIsolation is whether every Postgres write, single statements
	// included, runs in a READ COMMITTED transaction: Migrate or
	// CheckSchema found the database's default isolation level isn't
	// READ COMMITTED (see writeOne).
	pinIsolation atomic.Bool

	queries sync.Map // query template → the dialect's query

	sealer       Sealer
	readUnsealed bool

	nonces *NonceStore // Nonces' one value

	clients clientCache // ClientRepository's and ClientKeys' parsed rows
}

const defaultTablePrefix = "fapigo_"

var (
	tablePrefixPattern = regexp.MustCompile(`^[a-z][a-z0-9_]{0,31}$`)
	schemaPattern      = regexp.MustCompile(`^[a-z][a-z0-9_]{0,62}$`)
)

// New returns a DB using db, a database of dialect. It doesn't touch the
// database: run Migrate, from a deployment step or at startup, before
// using its stores, or CheckSchema where a deployment step migrates.
func New(db *sql.DB, dialect Dialect, opts Options) (*DB, error) {
	if db == nil {
		return nil, errors.New("sqlstore: New: db is nil")
	}
	if dialect != Postgres && dialect != SQLite {
		return nil, fmt.Errorf("sqlstore: New: dialect %v is unknown", dialect)
	}
	prefix := opts.TablePrefix
	if prefix == "" {
		prefix = defaultTablePrefix
	}
	if !tablePrefixPattern.MatchString(prefix) {
		return nil, fmt.Errorf("sqlstore: Options.TablePrefix %q must be lower-case letters, digits and underscores, starting with a letter, at most 32 characters", prefix)
	}
	if err := validateSchema(dialect, opts.Schema); err != nil {
		return nil, err
	}
	issuer := opts.ClientIssuer.String()
	if !opts.ClientIssuer.IsZero() {
		if _, err := fapi.ParseIssuerURL(issuer, fapi.AllowLoopbackHTTP()); err != nil {
			return nil, fmt.Errorf("sqlstore: Options.ClientIssuer: %w", err)
		}
	}
	busy := opts.SQLiteBusyTimeout
	if busy < 0 {
		return nil, errors.New("sqlstore: Options.SQLiteBusyTimeout is negative")
	}
	if busy == 0 {
		busy = 10 * time.Second
	}
	if opts.ReadUnsealed && opts.Sealer == nil {
		return nil, errors.New("sqlstore: Options.ReadUnsealed is set without Options.Sealer")
	}
	if opts.ClientCacheTTL < 0 {
		return nil, errors.New("sqlstore: Options.ClientCacheTTL is negative")
	}
	if opts.ClientCacheTTL > MaxClientCacheTTL {
		return nil, fmt.Errorf("sqlstore: Options.ClientCacheTTL %v is over %v: a client removed or rekeyed through another instance would go on authenticating here that long", opts.ClientCacheTTL, MaxClientCacheTTL)
	}
	d := &DB{db: db, dialect: dialect, prefix: prefix, schema: opts.Schema, clientIssuer: issuer, busy: busy, sealer: opts.Sealer, readUnsealed: opts.ReadUnsealed, sqliteWrites: make(chan struct{}, 1)}
	d.clients.ttl = opts.ClientCacheTTL
	d.nonces = &NonceStore{d}
	return d, nil
}

// validateSchema checks the optional schema used to qualify table names
// (Options.Schema).
func validateSchema(dialect Dialect, schema string) error {
	if schema == "" {
		return nil
	}
	if dialect != Postgres {
		return errors.New("sqlstore: Options.Schema requires PostgreSQL")
	}
	if !schemaPattern.MatchString(schema) || strings.HasPrefix(schema, "pg_") || schema == "information_schema" {
		return fmt.Errorf("sqlstore: Options.Schema %q isn't a valid PostgreSQL schema: use a non-system identifier of up to 63 lower-case letters, digits and underscores, starting with a letter", schema)
	}
	return nil
}

// MaxClientCacheTTL is the longest Options.ClientCacheTTL New accepts:
// how long, at most, a client removed, reconfigured or rekeyed through
// another instance goes on being served as it was by this one.
const MaxClientCacheTTL = time.Minute

// Dialect is the database's dialect.
func (d *DB) Dialect() Dialect { return d.dialect }

// capabilities is what every store of d declares. See the package
// documentation's Capabilities section for why each holds.
func (d *DB) capabilities() storage.Capabilities {
	if d.dialect == Postgres {
		return storage.Capabilities{Durable: true, AtomicConsume: true, CrossInstanceConsistent: true}
	}
	return storage.Capabilities{Durable: true, AtomicConsume: true, SerializableRedemption: true}
}

// sealedCapabilities is what a store whose records Options.Sealer seals
// declares: capabilities, and EncryptedAtRest with a Sealer — but not
// while ReadUnsealed lets rows written before it stay unsealed.
func (d *DB) sealedCapabilities() storage.Capabilities {
	c := d.capabilities()
	c.EncryptedAtRest = d.sealer != nil && !d.readUnsealed
	return c
}

// querier is what a store runs its statements on: the *sql.DB itself,
// or a transaction's *sql.Tx or *sql.Conn.
type querier interface {
	ExecContext(ctx context.Context, query string, args ...any) (sql.Result, error)
	QueryContext(ctx context.Context, query string, args ...any) (*sql.Rows, error)
	QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row
}

// q turns template into the dialect's query: each {name} becomes the
// prefixed table name, qualified when Schema is set, and each ? a
// Postgres $n placeholder.
func (d *DB) q(template string) string {
	if v, ok := d.queries.Load(template); ok {
		return v.(string)
	}
	var b strings.Builder
	n := 0
	for i := 0; i < len(template); i++ {
		switch c := template[i]; {
		case c == '{':
			end := strings.IndexByte(template[i:], '}')
			if d.schema != "" {
				b.WriteByte('"')
				b.WriteString(d.schema)
				b.WriteString(`".`)
			}
			b.WriteString(d.prefix)
			b.WriteString(template[i+1 : i+end])
			i += end
		case c == '?' && d.dialect == Postgres:
			n++
			b.WriteByte('$')
			b.WriteString(strconv.Itoa(n))
		default:
			b.WriteByte(c)
		}
	}
	query := b.String()
	d.queries.Store(template, query)
	return query
}

// queryRow runs template, one of this package's queries, on the
// database itself, outside any transaction.
func (d *DB) queryRow(ctx context.Context, template string, args ...any) *sql.Row {
	return d.db.QueryRowContext(ctx, d.q(template), args...) // NOSONAR: go:S2077 — template is a constant query of this package's; q substitutes only the validated TablePrefix and placeholders, and every value is a bound argument.
}

// readCommitted is the isolation level of every Postgres write
// transaction. The stores' statements are written for it: a statement
// that waits on a row another transaction locked re-checks its WHERE
// against the row as committed, so of concurrent consumes the losers
// see the winner's change and get their typed outcome (already
// redeemed, already consumed, already decided). Under REPEATABLE READ or
// SERIALIZABLE — a database's, role's or connection's
// default_transaction_isolation, which a transaction otherwise
// inherits — they would fail with a serialization error (SQLSTATE
// 40001) instead, an outage, and a reused code's tokens wouldn't be
// revoked. Pinning the level keeps each multi-statement consume one
// attempt, as on READ COMMITTED databases; writeOne reruns a single
// statement under it.
var readCommitted = &sql.TxOptions{Isolation: sql.LevelReadCommitted}

// write runs fn in a transaction, committing it if fn returns nil and
// rolling it back otherwise. On Postgres the transaction is READ
// COMMITTED, whatever the database's default (readCommitted), and the
// rows fn's statements lock stay locked until then; on SQLite the
// transaction holds the database's write lock from its start.
func (d *DB) write(ctx context.Context, fn func(q querier) error) error {
	if d.dialect == SQLite {
		return d.sqliteWrite(ctx, fn)
	}
	tx, err := d.db.BeginTx(ctx, readCommitted)
	if err != nil {
		return err
	}
	if err := fn(tx); err != nil {
		_ = tx.Rollback()
		return err
	}
	return tx.Commit()
}

// writeOne runs fn, which makes one change in one statement — run
// last, after anything of fn's that may fail — with write's guarantees.
// On SQLite it is write. On Postgres the statement runs on its own, in
// the implicit transaction PostgreSQL gives it, which saves BEGIN and
// COMMIT's round trips: one statement is atomic at every isolation
// level, and at READ COMMITTED it re-checks its WHERE against a row a
// concurrent transaction changed, as in write's transaction. At
// REPEATABLE READ or SERIALIZABLE it fails instead with a serialization
// error (SQLSTATE 40001), having changed nothing, and fn is run again in
// write's READ COMMITTED transaction, where it gets the outcome it
// would have had there all along: so each change is made at most once,
// and a lost race is still its typed outcome, never an outage. Where
// Migrate or CheckSchema found the database's default isolation isn't
// READ COMMITTED, every statement runs in write's transaction from the
// start (pinIsolation): that needs no rerun, so it holds too with a
// driver whose errors don't report their SQLSTATE.
func (d *DB) writeOne(ctx context.Context, fn func(q querier) error) error {
	if d.dialect == SQLite || d.pinIsolation.Load() {
		return d.write(ctx, fn)
	}
	err := fn(d.db)
	if serializationFailure(err) {
		return d.write(ctx, fn)
	}
	return err
}

// serializationFailure reports whether err is PostgreSQL's
// serialization failure, SQLSTATE 40001, as a driver reports it: pgx's
// *pgconn.PgError and lib/pq's *pq.Error each have a SQLState method.
func serializationFailure(err error) bool {
	var coded interface{ SQLState() string }
	return errors.As(err, &coded) && coded.SQLState() == "40001"
}

// checkIsolation sets pinIsolation unless the database's default
// isolation level, as a connection of d's pool reports it, is READ
// COMMITTED. Postgres only.
func (d *DB) checkIsolation(ctx context.Context) error {
	if d.dialect != Postgres {
		return nil
	}
	var level string
	if err := d.db.QueryRowContext(ctx, "SHOW default_transaction_isolation").Scan(&level); err != nil {
		return fmt.Errorf("read the default transaction isolation: %w", err)
	}
	d.pinIsolation.Store(!strings.EqualFold(level, "read committed"))
	return nil
}

// sqliteWrite is write for SQLite. database/sql's BeginTx can't ask for
// BEGIN IMMEDIATE, so this takes a connection and issues the
// transaction's statements itself, under sqliteExclusive.
func (d *DB) sqliteWrite(ctx context.Context, fn func(q querier) error) error {
	return d.sqliteExclusive(ctx, func(conn *sql.Conn) (err error) {
		defer func() {
			if err != nil {
				// Never hand the pool a connection still in a transaction.
				if _, rbErr := conn.ExecContext(context.WithoutCancel(ctx), "ROLLBACK"); rbErr != nil && !noTransaction(rbErr) {
					_ = conn.Raw(func(any) error { return driver.ErrBadConn })
				}
			}
		}()
		if _, err := conn.ExecContext(ctx, "BEGIN IMMEDIATE"); err != nil {
			return err
		}
		if err := fn(conn); err != nil {
			return err
		}
		_, err = conn.ExecContext(ctx, "COMMIT")
		return err
	})
}

// sqliteExclusive runs fn on a connection of d's whose busy timeout is
// d's, holding sqliteWrites. Waiting for it, it stops once ctx ends,
// returning ctx's error.
func (d *DB) sqliteExclusive(ctx context.Context, fn func(conn *sql.Conn) error) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	select {
	case d.sqliteWrites <- struct{}{}:
	case <-ctx.Done():
		return ctx.Err()
	}
	defer func() { <-d.sqliteWrites }()
	conn, err := d.db.Conn(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = conn.Close() }()
	if err := d.setBusyTimeout(ctx, conn); err != nil {
		return err
	}
	return fn(conn)
}

// busyConns is the set of SQLite driver connections whose busy timeout
// a DB has set. An entry keeps its connection from being collected, so
// a connection the pool has closed can't be mistaken for a new one at
// its address; it is only forgotten, at worst, setting the timeout
// again: when the set grows past maxBusyConns, it starts over.
type busyConns struct {
	mu    sync.Mutex
	conns map[any]struct{}
}

// maxBusyConns is how many connections busyConns remembers before it
// starts over: well past any pool's open connections, so it starts over
// only after the pool has replaced that many.
const maxBusyConns = 1024

// setBusyTimeout sets conn's busy timeout to d's, unless d has set it on
// conn's driver connection already: a busy timeout lasts as long as
// its connection, so this costs one statement per connection rather
// than one per write.
func (d *DB) setBusyTimeout(ctx context.Context, conn *sql.Conn) error {
	var dc any
	if err := conn.Raw(func(c any) error { dc = c; return nil }); err != nil {
		return err
	}
	if !comparableConn(dc) {
		return d.execBusyTimeout(ctx, conn)
	}
	b := &d.busyConns
	b.mu.Lock()
	_, done := b.conns[dc]
	b.mu.Unlock()
	if done {
		return nil
	}
	if err := d.execBusyTimeout(ctx, conn); err != nil {
		return err
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.conns == nil || len(b.conns) >= maxBusyConns {
		b.conns = map[any]struct{}{}
	}
	b.conns[dc] = struct{}{}
	return nil
}

// execBusyTimeout sets conn's busy timeout to d's.
func (d *DB) execBusyTimeout(ctx context.Context, conn *sql.Conn) error {
	_, err := conn.ExecContext(ctx, "PRAGMA busy_timeout = "+strconv.FormatInt(d.busy.Milliseconds(), 10)) // NOSONAR: go:S2077 — the only value is an integer New validated; PRAGMA takes no bound arguments.
	return err
}

// comparableConn reports whether dc, a driver connection, is a pointer
// and so can key busyConns by identity: every SQLite driver's is.
func comparableConn(dc any) bool {
	return dc != nil && reflect.TypeOf(dc).Kind() == reflect.Pointer
}

// noTransaction reports whether err is SQLite's answer to a ROLLBACK
// with no transaction open: BEGIN failed, or COMMIT already ended it.
func noTransaction(err error) bool {
	return strings.Contains(err.Error(), "no transaction is active")
}

// ErrNotFound is what a store returns, wrapped, for a key it holds no
// record for (or, for a consume, no longer holds one for). It never
// wraps storage.ErrStoreUnavailable.
var ErrNotFound = errors.New("sqlstore: not found")

// notFound is ErrNotFound for what, an unknown key.
func notFound(what string) error {
	return fmt.Errorf("%w: %s", ErrNotFound, what)
}

// unavailable wraps err, the database's failure to answer op, with
// storage.ErrStoreUnavailable, so a caller answers it as an outage (500
// server_error) rather than as the client's fault: a replay store's
// error that doesn't wrap it means "replayed", and a client
// repository's means "unknown client". err stays wrapped too, so
// errors.Is still finds context.Canceled or context.DeadlineExceeded.
func unavailable(op string, err error) error {
	return fmt.Errorf("sqlstore: %s: %w: %w", op, storage.ErrStoreUnavailable, err)
}

// validTextKey reports whether key can be a text column's value on
// every dialect: PostgreSQL's text holds neither NUL nor invalid UTF-8.
// A key that can't is one no store holds, so a lookup answers it as
// unknown without asking the database (and failing, as an outage).
func validTextKey(key string) bool {
	return utf8.ValidString(key) && !strings.ContainsRune(key, 0)
}

// minNanos and maxNanos bound the times a BIGINT of Unix nanoseconds
// holds: about 1678 to 2262.
var (
	minNanos = time.Unix(0, math.MinInt64+1)
	maxNanos = time.Unix(0, math.MaxInt64)
)

// nanos is t as a BIGINT column: Unix nanoseconds, so an expiry the
// core compares round-trips exactly. The zero time (and anything before
// 1678) is math.MinInt64; anything after 2262 is clamped to the last
// representable instant.
func nanos(t time.Time) int64 {
	switch {
	case t.Before(minNanos):
		return math.MinInt64
	case t.After(maxNanos):
		return math.MaxInt64
	}
	return t.UnixNano()
}

// timeOf is nanos' inverse, in UTC.
func timeOf(n int64) time.Time {
	if n == math.MinInt64 {
		return time.Time{}
	}
	return time.Unix(0, n).UTC()
}

// blob is raw as a NOT NULL binary column's value: drivers write a nil
// []byte as NULL.
func blob(raw []byte) []byte {
	if raw == nil {
		return []byte{}
	}
	return raw
}

// rawJSON is a binary column read back as a record: nil when empty, as
// it was most likely written.
func rawJSON(b []byte) []byte {
	if len(b) == 0 {
		return nil
	}
	return b
}

// laterSweep is the SQL expression that keeps a row's sweep_after at
// least its ? argument — pass the same instant twice.
const laterSweep = "CASE WHEN sweep_after < ? THEN ? ELSE sweep_after END"
