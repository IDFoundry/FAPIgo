package sqlstore

import (
	"bytes"
	"context"
	"database/sql"
	"errors"
	"fmt"
	"iter"

	fapi "go.idfoundry.dev/fapigo"
	"go.idfoundry.dev/fapigo/fapihttp"
	"go.idfoundry.dev/fapigo/keys"
	"go.idfoundry.dev/fapigo/storage"
)

// ClientRepository is a storage.ClientRepository:
// server.Dependencies.Clients. It reads the clients table, which the
// operator manages — with Put and Delete, or with SQL writing each
// client's configuration as the JSON document MarshalClientConfig
// produces (see the package documentation). The server never writes
// it.
type ClientRepository struct{ d *DB }

// Clients returns d's storage.ClientRepository.
func (d *DB) Clients() *ClientRepository { return &ClientRepository{d} }

// ResolveClient implements storage.ClientRepository: the client in the
// row whose client_id is exactly id (compared byte for byte), built
// with storage.NewRegisteredClient from its configuration. It reads
// the row on every call, so a change to the table takes effect on the
// next request — unless Options.ClientCacheTTL is set, when a client
// read less than that long ago isn't read again (see there). The
// client built from a configuration is kept, and reused while the row
// reads back the same, byte for byte; a storage.RegisteredClient is
// immutable, so no caller can change another's. It's built with, and
// kept under, a copy of id, never id itself: id may be a slice of a
// whole request body, which keeping id would keep in memory. An unknown
// id is an error wrapping ErrNotFound; a row whose configuration
// doesn't parse, or that NewRegisteredClient refuses, is the operator's
// mistake rather than the client's, so its error wraps ErrClientConfig
// and storage.ErrStoreUnavailable, and the server answers it with 500
// server_error rather than invalid_client. Neither is kept: the next
// call reads the row again.
func (r *ClientRepository) ResolveClient(ctx context.Context, id fapi.ClientID) (storage.RegisteredClient, error) {
	return cachedRow(ctx, r, "resolve client", id, parsedClient, resolveRow)
}

// config is the configuration document of the client registered as
// id, for op: an error wrapping ErrNotFound for an unknown id. That
// error doesn't name id: an unknown id is whatever a request sent, of
// any length, so it's left out of text that reaches logs.
func (r *ClientRepository) config(ctx context.Context, op string, id fapi.ClientID) ([]byte, error) {
	if !validTextKey(string(id)) {
		return nil, fmt.Errorf("sqlstore: %s: %w", op, notFound("client"))
	}
	var config []byte
	err := r.d.queryRow(ctx, "SELECT config FROM {clients} WHERE client_id = ? AND issuer = ?", string(id), r.d.clientIssuer).Scan(&config)
	switch {
	case errors.Is(err, sql.ErrNoRows):
		return nil, fmt.Errorf("sqlstore: %s: %w", op, notFound("client"))
	case err != nil:
		return nil, unavailable(op, err)
	}
	return config, nil
}

// resolveRow is the client registered as id with configuration config,
// as ResolveClient builds it.
func resolveRow(id fapi.ClientID, config []byte) (storage.RegisteredClient, error) {
	cfg, err := ParseClientConfig(id, config)
	if err != nil {
		return storage.RegisteredClient{}, fmt.Errorf("sqlstore: resolve client %q: %w: %w", id, storage.ErrStoreUnavailable, err)
	}
	client, err := storage.NewRegisteredClient(cfg)
	if err != nil {
		return storage.RegisteredClient{}, fmt.Errorf("sqlstore: resolve client %q: %w: %w: %w", id, storage.ErrStoreUnavailable, ErrClientConfig, err)
	}
	return client, nil
}

// All returns every registered client, in client_id order, as
// ResolveClient builds each: a row that doesn't make a valid client
// yields its error (wrapping ErrClientConfig) in place of the client,
// and the iteration goes on. A failure to read the table is yielded
// once, last. It reads the rows before yielding any, so the loop may
// use the database. Run server.Server.CheckClientRegistration over it
// at startup, to find a client the server can't honour before its
// first request does:
//
//	for client, err := range db.Clients().All(ctx) {
//		if err == nil {
//			err = srv.CheckClientRegistration(ctx, client)
//		}
//		if err != nil {
//			return err
//		}
//	}
func (r *ClientRepository) All(ctx context.Context) iter.Seq2[storage.RegisteredClient, error] {
	return func(yield func(storage.RegisteredClient, error) bool) {
		ids, configs, err := r.rows(ctx)
		for i, id := range ids {
			if !yield(resolveRow(id, configs[i])) {
				return
			}
		}
		if err != nil {
			yield(storage.RegisteredClient{}, unavailable("list clients", err))
		}
	}
}

// rows reads every row of the clients table, in client_id order, and
// any error that stopped it.
func (r *ClientRepository) rows(ctx context.Context) ([]fapi.ClientID, [][]byte, error) {
	rows, err := r.d.db.QueryContext(ctx, r.d.q("SELECT client_id, config FROM {clients} WHERE issuer = ? ORDER BY client_id"), r.d.clientIssuer) // NOSONAR: go:S2077 — a constant query of this package's; q substitutes only the validated TablePrefix.
	if err != nil {
		return nil, nil, err
	}
	defer func() { _ = rows.Close() }()
	var (
		ids     []fapi.ClientID
		configs [][]byte
	)
	for rows.Next() {
		var (
			id     string
			config []byte
		)
		if err := rows.Scan(&id, &config); err != nil {
			return ids, configs, err
		}
		ids = append(ids, fapi.ClientID(id))
		configs = append(configs, config)
	}
	return ids, configs, rows.Err()
}

// Put registers cfg's client with no keys in the clients table,
// replacing any client registered under its ID, keys included: use
// PutWithKeys for a client whose keys DB.ClientKeys serves. It refuses
// a configuration storage.NewRegisteredClient refuses, or one
// MarshalClientConfig can't write. Run
// server.Server.CheckClientRegistration on the client too, for what
// only the server can check.
func (r *ClientRepository) Put(ctx context.Context, cfg storage.RegisteredClientConfig) error {
	return r.PutWithKeys(ctx, cfg, ClientKeyRegistration{})
}

// PutWithKeys is Put for a client whose keys the clients table holds
// too, for DB.ClientKeys: its jwks_uri, or its inline JWK Set. It
// refuses what MarshalClientConfigWithKeys refuses. The keys take
// effect on the next request, as the configuration does — with
// Options.ClientCacheTTL set, on this DB's next request (Put and
// Delete drop the client from its cache), and on another DB's, in this
// process or another, once its TTL has passed.
func (r *ClientRepository) PutWithKeys(ctx context.Context, cfg storage.RegisteredClientConfig, reg ClientKeyRegistration) error {
	if _, err := storage.NewRegisteredClient(cfg); err != nil {
		return fmt.Errorf("sqlstore: put client: %w", err)
	}
	if !validTextKey(string(cfg.ID)) {
		return errors.New("sqlstore: RegisteredClientConfig.ID isn't valid UTF-8 without NUL")
	}
	config, err := MarshalClientConfigWithKeys(cfg, reg)
	if err != nil {
		return fmt.Errorf("sqlstore: put client: %w", err)
	}
	// Whether or not the write committed, which a failed COMMIT leaves
	// unknown.
	defer r.d.clients.invalidate(cfg.ID)
	var written int64
	err = r.d.writeOne(ctx, func(q querier) error {
		res, err := q.ExecContext(ctx, r.d.q("INSERT INTO {clients} AS registered (client_id, config, issuer) VALUES (?, ?, ?) ON CONFLICT (client_id) DO UPDATE SET config = excluded.config WHERE registered.issuer = excluded.issuer"),
			string(cfg.ID), string(config), r.d.clientIssuer)
		if err != nil {
			return err
		}
		written, err = res.RowsAffected()
		return err
	})
	if err != nil {
		return unavailable("put client", err)
	}
	if written == 0 {
		return fmt.Errorf("%w: client ID belongs to a different issuer", ErrClientConfig)
	}
	return nil
}

// Delete removes the client registered as id, reporting whether there
// was one. With Options.ClientCacheTTL set, another DB may resolve the
// client until its TTL has passed (see there).
func (r *ClientRepository) Delete(ctx context.Context, id fapi.ClientID) (bool, error) {
	if !validTextKey(string(id)) {
		return false, nil
	}
	defer r.d.clients.invalidate(id)
	var n int64
	err := r.d.writeOne(ctx, func(q querier) error {
		res, err := q.ExecContext(ctx, r.d.q("DELETE FROM {clients} WHERE client_id = ? AND issuer = ?"), string(id), r.d.clientIssuer)
		if err != nil {
			return err
		}
		n, err = res.RowsAffected()
		return err
	})
	if err != nil {
		return false, unavailable("delete client", err)
	}
	return n > 0, nil
}

// Capabilities implements storage.StoreAssurance — see the package
// documentation.
func (r *ClientRepository) Capabilities() storage.Capabilities { return r.d.capabilities() }

// ClientKeys returns a keys.ClientJWKSSource serving each client's keys
// from its row of the clients table — its jwks_uri or jwks member
// (ClientKeyRegistration) — for server.Dependencies.ClientKeys (and
// ClientEncryptionKeys), so the clients table is the one registry of
// clients and their keys: a client PutWithKeys registers, or whose keys
// it changes, is served its keys on the next request, with no restart.
// The source reads the row on every resolution but within
// Options.ClientCacheTTL (which ResolveClient shares), reusing the
// row's parsed keys while it reads back the same; it parses an inline
// JWK Set once per distinct set, and fetches a jwks_uri through
// fetcher, caching it as keys.ClientJWKSSource describes (opts tune
// that). fetcher may be nil when no client registers a jwks_uri; under
// server.AssuranceProduction, a fetcher must be
// fapihttp.Fetcher.HardenedForProduction (see
// keys.ClientJWKSSource.KeySourceCapabilities). An unknown client is an error
// wrapping ErrNotFound; a row whose keys don't parse, one wrapping
// ErrClientConfig and storage.ErrStoreUnavailable.
func (d *DB) ClientKeys(fetcher *fapihttp.Fetcher, opts ...keys.ClientJWKSOption) (*keys.ClientJWKSSource, error) {
	r := d.Clients()
	return keys.NewClientJWKSSource(fetcher, r.lookupKeys, opts...)
}

// lookupKeys is ClientKeys' keys.ClientJWKSLookup. The inline JWK Set
// it returns is a copy: the cached registration's stays as parsed.
func (r *ClientRepository) lookupKeys(ctx context.Context, id fapi.ClientID) (fapi.URL, []byte, error) {
	reg, err := cachedRow(ctx, r, "client keys", id, parsedKeys, func(_ fapi.ClientID, config []byte) (ClientKeyRegistration, error) {
		reg, err := ParseClientKeys(config)
		if err != nil {
			return ClientKeyRegistration{}, fmt.Errorf("sqlstore: client keys %q: %w: %w", id, storage.ErrStoreUnavailable, err)
		}
		return reg, nil
	})
	if err != nil {
		return fapi.URL{}, nil, err
	}
	return reg.JWKSURI, bytes.Clone(reg.JWKS), nil
}
