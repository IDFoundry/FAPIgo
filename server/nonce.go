package server

import (
	"context"
	"fmt"
	"io"
	"time"

	"github.com/idfoundry/fapigo/internal/dpopnonce"
	"github.com/idfoundry/fapigo/storage"
)

// NoDPoPNonces explicitly declines DPoP server nonces (RFC 9449 §8) as
// Dependencies.Nonces: the PAR, token and backchannel authentication
// endpoints then accept a DPoP proof without a "nonce" claim, as they
// do with Nonces left nil. AssuranceProduction refuses a nil Nonces, so
// declining there is a conscious, visible line of code
// (Nonces: server.NoDPoPNonces{}), the same reason NoRevocation exists.
//
// Without server nonces, a DPoP proof's freshness rests on its "iat"
// alone (Limits.MaxDPoPProofAge): an attacker who can make a client
// generate proofs ahead of time, or capture them, can use one at this
// server until it ages out (RFC 9449 §11.1, the FAPI 2.0 attacker
// model's A5). Right when every client is sender-constrained by mTLS
// rather than DPoP, or when that window is acceptable.
//
// New treats it as if Nonces were nil; it never stores or looks up a
// nonce. Passed anywhere else as a storage.NonceStore, Issue and Lookup
// fail.
type NoDPoPNonces struct{}

// Issue implements storage.NonceStore by failing: NoDPoPNonces stores
// nothing.
func (NoDPoPNonces) Issue(context.Context, storage.NonceIssuance) error {
	return fmt.Errorf("server: %w", dpopnonce.ErrDeclined)
}

// Lookup implements storage.NonceStore by failing: NoDPoPNonces stores
// nothing.
func (NoDPoPNonces) Lookup(context.Context, storage.NonceLookup) (storage.NonceRecord, error) {
	return storage.NonceRecord{}, fmt.Errorf("server: %w", dpopnonce.ErrDeclined)
}

// dpopNonces issues and checks the DPoP nonces (RFC 9449 §8) one nonce
// store holds. A Server shares its own with its TokenRequestDPoPVerifier,
// so its PAR, token and backchannel authentication endpoints hand out
// one current nonce between them.
type dpopNonces struct {
	store    storage.NonceStore
	random   io.Reader
	lifetime time.Duration
	rotator  dpopnonce.Rotator
}

// newDPoPNonces is the nonces store holds, or nil when store is nil:
// nonce challenges declined.
func newDPoPNonces(store storage.NonceStore, random io.Reader, lifetime time.Duration) *dpopNonces {
	if store == nil {
		return nil
	}
	return &dpopNonces{store: store, random: random, lifetime: lifetime}
}

// current returns the nonce currently handed out (see
// internal/dpopnonce.Rotator): the same one for every client and
// response until half of the lifetime has passed, then a fresh one,
// persisted in the store.
func (n *dpopNonces) current(ctx context.Context, now time.Time) (string, error) {
	nonce, err := n.rotator.Current(ctx, n.store, n.random, n.lifetime, now)
	if err != nil {
		return "", fmt.Errorf("server: %w", err)
	}
	return nonce, nil
}

// check enforces the nonce challenge (RFC 9449 §8): presented is the
// DPoP proof's own "nonce" claim (empty if absent) — shared by the
// token endpoint and PAR, since one nonce store covers everything a
// server verifies (see Dependencies.Nonces's own doc comment). A nonce
// issued from the store is valid until it expires, for any number of
// proofs (§8.2: the client uses it "until the server supplies a new
// nonce"); each proof's "jti" is what refuses a replay. A missing,
// unknown or expired nonce is rejected with the current nonce attached
// (via *Error's own Nonce method) for the caller to retry with; a valid
// one returns nil, letting the caller proceed. A Lookup the store
// couldn't answer (storeOutage) is a 500 server_error, not a challenge:
// a fresh nonce wouldn't pass the next Lookup either, so the client
// would only retry, and RFC 6749 §5.2 has no error for a store that is
// down.
func (n *dpopNonces) check(ctx context.Context, presented string, now time.Time) *Error {
	valid, err := dpopnonce.Valid(ctx, n.store, presented, now)
	if err != nil && storeOutage(ctx, err) {
		return newError(ErrorServerError, 500, "failed to check dpop nonce", err)
	}
	if valid {
		return nil
	}

	current, err := n.current(ctx, now)
	if err != nil {
		return newError(ErrorServerError, 500, "failed to issue dpop nonce", err)
	}
	// RFC 9449 §8 token-endpoint nonce errors are ordinary RFC 6749
	// §5.2 OAuth errors — 400, not the 401 WWW-Authenticate challenge
	// resource.ErrorUseDPoPNonce uses for a protected-resource request.
	challenge := newError(ErrorUseDPoPNonce, 400, "DPoP proof must carry a current nonce", nil)
	challenge.nonce = current
	return challenge
}

// issueDPoPNonce is the nonce this server currently hands out. Only
// ever called once s.deps.Nonces is known to be non-nil.
func (s *Server) issueDPoPNonce(ctx context.Context, now time.Time) (string, error) {
	return s.nonces.current(ctx, now)
}

// checkDPoPNonce enforces the nonce challenge (see dpopNonces.check).
// Called only when s.deps.Nonces != nil — every call site guards that.
// New has already turned NoDPoPNonces into nil, so a declined store
// never gets here.
func (s *Server) checkDPoPNonce(ctx context.Context, presented string, now time.Time) *Error {
	return s.nonces.check(ctx, presented, now)
}
