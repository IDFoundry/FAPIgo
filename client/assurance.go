package client

import (
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"net/http"
	"reflect"
	"time"

	"go.idfoundry.dev/fapigo/fapihttp"
	"go.idfoundry.dev/fapigo/internal/depcheck"
	"go.idfoundry.dev/fapigo/keys"
	"go.idfoundry.dev/fapigo/storage"
)

// AssuranceLevel gates how strict New's validation of Dependencies is —
// mirrors server.AssuranceLevel exactly, for the identical reason: an
// in-memory Dependencies.Sessions (memstore.NewSessionStore(), the
// obvious first choice for a new integration) has the same
// non-durable, unbounded-growth profile server.New already refuses
// under AssuranceProduction, but client.New previously asked no such
// question at all.
type AssuranceLevel uint8

const (
	_ AssuranceLevel = iota

	// AssuranceDevelopment permits a configuration meant for local
	// development only — most importantly, it does not require
	// Dependencies.Sessions to declare storage.StoreAssurance
	// capabilities.
	AssuranceDevelopment

	// AssuranceProduction rejects a Dependencies.Sessions that doesn't
	// declare storage.StoreAssurance capabilities asserting at least
	// Durable and AtomicConsume. SessionStore.Consume is a single-use
	// check-and-retire operation — the same category
	// server.AssuranceProduction already requires AtomicConsume for
	// (Transactions, Grants, Replay) — so a store that doesn't
	// implement StoreAssurance at all is rejected rather than assumed
	// adequate, exactly like server's own rule. This does not verify
	// the declaration; see storage.StoreAssurance's own doc comment
	// for why a store should also run storagetest.TestSessionStoreContract
	// against itself. The same "declaring capabilities is not optional"
	// stance applies to Dependencies.IssuerKeys: it must implement
	// keys.KeySourceAssurance and declare LiveFetchHardened — see that
	// interface's own doc comment for why a plain IssuerKeySource has no
	// structural way to tell a hardened implementation from a naive one
	// apart from this declaration. Likewise Dependencies.Keys, and
	// Dependencies.Decryption when set, must implement
	// keys.KeyCustodyAssurance and declare Durable: keys/ephemeral's
	// in-memory keys, regenerated on every restart, never qualify.
	// Dependencies.Random must be crypto/rand.Reader itself: state,
	// nonce, PKCE verifiers and every jti this client signs are only as
	// unguessable as that reader, and nothing about an io.Reader says
	// whether it is a CSPRNG.
	// The issuer and every Endpoints URL must be https (one parsed with
	// fapi.AllowLoopbackHTTP is refused), on a host that isn't loopback:
	// "localhost", a name under ".localhost" (RFC 6761 §6.3), or a
	// loopback IP literal, which Dependencies.HTTP's transport never
	// dials. ProtectedResource's Do refuses a resource URL on a loopback
	// host, over http or https, before sending anything. A native app's
	// loopback redirect URI is unaffected.
	// Dependencies.Clock must declare ClockAssurance (SystemClock does),
	// and read within Limits.MaxClockSkew of time.Now when New runs: a
	// fixed or offset test clock would accept what has long expired.
	// Limits must keep to these bounds (RecommendedLimits does, with
	// MaxIDTokenLifetime set to the server's ID token lifetime):
	// MaxClockSkew from 10 to 60 seconds (FAPI 2.0 Security Profile
	// §5.3.2.1, as server.New requires), SessionLifetime at most an
	// hour, ClientAssertionLifetime at most 5 minutes,
	// MaxIDTokenLifetime at most 24 hours (OpenID Providers commonly
	// issue ID tokens for an hour, some for several), and
	// MaxJARMResponseLifetime at most 10 minutes (JARM §2.1).
	// Dependencies.HTTP must come from fapihttp.NewHTTPClient, and a client
	// doing mutual TLS (SenderConstrainMTLS, or certificate client
	// authentication) must have it present a client certificate
	// (fapihttp.TransportConfig.Certificates or GetClientCertificate).
	AssuranceProduction
)

// checkStoreAssurance requires store, the field name names, to
// implement storage.StoreAssurance and to assert Durable and
// AtomicConsume — mirrors server's own helper of the same name and
// signature (minus requireAtomicConsume, since Sessions is client's only
// store-shaped dependency and always needs it). Each refusal says what
// to supply.
func checkStoreAssurance(name string, store any) error {
	asserter, ok := store.(storage.StoreAssurance)
	if !ok {
		return fmt.Errorf("client: %s must implement storage.StoreAssurance under AssuranceProduction: once the store passes storagetest.TestSessionStoreContract, add a Capabilities method reporting Durable and AtomicConsume (memstore's stores have none)", name)
	}
	caps := asserter.Capabilities()
	if !caps.Durable {
		return fmt.Errorf("client: %s must declare Durable capability under AssuranceProduction: use a store whose state survives a restart", name)
	}
	if !caps.AtomicConsume {
		return fmt.Errorf("client: %s must declare AtomicConsume capability under AssuranceProduction: use a store whose Consume checks and retires a session in one atomic step, as storagetest.TestSessionStoreContract tests", name)
	}
	return nil
}

// checkClock requires clock, deps' Clock (Dependencies, or a coreNames'
// deps), to declare ClockAssurance, and its reading to be within skew,
// limits' MaxClockSkew, of the system's time now.
func checkClock(deps, limits string, clock Clock, skew time.Duration) error {
	if !depcheck.ReadsSystemTime(clock) {
		return fmt.Errorf("client: %s.Clock must be SystemClock, or declare client.ClockAssurance, under AssuranceProduction", deps)
	}
	if offset := depcheck.ClockOffset(clock.Now()); offset > skew {
		return fmt.Errorf("client: %s.Clock reads %v away from the system's time, more than %s.MaxClockSkew (%v), under AssuranceProduction", deps, offset.Round(time.Second), limits, skew)
	}
	return nil
}

// checkRandom requires random, deps' Random, to be crypto/rand.Reader
// itself.
func checkRandom(deps string, random io.Reader) error {
	if random != rand.Reader {
		return fmt.Errorf("client: %s.Random must be crypto/rand.Reader itself under AssuranceProduction: pass it directly, not a wrapper, which nothing can verify reads a CSPRNG", deps)
	}
	return nil
}

// checkKeyCustody requires manager — a keys.KeyManager or
// keys.Decrypter, the field name names — to implement
// keys.KeyCustodyAssurance and declare Durable, mirroring server's own
// helper.
func checkKeyCustody(name string, manager any) error {
	asserter, ok := manager.(keys.KeyCustodyAssurance)
	if !ok {
		return fmt.Errorf("client: %s must implement keys.KeyCustodyAssurance under AssuranceProduction: pass keys.DeclareCustody to the constructor that wraps your keys (keys.NewKeyManagerFromSigners, keys.NewDecrypter, say); keys/ephemeral's never declare it", name)
	}
	if !asserter.KeyCustody().Durable {
		return fmt.Errorf("client: %s must declare Durable key custody under AssuranceProduction: keep its keys where they outlive the process until the client is done with them (a platform key store, a KMS or durable storage)", name)
	}
	return nil
}

// checkKeySourceAssurance requires source, the field name names, to
// implement keys.KeySourceAssurance and to declare LiveFetchHardened —
// mirrors server's own helper of the same name and signature.
func checkKeySourceAssurance(name string, source any) error {
	asserter, ok := source.(keys.KeySourceAssurance)
	if !ok && depcheck.RenamedMethod(source, "Capabilities", reflect.TypeFor[keys.KeySourceCapabilities]()) {
		return fmt.Errorf("client: %s has a Capabilities method returning keys.KeySourceCapabilities, which no longer declares it: keys.KeySourceAssurance's method has been KeySourceCapabilities since v0.103.0, so rename it", name)
	}
	if !ok {
		return fmt.Errorf("client: %s must implement keys.KeySourceAssurance under AssuranceProduction: add a KeySourceCapabilities method reporting LiveFetchHardened (keys.JWKSIssuerKeySource over a hardened fetcher and keys.LocalIssuerKeys declare it)", name)
	}
	if !asserter.KeySourceCapabilities().LiveFetchHardened {
		return fmt.Errorf("client: %s must declare LiveFetchHardened capability under AssuranceProduction: fetch keys only through a fapihttp.Fetcher that is HardenedForProduction, or not at all", name)
	}
	return nil
}

// checkHTTPHardening requires httpClient, deps' HTTP, to be an *http.Client
// fapihttp.HardeningOf recognises (one from fapihttp.NewHTTPClient, or a
// copy of it, with its transport as NewClient built it) that allows no
// loopback address: the endpoints this client calls can come from
// fetched metadata, and only that transport keeps them off internal
// hosts. Its allowed private hosts are an explicit allow-list, and are
// permitted.
func checkHTTPHardening(deps string, httpClient fapihttp.HTTPClient) error {
	c, ok := httpClient.(*http.Client)
	if !ok {
		return fmt.Errorf("client: %s.HTTP must be an *http.Client from fapihttp.NewHTTPClient under AssuranceProduction, not %T (for mutual TLS, set fapihttp.TransportConfig.Certificates)", deps, httpClient)
	}
	hardening, ok := fapihttp.HardeningOf(c)
	if !ok {
		return fmt.Errorf("client: %s.HTTP must be an *http.Client from fapihttp.NewHTTPClient under AssuranceProduction, with its transport as NewClient built it: no proxy, dialer or TLS verification change, and not cloned or wrapped (for mutual TLS, set fapihttp.TransportConfig.Certificates)", deps)
	}
	if hardening.AllowsLoopback() {
		return fmt.Errorf("client: %s.HTTP's transport allows loopback addresses (fapihttp.TransportConfig's loopback fields), which is not permitted under AssuranceProduction", deps)
	}
	return nil
}

// checkMTLSCertificate refuses, under AssuranceProduction, an HTTP
// client that visibly presents no TLS client certificate, for a client
// doing mutual TLS: one
// authenticating with its certificate, or whose tokens are bound to it
// (SenderConstrainMTLS). Such a client would send its requests without
// one, and a server that doesn't insist would answer with a Bearer
// token bound to nothing, which this client can't tell from a
// certificate-bound one: both have token_type Bearer (RFC 8705 §3).
//
// Only an *http.Client whose transport is an *http.Transport (as
// fapihttp.NewHTTPClient builds) without a custom TLS dialer can be read:
// it presents a certificate when its TLSClientConfig has Certificates
// or GetClientCertificate. A nil Transport is http.DefaultTransport,
// which presents none. Any other transport is left to its own
// configuration.
func checkMTLSCertificate(cfg Config, httpClient fapihttp.HTTPClient) error {
	if cfg.SenderConstrain != storage.SenderConstrainMTLS && !authenticatesWithCertificate(cfg.ClientAuthMethod) {
		return nil
	}
	c, ok := httpClient.(*http.Client)
	if !ok {
		return nil
	}
	rt := c.Transport
	if rt == nil {
		rt = http.DefaultTransport
	}
	t, ok := rt.(*http.Transport)
	if !ok || t.DialTLSContext != nil || t.DialTLS != nil { //nolint:staticcheck // DialTLS, deprecated, still replaces the TLS handshake
		return nil
	}
	if tc := t.TLSClientConfig; tc != nil && (len(tc.Certificates) > 0 || tc.GetClientCertificate != nil) {
		return nil
	}
	return errors.New("client: Dependencies.HTTP presents no TLS client certificate, but this client does mutual TLS (SenderConstrainMTLS or certificate client authentication): set fapihttp.TransportConfig.Certificates or GetClientCertificate")
}
