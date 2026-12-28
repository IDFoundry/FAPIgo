// Package keys defines operation-based signing, verification, and
// decryption contracts so that callers never need to hold or pass
// around a raw crypto.PrivateKey.
//
// signing.go defines the KeyManager a server or client uses to request
// a signature or public key for a specific purpose (JARM response
// signing, ID token and access token signing, client assertions,
// request objects, DPoP proofs); verification.go defines the
// corresponding public-key resolution used to check signatures against
// a known or discovered JWK, and attester.go the separate
// AttesterKeySource that resolves a client attestation's keys by the
// Attester that vouches for the client, never by the client itself. decryption.go defines Decrypter, the
// decryption-side counterpart: recovering the content-encryption key of
// an encrypted ID token or UserInfo response without ever exposing the
// recipient's private key to this module or its caller.
//
// Every one of these interfaces never returns a crypto.Signer or a
// private key — only an operation (Sign, UnwrapContentEncryptionKey)
// and a public key with its kid — so an HSM- or KMS-backed
// implementation never has to hand private key material into this
// process. Concrete implementations this package itself provides:
//
//   - capability_decrypter.go's NewDecrypter/NewSingleKeyDecrypter
//     assemble a Decrypter from a backend implementing ECDHAgreer,
//     KeyDecrypter, or both — each delegating exactly the one
//     private-key primitive a real HSM/KMS exposes (raw ECDH
//     agreement, or an RSA-OAEP-256 decrypt), never a raw key.
//   - inmemory_decrypter.go's NewInMemoryECDH/NewInMemoryRSA implement
//     those same capabilities over a static in-memory key — a
//     production key loaded from a secrets manager, or a fixed key a
//     test fixture was generated against.
//   - signer_keymanager.go's NewKeyManagerFromSigners adapts any
//     crypto.Signer — Go's own "delegate the primitive, not the key"
//     abstraction, and what most HSM/KMS Go client wrappers already
//     implement — into a KeyManager, covering both a static in-memory
//     key (*ecdsa.PrivateKey, *rsa.PrivateKey, ed25519.PrivateKey and
//     *mldsa.PrivateKey all satisfy crypto.Signer directly) and an arbitrary KMS/HSM
//     backend, with no FAPIgo-specific glue code in either case. It
//     takes one SignerSpec per purpose and algorithm (purpose,
//     algorithm, signer, kid, and any previous keys still published
//     during a rotation),
//     derives a missing kid from the key's RFC 7638 thumbprint, and
//     returns a RotatingKeyManager.
//
// Only the caller knows how the keys behind NewKeyManagerFromSigners,
// NewDecrypter and NewSingleKeyDecrypter are held, so each takes a
// DeclareCustody option (custody.go): server and client
// production assurance require every signing KeyManager and Decrypter
// to declare durable KeyCustody through KeyCustodyAssurance. Remote
// verification keys come from JWKSIssuerKeySource (a live, fapihttp-
// hardened JWKS fetch, declared hardened only while its fapihttp.Fetcher
// is HardenedForProduction: built over fapihttp.NewHTTPClient's client, with
// no loopback exception on either) or LocalIssuerKeys (an authorization
// server's own KeyManager, for a verifier in the same process);
// production assurance requires such a key source to declare
// KeySourceAssurance. A
// registered client's keys come from StaticClientKeys (keys registered
// per client up front) or ClientJWKSSource (each client's registered
// jwks_uri or inline jwks, fetched through fapihttp and cached per
// client), both of which also serve clients' encryption keys;
// keystest.TestClientKeySourceContract checks a ClientKeySource of the
// application's own keeps each client's keys to that client.
//
// The one exception to "production-suitable" above is keys/ephemeral,
// an in-tree, in-memory KeyManager/Decrypter/ClientKeySource set whose
// KeyManager and Decrypter always generate a fresh key rather than
// taking one, and whose ClientKeySource reads clients' registered JWK
// Sets — for local
// development and testing only, never production — so integrating
// server or client doesn't require writing key management from scratch
// just to get something running; see its own package doc comment.
//
// Key rotation: KeyManager/Decrypter say nothing about how an
// implementation manages its own key lifecycle — that's deliberately
// left to the embedder — but two places needed real support, not just
// permission, for a rotation to be safe. signing.go's
// RotatingKeyManager is KeyManager's optional extension for publishing
// more than one currently-valid key per purpose (the outgoing key
// alongside the incoming one) during a rotation's overlap window, so a
// signature made just before the cutover stays verifiable; server's
// PublicJWKS uses it automatically when a configured KeyManager
// implements it. decryption.go's UnwrapRequest carries the JWE's own
// "kid" through to Decrypter (and, in turn, to ECDHAgreer/KeyDecrypter)
// for exactly the matching reason: a backend holding more than one
// registered decryption key needs the kid to know which one a given
// ciphertext was actually wrapped to, rather than always guessing "the
// current one."
//
// Resolving a remote party's verification keys (e.g. a registered
// client's JWKS, for request-object and client-assertion verification)
// or encryption key (for issuing an encrypted ID token) is a distinct
// concern from KeyManager/Decrypter: prefer administratively
// pre-resolved or registered keys over a live fetch in the
// request-handling path, and where a live fetch is unavoidable it must
// go through the same SSRF, response-size, content-type,
// bounded-redirect and stale-key/duplicate-kid protections as any other
// outbound fetch (see fapihttp).
//
// JWK encoding: every JWK Set this package parses (ClientKeyMaterial's
// JWKS, ClientJWKSSource's inline and fetched sets, JWKSIssuerKeySource,
// keys/ephemeral's ClientKeySource), like every JWK the module reads
// from the wire (a DPoP proof's, an attestation's cnf), holds an EC
// key's "x" and "y" to the full size of a coordinate on its curve, 32
// octets for P-256, as RFC 7518 §6.2.1.2 and §6.2.1.3 require: an entry
// whose coordinate is written without its leading zero octets, or with
// extra ones, is unusable and skipped, like any other malformed entry.
// An RSA key's "n" and "e" may carry leading zero octets, which RFC 7518
// §2 asks a producer to drop but some keep, and are read as the integers
// they encode. Any kid or JWK thumbprint this module derives for a key —
// NewKeyManagerFromSigners' default kid, the thumbprint a kid-less
// client key answers to, a DPoP proof's jkt — is the RFC 7638
// thumbprint of the parsed key, written canonically (EC coordinates at
// full size, RSA values minimally), never of the member strings
// received, so a key written two ways has one thumbprint.
//
// Key operations: in each of those JWK Sets, an entry whose "key_ops"
// (RFC 7517 §4.3) lists operations is used only for one it lists — as
// a signature verification key when it lists "verify", as a key to
// encrypt to when it lists "encrypt", "wrapKey", "deriveKey" or
// "deriveBits" — and is otherwise skipped, as an entry marked "use"
// for the other purpose is. An entry with no "key_ops", or an empty
// one (Web Crypto exports an ECDH public key that way), isn't
// restricted by it.
//
// Repeated members: in each of those JWK Sets, an entry repeating a
// member name at any depth, exactly or as a case variant, identical
// copies included, is skipped, like any other malformed entry, and a
// set repeating one outside its entries ("keys" twice, say) is refused,
// like one that doesn't parse. RFC 7517 §4 and §5 require the names to
// be unique; encoding/json would keep the last copy of a repeated one,
// where another reader of the same set may keep the first.
//
// Publishing this party's own keys as a JWK Set (RFC 7517 §5) is
// publicjwks.go's PublicJWKS: resolve every SigningKeyUse (honoring
// RotatingKeyManager) and EncryptionKeyUse it's given, publishing a key
// several of them share once and refusing a kid that names two different
// keys. It has no profile or role logic of its own — the caller decides
// which purposes belong in the set — which is what lets
// client.PublicJWKS and server.PublicJWKS both be thin callers over it,
// and lets anyone else assemble a real, publishable JWKS from key
// material and a declared algorithm alone, with no role engine
// constructed at all. PublicKeySet/PublicJWK are, deliberately, the one
// pair of types client and server both alias rather than redefine — a
// JWK Set's wire shape doesn't differ by which role publishes it, the
// way most of what this module keeps separate per role actually does.
package keys
