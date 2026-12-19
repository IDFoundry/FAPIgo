package server

import (
	"crypto/sha256"
	"encoding/base64"

	fapi "go.idfoundry.dev/fapigo"
)

// parReferenceKeyPrefix and interactionHandleKeyPrefix separate the
// digests a pushed authorization request and an interaction are stored
// under from each other and from every other digest this server stores
// (authorizationCodeHash's, refreshTokenHash's, backchannelAuthReqIDHash's),
// and from the digests a server before v0.97.0 stored them under, which
// didn't cover the issuer.
const (
	parReferenceKeyPrefix      = "fapigo pushed authorization request v2\x00"
	interactionHandleKeyPrefix = "fapigo interaction handle v2\x00"
)

// parReferenceKey is what a pushed authorization request is stored and
// begun under (storage.NewPARRecord.Reference,
// storage.BeginAuthorizationTransaction.Reference): a SHA-256 digest of
// the request_uri's reference bound to the issuer of the server that
// issued it and the client_id that pushed it, base64url-encoded, never
// the reference itself. So a store read yields no live request_uri, as
// it yields no live code or refresh token, and a request_uri presented
// with another client_id, or to a server of another issuer sharing the
// store, is unknown to the store: BeginAuthorization claims none of its
// interaction slots (claimInteractionSlot keys them by this digest) and
// mints no interaction for it. The issuer and client_id are
// length-prefixed, so no issuer, client_id and reference triple
// collides with another.
func parReferenceKey(issuer string, clientID fapi.ClientID, reference string) string {
	sum := sha256.Sum256([]byte(parReferenceKeyPrefix + lengthPrefixed(issuer) + lengthPrefixed(string(clientID)) + reference))
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

// interactionHandleKey is what an interaction is stored, looked up and
// completed under (storage.BeginAuthorizationTransaction.Handle,
// storage.LookupAuthorizationTransaction.Handle,
// storage.CompleteAuthorizationTransaction.Handle): a SHA-256 digest of
// the InteractionHandle bound to the issuer of the server that began
// it, base64url-encoded, never the handle itself. A handle presented to
// a server of another issuer sharing the store is unknown there, so its
// CompleteAuthorization neither spends the interaction nor consumes its
// request_uri. The issuer is length-prefixed, as parReferenceKey's is.
func interactionHandleKey(issuer, handle string) string {
	sum := sha256.Sum256([]byte(interactionHandleKeyPrefix + lengthPrefixed(issuer) + handle))
	return base64.RawURLEncoding.EncodeToString(sum[:])
}
