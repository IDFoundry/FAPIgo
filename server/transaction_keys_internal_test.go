package server

import (
	"crypto/sha256"
	"encoding/base64"
	"testing"
)

// TestTransactionKeys covers the digests a pushed authorization request
// and an interaction are stored under: the base64url SHA-256 of the
// prefix, the length-prefixed issuer (and, for a pushed request, the
// length-prefixed client_id) and the value, so two servers of different
// issuers sharing one store never share a key for the same request_uri
// or handle.
func TestTransactionKeys(t *testing.T) {
	const issuer, other = "https://as.example", "https://other.example"
	const clientID, reference, handle = "client-1", "reference", "handle"
	digest := func(s string) string {
		sum := sha256.Sum256([]byte(s))
		return base64.RawURLEncoding.EncodeToString(sum[:])
	}

	if got := parReferenceKey(issuer, clientID, reference); got != digest(parReferenceKeyPrefix+"18:https://as.example"+"8:client-1"+reference) {
		t.Error("parReferenceKey isn't the SHA-256 of the prefix, the length-prefixed issuer and client_id, and the reference")
	}
	if parReferenceKey(other, clientID, reference) == parReferenceKey(issuer, clientID, reference) {
		t.Error("two issuers' request_uris of one reference and client_id share a key")
	}

	if got := interactionHandleKey(issuer, handle); got != digest(interactionHandleKeyPrefix+"18:https://as.example"+handle) {
		t.Error("interactionHandleKey isn't the SHA-256 of the prefix, the length-prefixed issuer, and the handle")
	}
	if interactionHandleKey(other, handle) == interactionHandleKey(issuer, handle) {
		t.Error("two issuers' interaction handles of one value share a key")
	}
}
