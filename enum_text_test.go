package fapi_test

import (
	"testing"

	fapi "go.idfoundry.dev/fapigo"
	"go.idfoundry.dev/fapigo/internal/enumtext/enumtexttest"
)

// TestEnumsAreWrittenByName: every enum of this package is written by
// name, as JSON, as a map key and as text, and is read back from its
// name and from the number a release before v0.103.0 wrote. The numbers
// are listed here so that reordering the constants fails.
func TestEnumsAreWrittenByName(t *testing.T) {
	t.Run("SignatureAlgorithm", func(t *testing.T) {
		enumtexttest.Check(t, []enumtexttest.Case[fapi.SignatureAlgorithm]{
			{Value: fapi.ES256, Number: 1, Name: "ES256"}, {Value: fapi.PS256, Number: 2, Name: "PS256"},
			{Value: fapi.EdDSA, Number: 3, Name: "EdDSA"}, {Value: fapi.Ed25519, Number: 4, Name: "Ed25519"},
			{Value: fapi.ES384, Number: 5, Name: "ES384"}, {Value: fapi.ES512, Number: 6, Name: "ES512"},
			{Value: fapi.MLDSA65, Number: 7, Name: "ML-DSA-65"}, {Value: fapi.MLDSA87, Number: 8, Name: "ML-DSA-87"},
		})
	})
	t.Run("KeyManagementAlgorithm", func(t *testing.T) {
		enumtexttest.Check(t, []enumtexttest.Case[fapi.KeyManagementAlgorithm]{
			{Value: fapi.RSAOAEP256, Number: 1, Name: "RSA-OAEP-256"}, {Value: fapi.ECDHESA256KW, Number: 2, Name: "ECDH-ES+A256KW"},
		})
	})
	t.Run("ContentEncryptionAlgorithm", func(t *testing.T) {
		enumtexttest.Check(t, []enumtexttest.Case[fapi.ContentEncryptionAlgorithm]{
			{Value: fapi.A256GCM, Number: 1, Name: "A256GCM"}, {Value: fapi.A256CBCHS512, Number: 2, Name: "A256CBC-HS512"},
		})
	})
	t.Run("SubjectType", func(t *testing.T) {
		enumtexttest.Check(t, []enumtexttest.Case[fapi.SubjectType]{
			{Value: fapi.SubjectTypePublic, Number: 1, Name: "public"}, {Value: fapi.SubjectTypePairwise, Number: 2, Name: "pairwise"},
		})
	})
}
