package resource_test

import (
	"encoding/json"
	"strings"
	"testing"

	"go.idfoundry.dev/fapigo/internal/enumtext/enumtexttest"
	"go.idfoundry.dev/fapigo/resource"
)

// TestSubjectKindIsWrittenByName: a SubjectKind is written by name, as
// JSON, as a map key and as text, and is read back from its name and
// from the number a release before v0.103.0 wrote.
func TestSubjectKindIsWrittenByName(t *testing.T) {
	enumtexttest.Check(t, []enumtexttest.Case[resource.SubjectKind]{
		{Value: resource.SubjectEndUser, Number: 1, Name: "end_user"}, {Value: resource.SubjectClient, Number: 2, Name: "client"},
	})
}

// TestAuthorizationContextNamesItsSubjectKind: what a handler logs of a
// verified request says whose token it was in words.
func TestAuthorizationContextNamesItsSubjectKind(t *testing.T) {
	encoded, err := json.Marshal(resource.AuthorizationContext{SubjectKind: resource.SubjectClient})
	if err != nil || !strings.Contains(string(encoded), `"SubjectKind":"client"`) {
		t.Fatalf("an AuthorizationContext encodes as %s, %v, want its SubjectKind by name", encoded, err)
	}
}
