package fedregistration

import (
	"reflect"
	"strings"
	"testing"

	"go.idfoundry.dev/fapigo/storage"
)

// TestMetadataParametersExist: each entry of metadataParameters pairs a
// real storage.RegisteredClientConfig field with a parameter
// relyingPartyMetadata reads, so renaming either can't leave a stale
// name behind.
func TestMetadataParametersExist(t *testing.T) {
	read := map[string]bool{}
	for f := range reflect.TypeFor[relyingPartyMetadata]().Fields() {
		read[f.Tag.Get("json")] = true
	}
	for path, parameter := range metadataParameters {
		field, ok := strings.CutPrefix(path, "RegisteredClientConfig.")
		if _, exists := reflect.TypeFor[storage.RegisteredClientConfig]().FieldByName(field); !ok || !exists {
			t.Errorf("%s is not a storage.RegisteredClientConfig field", path)
		}
		if !read[parameter] {
			t.Errorf("%s: relyingPartyMetadata reads no %s", path, parameter)
		}
	}
}
