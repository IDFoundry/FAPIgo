package server_test

import (
	"strings"
	"testing"

	"go.idfoundry.dev/fapigo/keys"
	"go.idfoundry.dev/fapigo/server"
	"go.idfoundry.dev/fapigo/storage"
)

// registryWithKeys is one value that is both the client registry and
// its clients' key source, as a table of clients that also holds their
// keys is. It declares what it provides as a store and as a key source,
// each through that declaration's own method.
type registryWithKeys struct {
	storage.ClientRepository
	keys.ClientKeySource
	store     storage.Capabilities
	keySource keys.KeySourceCapabilities
}

func (r registryWithKeys) Capabilities() storage.Capabilities { return r.store }

func (r registryWithKeys) KeySourceCapabilities() keys.KeySourceCapabilities { return r.keySource }

var _ interface {
	storage.StoreAssurance
	keys.KeySourceAssurance
} = registryWithKeys{}

// TestOneValueIsTheClientRegistryAndItsKeySource: production assurance
// takes one value as Dependencies.Clients and Dependencies.ClientKeys,
// and reads each declaration from its own method: with either withdrawn,
// New names the dependency that no longer declares enough.
func TestOneValueIsTheClientRegistryAndItsKeySource(t *testing.T) {
	cfg, deps := productionConfigAndDeps(t)
	declared, ok := deps.Clients.(storage.StoreAssurance)
	if !ok {
		t.Fatalf("the baseline's client registry, a %T, declares no storage.StoreAssurance", deps.Clients)
	}
	both := registryWithKeys{
		ClientRepository: deps.Clients, ClientKeySource: deps.ClientKeys,
		store: declared.Capabilities(), keySource: keys.KeySourceCapabilities{LiveFetchHardened: true},
	}
	deps.Clients, deps.ClientKeys = both, both
	if _, err := server.New(cfg, deps); err != nil {
		t.Fatalf("New(one value as registry and key source) = %v, want it accepted", err)
	}

	noKeySource := both
	noKeySource.keySource = keys.KeySourceCapabilities{}
	deps.Clients, deps.ClientKeys = noKeySource, noKeySource
	if _, err := server.New(cfg, deps); err == nil || !strings.Contains(err.Error(), "Dependencies.ClientKeys") || strings.Contains(err.Error(), "Dependencies.Clients ") {
		t.Fatalf("New(no key source declaration) = %v, want Dependencies.ClientKeys alone refused", err)
	}

	noStore := both
	noStore.store = storage.Capabilities{}
	deps.Clients, deps.ClientKeys = noStore, noStore
	if _, err := server.New(cfg, deps); err == nil || !strings.Contains(err.Error(), "Dependencies.Clients") || strings.Contains(err.Error(), "Dependencies.ClientKeys") {
		t.Fatalf("New(no store declaration) = %v, want Dependencies.Clients alone refused", err)
	}
}

// oldNameClientKeySource declares itself as a key source did before
// v0.103.0, through a method called Capabilities.
type oldNameClientKeySource struct{ keys.ClientKeySource }

func (oldNameClientKeySource) Capabilities() keys.KeySourceCapabilities {
	return keys.KeySourceCapabilities{LiveFetchHardened: true}
}

// TestNewSaysWhatToRenameOnAnOldKeySource: a key source that still has
// the declaration's earlier method builds, and no longer declares
// anything. Production assurance refuses it and says which method to
// rename, where one with no declaration is told to add it.
func TestNewSaysWhatToRenameOnAnOldKeySource(t *testing.T) {
	cfg, deps := productionConfigAndDeps(t)
	plain := deps.ClientKeys
	deps.ClientKeys = oldNameClientKeySource{plain}
	_, err := server.New(cfg, deps)
	if want := "Dependencies.ClientKeys has a Capabilities method returning keys.KeySourceCapabilities, which no longer declares it: keys.KeySourceAssurance's method has been KeySourceCapabilities since v0.103.0, so rename it"; err == nil || !strings.Contains(err.Error(), want) {
		t.Fatalf("New(key source with the earlier method) = %v\nwant it to say %q", err, want)
	}
	deps.ClientKeys = bareClientKeySource{plain}
	_, err = server.New(cfg, deps)
	if want := "Dependencies.ClientKeys must implement keys.KeySourceAssurance under AssuranceProduction: add a KeySourceCapabilities method"; err == nil || !strings.Contains(err.Error(), want) {
		t.Fatalf("New(key source with no declaration) = %v\nwant it to say %q", err, want)
	}
}
