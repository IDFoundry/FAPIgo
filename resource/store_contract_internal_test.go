package resource

import (
	"reflect"
	"runtime"
	"strings"
	"testing"

	"go.idfoundry.dev/fapigo/storage"
	"go.idfoundry.dev/fapigo/storage/memstore"
	"go.idfoundry.dev/fapigo/storage/storagetest"
)

// contractName is the name of a contract suite of package storage, as a
// refusal gives it: taken from the function, so that a refusal can't name
// one that doesn't exist.
func contractName(suite any) string {
	name := runtime.FuncForPC(reflect.ValueOf(suite).Pointer()).Name()
	return name[strings.LastIndex(name, "/")+1:]
}

// notAtomicStore declares every capability but AtomicConsume.
type notAtomicStore struct{}

func (notAtomicStore) Capabilities() storage.Capabilities {
	return storage.Capabilities{Durable: true, CrossInstanceConsistent: true}
}

// TestStoreRefusalsNameTheirContract: production assurance's refusal of a
// store that declares nothing, or not AtomicConsume, names the contract
// suite for its interface.
func TestStoreRefusalsNameTheirContract(t *testing.T) {
	replay := checkStoreAssurance("Dependencies.Replay", notAtomicStore{}, "TestReplayStoreContract", true, false)
	if replay == nil || !strings.HasSuffix(replay.Error(), "as "+contractName(storagetest.TestReplayStoreContract)+" tests") {
		t.Errorf("refusal of a replay store without AtomicConsume = %v, want it to name the contract", replay)
	}
	err := validateAssurance(Config{Assurance: AssuranceProduction, Deployment: DeploymentSingleInstance}, Dependencies{
		Replay: memstore.NewReplayStore(), Nonces: memstore.NewNonceStore(), Revocation: memstore.NewRevocationStore(),
		AccessTokens: OpaqueAccessTokens{Store: memstore.NewAccessTokenStore()},
	})
	if err == nil {
		t.Fatal("memstore's stores passed production assurance")
	}
	for field, suite := range map[string]any{
		"Dependencies.Replay":                                 storagetest.TestReplayStoreContract,
		"Dependencies.Nonces":                                 storagetest.TestNonceStoreContract,
		"Dependencies.Revocation":                             storagetest.TestRevocationStoreContract,
		"Dependencies.AccessTokens: OpaqueAccessTokens.Store": storagetest.TestAccessTokenStoreContract,
	} {
		want := field + " must implement storage.StoreAssurance under AssuranceProduction: once the store passes " + contractName(suite) + ", add a Capabilities method"
		if !strings.Contains(err.Error(), want) {
			t.Errorf("no refusal reads %q in:\n%v", want, err)
		}
	}
}
