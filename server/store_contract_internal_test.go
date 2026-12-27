package server

import (
	"errors"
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
func contractName(t *testing.T, suite any) string {
	t.Helper()
	name := runtime.FuncForPC(reflect.ValueOf(suite).Pointer()).Name()
	dot := strings.LastIndex(name, "/")
	return name[dot+1:]
}

// notAtomicStore declares every capability but AtomicConsume.
type notAtomicStore struct{}

func (notAtomicStore) Capabilities() storage.Capabilities {
	return storage.Capabilities{Durable: true, CrossInstanceConsistent: true}
}

// TestStoreRefusalsNameTheirContract: production assurance's refusal of a
// store that declares nothing names the contract suite for its interface,
// for every store it checks, so that whoever adds the declaration knows
// what the store has to pass first.
func TestStoreRefusalsNameTheirContract(t *testing.T) {
	transactions := memstore.NewTransactionStore()
	deps := Dependencies{
		Clients: memstore.NewClientRepository(nil), Transactions: transactions, Grants: memstore.NewGrantStore(),
		Replay: memstore.NewReplayStore(), Nonces: memstore.NewNonceStore(), Revocation: memstore.NewRevocationStore(),
		InteractionLookup: memstore.NewInteractionLookup(transactions), PushedRequestLookup: memstore.NewPushedRequestLookup(transactions),
		GrantRegistry: memstore.NewGrantRegistry(), Backchannel: memstore.NewBackchannelAuthenticationStore(), BackchannelInbox: memstore.NewBackchannelInbox(),
		AccessTokens: OpaqueAccessTokens{Store: memstore.NewAccessTokenStore()}, ClientCertificateTrust: NoPKIClientAuthentication{},
	}
	refused := errors.Join(append(append(checkProductionStateStores(deps, false, true), checkProductionClientSources(deps, false, false)...),
		checkProductionTokenStores(deps, AccessTokenAssurance{Store: memstore.NewAccessTokenStore()}, false)...)...)
	lines := strings.Split(refused.Error(), "\n")
	for field, suite := range map[string]any{
		"Dependencies.Clients":                                storagetest.TestClientRepositoryContract,
		"Dependencies.Transactions":                           storagetest.TestTransactionStoreContract,
		"Dependencies.Grants":                                 storagetest.TestGrantStoreContract,
		"Dependencies.Replay":                                 storagetest.TestReplayStoreContract,
		"Dependencies.Nonces":                                 storagetest.TestNonceStoreContract,
		"Dependencies.Revocation":                             storagetest.TestRevocationStoreContract,
		"Dependencies.InteractionLookup":                      storagetest.TestInteractionLookupContract,
		"Dependencies.PushedRequestLookup":                    storagetest.TestPushedRequestLookupContract,
		"Dependencies.GrantRegistry":                          storagetest.TestGrantRegistryContract,
		"Dependencies.Backchannel":                            storagetest.TestBackchannelAuthenticationStoreContract,
		"Dependencies.BackchannelInbox":                       storagetest.TestBackchannelInboxContract,
		"Dependencies.AccessTokens: OpaqueAccessTokens.Store": storagetest.TestAccessTokenStoreContract,
	} {
		want := "server: " + field + " must implement storage.StoreAssurance under AssuranceProduction: once the store passes " + contractName(t, suite) + ", add a Capabilities method"
		if !hasPrefixIn(lines, want) {
			t.Errorf("no refusal starts %q in:\n%v", want, refused)
		}
	}
}

func hasPrefixIn(lines []string, prefix string) bool {
	for _, line := range lines {
		if strings.HasPrefix(line, prefix) {
			return true
		}
	}
	return false
}

// TestAtomicConsumeRefusalNamesTheContract: so does the refusal of a
// store that doesn't declare AtomicConsume, which the suite tests.
func TestAtomicConsumeRefusalNamesTheContract(t *testing.T) {
	err := checkStoreAssurance("Dependencies.Grants", notAtomicStore{}, "TestGrantStoreContract", true, false)
	if err == nil || !strings.Contains(err.Error(), "must declare AtomicConsume") || !strings.HasSuffix(err.Error(), "as "+contractName(t, storagetest.TestGrantStoreContract)+" tests") {
		t.Errorf("checkStoreAssurance = %v, want it to name the contract", err)
	}
}
