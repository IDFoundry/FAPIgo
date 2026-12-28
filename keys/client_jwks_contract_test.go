package keys_test

import (
	"context"
	"errors"
	"testing"

	fapi "go.idfoundry.dev/fapigo"
	"go.idfoundry.dev/fapigo/keys"
	"go.idfoundry.dev/fapigo/keys/keystest"
)

func TestClientJWKSSourceContractWithJWKSURI(t *testing.T) {
	keystest.TestClientKeySourceContract(t, func(t *testing.T, clients map[fapi.ClientID][]byte) keys.ClientKeySource {
		return keys.NewURISourceForContract(t, clients)
	})
}

func TestClientJWKSSourceContractWithInlineJWKS(t *testing.T) {
	keystest.TestClientKeySourceContract(t, func(t *testing.T, clients map[fapi.ClientID][]byte) keys.ClientKeySource {
		src, err := keys.NewClientJWKSSource(nil, func(_ context.Context, id fapi.ClientID) (fapi.URL, []byte, error) {
			doc, ok := clients[id]
			if !ok {
				return fapi.URL{}, nil, errors.New("unknown client")
			}
			return fapi.URL{}, doc, nil
		})
		if err != nil {
			t.Fatalf("NewClientJWKSSource: %v", err)
		}
		return src
	})
}
