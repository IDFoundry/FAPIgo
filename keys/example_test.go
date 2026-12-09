package keys_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"fmt"

	fapi "go.idfoundry.dev/fapigo"
	"go.idfoundry.dev/fapigo/keys"
)

// Rotating a signing key without changing its algorithm: the new key
// signs, and the outgoing key's public half, in Previous, stays
// published so what it signed still verifies until it expires.
func ExampleNewKeyManagerFromSigners_rotation() {
	outgoing, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	incoming, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)

	manager, err := keys.NewKeyManagerFromSigners([]keys.SignerSpec{{
		Purpose: keys.IDTokenSigning, Algorithm: fapi.ES256,
		Signer: keys.HoldSigner(incoming), KeyID: "as-2026-12",
		Previous: []keys.PublicKeyInfo{{KeyID: "as-2026-06", PublicKey: outgoing.Public()}},
	}})
	if err != nil {
		fmt.Println(err)
		return
	}
	ctx := context.Background()

	signing, _ := manager.PublicKey(ctx, keys.IDTokenSigning, fapi.ES256)
	fmt.Println("signs with:", signing.KeyID)

	published, _ := manager.(keys.RotatingKeyManager).PublicKeys(ctx, keys.IDTokenSigning, fapi.ES256)
	for _, k := range published.Keys {
		fmt.Println("publishes:", k.KeyID)
	}
	// Output:
	// signs with: as-2026-12
	// publishes: as-2026-12
	// publishes: as-2026-06
}
