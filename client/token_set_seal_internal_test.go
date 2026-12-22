package client

import (
	"errors"
	"testing"

	fapi "go.idfoundry.dev/fapigo"
)

// TestTokenSetSealerOpenRefusesNonJSON covers a set that authenticates
// but isn't a sealed TokenSet's JSON — only something holding the key
// could make one: Open still refuses it as unreadable.
func TestTokenSetSealerOpenRefusesNonJSON(t *testing.T) {
	sealer, err := NewTokenSetSealer(&Client{}, [][]byte{[]byte("token-set-internal-test-seal-ke\x01")})
	if err != nil {
		t.Fatal(err)
	}
	sealed := sealer.keys.seal(tokenSetSealVersion, []byte("not json"), sealer.additionalData("user-1"))

	if _, _, err := sealer.Open(sealed, "user-1"); !errors.Is(err, ErrUnreadableTokenSet) {
		t.Errorf("Open(non-JSON plaintext) = %v, want ErrUnreadableTokenSet", err)
	}
}

// TestPublicTokenSetSealerIsKeptApartFromAnyClients: a PublicClient's
// sealed set and a Client's of the same issuer never open as each
// other, even for a Client with no client ID, which New refuses: what
// keeps them apart is the public sealer's own domain, not that a
// Client's ID can't be empty.
func TestPublicTokenSetSealerIsKeptApartFromAnyClients(t *testing.T) {
	issuer, err := fapi.ParseIssuerURL("https://as.example.com")
	if err != nil {
		t.Fatal(err)
	}
	keys := [][]byte{[]byte("token-set-internal-test-seal-ke\x01")}
	confidential, err := NewTokenSetSealer(&Client{cfg: Config{Issuer: issuer}}, keys)
	if err != nil {
		t.Fatal(err)
	}
	public, err := NewPublicTokenSetSealer(&PublicClient{core: &Client{cfg: Config{Issuer: issuer}}}, keys)
	if err != nil {
		t.Fatal(err)
	}
	tokens := TokenSet{AccessToken: fapi.NewSecret("at-1"), TokenType: "DPoP", Issuer: issuer.String()}
	for name, pair := range map[string][2]*TokenSetSealer{
		"a public client's, by a Client's sealer": {public, confidential},
		"a Client's, by a public client's sealer": {confidential, public},
	} {
		sealed, err := pair[0].Seal(tokens, "holder-1")
		if err != nil {
			t.Fatalf("%s: Seal: %v", name, err)
		}
		if _, _, err := pair[1].Open(sealed, "holder-1"); !errors.Is(err, ErrUnreadableTokenSet) {
			t.Errorf("%s: Open = %v, want ErrUnreadableTokenSet", name, err)
		}
	}
}
