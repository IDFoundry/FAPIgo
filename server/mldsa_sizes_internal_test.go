package server

import (
	"crypto/mldsa"
	"encoding/json"
	"net/url"
	"strings"
	"testing"
	"time"

	fapi "go.idfoundry.dev/fapigo"
	"go.idfoundry.dev/fapigo/client"
	"go.idfoundry.dev/fapigo/internal/clientassertion"
	"go.idfoundry.dev/fapigo/internal/jose"
	"go.idfoundry.dev/fapigo/internal/requestobject"
	"go.idfoundry.dev/fapigo/internal/token"
)

// TestMLDSASizesFitTheLimits measures what ML-DSA-65 and ML-DSA-87 add
// to a pushed authorization request against the limits the server
// already applies: a client assertion and a request object, each with
// its 3,309- or 4,627-byte signature, must fit jose.DefaultMaxCompactBytes (16 KiB,
// the most a JWS this server parses may take), and a PAR body carrying
// both must fit maxFormRequestBytes (1 MiB). The request object carries
// a Rich Authorization Request of about 1 KB. An ML-DSA ID token,
// with the claims of a typical sign-in, must fit what a relying party
// built with this module's recommended limits parses
// (client.Limits.MaxJOSECompactBytes, 16 KiB). An AKP JWK is measured
// too, for a JWK Set.
func TestMLDSASizesFitTheLimits(t *testing.T) {
	for _, ml := range []fapi.SignatureAlgorithm{fapi.MLDSA65, fapi.MLDSA87} {
		t.Run(ml.String(), func(t *testing.T) {
			key, jwk, kid := newMLDSAKey(t, ml)
			const clientID = "https://rp.example.com/clients/payments-web"
			now := time.Now()

			assertion, err := clientassertion.CreateAssertion(clientassertion.AssertionRequest{
				Signer: key, Algorithm: ml, KeyID: kid,
				ClientID: clientID, Audience: "https://as.example.com", Now: now, Lifetime: time.Minute,
			})
			if err != nil {
				t.Fatalf("CreateAssertion: %v", err)
			}

			request := mldsaRequestObject(t, key, ml, kid, clientID, now)
			body := url.Values{
				"client_id":             {clientID},
				"client_assertion_type": {"urn:ietf:params:oauth:client-assertion-type:jwt-bearer"},
				"client_assertion":      {assertion},
				"request":               {request},
			}.Encode()

			published, err := json.Marshal(jwk.WithKeyID(kid))
			if err != nil {
				t.Fatalf("marshal JWK: %v", err)
			}
			idToken := mldsaIDToken(t, key, ml, kid, clientID, now)

			for _, m := range []struct {
				what        string
				size, limit int
			}{
				{"client assertion", len(assertion), jose.DefaultMaxCompactBytes},
				{"request object", len(request), jose.DefaultMaxCompactBytes},
				{"PAR body", len(body), maxFormRequestBytes},
				{"ID token", len(idToken), client.RecommendedLimits().MaxJOSECompactBytes},
			} {
				t.Logf("%s: %d bytes of %d", m.what, m.size, m.limit)
				if m.size > m.limit {
					t.Errorf("an %v %s is %d bytes, over the %d-byte limit", ml, m.what, m.size, m.limit)
				}
			}
			t.Logf("AKP JWK: %d bytes", len(published))
		})
	}
}

// newMLDSAKey is a fresh ml key, its JWK, and that JWK's RFC 7638
// thumbprint, for a kid.
func newMLDSAKey(t *testing.T, ml fapi.SignatureAlgorithm) (*mldsa.PrivateKey, jose.JWK, string) {
	t.Helper()
	params := mldsa.MLDSA65()
	if ml == fapi.MLDSA87 {
		params = mldsa.MLDSA87()
	}
	key, err := mldsa.GenerateKey(params)
	if err != nil {
		t.Fatalf("generate %v key: %v", ml, err)
	}
	jwk, err := jose.NewJWK(key.Public(), ml)
	if err != nil {
		t.Fatalf("NewJWK: %v", err)
	}
	thumbprint, err := jwk.Thumbprint()
	if err != nil {
		t.Fatalf("Thumbprint: %v", err)
	}
	return key, jwk, thumbprint.String()
}

// mldsaRequestObject is a request object signed with key, carrying a
// Rich Authorization Request of about 1 KB.
func mldsaRequestObject(t *testing.T, key *mldsa.PrivateKey, ml fapi.SignatureAlgorithm, kid, clientID string, now time.Time) string {
	t.Helper()
	details := `[{"type":"payment_initiation","locations":["https://api.example.com/payments"],` +
		`"instructedAmount":{"currency":"EUR","amount":"123.50"},"creditorName":"Merchant A",` +
		`"creditorAccount":{"iban":"DE02100100109307118603"},"remittanceInformationUnstructured":"` +
		strings.Repeat("Ref Order 1234567890 ", 30) + `"}]`
	params := map[string]json.RawMessage{}
	for name, value := range map[string]string{
		"response_type": "code", "client_id": clientID, "redirect_uri": "https://rp.example.com/callback",
		"scope": "openid payments", "state": strings.Repeat("s", 43), "nonce": strings.Repeat("n", 43),
		"code_challenge": strings.Repeat("c", 43), "code_challenge_method": "S256",
	} {
		params[name] = json.RawMessage(`"` + value + `"`)
	}
	params["authorization_details"] = json.RawMessage(details)
	request, err := requestobject.Create(requestobject.CreateParams{
		Signer: key, Algorithm: ml, KeyID: kid, ClientID: clientID,
		Audience: "https://as.example.com", Now: now, Lifetime: time.Minute, Parameters: params,
	})
	if err != nil {
		t.Fatalf("requestobject.Create: %v", err)
	}
	return request
}

// mldsaIDToken is an ID token signed with key, with the claims of a
// typical sign-in.
func mldsaIDToken(t *testing.T, key *mldsa.PrivateKey, ml fapi.SignatureAlgorithm, kid, clientID string, now time.Time) string {
	t.Helper()
	idToken, err := token.IssueIDToken(token.IDTokenParams{
		Signer: key, Algorithm: ml, KeyID: kid,
		Issuer: "https://as.example.com", Subject: strings.Repeat("s", 36), Audience: clientID,
		Nonce: strings.Repeat("n", 43), AuthTime: now, ACR: "urn:mace:incommon:iap:silver", AMR: []string{"pwd", "otp"},
		AccessToken: "access-token", Now: now, Lifetime: 5 * time.Minute,
		Parameters: map[string]json.RawMessage{
			"name": json.RawMessage(`"Alex Example"`), "email": json.RawMessage(`"alex@example.com"`),
			"email_verified": json.RawMessage(`true`),
		},
	})
	if err != nil {
		t.Fatalf("IssueIDToken: %v", err)
	}
	return idToken
}
