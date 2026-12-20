package agility

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"net/http"
	"time"

	fapi "go.idfoundry.dev/fapigo"
	"go.idfoundry.dev/fapigo/client"
	"go.idfoundry.dev/fapigo/keys"
	"go.idfoundry.dev/fapigo/storage"
	"go.idfoundry.dev/fapigo/storage/memstore"
)

// rp is one relying party: its client ID and its keys, an ES256, a P-384,
// an ML-DSA-65 and an ML-DSA-87 key for client assertions and request
// objects, and an ES256 key for DPoP proofs.
// What it's configured with changes from step to step (setup).
type rp struct {
	name string
	id   fapi.ClientID
	keys keys.KeyManager

	verificationKeys []keys.VerificationKey
}

// setup is one relying party's configuration at a step: the
// authorization server's record of it, and its own client.Config.
type setup struct {
	// RecordIDToken is the record's IDTokenSigningAlgorithm, zero when
	// it names none, and RecordAssertions its ClientAssertionAlgorithms.
	RecordIDToken    fapi.SignatureAlgorithm
	RecordAssertions []fapi.SignatureAlgorithm

	// RecordRequestObject is the record's RequestObjectAlgorithm, zero
	// when it names none. A record naming one also requires its pushed
	// requests to be signed request objects.
	RecordRequestObject fapi.SignatureAlgorithm

	// Expects is the relying party's Algorithms.IDToken, Accepts its
	// IDTokenAlgorithms, and SignsWith its ClientAuthentication.
	Expects   fapi.SignatureAlgorithm
	Accepts   []fapi.SignatureAlgorithm
	SignsWith fapi.SignatureAlgorithm

	// SignsRequestsWith is the relying party's Algorithms.RequestObject:
	// it pushes its authorization requests as request objects signed
	// with it, or as plain form parameters when it is zero.
	SignsRequestsWith fapi.SignatureAlgorithm
}

// onES256 is a setup on fapi.ES256 alone: the record names it for ID
// tokens and client assertions, and the relying party expects it and
// signs with it.
func onES256() setup {
	return setup{RecordIDToken: fapi.ES256, RecordAssertions: []fapi.SignatureAlgorithm{fapi.ES256}, Expects: fapi.ES256, SignsWith: fapi.ES256}
}

// onES384 is a setup on fapi.ES384 alone, for ID tokens, client
// assertions and request objects.
func onES384() setup {
	return setup{
		RecordIDToken: fapi.ES384, RecordAssertions: []fapi.SignatureAlgorithm{fapi.ES384}, RecordRequestObject: fapi.ES384,
		Expects: fapi.ES384, Accepts: []fapi.SignatureAlgorithm{fapi.ES384}, SignsWith: fapi.ES384, SignsRequestsWith: fapi.ES384,
	}
}

func newRP(name string) (*rp, error) {
	es256, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	es384, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		return nil, err
	}
	mldsa65, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		return nil, err
	}
	mldsa87, err := mldsa.GenerateKey(mldsa.MLDSA87())
	if err != nil {
		return nil, err
	}
	dpop, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	p := &rp{name: name, id: fapi.ClientID(name)}
	specs := []keys.SignerSpec{
		{Purpose: keys.DPoPProofSigning, Algorithm: fapi.ES256, Signer: keys.HoldSigner(dpop), KeyID: name + "-dpop"},
	}
	// Each key signs both client assertions and request objects, under
	// one key ID, and the server verifies both with its public key.
	for _, k := range []struct {
		alg    fapi.SignatureAlgorithm
		kid    string
		signer crypto.Signer
	}{
		{fapi.ES256, name + "-es256", es256},
		{fapi.ES384, name + "-es384", es384},
		{fapi.MLDSA65, name + "-mldsa65", mldsa65},
		{fapi.MLDSA87, name + "-mldsa87", mldsa87},
	} {
		specs = append(specs,
			keys.SignerSpec{Purpose: keys.ClientAuthentication, Algorithm: k.alg, Signer: keys.HoldSigner(k.signer), KeyID: k.kid},
			keys.SignerSpec{Purpose: keys.RequestObjectSigning, Algorithm: k.alg, Signer: keys.HoldSigner(k.signer), KeyID: k.kid},
		)
		p.verificationKeys = append(p.verificationKeys, keys.VerificationKey{KeyID: k.kid, Algorithm: k.alg, PublicKey: k.signer.Public()})
	}
	if p.keys, err = keys.NewKeyManagerFromSigners(specs); err != nil {
		return nil, err
	}
	return p, nil
}

// redirectURI is where the authorization server sends the relying party
// back to. Nothing listens there: the walk-through reads the redirect
// rather than following it.
func (p *rp) redirectURI() string { return "https://" + p.name + ".example/callback" }

// record is the authorization server's client record for p under s.
func (p *rp) record(s setup) (storage.RegisteredClient, error) {
	return storage.NewRegisteredClient(storage.RegisteredClientConfig{
		ID:                         p.id,
		RedirectURIs:               []fapi.RegisteredRedirectURI{fapi.RegisteredRedirectURI(p.redirectURI())},
		ClientAuthMethod:           storage.ClientAuthMethodPrivateKeyJWT,
		ClientAssertionAlgorithms:  s.RecordAssertions,
		IDTokenSigningAlgorithm:    s.RecordIDToken,
		RequestObjectAlgorithm:     s.RecordRequestObject,
		RequireSignedRequestObject: s.RecordRequestObject != 0,
		SenderConstrain:            storage.SenderConstrainDPoP,
		AllowedScopes:              []string{"openid"},
	})
}

// client is p's client.Client under s. Configuring an algorithm outside
// FAPI 2.0's list (ES384, ML-DSA-65, ML-DSA-87) anywhere sets its
// ExtensionAlgorithms, as the server's does.
func (p *rp) client(as *authServer, s setup) (*client.Client, error) {
	issuerKeys, err := keys.NewLocalIssuerKeys(as.issuer, as.keys)
	if err != nil {
		return nil, err
	}
	extensions := anyExtension(append([]fapi.SignatureAlgorithm{s.Expects, s.SignsWith, s.SignsRequestsWith}, s.Accepts...))
	encoding, requestObjectLifetime := client.PushedRequestEncodingProfileDefault, time.Duration(0)
	if s.SignsRequestsWith != 0 {
		encoding, requestObjectLifetime = client.PushedRequestEncodingRequestObject, time.Minute
	}
	return client.New(client.Config{
		Issuer:      as.issuer,
		ClientID:    p.id,
		RedirectURI: p.redirectURI(),
		Endpoints: client.Endpoints{
			Authorization: as.endpoint("/authorize"), PushedAuthorizationRequest: as.endpoint("/par"),
			Token: as.endpoint("/token"),
		},
		Profile: client.ProfileFAPISecurity,
		// Development only: a deployment sets AssuranceProduction
		// (docs/PRODUCTION_CHECKLIST.md).
		Assurance:                      client.AssuranceDevelopment,
		AuthorizationResponseIssPolicy: client.RequireAuthorizationResponseIss,
		PushedRequestEncoding:          encoding,
		Algorithms: client.Algorithms{
			ClientAuthentication: s.SignsWith,
			RequestObject:        s.SignsRequestsWith,
			DPoP:                 fapi.ES256,
			IDToken:              s.Expects,
			IDTokenAlgorithms:    s.Accepts,
		},
		ExtensionAlgorithms: extensions,
		Limits: client.Limits{
			ClientAssertionLifetime: time.Minute,
			RequestObjectLifetime:   requestObjectLifetime,
			SessionLifetime:         5 * time.Minute,
			MaxIDTokenLifetime:      5 * time.Minute,
			MaxClockSkew:            5 * time.Second,
			HTTPTimeout:             5 * time.Second,
			MaxHTTPResponseBytes:    1 << 16,
			MaxJOSECompactBytes:     16 * 1024,
		},
	}, client.Dependencies{
		Sessions:   memstore.NewSessionStore(),
		Keys:       p.keys,
		IssuerKeys: issuerKeys,
		HTTP:       &http.Client{Timeout: 5 * time.Second},
		Clock:      client.SystemClock{},
		Random:     rand.Reader,
	})
}

// signIn runs one authorization code flow for p under s: the pushed
// authorization request, the authorization server's approval, and the
// code exchange, which the relying party completes by checking the ID
// token. The outcome is what the server signed and what p authenticated
// with, or the refusal; err is a relying party that couldn't be set up
// at all.
func (p *rp) signIn(ctx context.Context, as *authServer, s setup) (Outcome, error) {
	out := Outcome{RP: p.name, Setup: s}
	c, err := p.client(as, s)
	if err != nil {
		return out, fmt.Errorf("relying party %s: %w", p.name, err)
	}
	out.Err = p.flow(ctx, as, c, &out)
	return out, nil
}

// flow signs in through c, recording what the server signed and what p
// authenticated with in out.
func (p *rp) flow(ctx context.Context, as *authServer, c *client.Client, out *Outcome) error {
	session, err := c.BeginAuthorization(ctx, client.BeginAuthorizationRequest{Scope: []string{"openid"}})
	if err != nil {
		return err
	}
	callback, err := approve(ctx, session)
	if err != nil {
		return err
	}
	result, err := c.CompleteAuthorization(ctx, client.AuthorizationCallback{RawQuery: callback, Session: session.Handle()})
	if err != nil {
		return err
	}
	if _, ok := result.(client.CompletionSuccess); !ok {
		return fmt.Errorf("authorization didn't succeed: %T", result)
	}
	event, ok := as.audit.lastExchange(p.id)
	if !ok {
		return errors.New("the server recorded no code exchange")
	}
	out.IDToken, out.IDTokenKeyID, out.Assertion = event.Algorithm, event.KeyID, event.ClientAlgorithm
	// No audit event names a request object's algorithm. A record naming
	// one requires every pushed request to be a request object signed
	// with it, and one naming none refuses request objects, so a sign-in
	// that got this far pushed what the setup signs with.
	out.RequestObject = out.Setup.SignsRequestsWith
	return nil
}

// approve visits session's authorization URL, which the authorization
// server approves at once, and returns the query of the redirect back.
func approve(ctx context.Context, session client.AuthorizationSession) (string, error) {
	u := session.URL().URL()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return "", err
	}
	noFollow := &http.Client{
		Timeout:       5 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	res, err := noFollow.Do(req)
	if err != nil {
		return "", err
	}
	defer func() { _ = res.Body.Close() }()
	if res.StatusCode != http.StatusFound {
		body, _ := io.ReadAll(io.LimitReader(res.Body, 1024))
		return "", fmt.Errorf("the authorization endpoint answered %d: %s", res.StatusCode, body)
	}
	location, err := res.Location()
	if err != nil {
		return "", err
	}
	return location.RawQuery, nil
}
