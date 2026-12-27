package main

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"log/slog"
	"net/http"

	fapi "go.idfoundry.dev/fapigo"
	"go.idfoundry.dev/fapigo/keys"
	"go.idfoundry.dev/fapigo/pairwise"
	"go.idfoundry.dev/fapigo/resource"
	"go.idfoundry.dev/fapigo/server"
	"go.idfoundry.dev/fapigo/server/interactioncookie"
	"go.idfoundry.dev/fapigo/serverresource"
	"go.idfoundry.dev/fapigo/sqlstore"
	"go.idfoundry.dev/fapigo/storage"
)

// settings is the -config file: who the server is, and its clients.
type settings struct {
	Issuer  string           `json:"issuer"`
	Clients []clientSettings `json:"clients"`
}

// clientSettings registers one private_key_jwt client with DPoP-bound
// tokens.
type clientSettings struct {
	ID                       string          `json:"id"`
	RedirectURIs             []string        `json:"redirect_uris"`
	AllowedScopes            []string        `json:"allowed_scopes"`
	ClientAssertionAlgorithm string          `json:"client_assertion_algorithm"`
	RequestObjectAlgorithm   string          `json:"request_object_algorithm"`
	JWKS                     json.RawMessage `json:"jwks"`
}

// secrets is the -secrets file, the same for every instance.
type secrets struct {
	// SigningKeyPEM is the PKCS #8 P-256 key ID tokens are signed with.
	SigningKeyPEM string `json:"signing_key_pem"`
	// SealingKey seals sqlstore's records: 32 bytes.
	SealingKey []byte `json:"sealing_key"`
	// CookieKey seals the interaction cookie: 32 bytes.
	CookieKey []byte `json:"cookie_key"`
}

// instanceConfig is what newInstance builds one instance from.
type instanceConfig struct {
	settings   settings
	secrets    secrets
	stores     *stores
	log        *slog.Logger
	deployment server.Deployment
}

// instance is one copy of the authorization server, with the UserInfo
// endpoint it hosts.
type instance struct {
	srv         *server.Server
	verifier    *resource.Verifier
	interaction *interactioncookie.Cookie
	userInfoURL fapi.URL
}

// newInstance builds an instance and returns its endpoints' handler. It
// registers the clients in the database first, as an operator's tooling
// would, which any number of instances may do at once.
func newInstance(ctx context.Context, in instanceConfig) (http.Handler, error) {
	cfg, err := serverConfig(in)
	if err != nil {
		return nil, err
	}
	registered, err := registerClients(ctx, in.stores.server, in.settings.Clients)
	if err != nil {
		return nil, err
	}
	deps, err := dependencies(in)
	if err != nil {
		return nil, err
	}
	i := &instance{}
	if i.srv, err = server.New(cfg, deps); err != nil {
		return nil, err
	}
	for _, client := range registered {
		if err := i.srv.CheckClientRegistration(context.Background(), client); err != nil {
			return nil, fmt.Errorf("client %s: %w", client.ID(), err)
		}
	}
	if i.userInfoURL, err = fapi.ParseEndpointURL(in.settings.Issuer + userInfoPath); err != nil {
		return nil, err
	}
	i.verifier, err = serverresource.NewVerifier(cfg, deps, serverresource.Options{
		ResourceURLs: []fapi.URL{i.userInfoURL},
		// The protected resource's nonces are its own (RFC 9449 §9).
		Nonces: in.stores.resource.Nonces(),
	})
	if err != nil {
		return nil, err
	}
	// The browser holds only the interaction's handle, sealed: the request
	// itself is read back from the database, on whichever instance the form
	// comes back to.
	i.interaction, err = interactioncookie.New([][]byte{in.secrets.CookieKey}, interactioncookie.Options{Lookup: i.srv.LookupInteraction})
	if err != nil {
		return nil, err
	}
	return i.routes(), nil
}

// serverConfig is the server's configuration: the recommended algorithms
// and limits, under production assurance, with pairwise subjects.
func serverConfig(in instanceConfig) (server.Config, error) {
	issuer, err := fapi.ParseIssuerURL(in.settings.Issuer)
	if err != nil {
		return server.Config{}, err
	}
	prefix, err := pairwise.NewPrefix("pw:")
	if err != nil {
		return server.Config{}, err
	}
	cfg := server.Config{
		Issuer:     issuer,
		Profile:    server.ProfileFAPISecurity,
		Algorithms: server.RecommendedAlgorithms(),
		Limits:     server.RecommendedLimits(),
		Assurance:  server.AssuranceProduction,
		Deployment: in.deployment,
		Subjects: server.SubjectConfig{
			Default:     fapi.SubjectTypePairwise,
			Enforcement: server.SubjectTypesPerClient,
			Prefix:      prefix,
		},
	}
	for path, endpoint := range map[string]*fapi.URL{
		authorizePath: &cfg.Endpoints.Authorization,
		tokenPath:     &cfg.Endpoints.Token,
		parPath:       &cfg.Endpoints.PushedAuthorizationRequest,
		jwksPath:      &cfg.Endpoints.JWKS,
	} {
		if *endpoint, err = fapi.ParseEndpointURL(in.settings.Issuer + path); err != nil {
			return server.Config{}, err
		}
	}
	return cfg, nil
}

// dependencies wires every store to the database, and the keys to the
// shared secrets.
func dependencies(in instanceConfig) (server.Dependencies, error) {
	db := in.stores.server
	keyManager, err := signingKeys(in.secrets.SigningKeyPEM)
	if err != nil {
		return server.Dependencies{}, err
	}
	// Each client's JWK Set is in its row; none has a jwks_uri to fetch.
	clientKeys, err := db.ClientKeys(nil)
	if err != nil {
		return server.Dependencies{}, err
	}
	// Opaque access tokens: each request to UserInfo reads the token's
	// record back, on whichever instance it reaches.
	accessTokens, err := server.NewOpaqueAccessTokens(db.AccessTokens())
	if err != nil {
		return server.Dependencies{}, err
	}
	subjects, err := pairwise.NewMapping(db.PairwiseSubjects())
	if err != nil {
		return server.Dependencies{}, err
	}
	return server.Dependencies{
		Clients:                db.Clients(),
		Transactions:           db.Transactions(),
		PushedRequestLookup:    db.PushedRequestLookup(),
		InteractionLookup:      db.InteractionLookup(),
		Grants:                 db.BatchingGrants(),
		GrantRegistry:          db.GrantRegistry(),
		Replay:                 db.Replay(),
		Nonces:                 db.Nonces(),
		Revocation:             db.BatchingRevocation(),
		AccessTokens:           accessTokens,
		PairwiseSubjects:       subjects,
		ClientKeys:             clientKeys,
		Keys:                   keyManager,
		Audit:                  auditLog{in.log},
		IdentityClaims:         user{},
		ClientCertificateTrust: server.NoPKIClientAuthentication{},
		Clock:                  server.SystemClock{},
		Random:                 rand.Reader,
	}, nil
}

// signingKeys holds the ID token signing key every instance loads.
func signingKeys(keyPEM string) (keys.KeyManager, error) {
	block, _ := pem.Decode([]byte(keyPEM))
	if block == nil {
		return nil, errors.New("signing_key_pem holds no PEM block")
	}
	key, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("signing_key_pem: %w", err)
	}
	signer, ok := key.(crypto.Signer)
	if !ok {
		return nil, fmt.Errorf("signing_key_pem holds a %T, which can't sign", key)
	}
	return keys.NewKeyManagerFromSigners([]keys.SignerSpec{{
		Purpose: keys.IDTokenSigning, Algorithm: fapi.ES256, Signer: keys.HoldSigner(signer),
	}}, keys.DeclareCustody(keys.KeyCustody{Durable: true, CrossInstanceConsistent: true}))
}

// registerClients writes each client, with its keys, to the clients table.
func registerClients(ctx context.Context, db *sqlstore.DB, clients []clientSettings) ([]storage.RegisteredClient, error) {
	registered := make([]storage.RegisteredClient, 0, len(clients))
	for _, c := range clients {
		cfg, err := c.registration()
		if err != nil {
			return nil, fmt.Errorf("client %s: %w", c.ID, err)
		}
		client, err := storage.NewRegisteredClient(cfg)
		if err != nil {
			return nil, err
		}
		if err := db.Clients().PutWithKeys(ctx, cfg, sqlstore.ClientKeyRegistration{JWKS: c.JWKS}); err != nil {
			return nil, err
		}
		registered = append(registered, client)
	}
	return registered, nil
}

// registration is c as storage registers it.
func (c clientSettings) registration() (storage.RegisteredClientConfig, error) {
	assertion, err := fapi.ParseSignatureAlgorithm(c.ClientAssertionAlgorithm)
	if err != nil {
		return storage.RegisteredClientConfig{}, err
	}
	requestObject, err := fapi.ParseSignatureAlgorithm(c.RequestObjectAlgorithm)
	if err != nil {
		return storage.RegisteredClientConfig{}, err
	}
	cfg := storage.RegisteredClientConfig{
		ID:                       fapi.ClientID(c.ID),
		ClientAuthMethod:         storage.ClientAuthMethodPrivateKeyJWT,
		ClientAssertionAlgorithm: assertion,
		RequestObjectAlgorithm:   requestObject,
		SenderConstrain:          storage.SenderConstrainDPoP,
		AllowedScopes:            c.AllowedScopes,
	}
	for _, uri := range c.RedirectURIs {
		cfg.RedirectURIs = append(cfg.RedirectURIs, fapi.RegisteredRedirectURI(uri))
	}
	return cfg, nil
}
