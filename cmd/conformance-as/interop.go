package main

import (
	"context"
	"crypto/mldsa"
	"crypto/x509"
	"encoding/json"
	"fmt"

	fapi "go.idfoundry.dev/fapigo"
	"go.idfoundry.dev/fapigo/backchannelhttp"
	"go.idfoundry.dev/fapigo/fapihttp"
	"go.idfoundry.dev/fapigo/internal/jose"
	"go.idfoundry.dev/fapigo/keys"
	"go.idfoundry.dev/fapigo/keys/ephemeral"
	"go.idfoundry.dev/fapigo/server"
)

// extensionIDTokenAlgorithms are the ID token algorithms
// InteropConfig.ExtensionIDTokens offers beside the recommended one.
var extensionIDTokenAlgorithms = []fapi.SignatureAlgorithm{fapi.ES384, fapi.ES512, fapi.MLDSA65, fapi.MLDSA87}

// fapi2IDTokenAlgorithms are the ID token algorithms
// InteropConfig.FAPI2IDTokens offers beside the recommended one: FAPI
// 2.0's other two, EdDSA under both of its names.
var fapi2IDTokenAlgorithms = []fapi.SignatureAlgorithm{fapi.PS256, fapi.EdDSA, fapi.Ed25519}

// extensionClientSignatureAlgorithms are the client assertion and
// request object algorithms InteropConfig.ExtensionClientSignatures
// accepts beside FAPI 2.0's.
var extensionClientSignatureAlgorithms = []fapi.SignatureAlgorithm{fapi.ES384, fapi.ES512, fapi.MLDSA65, fapi.MLDSA87}

// withIDTokenKeys returns base with a fresh ID token signing key for
// each of algs: ephemeral.KeyManager holds one algorithm's key per
// purpose.
func withIDTokenKeys(base keys.KeyManager, algs []fapi.SignatureAlgorithm) (keys.KeyManager, error) {
	extra := map[fapi.SignatureAlgorithm]keys.KeyManager{}
	for _, alg := range algs {
		signer, err := ephemeral.GenerateSigner(alg)
		if err != nil {
			return nil, err
		}
		manager, err := keys.NewKeyManagerFromSigners([]keys.SignerSpec{
			{Purpose: keys.IDTokenSigning, Algorithm: alg, Signer: keys.HoldSigner(signer)},
		})
		if err != nil {
			return nil, fmt.Errorf("%v ID token key: %w", alg, err)
		}
		extra[alg] = manager
	}
	return idTokenKeys{base: base, extra: extra}, nil
}

// idTokenKeys is base, with extra's ID token signing keys for the
// algorithms base has none for.
type idTokenKeys struct {
	base  keys.KeyManager
	extra map[fapi.SignatureAlgorithm]keys.KeyManager
}

func (k idTokenKeys) manager(purpose keys.SigningPurpose, alg fapi.SignatureAlgorithm) keys.KeyManager {
	if m, ok := k.extra[alg]; ok && purpose == keys.IDTokenSigning {
		return m
	}
	return k.base
}

// Sign implements keys.KeyManager.
func (k idTokenKeys) Sign(ctx context.Context, req keys.SigningRequest) (keys.Signature, error) {
	return k.manager(req.Purpose, req.Algorithm).Sign(ctx, req)
}

// PublicKey implements keys.KeyManager.
func (k idTokenKeys) PublicKey(ctx context.Context, purpose keys.SigningPurpose, alg fapi.SignatureAlgorithm) (keys.PublicKeyInfo, error) {
	return k.manager(purpose, alg).PublicKey(ctx, purpose, alg)
}

// backchannelNotifier is what a -ciba server sends CIBA ping
// notifications with: this binary's own notifier, which trusts any
// certificate, or, under BackchannelNotifierCAPEM, the notifier this
// module ships, as a deployment would configure it for clients behind
// that certificate authority. The loopback exception is the one thing
// a deployment wouldn't set.
func (c InteropConfig) backchannelNotifier() (server.BackchannelNotifier, error) {
	if c.BackchannelNotifierCAPEM == "" {
		return newHTTPBackchannelNotifier(), nil
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM([]byte(c.BackchannelNotifierCAPEM)) {
		return nil, fmt.Errorf("interop.backchannel_notifier_ca_pem contains no certificate")
	}
	transport := fapihttp.RecommendedTransportConfig()
	transport.AllowLoopbackHosts = true
	transport.RootCAs = roots
	return backchannelhttp.New(backchannelhttp.Config{Transport: transport, Timeout: backchannelNotificationTimeout})
}

// unusedAKPKeyID is the kid of the key InteropConfig.UnusedAKPKey
// publishes.
const unusedAKPKeyID = "unused-ml-dsa-65"

// unusedAKPKey is a fresh ML-DSA-65 public key as an AKP JWK (RFC 9964
// §3), for InteropConfig.UnusedAKPKey. Its private key is dropped:
// nothing is ever signed with it.
func unusedAKPKey() (json.RawMessage, error) {
	key, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		return nil, err
	}
	jwk, err := jose.NewJWK(key.Public(), fapi.MLDSA65)
	if err != nil {
		return nil, err
	}
	return json.Marshal(jwk.WithKeyID(unusedAKPKeyID))
}
