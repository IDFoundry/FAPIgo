// This file adds -issuer mode's fixed-client-JWKS loading — the
// capability explicitly scoped out when fixed-identity mode was first
// built (see fixed_identity.go's own package doc comment): a plan
// registered on the hosted suite with private_key_jwt client
// authentication and/or a signed request object (JAR) needs whichever
// of those the suite actually checks signed by the exact same key
// every run, matching whatever public JWK was handed to the suite
// through its own guided UI at plan-creation time — an ephemeral,
// freshly-generated-per-run key (this driver's own long-standing
// default, still used everywhere -client-jwks isn't given) would never
// verify against a registration the suite already has on file. See
// fixedKeyPurposes and buildFixedClientKeyManager for which purposes
// this actually covers.
package main

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"os"

	fapi "github.com/idfoundry/fapigo"
	"github.com/idfoundry/fapigo/keys"
	"github.com/idfoundry/fapigo/keys/ephemeral"
)

type clientJWK struct {
	Kty string `json:"kty"`
	Crv string `json:"crv"`
	Kid string `json:"kid"`
	X   string `json:"x"`
	Y   string `json:"y"`
	D   string `json:"d,omitempty"`
	// Alg/Use are only ever set by federation_keys.go's own
	// generateFederationJWK — loadFixedClientSigner (below) never reads
	// either, so a -client-jwks file omitting them is unaffected.
	Alg string `json:"alg,omitempty"`
	Use string `json:"use,omitempty"`
}

type clientJWKS struct {
	Keys []clientJWK `json:"keys"`
}

// loadFixedClientSigner reads path (a JWK Set JSON file — see this
// driver's own gen-rp-pkjwt-mtls.go-style generator scripts) and
// returns the private signing key and kid of the first P-256 EC key it
// contains. This driver's own client-assertion and request-object
// signing purposes only ever sign ES256 (main.go's purposes map
// hardcodes fapi.ES256 for both on the ephemeral path identically), so
// a P-256 EC key is the only shape this needs to support; a
// suite-registered client JWKS only ever needs one signing key
// (buildFixedClientKeyManager binds it to every active purpose that
// needs to match the suite's registration), so the first (and
// normally only) P-256 entry found is used.
func loadFixedClientSigner(path string) (*ecdsa.PrivateKey, string, error) {
	raw, err := os.ReadFile(path) // #nosec G304 -- path is the operator's own -client-jwks flag value, not untrusted input
	if err != nil {
		return nil, "", fmt.Errorf("read client jwks file: %w", err)
	}
	var set clientJWKS
	if err := json.Unmarshal(raw, &set); err != nil {
		return nil, "", fmt.Errorf("parse client jwks file: %w", err)
	}
	for _, k := range set.Keys {
		if k.Kty != "EC" || k.Crv != "P-256" {
			continue
		}
		if k.D == "" {
			return nil, "", fmt.Errorf("client jwks file: key %q has no private component (\"d\") — "+
				"this must be the client's PRIVATE key, not the public one handed to the suite", k.Kid)
		}
		priv, err := parseP256PrivateJWK(k)
		if err != nil {
			return nil, "", fmt.Errorf("client jwks file: key %q: %w", k.Kid, err)
		}
		return priv, k.Kid, nil
	}
	return nil, "", fmt.Errorf("client jwks file %s: no P-256 EC private key found", path)
}

// p256Octets is the size of a P-256 coordinate and private scalar: RFC
// 7518 §6.2.1.2, §6.2.1.3 and §6.2.2.1 require "x", "y" and "d" at that
// full size, leading zero octets included.
const p256Octets = 32

// parseP256PrivateJWK builds the private key k holds, as strictly as
// the library parses a public JWK: "x", "y" and "d" each exactly 32
// octets, "d" a valid P-256 scalar, and "x" and "y" the public key "d"
// derives. A file whose public half isn't its private key's would have
// this driver sign with a key the suite can't verify, and fail every
// signed request with an error that says nothing about the file.
func parseP256PrivateJWK(k clientJWK) (*ecdsa.PrivateKey, error) {
	var octets [3][]byte
	for i, member := range []struct{ name, value string }{{"x", k.X}, {"y", k.Y}, {"d", k.D}} {
		b, err := base64.RawURLEncoding.DecodeString(member.value)
		if err != nil {
			return nil, fmt.Errorf("decode %s: %w", member.name, err)
		}
		if len(b) != p256Octets {
			return nil, fmt.Errorf("%s is %d octets, want %d (RFC 7518 §6.2)", member.name, len(b), p256Octets)
		}
		octets[i] = b
	}
	priv, err := ecdsa.ParseRawPrivateKey(elliptic.P256(), octets[2])
	if err != nil {
		return nil, fmt.Errorf("d: %w", err)
	}
	public, err := priv.PublicKey.Bytes() // 0x04 || x || y
	if err != nil {
		return nil, fmt.Errorf("derive public key: %w", err)
	}
	if !bytes.Equal(public[1:1+p256Octets], octets[0]) || !bytes.Equal(public[1+p256Octets:], octets[1]) {
		return nil, fmt.Errorf("x and y are not the public key of d")
	}
	return priv, nil
}

// fixedKeyPurposes are every SigningPurpose the suite can plausibly
// have pre-registered a verification key for via its own "client.jwks"
// plan field — ClientAuthentication (private_key_jwt client
// assertions) and RequestObjectSigning (JAR, fapi_request_method=
// signed_non_repudiation). A suite-side plan config registers exactly
// one client JWKS regardless of how many of these purposes are
// active — client_auth_type=mtls+JAR together is exactly the case
// that needs both a certificate (client_jwks.go's caller handles that
// separately) and a fixed key for RequestObjectSigning alone, with no
// ClientAuthentication purpose in play at all — so buildFixedClientKeyManager
// binds the one loaded key to every purpose here it finds active,
// rather than assuming ClientAuthentication is always the one that
// matters. DPoP proof signing is deliberately not in this set: a DPoP
// proof carries its own public key inline on every request (RFC 9449
// §4.2), so it's never something a plan pre-registers.
var fixedKeyPurposes = []keys.SigningPurpose{keys.ClientAuthentication, keys.RequestObjectSigning}

// buildFixedClientKeyManager builds a keys.KeyManager where every
// purpose in fixedKeyPurposes that's actually active in purposes signs
// with the one fixed private key loaded from jwksFile
// (loadFixedClientSigner) — the key the suite already has the
// matching public half of, from plan registration — and every other
// active purpose (DPoP proof signing) gets a fresh ephemeral key,
// exactly like ephemeral.NewKeyManager would generate for it.
func buildFixedClientKeyManager(jwksFile string, purposes map[keys.SigningPurpose]fapi.SignatureAlgorithm) (keys.KeyManager, error) {
	fixedSigner, kid, err := loadFixedClientSigner(jwksFile)
	if err != nil {
		return nil, err
	}
	isFixedPurpose := make(map[keys.SigningPurpose]bool, len(fixedKeyPurposes))
	for _, p := range fixedKeyPurposes {
		isFixedPurpose[p] = true
	}

	anyFixed := false
	specs := make([]keys.SignerSpec, 0, len(purposes))
	for purpose, alg := range purposes {
		if isFixedPurpose[purpose] {
			specs = append(specs, keys.SignerSpec{Purpose: purpose, Algorithm: alg, Signer: keys.HoldSigner(fixedSigner), KeyID: kid})
			anyFixed = true
			continue
		}
		signer, err := ephemeral.GenerateSigner(alg)
		if err != nil {
			return nil, fmt.Errorf("generate ephemeral key for purpose %v: %w", purpose, err)
		}
		specs = append(specs, keys.SignerSpec{Purpose: purpose, Algorithm: alg, Signer: keys.HoldSigner(signer)})
	}
	if !anyFixed {
		return nil, fmt.Errorf("-client-jwks given but this run has no client-assertion or request-object " +
			"signing purpose active (client_auth_type=mtls without a signed request object needs no client " +
			"JWKS at all — drop -client-jwks)")
	}
	return keys.NewKeyManagerFromSigners(specs)
}
