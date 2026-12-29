// Legs 7-9: what FAPIgo's crypto-agility work adds beyond FAPI 2.0's
// algorithms, each an authorization code flow with PAR, PKCE,
// private_key_jwt and DPoP whose ID token openid-client validates.
//
// Legs 7 and 8: an ID token signed with ES384 (P-384, SHA-384) or ES512
// (P-521, SHA-512), from the instance offering ES256, ES384 and ES512
// with each client naming its own; then a refresh, whose ID token is
// signed the same way. openid-client is told the algorithm through the
// client's id_token_signed_response_alg metadata.
//
// Legs 10 and 12: an ID token signed with ML-DSA-65 or ML-DSA-87 (RFC
// 9964), which
// openid-client verifies with the server's AKP key through WebCrypto, so
// it runs only on a Node.js whose WebCrypto has ML-DSA (24.7 or later).
// The leg also checks each ID token's at_hash itself, as the OpenID
// Connect Token Hash Algorithm Implementer's Guide defines it for ML-DSA
// (SHAKE256 with 64 bytes of output, the left-most 32 bytes): the
// authorization code flow's at_hash is one openid-client doesn't check.
//
// Legs 11 and 13: the client signs with ML-DSA-65 or ML-DSA-87: its
// private_key_jwt client
// assertions, at the PAR and token endpoints, and a request object (JAR,
// RFC 9101) pushed via PAR, which FAPIgo's server verifies with the AKP
// key the client registered. The server requires a signed request object
// of this client, so the flow completes only if it accepted one. Like
// leg 10, it runs only on a Node.js whose WebCrypto has ML-DSA.
//
// Leg 9: the crypto-agility design's phase 3 gate. The instance's JWKS
// holds an ML-DSA-65 key (an AKP JWK, RFC 9964) that nothing is signed
// with, beside its ES256 key. Some relying party libraries reject a
// whole JWK Set holding a key type they don't know; the leg passes when
// openid-client still validates the ES256 ID token.
import assert from 'node:assert/strict'
import { createHash, webcrypto } from 'node:crypto'
import * as client from 'openid-client'

import { approveConsent, discover, signingKey, urls } from '../lib/harness.mjs'

// header is the decoded JOSE header of a compact JWS.
function header(jws) {
  return JSON.parse(Buffer.from(jws.split('.')[0], 'base64url').toString('utf8'))
}

// signIn runs the flow for clientId at issuer, with metadata as the
// client's registered metadata, and returns the configuration, the
// DPoP handle and the token response.
async function signIn(run, issuer, clientId, metadata) {
  const config = await discover(issuer, clientId, metadata, client.PrivateKeyJwt(await signingKey(run, clientId)), run.fetch)
  const DPoP = client.getDPoPHandle(config, await client.randomDPoPKeyPair('ES256'))
  const codeVerifier = client.randomPKCECodeVerifier()
  const state = client.randomState()
  const nonce = client.randomNonce()
  const authorizationURL = await client.buildAuthorizationUrlWithPAR(config, {
    redirect_uri: run.registry.redirectURI,
    scope: 'openid offline_access accounts',
    code_challenge: await client.calculatePKCECodeChallenge(codeVerifier),
    code_challenge_method: 'S256',
    state,
    nonce,
  }, { DPoP })
  const callback = await approveConsent(run, issuer, authorizationURL)
  const tokens = await client.authorizationCodeGrant(config, callback, {
    pkceCodeVerifier: codeVerifier,
    expectedState: state,
    expectedNonce: nonce,
    idTokenExpected: true,
  }, undefined, { DPoP })
  assert.ok(tokens.claims()?.sub, 'openid-client validated an ID token with a sub')
  return { config, DPoP, tokens }
}

function idTokenSignedWith(alg) {
  return async function idTokenLeg(run) {
    const clientId = `fapigo-sp-pkjwt-dpop-${alg.toLowerCase()}`
    const { config, DPoP, tokens } = await signIn(run, urls.asExtension, clientId, { id_token_signed_response_alg: alg })
    assert.equal(header(tokens.id_token).alg, alg, `ID token signed with ${alg}`)

    const refreshed = await client.refreshTokenGrant(config, tokens.refresh_token, undefined, { DPoP })
    assert.ok(refreshed.id_token, 'the refresh returned an ID token')
    assert.equal(header(refreshed.id_token).alg, alg, `refreshed ID token signed with ${alg}`)
  }
}

export const idTokenES384 = idTokenSignedWith('ES384')
export const idTokenES512 = idTokenSignedWith('ES512')

// claims is the decoded payload of a compact JWS.
function claims(jws) {
  return JSON.parse(Buffer.from(jws.split('.')[1], 'base64url').toString('utf8'))
}

// mldsaATHash is at_hash for an ML-DSA ID token, by the Token Hash
// Algorithm Implementer's Guide: SHAKE256 with 64 bytes of output, the
// left-most 32 bytes, base64url.
function mldsaATHash(accessToken) {
  return createHash('shake256', { outputLength: 64 }).update(accessToken).digest().subarray(0, 32).toString('base64url')
}

// mldsaUnsupported is why this Node.js can't verify alg (ML-DSA-65 or
// ML-DSA-87), or undefined when it can. The legs that need it are then
// skipped, unless INTEROP_REQUIRE_MLDSA=1 says they must run, as CI
// does: then this throws, and the run fails.
export async function mldsaUnsupported(alg = 'ML-DSA-65') {
  try {
    await webcrypto.subtle.generateKey({ name: alg }, false, ['sign', 'verify'])
    return undefined
  } catch {
    const reason = `Node.js ${process.version} has no ${alg} in WebCrypto (24.7 or later does)`
    if (process.env.INTEROP_REQUIRE_MLDSA === '1') {
      throw new Error(`${reason}, and INTEROP_REQUIRE_MLDSA=1 requires the ML-DSA legs to run`)
    }
    return reason
  }
}

// clientIDFor is the interop client registered for alg, with suffix.
function clientIDFor(alg, suffix = '') {
  return `fapigo-sp-pkjwt-dpop-${alg.toLowerCase().replaceAll('-', '')}${suffix}`
}

function idTokenMLDSA(alg) {
  return async function mldsaIDTokenLeg(run) {
    const { config, DPoP, tokens } = await signIn(run, urls.asExtension, clientIDFor(alg), { id_token_signed_response_alg: alg })
    assert.equal(header(tokens.id_token).alg, alg, `ID token signed with ${alg}`)
    assert.equal(claims(tokens.id_token).at_hash, mldsaATHash(tokens.access_token), 'at_hash is SHAKE256 of the access token')

    const refreshed = await client.refreshTokenGrant(config, tokens.refresh_token, undefined, { DPoP })
    assert.ok(refreshed.id_token, 'the refresh returned an ID token')
    assert.equal(header(refreshed.id_token).alg, alg, `refreshed ID token signed with ${alg}`)
    assert.equal(claims(refreshed.id_token).at_hash, mldsaATHash(refreshed.access_token), 'refreshed at_hash is SHAKE256 of the new access token')
  }
}

export const idTokenMLDSA65 = idTokenMLDSA('ML-DSA-65')
export const idTokenMLDSA87 = idTokenMLDSA('ML-DSA-87')

// assertionAlgorithms wraps fetchFn, recording the path and the alg of
// each client_assertion a request's form body carries.
function assertionAlgorithms(fetchFn) {
  const seen = []
  const wrapped = (url, options) => {
    if (options?.body) {
      const assertion = new URLSearchParams(options.body.toString()).get('client_assertion')
      if (assertion) seen.push(`${new URL(url).pathname} ${header(assertion).alg}`)
    }
    return fetchFn(url, options)
  }
  return { seen, fetch: wrapped }
}

function clientSignsMLDSA(alg) {
  return async function mldsaClientSigningLeg(run) {
    const clientId = clientIDFor(alg, '-signing')
    const key = await signingKey(run, clientId)
    const recorded = assertionAlgorithms(run.fetch)
    const config = await discover(urls.asExtension, clientId, undefined, client.PrivateKeyJwt(key), recorded.fetch)
    const DPoP = client.getDPoPHandle(config, await client.randomDPoPKeyPair('ES256'))

    const codeVerifier = client.randomPKCECodeVerifier()
    const state = client.randomState()
    const nonce = client.randomNonce()
    const signed = await client.buildAuthorizationUrlWithJAR(config, {
      redirect_uri: run.registry.redirectURI,
      scope: 'openid offline_access accounts',
      code_challenge: await client.calculatePKCECodeChallenge(codeVerifier),
      code_challenge_method: 'S256',
      state,
      nonce,
    }, key)
    assert.equal(header(signed.searchParams.get('request')).alg, alg, `request object signed with ${alg}`)
    const authorizationURL = await client.buildAuthorizationUrlWithPAR(config, signed.searchParams, { DPoP })

    const callback = await approveConsent(run, urls.asExtension, authorizationURL)
    const tokens = await client.authorizationCodeGrant(config, callback, {
      pkceCodeVerifier: codeVerifier,
      expectedState: state,
      expectedNonce: nonce,
      idTokenExpected: true,
    }, undefined, { DPoP })
    assert.ok(tokens.claims()?.sub, 'openid-client validated an ID token with a sub')
    assert.equal(tokens.token_type.toLowerCase(), 'dpop')

    const refreshed = await client.refreshTokenGrant(config, tokens.refresh_token, undefined, { DPoP })
    assert.ok(refreshed.access_token, 'the refresh returned an access token')
    // Every request openid-client made carried a client assertion signed
    // with alg, retries included (a DPoP nonce challenge repeats the
    // pushed request), at both endpoints.
    const paths = new Set(recorded.seen.map((entry) => entry.split(' ')[0]))
    assert.deepEqual(paths, new Set(['/par', '/token']), `client assertions at PAR and the token endpoint: ${recorded.seen}`)
    assert.ok(recorded.seen.every((entry) => entry.endsWith(` ${alg}`)), `every client assertion signed with ${alg}: ${recorded.seen}`)
  }
}

export const clientSignsMLDSA65 = clientSignsMLDSA('ML-DSA-65')
export const clientSignsMLDSA87 = clientSignsMLDSA('ML-DSA-87')

export async function unusedAKPKey(run) {
  const res = await run.fetch(`${urls.asAKP}/jwks`)
  assert.equal(res.status, 200, 'JWKS fetched')
  const { keys } = await res.json()
  assert.ok(keys.some((k) => k.kty === 'AKP' && k.alg === 'ML-DSA-65'), 'the JWKS holds an ML-DSA-65 AKP key')

  const { tokens } = await signIn(run, urls.asAKP, 'fapigo-sp-pkjwt-dpop-akp')
  assert.equal(header(tokens.id_token).alg, 'ES256', 'ID token signed with ES256')
}
