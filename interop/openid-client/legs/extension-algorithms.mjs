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
// Leg 9: the crypto-agility design's phase 3 gate. The instance's JWKS
// holds an ML-DSA-65 key (an AKP JWK, RFC 9964) that nothing is signed
// with, beside its ES256 key. Some relying party libraries reject a
// whole JWK Set holding a key type they don't know; the leg passes when
// openid-client still validates the ES256 ID token.
import assert from 'node:assert/strict'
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

export async function unusedAKPKey(run) {
  const res = await run.fetch(`${urls.asAKP}/jwks`)
  assert.equal(res.status, 200, 'JWKS fetched')
  const { keys } = await res.json()
  assert.ok(keys.some((k) => k.kty === 'AKP' && k.alg === 'ML-DSA-65'), 'the JWKS holds an ML-DSA-65 AKP key')

  const { tokens } = await signIn(run, urls.asAKP, 'fapigo-sp-pkjwt-dpop-akp')
  assert.equal(header(tokens.id_token).alg, 'ES256', 'ID token signed with ES256')
}
