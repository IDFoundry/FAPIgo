// Shared by the legs that vary who signs with what: an authorization
// code flow with PAR, PKCE, private_key_jwt and DPoP, and two legs built
// on it, one for the algorithm the server signs ID tokens with and one
// for the algorithm the client signs with.
import assert from 'node:assert/strict'
import * as client from 'openid-client'

import { approveConsent, atHash, claims, discover, header, signingKey } from '../lib/harness.mjs'

// signIn runs the flow for clientId at issuer, with metadata as the
// client's registered metadata, and returns the configuration, the
// DPoP handle and the token response.
export async function signIn(run, issuer, clientId, metadata) {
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

// idTokenSignedWith is a leg: clientId, registered at issuer for ID
// tokens signed with alg, signs in and refreshes. openid-client, told
// the algorithm through id_token_signed_response_alg, validates both ID
// tokens with the server's key for it; the leg checks each one's alg
// and its at_hash.
export function idTokenSignedWith(alg, issuer, clientId) {
  return async function idTokenLeg(run) {
    const { config, DPoP, tokens } = await signIn(run, issuer, clientId, { id_token_signed_response_alg: alg })
    assert.equal(header(tokens.id_token).alg, alg, `ID token signed with ${alg}`)
    assert.equal(claims(tokens.id_token).at_hash, atHash(alg, tokens.access_token), `at_hash is the ${alg} hash of the access token`)

    const refreshed = await client.refreshTokenGrant(config, tokens.refresh_token, undefined, { DPoP })
    assert.ok(refreshed.id_token, 'the refresh returned an ID token')
    assert.equal(header(refreshed.id_token).alg, alg, `refreshed ID token signed with ${alg}`)
    assert.equal(claims(refreshed.id_token).at_hash, atHash(alg, refreshed.access_token), `refreshed at_hash is the ${alg} hash of the new access token`)
  }
}

// signatures wraps fetchFn, recording what each request was signed
// with: the path and alg of a client_assertion in its form body, and
// the alg of its DPoP proof.
function signatures(fetchFn) {
  const assertions = []
  const proofs = []
  const wrapped = (url, options) => {
    if (options?.body) {
      const assertion = new URLSearchParams(options.body.toString()).get('client_assertion')
      if (assertion) assertions.push(`${new URL(url).pathname} ${header(assertion).alg}`)
    }
    const proof = new Headers(options?.headers).get('dpop')
    if (proof) proofs.push(header(proof).alg)
    return fetchFn(url, options)
  }
  return { assertions, proofs, fetch: wrapped }
}

// clientSignsWith is a leg: clientId signs its private_key_jwt client
// assertions, at the PAR and token endpoints, and a request object
// (JAR, RFC 9101) pushed via PAR with alg, and its DPoP proofs with
// dpopAlg, and the server at issuer verifies them with the key the
// client registered. The server requires a signed request object of the
// client, so the flow completes only if it accepted one. A refresh
// follows.
export function clientSignsWith(alg, { issuer, clientId, dpopAlg = 'ES256' }) {
  return async function clientSigningLeg(run) {
    const key = await signingKey(run, clientId)
    const recorded = signatures(run.fetch)
    const config = await discover(issuer, clientId, undefined, client.PrivateKeyJwt(key), recorded.fetch)
    const DPoP = client.getDPoPHandle(config, await client.randomDPoPKeyPair(dpopAlg))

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

    const callback = await approveConsent(run, issuer, authorizationURL)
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
    // pushed request), at both endpoints, and a DPoP proof signed with
    // dpopAlg.
    const paths = new Set(recorded.assertions.map((entry) => entry.split(' ')[0]))
    assert.deepEqual(paths, new Set(['/par', '/token']), `client assertions at PAR and the token endpoint: ${recorded.assertions}`)
    assert.ok(recorded.assertions.every((entry) => entry.endsWith(` ${alg}`)), `every client assertion signed with ${alg}: ${recorded.assertions}`)
    assert.ok(recorded.proofs.length >= recorded.assertions.length, `a DPoP proof with every request: ${recorded.proofs}`)
    assert.ok(recorded.proofs.every((proof) => proof === dpopAlg), `every DPoP proof signed with ${dpopAlg}: ${recorded.proofs}`)
  }
}
