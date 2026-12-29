// Legs 25 and 26: Rich Authorization Requests (RFC 9396). openid-client
// asks for authorization details of the server's one type beside its
// scope, the user approves them, and the server says what it granted
// where the RFC has it say so: in each token response (§7) and in the
// JWT access token (§9.1).
//
// Leg 25 pushes them as the JSON text of a form parameter (§2), against
// the FAPI 2.0 Security Profile instance. It goes on to a refresh that
// asks for one of the two details granted, which the server narrows the
// new access token to (§6.1), and it checks a type the server doesn't
// know is refused with invalid_authorization_details (§5).
//
// Leg 26 puts them in a signed request object, where they are a JSON
// array claim, against the Message Signing instance.
import assert from 'node:assert/strict'
import * as client from 'openid-client'

import { approveConsent, claims, discover, signingKey, urls } from '../lib/harness.mjs'

// cmd/conformance-as's one authorization details type (rar.go).
const TYPE = 'transaction_approval'
const DETAILS = [
  { type: TYPE, actions: ['approve'], amount: 'SGD 10.00' },
  { type: TYPE, actions: ['approve', 'schedule'], amount: 'SGD 250.00' },
]

// checkGranted wants tokens, a token response, to carry details, and
// its access token to carry the same.
function checkGranted(tokens, details, what) {
  assert.deepEqual(tokens.authorization_details, details, `${what}: the token response's authorization_details`)
  assert.deepEqual(claims(tokens.access_token).authorization_details, details, `${what}: the access token's authorization_details`)
}

export async function richAuthorization(run) {
  const clientId = 'fapigo-sp-pkjwt-dpop'
  const config = await discover(urls.as, clientId, undefined, client.PrivateKeyJwt(await signingKey(run, clientId)), run.fetch)
  assert.ok(config.serverMetadata().authorization_details_types_supported?.includes(TYPE), `the server advertises ${TYPE}`)
  const DPoP = client.getDPoPHandle(config, await client.randomDPoPKeyPair('ES256'))

  const codeVerifier = client.randomPKCECodeVerifier()
  const state = client.randomState()
  const nonce = client.randomNonce()
  const request = {
    redirect_uri: run.registry.redirectURI,
    scope: 'openid offline_access accounts',
    code_challenge: await client.calculatePKCECodeChallenge(codeVerifier),
    code_challenge_method: 'S256',
    state,
    nonce,
  }
  const authorizationURL = await client.buildAuthorizationUrlWithPAR(
    config, { ...request, authorization_details: JSON.stringify(DETAILS) }, { DPoP })

  const callback = await approveConsent(run, urls.as, authorizationURL)
  const tokens = await client.authorizationCodeGrant(config, callback, {
    pkceCodeVerifier: codeVerifier,
    expectedState: state,
    expectedNonce: nonce,
    idTokenExpected: true,
  }, undefined, { DPoP })
  checkGranted(tokens, DETAILS, 'code exchange')

  // A refresh that asks for nothing in particular gets the whole grant.
  const refreshed = await client.refreshTokenGrant(config, tokens.refresh_token, undefined, { DPoP })
  checkGranted(refreshed, DETAILS, 'refresh')

  // One that asks for the first detail gets an access token for it alone.
  const narrowed = await client.refreshTokenGrant(
    config, tokens.refresh_token, { authorization_details: JSON.stringify(DETAILS.slice(0, 1)) }, { DPoP })
  checkGranted(narrowed, DETAILS.slice(0, 1), 'narrowing refresh')

  // And one that asks for a detail the user never granted is refused.
  const ungranted = [{ type: TYPE, actions: ['approve'], amount: 'SGD 9999.00' }]
  await assert.rejects(
    client.refreshTokenGrant(config, tokens.refresh_token, { authorization_details: JSON.stringify(ungranted) }, { DPoP }),
    (err) => err instanceof client.ResponseBodyError && err.error === 'invalid_authorization_details',
    'a refresh asking for a detail outside the grant is refused with invalid_authorization_details',
  )

  // A type the server doesn't know is refused when it is pushed.
  await assert.rejects(
    client.buildAuthorizationUrlWithPAR(
      config, { ...request, authorization_details: JSON.stringify([{ type: 'unknown_type' }]) }, { DPoP }),
    (err) => err instanceof client.ResponseBodyError && err.error === 'invalid_authorization_details',
    'an unknown authorization details type is refused with invalid_authorization_details',
  )
}

export async function richAuthorizationJAR(run) {
  const clientId = 'fapigo-ms-pkjwt-dpop'
  const key = await signingKey(run, clientId)
  const config = await discover(urls.asMessageSigning, clientId, undefined, client.PrivateKeyJwt(key), run.fetch)
  client.useJwtResponseMode(config)
  const DPoP = client.getDPoPHandle(config, await client.randomDPoPKeyPair('PS256'))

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
    authorization_details: JSON.stringify(DETAILS),
  }, key)
  assert.deepEqual(claims(signed.searchParams.get('request')).authorization_details, DETAILS,
    'the request object carries the details as a JSON array')
  const authorizationURL = await client.buildAuthorizationUrlWithPAR(config, signed.searchParams, { DPoP })

  const callback = await approveConsent(run, urls.asMessageSigning, authorizationURL)
  const tokens = await client.authorizationCodeGrant(config, callback, {
    pkceCodeVerifier: codeVerifier,
    expectedState: state,
    expectedNonce: nonce,
    idTokenExpected: true,
  }, undefined, { DPoP })
  checkGranted(tokens, DETAILS, 'code exchange')

  const refreshed = await client.refreshTokenGrant(config, tokens.refresh_token, undefined, { DPoP })
  checkGranted(refreshed, DETAILS, 'refresh')
}
