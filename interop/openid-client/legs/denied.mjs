// Legs 20-23: the user says no. A correct client meets these outcomes,
// and each is one openid-client must read from FAPIgo's server as a
// denial, not as a failure of the protocol.
//
// Leg 20: the user denies consent in the authorization code flow. The
// redirect back carries error=access_denied with the issuer (RFC 9207),
// and openid-client reports the authorization response's error.
//
// Leg 21: the same under Message Signing, where the error comes inside
// the signed JARM response, which openid-client verifies first.
//
// Leg 22: the user denies a CIBA request on their device. The poll that
// follows is answered access_denied (CIBA Core §11).
//
// Leg 23: the same in ping mode: the server pings the client about a
// denial as it does about an approval (CIBA Core §10.2), and the token
// request the ping prompts is answered access_denied.
import assert from 'node:assert/strict'
import * as client from 'openid-client'

import { denyBackchannel, denyConsent, discover, signingKey, urls } from '../lib/harness.mjs'
import { cibaClient, pingFlow, signedAuthenticationRequest } from './ciba-common.mjs'

const accessDenied = (kind) => (err) => err instanceof kind && err.error === 'access_denied'

export async function consentDenied(run) {
  const clientId = 'fapigo-sp-pkjwt-dpop'
  const config = await discover(urls.as, clientId, undefined, client.PrivateKeyJwt(await signingKey(run, clientId)), run.fetch)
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

  const callback = await denyConsent(run, urls.as, authorizationURL)
  assert.equal(callback.searchParams.get('error'), 'access_denied', 'the redirect carries access_denied')
  assert.equal(callback.searchParams.get('iss'), urls.as, 'the error response names the issuer (RFC 9207)')
  assert.equal(callback.searchParams.get('state'), state, 'the error response returns the state')
  assert.equal(callback.searchParams.get('code'), null, 'no code beside the error')
  await assert.rejects(
    client.authorizationCodeGrant(config, callback, {
      pkceCodeVerifier: codeVerifier,
      expectedState: state,
      expectedNonce: nonce,
      idTokenExpected: true,
    }, undefined, { DPoP }),
    accessDenied(client.AuthorizationResponseError),
    'openid-client reports the denial as the authorization response\'s error',
  )
}

export async function consentDeniedJARM(run) {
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
  }, key)
  const authorizationURL = await client.buildAuthorizationUrlWithPAR(config, signed.searchParams, { DPoP })

  const callback = await denyConsent(run, urls.asMessageSigning, authorizationURL)
  assert.ok(callback.searchParams.get('response'), 'the denial is a JARM JWT')
  assert.equal(callback.searchParams.get('error'), null, 'no bare error next to the JARM response')
  await assert.rejects(
    client.authorizationCodeGrant(config, callback, {
      pkceCodeVerifier: codeVerifier,
      expectedState: state,
      expectedNonce: nonce,
      idTokenExpected: true,
    }, undefined, { DPoP }),
    accessDenied(client.AuthorizationResponseError),
    'openid-client verifies the JARM response and reports the denial in it',
  )
}

export async function cibaPollDenied(run) {
  const { config, key } = await cibaClient(run, 'fapigo-ciba-poll-pkjwt')
  const request = await signedAuthenticationRequest(config, key)
  const authReq = await client.initiateBackchannelAuthentication(config, { request })
  assert.ok(authReq.auth_req_id)

  await denyBackchannel(run, authReq.auth_req_id)
  await assert.rejects(
    client.pollBackchannelAuthenticationGrant(config, authReq),
    accessDenied(client.ResponseBodyError),
    'the poll after the denial is answered access_denied',
  )
}

export function cibaPingDenied(run) {
  return pingFlow(run, 'fapigo-ciba-ping-pkjwt', denyBackchannel, (config, authReq) => assert.rejects(
    client.pollBackchannelAuthenticationGrant(config, authReq),
    accessDenied(client.ResponseBodyError),
    'the token request after the ping is answered access_denied',
  ))
}
