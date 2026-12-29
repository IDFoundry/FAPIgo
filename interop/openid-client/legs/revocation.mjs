// Legs 18 and 19: token revocation (RFC 7009). openid-client revokes a
// refresh token at the revocation endpoint the server advertises, and
// then meets what a client whose tokens were revoked meets: the refresh
// token is refused with invalid_grant, and the access token issued with
// it no longer opens the resource, since revoking a refresh token ends
// the grant it came from (RFC 7009 §2.1).
//
// Leg 18 authenticates with private_key_jwt. Leg 19 authenticates with
// its certificate (self_signed_tls_client_auth), so openid-client calls
// the revocation endpoint's mtls_endpoint_aliases entry.
import assert from 'node:assert/strict'
import * as client from 'openid-client'

import { approveConsent, discover, urls } from '../lib/harness.mjs'
import { signIn } from './signing-common.mjs'

// revokeAndCheck revokes tokens' refresh token, then checks that a
// refresh is refused and that the resource refuses the access token it
// accepted before.
async function revokeAndCheck(config, tokens, accounts, options) {
  const get = () => client.fetchProtectedResource(config, tokens.access_token, accounts, 'GET', undefined, undefined, options)
  const before = await get()
  assert.equal(before.status, 200, 'the access token opens the resource before the revocation')
  await before.body?.cancel()

  await client.tokenRevocation(config, tokens.refresh_token, { token_type_hint: 'refresh_token' })

  await assert.rejects(
    client.refreshTokenGrant(config, tokens.refresh_token, undefined, options),
    (err) => err instanceof client.ResponseBodyError && err.error === 'invalid_grant',
    'a refresh with the revoked token is refused with invalid_grant',
  )
  // A 401 that isn't a DPoP nonce challenge reaches the caller as an
  // error carrying the response.
  const after = await get().then((res) => res, (err) => err.response ?? Promise.reject(err))
  assert.equal(after.status, 401, 'the resource refuses the revoked grant\'s access token')
  await after.body?.cancel()

  // Revoking it again is answered the same way (RFC 7009 §2.2).
  await client.tokenRevocation(config, tokens.refresh_token)
}

export async function revocation(run) {
  const { config, DPoP, tokens } = await signIn(run, urls.as, 'fapigo-sp-pkjwt-dpop')
  assert.equal(config.serverMetadata().revocation_endpoint, `${urls.as}/revoke`, 'the server advertises its revocation endpoint')
  await revokeAndCheck(config, tokens, new URL(`${urls.as}/accounts`), { DPoP })
}

export async function revocationMTLS(run) {
  const clientId = 'fapigo-sp-mtls-mtls'
  const config = await discover(urls.as, clientId, { use_mtls_endpoint_aliases: true }, client.TlsClientAuth(), run.mtlsFetch('client-mtls'))
  assert.equal(config.serverMetadata().mtls_endpoint_aliases?.revocation_endpoint, `${urls.asMTLS}/revoke`, 'the server advertises the revocation endpoint\'s mTLS alias')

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
  })
  const callback = await approveConsent(run, urls.as, authorizationURL)
  const tokens = await client.authorizationCodeGrant(config, callback, {
    pkceCodeVerifier: codeVerifier,
    expectedState: state,
    expectedNonce: nonce,
    idTokenExpected: true,
  })
  await revokeAndCheck(config, tokens, new URL(`${urls.asMTLS}/accounts`))
}
