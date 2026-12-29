// Legs 7-13: what FAPIgo's crypto-agility work adds beyond FAPI 2.0's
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
//
// Each of those four legs also checks every ID token's at_hash itself
// (atHash in lib/harness.mjs): the authorization code flow's at_hash is
// one openid-client doesn't check.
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
import { webcrypto } from 'node:crypto'

import { header, urls } from '../lib/harness.mjs'
import { clientSignsWith, idTokenSignedWith, signIn } from './signing-common.mjs'

// clientIDFor is the interop client registered for alg, with suffix.
function clientIDFor(alg, suffix = '') {
  return `fapigo-sp-pkjwt-dpop-${alg.toLowerCase().replaceAll('-', '')}${suffix}`
}

const idToken = (alg) => idTokenSignedWith(alg, urls.asExtension, clientIDFor(alg))

export const idTokenES384 = idToken('ES384')
export const idTokenES512 = idToken('ES512')
export const idTokenMLDSA65 = idToken('ML-DSA-65')
export const idTokenMLDSA87 = idToken('ML-DSA-87')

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

// The client's ID tokens and DPoP proofs stay ES256.
const clientSigns = (alg) => clientSignsWith(alg, { issuer: urls.asExtension, clientId: clientIDFor(alg, '-signing') })

export const clientSignsMLDSA65 = clientSigns('ML-DSA-65')
export const clientSignsMLDSA87 = clientSigns('ML-DSA-87')

export async function unusedAKPKey(run) {
  const res = await run.fetch(`${urls.asAKP}/jwks`)
  assert.equal(res.status, 200, 'JWKS fetched')
  const { keys } = await res.json()
  assert.ok(keys.some((k) => k.kty === 'AKP' && k.alg === 'ML-DSA-65'), 'the JWKS holds an ML-DSA-65 AKP key')

  const { tokens } = await signIn(run, urls.asAKP, 'fapigo-sp-pkjwt-dpop-akp')
  assert.equal(header(tokens.id_token).alg, 'ES256', 'ID token signed with ES256')
}
