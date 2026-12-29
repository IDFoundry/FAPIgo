// The interop legs, each a named node:test case reporting pass/fail on
// its own. The runner (interop/run-openid-client.sh) has already
// started conformance-as and written this run's configuration.
//
//   node --test-reporter=spec run.mjs <work-dir>
import { test } from 'node:test'

import { loadRun } from './lib/harness.mjs'
import { workDirFromArgs } from './lib/workdir.mjs'
import authorizationCodeDPoP from './legs/authorization-code-dpop.mjs'
import authorizationCodeMTLS from './legs/authorization-code-mtls.mjs'
import messageSigning from './legs/message-signing.mjs'
import clientCredentials from './legs/client-credentials.mjs'
import cibaPoll from './legs/ciba-poll.mjs'
import cibaPing from './legs/ciba-ping.mjs'
import { clientSignsMLDSA65, clientSignsMLDSA87, idTokenES384, idTokenES512, idTokenMLDSA65, idTokenMLDSA87, mldsaUnsupported, unusedAKPKey } from './legs/extension-algorithms.mjs'
import { clientSignsEd25519, idTokenEd25519, idTokenEdDSA, idTokenPS256 } from './legs/fapi2-algorithms.mjs'
import { revocation, revocationMTLS } from './legs/revocation.mjs'
import { cibaPingDenied, cibaPollDenied, consentDenied, consentDeniedJARM } from './legs/denied.mjs'
import { richAuthorization, richAuthorizationJAR } from './legs/rich-authorization.mjs'

const run = loadRun(workDirFromArgs('node run.mjs <work-dir>'))

const legs = [
  ['1 authorization code + PAR + PKCE + private_key_jwt + DPoP, UserInfo, resource, refresh', authorizationCodeDPoP],
  ['2 authorization code + self_signed_tls_client_auth + certificate-bound tokens (mTLS aliases)', authorizationCodeMTLS],
  ['3 message signing: JAR via PAR + JARM + private_key_jwt + DPoP', messageSigning],
  ['4 client_credentials + private_key_jwt + DPoP, resource', clientCredentials],
  ['5 CIBA poll + private_key_jwt + certificate-bound tokens', cibaPoll],
  ['6 CIBA ping + private_key_jwt + certificate-bound tokens', cibaPing],
  ['7 authorization code + private_key_jwt + DPoP, ES384 ID tokens (code and refresh) with their at_hash', idTokenES384],
  ['8 authorization code + private_key_jwt + DPoP, ES512 ID tokens (code and refresh) with their at_hash', idTokenES512],
  ['9 authorization code + private_key_jwt + DPoP, an unused ML-DSA-65 (AKP) key in the JWKS', unusedAKPKey],
  ['10 authorization code + private_key_jwt + DPoP, ML-DSA-65 ID tokens (code and refresh) with their at_hash', idTokenMLDSA65, await mldsaUnsupported()],
  ['11 authorization code + JAR via PAR + private_key_jwt + DPoP, the client signing with ML-DSA-65 (client assertions and request object)', clientSignsMLDSA65, await mldsaUnsupported()],
  ['12 authorization code + private_key_jwt + DPoP, ML-DSA-87 ID tokens (code and refresh) with their at_hash', idTokenMLDSA87, await mldsaUnsupported('ML-DSA-87')],
  ['13 authorization code + JAR via PAR + private_key_jwt + DPoP, the client signing with ML-DSA-87 (client assertions and request object)', clientSignsMLDSA87, await mldsaUnsupported('ML-DSA-87')],
  ['14 authorization code + private_key_jwt + DPoP, PS256 ID tokens (code and refresh) with their at_hash', idTokenPS256],
  ['15 authorization code + private_key_jwt + DPoP, EdDSA ID tokens (code and refresh) with their at_hash', idTokenEdDSA],
  ['16 authorization code + private_key_jwt + DPoP, Ed25519 ID tokens (code and refresh) with their at_hash', idTokenEd25519],
  ['17 authorization code + JAR via PAR + private_key_jwt + DPoP, the client signing with an Ed25519 key (client assertions, request object and DPoP proofs)', clientSignsEd25519],
  ['18 token revocation + private_key_jwt: the refresh token and the grant\'s access token are then refused', revocation],
  ['19 token revocation + self_signed_tls_client_auth (mTLS alias): the refresh token and the grant\'s access token are then refused', revocationMTLS],
  ['20 authorization code: the user denies consent', consentDenied],
  ['21 message signing: the user denies consent, the error in a JARM response', consentDeniedJARM],
  ['22 CIBA poll: the user denies the request', cibaPollDenied],
  ['23 CIBA ping: the user denies the request, and the server pings', cibaPingDenied],
  // 24 is the huskarl suite's alone.
  ['25 authorization code + PAR with authorization_details (RFC 9396): granted, narrowed by a refresh, an unknown type refused', richAuthorization],
  ['26 message signing: authorization_details in a signed request object', richAuthorizationJAR],
]

for (const [name, leg, skip] of legs) {
  test(name, { timeout: 60_000, skip }, () => leg(run))
}
