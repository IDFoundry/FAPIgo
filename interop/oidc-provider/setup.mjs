// Writes this run's oidc-provider client registrations and the Go
// driver's configuration into the work directory the runner created.
//
//   node setup.mjs <work-dir>
//
// Every private_key_jwt client gets a fresh ES256 key pair, generated
// here: the public half is registered with the provider, the private
// half goes to the driver as a PKCS #8 PEM file. The mTLS clients'
// certificates come from the runner's openssl step (<work-dir>/certs).
// Nothing written here is committed: the work directory is a mktemp
// directory the runner deletes on exit.
import { generateKeyPairSync, X509Certificate } from 'node:crypto'
import { mkdirSync, readFileSync, writeFileSync } from 'node:fs'
import { join } from 'node:path'

import { ports, urls, ACCOUNT_ID, ACCOUNTS_RESOURCE, ACCOUNTS_SCOPE } from './lib/env.mjs'
import { workDirFromArgs } from './lib/workdir.mjs'

const workDir = workDirFromArgs('node setup.mjs <work-dir>')
const certs = join(workDir, 'certs')
const keysDir = join(workDir, 'keys')
mkdirSync(keysDir, { mode: 0o700 })

// Aliases follow AGENTS.md's fapigo-{family}-{axis1}-{axis2} convention.
const spPkjwtDpop = 'fapigo-sp-pkjwt-dpop'
const spMtlsMtls = 'fapigo-sp-mtls-mtls'
const msPkjwtDpop = 'fapigo-ms-pkjwt-dpop'
const spCcPkjwtDpop = 'fapigo-sp-cc-pkjwt-dpop'
const cibaPollPkjwt = 'fapigo-ciba-poll-pkjwt'
const cibaPingPkjwt = 'fapigo-ciba-ping-pkjwt'
// Variants of spPkjwtDpop append what differs, as -pairwise does
// (AGENTS.md): ID tokens signed with ES384 or ES512, beyond FAPI 2.0.
const spPkjwtDpopES384 = 'fapigo-sp-pkjwt-dpop-es384'
const spPkjwtDpopES512 = 'fapigo-sp-pkjwt-dpop-es512'

// The redirect URI is never served: the driver stops following
// redirects when one reaches it and hands its query to the client.
const redirectURI = `${urls.driver}/cb`
const notificationEndpoint = `${urls.driver}/ciba-notify`
const cibaGrant = 'urn:openid:params:grant-type:ciba'

// signingKey writes a fresh ES256 private key for the driver and
// returns the client's JWKS for the provider.
function signingKey(clientId) {
  const { publicKey, privateKey } = generateKeyPairSync('ec', { namedCurve: 'P-256' })
  const file = join(keysDir, `${clientId}.key`)
  writeFileSync(file, privateKey.export({ format: 'pem', type: 'pkcs8' }), { mode: 0o600 })
  const kid = `${clientId}-key1`
  const jwk = { ...publicKey.export({ format: 'jwk' }), kid, alg: 'ES256', use: 'sig' }
  return { file, kid, jwks: { keys: [jwk] } }
}

// certificateJWKS registers a self-signed certificate for
// self_signed_tls_client_auth (RFC 8705 §2.2): the provider matches the
// presented certificate against the x5c of the registered keys.
function certificateJWKS(certFile) {
  const cert = new X509Certificate(readFileSync(certFile))
  const jwk = { ...cert.publicKey.export({ format: 'jwk' }), x5c: [cert.raw.toString('base64')] }
  return { keys: [jwk] }
}

// The ID token signing algorithm each client registers
// (id_token_signed_response_alg). The provider advertises ES256 and
// PS256, so NewFromDiscovery can't pick one on its own: the driver is
// told the registered one, as an integrator configures it from their
// registration. One authorization code leg and one CIBA leg take PS256,
// and two more authorization code legs ES384 and ES512.
const idTokenAlg = {
  [spPkjwtDpop]: 'ES256',
  [spPkjwtDpopES384]: 'ES384',
  [spPkjwtDpopES512]: 'ES512',
  [spMtlsMtls]: 'PS256',
  [msPkjwtDpop]: 'ES256',
  [cibaPollPkjwt]: 'ES256',
  [cibaPingPkjwt]: 'PS256',
}

const tls = (name) => ({ cert_file: join(certs, `${name}.crt`), key_file: join(certs, `${name}.key`) })

const codeDpopKey = signingKey(spPkjwtDpop)
const extensionKeys = {
  [spPkjwtDpopES384]: signingKey(spPkjwtDpopES384),
  [spPkjwtDpopES512]: signingKey(spPkjwtDpopES512),
}
const msKey = signingKey(msPkjwtDpop)
const ccKey = signingKey(spCcPkjwtDpop)
const cibaPollKey = signingKey(cibaPollPkjwt)
const cibaPingKey = signingKey(cibaPingPkjwt)

const codeClient = {
  grant_types: ['authorization_code', 'refresh_token'],
  response_types: ['code'],
  redirect_uris: [redirectURI],
  scope: 'openid offline_access',
}

// codeDpopClient is the private_key_jwt + DPoP authorization code
// client clientId, with key as its keys.
const codeDpopClient = (clientId, key) => ({
  ...codeClient,
  client_id: clientId,
  id_token_signed_response_alg: idTokenAlg[clientId],
  token_endpoint_auth_method: 'private_key_jwt',
  token_endpoint_auth_signing_alg: 'ES256',
  dpop_bound_access_tokens: true,
  jwks: key.jwks,
})

const providerClients = [
  codeDpopClient(spPkjwtDpop, codeDpopKey),
  codeDpopClient(spPkjwtDpopES384, extensionKeys[spPkjwtDpopES384]),
  codeDpopClient(spPkjwtDpopES512, extensionKeys[spPkjwtDpopES512]),
  {
    ...codeClient,
    client_id: spMtlsMtls,
    id_token_signed_response_alg: idTokenAlg[spMtlsMtls],
    token_endpoint_auth_method: 'self_signed_tls_client_auth',
    tls_client_certificate_bound_access_tokens: true,
    jwks: certificateJWKS(join(certs, 'client-mtls.crt')),
  },
  {
    ...codeClient,
    client_id: msPkjwtDpop,
    id_token_signed_response_alg: idTokenAlg[msPkjwtDpop],
    token_endpoint_auth_method: 'private_key_jwt',
    token_endpoint_auth_signing_alg: 'ES256',
    dpop_bound_access_tokens: true,
    require_signed_request_object: true,
    request_object_signing_alg: 'ES256',
    authorization_signed_response_alg: 'ES256',
    jwks: msKey.jwks,
  },
  {
    client_id: spCcPkjwtDpop,
    grant_types: ['client_credentials'],
    response_types: [],
    redirect_uris: [],
    scope: ACCOUNTS_SCOPE,
    token_endpoint_auth_method: 'private_key_jwt',
    token_endpoint_auth_signing_alg: 'ES256',
    dpop_bound_access_tokens: true,
    jwks: ccKey.jwks,
  },
  ...[
    [cibaPollPkjwt, cibaPollKey, { backchannel_token_delivery_mode: 'poll' }],
    [cibaPingPkjwt, cibaPingKey, {
      backchannel_token_delivery_mode: 'ping',
      backchannel_client_notification_endpoint: notificationEndpoint,
    }],
  ].map(([clientId, key, delivery]) => ({
    client_id: clientId,
    id_token_signed_response_alg: idTokenAlg[clientId],
    grant_types: [cibaGrant],
    response_types: [],
    redirect_uris: [],
    scope: 'openid',
    token_endpoint_auth_method: 'private_key_jwt',
    token_endpoint_auth_signing_alg: 'ES256',
    backchannel_authentication_request_signing_alg: 'ES256',
    // FAPI-CIBA's sender constraint is mTLS (see AGENTS.md).
    tls_client_certificate_bound_access_tokens: true,
    jwks: key.jwks,
    ...delivery,
  })),
]

// The driver's configuration: the issuer, the trust anchor for the
// provider's TLS certificate, and one entry per leg. Generic over the
// server: nothing here is specific to oidc-provider except the CIBA
// approval hook's URL.
const driver = {
  issuer: urls.op,
  ca_file: join(certs, 'ca.crt'),
  subject: ACCOUNT_ID,
  ciba_login_hint: ACCOUNT_ID,
  ciba_approval_url: `${urls.op}/harness/ciba-approve`,
  notification: {
    listen_addr: `127.0.0.1:${ports.driver}`,
    ...tls('server'),
  },
  legs: {
    'code-pkjwt-dpop': {
      client_id: spPkjwtDpop,
      id_token_signed_response_alg: idTokenAlg[spPkjwtDpop],
      redirect_uri: redirectURI,
      signing_key_file: codeDpopKey.file,
      signing_key_id: codeDpopKey.kid,
      scope: ['openid', 'offline_access'],
      prompt: ['consent'],
    },
    ...Object.fromEntries(Object.entries(extensionKeys).map(([clientId, key]) => [
      `code-pkjwt-dpop-${idTokenAlg[clientId].toLowerCase()}`,
      {
        client_id: clientId,
        id_token_signed_response_alg: idTokenAlg[clientId],
        redirect_uri: redirectURI,
        signing_key_file: key.file,
        signing_key_id: key.kid,
        scope: ['openid', 'offline_access'],
        prompt: ['consent'],
      },
    ])),
    'code-mtls-mtls': {
      client_id: spMtlsMtls,
      id_token_signed_response_alg: idTokenAlg[spMtlsMtls],
      redirect_uri: redirectURI,
      tls_client: tls('client-mtls'),
      scope: ['openid', 'offline_access'],
      prompt: ['consent'],
    },
    'message-signing': {
      client_id: msPkjwtDpop,
      id_token_signed_response_alg: idTokenAlg[msPkjwtDpop],
      redirect_uri: redirectURI,
      signing_key_file: msKey.file,
      signing_key_id: msKey.kid,
      scope: ['openid', 'offline_access'],
      prompt: ['consent'],
    },
    'client-credentials': {
      client_id: spCcPkjwtDpop,
      signing_key_file: ccKey.file,
      signing_key_id: ccKey.kid,
      scope: [ACCOUNTS_SCOPE],
      resource: [ACCOUNTS_RESOURCE],
    },
    'ciba-poll': {
      client_id: cibaPollPkjwt,
      id_token_signed_response_alg: idTokenAlg[cibaPollPkjwt],
      signing_key_file: cibaPollKey.file,
      signing_key_id: cibaPollKey.kid,
      tls_client: tls('client-ciba'),
      scope: ['openid'],
    },
    'ciba-ping': {
      client_id: cibaPingPkjwt,
      id_token_signed_response_alg: idTokenAlg[cibaPingPkjwt],
      signing_key_file: cibaPingKey.file,
      signing_key_id: cibaPingKey.kid,
      tls_client: tls('client-ciba'),
      scope: ['openid'],
    },
  },
}

writeFileSync(join(workDir, 'op-clients.json'), JSON.stringify(providerClients, null, 2))
writeFileSync(join(workDir, 'driver.json'), JSON.stringify(driver, null, 2))
console.log(`setup: wrote ${providerClients.length} client registrations and the driver configuration to ${workDir}`)
