// Writes this run's oidc-provider client registrations and the Go
// driver's configuration into the work directory the runner created.
//
//   node setup.mjs <work-dir>
//
// Every private_key_jwt client gets a fresh ES256 key pair, generated
// here, or a PS256, Ed25519, ML-DSA-65 or ML-DSA-87 one for the clients
// that sign with them: the public half is registered with the provider,
// the private half goes to the driver as a PKCS #8 PEM file. The four
// ML-DSA legs are skipped on a Node.js without ML-DSA, whose provider
// has none. The mTLS clients' certificates come from the runner's
// openssl step (<work-dir>/certs).
// Nothing written here is committed: the work directory is a mktemp
// directory the runner deletes on exit.
import { generateKeyPairSync, X509Certificate } from 'node:crypto'
import { mkdirSync, readFileSync, writeFileSync } from 'node:fs'
import { join } from 'node:path'

import {
  mldsaUnsupported, ports, urls, userApproves,
  ACCOUNT_ID, ACCOUNTS_RESOURCE, ACCOUNTS_SCOPE, DENIED_CLIENTS, PAYMENT_TYPE,
} from './lib/env.mjs'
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
// Variants append what differs, as -pairwise does (AGENTS.md): ID tokens
// signed with ES384, ES512, ML-DSA-65 or ML-DSA-87, and Message Signing
// clients signing with ML-DSA-65 or ML-DSA-87, beyond FAPI 2.0.
const spPkjwtDpopES384 = 'fapigo-sp-pkjwt-dpop-es384'
const spPkjwtDpopES512 = 'fapigo-sp-pkjwt-dpop-es512'
const spPkjwtDpopMLDSA65 = 'fapigo-sp-pkjwt-dpop-mldsa65'
const msPkjwtDpopMLDSA65 = 'fapigo-ms-pkjwt-dpop-mldsa65'
const spPkjwtDpopMLDSA87 = 'fapigo-sp-pkjwt-dpop-mldsa87'
const msPkjwtDpopMLDSA87 = 'fapigo-ms-pkjwt-dpop-mldsa87'
// Within FAPI 2.0: ID tokens signed with EdDSA, under that name or RFC
// 9864's Ed25519, and Message Signing clients signing with PS256 or an
// Ed25519 key under either name.
const spPkjwtDpopEdDSA = 'fapigo-sp-pkjwt-dpop-eddsa'
const spPkjwtDpopEd25519 = 'fapigo-sp-pkjwt-dpop-ed25519'
const msPkjwtDpopPS256 = 'fapigo-ms-pkjwt-dpop-ps256'
const msPkjwtDpopEdDSA = 'fapigo-ms-pkjwt-dpop-eddsa'
const msPkjwtDpopEd25519 = 'fapigo-ms-pkjwt-dpop-ed25519'
// The clients the test user refuses.
const [spPkjwtDpopDenied, msPkjwtDpopDenied] = DENIED_CLIENTS
// The clients that ask for authorization details (RFC 9396).
const spPkjwtDpopRAR = 'fapigo-sp-pkjwt-dpop-rar'
const msPkjwtDpopRAR = 'fapigo-ms-pkjwt-dpop-rar'
const mldsaSkip = await mldsaUnsupported()

// The redirect URI is never served: the driver stops following
// redirects when one reaches it and hands its query to the client.
const redirectURI = `${urls.driver}/cb`
const notificationEndpoint = `${urls.driver}/ciba-notify`
const cibaGrant = 'urn:openid:params:grant-type:ciba'

// keyPairFor generates a key pair for alg: P-256 for ES256, 2048-bit
// RSA for PS256, Ed25519 for EdDSA and Ed25519, the two names of its
// signatures, or ML-DSA-65 or ML-DSA-87.
function keyPairFor(alg) {
  switch (alg) {
    case 'ES256':
      return generateKeyPairSync('ec', { namedCurve: 'P-256' })
    case 'PS256':
      return generateKeyPairSync('rsa', { modulusLength: 2048 })
    case 'EdDSA':
    case 'Ed25519':
      return generateKeyPairSync('ed25519')
    default:
      return generateKeyPairSync(alg.toLowerCase())
  }
}

// signingKey writes a fresh private key for alg for the driver and
// returns the client's JWKS for the provider.
function signingKey(clientId, alg = 'ES256') {
  const { publicKey, privateKey } = keyPairFor(alg)
  const file = join(keysDir, `${clientId}.key`)
  writeFileSync(file, privateKey.export({ format: 'pem', type: 'pkcs8' }), { mode: 0o600 })
  const kid = `${clientId}-key1`
  const jwk = { ...publicKey.export({ format: 'jwk' }), kid, alg, use: 'sig' }
  return { file, kid, alg, jwks: { keys: [jwk] } }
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
// and four more authorization code legs ES384, ES512, ML-DSA-65 and
// ML-DSA-87.
const idTokenAlg = {
  [spPkjwtDpop]: 'ES256',
  [spPkjwtDpopES384]: 'ES384',
  [spPkjwtDpopES512]: 'ES512',
  [spPkjwtDpopMLDSA65]: 'ML-DSA-65',
  [spPkjwtDpopMLDSA87]: 'ML-DSA-87',
  [spPkjwtDpopEdDSA]: 'EdDSA',
  [spPkjwtDpopEd25519]: 'Ed25519',
  [spPkjwtDpopDenied]: 'ES256',
  [spMtlsMtls]: 'PS256',
  [msPkjwtDpop]: 'ES256',
  [msPkjwtDpopMLDSA65]: 'ES256',
  [msPkjwtDpopMLDSA87]: 'ES256',
  [msPkjwtDpopPS256]: 'ES256',
  [msPkjwtDpopEdDSA]: 'ES256',
  [msPkjwtDpopEd25519]: 'ES256',
  [msPkjwtDpopDenied]: 'ES256',
  [spPkjwtDpopRAR]: 'ES256',
  [msPkjwtDpopRAR]: 'ES256',
  [cibaPollPkjwt]: 'ES256',
  [cibaPingPkjwt]: 'PS256',
}

const tls = (name) => ({ cert_file: join(certs, `${name}.crt`), key_file: join(certs, `${name}.key`) })

const codeDpopKey = signingKey(spPkjwtDpop)
const extensionKeys = {
  [spPkjwtDpopEdDSA]: signingKey(spPkjwtDpopEdDSA),
  [spPkjwtDpopEd25519]: signingKey(spPkjwtDpopEd25519),
  [spPkjwtDpopES384]: signingKey(spPkjwtDpopES384),
  [spPkjwtDpopES512]: signingKey(spPkjwtDpopES512),
  ...(!mldsaSkip && {
    [spPkjwtDpopMLDSA65]: signingKey(spPkjwtDpopMLDSA65),
    [spPkjwtDpopMLDSA87]: signingKey(spPkjwtDpopMLDSA87),
  }),
}
const msKey = signingKey(msPkjwtDpop)
const msMLDSA65Key = mldsaSkip ? undefined : signingKey(msPkjwtDpopMLDSA65, 'ML-DSA-65')
const msMLDSA87Key = mldsaSkip ? undefined : signingKey(msPkjwtDpopMLDSA87, 'ML-DSA-87')
// The Message Signing clients that sign with FAPI 2.0's other
// algorithms, by leg name.
const msSigningKeys = {
  'message-signing-ps256': [msPkjwtDpopPS256, signingKey(msPkjwtDpopPS256, 'PS256')],
  'message-signing-eddsa': [msPkjwtDpopEdDSA, signingKey(msPkjwtDpopEdDSA, 'EdDSA')],
  'message-signing-ed25519': [msPkjwtDpopEd25519, signingKey(msPkjwtDpopEd25519, 'Ed25519')],
}
const codeDeniedKey = signingKey(spPkjwtDpopDenied)
const msDeniedKey = signingKey(msPkjwtDpopDenied)
const codeRARKey = signingKey(spPkjwtDpopRAR)
const msRARKey = signingKey(msPkjwtDpopRAR)

// What the Rich Authorization Requests legs ask for: two payments, one
// the test user approves and one above their limit, which they leave
// out. The token responses must carry the first alone. The provider
// wants a resource indicator beside authorization details.
const payments = ['25.00', '500.00'].map((amount) => ({
  type: PAYMENT_TYPE,
  actions: ['initiate'],
  instructedAmount: { currency: 'EUR', amount },
}))
const approvedPayments = payments.filter(userApproves)
if (approvedPayments.length === 0 || approvedPayments.length === payments.length) {
  throw new Error('the test user must approve some of the requested payments and not others')
}
const richAuthorization = {
  authorization_details: payments,
  granted_authorization_details: approvedPayments,
  resource: [ACCOUNTS_RESOURCE],
}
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

// messageSigningClient is the Message Signing client clientId, signing
// its client assertions and request objects with key's algorithm.
const messageSigningClient = (clientId, key) => ({
  ...codeClient,
  client_id: clientId,
  id_token_signed_response_alg: idTokenAlg[clientId],
  token_endpoint_auth_method: 'private_key_jwt',
  token_endpoint_auth_signing_alg: key.alg,
  dpop_bound_access_tokens: true,
  require_signed_request_object: true,
  request_object_signing_alg: key.alg,
  authorization_signed_response_alg: 'ES256',
  jwks: key.jwks,
})

const providerClients = [
  codeDpopClient(spPkjwtDpop, codeDpopKey),
  ...Object.entries(extensionKeys).map(([clientId, key]) => codeDpopClient(clientId, key)),
  {
    ...codeClient,
    client_id: spMtlsMtls,
    id_token_signed_response_alg: idTokenAlg[spMtlsMtls],
    token_endpoint_auth_method: 'self_signed_tls_client_auth',
    tls_client_certificate_bound_access_tokens: true,
    jwks: certificateJWKS(join(certs, 'client-mtls.crt')),
  },
  messageSigningClient(msPkjwtDpop, msKey),
  ...(msMLDSA65Key ? [messageSigningClient(msPkjwtDpopMLDSA65, msMLDSA65Key)] : []),
  ...(msMLDSA87Key ? [messageSigningClient(msPkjwtDpopMLDSA87, msMLDSA87Key)] : []),
  ...Object.values(msSigningKeys).map(([clientId, key]) => messageSigningClient(clientId, key)),
  codeDpopClient(spPkjwtDpopDenied, codeDeniedKey),
  messageSigningClient(msPkjwtDpopDenied, msDeniedKey),
  { ...codeDpopClient(spPkjwtDpopRAR, codeRARKey), authorization_details_types: [PAYMENT_TYPE] },
  { ...messageSigningClient(msPkjwtDpopRAR, msRARKey), authorization_details_types: [PAYMENT_TYPE] },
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
  ciba_denial_url: `${urls.op}/harness/ciba-deny`,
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
      `code-pkjwt-dpop-${clientId.slice(spPkjwtDpop.length + 1)}`,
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
    'message-signing-mldsa65': msMLDSA65Key
      ? {
          client_id: msPkjwtDpopMLDSA65,
          id_token_signed_response_alg: idTokenAlg[msPkjwtDpopMLDSA65],
          redirect_uri: redirectURI,
          signing_key_file: msMLDSA65Key.file,
          signing_key_id: msMLDSA65Key.kid,
          signing_alg: 'ML-DSA-65',
          scope: ['openid', 'offline_access'],
          prompt: ['consent'],
        }
      : { skip: mldsaSkip },
    'message-signing-mldsa87': msMLDSA87Key
      ? {
          client_id: msPkjwtDpopMLDSA87,
          id_token_signed_response_alg: idTokenAlg[msPkjwtDpopMLDSA87],
          redirect_uri: redirectURI,
          signing_key_file: msMLDSA87Key.file,
          signing_key_id: msMLDSA87Key.kid,
          signing_alg: 'ML-DSA-87',
          scope: ['openid', 'offline_access'],
          prompt: ['consent'],
        }
      : { skip: mldsaSkip },
    ...(mldsaSkip && {
      'code-pkjwt-dpop-mldsa65': { skip: mldsaSkip },
      'code-pkjwt-dpop-mldsa87': { skip: mldsaSkip },
    }),
    // The client signs its client assertions, request object and DPoP
    // proofs with its key's algorithm.
    ...Object.fromEntries(Object.entries(msSigningKeys).map(([leg, [clientId, key]]) => [leg, {
      client_id: clientId,
      id_token_signed_response_alg: idTokenAlg[clientId],
      redirect_uri: redirectURI,
      signing_key_file: key.file,
      signing_key_id: key.kid,
      signing_alg: key.alg,
      dpop_signing_alg: key.alg,
      scope: ['openid', 'offline_access'],
      prompt: ['consent'],
    }])),
    // Leg 1's client, which then revokes its refresh token.
    revocation: {
      client_id: spPkjwtDpop,
      id_token_signed_response_alg: idTokenAlg[spPkjwtDpop],
      redirect_uri: redirectURI,
      signing_key_file: codeDpopKey.file,
      signing_key_id: codeDpopKey.kid,
      scope: ['openid', 'offline_access'],
      prompt: ['consent'],
    },
    // Leg 2's client, which revokes with its certificate, at the
    // revocation endpoint's mTLS alias.
    'revocation-mtls': {
      client_id: spMtlsMtls,
      id_token_signed_response_alg: idTokenAlg[spMtlsMtls],
      redirect_uri: redirectURI,
      tls_client: tls('client-mtls'),
      scope: ['openid', 'offline_access'],
      prompt: ['consent'],
    },
    'consent-denied': {
      client_id: spPkjwtDpopDenied,
      id_token_signed_response_alg: idTokenAlg[spPkjwtDpopDenied],
      redirect_uri: redirectURI,
      signing_key_file: codeDeniedKey.file,
      signing_key_id: codeDeniedKey.kid,
      scope: ['openid', 'offline_access'],
      prompt: ['consent'],
    },
    'message-signing-denied': {
      client_id: msPkjwtDpopDenied,
      id_token_signed_response_alg: idTokenAlg[msPkjwtDpopDenied],
      redirect_uri: redirectURI,
      signing_key_file: msDeniedKey.file,
      signing_key_id: msDeniedKey.kid,
      scope: ['openid', 'offline_access'],
      prompt: ['consent'],
    },
    'code-pkjwt-dpop-rar': {
      client_id: spPkjwtDpopRAR,
      id_token_signed_response_alg: idTokenAlg[spPkjwtDpopRAR],
      redirect_uri: redirectURI,
      signing_key_file: codeRARKey.file,
      signing_key_id: codeRARKey.kid,
      scope: ['openid', 'offline_access'],
      prompt: ['consent'],
      ...richAuthorization,
    },
    'message-signing-rar': {
      client_id: msPkjwtDpopRAR,
      id_token_signed_response_alg: idTokenAlg[msPkjwtDpopRAR],
      redirect_uri: redirectURI,
      signing_key_file: msRARKey.file,
      signing_key_id: msRARKey.kid,
      scope: ['openid', 'offline_access'],
      prompt: ['consent'],
      ...richAuthorization,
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
// The CIBA clients again, for the legs where the user refuses.
driver.legs['ciba-poll-denied'] = driver.legs['ciba-poll']
driver.legs['ciba-ping-denied'] = driver.legs['ciba-ping']

writeFileSync(join(workDir, 'op-clients.json'), JSON.stringify(providerClients, null, 2))
writeFileSync(join(workDir, 'driver.json'), JSON.stringify(driver, null, 2))
console.log(`setup: wrote ${providerClients.length} client registrations and the driver configuration to ${workDir}`)
