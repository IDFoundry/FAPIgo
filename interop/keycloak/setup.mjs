// Configures the running Keycloak for this interop run through its
// admin REST API, and writes the Go driver's configuration into the work
// directory the runner created.
//
//   node setup.mjs <work-dir>
//
// Needs Node.js only (no npm packages). The runner exports the bootstrap
// administrator's credentials (KC_BOOTSTRAP_ADMIN_USERNAME and
// KC_BOOTSTRAP_ADMIN_PASSWORD) and NODE_EXTRA_CA_CERTS for the run's
// test CA.
//
// The realm is built in the order an administrator would: realm settings
// and the test user, the clients, and the client policies that put each
// client under Keycloak's own FAPI 2.0 client profiles, whose executors
// then check (and, where they auto-configure, adjust) every client. What
// Keycloak signs is left to those profiles, which choose PS256 with the
// realm's RSA key, as a FAPI 2.0 deployment of Keycloak would, except
// the ID tokens of two clients, which name ES384 and ES512. Every
// private_key_jwt client gets a fresh key pair, generated here, ES256
// except for the one that signs with PS256: the public half is
// registered with Keycloak, the private half goes to the driver as a
// PKCS #8 PEM file. Nothing written here is committed: the work
// directory is a mktemp directory the runner deletes on exit.
import { generateKeyPairSync, randomBytes } from 'node:crypto'
import { mkdirSync, writeFileSync } from 'node:fs'
import { join } from 'node:path'

import { workDirFromArgs } from '../oidc-provider/lib/workdir.mjs'
import { hostAddr, ports, urls, ACCOUNTS_SCOPE, REALM, USERNAME } from './lib/env.mjs'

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
// A Message Signing client signing with PS256, within FAPI 2.0.
const msPkjwtDpopPS256 = 'fapigo-ms-pkjwt-dpop-ps256'
// The clients the test user refuses, on Keycloak's consent page. They
// are clients of their own because Keycloak remembers a consent: a
// client the user has consented to gets no consent page again.
const spPkjwtDpopDenied = 'fapigo-sp-pkjwt-dpop-denied'
const msPkjwtDpopDenied = 'fapigo-ms-pkjwt-dpop-denied'

// The redirect URI is never served: the driver stops following
// redirects when one reaches it and hands its query to the client.
const redirectURI = `${urls.driver}/cb`
const password = randomBytes(18).toString('base64url')

// --- the admin REST API ---------------------------------------------------

async function adminToken() {
  const res = await fetch(`${urls.keycloak}/realms/master/protocol/openid-connect/token`, {
    method: 'POST',
    body: new URLSearchParams({
      grant_type: 'password',
      client_id: 'admin-cli',
      username: process.env.KC_BOOTSTRAP_ADMIN_USERNAME,
      password: process.env.KC_BOOTSTRAP_ADMIN_PASSWORD,
    }),
  })
  if (!res.ok) {
    throw new Error(`admin token: ${res.status} ${await res.text()}`)
  }
  return (await res.json()).access_token
}

const token = await adminToken()

async function admin(method, path, body) {
  const res = await fetch(`${urls.keycloak}/admin/realms${path}`, {
    method,
    headers: { authorization: `Bearer ${token}`, 'content-type': 'application/json' },
    body: body === undefined ? undefined : JSON.stringify(body),
  })
  if (!res.ok) {
    throw new Error(`${method} ${path}: ${res.status} ${await res.text()}`)
  }
  const text = await res.text()
  return text ? JSON.parse(text) : undefined
}

// --- the realm ------------------------------------------------------------

await admin('POST', '', {
  realm: REALM,
  enabled: true,
  // CIBA: poll by default (a ping client says so itself), login_hint is
  // the username, a one-minute request lifetime (the driver's limit) and
  // a one-second polling interval to keep the run short.
  attributes: {
    cibaBackchannelTokenDeliveryMode: 'poll',
    cibaExpiresIn: '60',
    cibaInterval: '1',
    cibaAuthRequestedUserHint: 'login_hint',
  },
  users: [{
    username: USERNAME,
    enabled: true,
    email: `${USERNAME}@example.com`,
    emailVerified: true,
    firstName: 'Interop',
    lastName: 'User',
    credentials: [{ type: 'password', value: password, temporary: false }],
  }],
})

// The scope the client_credentials client asks for.
await admin('POST', `/${REALM}/client-scopes`, {
  name: ACCOUNTS_SCOPE,
  protocol: 'openid-connect',
  attributes: { 'include.in.token.scope': 'true', 'display.on.consent.screen': 'false' },
})

// Each client carries an interop.profile attribute naming the client
// policy (below) it falls under.
const profileAttribute = 'interop.profile'

// --- the clients ----------------------------------------------------------

// signingKey writes a fresh private key for alg, ES256 (P-256) or
// PS256 (2048-bit RSA), for the driver and returns the client's JWKS
// for Keycloak.
function signingKey(clientId, alg = 'ES256') {
  const { publicKey, privateKey } = alg === 'PS256'
    ? generateKeyPairSync('rsa', { modulusLength: 2048 })
    : generateKeyPairSync('ec', { namedCurve: 'P-256' })
  const file = join(keysDir, `${clientId}.key`)
  writeFileSync(file, privateKey.export({ format: 'pem', type: 'pkcs8' }), { mode: 0o600 })
  const kid = `${clientId}-key1`
  const jwk = { ...publicKey.export({ format: 'jwk' }), kid, alg, use: 'sig' }
  return { file, kid, alg, jwks: { keys: [jwk] } }
}

const tls = (name) => ({ cert_file: join(certs, `${name}.crt`), key_file: join(certs, `${name}.key`) })

const codeDpopKey = signingKey(spPkjwtDpop)
const extensionKeys = {
  [spPkjwtDpopES384]: signingKey(spPkjwtDpopES384),
  [spPkjwtDpopES512]: signingKey(spPkjwtDpopES512),
}
const msKey = signingKey(msPkjwtDpop)
const msPS256Key = signingKey(msPkjwtDpopPS256, 'PS256')
const codeDeniedKey = signingKey(spPkjwtDpopDenied)
const msDeniedKey = signingKey(msPkjwtDpopDenied)
const ccKey = signingKey(spCcPkjwtDpop)
const cibaPollKey = signingKey(cibaPollPkjwt)
const cibaPingKey = signingKey(cibaPingPkjwt)

const base = (clientId, profile) => ({
  clientId,
  protocol: 'openid-connect',
  publicClient: false,
  standardFlowEnabled: false,
  implicitFlowEnabled: false,
  directAccessGrantsEnabled: false,
  serviceAccountsEnabled: false,
  attributes: {
    [profileAttribute]: profile,
    // What the client signs is ES256, unless its key says otherwise
    // (privateKeyJWT). What Keycloak signs (ID tokens, access tokens,
    // UserInfo responses) is left unset: the FAPI 2.0 profiles'
    // secure-signature-algorithm executor fills it in with PS256, and
    // turns signed UserInfo responses on.
    'request.object.signature.alg': 'ES256',
  },
})

// privateKeyJWT registers key for client assertions and request
// objects, signed with its algorithm.
const privateKeyJWT = (key) => ({
  clientAuthenticatorType: 'client-jwt',
  attributes: {
    'use.jwks.string': 'true',
    'jwks.string': JSON.stringify(key.jwks),
    'token.endpoint.auth.signing.alg': key.alg,
    'request.object.signature.alg': key.alg,
  },
})

const codeFlow = {
  standardFlowEnabled: true,
  redirectUris: [redirectURI],
  attributes: {
    'pkce.code.challenge.method': 'S256',
    'require.pushed.authorization.requests': 'true',
  },
}

// merge combines client fragments, merging their attributes.
function merge(...parts) {
  const out = {}
  for (const part of parts) {
    Object.assign(out, part, { attributes: { ...out.attributes, ...part.attributes } })
  }
  return out
}

const certificateBound = { attributes: { 'tls.client.certificate.bound.access.tokens': 'true' } }
const dpopBound = { attributes: { 'dpop.bound.access.tokens': 'true' } }

const cibaClient = (clientId, key, delivery) => merge(
  base(clientId, 'fapi2-ciba'),
  privateKeyJWT(key),
  certificateBound,
  {
    attributes: {
      'oidc.ciba.grant.enabled': 'true',
      'ciba.backchannel.auth.request.signing.alg': 'ES256',
      ...delivery,
    },
  },
)

// ID tokens signed with ES384 or ES512, beyond FAPI 2.0: the client
// names the algorithm, and the realm has a P-384 and a P-521 key (below).
// Everything else is spPkjwtDpop's, under the same FAPI 2.0 profile.
const extensionIDTokenClient = (clientId, alg) => merge(
  base(clientId, 'fapi2-dpop'), privateKeyJWT(extensionKeys[clientId]), codeFlow, dpopBound,
  { attributes: { 'id.token.signed.response.alg': alg } },
)

// messageSigningClient is the Message Signing client clientId, signing
// its client assertions and request objects with key's algorithm.
const messageSigningClient = (clientId, key) => merge(
  base(clientId, 'fapi2-ms-dpop'), privateKeyJWT(key), codeFlow, dpopBound, {
    attributes: {
      'request.object.required': 'request or request_uri',
      // The one response algorithm the profiles leave alone: unset,
      // Keycloak signs JARM responses with the realm's default (RS256),
      // which FAPI 2.0 doesn't allow. PS256, matching the rest.
      'authorization.signed.response.alg': 'PS256',
    },
  },
)

const clients = [
  merge(base(spPkjwtDpop, 'fapi2-dpop'), privateKeyJWT(codeDpopKey), codeFlow, dpopBound),
  merge(base(spPkjwtDpopDenied, 'fapi2-dpop'), privateKeyJWT(codeDeniedKey), codeFlow, dpopBound),
  extensionIDTokenClient(spPkjwtDpopES384, 'ES384'),
  extensionIDTokenClient(spPkjwtDpopES512, 'ES512'),
  // Keycloak's X.509 client authenticator is RFC 8705 §2.1's PKI method
  // (tls_client_auth): the certificate chains to the run's test CA (the
  // server's trust store) and its subject DN is registered.
  merge(base(spMtlsMtls, 'fapi2-mtls'), codeFlow, certificateBound, {
    clientAuthenticatorType: 'client-x509',
    attributes: { 'x509.subjectdn': 'CN=client-mtls', 'x509.allow.regex.pattern.comparison': 'false' },
  }),
  messageSigningClient(msPkjwtDpop, msKey),
  messageSigningClient(msPkjwtDpopDenied, msDeniedKey),
  messageSigningClient(msPkjwtDpopPS256, msPS256Key),
  merge(base(spCcPkjwtDpop, 'fapi2-dpop'), privateKeyJWT(ccKey), dpopBound, {
    serviceAccountsEnabled: true,
    // Only the scope the leg asks for, so the token response's scope is
    // exactly that.
    defaultClientScopes: [],
    optionalClientScopes: [ACCOUNTS_SCOPE],
  }),
  cibaClient(cibaPollPkjwt, cibaPollKey, { 'ciba.backchannel.token.delivery.mode': 'poll' }),
  cibaClient(cibaPingPkjwt, cibaPingKey, {
    'ciba.backchannel.token.delivery.mode': 'ping',
    'ciba.backchannel.client.notification.endpoint': `${urls.driverFromKeycloak}/ciba-notify`,
  }),
]

await Promise.all(clients.map((client) => admin('POST', `/${REALM}/clients`, client)))

// The realm's P-384 and P-521 keys, for the ES384 and ES512 ID tokens.
const realm = await admin('GET', `/${REALM}`)
await Promise.all([['P-384', 'ES384'], ['P-521', 'ES512']].map(([curve, alg]) => admin('POST', `/${REALM}/components`, {
  name: `ecdsa-${alg.toLowerCase()}`,
  providerId: 'ecdsa-generated',
  providerType: 'org.keycloak.keys.KeyProvider',
  parentId: realm.id,
  config: { ecdsaEllipticCurveKey: [curve], active: ['true'], enabled: ['true'], priority: ['100'] },
})))

// The client policies, one per kind of client, each applying Keycloak's
// own global FAPI 2.0 client profiles to the clients whose
// interop.profile attribute names it. Keycloak evaluates a policy's
// conditions against a client that exists, so the policies are set
// after the clients are created, and each client is then saved again:
// that update runs the profiles' executors over it, which refuse a
// client the profile doesn't allow and auto-configure the rest
// (consent required, full scope disabled).
const policy = (name, profiles) => ({
  name,
  enabled: true,
  conditions: [{
    condition: 'client-attributes',
    // The condition takes its attributes as a JSON-encoded list.
    configuration: { 'is-negative-logic': false, attributes: JSON.stringify([{ key: profileAttribute, value: name }]) },
  }],
  profiles,
})
await admin('PUT', `/${REALM}/client-policies/policies`, {
  policies: [
    policy('fapi2-dpop', ['fapi-2-dpop-security-profile']),
    policy('fapi2-mtls', ['fapi-2-security-profile']),
    policy('fapi2-ms-dpop', ['fapi-2-dpop-message-signing']),
    policy('fapi2-ciba', ['fapi-2-security-profile', 'fapi-ciba']),
  ],
})

async function saveUnderPolicy({ clientId }) {
  const [registered] = await admin('GET', `/${REALM}/clients?clientId=${clientId}`)
  try {
    await admin('PUT', `/${REALM}/clients/${registered.id}`, registered)
  } catch (err) {
    throw new Error(`${clientId}: its FAPI 2.0 client profile refuses it`, { cause: err })
  }
  const [updated] = await admin('GET', `/${REALM}/clients?clientId=${clientId}`)
  // full-scope-disabled is in every FAPI 2.0 profile: proof the policy
  // matched this client.
  if (updated.fullScopeAllowed !== false) {
    throw new Error(`${clientId}: no FAPI 2.0 client policy applied`)
  }
  return updated
}
const registrations = Object.fromEntries(
  (await Promise.all(clients.map(saveUnderPolicy))).map((client) => [client.clientId, client]))

// responseAlgs reads the algorithms Keycloak signs this client's
// responses with from its registration, as an integrator would copy
// them into its client's configuration: the profiles filled in all but
// JARM's.
function responseAlgs(clientId, { jarm = false } = {}) {
  const { attributes } = registrations[clientId]
  const read = (name) => {
    const alg = attributes[name]
    if (!alg) {
      throw new Error(`${clientId}: ${name} not set`)
    }
    return alg
  }
  return {
    id_token_signed_response_alg: read('id.token.signed.response.alg'),
    userinfo_signed_response_alg: read('user.info.response.signature.alg'),
    ...(jarm ? { authorization_signed_response_alg: read('authorization.signed.response.alg') } : {}),
  }
}

// --- the skipped legs' reasons, checked -------------------------------------

// A skipped leg is one this release of Keycloak can't run. Each reason
// is checked here against the running server, so a release that removes
// one fails the run where the leg would have stayed skipped: the bump
// to that release is when the leg gets written.

// staleSkip is the error of a reason that no longer holds.
const staleSkip = (what, legs) => new Error(
  `${what}, so the skip of ${legs.join(', ')} is out of date: configure those legs here as ` +
  'the oidc-provider suite does, and update the table in interop/README.md')

const serverInfoResponse = await fetch(`${urls.keycloak}/admin/serverinfo`, { headers: { authorization: `Bearer ${token}` } })
if (!serverInfoResponse.ok) {
  throw new Error(`GET serverinfo: ${serverInfoResponse.status} ${await serverInfoResponse.text()}`)
}
const serverInfo = await serverInfoResponse.json()
const keycloakVersion = serverInfo.systemInfo?.version
const signatureAlgorithms = Object.keys(serverInfo.providers?.signature?.providers ?? {})
// What the two checks below read: without these, a check would find
// nothing and call every reason good.
if (!keycloakVersion || !signatureAlgorithms.includes('ES256') || !signatureAlgorithms.includes('EdDSA')) {
  throw new Error(`serverinfo names no version, or its signature providers (${signatureAlgorithms}) lack ES256 or EdDSA`)
}

// ML-DSA: the pinned release has no signature provider for it. Its
// nightly builds add one.
const mldsaLegs = ['code-pkjwt-dpop-mldsa65', 'message-signing-mldsa65', 'code-pkjwt-dpop-mldsa87', 'message-signing-mldsa87']
if (signatureAlgorithms.some((alg) => /^ML-?DSA/i.test(alg))) {
  throw staleSkip(`Keycloak ${keycloakVersion} has an ML-DSA signature provider`, mldsaLegs)
}
const noMLDSA = `Keycloak ${keycloakVersion} implements no ML-DSA`

// EdDSA: Keycloak has Ed25519 keys and EdDSA signatures, but its FAPI
// 2.0 client profiles refuse a client that registers EdDSA for what it
// signs or for its ID tokens ("not allowed signature algorithm"): their
// secure-signature-algorithm executor allows ES256, ES384, ES512, PS256,
// PS384 and PS512. The check registers a client like leg 1's under the
// profile, naming the algorithm, and wants Keycloak's refusal. The same
// client naming ES256 is the control: the profile takes it, so a
// refusal is about the algorithm.
const probeKey = signingKey('fapigo-probe')
async function profileRefuses(attributes) {
  const clientId = `fapigo-probe-${randomBytes(6).toString('hex')}`
  let registered
  try {
    // Refused here, or when it is saved under the policy, as
    // saveUnderPolicy saves the legs' clients.
    await admin('POST', `/${REALM}/clients`, merge(
      base(clientId, 'fapi2-dpop'), privateKeyJWT(probeKey), codeFlow, dpopBound, { attributes }))
    ;[registered] = await admin('GET', `/${REALM}/clients?clientId=${clientId}`)
    await admin('PUT', `/${REALM}/clients/${registered.id}`, registered)
    return undefined
  } catch (err) {
    return err.message
  } finally {
    if (registered) {
      await admin('DELETE', `/${REALM}/clients/${registered.id}`)
    }
  }
}
const control = await profileRefuses({ 'id.token.signed.response.alg': 'ES256' })
if (control !== undefined) {
  throw new Error(`the EdDSA check's control, a client naming ES256, was refused: ${control}`)
}
// Why the legs that need an Ed25519 signature are skipped, each with
// the registration its client would make.
const noEdDSA = "Keycloak's FAPI 2.0 client profiles refuse EdDSA"
for (const { leg, attributes } of [
  { leg: 'code-pkjwt-dpop-eddsa', attributes: { 'id.token.signed.response.alg': 'EdDSA' } },
  { leg: 'code-pkjwt-dpop-ed25519', attributes: { 'id.token.signed.response.alg': 'Ed25519' } },
  { leg: 'message-signing-eddsa', attributes: { 'token.endpoint.auth.signing.alg': 'EdDSA', 'request.object.signature.alg': 'EdDSA' } },
  { leg: 'message-signing-ed25519', attributes: { 'token.endpoint.auth.signing.alg': 'Ed25519', 'request.object.signature.alg': 'Ed25519' } },
]) {
  const refusal = await profileRefuses(attributes)
  if (refusal === undefined) {
    throw staleSkip(`Keycloak ${keycloakVersion}'s FAPI 2.0 DPoP profile accepts a client registering ${JSON.stringify(attributes)}`, [leg])
  }
  if (!/signature algorithm/i.test(refusal)) {
    throw new Error(`${leg}: the profile refused its registration, but not for the algorithm: ${refusal}`)
  }
}

// Rich Authorization Requests (RFC 9396): the realm's metadata names no
// authorization details type for a client to ask for, where the legs
// need one of the client's own choosing.
const rarLegs = ['code-pkjwt-dpop-rar', 'message-signing-rar']
const metadataResponse = await fetch(`${urls.issuer}/.well-known/openid-configuration`)
if (!metadataResponse.ok) {
  throw new Error(`GET the realm's metadata: ${metadataResponse.status} ${await metadataResponse.text()}`)
}
const metadata = await metadataResponse.json()
// What the check reads: a document naming another issuer, or no PAR
// endpoint, isn't this realm's metadata, and would name no type either.
if (metadata.issuer !== urls.issuer || !metadata.pushed_authorization_request_endpoint) {
  throw new Error(`the realm's metadata names issuer ${metadata.issuer} and no PAR endpoint, or another issuer than ${urls.issuer}`)
}
const detailTypes = metadata.authorization_details_types_supported ?? []
if (detailTypes.length > 0) {
  throw staleSkip(`Keycloak ${keycloakVersion} advertises authorization details types (${detailTypes.join(', ')})`, rarLegs)
}
const noRAR = `Keycloak ${keycloakVersion} advertises no authorization details types (RFC 9396)`

// The test user's sub is the ID Keycloak gave it.
const [user] = await admin('GET', `/${REALM}/users?exact=true&username=${USERNAME}`)

// --- the driver's configuration ---------------------------------------------

// Generic over the server: the issuer, the trust anchor for its TLS
// certificate, the test user, the harness's CIBA approval hook, the
// login form's fields, and one entry per leg.
const driver = {
  issuer: urls.issuer,
  ca_file: join(certs, 'ca.crt'),
  subject: user.id,
  ciba_login_hint: USERNAME,
  ciba_approval_url: `${urls.harness}/approve`,
  ciba_denial_url: `${urls.harness}/deny`,
  // Keycloak's login page, and its consent page should one appear
  // (the FAPI 2.0 profiles set consent required on each client they
  // register): accept is the consent form's submit button.
  login_form: { username: USERNAME, password, accept: 'Yes' },
  // cancel is the consent form's other button: where a form offers it,
  // the user refuses in the legs where they do.
  denial_form: { cancel: 'No' },
  notification: {
    listen_addr: `${hostAddr}:${ports.driver}`,
    ...tls('server'),
  },
  legs: {
    'code-pkjwt-dpop': {
      client_id: spPkjwtDpop,
      redirect_uri: redirectURI,
      signing_key_file: codeDpopKey.file,
      signing_key_id: codeDpopKey.kid,
      ...responseAlgs(spPkjwtDpop),
      scope: ['openid'],
    },
    ...Object.fromEntries([[spPkjwtDpopES384, 'es384'], [spPkjwtDpopES512, 'es512']].map(([clientId, suffix]) => [
      `code-pkjwt-dpop-${suffix}`,
      {
        client_id: clientId,
        redirect_uri: redirectURI,
        signing_key_file: extensionKeys[clientId].file,
        signing_key_id: extensionKeys[clientId].kid,
        ...responseAlgs(clientId),
        scope: ['openid'],
      },
    ])),
    'code-mtls-mtls': {
      client_id: spMtlsMtls,
      redirect_uri: redirectURI,
      tls_client: tls('client-mtls'),
      tls_client_auth: 'tls_client_auth',
      ...responseAlgs(spMtlsMtls),
      scope: ['openid'],
    },
    'message-signing': {
      client_id: msPkjwtDpop,
      redirect_uri: redirectURI,
      signing_key_file: msKey.file,
      signing_key_id: msKey.kid,
      ...responseAlgs(msPkjwtDpop, { jarm: true }),
      scope: ['openid'],
    },
    // The client signs its client assertions, request object and DPoP
    // proofs with PS256.
    'message-signing-ps256': {
      client_id: msPkjwtDpopPS256,
      redirect_uri: redirectURI,
      signing_key_file: msPS256Key.file,
      signing_key_id: msPS256Key.kid,
      signing_alg: msPS256Key.alg,
      dpop_signing_alg: msPS256Key.alg,
      ...responseAlgs(msPkjwtDpopPS256, { jarm: true }),
      scope: ['openid'],
    },
    // Leg 1's client, which then revokes its refresh token, and which
    // Keycloak refuses. Under the FAPI 2.0 DPoP profiles its revocation
    // endpoint requires a DPoP proof ("DPoP proof is missing"), which
    // neither RFC 7009 nor RFC 9449 defines and FAPIgo's client doesn't
    // send. A proof wouldn't be enough: Keycloak then requires the
    // token being revoked to be bound to the proof's key, and binds no
    // confidential client's refresh token to one. The leg runs, and
    // fails the run if Keycloak stops refusing it this way.
    revocation: {
      client_id: spPkjwtDpop,
      redirect_uri: redirectURI,
      signing_key_file: codeDpopKey.file,
      signing_key_id: codeDpopKey.kid,
      ...responseAlgs(spPkjwtDpop),
      scope: ['openid'],
      expected_failure: {
        error: 'invalid_dpop_proof',
        reason: "Keycloak's FAPI 2.0 DPoP profiles require a DPoP proof to revoke a token, bound to that token, and bind no confidential client's refresh token",
      },
    },
    // Leg 2's client, which revokes with its certificate.
    'revocation-mtls': {
      client_id: spMtlsMtls,
      redirect_uri: redirectURI,
      tls_client: tls('client-mtls'),
      tls_client_auth: 'tls_client_auth',
      ...responseAlgs(spMtlsMtls),
      scope: ['openid'],
    },
    'consent-denied': {
      client_id: spPkjwtDpopDenied,
      redirect_uri: redirectURI,
      signing_key_file: codeDeniedKey.file,
      signing_key_id: codeDeniedKey.kid,
      ...responseAlgs(spPkjwtDpopDenied),
      scope: ['openid'],
    },
    'message-signing-denied': {
      client_id: msPkjwtDpopDenied,
      redirect_uri: redirectURI,
      signing_key_file: msDeniedKey.file,
      signing_key_id: msDeniedKey.kid,
      ...responseAlgs(msPkjwtDpopDenied, { jarm: true }),
      scope: ['openid'],
    },
    'client-credentials': {
      client_id: spCcPkjwtDpop,
      signing_key_file: ccKey.file,
      signing_key_id: ccKey.kid,
      scope: [ACCOUNTS_SCOPE],
    },
    'ciba-poll': {
      client_id: cibaPollPkjwt,
      signing_key_file: cibaPollKey.file,
      signing_key_id: cibaPollKey.kid,
      tls_client: tls('client-ciba'),
      ...responseAlgs(cibaPollPkjwt),
      scope: ['openid'],
    },
    'ciba-ping': {
      client_id: cibaPingPkjwt,
      signing_key_file: cibaPingKey.file,
      signing_key_id: cibaPingKey.kid,
      tls_client: tls('client-ciba'),
      ...responseAlgs(cibaPingPkjwt),
      scope: ['openid'],
    },
    // The legs Keycloak can't run, for the reasons checked above.
    ...Object.fromEntries(mldsaLegs.map((leg) => [leg, { skip: noMLDSA }])),
    'code-pkjwt-dpop-eddsa': { skip: noEdDSA },
    'code-pkjwt-dpop-ed25519': { skip: noEdDSA },
    'message-signing-eddsa': { skip: noEdDSA },
    'message-signing-ed25519': { skip: noEdDSA },
    ...Object.fromEntries(rarLegs.map((leg) => [leg, { skip: noRAR }])),
  },
}
// The CIBA clients again, for the legs where the user refuses.
driver.legs['ciba-poll-denied'] = driver.legs['ciba-poll']
driver.legs['ciba-ping-denied'] = driver.legs['ciba-ping']

writeFileSync(join(workDir, 'driver.json'), JSON.stringify(driver, null, 2), { mode: 0o600 })
console.log(`setup: configured realm ${REALM} with ${clients.length} clients and wrote the driver configuration to ${workDir}`)
