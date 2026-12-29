// Writes this run's cmd/conformance-as configs and the harness's own
// client registry into the work directory the runner created.
//
//   node setup.mjs <work-dir>
//
// Every private_key_jwt client gets a fresh key pair, generated here:
// ES256, except the Message Signing client's RSA PS256 key, so PS256
// client authentication, request objects and DPoP proofs are exercised
// too, and the Ed25519 keys of the clients that sign with one. Three
// more server instances go beyond the first's recommended algorithms
// (conformance-as's interop config). One signs ID tokens with PS256 or
// EdDSA, FAPI 2.0's other two algorithms, EdDSA under either of its
// names, each client naming its algorithm. Two try relying parties beyond
// FAPI 2.0: one signs ID tokens with ES384, ES512, ML-DSA-65 or
// ML-DSA-87, and one publishes an ML-DSA-65 (AKP) key it never signs
// with beside its own. The first of those also accepts ML-DSA-65 and
// ML-DSA-87 client assertions and request objects, from clients whose
// keys are generated only on a Node.js whose WebCrypto has ML-DSA (24.7
// or later). The mTLS clients' certificates come from the runner's
// openssl step (<work-dir>/certs). Nothing written here is committed:
// the work directory is a mktemp directory the runner deletes on exit.
import { generateKeyPairSync, X509Certificate, createHash, webcrypto } from 'node:crypto'
import { readFileSync, writeFileSync } from 'node:fs'
import { join } from 'node:path'

import { ports, urls, SUBJECT } from './lib/env.mjs'
import { workDirFromArgs } from './lib/workdir.mjs'

const workDir = workDirFromArgs('node setup.mjs <work-dir>')

// keyPairFor generates a P-256 key for ES256, a 2048-bit RSA key, the
// shortest FAPI 2.0 Security Profile allows, for PS256, or an Ed25519
// key for EdDSA and Ed25519, the two names of its signatures.
function keyPairFor(alg) {
  switch (alg) {
    case 'PS256':
      return generateKeyPairSync('rsa', { modulusLength: 2048 })
    case 'EdDSA':
    case 'Ed25519':
      return generateKeyPairSync('ed25519')
    default:
      return generateKeyPairSync('ec', { namedCurve: 'P-256' })
  }
}

// newSigningKey generates a key pair for alg, as public and private
// JWKs naming it.
function newSigningKey(kid, alg = 'ES256') {
  const { publicKey, privateKey } = keyPairFor(alg)
  const pub = { ...publicKey.export({ format: 'jwk' }), kid, alg, use: 'sig' }
  const priv = { ...privateKey.export({ format: 'jwk' }), kid, alg }
  return { pub, priv }
}

// newMLDSAKey generates an alg (ML-DSA-65 or ML-DSA-87) key as AKP JWKs
// (RFC 9964), or returns undefined on a Node.js whose WebCrypto has no
// ML-DSA.
async function newMLDSAKey(kid, alg) {
  let pair
  try {
    pair = await webcrypto.subtle.generateKey({ name: alg }, true, ['sign', 'verify'])
  } catch {
    return undefined
  }
  const jwk = async (key) => {
    const { key_ops: _ops, ext: _ext, ...rest } = await webcrypto.subtle.exportKey('jwk', key)
    return { ...rest, kid }
  }
  return { pub: { ...(await jwk(pair.publicKey)), use: 'sig' }, priv: await jwk(pair.privateKey) }
}

// RFC 8705 §3.1 x5t#S256: base64url SHA-256 of the DER certificate.
function certificateThumbprint(certFile) {
  const der = new X509Certificate(readFileSync(certFile)).raw
  return createHash('sha256').update(der).digest('base64url')
}

const certs = join(workDir, 'certs')
const redirectURI = `${urls.harness}/cb`
const scopes = ['openid', 'offline_access', 'accounts']

// Aliases follow AGENTS.md's fapigo-{family}-{axis1}-{axis2} convention.
const clients = {}
const keyed = (id, alg = 'ES256') => {
  const key = newSigningKey(`${id}-key1`, alg)
  clients[id] = { id, privateJwk: key.priv }
  return { keys: [key.pub] }
}

const spPkjwtDpop = 'fapigo-sp-pkjwt-dpop'
const spMtlsMtls = 'fapigo-sp-mtls-mtls'
const spCcPkjwtDpop = 'fapigo-sp-cc-pkjwt-dpop'
const cibaPollPkjwt = 'fapigo-ciba-poll-pkjwt'
const cibaPingPkjwt = 'fapigo-ciba-ping-pkjwt'
const msPkjwtDpop = 'fapigo-ms-pkjwt-dpop'
// A variant of a matrix cell appends what differs, as -pairwise does
// (AGENTS.md).
const spPkjwtDpopES384 = 'fapigo-sp-pkjwt-dpop-es384'
const spPkjwtDpopES512 = 'fapigo-sp-pkjwt-dpop-es512'
const spPkjwtDpopMLDSA65 = 'fapigo-sp-pkjwt-dpop-mldsa65'
const spPkjwtDpopMLDSA87 = 'fapigo-sp-pkjwt-dpop-mldsa87'
const spPkjwtDpopAKP = 'fapigo-sp-pkjwt-dpop-akp'
const spPkjwtDpopMLDSA65Signing = 'fapigo-sp-pkjwt-dpop-mldsa65-signing'
const spPkjwtDpopMLDSA87Signing = 'fapigo-sp-pkjwt-dpop-mldsa87-signing'
const spPkjwtDpopPS256 = 'fapigo-sp-pkjwt-dpop-ps256'
const spPkjwtDpopEdDSA = 'fapigo-sp-pkjwt-dpop-eddsa'
const spPkjwtDpopEd25519 = 'fapigo-sp-pkjwt-dpop-ed25519'
const spPkjwtDpopEdDSASigning = 'fapigo-sp-pkjwt-dpop-eddsa-signing'
const spPkjwtDpopEd25519Signing = 'fapigo-sp-pkjwt-dpop-ed25519-signing'

const baseline = {
  listen_addr: `127.0.0.1:${ports.as}`,
  mtls_listen_addr: `127.0.0.1:${ports.asMTLS}`,
  issuer: urls.as,
  profile: 'fapi2-security',
  default_subject: SUBJECT,
  // A CIBA client's assertions name the issuer alone (RFC 10070 §4), as
  // every other client's must: without the first option, -ciba also
  // accepts the endpoint URLs the OIDF FAPI-CIBA suite signs with. The
  // second has ping notifications sent by the notifier FAPIgo ships
  // (backchannelhttp), trusting the run's test CA alone, in place of
  // cmd/conformance-as's own, which trusts any certificate.
  interop: {
    issuer_audience_only: true,
    backchannel_notifier_ca_pem: readFileSync(join(certs, 'ca.crt'), 'utf8'),
  },
  ciba_approval_certificate_thumbprints: [certificateThumbprint(join(certs, 'client-approval.crt'))],
  tls: { cert_file: join(certs, 'server.crt'), key_file: join(certs, 'server.key') },
  clients: [
    {
      id: spPkjwtDpop,
      redirect_uris: [redirectURI],
      client_assertion_algorithm: 'ES256',
      allowed_scopes: scopes,
      jwks: keyed(spPkjwtDpop),
    },
    {
      id: spMtlsMtls,
      redirect_uris: [redirectURI],
      client_auth_method: 'self_signed_tls_client_auth',
      expected_certificate_thumbprint: certificateThumbprint(join(certs, 'client-mtls.crt')),
      sender_constrain: 'mtls',
      allowed_scopes: scopes,
    },
    {
      id: spCcPkjwtDpop,
      redirect_uris: [redirectURI],
      client_assertion_algorithm: 'ES256',
      allowed_scopes: ['accounts'],
      allows_client_credentials_grant: true,
      jwks: keyed(spCcPkjwtDpop),
    },
    {
      id: cibaPollPkjwt,
      redirect_uris: [redirectURI],
      client_assertion_algorithm: 'ES256',
      backchannel_authentication_request_algorithm: 'ES256',
      sender_constrain: 'mtls',
      allowed_scopes: scopes,
      jwks: keyed(cibaPollPkjwt),
    },
    {
      id: cibaPingPkjwt,
      redirect_uris: [redirectURI],
      client_assertion_algorithm: 'ES256',
      backchannel_authentication_request_algorithm: 'ES256',
      sender_constrain: 'mtls',
      backchannel_token_delivery_mode: 'ping',
      backchannel_client_notification_endpoint: `${urls.harness}/ciba-notify`,
      allowed_scopes: scopes,
      jwks: keyed(cibaPingPkjwt),
    },
  ],
}

const messageSigning = {
  listen_addr: `127.0.0.1:${ports.asMessageSigning}`,
  issuer: urls.asMessageSigning,
  profile: 'fapi2-security-message-signing',
  default_subject: SUBJECT,
  tls: baseline.tls,
  clients: [
    {
      id: msPkjwtDpop,
      redirect_uris: [redirectURI],
      client_assertion_algorithm: 'PS256',
      request_object_algorithm: 'PS256',
      allowed_scopes: scopes,
      jwks: keyed(msPkjwtDpop, 'PS256'),
    },
  ],
}
// The Message Signing client's DPoP key, also PS256. openid-client
// generates its own (randomDPoPKeyPair); huskarl loads this one rather
// than generating an RSA key in its unoptimized build.
clients[msPkjwtDpop].dpopPrivateJwk = newSigningKey(`${msPkjwtDpop}-dpop`, 'PS256').priv

// pkjwtDpopClient is the Security Profile's private_key_jwt + DPoP
// client, signed for idTokenAlg when given.
const pkjwtDpopClient = (id, idTokenAlg) => ({
  id,
  redirect_uris: [redirectURI],
  client_assertion_algorithm: 'ES256',
  ...(idTokenAlg && { id_token_signing_algorithm: idTokenAlg }),
  allowed_scopes: scopes,
  jwks: keyed(id),
})

// A client signing its client assertions and a request object, which
// the server requires of it, with alg (ML-DSA-65 or ML-DSA-87), its ID
// tokens ES256.
async function mldsaSigningClient(id, alg) {
  const key = await newMLDSAKey(`${id}-key1`, alg)
  if (!key) return []
  clients[id] = { id, privateJwk: key.priv }
  return [{
    id,
    redirect_uris: [redirectURI],
    client_assertion_algorithm: alg,
    request_object_algorithm: alg,
    require_signed_request_object: true,
    id_token_signing_algorithm: 'ES256',
    allowed_scopes: scopes,
    jwks: { keys: [key.pub] },
  }]
}

// ES256, ES384, ES512, ML-DSA-65 and ML-DSA-87 ID tokens, each client
// naming one, and ES384, ES512, ML-DSA-65 and ML-DSA-87 client
// assertions and request objects.
const extension = {
  listen_addr: `127.0.0.1:${ports.asExtension}`,
  issuer: urls.asExtension,
  profile: 'fapi2-security',
  default_subject: SUBJECT,
  tls: baseline.tls,
  interop: { extension_id_tokens: true, extension_client_signatures: true },
  clients: [
    pkjwtDpopClient(spPkjwtDpopES384, 'ES384'),
    pkjwtDpopClient(spPkjwtDpopES512, 'ES512'),
    pkjwtDpopClient(spPkjwtDpopMLDSA65, 'ML-DSA-65'),
    pkjwtDpopClient(spPkjwtDpopMLDSA87, 'ML-DSA-87'),
    ...(await mldsaSigningClient(spPkjwtDpopMLDSA65Signing, 'ML-DSA-65')),
    ...(await mldsaSigningClient(spPkjwtDpopMLDSA87Signing, 'ML-DSA-87')),
  ],
}

// A client signing its client assertions, a request object, which the
// server requires of it, and its DPoP proofs with an Ed25519 key, under
// alg: EdDSA, or Ed25519, RFC 9864's name for the same signature. Its
// ID tokens are ES256.
function ed25519SigningClient(id, alg) {
  const client = {
    id,
    redirect_uris: [redirectURI],
    client_assertion_algorithm: alg,
    request_object_algorithm: alg,
    require_signed_request_object: true,
    id_token_signing_algorithm: 'ES256',
    allowed_scopes: scopes,
    jwks: keyed(id, alg),
  }
  // openid-client generates its own DPoP key; huskarl loads this one.
  clients[id].dpopPrivateJwk = newSigningKey(`${id}-dpop`, alg).priv
  return client
}

// FAPI 2.0's three algorithms where the first instance uses ES256
// alone: PS256, EdDSA and Ed25519 ID tokens beside ES256, each client
// naming one. Every instance accepts client assertions, request objects
// and DPoP proofs under ES256, PS256 and EdDSA's two names, so the
// clients that sign with an Ed25519 key need nothing more.
const algorithms = {
  listen_addr: `127.0.0.1:${ports.asAlgorithms}`,
  issuer: urls.asAlgorithms,
  profile: 'fapi2-security',
  default_subject: SUBJECT,
  tls: baseline.tls,
  interop: { fapi2_id_tokens: true },
  clients: [
    pkjwtDpopClient(spPkjwtDpopPS256, 'PS256'),
    pkjwtDpopClient(spPkjwtDpopEdDSA, 'EdDSA'),
    pkjwtDpopClient(spPkjwtDpopEd25519, 'Ed25519'),
    ed25519SigningClient(spPkjwtDpopEdDSASigning, 'EdDSA'),
    ed25519SigningClient(spPkjwtDpopEd25519Signing, 'Ed25519'),
  ],
}

// An ML-DSA-65 key in the JWKS that nothing is signed with: the
// crypto-agility design's phase 3 gate.
const akp = {
  listen_addr: `127.0.0.1:${ports.asAKP}`,
  issuer: urls.asAKP,
  profile: 'fapi2-security',
  default_subject: SUBJECT,
  tls: baseline.tls,
  interop: { unused_akp_key: true },
  clients: [pkjwtDpopClient(spPkjwtDpopAKP)],
}

writeFileSync(join(workDir, 'as-baseline.json'), JSON.stringify(baseline, null, 2))
writeFileSync(join(workDir, 'as-message-signing.json'), JSON.stringify(messageSigning, null, 2))
writeFileSync(join(workDir, 'as-extension.json'), JSON.stringify(extension, null, 2))
writeFileSync(join(workDir, 'as-akp.json'), JSON.stringify(akp, null, 2))
writeFileSync(join(workDir, 'as-algorithms.json'), JSON.stringify(algorithms, null, 2))
writeFileSync(join(workDir, 'clients.json'), JSON.stringify({ redirectURI, clients }, null, 2), { mode: 0o600 })
console.log(`setup: wrote conformance-as configs and ${Object.keys(clients).length} client keys to ${workDir}`)
