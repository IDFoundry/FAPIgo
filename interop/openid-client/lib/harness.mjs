// Shared plumbing for the legs: the run's client registry and keys,
// TLS-aware fetch functions for openid-client's customFetch, and the
// two interactions a real user would perform (the consent form and a
// CIBA approval), driven over HTTP the same way the OIDF suite's
// browser and automated approval drive them.
import { readFileSync } from 'node:fs'
import { join } from 'node:path'
import { createHash, webcrypto } from 'node:crypto'
import * as client from 'openid-client'
import { Agent, fetch as undiciFetch } from 'undici'

import { urls } from './env.mjs'

export function loadRun(workDir) {
  const certs = join(workDir, 'certs')
  const read = (name) => readFileSync(join(certs, name))
  const registry = JSON.parse(readFileSync(join(workDir, 'clients.json'), 'utf8'))
  const ca = read('ca.crt')
  return {
    registry,
    ca,
    serverCert: read('server.crt'),
    serverKey: read('server.key'),
    // Trusts only this run's test CA; presents no client certificate.
    fetch: tlsFetch({ ca }),
    // Trusts the test CA and presents a client certificate whenever a
    // listener asks for one (only the -mtls listener does).
    mtlsFetch: (name) => tlsFetch({ ca, cert: read(`${name}.crt`), key: read(`${name}.key`) }),
  }
}

function tlsFetch(connect) {
  const dispatcher = new Agent({ connect })
  return (url, options) => undiciFetch(url, { ...options, dispatcher })
}

// importAlgorithm is the WebCrypto algorithm for a client's JWK: PS256
// (RSA-PSS with SHA-256), ML-DSA-65 or ML-DSA-87 (an AKP JWK), Ed25519
// (an OKP JWK), or else ES256 (P-256).
function importAlgorithm(jwk) {
  if (jwk.alg === 'PS256') {
    return { name: 'RSA-PSS', hash: 'SHA-256' }
  }
  if (jwk.kty === 'AKP') {
    return { name: jwk.alg }
  }
  if (jwk.kty === 'OKP') {
    return { name: 'Ed25519' }
  }
  return { name: 'ECDSA', namedCurve: 'P-256' }
}

// signingKey is the client's private key from clients.json, for its
// JWK's alg.
export async function signingKey(run, clientId) {
  const jwk = run.registry.clients[clientId].privateJwk
  const key = await webcrypto.subtle.importKey('jwk', jwk, importAlgorithm(jwk), false, ['sign'])
  return { key, kid: jwk.kid }
}

// discover returns an openid-client Configuration for clientId, every
// request (discovery included) made through fetchFn.
export function discover(issuer, clientId, metadata, auth, fetchFn) {
  return client.discovery(new URL(issuer), clientId, metadata, auth, {
    [client.customFetch]: fetchFn,
  })
}

// approveConsent plays the user at conformance-as's consent page: it
// opens the authorization URL, reads the form conformance-as renders,
// submits it with decision=approve and returns the redirect back to
// the client (the URL openid-client then processes as its callback).
export function approveConsent(run, issuer, authorizationURL) {
  return decideConsent(run, issuer, authorizationURL, 'approve')
}

// denyConsent is approveConsent with the user refusing: the redirect
// back to the client then carries the error.
export function denyConsent(run, issuer, authorizationURL) {
  return decideConsent(run, issuer, authorizationURL, 'deny')
}

async function decideConsent(run, issuer, authorizationURL, decision) {
  const page = await run.fetch(authorizationURL.href, { redirect: 'manual' })
  const html = await page.text()
  if (page.status !== 200) {
    throw new Error(`authorization endpoint: HTTP ${page.status}: ${html.slice(0, 300)}`)
  }
  const handle = formValue(html, 'handle')
  const subject = formValue(html, 'subject')
  const form = new URLSearchParams({ handle, subject, decision })
  for (const [, scope] of html.matchAll(/name="scope" value="([^"]*)"/g)) {
    form.append('scope', scope)
  }
  const answer = await run.fetch(`${issuer}/authorize/decision`, {
    method: 'POST',
    body: form,
    redirect: 'manual',
  })
  const location = answer.headers.get('location')
  if (answer.status !== 303 || !location) {
    throw new Error(`consent decision: HTTP ${answer.status}: ${(await answer.text()).slice(0, 300)}`)
  }
  await answer.body?.cancel()
  return new URL(location)
}

function formValue(html, name) {
  const match = html.match(new RegExp(`name="${name}" value="([^"]*)"`))
  if (!match) {
    throw new Error(`consent page has no ${name} field`)
  }
  return match[1]
}

// approveBackchannel plays the user's authentication device for a CIBA
// request: conformance-as's POST /backchannel-approve, the endpoint the
// OIDF suite's automated approval calls.
export function approveBackchannel(run, authReqId) {
  return decideBackchannel(run, authReqId, 'allow')
}

// denyBackchannel is approveBackchannel with the user refusing.
export function denyBackchannel(run, authReqId) {
  return decideBackchannel(run, authReqId, 'deny')
}

async function decideBackchannel(run, authReqId, action) {
  const url = new URL(`${urls.asMTLS}/backchannel-approve`)
  url.searchParams.set('auth_req_id', authReqId)
  url.searchParams.set('action', action)
  const res = await run.mtlsFetch('client-approval')(url.href, { method: 'POST' })
  if (res.status !== 200) {
    throw new Error(`backchannel decision: HTTP ${res.status}: ${await res.text()}`)
  }
  await res.body?.cancel()
}

// fetchUserInfoAndResource calls UserInfo and the /accounts resource
// over the mTLS listener with a certificate-bound access token, checking
// UserInfo's sub against the ID token's.
export async function fetchUserInfoAndResource(config, tokens) {
  const sub = tokens.claims().sub
  const userinfo = await client.fetchUserInfo(config, tokens.access_token, sub)
  if (userinfo.sub !== sub) {
    throw new Error(`userinfo sub ${userinfo.sub} != ID token sub ${sub}`)
  }
  const resource = await client.fetchProtectedResource(config, tokens.access_token, new URL(`${urls.asMTLS}/accounts`), 'GET')
  if (resource.status !== 200) {
    throw new Error(`resource call: HTTP ${resource.status}: ${await resource.text()}`)
  }
  await resource.body?.cancel()
}

export const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms))

// header is the decoded JOSE header of a compact JWS.
export function header(jws) {
  return JSON.parse(Buffer.from(jws.split('.')[0], 'base64url').toString('utf8'))
}

// claims is the decoded payload of a compact JWS.
export function claims(jws) {
  return JSON.parse(Buffer.from(jws.split('.')[1], 'base64url').toString('utf8'))
}

// atHash is the at_hash an ID token signed with alg carries for
// accessToken (OIDC Core §3.1.3.6): the left half of its hash, base64url.
// The hash is the one the OpenID Connect Token Hash Algorithm
// Implementer's Guide
// (https://openid.net/specs/openid-connect-token-hash-algorithms-1_0.html)
// gives each algorithm: the one its name carries, SHA-512 for EdDSA with
// an Ed25519 key under either name, and SHAKE256 with 64 bytes of output
// for ML-DSA. openid-client doesn't check at_hash in the authorization
// code flow, so the legs do.
export function atHash(alg, accessToken) {
  const hashes = {
    ES256: () => createHash('sha256'),
    PS256: () => createHash('sha256'),
    ES384: () => createHash('sha384'),
    ES512: () => createHash('sha512'),
    EdDSA: () => createHash('sha512'),
    Ed25519: () => createHash('sha512'),
    'ML-DSA-65': () => createHash('shake256', { outputLength: 64 }),
    'ML-DSA-87': () => createHash('shake256', { outputLength: 64 }),
  }
  if (!hashes[alg]) {
    throw new Error(`no at_hash rule for ${alg}`)
  }
  const digest = hashes[alg]().update(accessToken).digest()
  return digest.subarray(0, digest.length / 2).toString('base64url')
}

export { urls }
