// Shared by the CIBA legs. FAPI-CIBA sender-constrains tokens with mTLS
// (the OIDF FAPI-CIBA plan has no DPoP variant), so these clients
// authenticate with private_key_jwt but call the mtls_endpoint_aliases
// with a client certificate.
import assert from 'node:assert/strict'
import { randomBytes } from 'node:crypto'
import { createServer } from 'node:https'
import * as client from 'openid-client'

import { discover, signingKey, urls } from '../lib/harness.mjs'
import { ports, SUBJECT } from '../lib/env.mjs'

const NOTIFICATION_TIMEOUT_MS = 30_000

export async function cibaClient(run, clientId) {
  const key = await signingKey(run, clientId)
  const config = await discover(urls.as, clientId, { use_mtls_endpoint_aliases: true }, client.PrivateKeyJwt(key), run.mtlsFetch('client-ciba'))
  return { config, key }
}

// signedAuthenticationRequest builds the signed authentication request
// FAPI-CIBA requires (CIBA Core §7.1.1). openid-client has no
// CIBA-specific signer, so this uses its JAR signer
// (buildAuthorizationUrlWithJAR), which produces exactly the claims
// §7.1.1 requires — iss, aud (the issuer), exp, iat, nbf and jti —
// around the CIBA parameters; it also adds client_id and
// response_type=code, which a CIBA server ignores.
export async function signedAuthenticationRequest(config, key, extra = {}) {
  const signed = await client.buildAuthorizationUrlWithJAR(config, {
    scope: 'openid offline_access accounts',
    login_hint: SUBJECT,
    binding_message: 'interop test',
    ...extra,
  }, key)
  return signed.searchParams.get('request')
}

function notificationEndpoint(run) {
  let deliver
  const received = new Promise((resolve) => { deliver = resolve })
  const server = createServer({ cert: run.serverCert, key: run.serverKey }, (req, res) => {
    if (req.method !== 'POST' || req.url !== '/ciba-notify') {
      res.writeHead(404).end()
      return
    }
    const chunks = []
    req.on('data', (chunk) => chunks.push(chunk))
    req.on('end', () => {
      res.writeHead(204).end()
      deliver({
        authorization: req.headers.authorization,
        contentType: req.headers['content-type'],
        body: Buffer.concat(chunks).toString('utf8'),
      })
    })
  })
  return { server, received }
}

// pingFlow runs a ping-mode request for clientId up to the point of
// redeeming it. The harness serves the client notification endpoint
// over HTTPS (a certificate from this run's test CA); decide plays the
// user's device (approveBackchannel or denyBackchannel); the ping that
// follows is checked for its bearer token and body (CIBA Core §10.2);
// then redeem(config, authReq) runs, with the endpoint still up.
export async function pingFlow(run, clientId, decide, redeem) {
  const { server, received } = notificationEndpoint(run)
  await new Promise((resolve, reject) => {
    server.once('error', reject)
    server.listen(ports.harness, '127.0.0.1', resolve)
  })
  try {
    const { config, key } = await cibaClient(run, clientId)
    const notificationToken = randomBytes(32).toString('base64url')
    const request = await signedAuthenticationRequest(config, key, { client_notification_token: notificationToken })
    const authReq = await client.initiateBackchannelAuthentication(config, { request })
    assert.ok(authReq.auth_req_id)

    await decide(run, authReq.auth_req_id)
    let timer
    const ping = await Promise.race([
      received,
      new Promise((_, reject) => {
        timer = setTimeout(() => reject(new Error('no ping notification received')), NOTIFICATION_TIMEOUT_MS)
      }),
    ]).finally(() => clearTimeout(timer))
    assert.equal(ping.authorization, `Bearer ${notificationToken}`, 'ping carries the client_notification_token')
    assert.match(ping.contentType ?? '', /^application\/json/)
    assert.deepEqual(JSON.parse(ping.body), { auth_req_id: authReq.auth_req_id })

    await redeem(config, authReq)
  } finally {
    server.closeAllConnections()
    await new Promise((resolve) => server.close(resolve))
  }
}
