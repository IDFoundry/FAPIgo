// Leg 6: CIBA ping mode. The harness serves the client notification
// endpoint over HTTPS (a certificate from this run's test CA), checks
// the ping's bearer token and auth_req_id (CIBA Core §10.2), then has
// openid-client redeem the auth_req_id.
import assert from 'node:assert/strict'
import * as client from 'openid-client'

import { approveBackchannel, fetchUserInfoAndResource } from '../lib/harness.mjs'
import { pingFlow } from './ciba-common.mjs'

const CLIENT_ID = 'fapigo-ciba-ping-pkjwt'

export default function cibaPing(run) {
  return pingFlow(run, CLIENT_ID, approveBackchannel, async (config, authReq) => {
    const tokens = await client.pollBackchannelAuthenticationGrant(config, authReq)
    assert.equal(tokens.token_type.toLowerCase(), 'bearer')
    await fetchUserInfoAndResource(config, tokens)
  })
}
