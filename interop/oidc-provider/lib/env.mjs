// Ports and URLs shared by setup.mjs, server.mjs and the runner script
// (which exports the same INTEROP_* variables it reads here).
function port(name, fallback) {
  const value = Number.parseInt(process.env[name] ?? `${fallback}`, 10)
  if (!Number.isInteger(value) || value <= 0 || value > 65535) {
    throw new Error(`${name} must be a TCP port, got ${process.env[name]}`)
  }
  return value
}

export const ports = {
  op: port('INTEROP_OP_PORT', 29443),
  opMTLS: port('INTEROP_OP_MTLS_PORT', 29444),
  driver: port('INTEROP_DRIVER_PORT', 29446),
}

export const urls = {
  op: `https://localhost:${ports.op}`,
  opMTLS: `https://localhost:${ports.opMTLS}`,
  driver: `https://localhost:${ports.driver}`,
}

// mldsaUnsupported is why this Node.js can't sign or verify ML-DSA, or
// undefined when it can: WebCrypto has ML-DSA from Node.js 24.7, and
// oidc-provider's JOSE library uses WebCrypto. The ML-DSA legs are then
// skipped, unless INTEROP_REQUIRE_MLDSA=1 says they must run, as CI
// does: then this throws, and the run fails.
export async function mldsaUnsupported() {
  try {
    await globalThis.crypto.subtle.generateKey({ name: 'ML-DSA-65' }, false, ['sign', 'verify'])
    return undefined
  } catch {
    const reason = `Node.js ${process.version} has no ML-DSA in WebCrypto (24.7 or later does)`
    if (process.env.INTEROP_REQUIRE_MLDSA === '1') {
      throw new Error(`${reason}, and INTEROP_REQUIRE_MLDSA=1 requires the ML-DSA legs to run`)
    }
    return reason
  }
}

// The one end user: the interaction routes sign them in and consent on
// their behalf, and CIBA's login_hint names them.
export const ACCOUNT_ID = 'interop-user'

// The clients the test user refuses: the interaction routes deny their
// authorization requests at the consent prompt.
export const DENIED_CLIENTS = ['fapigo-sp-pkjwt-dpop-denied', 'fapigo-ms-pkjwt-dpop-denied']

// The resource indicator (RFC 8707) the client_credentials leg asks
// for, and the scope the provider issues for it.
export const ACCOUNTS_RESOURCE = `${urls.op}/accounts`
export const ACCOUNTS_SCOPE = 'accounts'

// Rich Authorization Requests (RFC 9396): the one authorization details
// type the provider knows, the RFC's own example, and the test user's
// rule for it. They approve a payment up to the limit and leave a
// larger one out of what they grant, so a client asking for both is
// granted less than it asked for.
export const PAYMENT_TYPE = 'payment_initiation'
export const PAYMENT_APPROVAL_LIMIT = 100
export function userApproves(detail) {
  return Number(detail.instructedAmount?.amount) <= PAYMENT_APPROVAL_LIMIT
}
