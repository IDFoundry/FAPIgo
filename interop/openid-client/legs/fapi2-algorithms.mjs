// Legs 14-17: FAPI 2.0's own algorithms where the other legs use ES256.
// FAPI 2.0 Security Profile §5.4.1 allows PS256, ES256 and EdDSA with an
// Ed25519 key, and each is an authorization code flow with PAR, PKCE,
// private_key_jwt and DPoP against the instance offering all three.
//
// Legs 14 to 16: an ID token signed with PS256, with EdDSA, and with
// Ed25519, RFC 9864's name for the same Ed25519 signature, which the
// client registers like any other algorithm; then a refresh, whose ID
// token is signed the same way. openid-client validates each, and the
// leg checks its alg and at_hash.
//
// Leg 17: the client signs with an Ed25519 key: its client assertions,
// a request object pushed via PAR, and its DPoP proofs. openid-client
// names those signatures Ed25519, never EdDSA, so the client registers
// that name. FAPIgo's recommended algorithm set accepts both names for
// client assertions and request objects; for DPoP proofs, whose default
// list has EdDSA alone, the instance lists Ed25519
// (interop.ed25519_dpop_proofs).
import { urls } from '../lib/harness.mjs'
import { clientSignsWith, idTokenSignedWith } from './signing-common.mjs'

const idToken = (alg) => idTokenSignedWith(alg, urls.asAlgorithms, `fapigo-sp-pkjwt-dpop-${alg.toLowerCase()}`)

export const idTokenPS256 = idToken('PS256')
export const idTokenEdDSA = idToken('EdDSA')
export const idTokenEd25519 = idToken('Ed25519')

export const clientSignsEd25519 = clientSignsWith('Ed25519', {
  issuer: urls.asAlgorithms,
  clientId: 'fapigo-sp-pkjwt-dpop-ed25519-signing',
  dpopAlg: 'Ed25519',
})
