/**
 * signer.js — Gate G2: fail-closed Ed25519 entitlement-token signer.
 * Clean-room reference (illustrative). Uses only node:crypto.
 * ────────────────────────────────────────────────────────
 * getSigner() ALWAYS returns a fully-typed signer object. Every method
 * (signEntitlement / verifyEntitlement / publicJwks) calls requireKeys(), which
 * throws a typed ReviewGateError('G2') until a REAL, parseable Ed25519 private
 * key is loadable. A placeholder or malformed PEM loads as `null` = ABSENT, so an
 * unprovisioned environment can neither FORGE a token (sign) nor ACCEPT a forged
 * one (verify). The verify path also pins alg/typ/kid BEFORE trusting the payload
 * (alg-confusion defense) and requires a finite, in-window expiry.
 */

import {
  createPrivateKey, createPublicKey, sign as edSign, verify as edVerify, createHash,
} from 'node:crypto';
import { ReviewGateError } from './gate.js';

const PLACEHOLDER = /^REPLACE_ME/i;
const b64u = (buf) => Buffer.from(buf).toString('base64url');
const b64uJson = (obj) => b64u(Buffer.from(JSON.stringify(obj), 'utf8'));

// F4 absolute ceiling — the maximum entitlement-token lifetime. The production
// value is [WITHHELD — trade secret]; the documented-safe default is 24h.
const MAX_TTL_SECONDS = 86400;

/**
 * Parse + derive key material. Returns null (ABSENT) for empty / placeholder /
 * malformed / non-Ed25519 PEM. Never throws — absence is a value, not an event.
 * @param {() => string} readPem  injectable PEM source (env, secrets mount, …)
 */
function loadKeys(readPem) {
  const pem = (typeof readPem === 'function' ? readPem() : '') || '';
  if (!pem || PLACEHOLDER.test(pem) || !/BEGIN (?:PRIVATE|ED25519 PRIVATE) KEY/.test(pem)) {
    return null;
  }
  try {
    const privateKey = createPrivateKey(pem);
    if (privateKey.asymmetricKeyType !== 'ed25519') return null; // wrong curve = absent
    const publicKey = createPublicKey(privateKey);
    const jwk = publicKey.export({ format: 'jwk' }); // { kty:'OKP', crv:'Ed25519', x }
    const kid = b64u(createHash('sha256').update(jwk.x).digest()).slice(0, 16);
    return { privateKey, publicKey, jwk, kid };
  } catch {
    return null; // unparseable → fail-closed, not fail-open
  }
}

/**
 * @param {object} opts
 *   opts.readPem : () => string   PEM source for the Ed25519 private key.
 *   opts.now     : () => number   (optional) epoch-seconds clock, for tests.
 */
export function getSigner(opts = {}) {
  const readPem = opts.readPem || (() => '');
  const now = opts.now || (() => Math.floor(Date.now() / 1000));
  const requireKeys = (method) => {
    const k = loadKeys(readPem);
    if (!k) throw new ReviewGateError('G2', method, 'Ed25519 signing key not provisioned');
    return k;
  };

  return {
    /** Sign a compact EdDSA JWS over the entitlement claims. Enforces the TTL
     *  ceiling and a mandatory jti itself, so a mis-set expiry can never produce
     *  a long-lived or never-expiring token. */
    async signEntitlement(claims) {
      const k = requireKeys('signEntitlement');
      const t = now();
      const na = claims?.not_after;
      if (!Number.isInteger(na) || na <= t || na > t + MAX_TTL_SECONDS) {
        throw new Error('signEntitlement: not_after must be a future epoch-second within the TTL ceiling');
      }
      if (!claims?.jti || typeof claims.jti !== 'string') {
        throw new Error('signEntitlement: jti (per-token id) is required');
      }
      const header = { alg: 'EdDSA', typ: 'apex-ent+jws', kid: k.kid };
      const signingInput = `${b64uJson(header)}.${b64uJson(claims)}`;
      const sig = edSign(null, Buffer.from(signingInput, 'utf8'), k.privateKey);
      return { token: `${signingInput}.${b64u(sig)}`, kid: k.kid, jti: claims.jti, not_after: na };
    },

    /** Verify signature + expiry. Pins header (alg/typ/kid) BEFORE trusting the
     *  payload; requires a finite, unexpired not_after. Per-token (jti) revocation
     *  is enforced by the caller against its denylist. */
    async verifyEntitlement(token) {
      const k = requireKeys('verifyEntitlement');
      try {
        const [h, p, s] = String(token).split('.');
        if (!h || !p || !s) return { valid: false, reason: 'malformed' };
        let hdr;
        try { hdr = JSON.parse(Buffer.from(h, 'base64url').toString('utf8')); }
        catch { return { valid: false, reason: 'bad_header' }; }
        if (hdr.alg !== 'EdDSA' || hdr.typ !== 'apex-ent+jws') return { valid: false, reason: 'alg_mismatch' };
        if (hdr.kid !== k.kid) return { valid: false, reason: 'unknown_kid' };
        const ok = edVerify(null, Buffer.from(`${h}.${p}`, 'utf8'), k.publicKey, Buffer.from(s, 'base64url'));
        if (!ok) return { valid: false, reason: 'bad_signature' };
        const claims = JSON.parse(Buffer.from(p, 'base64url').toString('utf8'));
        if (!Number.isFinite(claims.not_after)) return { valid: false, reason: 'no_expiry', claims };
        if (claims.not_after < now()) return { valid: false, reason: 'expired', claims };
        return { valid: true, claims };
      } catch {
        return { valid: false, reason: 'verify_error' };
      }
    },

    /** JWKS-style public key set for offline verification. Throws G2 if absent. */
    async publicJwks() {
      const k = requireKeys('publicJwks');
      return { keys: [{ kty: 'OKP', crv: 'Ed25519', alg: 'EdDSA', use: 'sig', kid: k.kid, x: k.jwk.x }] };
    },
  };
}

/** Non-secret readiness — true iff a real Ed25519 key is currently loadable. */
export function signerReady(readPem) {
  return !!loadKeys(readPem);
}

export default { getSigner, signerReady, ReviewGateError };
