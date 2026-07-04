/**
 * gate.js — Structural Review-Gate primitives (clean-room reference).
 * ─────────────────────────────────────────────────
 * Public prior-art reference implementation for the mechanism disclosed in
 * DEFENSIVE-PUBLICATION.md. Illustrative only — dependency-free, offline, no
 * real providers or credentials. See src/README.md.
 *
 * Core idea: a *security capability* ships as a TYPED, FAIL-CLOSED THROWING STUB.
 * The gate is the ABSENCE OF A VETTED ARTIFACT (an injected crypto handle, a
 * parseable signing key, a real payment secret) — NOT a boolean flag. Because
 * absence is checked at the point of use and answered with a typed error, the
 * dangerous path is provably unexecutable until the artifact is provisioned, yet
 * the surrounding code deploys, type-checks, and reviews as ordinary code.
 */

/**
 * The single typed error every review-gate raises. It carries the gate id so a
 * transport layer can map it to an HONEST 503 ("decision computed, issuance
 * deferred") rather than a generic 500 or — far worse — a silent success.
 */
export class ReviewGateError extends Error {
  constructor(gateId, capability, detail) {
    super(
      `REVIEW-GATE ${gateId}: capability "${capability}" unavailable — `
      + `required vetted artifact not provisioned${detail ? ` (${detail})` : ''}`,
    );
    this.name = 'ReviewGateError';
    this.code = 'review_gate';
    this.gate = gateId;          // e.g. 'G1' | 'G2' | 'G3'
    this.capability = capability; // e.g. 'license-key-hash'
    this.httpStatus = 503;        // honest: "not provisioned", not "broken"
  }
}

/**
 * Placeholder detector. A provisioning artifact whose value is empty, missing,
 * or a deploy-time placeholder token (e.g. `REPLACE_ME...`) is treated as
 * ABSENT. This is the crux: a malformed or placeholder artifact can neither
 * forge (produce a fake-secure result) NOR accept (validate a forged input).
 * The production placeholder pattern is [WITHHELD — trade secret]; the default
 * below is the documented-safe fallback.
 */
const PLACEHOLDER = /^REPLACE_ME/i;

/** @returns the artifact string if it is real, else null (absent). */
export function realArtifact(value) {
  return (typeof value === 'string' && value.length > 0 && !PLACEHOLDER.test(value))
    ? value
    : null;
}

/**
 * Map any thrown error at a transport boundary. A ReviewGateError becomes an
 * honest 503 with the gate id and a non-secret `decision_deferred` marker; every
 * other error re-throws so real bugs are never masked as "not provisioned".
 */
export function gateErrorToHttp(err) {
  if (err instanceof ReviewGateError) {
    return {
      status: err.httpStatus,
      body: {
        ok: false,
        error: err.message,
        gate: err.gate,
        capability: err.capability,
        decision_deferred: true, // the decision was computable; only issuance is held
      },
    };
  }
  throw err;
}

/**
 * GATE G1 — the at-rest key hasher that REFUSES without the vetted crypto handle.
 * The dangerous mistake this prevents: hand-rolling a "temporary" at-rest hash
 * (a bare SHA-256, or a plaintext compare) that reviews as harmless scaffolding
 * but silently ships as a fake-secure production hash. Here, hashing is DELEGATED
 * to a vetted, injected handle (a reviewed KDF — Argon2id or HMAC-SHA-256 with a
 * server pepper, constant-time compare). If the handle is absent, the method
 * THROWS a typed ReviewGateError. There is no fallback branch to a weak hash —
 * the weak branch does not exist.
 *
 * @param {object} ctx  injected capability context.
 *   ctx.vettedCrypto.hashSecret   : (plaintext) => Promise<string>
 *   ctx.vettedCrypto.verifySecret : (plaintext, hash) => Promise<boolean>
 */
export function createKeyHasher(ctx = {}) {
  const handleOf = (name) => ctx?.vettedCrypto?.[name];
  return {
    async hash(plaintext) {
      const hashSecret = handleOf('hashSecret');
      if (typeof hashSecret !== 'function') {
        throw new ReviewGateError('G1', 'license-key-hash', 'vetted KDF handle unavailable');
      }
      return hashSecret(plaintext);
    },
    async match(plaintext, storedHash) {
      const verifySecret = handleOf('verifySecret');
      if (typeof verifySecret !== 'function') {
        throw new ReviewGateError('G1', 'license-key-match', 'vetted verify handle unavailable');
      }
      return verifySecret(plaintext, storedHash);
    },
    ready() {
      return typeof handleOf('hashSecret') === 'function'
        && typeof handleOf('verifySecret') === 'function';
    },
  };
}

export default { ReviewGateError, realArtifact, gateErrorToHttp, createKeyHasher };
