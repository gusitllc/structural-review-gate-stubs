/**
 * billing.js — Gate G3: fail-closed money path with always-on webhook signature
 * verification + replay window. Clean-room reference (illustrative).
 * ────────────────────────────────────────────────────────
 * Every charge/provision entry point returns an honest 503 while the payment
 * secrets are placeholders/absent (realArtifact() === null). The webhook ALWAYS
 * verifies the provider signature (HMAC-SHA256 over `${t}.${rawBody}`) with a
 * bounded timestamp tolerance BEFORE acting — an unsigned or forged event can
 * never provision. Signature verification is NOT gated on provisioning state:
 * it is structurally unconditional. Only real, reviewed keys activate the live
 * charge path — never a fake-secure charge.
 */

import { createHmac, timingSafeEqual } from 'node:crypto';
import { realArtifact } from './gate.js';

// Replay tolerance (seconds). Production value is [WITHHELD — trade secret];
// the documented-safe default below is 5 minutes.
const REPLAY_TOLERANCE_SECONDS = 300;

/** Constant-time webhook signature check + timestamp freshness (replay window). */
export function verifyWebhookSignature(rawBody, sigHeader, secret, opts = {}) {
  const tolerance = opts.toleranceSec ?? REPLAY_TOLERANCE_SECONDS;
  const now = (opts.now || (() => Math.floor(Date.now() / 1000)))();
  const parts = Object.fromEntries(String(sigHeader || '').split(',').map((p) => {
    const i = p.indexOf('='); return [p.slice(0, i), p.slice(i + 1)];
  }));
  const t = Number(parts.t); const v1 = parts.v1;
  if (!Number.isFinite(t) || !v1) return false;
  if (Math.abs(now - t) > tolerance) return false;               // replay window
  const expected = createHmac('sha256', secret).update(`${t}.${rawBody}`).digest('hex');
  const a = Buffer.from(expected); const b = Buffer.from(v1);
  return a.length === b.length && timingSafeEqual(a, b);          // constant-time
}

/**
 * Build the money path. All secret sources are injectable getters so the module
 * is offline and credential-free.
 * @param {object} deps
 *   deps.readStripeKey     : () => string   secret key (placeholder => absent)
 *   deps.readWebhookSecret : () => string   webhook signing secret
 *   deps.readPriceId       : () => string   configured price id
 *   deps.provision         : (session) => Promise<void>  reviewed provisioner
 *   deps.suspend           : (subscription) => Promise<void>
 *   deps.now               : () => number   (optional)
 */
export function createBilling(deps = {}) {
  const stripeKey = () => realArtifact(deps.readStripeKey?.() || '');
  const webhookSecret = () => realArtifact(deps.readWebhookSecret?.() || '');
  const priceId = () => realArtifact(deps.readPriceId?.() || '');

  return {
    /** Create a checkout session — 503 until the live keys + price are real. */
    async checkout({ tosAccepted } = {}) {
      const key = stripeKey();
      if (!key) return { status: 503, body: { ok: false, error: 'billing not provisioned (money gate)', gate: 'G3' } };
      if (!priceId()) return { status: 503, body: { ok: false, error: 'price not configured', gate: 'G3' } };
      if (tosAccepted !== true) return { status: 400, body: { ok: false, error: 'terms must be accepted' } };
      // A real integration would POST to the provider here using `key`.
      return { status: 200, body: { ok: true, checkout: 'created' } };
    },

    /** Handle a signed webhook. Signature is verified UNCONDITIONALLY; provision
     *  only runs on a verified, fresh, recognised event. */
    async webhook({ rawBody, signatureHeader, now } = {}) {
      const secret = webhookSecret();
      if (!secret) return { status: 503, body: { ok: false, error: 'webhook not provisioned (money gate)', gate: 'G3' } };
      if (!verifyWebhookSignature(rawBody, signatureHeader, secret, { now: now && (() => now) })) {
        return { status: 400, body: { ok: false, error: 'invalid signature' } };
      }
      let evt;
      try { evt = JSON.parse(rawBody); } catch { return { status: 400, body: { ok: false, error: 'bad payload' } }; }
      try {
        if (evt.type === 'checkout.session.completed') await deps.provision?.(evt.data?.object);
        else if (evt.type === 'customer.subscription.deleted') await deps.suspend?.(evt.data?.object);
        return { status: 200, body: { ok: true, received: true, type: evt.type } };
      } catch (e) {
        return { status: 500, body: { ok: false, error: e.message } };
      }
    },

    /** Non-secret gate state for the health/status surface. */
    status() {
      return { ready: !!stripeKey(), webhook_ready: !!webhookSecret(), price_configured: !!priceId() };
    },
  };
}

export default { createBilling, verifyWebhookSignature };
