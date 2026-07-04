/**
 * example.js — offline, dependency-free demonstration of the Structural
 * Review-Gate Stub mechanism. Run: `node example.js`
 * ────────────────────────────────────────────────────────
 * Shows, for all three gates, that:
 *   (a) UNPROVISIONED  → the dangerous path is provably unexecutable
 *                        (typed ReviewGateError / honest 503), and
 *   (b) PROVISIONED    → the same code path activates with a REAL artifact.
 * No real credentials are used: an ephemeral Ed25519 keypair and a demo HMAC
 * secret are generated at runtime, purely to exercise the "artifact present" arm.
 */

import { generateKeyPairSync, createHmac, timingSafeEqual } from 'node:crypto';
import { ReviewGateError, gateErrorToHttp, createKeyHasher } from './gate.js';
import { getSigner, signerReady } from './signer.js';
import { createBilling } from './billing.js';

const line = (s) => console.log(s);
const show = (label, v) => console.log(`   ${label}:`, typeof v === 'string' ? v : JSON.stringify(v));

async function tryCall(label, fn) {
  try {
    const out = await fn();
    line(`   [ok]   ${label} -> ${typeof out === 'object' ? JSON.stringify(out) : out}`);
  } catch (e) {
    const http = (() => { try { return gateErrorToHttp(e); } catch { return null; } })();
    if (http) line(`   [gate] ${label} -> HTTP ${http.status} gate=${http.body.gate} (${e.name})`);
    else line(`   [ERR]  ${label} -> unexpected ${e.name}: ${e.message}`);
  }
}

async function main() {
  line('\n=== GATE G1: license-key hashing (absence = no vetted crypto handle) ===');
  const hasherAbsent = createKeyHasher({});
  show('ready', hasherAbsent.ready());
  await tryCall('hash("apex_lic_demo") with NO handle', () => hasherAbsent.hash('apex_lic_demo'));

  const pepper = 'demo-pepper-not-a-real-secret';
  const kdf = (pt) => Promise.resolve(createHmac('sha256', pepper).update(pt).digest('hex'));
  const kdfVerify = async (pt, stored) => {
    const a = Buffer.from(await kdf(pt)); const b = Buffer.from(String(stored));
    return a.length === b.length && timingSafeEqual(a, b);
  };
  const hasher = createKeyHasher({ vettedCrypto: { hashSecret: kdf, verifySecret: kdfVerify } });
  show('ready', hasher.ready());
  const h = await hasher.hash('apex_lic_demo');
  await tryCall('hash("apex_lic_demo") with handle', () => Promise.resolve(`${h.slice(0, 16)}...`));
  await tryCall('match(correct key)', () => hasher.match('apex_lic_demo', h));
  await tryCall('match(wrong key)', () => hasher.match('apex_lic_WRONG', h));

  line('\n=== GATE G2: Ed25519 entitlement signer (absence = no parseable key) ===');
  const placeholderSigner = getSigner({ readPem: () => 'REPLACE_ME_WITH_REAL_ED25519_PEM' });
  show('signerReady (placeholder)', signerReady(() => 'REPLACE_ME'));
  await tryCall('signEntitlement with placeholder key', () =>
    placeholderSigner.signEntitlement({ jti: 'x', not_after: Math.floor(Date.now() / 1000) + 60 }));
  await tryCall('verifyEntitlement with placeholder key', () =>
    placeholderSigner.verifyEntitlement('a.b.c'));

  const { privateKey } = generateKeyPairSync('ed25519');
  const pem = privateKey.export({ type: 'pkcs8', format: 'pem' });
  const signer = getSigner({ readPem: () => pem });
  show('signerReady (real key)', signerReady(() => pem));
  const now = Math.floor(Date.now() / 1000);
  const signed = await signer.signEntitlement({
    license_id: 'lic_demo', scopes: ['ip_researcher:use'], jti: 'jti_demo', not_after: now + 3600,
  });
  show('token (truncated)', `${signed.token.slice(0, 48)}...  kid=${signed.kid}`);
  await tryCall('verifyEntitlement(valid token)', () => signer.verifyEntitlement(signed.token));

  const parts = signed.token.split('.');
  const tampered = `${parts[0]}.${parts[1].slice(0, -1)}${parts[1].endsWith('A') ? 'B' : 'A'}.${parts[2]}`;
  await tryCall('verifyEntitlement(tampered token)', () => signer.verifyEntitlement(tampered));

  line('\n=== GATE G3: money path (absence = placeholder payment secrets) ===');
  const billingAbsent = createBilling({
    readStripeKey: () => 'REPLACE_ME', readWebhookSecret: () => 'REPLACE_ME', readPriceId: () => 'REPLACE_ME',
  });
  show('status', billingAbsent.status());
  show('checkout (unprovisioned)', await billingAbsent.checkout({ tosAccepted: true }));
  show('webhook (unprovisioned)', await billingAbsent.webhook({ rawBody: '{}', signatureHeader: '' }));

  let provisioned = null;
  const whSecret = 'whsec_demo_not_real';
  const billing = createBilling({
    readStripeKey: () => 'sk_test_demo_not_real',
    readWebhookSecret: () => whSecret,
    readPriceId: () => 'price_demo',
    provision: async (session) => { provisioned = session?.id || 'session'; },
  });
  show('status', billing.status());
  show('checkout(no ToS)', await billing.checkout({ tosAccepted: false }));
  show('checkout(ToS ok)', await billing.checkout({ tosAccepted: true }));

  const body = JSON.stringify({ id: 'evt_1', type: 'checkout.session.completed', data: { object: { id: 'cs_1' } } });
  const t = Math.floor(Date.now() / 1000);
  const good = createHmac('sha256', whSecret).update(`${t}.${body}`).digest('hex');
  show('webhook(valid sig)', await billing.webhook({ rawBody: body, signatureHeader: `t=${t},v1=${good}` }));
  show('provisioned session', provisioned);
  show('webhook(forged sig)', await billing.webhook({ rawBody: body, signatureHeader: `t=${t},v1=deadbeef` }));

  line('\n=== Summary ===');
  line('   Every dangerous capability was UNEXECUTABLE until its vetted artifact');
  line('   was provisioned. The gate is the artifact absence -- not a flag.');
  line(`   (${ReviewGateError.name} is the single typed signal -> HTTP 503.)\n`);
}

main().catch((e) => { console.error('demo failed:', e); process.exit(1); });
