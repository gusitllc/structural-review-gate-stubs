# Open-Source Reference App and Deployment Sketch

## What the reference implements

The reference source under `src/` is a faithful, clean-room distillation of a real licensing + billing gateway. It maps to an open-source application as follows.

- **`src/gate.js`** is the shared kernel every service imports: the single `ReviewGateError` type, the `realArtifact()` absence/placeholder detector, the `gateErrorToHttp()` transport mapper, and the G1 `createKeyHasher()` that refuses without a vetted key-derivation handle. In a full app this is a tiny library depended on by both the licensing server and the billing gateway, guaranteeing one error type and one honest-503 convention across services.
- **`src/signer.js`** is the licensing server's entitlement-token signer (G2). In production it is wired into two routes: a `POST /v1/entitlements` that mints a short-lived signed token for a heartbeating client, and a `GET /v1/keys` JWKS endpoint serving the public key for offline verification by the product. Both throw the typed gate error until a real Ed25519 key is sealed, so the endpoints exist and route from day one but cannot issue or validate anything forgeable.
- **`src/billing.js`** is the payment gateway (G3): a `POST /app/api/billing/checkout` that 503s until real keys and a price id are present, a `POST /billing/webhook` that always verifies the provider signature within a replay window before provisioning, and a `GET /app/api/billing/status` that returns the non-secret readiness booleans for the customer portal and ops dashboards.
- **`src/example.js`** is the acceptance harness — it is the app's own proof that every dangerous path is unexecutable until provisioned, runnable in CI with `node example.js` and zero dependencies.

## Wiring into an Express-style gateway

```js
import express from 'express';
import { gateErrorToHttp, createKeyHasher } from './gate.js';
import { getSigner } from './signer.js';
import { createBilling } from './billing.js';

const app = express();
const signer = getSigner({ readPem: () => process.env.APEX_LICENSE_SIGNING_KEY || '' });
const hasher = createKeyHasher({ vettedCrypto: reviewedKdfService }); // injected, reviewed
const billing = createBilling({
  readStripeKey: () => process.env.STRIPE_SECRET_KEY || '',
  readWebhookSecret: () => process.env.STRIPE_WEBHOOK_SECRET || '',
  readPriceId: () => process.env.APEX_PRICE_ID || '',
  provision: reviewedProvisioner, suspend: reviewedSuspender,
});

// One error boundary turns every gate error into an honest 503.
app.use((err, _req, res, next) => {
  try { const { status, body } = gateErrorToHttp(err); res.status(status).json(body); }
  catch (e) { next(e); } // genuine faults -> 500
});
```

The gateway deploys with placeholder secrets: `/v1/keys` and `/billing/webhook` are live and return honest 503s; the readiness surface shows every gate `false`. An operator later seals the real Ed25519 key and payment secrets into the secret store; the same pods now activate the capabilities with no code change and no flag flip. Readiness flips to `true` and is visible on the dashboard.

## AKS / Kubernetes deployment sketch

- **Secrets, not flags, are the lever.** The Ed25519 signing key (`APEX_LICENSE_SIGNING_KEY`, an Ed25519 PKCS8 PEM) and the payment secrets live in a Kubernetes `Secret` (or, better, are projected from an external KMS/Vault via CSI). The manifest ships with `REPLACE_ME` placeholders in the non-production overlay; the production overlay is sealed with real values by an operator with the review sign-off. Because placeholders read as absent, a mis-applied overlay fails closed, not open.
- **The private key never enters a tenant-facing image or log.** Products embed only the public key served at `/v1/keys`. Rotation is a new `kid` (derived from the public key) plus a secret update; old tokens expire by TTL.
- **Readiness probes read the gate state.** A `readinessProbe` may hit `/app/api/billing/status` and the signer readiness surface; ops dashboards render the non-secret booleans so "which capabilities are live in which namespace" is visible at a glance.
- **Deploy flow.** Build the single image, roll it out; the capability surface is dark-but-honest until secrets are sealed. This decouples *code deployment* from *capability activation* — the core operational benefit of capability-by-provisioning: you can ship, review, and stage the dangerous surface long before its credentials exist, with a structural guarantee it cannot misfire.

The reference is offered under AGPL-3.0-or-later (commercial option available) so downstream projects can adopt the pattern directly.