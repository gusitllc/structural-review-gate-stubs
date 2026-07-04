# Reference Source — clean-room, illustrative

**Clean-room notice.** These files are an *independent, illustrative* reference implementation written to accompany the defensive publication [`../DEFENSIVE-PUBLICATION.md`](../DEFENSIVE-PUBLICATION.md). They contain **no proprietary code**, **no real credentials**, and **no secrets**. They reproduce the *mechanism* — Structural Review-Gate Stubs / capability-by-provisioning — not any production codebase. Every secret source is an injectable stub; the demo generates an ephemeral Ed25519 keypair at runtime and uses clearly-labeled non-real stand-ins for payment secrets.

**Dependency-free and offline.** The code uses only the Node.js standard library (`node:crypto`) and ESM modules. There is no package to install, no network call, and no external provider. Requires Node.js 18+.

**Run it:**

```bash
node example.js
```

The demo exercises all three gates in both the *unprovisioned* arm (typed `ReviewGateError` → honest HTTP 503) and the *provisioned* arm (real artifact supplied → capability activates), and shows that signature verification (G3) rejects forged webhooks even when the path is otherwise provisioned.

## Files

| File | Role | Key exports |
|---|---|---|
| `gate.js` | Shared kernel: the single typed gate error, the placeholder/absence detector, the honest-503 transport mapper, and **Gate G1** (key hasher that refuses without a vetted KDF handle). | `ReviewGateError`, `realArtifact`, `gateErrorToHttp`, `createKeyHasher` |
| `signer.js` | **Gate G2**: fail-closed Ed25519 entitlement-token signer. Every method throws until a real, parseable key loads; verify pins `alg`/`typ`/`kid`; sign enforces `jti` + bounded expiry. | `getSigner`, `signerReady` |
| `billing.js` | **Gate G3**: fail-closed money path. Checkout and webhook 503 on placeholder secrets; webhook signature is verified (HMAC-SHA256, constant-time, replay window) unconditionally and before any side-effect. | `createBilling`, `verifyWebhookSignature` |
| `example.js` | Offline runnable demonstration / acceptance harness. No dependencies, no credentials. | — |
| `schema.sql` | Illustrative data model: `licenses` (stores only the vetted-handle hash + a non-secret prefix), `token_denylist` (per-`jti` revocation), `webhook_events` (idempotency), `gate_state` (non-secret readiness mirror). | — |

**Withheld constants.** Production-tuned values (placeholder pattern, replay-window duration, TTL ceiling, key-derivation parameters, key entropy width) are withheld as trade secrets and replaced with documented-safe defaults that fully preserve the mechanism. See Appendix B of the disclosure.

**License.** AGPL-3.0-or-later, or a commercial license from Gus IT LLC (gus@gusit.de).