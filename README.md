# Structural Review-Gate Stubs

**Security capabilities shipped as typed, fail-closed throwing stubs — activated only by the presence of a vetted handle/key, not a flag.**

> Defensive publication + clean-room reference implementation.
> Author: **Gustavo Assuncao, PhD** · Publisher: **Gus IT LLC (Florida, USA)** · Date: **2026-07-03**
> License: **AGPL-3.0-or-later + commercial** (contact **gus@gusit.de**)

---

## What this is

This repository is a **defensive publication**: dated, public, enabling prior art for a software mechanism, published so the mechanism stays **free to implement** and cannot be enclosed by a later patent. It contains the full disclosure ([`DEFENSIVE-PUBLICATION.md`](./DEFENSIVE-PUBLICATION.md)) and a **clean-room, dependency-free, offline-runnable** reference implementation under [`src/`](./src).

## The mechanism in one paragraph

A security-critical capability — hashing a license key, signing an entitlement token, charging a card — ships to production as a **typed throwing stub**. The stub's dangerous methods require a **vetted provisioning artifact**: an injected cryptographic handle, a parseable Ed25519 key, or a real payment secret. If the artifact is **absent** — missing, empty, a deploy-time placeholder, or malformed — the method **throws a single typed gate error** carrying a stable gate id, which a transport boundary maps to an **honest HTTP 503** ("decision computed, issuance deferred"). Crucially, **there is no fake-secure fallback branch** in the code: an unprovisioned system can neither *forge* a security result nor *accept* a forged input. The capability is deployable, type-checkable, and reviewable while its dangerous paths are **provably unexecutable** until an operator provisions a real, reviewed artifact. Gate state is **observable non-secretly**. We call this **capability-by-provisioning**: a human review checkpoint turned into a runtime type-level invariant.

## Why publish (the prior-art purpose)

Feature flags guard *branches* (the dangerous branch still exists and can be flipped on with a placeholder credential). Secret managers *deliver* a value but say nothing about what the code does when the value is absent. Neither offers the **typed structural gate** or the **non-secret observability** disclosed here. By publishing this as dated prior art, Gus IT LLC ensures the mechanism — and the specific composition that makes it work — remains available to everyone.

## The three worked gates

| Gate | Capability | Vetted artifact | Absent behavior |
|---|---|---|---|
| **G1** | License-key hashing / matching | Injected reviewed KDF handle | Throws `ReviewGateError('G1')` — no local fake-secure hash exists |
| **G2** | Ed25519 entitlement sign / verify / JWKS | Real parseable Ed25519 private key | Throws `ReviewGateError('G2')` — cannot forge *or* accept |
| **G3** | Stripe-style checkout + webhook | Real payment + webhook secrets | 503s; signature always verified before side-effects |

## Repository layout

```
DEFENSIVE-PUBLICATION.md   # the full ~5k-word disclosure (start here)
docs/
  FIGURES.md               # mermaid diagrams + captions
  PRIOR-ART.md             # references, delta table, honest novelty nub
  OPEN-SOURCE-APP.md       # how src maps to a real app + AKS deploy sketch
src/
  gate.js                  # typed gate error, absence detector, 503 mapper, G1 hasher
  signer.js                # G2 fail-closed Ed25519 signer
  billing.js               # G3 fail-closed money path + always-on webhook verify
  example.js               # offline runnable demonstration (no deps, no creds)
  schema.sql               # illustrative data model
  README.md                # clean-room notice + files table
```

## Run the demo

No dependencies, no credentials, no network. Requires Node.js 18+ (ESM).

```bash
cd src
node example.js
```

You will see each gate refuse while unprovisioned (typed error → HTTP 503), then activate once a real artifact is supplied — where the "real" artifacts in the demo are an **ephemeral, runtime-generated** Ed25519 keypair and clearly-labeled non-real stand-ins, never actual secrets.

## Reading order

1. [`DEFENSIVE-PUBLICATION.md`](./DEFENSIVE-PUBLICATION.md) — thesis, mechanism, data model, claims.
2. [`docs/FIGURES.md`](./docs/FIGURES.md) — the diagrams.
3. [`src/`](./src) — the reference implementation; run `example.js`.
4. [`docs/PRIOR-ART.md`](./docs/PRIOR-ART.md) — where this sits relative to fail-safe design, flags, and secret managers.

## Scope and honesty

The individual ingredients (fail-safe defaults, typed errors, Ed25519/JWS, HMAC webhook verification, readiness probes) are known. What is disclosed is their **composition** into capability-by-provisioning. Empirically-tuned production constants (placeholder pattern, replay window, TTL ceiling, KDF parameters, key entropy) are withheld as trade secrets and replaced with documented-safe defaults that fully preserve the mechanism.

## License

Dual-licensed: **AGPL-3.0-or-later** for open-source use, or a **commercial license** from **Gus IT LLC**. For commercial licensing, contact **gus@gusit.de**.

The prose disclosure is dedicated as public prior art; the reference code is AGPL-3.0-or-later.