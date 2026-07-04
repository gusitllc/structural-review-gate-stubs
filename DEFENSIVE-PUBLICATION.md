# Structural Review-Gate Stubs: Security Capabilities Shipped as Typed Fail-Closed Throwing Stubs Activated Only by Vetted-Handle/Key Presence

### Capability-by-provisioning — turning a human security-review checkpoint into a runtime type-level invariant whose dangerous paths are provably unexecutable until a vetted artifact is present

| Field | Value |
|---|---|
| Document type | Technical Defensive Publication (public prior art) |
| Title | Structural Review-Gate Stubs: Security Capabilities Shipped as Typed Fail-Closed Throwing Stubs Activated Only by Vetted-Handle/Key Presence |
| Author | Gustavo Assuncao, PhD |
| Publisher | Gus IT LLC (Florida, USA) |
| Publication date | 2026-07-03 |
| Version | 1.0 |
| Classification | Public |
| License | AGPL-3.0-or-later + commercial (Gus IT LLC) |
| Deposit channel | Public Git repository + defensive-publication archive |
| Field | repo-apex / software licensing + billing; application security; fail-closed system design |

## Abstract

This publication discloses **Structural Review-Gate Stubs**, a software design in which a security-critical capability ships to production as a **typed, fail-closed throwing stub** whose *activation gate is the presence of a vetted provisioning artifact* — an injected cryptographic handle, a parseable asymmetric signing key, or a genuine payment secret — and **not** a boolean feature flag or an environment toggle. When the artifact is absent, malformed, or a deploy-time placeholder, the capability's dangerous operation is not merely disabled; **the safe-looking fallback branch does not exist in the code**. Attempting the operation raises a single typed gate error carrying a stable gate identifier, which a transport boundary maps to an **honest HTTP 503 with the authorization decision computed but issuance deferred**. The consequence is a property we call **capability-by-provisioning**: dangerous paths are *provably unexecutable* until an operator provisions a real, reviewed artifact, while the surrounding code deploys, type-checks, imports cleanly, and passes code review as ordinary production code. Gate state is **observable non-secretly** via boolean readiness surfaces. We ground the disclosure in three concrete gates — a license-key hasher that refuses without a vetted key-derivation handle, an Ed25519 entitlement-token signer whose sign/verify/publish methods throw until a real key loads, and a Stripe-style money path that 503s on placeholder secrets while *always* verifying webhook signatures within a replay window — and we provide a clean-room, dependency-free, offline-runnable reference implementation, a data model, a worked example, a prior-art delta, and enabling claims.

---

## 1. Executive Summary

### 1.1 Thesis

A recurring failure mode in the delivery of security-critical software is the **"fake-secure stub"**: to unblock development, an engineer writes a placeholder implementation of a dangerous capability — a hash function, a token signer, a payment charge — that *looks* secure, *type-checks*, and *ships*, but is in fact a no-op or a weakly-secured stand-in. Because it presents the same interface as the real thing, it silently reaches production, where it hashes secrets with a reversible transform, accepts forged tokens, or charges a card with a test key. The industry's normal countermeasures — a human review checkpoint ("do not merge until the crypto review passes"), a feature flag ("dangerous path is off in prod"), or a secret manager ("the real key is injected at deploy") — each fail in a distinct way: a review checkpoint is advisory and drifts out of date; a flag can be flipped true while the underlying implementation is still fake-secure; a secret manager injects a secret but has *no opinion* about what the code does when the secret is absent or a placeholder.

This publication discloses a mechanism that converts the **human review checkpoint into a runtime, type-level invariant**. Instead of a flag guarding a fake-secure branch, the *dangerous branch is never written*. The capability is a **typed throwing stub**: every dangerous method first requires a **vetted provisioning artifact** (an injected handle, a parseable key, a real secret); if the artifact is absent, the method throws a **single typed gate error**; and there is *no alternative code path* that produces a result without the artifact. The gate is therefore **the absence of the artifact**, checked structurally at the point of use, not a boolean somebody can flip.

### 1.2 Named contributions

1. **Capability-by-provisioning as a structural invariant.** The activation condition for a dangerous capability is the *presence and validity of a vetted artifact*, enforced by the code's own control flow, such that no configuration change, flag flip, or environment variable can activate the dangerous path without a genuine artifact.
2. **The absence-is-the-gate principle.** A placeholder or malformed artifact is treated as **absent**, so an unprovisioned deployment can neither **forge** a security result (produce a fake-secure output) nor **accept** a forged input (validate an attacker's token or event). Absence is a *value*, not merely an error condition.
3. **A single typed gate signal with honest transport mapping.** All gates raise one error type carrying a stable **gate identifier**; a transport boundary maps it to an **honest 503** that says "not provisioned," distinct from a 500 ("broken") and — critically — never a 200 ("succeeded"). The decision is computed; only issuance is deferred.
4. **Non-secret observability of gate state.** Each gate exposes a boolean readiness surface (per-gate `ready`, or a combined status object) that lets operators and dashboards see *which capabilities are provisioned* without exposing any secret material.
5. **Fail-closed by construction across three orthogonal capability classes** — key hashing (delegated to a vetted handle), asymmetric token signing (real key required to sign *or* verify), and a money path (placeholder secrets 503, signatures always verified) — demonstrating that the pattern generalizes.

### 1.3 Why disclose

The mechanism is broadly applicable to any system that ships security-critical capabilities ahead of their credentials — which is nearly every modern SaaS, licensing server, or billing gateway. Gus IT LLC publishes this disclosure as dated public prior art so the mechanism remains **free to implement** and cannot be enclosed by a later patent. The reference implementation is offered under AGPL-3.0-or-later with a commercial option.

---

## 2. Problem and the Inadequacy of Prior Art

### 2.1 The fake-secure stub, precisely

Consider a licensing server that must hash a distributed license key before storing it. The correct implementation delegates to a reviewed key-derivation function (Argon2id, or HMAC-SHA-256 with a server-side pepper and constant-time comparison). During early development the reviewed KDF service is not yet wired in. The tempting shortcut is:

```
function hashKey(k) { return sha256(k); }   // "temporary"
```

This compiles, returns a plausible-looking hex string, and satisfies every caller and test. It also (a) is unsalted and unpeppered, (b) is not memory-hard, and (c) will be forgotten and shipped. The at-rest store is now trivially attackable. The defect is **invisible at the interface**: the fake and the real hasher have the same signature and the same return type.

The same shape recurs for a **token signer** (a stub that returns a static or trivially-forgeable "signature," or worse, a `verify()` that returns `true`) and for a **payment path** (a stub that "charges" with a test key, or a webhook handler that provisions without verifying the provider's signature).

### 2.2 Why the three standard countermeasures fail

**Human review checkpoints** ("crypto review must pass before this merges") are *organizational*, not *technical*. They rely on a reviewer noticing the stub, on the checkpoint being re-run after later edits, and on nobody bypassing the merge gate. They drift: a stub that passed review as "clearly temporary" can be silently promoted to production by a later refactor that removes the surrounding scaffolding but keeps the fake body.

**Feature flags** guard *branches*, not *implementations*. A flag `SIGNING_ENABLED=false` typically selects between "do nothing" and "do the dangerous thing." The dangerous branch — including any fake-secure stand-in — *still exists in the binary*. Flipping the flag to `true` in production activates whatever that branch contains, fake-secure or not. Flags also have no notion of whether the *credential* the branch needs is real; a flag can be `true` while the key is a placeholder, yielding a signer that either crashes unpredictably or, worse, signs with a degenerate key.

**Secret managers** (Vault, cloud KMS, sealed Secrets) solve *delivery* of a credential but are silent on *code behavior in the credential's absence*. They inject a value; they do not require that the code treat a missing or placeholder value as a hard, typed refusal. A secret manager will happily inject the literal string `REPLACE_ME` if that is what the manifest says, and the application must still decide — on its own — that this means "absent."

**Type systems** normally cannot express "this method is callable only after a runtime artifact loads." A method's type says it *can* be called; nothing in the type prevents calling it before provisioning.

### 2.3 The gap

None of these mechanisms deliver, together: (i) a *structural* guarantee that the dangerous path cannot run without a real artifact; (ii) *typed* refusal (a single error class the whole system can route); (iii) *honest transport* semantics (503 = not provisioned, decision deferred, never a silent success); and (iv) *non-secret observability* of which capabilities are live. The mechanism disclosed here provides all four.

---

## 3. The Mechanism in Detail

### 3.1 Definitions

- **Capability** — a security-critical operation (hash a key, sign a token, verify a token, publish a public key set, create a charge, provision on a paid event).
- **Vetted provisioning artifact** — the concrete thing whose presence activates the capability: an *injected handle* (a function reference into a reviewed service), a *parseable key* (a real Ed25519 private key in PEM), or a *real secret* (a payment secret / webhook signing secret / price identifier that is not a placeholder).
- **Absent** — the artifact is missing, empty, a recognized deploy-time placeholder (pattern `[WITHHELD — trade secret]`; documented-safe default matches a leading `REPLACE_ME` token), or *malformed* (an unparseable or wrong-type key). Absence is a first-class value.
- **Gate** — the runtime check, at the point of use, that the artifact is present; if absent, a typed error is raised and there is **no** alternative branch that produces a result.
- **Gate error** — a single error type carrying a stable **gate identifier** (`G1`, `G2`, `G3`, …) and a **capability** label and an HTTP status of 503.

### 3.2 The core invariant

For every gated capability `C` with artifact `A`:

> `C` produces a security-meaningful result **iff** `A` is present and valid. Otherwise `C` raises the typed gate error. There exists **no** code path through `C` that returns a result while `A` is absent.

This is the difference from a flag: a flag adds a *branch* (`if enabled: dangerous() else: nothing`); the gate *removes* the dangerous branch's unconditional reachability by making the artifact a **precondition of the only branch that exists**.

### 3.3 Gate lifecycle (state machine)

```mermaid
stateDiagram-v2
    [*] --> ABSENT: deployed with placeholder / no artifact
    ABSENT --> ABSENT: call C() -> throw GateError -> HTTP 503 (decision deferred)
    ABSENT --> PROVISIONED: operator seals a REAL, vetted artifact
    PROVISIONED --> ACTIVE: artifact parses / handle is a function
    PROVISIONED --> ABSENT: artifact is malformed/placeholder (treated as absent)
    ACTIVE --> ACTIVE: call C() -> real result
    ACTIVE --> ABSENT: artifact rotated out / removed
    note right of ABSENT
      Dangerous path is UNEXECUTABLE.
      Cannot FORGE (produce fake result)
      nor ACCEPT (validate forged input).
      Gate state is observable (boolean).
    end note
```

The crucial edge is `PROVISIONED --> ABSENT` on a malformed artifact: **loading never fails open**. A wrong-curve key, an unparseable PEM, or a placeholder collapses to the same `ABSENT` state as "no artifact at all."

### 3.4 Gate G1 — key hashing that refuses without a vetted handle

The key hasher is constructed with an injected context. Its dangerous methods (`hash`, `match`) look up a **handle** — a function reference into a reviewed cryptographic service — and *refuse* if the handle is not a function. There is no local hashing fallback; the fake-secure branch is not written.

```mermaid
sequenceDiagram
    participant Caller
    participant G1 as KeyHasher (G1)
    participant KDF as Vetted KDF handle (injected)
    Caller->>G1: hash(plaintextKey)
    alt handle is a function (PRESENT)
        G1->>KDF: hashSecret(plaintextKey)
        KDF-->>G1: opaque at-rest hash
        G1-->>Caller: hash
    else handle absent (placeholder deploy)
        G1-->>Caller: throw ReviewGateError('G1', 'license-key-hash')
        Note over Caller,G1: no local SHA fallback exists -> cannot ship fake-secure hash
    end
```

Because `hash` and `match` both require the handle, an unprovisioned environment can neither store a weak hash nor validate a presented key against one. The plaintext key is shown exactly once at issuance; only the vetted-handle hash persists.

### 3.5 Gate G2 — Ed25519 signer that throws until a real key loads

The signer is always constructed and always returns a fully-typed object with `signEntitlement`, `verifyEntitlement`, and `publicJwks`. Every method calls an internal `requireKeys()` that loads the Ed25519 key material from an injectable source. Loading returns **null (absent)** for an empty value, a placeholder, a PEM that does not parse, or a key that is not Ed25519. When `requireKeys()` sees null, it throws the typed gate error. The single most important property:

> An unprovisioned environment can neither **forge** a token (because `signEntitlement` throws) nor **accept** a forged token (because `verifyEntitlement` throws). Fail-closed applies symmetrically to signing *and* verification.

```mermaid
flowchart TD
    A["getSigner() -> typed object (always)"] --> B["method call: sign / verify / publicJwks"]
    B --> C["requireKeys(): loadKeys(readPem)"]
    C --> D{"real, parseable Ed25519 key?"}
    D -- "no: empty / placeholder / malformed / wrong curve" --> E["throw ReviewGateError('G2')"]
    D -- "yes" --> F["derive kid = sha256(pubkey.x)[..n]"]
    F --> G{"which method?"}
    G -- sign --> H["enforce jti present AND not_after within TTL ceiling; EdDSA sign"]
    G -- verify --> I["PIN alg=EdDSA, typ, kid BEFORE trusting payload; require finite unexpired not_after"]
    G -- publicJwks --> J["emit OKP/Ed25519 JWK (public only)"]
    E --> K["gateErrorToHttp -> 503 decision_deferred"]
```

Additional structural safeties folded into G2 (each independently valuable, each disclosed here): the signer **derives the key id** from the public key so a rotated key yields a new `kid` automatically; the verify path **pins `alg`/`typ`/`kid` before trusting the payload** (algorithm-confusion defense); the signer **enforces a mandatory per-token `jti` and a finite `not_after` within a hard TTL ceiling** so a mis-set expiry cannot mint a long-lived or eternal token; and a **missing expiry is rejected** rather than read as "never expires." Per-token revocation is enforced by the caller against a `jti` denylist, bounding revocation latency to one TTL independent of any offline grace window.

### 3.6 Gate G3 — money path that 503s on placeholders while always verifying signatures

The billing surface treats every payment secret through the same absence lens: a placeholder `STRIPE_SECRET_KEY` / `STRIPE_WEBHOOK_SECRET` / price identifier is **absent**, so `checkout` and the webhook handler return an honest 503. The subtle and important part is that **signature verification is *not* gated on provisioning** — it is structurally unconditional whenever the webhook secret *is* present, and it runs *before* any provisioning side-effect:

```mermaid
flowchart TD
    W["POST /billing/webhook (raw body)"] --> S{"webhook secret real?"}
    S -- "no (placeholder)" --> S503["503 not provisioned (G3)"]
    S -- yes --> V["verify HMAC-SHA256 over t.rawBody + replay window"]
    V --> VOK{"signature valid AND fresh?"}
    VOK -- no --> B400["400 invalid signature"]
    VOK -- yes --> IDEM{"event id already processed?"}
    IDEM -- yes --> DUP["200 duplicate (idempotent)"]
    IDEM -- no --> ACT["dispatch: provision on paid checkout / suspend on cancel"]
    ACT --> OK200["200 received"]
```

Three fail-closed properties in G3: (1) an **unsigned or forged event can never provision** — verification precedes side-effects and uses a constant-time compare within a bounded **replay window** (`[WITHHELD — trade secret]`; documented-safe default 5 minutes); (2) the **live charge path activates only with a real key** — never a fake-secure charge; and (3) an **idempotency spine** ensures at-least-once delivery cannot mint a second license.

### 3.7 The single typed signal and honest transport mapping

All three gates raise **one** error type. A transport boundary calls a mapper that turns a gate error into a 503 body carrying the gate id and a non-secret `decision_deferred: true` marker, and **re-throws everything else** so genuine bugs surface as 500s rather than being mislabeled "not provisioned."

```mermaid
sequenceDiagram
    participant Client
    participant Route
    participant Gate as Gated capability
    participant Map as gateErrorToHttp
    Client->>Route: request that needs capability C
    Route->>Gate: C(...)
    alt artifact present
        Gate-->>Route: real result
        Route-->>Client: 200 { ok:true, ... }
    else artifact absent
        Gate-->>Route: throw ReviewGateError(gate)
        Route->>Map: map(err)
        Map-->>Route: { status:503, body:{ gate, decision_deferred:true } }
        Route-->>Client: 503 (honest: not provisioned)
    else genuine bug
        Gate-->>Route: throw TypeError/RangeError/...
        Route->>Map: map(err)
        Map-->>Route: re-throw
        Route-->>Client: 500 (honest: broken)
    end
```

The tri-state — **200 provisioned / 503 not-provisioned / 500 broken** — is a disclosed part of the mechanism: it keeps "not yet provisioned" categorically distinct from both success and failure, which is what makes the surface safe to deploy early.

### 3.8 Non-secret observability

Each gate exposes a boolean readiness surface: G1 `ready()` (are both handles functions?), G2 `signerReady(readPem)` (does a real key load?), G3 `status()` (`{ ready, webhook_ready, price_configured }`). None of these returns any secret material — only whether provisioning has occurred. This lets a portal, an ops dashboard, or a readiness probe display *exactly which dangerous capabilities are live* without ever exposing a key, a hash, or a secret. Observability is a deliberate part of the mechanism: a fail-closed capability that is *silently* off is operationally dangerous; a fail-closed capability whose *provisioning state is visible* is operable.

---

## 4. Data Model

The mechanism is code-centric, but it interacts with a small persisted model. Full DDL is in `src/schema.sql` (illustrative). Key points:

- **`licenses.key_hash`** stores *only* the output of the G1 vetted handle — never plaintext, never a hand-rolled local hash. **`licenses.key_prefix`** stores a *non-secret* display prefix (exactly the configured key prefix, never any random-body characters — slicing a fixed width would leak secret entropy into staff/tenant listings).
- **`token_denylist(jti, license_id, reason, revoked_at)`** implements per-token (G2) revocation; a revoked `jti` fails verification within one TTL.
- **`webhook_events(event_id, type, status, …)`** is the G3 idempotency spine; a claimed event id cannot mint a second license.
- **`gate_state(gate, provisioned, observed_at, note)`** is an optional persisted mirror of the non-secret readiness surface — booleans only.

The model deliberately holds **no** secret at rest beyond salted/peppered hashes and public key material; the private signing key lives only in a sealed secret and is never in git, never in a tenant-facing image, never logged.

```mermaid
erDiagram
    LICENSEES ||--o{ LICENSES : owns
    LICENSES ||--o{ TOKEN_DENYLIST : revokes
    LICENSEES {
      uuid id PK
      uuid billing_customer_id
      text org_slug
    }
    LICENSES {
      uuid id PK
      uuid licensee_id FK
      text key_hash "G1 vetted-handle output ONLY"
      text key_prefix "non-secret"
      text state
    }
    TOKEN_DENYLIST {
      text jti PK
      uuid license_id FK
      text reason
    }
    WEBHOOK_EVENTS {
      text event_id PK
      text type
      text status
    }
    GATE_STATE {
      text gate PK
      boolean provisioned
    }
```

---

## 5. Worked Example

The reference `src/example.js` runs offline with no dependencies and exercises all three gates in both arms. Its output demonstrates the invariant directly.

**G1 (key hashing).** With *no* injected handle, `hasher.ready()` is `false` and `hash('apex_lic_demo')` throws a gate error that maps to `HTTP 503 gate=G1`. After injecting a reviewed KDF handle (an HMAC-with-pepper stand-in, purely to exercise the "present" arm), `ready()` is `true`, `hash` returns an opaque digest, `match(correct)` is `true`, and `match(wrong)` is `false`. There is no run in which a hash is produced *without* the handle.

**G2 (Ed25519 signer).** With a placeholder PEM, `signerReady` is `false`; both `signEntitlement` and `verifyEntitlement` throw and map to `HTTP 503 gate=G2` — the environment can neither forge nor accept. After generating an *ephemeral, demo-only* Ed25519 keypair at runtime (no stored credential), the same signer object signs a short-lived entitlement, `verifyEntitlement(valid)` returns `{ valid: true, claims }`, and a one-character payload tamper yields `{ valid: false, reason: 'bad_signature' }`.

**G3 (money path).** With placeholder secrets, `status()` is all-false and both `checkout` and `webhook` return honest 503s. After supplying demo secrets (clearly non-real stand-ins) and a reviewed provisioner, a correctly HMAC-signed `checkout.session.completed` event provisions (the demo records the session id), while a forged signature is rejected with `400 invalid signature` — even though the path is otherwise provisioned. This is the "signature always verified, before side-effects" property in action.

The demo prints a summary line stating the invariant: *every dangerous capability was unexecutable until its vetted artifact was provisioned; the gate is the artifact's absence, not a flag.*

---

## 6. Prior-Art Delta

| Dimension | Feature flag | Secret manager (Vault/KMS/Secrets) | Config/env toggle | Human review checkpoint | **Structural Review-Gate Stub (this disclosure)** |
|---|---|---|---|---|---|
| What gates the capability | a boolean | delivery of a value | a string/boolean | a person | **presence + validity of a vetted artifact, checked at point of use** |
| Does a fake-secure branch exist? | **yes** (guarded, still in binary) | n/a (delivery only) | **yes** | depends | **no — the dangerous fallback is not written** |
| Placeholder/malformed artifact | flag can still be true | injected verbatim | passes as a value | may be missed | **treated as ABSENT → fail-closed** |
| Can it forge without a real key? | possibly | n/a | possibly | possibly | **no** |
| Can it accept a forged input? | possibly | n/a | possibly | possibly | **no (verify also throws)** |
| Signal on absence | ad hoc | error/empty | ad hoc | — | **single typed error + gate id** |
| Transport semantics | app-defined | app-defined | app-defined | — | **honest 503 (decision deferred), distinct from 500 and 200** |
| Observability of readiness | flag value | secret presence (often opaque) | env value | — | **non-secret boolean readiness per gate** |
| Enforcement locus | branch selection | infrastructure | environment | organization | **the code's own control flow (type-level invariant)** |

**The honest novelty nub.** Individually, fail-closed design, typed errors, Ed25519 JWS, webhook HMAC verification, and readiness probes are all known. What is disclosed here is their *composition into a single discipline*: **making the presence of a vetted provisioning artifact the sole activation condition of a security capability, such that (a) the dangerous fallback branch is absent from the code, (b) absence includes placeholder and malformed artifacts, (c) refusal is a single typed signal mapped to an honest 503 with the decision computed but issuance deferred, and (d) provisioning state is observable non-secretly** — i.e., turning a human review checkpoint into a runtime type-level invariant ("capability-by-provisioning"). Feature flags and secret managers offer neither the typed structural gate nor the observability. See `docs/PRIOR-ART.md` for references.

---

## 7. Claims

The following claims describe the disclosed mechanism to establish the metes and bounds of the public prior art. They are written in claim style but are dedicated to the public.

### Independent claim

**1.** A method for delivering a security-critical software capability to a running system, comprising: constructing a capability object that always presents a fixed, typed interface for a dangerous operation; upon invocation of the dangerous operation, checking at the point of use for the presence and validity of a vetted provisioning artifact required by that operation; producing a security-meaningful result **if and only if** the artifact is present and valid; and, when the artifact is absent — where absence includes the artifact being missing, empty, a recognized placeholder token, or malformed — raising a single typed gate error carrying a stable gate identifier, wherein the capability object contains **no** alternative code path that produces a result for the dangerous operation while the artifact is absent, such that the dangerous operation is provably unexecutable until the artifact is provisioned while the capability object remains deployable, type-checkable, and reviewable.

### Dependent / additional claims

**2.** The method of claim 1, wherein the vetted provisioning artifact is an injected function handle into a reviewed cryptographic service, and the dangerous operation is hashing or matching a secret key, the operation raising the typed gate error when the handle is not a callable.

**3.** The method of claim 1, wherein the vetted provisioning artifact is an asymmetric private key, and both a signing operation and a verification operation raise the typed gate error when no real, parseable key of the required type loads, such that an unprovisioned system can neither forge a signed token nor accept a forged one.

**4.** The method of claim 3, wherein loading the key returns an absent value for a placeholder, an unparseable encoding, or a key of the wrong algorithm/curve, so that key loading never fails open.

**5.** The method of claim 3, wherein a key identifier is derived from the corresponding public key such that rotating the key yields a new identifier automatically.

**6.** The method of claim 3, wherein the verification operation pins the token's algorithm, type, and key identifier fields before trusting the token payload, defending against algorithm-confusion.

**7.** The method of claim 3, wherein the signing operation enforces a mandatory per-token identifier and a finite expiry bounded by a hard time-to-live ceiling, and the verification operation rejects a token lacking a finite expiry.

**8.** The method of claim 1, wherein the vetted provisioning artifact is a payment-provider secret, and a charge-creating operation raises a not-provisioned response when the secret is a placeholder, while never executing a charge with a placeholder secret.

**9.** The method of claim 8, wherein an inbound webhook handler verifies the provider's signature over the raw body within a bounded replay window using a constant-time comparison, and performs said verification unconditionally and prior to any provisioning side-effect, such that an unsigned or forged event cannot provision.

**10.** The method of claim 9, further comprising an idempotency record keyed by provider event identifier, whereby at-least-once delivery cannot cause a duplicate provisioning.

**11.** The method of claim 1, further comprising mapping the typed gate error at a transport boundary to a 503 response indicating that a decision was computed but issuance is deferred, while re-raising errors that are not the typed gate error so that genuine faults are reported distinctly.

**12.** The method of claim 11, wherein the transport boundary distinguishes three states — a success state, a not-provisioned state signaled by said 503, and a fault state signaled by a 500 — such that not-provisioned is never conflated with success or fault.

**13.** The method of claim 1, further comprising exposing a non-secret readiness surface indicating, per gate, whether its vetted provisioning artifact is present and valid, without exposing any secret material.

**14.** The method of claim 1, wherein the recognized placeholder token, a replay-window duration, a time-to-live ceiling, and key-derivation parameters are supplied by a configuration layer rather than hardcoded at the point of use, with documented-safe defaults.

**15.** The method of claim 1, wherein an at-rest store persists only the output of the vetted hashing handle and a non-secret display prefix, and never persists the plaintext secret or a hand-rolled local hash.

**16.** The method of claim 1, wherein the capability object's fixed typed interface is identical whether or not the artifact is present, so that callers, tests, and static analysis are unaffected by provisioning state.

**17.** A system comprising one or more processors and memory storing instructions that, when executed, perform the method of any of claims 1–16.

**18.** A non-transitory computer-readable medium storing instructions that, when executed, perform the method of any of claims 1–16.

---

## Appendix A — Threat Model and Fail-Closed Rationale

The mechanism defends against three adversary/accident classes. **(A) The forgetful engineer** who ships a fake-secure stub: prevented because the fake branch is not written; the only branch requires the real artifact. **(B) The mis-configuring operator** who deploys with placeholder secrets: prevented because placeholders are absence, yielding honest 503s and visible non-ready gate state rather than silent fake-secure operation. **(C) The active attacker** who submits forged tokens or unsigned webhook events to an unprovisioned or partially-provisioned system: prevented because verification also fails closed (throws when no key) and, when the verify secret is present, signatures are checked unconditionally within a replay window before any side-effect. In all three, the failure direction is **closed** (refuse) rather than **open** (proceed).

## Appendix B — Withheld Constants

The following are empirically tuned in the production system and are withheld as trade secrets; the reference uses documented-safe defaults that preserve the mechanism: the exact placeholder-detection pattern (`[WITHHELD — trade secret]`; default matches a leading `REPLACE_ME` token); the webhook replay-window duration (`[WITHHELD — trade secret]`; default 5 minutes); the entitlement-token TTL ceiling (`[WITHHELD — trade secret]`; default 24 hours); key-derivation parameters for the vetted hashing handle (Argon2id memory/time/parallelism, or HMAC pepper source; `[WITHHELD — trade secret]`); and the license-key entropy width (`[WITHHELD — trade secret]`). None of these constants is necessary to practice the invariant; they tune, not enable.

## Appendix C — Generalization

Although grounded in licensing and billing, the pattern applies to any capability with a provisioning precondition: an email/SMS sender gated on a real provider handle; a data-export path gated on a customer-managed encryption key; an outbound-webhook signer gated on a tenant key; a model-inference path gated on a real API credential. In each case: fixed typed interface, artifact-presence as the sole gate, absence-includes-placeholder-and-malformed, single typed error mapped to an honest 503, and non-secret readiness observability.

## Appendix D — Reference Implementation Inventory

`src/gate.js` (typed gate error, placeholder/absence detector, honest-503 mapper, G1 key hasher), `src/signer.js` (G2 fail-closed Ed25519 signer), `src/billing.js` (G3 fail-closed money path + always-on webhook verification), `src/example.js` (offline runnable demonstration), and `src/schema.sql` (illustrative data model). All are clean-room, dependency-free (Node.js standard library only), and contain no proprietary code or real credentials.

---

*Published 2026-07-03 by Gus IT LLC (Florida, USA), authored by Gustavo Assuncao, PhD. Licensed AGPL-3.0-or-later with a commercial option (contact gus@gusit.de). This document is dedicated as public prior art.*