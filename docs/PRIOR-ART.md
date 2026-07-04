# Prior Art

This note situates *Structural Review-Gate Stubs* against public prior art and states, honestly, what is and is not novel.

## References

- **Fail-safe / fail-secure design.** J. H. Saltzer and M. D. Schroeder, "The Protection of Information in Computer Systems," *Proceedings of the IEEE*, 63(9), 1975 — the "fail-safe defaults" principle (default deny; base access decisions on permission, not exclusion). The disclosed mechanism is a concrete, typed, artifact-driven instantiation of fail-safe defaults for *capabilities* rather than *access decisions*.
- **OWASP** — "Fail securely" / error-handling guidance and the *Application Security Verification Standard* (ASVS) requirements on cryptographic-key management and denying by default. Establishes that failing closed and not shipping weak crypto are recognized goals; does not describe artifact-presence as a structural type-level gate with a single typed signal.
- **RFC 8032**, "Edwards-Curve Digital Signature Algorithm (EdDSA)" — Ed25519 signing/verification used by gate G2. **RFC 7515/7519** (JWS/JWT) — the compact token shape and the well-known *algorithm-confusion* pitfall the verify path defends against by pinning `alg`/`typ`/`kid`.
- **RFC 2104**, "HMAC," and provider webhook-signing schemes (e.g., Stripe's `t=…,v1=…` signature header with a timestamp tolerance to bound replay) — the G3 webhook verification is an application of this well-known construction. The novelty is not HMAC verification; it is verifying *unconditionally and before side-effects* while the *provisioning* of the charge path is separately gated by artifact presence.
- **Feature-flag / dark-launch practice** (e.g., LaunchDarkly-style flag systems; Fowler, "Feature Toggles / Feature Flags," martinfowler.com) — the canonical alternative the disclosure improves upon. Flags guard branches; the guarded dangerous branch still exists in the binary and can be activated independently of whether a real credential is present.
- **Secret-management systems** — HashiCorp Vault; cloud KMS (AWS KMS, GCP KMS, Azure Key Vault); Kubernetes Secrets / sealed-secrets. These *deliver* credentials but are silent on code behavior when a credential is absent or a placeholder; they will inject a literal placeholder verbatim.
- **Twelve-Factor App** (config in the environment) and **null-object pattern** (Woolf, in *Pattern Languages of Program Design 3*, 1997) — related shapes. A null object returns a benign *no-op*; the disclosed stub does the opposite for dangerous operations — it *throws a typed refusal*, because a silent no-op on a security capability is itself a hazard.
- **Type-driven / "make illegal states unrepresentable"** design (Yaron Minsky; Scott Wlaschin, *Domain Modeling Made Functional*, 2018) — the intellectual neighbor. The disclosure extends this to a *runtime* artifact precondition that a static type cannot express, bridging it with a typed runtime signal.

## Delta table

| Capability | Fail-safe defaults (Saltzer–Schroeder) | Feature flags | Secret managers | Null-object pattern | **This disclosure** |
|---|---|---|---|---|---|
| Default-deny posture | yes (access) | no | no | no | **yes (capabilities)** |
| Dangerous fallback branch absent from code | not specified | no | n/a | n/a | **yes** |
| Placeholder/malformed treated as absent | no | no | **no** | no | **yes** |
| Verify also fails closed (no accepting forgeries) | not specified | no | n/a | no | **yes** |
| Single typed signal + gate id | no | no | no | no | **yes** |
| Honest 503 tri-state mapping | no | no | no | no | **yes** |
| Non-secret readiness observability | no | flag value only | often opaque | no | **yes** |

## The honest novelty nub

Every ingredient is individually known: fail-safe defaults, typed errors, Ed25519/JWS, HMAC webhook verification, readiness probes, and type-driven modeling. The contribution claimed as prior art here is their **specific composition into one discipline** — *capability-by-provisioning*:

> A security capability ships as a typed, fail-closed throwing stub whose **sole** activation condition is the presence and validity of a vetted provisioning artifact (injected handle, parseable key, or real secret); where **placeholder and malformed artifacts count as absent**; where the **dangerous fallback branch is not written**, so both forging and accepting-a-forgery are impossible when unprovisioned; where refusal is a **single typed error mapped to an honest 503** with the decision computed and issuance deferred; and where **gate state is observable non-secretly**.

No cited prior art teaches this combination. Feature flags and secret managers — the two mechanisms practitioners reach for — provide neither the typed structural gate nor the observability. This disclosure is published to keep the combination free to implement.