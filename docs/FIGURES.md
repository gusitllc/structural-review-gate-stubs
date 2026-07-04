# Figures

Companion diagrams for the defensive publication *Structural Review-Gate Stubs*. Each renders in any Mermaid-aware viewer. Captions state what the figure establishes as prior art.

## Figure 1 — Gate lifecycle: absence is the gate

```mermaid
stateDiagram-v2
    [*] --> ABSENT: deployed with placeholder / no artifact
    ABSENT --> ABSENT: call capability -> typed GateError -> HTTP 503 (decision deferred)
    ABSENT --> PROVISIONED: operator seals a REAL vetted artifact
    PROVISIONED --> ACTIVE: artifact parses / handle is callable
    PROVISIONED --> ABSENT: artifact malformed/placeholder (treated as absent)
    ACTIVE --> ACTIVE: call capability -> real result
    ACTIVE --> ABSENT: artifact rotated out
```

**Caption.** The capability is deployable in the ABSENT state, where its dangerous operation is provably unexecutable. Provisioning a real, valid artifact transitions to ACTIVE; a malformed or placeholder artifact collapses back to ABSENT (never fails open). The gate is the artifact's presence, not a flag.

## Figure 2 — G1: key hashing refuses without the vetted handle

```mermaid
sequenceDiagram
    participant Caller
    participant G1 as KeyHasher (G1)
    participant KDF as Vetted KDF handle (injected)
    Caller->>G1: hash(plaintextKey)
    alt handle present (callable)
        G1->>KDF: hashSecret(plaintextKey)
        KDF-->>G1: opaque at-rest hash
        G1-->>Caller: hash
    else handle absent
        G1-->>Caller: throw ReviewGateError('G1')
        Note over Caller,G1: no local SHA fallback exists
    end
```

**Caption.** Hashing is delegated to a reviewed key-derivation handle. Absent the handle, the method throws — there is no fake-secure local-hash branch to ship. Both `hash` and `match` are gated, so an unprovisioned store can neither persist nor validate a weak hash.

## Figure 3 — G2: Ed25519 signer fails closed for sign *and* verify

```mermaid
flowchart TD
    A["getSigner() -> typed object (always)"] --> B["sign / verify / publicJwks"]
    B --> C["requireKeys(): loadKeys(readPem)"]
    C --> D{"real parseable Ed25519 key?"}
    D -- "no (empty/placeholder/malformed/wrong-curve)" --> E["throw ReviewGateError('G2')"]
    D -- yes --> F["derive kid; proceed"]
    F --> G{method}
    G -- sign --> H["require jti + not_after within TTL ceiling; EdDSA sign"]
    G -- verify --> I["pin alg/typ/kid BEFORE payload; require finite unexpired not_after"]
    G -- publicJwks --> J["emit public OKP JWK"]
```

**Caption.** The signer object always exists but every method requires a real key. Because verification fails closed too, an unprovisioned environment can neither forge a token nor accept a forged one. Header pinning defends against algorithm confusion; mandatory `jti` and a bounded `not_after` prevent long-lived or never-expiring tokens.

## Figure 4 — G3: verify signature unconditionally, then gate provisioning

```mermaid
flowchart TD
    W["POST /billing/webhook (raw)"] --> S{webhook secret real?}
    S -- no --> S503["503 not provisioned (G3)"]
    S -- yes --> V["HMAC-SHA256 over t.rawBody + replay window (const-time)"]
    V --> VOK{valid AND fresh?}
    VOK -- no --> B400["400 invalid signature"]
    VOK -- yes --> IDEM{event already processed?}
    IDEM -- yes --> DUP["200 duplicate"]
    IDEM -- no --> ACT["provision on paid checkout / suspend on cancel"]
    ACT --> OK["200 received"]
```

**Caption.** Signature verification precedes any side-effect and runs whenever the secret is present, within a bounded replay window using constant-time comparison. Placeholder secrets 503; forged events 400; duplicates are idempotent. The live charge path activates only with a real key — never a fake-secure charge.

## Figure 5 — Honest transport tri-state

```mermaid
flowchart LR
    C["capability call"] --> R{outcome}
    R -- "artifact present" --> OK["200 success"]
    R -- "artifact absent (GateError)" --> P503["503 not provisioned (decision deferred)"]
    R -- "other error" --> E500["500 fault"]
```

**Caption.** The mapper turns the single typed gate error into an honest 503 and re-raises everything else. Keeping *not-provisioned* categorically distinct from both *success* and *fault* is what makes the surface safe to deploy ahead of its credentials, and — with the non-secret readiness surface — operable.