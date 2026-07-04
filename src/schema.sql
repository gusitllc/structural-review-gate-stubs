-- schema.sql — clean-room illustrative data model for the licensing + billing
-- surface protected by the Structural Review-Gate Stubs. Illustrative only; no
-- proprietary DDL. The at-rest key column stores ONLY a hash produced by the
-- vetted G1 handle — never plaintext, and never a hand-rolled local hash.

-- Licensees (the paying org / person).
CREATE TABLE IF NOT EXISTS licensees (
  id                    UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  billing_customer_id   UUID NOT NULL,                 -- internal UUID, NOT the payment-provider string
  org_name              TEXT NOT NULL,
  org_slug              TEXT NOT NULL UNIQUE CHECK (org_slug ~ '^[a-z0-9-]+$'),
  kind                  TEXT NOT NULL DEFAULT 'customer',
  primary_contact_email TEXT,
  created_at            TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- Licenses. key_hash is the ONLY at-rest form of the key (G1 gate output); the
-- plaintext key is shown exactly once at issuance and never stored.
CREATE TABLE IF NOT EXISTS licenses (
  id           UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  licensee_id  UUID NOT NULL REFERENCES licensees(id),
  sku_id       UUID NOT NULL,
  key_hash     TEXT NOT NULL,                          -- vetted-handle hash; NEVER plaintext
  key_prefix   TEXT NOT NULL,                          -- non-secret display prefix only
  scopes       TEXT[] NOT NULL DEFAULT '{}',
  grace_days   INT  NOT NULL DEFAULT 7,
  state        TEXT NOT NULL DEFAULT 'issued'
               CHECK (state IN ('issued','active','suspended','revoked')),
  created_at   TIMESTAMPTZ NOT NULL DEFAULT now(),
  CONSTRAINT key_prefix_is_prefix CHECK (length(key_prefix) BETWEEN 1 AND 32)
);
CREATE INDEX IF NOT EXISTS licenses_key_hash_idx ON licenses(key_hash);
CREATE INDEX IF NOT EXISTS licenses_licensee_idx ON licenses(licensee_id);

-- Per-token revocation denylist (G2). A revoked jti fails verification within
-- one token TTL; the signer never has to be online for revocation to take hold.
CREATE TABLE IF NOT EXISTS token_denylist (
  jti         TEXT PRIMARY KEY,
  license_id  UUID NOT NULL REFERENCES licenses(id),
  reason      TEXT,
  revoked_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- Webhook idempotency spine (G3). The provider delivers at-least-once; a claimed
-- event id cannot mint a second license.
CREATE TABLE IF NOT EXISTS webhook_events (
  event_id     TEXT PRIMARY KEY,                       -- provider event id
  type         TEXT NOT NULL,
  status       TEXT NOT NULL DEFAULT 'claimed'
               CHECK (status IN ('claimed','processed','failed')),
  error        TEXT,
  claimed_at   TIMESTAMPTZ NOT NULL DEFAULT now(),
  processed_at TIMESTAMPTZ
);

-- Non-secret gate-state view: what the /status surface exposes. Booleans only —
-- never a key, never a hash.
CREATE TABLE IF NOT EXISTS gate_state (
  gate            TEXT PRIMARY KEY,                    -- 'G1' | 'G2' | 'G3'
  provisioned     BOOLEAN NOT NULL DEFAULT FALSE,
  observed_at     TIMESTAMPTZ NOT NULL DEFAULT now(),
  note            TEXT
);
