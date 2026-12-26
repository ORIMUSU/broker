-- ORIMUSU Broker Stage C-1: Production PostgreSQL Schema for Multi-Host Strong Consistency
-- Isolation requirement: BEGIN ISOLATION LEVEL SERIALIZABLE + SELECT ... FOR UPDATE
-- Monotonic fencing tokens are issued from broker_fencing_token_seq and enforced
-- at both the database store boundary and the external actuator boundary.

CREATE SEQUENCE IF NOT EXISTS broker_fencing_token_seq
  AS BIGINT
  INCREMENT BY 1
  MINVALUE 1
  NO CYCLE;

CREATE TABLE IF NOT EXISTS tenants (
  tenant_id       TEXT PRIMARY KEY CHECK (tenant_id ~ '^[a-z0-9][a-z0-9_-]{0,63}$'),
  created_at_ms   BIGINT NOT NULL,
  policy_json     JSONB NOT NULL DEFAULT '{}'::jsonb
);

CREATE TABLE IF NOT EXISTS leases (
  tenant_id       TEXT NOT NULL REFERENCES tenants(tenant_id) ON DELETE RESTRICT,
  resource_key    TEXT NOT NULL,
  worker_id       TEXT NOT NULL,
  fencing_token   BIGINT NOT NULL CHECK (fencing_token > 0),
  acquired_at_ms  BIGINT NOT NULL,
  expires_at_ms   BIGINT NOT NULL,
  PRIMARY KEY (tenant_id, resource_key)
);

CREATE TABLE IF NOT EXISTS budget_accounts (
  tenant_id        TEXT NOT NULL REFERENCES tenants(tenant_id) ON DELETE RESTRICT,
  resource_key     TEXT NOT NULL,
  limit_amount     NUMERIC(18, 4) NOT NULL CHECK (limit_amount >= 0),
  reserved_amount  NUMERIC(18, 4) NOT NULL DEFAULT 0 CHECK (reserved_amount >= 0),
  spent_amount     NUMERIC(18, 4) NOT NULL DEFAULT 0 CHECK (spent_amount >= 0),
  PRIMARY KEY (tenant_id, resource_key),
  CONSTRAINT budget_non_overrun CHECK (reserved_amount + spent_amount <= limit_amount)
);

CREATE TABLE IF NOT EXISTS transactions (
  tenant_id        TEXT NOT NULL REFERENCES tenants(tenant_id) ON DELETE RESTRICT,
  resource_key     TEXT NOT NULL,
  idempotency_key  TEXT NOT NULL,
  amount           NUMERIC(18, 4) NOT NULL CHECK (amount >= 0),
  status           TEXT NOT NULL CHECK (status IN ('IN_FLIGHT', 'UNKNOWN', 'COMMITTED', 'RELEASED')),
  worker_id        TEXT NOT NULL,
  fencing_token    BIGINT NOT NULL CHECK (fencing_token > 0),
  external_ref     TEXT,
  created_at_ms    BIGINT NOT NULL,
  updated_at_ms    BIGINT NOT NULL,
  PRIMARY KEY (tenant_id, idempotency_key)
);

CREATE INDEX IF NOT EXISTS idx_transactions_tenant_status
  ON transactions (tenant_id, status);

CREATE TABLE IF NOT EXISTS audit_chain (
  tenant_id        TEXT NOT NULL REFERENCES tenants(tenant_id) ON DELETE RESTRICT,
  seq              BIGINT NOT NULL CHECK (seq > 0),
  event_type       TEXT NOT NULL,
  fencing_token    BIGINT,
  payload_json     JSONB NOT NULL,
  prev_hash        CHAR(64) NOT NULL,
  entry_hash       CHAR(64) NOT NULL,
  ts_ms            BIGINT NOT NULL,
  PRIMARY KEY (tenant_id, seq)
);

-- Reference Atomic Reservation Transaction (SERIALIZABLE + SELECT ... FOR UPDATE):
-- BEGIN ISOLATION LEVEL SERIALIZABLE;
--   SELECT fencing_token FROM leases WHERE tenant_id = $1 AND resource_key = $2 FOR UPDATE;
--   -- Fail closed with STALE_FENCING_TOKEN if $fencing_token < fencing_token.
--   INSERT INTO transactions (tenant_id, resource_key, idempotency_key, amount, status, worker_id, fencing_token, created_at_ms, updated_at_ms)
--     VALUES ($1, $2, $3, $4, 'IN_FLIGHT', $5, $6, $7, $7)
--     ON CONFLICT (tenant_id, idempotency_key) DO NOTHING RETURNING *;
--   SELECT limit_amount, reserved_amount, spent_amount FROM budget_accounts WHERE tenant_id = $1 AND resource_key = $2 FOR UPDATE;
--   UPDATE budget_accounts SET reserved_amount = reserved_amount + $4
--     WHERE tenant_id = $1 AND resource_key = $2 AND (limit_amount - reserved_amount - spent_amount) >= $4;
-- COMMIT;
