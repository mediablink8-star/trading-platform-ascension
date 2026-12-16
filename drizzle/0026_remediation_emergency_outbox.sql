-- Migration 0026 — Remediation Section 17 Task B: emergency audit outbox.
--
-- PROBLEM (§16 F-16F-01 / F-16F-02): protective shutdown (kill switch,
-- agent pause, SL/TP settlement) depended on the audit authority being
-- available. When the anchor store was corrupt or unreachable, the
-- pre-mutation gate refused the protective mutation outright — the
-- system could not STOP trading precisely when it most needed to — and
-- the tick itself could not even start (assertStartupAnchorVerified
-- threw), so no settlement or auto-kill could run at all. Conversely,
-- risk-increasing writes had no explicit class separation: every
-- mutation shared one gate, so the only available postures were
-- "everything gated" (protective shutdown dies with the audit service)
-- or "nothing gated" (new risk opens unaudited).
--
-- MECHANISM (three-class separation, §17 Task B):
--   Class 1 Protective — engage kill switch, pause execution, stop new
--     entries, cancel eligible pending actions, reduce/close exposure.
--     Must remain available during audit outages. Its audit events go
--     through `recordProtectiveEvent`: try the normal audit write
--     first; if that fails, the event lands HERE, durably, and is
--     reconciled later by `reconcileEmergencyOutbox` (never deleted,
--     never reordered, never rewritten).
--   Class 2 Risk-increasing — open a position, increase exposure,
--     enable execution, relax risk controls, raise limits, resume a
--     disabled strategy. Blocked while the audit authority or the
--     integrity checks are unavailable (assertRiskIncreasingAllowed).
--   Class 3 Administrative/neutral — everything else, classified by
--     its real effect in server/src/execution.ts (MUTATION_INVENTORY).
--
-- TABLE (append-only evidence, same discipline as audit_events):
--   `emergency_outbox` — one row per protective audit event that could
--   not be written to the audit log when it happened. Rows are NEVER
--   deleted by application code and NEVER updated except for the
--   reconciliation bookkeeping columns (status / local_seq /
--   authority_seq / receipt / reconciled_at / attempts / last_error).
--   The payload columns (actor/action/entity/before/after/prev_hash/
--   hash) are immutable after insert: reconciliation replays the
--   payload into audit_events verbatim (plus reconciliation metadata)
--   and never rewrites history.
--   - event_id: stable idempotency key (`evt_<uuid>`), PRIMARY KEY of
--     the outbox and the identity the independent audit authority
--     deduplicates on. A resubmission after a lost acknowledgement
--     returns the original receipt; it never creates a second event.
--   - hash: sha256 over prev_hash|event_id|actor|action|entity|
--     entity_id|before_json|after_json — a tamper-evidence fingerprint
--     of the payload. It is NOT the audit hash-chain hash: at
--     reconciliation the event is re-chained into audit_events with a
--     fresh seq and chain hash (the outbox hash is preserved inside
--     the reconciled event's after_json as emergency_outbox_hash).
--   - prev_hash: the last known audit head hash at enqueue time ("" if
--     the log was unreadable). Best-effort context for forensics, not
--     a chain link — the outbox is not itself a hash chain.
--   - status: pending -> reconciled (terminal). There is deliberately
--     NO 'failed' terminal state: a failed reconciliation stays
--     pending for the next attempt. `attempts` / `last_error` record
--     each failed attempt for forensics.
--   - local_seq: the audit_events.seq the event received at
--     reconciliation (NULL until reconciled).
--   - authority_seq / receipt: the independent authority's sequence
--     and signed receipt, when an authority is configured (D-7 — no
--     deployed authority yet; NULL in local-only reconciliation).
--
-- ORDERING: reconciliation processes pending rows in id order and
-- stops at the first failure (head-of-line blocking). Events are
-- never reconciled out of order and a later event is never applied
-- while an earlier one is still pending — out-of-order application
-- would let a kill-switch release appear reconciled ahead of the
-- engagement that preceded it.
--
-- IDEMPOTENCE: a crash between the audit insert and the status update
-- leaves a reconciled audit row with a still-pending outbox row. The
-- next reconciliation run detects the existing audit row by its
-- embedded emergency_event_id and marks the outbox row reconciled
-- WITHOUT inserting a second audit row.

CREATE TABLE emergency_outbox (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  event_id TEXT NOT NULL UNIQUE,
  actor TEXT NOT NULL DEFAULT 'system',
  action TEXT NOT NULL,
  entity TEXT NOT NULL DEFAULT '',
  entity_id INTEGER,
  before_json TEXT NOT NULL DEFAULT '',
  after_json TEXT NOT NULL DEFAULT '',
  prev_hash TEXT NOT NULL DEFAULT '',
  hash TEXT NOT NULL DEFAULT '',
  status TEXT NOT NULL DEFAULT 'pending' CHECK (status IN ('pending', 'reconciled')),
  local_seq INTEGER,
  authority_seq INTEGER,
  receipt TEXT,
  attempts INTEGER NOT NULL DEFAULT 0,
  last_error TEXT,
  created_at INTEGER NOT NULL,
  reconciled_at INTEGER
);
--> statement-breakpoint
CREATE INDEX emergency_outbox_status_idx ON emergency_outbox (status, id);
--> statement-breakpoint
CREATE INDEX emergency_outbox_event_id_idx ON emergency_outbox (event_id);
