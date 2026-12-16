-- Section 19 — Hybrid D MutationService (migration 0028).
-- operation_intents: durable intent per mutation (idempotency / exactly-once
-- effect). risk_intent_baseline: the owner-intent risk baseline (REM-14).
-- Both baseline rows are seeded with status 'proposed': a PROPOSAL for owner
-- ratification (D-18.11), NOT ratified policy. The Meme baseline is the
-- owner-instructed raise (0.625%/3.75%/8.8%/$150, log 120, 2026-12-08
-- 22:43:33 EET); the Forex baseline is the same raise (12.5%/25%/55%/0.3 lot).
-- Replay-safe: CREATE TABLE IF NOT EXISTS + INSERT OR IGNORE.
CREATE TABLE IF NOT EXISTS `operation_intents` (
  `operation_id` text PRIMARY KEY NOT NULL,
  `actor` text NOT NULL DEFAULT 'system',
  `action` text NOT NULL,
  `target` text NOT NULL DEFAULT '',
  `payload_json` text NOT NULL DEFAULT '',
  `state` text NOT NULL DEFAULT 'pending',
  `result_json` text,
  `audit_event_id` text,
  `authority_receipt_json` text,
  `created_at` integer NOT NULL,
  `updated_at` integer NOT NULL
);
--> statement-breakpoint
CREATE TABLE IF NOT EXISTS `risk_intent_baseline` (
  `server` text PRIMARY KEY NOT NULL,
  `risk_pct_per_trade` real,
  `daily_loss_cap_pct` real,
  `max_drawdown_pct` real,
  `max_position_usd` real,
  `max_lot_per_trade` real,
  `status` text NOT NULL DEFAULT 'proposed',
  `ratified_by` text,
  `ratified_at` integer,
  `notes` text NOT NULL DEFAULT ''
);
--> statement-breakpoint
INSERT OR IGNORE INTO `risk_intent_baseline` (`server`, `risk_pct_per_trade`, `daily_loss_cap_pct`, `max_drawdown_pct`, `max_position_usd`, `max_lot_per_trade`, `status`, `notes`) VALUES
  ('meme', 0.625, 3.75, 8.8, 150, NULL, 'proposed', 'Section 19 Task A proposal: owner-instructed raise (log 120, 2026-12-08 22:43:33 EET). Pending owner ratification D-18.11. Production currently reads 10.0%/25.0% — drift, not intent.'),
  ('forex', 12.5, 25, 55, NULL, 0.3, 'proposed', 'Section 19 Task A proposal: owner-instructed raise (log 120, 2026-12-08 22:43:33 EET). Pending owner ratification.');
--> statement-breakpoint
CREATE INDEX IF NOT EXISTS `operation_intents_state_idx` ON `operation_intents` (`state`);
--> statement-breakpoint
-- Schema/migration drift fix (§19): server/src/schema.ts declares
-- audit_events.event_id NOT NULL UNIQUE, but no migration ever created
-- the column (migration 0016 created audit_events without it), so the
-- MutationService's event-keyed audit insert failed on real migrated
-- DBs. Add it nullable (pre-0028 rows keep NULL; SQLite UNIQUE permits
-- multiple NULLs) and index it for the reconciler's event_id lookup.
ALTER TABLE `audit_events` ADD COLUMN `event_id` text;
--> statement-breakpoint
CREATE UNIQUE INDEX IF NOT EXISTS `audit_events_event_id_idx` ON `audit_events` (`event_id`);
