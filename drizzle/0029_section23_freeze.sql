-- Section 23 — central freeze authority (migration 0029).
-- freeze_state: the authoritative freeze record. One row per scope
-- (global / forex / meme), seeded inactive. freeze_transitions: the
-- append-only ledger of every transition attempt (accepted / refused /
-- replayed). The audit_events hash-chained rows remain the evidence;
-- this ledger is the fast, queryable record and the tamper-detection
-- cross-check (FZ-1–FZ-3 in ledgerVerify.ts).
-- Replay-safe: CREATE TABLE / TRIGGER / INDEX IF NOT EXISTS +
-- INSERT OR IGNORE (contrast 0028, U-24).
CREATE TABLE IF NOT EXISTS `freeze_state` (
  `scope`       text PRIMARY KEY NOT NULL
                CHECK (`scope` IN ('global', 'forex', 'meme')),
  `active`      integer NOT NULL DEFAULT 0
                CHECK (`active` IN (0, 1)),
  `version`     integer NOT NULL DEFAULT 0
                CHECK (`version` >= 0),
  `activated_at` integer,
  `activated_by` text,
  `activated_by_class` text,
  `reason`      text NOT NULL DEFAULT '',
  `operation_id` text,
  `checksum`    text NOT NULL DEFAULT '',
  `created_at`  integer NOT NULL,
  `updated_at`  integer NOT NULL
);
--> statement-breakpoint
CREATE TABLE IF NOT EXISTS `freeze_transitions` (
  `id`              integer PRIMARY KEY AUTOINCREMENT,
  `transition_id`   text NOT NULL UNIQUE,
  `scope`           text NOT NULL CHECK (`scope` IN ('global', 'forex', 'meme')),
  `prev_active`     integer NOT NULL CHECK (`prev_active` IN (0, 1)),
  `new_active`      integer NOT NULL CHECK (`new_active` IN (0, 1)),
  `prev_version`    integer NOT NULL,
  `new_version`     integer NOT NULL,
  `actor`           text NOT NULL,
  `actor_id`        text,
  `caller_class`    text NOT NULL,
  `reason`          text NOT NULL DEFAULT '',
  `operation_id`    text NOT NULL,
  `result`          text NOT NULL CHECK (`result` IN ('accepted', 'refused', 'replayed')),
  `refusal_reason`  text,
  `audit_seq`       integer,
  `authority_receipt` text,
  `request_evidence_json` text NOT NULL DEFAULT '{}',
  `created_at`      integer NOT NULL
);
--> statement-breakpoint
-- Seed: exactly three rows, all inactive. Seeding happens ONLY in this
-- migration, never at runtime (F-5: runtime auto-seed would mask a
-- deleted/corrupt table). Checksums are freezeChecksum() values for the
-- seeded rows: sha256("scope|0|0||") — see server/src/freeze.ts.
--   global: ebd9a24b400b18e5bec8ac31dcb593131c13ccbffb8e594939223f5c4ff405c9
--   forex:  b45323136e99dfa52aedd9aa97e116a2f95e8a7cfc5af917f78bff6add2750a3
--   meme:   c3aca26d04481011bd4d45a081fe745a3a7ec4127012cb453eda31a51be673ec
INSERT OR IGNORE INTO `freeze_state`
  (`scope`, `active`, `version`, `activated_at`, `activated_by`, `activated_by_class`,
   `reason`, `operation_id`, `checksum`, `created_at`, `updated_at`)
VALUES
  ('global', 0, 0, NULL, NULL, NULL, '', NULL, 'ebd9a24b400b18e5bec8ac31dcb593131c13ccbffb8e594939223f5c4ff405c9', 0, 0),
  ('forex',  0, 0, NULL, NULL, NULL, '', NULL, 'b45323136e99dfa52aedd9aa97e116a2f95e8a7cfc5af917f78bff6add2750a3', 0, 0),
  ('meme',   0, 0, NULL, NULL, NULL, '', NULL, 'c3aca26d04481011bd4d45a081fe745a3a7ec4127012cb453eda31a51be673ec', 0, 0);
--> statement-breakpoint
CREATE INDEX IF NOT EXISTS `freeze_transitions_scope_idx`
  ON `freeze_transitions` (`scope`, `created_at`);
--> statement-breakpoint
CREATE INDEX IF NOT EXISTS `freeze_transitions_operation_idx`
  ON `freeze_transitions` (`operation_id`);
--> statement-breakpoint
-- Guard trigger (defence in depth, not the enforcement): a freeze row
-- may only change by exactly one version step with active in (0,1).
-- The enforcement is the in-transaction check in freeze.ts /
-- mutation-service.ts; this trigger makes a stray direct-SQL write
-- fail loudly instead of landing silently. A writer with raw DB
-- access can drop it (L-D-01 residual, same class as F-01); the
-- FZ-1–FZ-3 cross-checks in ledgerVerify.ts are the detection layer.
CREATE TRIGGER IF NOT EXISTS `freeze_state_guard`
  BEFORE UPDATE ON `freeze_state`
  WHEN NEW.`version` <> OLD.`version` + 1 OR NEW.`active` NOT IN (0, 1)
  BEGIN
    SELECT RAISE(ABORT, 'freeze_state_guard: version must increment by exactly 1 and active must be 0 or 1');
  END;
--> statement-breakpoint
-- Interim atomic enforcement for executeEntry (Phase 1 of §23-D §12):
-- the position-insert batch itself refuses to insert while frozen, so
-- a freeze that engages between the advisory re-read in executeEntry
-- and the inserting batch still blocks the position (the Dec 10 race).
-- TODO §23-D Phase 1: delete these two triggers when executeEntry is
-- migrated into MutationService (the in-transaction freeze check then
-- replaces them); the triggers are the interim, not the architecture.
-- They are registered in EXPECTED_TRIGGERS (ledgerVerify.ts) so a
-- dropped trigger is a Critical integrity discrepancy, not silent.
CREATE TRIGGER IF NOT EXISTS `pos_frz`
  BEFORE INSERT ON `positions`
  WHEN EXISTS (SELECT 1 FROM `freeze_state` WHERE `scope` IN ('global', 'forex') AND `active` = 1)
  BEGIN
    SELECT RAISE(ABORT, 'freeze_active:forex');
  END;
--> statement-breakpoint
CREATE TRIGGER IF NOT EXISTS `mpos_frz`
  BEFORE INSERT ON `meme_positions`
  WHEN EXISTS (SELECT 1 FROM `freeze_state` WHERE `scope` IN ('global', 'meme') AND `active` = 1)
  BEGIN
    SELECT RAISE(ABORT, 'freeze_active:meme');
  END;
