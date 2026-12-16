-- Section 27 (W3 reconcile, R26-1 / R25-4): explicit `quarantined`
-- result for freeze_transitions.
--
-- PROBLEM: the owner-ratified recovery procedure
-- (freezeAuthority.ts recoverWedgedFreezeLedger) must retire forged
-- and tainted transitions WITHOUT deleting them and WITHOUT asking
-- the authority to sign them. The §26 CHECK constraint allowed only
-- ('accepted', 'refused', 'replayed'); overloading 'refused' would
-- conflate a contemporaneous refusal with a post-hoc quarantine and
-- would make the quarantine invisible to any query that distinguishes
-- the two. A quarantined row must be unambiguously non-accepted so
-- that:
--   - verifyTransitionReceiptHistory (result = 'accepted' only)
--     stops demanding a receipt for it, and
--   - replayFreezeLedger treats it as claiming no state change
--     (its new_* fields are neutralised to its prev_* fields by the
--     recovery procedure), while the row itself — and its stored
--     receipt, if any — remain in the ledger as evidence.
--
-- WHAT THIS MIGRATION DOES: rebuilds freeze_transitions with the
-- identical column set, indexes and data, extending the result CHECK
-- to ('accepted', 'refused', 'replayed', 'quarantined'). SQLite
-- cannot ALTER a CHECK constraint, so this is a table rebuild
-- (CREATE new + INSERT SELECT + DROP + RENAME). No triggers exist
-- on freeze_transitions (the 0029 triggers guard freeze_state and
-- positions); the two 0029 indexes are recreated verbatim. Applied
-- exactly once, in order, by the migration runner like every
-- §24–§26 migration — do NOT re-apply manually (the INSERT SELECT
-- would violate the UNIQUE transition_id on a second run).
--
-- MERGE NOTE (§27 merge 5, C8): 0032 (W5) added the ckpt_g_ins /
-- ckpt_g_upd triggers on authority_checkpoint whose BODIES query
-- freeze_transitions. SQLite's ALTER TABLE ... RENAME fails when a
-- trigger body references the rename TARGET while no table of that
-- name exists (verified: RENAME freeze_transitions_new TO
-- freeze_transitions aborts with "error in trigger ckpt_g_ins: no
-- such table: main.freeze_transitions" once freeze_transitions has
-- been dropped). So this migration drops both ckpt triggers first
-- and recreates them VERBATIM from 0032 after the rebuild. The
-- triggers are absent only while this migration itself runs (no
-- checkpoint INSERT happens during a migration), and the inventory
-- afterwards is identical to 0032's (same names, same bodies), so
-- verifyFullIntegrity's EXPECTED_TRIGGERS still passes. On W3's
-- branch 0032 did not exist, so the plain rebuild worked there;
-- on W5's branch 0033 did not exist, so the triggers worked there;
-- only the merged tree hits this.
DROP TRIGGER IF EXISTS `ckpt_g_ins`;
--> statement-breakpoint
DROP TRIGGER IF EXISTS `ckpt_g_upd`;
--> statement-breakpoint
CREATE TABLE IF NOT EXISTS `freeze_transitions_new` (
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
  `result`          text NOT NULL CHECK (`result` IN ('accepted', 'refused', 'replayed', 'quarantined')),
  `refusal_reason`  text,
  `audit_seq`       integer,
  `authority_receipt` text,
  `request_evidence_json` text NOT NULL DEFAULT '{}',
  `created_at`      integer NOT NULL
);
--> statement-breakpoint
INSERT INTO `freeze_transitions_new` (id, transition_id, scope, prev_active, new_active, prev_version, new_version, actor, actor_id, caller_class, reason, operation_id, result, refusal_reason, audit_seq, authority_receipt, request_evidence_json, created_at)
  SELECT id, transition_id, scope, prev_active, new_active, prev_version, new_version, actor, actor_id, caller_class, reason, operation_id, result, refusal_reason, audit_seq, authority_receipt, request_evidence_json, created_at
  FROM `freeze_transitions`;
--> statement-breakpoint
DROP TABLE `freeze_transitions`;
--> statement-breakpoint
ALTER TABLE `freeze_transitions_new` RENAME TO `freeze_transitions`;
--> statement-breakpoint
CREATE INDEX IF NOT EXISTS `freeze_transitions_scope_idx`
  ON `freeze_transitions` (`scope`, `created_at`);
--> statement-breakpoint
CREATE INDEX IF NOT EXISTS `freeze_transitions_operation_idx`
  ON `freeze_transitions` (`operation_id`);
--> statement-breakpoint
-- C8 (continued): recreate the 0032 checkpoint triggers verbatim.
CREATE TRIGGER IF NOT EXISTS `ckpt_g_ins` BEFORE INSERT ON `authority_checkpoint` BEGIN
  SELECT RAISE(ABORT, 'authority_checkpoint: a checkpoint may only name a transition that carries a stored authority receipt whose authoritySeq matches')
  WHERE NOT EXISTS (SELECT 1 FROM `freeze_transitions` WHERE `transition_id` = NEW.`last_transition_id` AND `authority_receipt` IS NOT NULL AND CAST(json_extract(`authority_receipt`, '$.authoritySeq') AS INTEGER) = NEW.`last_authority_seq`);
END;
--> statement-breakpoint
CREATE TRIGGER IF NOT EXISTS `ckpt_g_upd` BEFORE UPDATE ON `authority_checkpoint` BEGIN
  SELECT RAISE(ABORT, 'authority_checkpoint: checkpoint must advance forward-only to a receipted transition (direct rewrites are refused)')
  WHERE NEW.`last_authority_seq` <= OLD.`last_authority_seq` OR NOT EXISTS (SELECT 1 FROM `freeze_transitions` WHERE `transition_id` = NEW.`last_transition_id` AND `authority_receipt` IS NOT NULL AND CAST(json_extract(`authority_receipt`, '$.authoritySeq') AS INTEGER) = NEW.`last_authority_seq`);
END;
