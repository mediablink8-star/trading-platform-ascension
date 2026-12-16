-- Migration 0021 — Remediation T-12 (supervised paper-trial protocol), Rev 2.2 §9 Gate B.
-- ISOLATED ONLY. Never apply to the production database.
--
-- Pre-registered trial protocol (frozen at trial start, immutable):
--   protocol_hash / protocol_json: SHA-256 + canonical JSON of the
--   complete evaluation contract (strategy identity, cost/execution
--   model versions, minima, thresholds, regime minima, holdout
--   requirement, combinations tested). NULL = screening-only trial
--   (old 30-trade / PF >= 1.20 criteria); its result can never be
--   presented as Gate B proof.
--   min_trades / min_months: protocol minima, denormalised for queries.
--   gate_b_status: not_evaluated / passed / failed / parameters_pending
--   (parameters_pending = criteria green but protocol parameters are
--   PROPOSED, pending owner approval — never an approved Gate B pass).
--> statement-breakpoint

ALTER TABLE `paper_trials` ADD COLUMN `protocol_hash` text;
--> statement-breakpoint
ALTER TABLE `paper_trials` ADD COLUMN `protocol_json` text;
--> statement-breakpoint
ALTER TABLE `paper_trials` ADD COLUMN `min_trades` integer;
--> statement-breakpoint
ALTER TABLE `paper_trials` ADD COLUMN `min_months` integer;
--> statement-breakpoint
ALTER TABLE `paper_trials` ADD COLUMN `gate_b_status` text NOT NULL DEFAULT 'not_evaluated';
--> statement-breakpoint
ALTER TABLE `meme_trials` ADD COLUMN `protocol_hash` text;
--> statement-breakpoint
ALTER TABLE `meme_trials` ADD COLUMN `protocol_json` text;
--> statement-breakpoint
ALTER TABLE `meme_trials` ADD COLUMN `min_trades` integer;
--> statement-breakpoint
ALTER TABLE `meme_trials` ADD COLUMN `min_months` integer;
--> statement-breakpoint
ALTER TABLE `meme_trials` ADD COLUMN `gate_b_status` text NOT NULL DEFAULT 'not_evaluated';
