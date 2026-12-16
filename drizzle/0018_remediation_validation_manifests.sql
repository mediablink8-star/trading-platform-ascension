-- Migration 0018 — Remediation T-09 (validation rebuild), Rev 2.2 + C-6/C-8.7.
-- ISOLATED ONLY. Never apply to the production database.
--
-- * backtest_runs / optimizer_runs gain dataset-manifest columns
--   (dataset_manifest_json, dataset_hash, code_hash, cost_model_version,
--   execution_model_version, partition_json) plus metrics_json holding the
--   full AT-15 ValidatedMetrics record (nulls preserved). Historical runs
--   keep NULL manifests and are labelled pre-rebuild in reporting; they
--   are NEVER rewritten. The legacy numeric profit_factor / sharpe /
--   sortino columns remain as display fallbacks only — gate decisions
--   must read metrics_json (see server/src/validation.ts).
-- * dataset_manifests: the frozen-manifest register. One row per
--   experiment identity (C-8.7: identity IS the complete manifest).
--   status 'sealed' means the holdout has not been evaluated; a second
--   evaluation of the same manifest is refused by evaluateHoldoutOnce.
--   No boundary dates, hashes or universes are invented here: every
--   value is UNKNOWN until datasets are actually frozen at
--   pre-registration (C-6/C-8.7). Until then AT-14 is NOT EXECUTED.
--> statement-breakpoint

ALTER TABLE `backtest_runs` ADD COLUMN `dataset_manifest_json` text;
--> statement-breakpoint
ALTER TABLE `backtest_runs` ADD COLUMN `dataset_hash` text;
--> statement-breakpoint
ALTER TABLE `backtest_runs` ADD COLUMN `code_hash` text;
--> statement-breakpoint
ALTER TABLE `backtest_runs` ADD COLUMN `cost_model_version` text;
--> statement-breakpoint
ALTER TABLE `backtest_runs` ADD COLUMN `execution_model_version` text;
--> statement-breakpoint
ALTER TABLE `backtest_runs` ADD COLUMN `partition_json` text;
--> statement-breakpoint
ALTER TABLE `backtest_runs` ADD COLUMN `metrics_json` text;
--> statement-breakpoint
ALTER TABLE `optimizer_runs` ADD COLUMN `dataset_manifest_json` text;
--> statement-breakpoint
ALTER TABLE `optimizer_runs` ADD COLUMN `dataset_hash` text;
--> statement-breakpoint
ALTER TABLE `optimizer_runs` ADD COLUMN `code_hash` text;
--> statement-breakpoint
ALTER TABLE `optimizer_runs` ADD COLUMN `cost_model_version` text;
--> statement-breakpoint
ALTER TABLE `optimizer_runs` ADD COLUMN `execution_model_version` text;
--> statement-breakpoint
ALTER TABLE `optimizer_runs` ADD COLUMN `partition_json` text;
--> statement-breakpoint
ALTER TABLE `optimizer_runs` ADD COLUMN `metrics_json` text;
--> statement-breakpoint
CREATE TABLE `dataset_manifests` (
  `manifest_hash` text PRIMARY KEY NOT NULL,
  `manifest_json` text NOT NULL,
  `status` text NOT NULL DEFAULT 'sealed',
  `evaluated_variant_hash` text,
  `evaluated_at` integer,
  `created_at` integer NOT NULL
);
