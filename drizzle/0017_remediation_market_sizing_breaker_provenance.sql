-- Migration 0017 — Remediation Wave 3 (T-05/T-06/T-07/T-08), Rev 2.2 + C-1..C-8.
-- ISOLATED ONLY. Never apply to the production database.
--
-- * T-05: position columns price_source / price_at record the provenance
--   of the entry price (yahoo / fallback-rates / dexscreener). A quote
--   without provenance is inadmissible; enforcement lives in
--   server/src/marketdata.ts + the executeEntry freshness gate.
-- * T-06: requested/effective risk columns (requested vs effective USD
--   and %, monetary risk at the stop, conversion rate + timestamp).
--   These columns are POPULATED by sizeForRisk/sizeMemeForRisk via
--   executeEntry; a NULL effective risk on a post-0017 position means
--   the position was NOT sized by the authoritative function — a defect.
-- * T-07: fill columns trigger_price / fill_price / slippage on both
--   position tables; append-only breaker_trips + breaker_resets.
--   Trip counts are DERIVED from breaker_trips (never a mutable
--   counter); a reset changes blocking state only.
-- * T-08: execution_permissions — rules-only execution authorisation.
--   Seeded DISABLED. Only an owner-recorded authorisation enables it;
--   executeEntry re-checks it immediately before insertion (C-8.3).
--> statement-breakpoint

ALTER TABLE `positions` ADD COLUMN `requested_risk_usd` real;
--> statement-breakpoint
ALTER TABLE `positions` ADD COLUMN `effective_risk_usd` real;
--> statement-breakpoint
ALTER TABLE `positions` ADD COLUMN `requested_risk_pct` real;
--> statement-breakpoint
ALTER TABLE `positions` ADD COLUMN `effective_risk_pct` real;
--> statement-breakpoint
ALTER TABLE `positions` ADD COLUMN `monetary_risk_usd` real;
--> statement-breakpoint
ALTER TABLE `positions` ADD COLUMN `conversion_rate` real;
--> statement-breakpoint
ALTER TABLE `positions` ADD COLUMN `conversion_at` integer;
--> statement-breakpoint
ALTER TABLE `positions` ADD COLUMN `price_source` text;
--> statement-breakpoint
ALTER TABLE `positions` ADD COLUMN `price_at` integer;
--> statement-breakpoint
ALTER TABLE `positions` ADD COLUMN `trigger_price` real;
--> statement-breakpoint
ALTER TABLE `positions` ADD COLUMN `fill_price` real;
--> statement-breakpoint
ALTER TABLE `positions` ADD COLUMN `slippage` real;
--> statement-breakpoint
ALTER TABLE `meme_positions` ADD COLUMN `requested_risk_usd` real;
--> statement-breakpoint
ALTER TABLE `meme_positions` ADD COLUMN `effective_risk_usd` real;
--> statement-breakpoint
ALTER TABLE `meme_positions` ADD COLUMN `requested_risk_pct` real;
--> statement-breakpoint
ALTER TABLE `meme_positions` ADD COLUMN `effective_risk_pct` real;
--> statement-breakpoint
ALTER TABLE `meme_positions` ADD COLUMN `monetary_risk_usd` real;
--> statement-breakpoint
ALTER TABLE `meme_positions` ADD COLUMN `conversion_rate` real;
--> statement-breakpoint
ALTER TABLE `meme_positions` ADD COLUMN `conversion_at` integer;
--> statement-breakpoint
ALTER TABLE `meme_positions` ADD COLUMN `price_source` text;
--> statement-breakpoint
ALTER TABLE `meme_positions` ADD COLUMN `price_at` integer;
--> statement-breakpoint
ALTER TABLE `meme_positions` ADD COLUMN `trigger_price` real;
--> statement-breakpoint
ALTER TABLE `meme_positions` ADD COLUMN `fill_price` real;
--> statement-breakpoint
ALTER TABLE `meme_positions` ADD COLUMN `slippage` real;
--> statement-breakpoint

CREATE TABLE `breaker_trips` (
  `id` integer PRIMARY KEY AUTOINCREMENT,
  `server` text NOT NULL,
  `asset` text NOT NULL,
  `asset_class` text NOT NULL,
  `scope` text NOT NULL,
  `overshoot_ratio` real,
  `trigger_price` real,
  `fill_price` real,
  `entry_price` real,
  `launch_move_pct` real,
  `position_id` integer,
  `tripped_at` integer NOT NULL
);
--> statement-breakpoint
CREATE TABLE `breaker_resets` (
  `id` integer PRIMARY KEY AUTOINCREMENT,
  `scope` text NOT NULL,
  `server` text,
  `asset` text,
  `asset_class` text,
  `actor` text NOT NULL,
  `reason` text NOT NULL,
  `defect_not_confirmed_acknowledged` integer NOT NULL DEFAULT 0,
  `evidence_reviewed` integer NOT NULL DEFAULT 0,
  `evidence_summary` text NOT NULL DEFAULT '',
  `created_at` integer NOT NULL
);
--> statement-breakpoint
CREATE TABLE `execution_permissions` (
  `key` text PRIMARY KEY NOT NULL,
  `enabled` integer NOT NULL DEFAULT 0,
  `actor` text NOT NULL DEFAULT '',
  `reason` text NOT NULL DEFAULT '',
  `updated_at` integer NOT NULL
);
--> statement-breakpoint
INSERT INTO `execution_permissions` (`key`, `enabled`, `actor`, `reason`, `updated_at`)
VALUES ('rules_only', 0, '', 'seeded disabled — owner authorisation required (AT-13/C-8.3)', unixepoch('now') * 1000);
--> statement-breakpoint
