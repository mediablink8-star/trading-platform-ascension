-- Migration 0016 — Remediation Wave 1/2 (T-02/T-03/T-04), Rev 2.2 + C-1..C-8.
-- ISOLATED ONLY. Never apply to the production database.
--
-- Design decisions (see implementation register):
-- * Exposure enforcement follows F-01 candidate A2 (persistent one-row
--   ledger_permit + guard triggers + CHECK as write-time invariant), proven
--   in the T-00 harness V2 matrix (79/80 PASS; the 1 FAIL was the rejected
--   A1 candidate). Application code NEVER writes exposure_ledger,
--   currency_exposure_ledger or ledger_permit — only position triggers do.
-- * CHECK limits are STATIC row constraints frozen at migration time
--   (C-8.1): Forex open_count<=3, total_lots<=0.9 (configured risk
--   settings at v1.28.0); Meme open_count<=3. Meme aggregate notional has
--   NO upper CHECK cap — no aggregate cap is configured/approved; the
--   per-position $150 cap remains app-enforced. Aggregate Meme notional
--   cap is PENDING OWNER APPROVAL.
-- * Currency-exposure basis is NOT chosen here (C-8.1): both signed net
--   and gross USD are maintained; no cap is enforced until the owner
--   approves a basis and caps. CHECK enforces gross>=0 only.
-- * Forex USD notional conversion (C-8.1): quote USD, conversion
--   timestamp = the position entry price timestamp (openedAt); formula:
--   USD/JPY-style pairs (base USD) -> lotSize*100000; XAU/USD ->
--   lotSize*100*entryPrice (1 lot = 100 oz); all other pairs ->
--   lotSize*100000*entryPrice. Meme notional_usd is stored on the row.
-- * Deletion of an ever-open position row is prohibited by the pos_del
--   trigger path only maintaining the ledger; hard DELETE of positions
--   is NOT blocked by this migration (archival, not deletion, is the
--   T-02 policy) — see discrepancy D-8 in the implementation register.
--> statement-breakpoint

-- ---- Exposure ledgers (A2) ----
CREATE TABLE `exposure_ledger` (
  `server` text PRIMARY KEY NOT NULL,
  `open_count` integer NOT NULL DEFAULT 0,
  `total_lots` real NOT NULL DEFAULT 0,
  `total_notional_usd` real NOT NULL DEFAULT 0,
  CHECK(`open_count` >= 0
    AND `open_count` <= 3
    AND `total_lots` >= 0
    AND `total_lots` <= CASE WHEN `server` = 'forex' THEN 0.9 ELSE 999999999 END
    AND `total_notional_usd` >= 0)
);
--> statement-breakpoint
CREATE TABLE `currency_exposure_ledger` (
  `server` text NOT NULL,
  `currency` text NOT NULL,
  `net_usd` real NOT NULL DEFAULT 0,
  `gross_usd` real NOT NULL DEFAULT 0,
  PRIMARY KEY (`server`, `currency`),
  CHECK(`gross_usd` >= 0)
);
--> statement-breakpoint
CREATE TABLE `ledger_permit` (
  `flag` integer PRIMARY KEY CHECK(`flag` IN (0, 1))
);
--> statement-breakpoint
INSERT INTO `ledger_permit` VALUES (0);
--> statement-breakpoint
-- Seed ledger rows from currently open positions (backfill, auditable).
INSERT INTO `exposure_ledger` (`server`, `open_count`, `total_lots`, `total_notional_usd`)
SELECT 'forex',
  (SELECT COUNT(*) FROM `positions` WHERE `status` = 'open'),
  (SELECT COALESCE(SUM(`lot_size`), 0) FROM `positions` WHERE `status` = 'open'),
  (SELECT COALESCE(SUM(CASE
      WHEN `pair` LIKE 'USD/%' THEN `lot_size` * 100000
      WHEN `pair` = 'XAU/USD' THEN `lot_size` * 100 * `entry_price`
      ELSE `lot_size` * 100000 * `entry_price` END), 0)
   FROM `positions` WHERE `status` = 'open');
--> statement-breakpoint
INSERT INTO `exposure_ledger` (`server`, `open_count`, `total_lots`, `total_notional_usd`)
SELECT 'meme',
  (SELECT COUNT(*) FROM `meme_positions` WHERE `status` = 'open'),
  0,
  (SELECT COALESCE(SUM(`notional_usd`), 0) FROM `meme_positions` WHERE `status` = 'open');
--> statement-breakpoint
INSERT INTO `currency_exposure_ledger` (`server`, `currency`, `net_usd`, `gross_usd`)
SELECT 'forex', SUBSTR(`pair`, 1, 3),
  SUM(CASE WHEN `direction` = 'buy' THEN
    CASE WHEN `pair` LIKE 'USD/%' THEN `lot_size` * 100000
         WHEN `pair` = 'XAU/USD' THEN `lot_size` * 100 * `entry_price`
         ELSE `lot_size` * 100000 * `entry_price` END
    ELSE -(
    CASE WHEN `pair` LIKE 'USD/%' THEN `lot_size` * 100000
         WHEN `pair` = 'XAU/USD' THEN `lot_size` * 100 * `entry_price`
         ELSE `lot_size` * 100000 * `entry_price` END) END),
  SUM(CASE WHEN `pair` LIKE 'USD/%' THEN `lot_size` * 100000
         WHEN `pair` = 'XAU/USD' THEN `lot_size` * 100 * `entry_price`
         ELSE `lot_size` * 100000 * `entry_price` END)
FROM `positions` WHERE `status` = 'open' GROUP BY SUBSTR(`pair`, 1, 3);
--> statement-breakpoint
INSERT INTO `currency_exposure_ledger` (`server`, `currency`, `net_usd`, `gross_usd`)
SELECT 'meme', `coin`,
  SUM(CASE WHEN `direction` = 'buy' THEN `notional_usd` ELSE -`notional_usd` END),
  SUM(`notional_usd`)
FROM `meme_positions` WHERE `status` = 'open' GROUP BY `coin`;
--> statement-breakpoint

-- ---- Ledger guards (A2): reject every direct ledger write unless the ----
-- ---- position trigger set the permit flag inside this statement. ----
CREATE TRIGGER `led_g_ins` BEFORE INSERT ON `exposure_ledger` BEGIN
  SELECT RAISE(ABORT, 'ledger direct write prohibited')
  WHERE NOT EXISTS (SELECT 1 FROM `ledger_permit` WHERE `flag` = 1);
END;
--> statement-breakpoint
CREATE TRIGGER `led_g_upd` BEFORE UPDATE ON `exposure_ledger` BEGIN
  SELECT RAISE(ABORT, 'ledger direct write prohibited')
  WHERE NOT EXISTS (SELECT 1 FROM `ledger_permit` WHERE `flag` = 1);
END;
--> statement-breakpoint
CREATE TRIGGER `led_g_del` BEFORE DELETE ON `exposure_ledger` BEGIN
  SELECT RAISE(ABORT, 'ledger direct write prohibited')
  WHERE NOT EXISTS (SELECT 1 FROM `ledger_permit` WHERE `flag` = 1);
END;
--> statement-breakpoint
CREATE TRIGGER `cur_g_ins` BEFORE INSERT ON `currency_exposure_ledger` BEGIN
  SELECT RAISE(ABORT, 'ledger direct write prohibited')
  WHERE NOT EXISTS (SELECT 1 FROM `ledger_permit` WHERE `flag` = 1);
END;
--> statement-breakpoint
CREATE TRIGGER `cur_g_upd` BEFORE UPDATE ON `currency_exposure_ledger` BEGIN
  SELECT RAISE(ABORT, 'ledger direct write prohibited')
  WHERE NOT EXISTS (SELECT 1 FROM `ledger_permit` WHERE `flag` = 1);
END;
--> statement-breakpoint
CREATE TRIGGER `cur_g_del` BEFORE DELETE ON `currency_exposure_ledger` BEGIN
  SELECT RAISE(ABORT, 'ledger direct write prohibited')
  WHERE NOT EXISTS (SELECT 1 FROM `ledger_permit` WHERE `flag` = 1);
END;
--> statement-breakpoint

-- ---- Position triggers: the ONLY ledger writers (Forex). ----
-- Each sets the permit, updates both ledgers, clears the permit, inside
-- one statement; a missing ledger row aborts loudly (changes()=0).
CREATE TRIGGER `pos_ins` AFTER INSERT ON `positions` WHEN NEW.`status` = 'open' BEGIN
  UPDATE `ledger_permit` SET `flag` = 1;
  UPDATE `exposure_ledger` SET `open_count` = `open_count` + 1,
    `total_lots` = `total_lots` + NEW.`lot_size`,
    `total_notional_usd` = `total_notional_usd` + CASE
      WHEN NEW.`pair` LIKE 'USD/%' THEN NEW.`lot_size` * 100000
      WHEN NEW.`pair` = 'XAU/USD' THEN NEW.`lot_size` * 100 * NEW.`entry_price`
      ELSE NEW.`lot_size` * 100000 * NEW.`entry_price` END
    WHERE `server` = 'forex';
  SELECT RAISE(ABORT, 'exposure ledger row missing for server') WHERE changes() = 0;
  INSERT INTO `currency_exposure_ledger` (`server`, `currency`, `net_usd`, `gross_usd`)
    VALUES ('forex', SUBSTR(NEW.`pair`, 1, 3),
      CASE WHEN NEW.`direction` = 'buy' THEN 1 ELSE -1 END * CASE
        WHEN NEW.`pair` LIKE 'USD/%' THEN NEW.`lot_size` * 100000
        WHEN NEW.`pair` = 'XAU/USD' THEN NEW.`lot_size` * 100 * NEW.`entry_price`
        ELSE NEW.`lot_size` * 100000 * NEW.`entry_price` END,
      CASE WHEN NEW.`pair` LIKE 'USD/%' THEN NEW.`lot_size` * 100000
        WHEN NEW.`pair` = 'XAU/USD' THEN NEW.`lot_size` * 100 * NEW.`entry_price`
        ELSE NEW.`lot_size` * 100000 * NEW.`entry_price` END)
    ON CONFLICT(`server`, `currency`) DO UPDATE SET
      `net_usd` = `net_usd` + excluded.`net_usd`,
      `gross_usd` = `gross_usd` + excluded.`gross_usd`;
  UPDATE `ledger_permit` SET `flag` = 0;
END;
--> statement-breakpoint
CREATE TRIGGER `pos_close` AFTER UPDATE ON `positions` WHEN OLD.`status` = 'open' AND NEW.`status` = 'closed' BEGIN
  UPDATE `ledger_permit` SET `flag` = 1;
  UPDATE `exposure_ledger` SET `open_count` = `open_count` - 1,
    `total_lots` = `total_lots` - OLD.`lot_size`,
    `total_notional_usd` = `total_notional_usd` - CASE
      WHEN OLD.`pair` LIKE 'USD/%' THEN OLD.`lot_size` * 100000
      WHEN OLD.`pair` = 'XAU/USD' THEN OLD.`lot_size` * 100 * OLD.`entry_price`
      ELSE OLD.`lot_size` * 100000 * OLD.`entry_price` END
    WHERE `server` = 'forex';
  SELECT RAISE(ABORT, 'exposure ledger row missing for server') WHERE changes() = 0;
  UPDATE `currency_exposure_ledger` SET
    `net_usd` = `net_usd` - CASE WHEN OLD.`direction` = 'buy' THEN 1 ELSE -1 END * CASE
      WHEN OLD.`pair` LIKE 'USD/%' THEN OLD.`lot_size` * 100000
      WHEN OLD.`pair` = 'XAU/USD' THEN OLD.`lot_size` * 100 * OLD.`entry_price`
      ELSE OLD.`lot_size` * 100000 * OLD.`entry_price` END,
    `gross_usd` = `gross_usd` - CASE
      WHEN OLD.`pair` LIKE 'USD/%' THEN OLD.`lot_size` * 100000
      WHEN OLD.`pair` = 'XAU/USD' THEN OLD.`lot_size` * 100 * OLD.`entry_price`
      ELSE OLD.`lot_size` * 100000 * OLD.`entry_price` END
    WHERE `server` = 'forex' AND `currency` = SUBSTR(OLD.`pair`, 1, 3);
  UPDATE `ledger_permit` SET `flag` = 0;
END;
--> statement-breakpoint
CREATE TRIGGER `pos_mod` AFTER UPDATE ON `positions`
WHEN OLD.`status` = 'open' AND NEW.`status` = 'open'
  AND (OLD.`lot_size` <> NEW.`lot_size` OR OLD.`entry_price` <> NEW.`entry_price`) BEGIN
  UPDATE `ledger_permit` SET `flag` = 1;
  UPDATE `exposure_ledger` SET
    `total_lots` = `total_lots` + NEW.`lot_size` - OLD.`lot_size`,
    `total_notional_usd` = `total_notional_usd`
      + CASE WHEN NEW.`pair` LIKE 'USD/%' THEN NEW.`lot_size` * 100000
             WHEN NEW.`pair` = 'XAU/USD' THEN NEW.`lot_size` * 100 * NEW.`entry_price`
             ELSE NEW.`lot_size` * 100000 * NEW.`entry_price` END
      - CASE WHEN OLD.`pair` LIKE 'USD/%' THEN OLD.`lot_size` * 100000
             WHEN OLD.`pair` = 'XAU/USD' THEN OLD.`lot_size` * 100 * OLD.`entry_price`
             ELSE OLD.`lot_size` * 100000 * OLD.`entry_price` END
    WHERE `server` = 'forex';
  SELECT RAISE(ABORT, 'exposure ledger row missing for server') WHERE changes() = 0;
  UPDATE `ledger_permit` SET `flag` = 0;
END;
--> statement-breakpoint
CREATE TRIGGER `pos_reopen` AFTER UPDATE ON `positions` WHEN OLD.`status` = 'closed' AND NEW.`status` = 'open' BEGIN
  UPDATE `ledger_permit` SET `flag` = 1;
  UPDATE `exposure_ledger` SET `open_count` = `open_count` + 1,
    `total_lots` = `total_lots` + NEW.`lot_size`,
    `total_notional_usd` = `total_notional_usd` + CASE
      WHEN NEW.`pair` LIKE 'USD/%' THEN NEW.`lot_size` * 100000
      WHEN NEW.`pair` = 'XAU/USD' THEN NEW.`lot_size` * 100 * NEW.`entry_price`
      ELSE NEW.`lot_size` * 100000 * NEW.`entry_price` END
    WHERE `server` = 'forex';
  SELECT RAISE(ABORT, 'exposure ledger row missing for server') WHERE changes() = 0;
  UPDATE `ledger_permit` SET `flag` = 0;
END;
--> statement-breakpoint

-- ---- Position triggers: the ONLY ledger writers (Meme). ----
CREATE TRIGGER `mpos_ins` AFTER INSERT ON `meme_positions` WHEN NEW.`status` = 'open' BEGIN
  UPDATE `ledger_permit` SET `flag` = 1;
  UPDATE `exposure_ledger` SET `open_count` = `open_count` + 1,
    `total_notional_usd` = `total_notional_usd` + NEW.`notional_usd`
    WHERE `server` = 'meme';
  SELECT RAISE(ABORT, 'exposure ledger row missing for server') WHERE changes() = 0;
  INSERT INTO `currency_exposure_ledger` (`server`, `currency`, `net_usd`, `gross_usd`)
    VALUES ('meme', NEW.`coin`,
      CASE WHEN NEW.`direction` = 'buy' THEN NEW.`notional_usd` ELSE -NEW.`notional_usd` END,
      NEW.`notional_usd`)
    ON CONFLICT(`server`, `currency`) DO UPDATE SET
      `net_usd` = `net_usd` + excluded.`net_usd`,
      `gross_usd` = `gross_usd` + excluded.`gross_usd`;
  UPDATE `ledger_permit` SET `flag` = 0;
END;
--> statement-breakpoint
CREATE TRIGGER `mpos_close` AFTER UPDATE ON `meme_positions` WHEN OLD.`status` = 'open' AND NEW.`status` = 'closed' BEGIN
  UPDATE `ledger_permit` SET `flag` = 1;
  UPDATE `exposure_ledger` SET `open_count` = `open_count` - 1,
    `total_notional_usd` = `total_notional_usd` - OLD.`notional_usd`
    WHERE `server` = 'meme';
  SELECT RAISE(ABORT, 'exposure ledger row missing for server') WHERE changes() = 0;
  UPDATE `currency_exposure_ledger` SET
    `net_usd` = `net_usd` - CASE WHEN OLD.`direction` = 'buy' THEN OLD.`notional_usd` ELSE -OLD.`notional_usd` END,
    `gross_usd` = `gross_usd` - OLD.`notional_usd`
    WHERE `server` = 'meme' AND `currency` = OLD.`coin`;
  UPDATE `ledger_permit` SET `flag` = 0;
END;
--> statement-breakpoint
CREATE TRIGGER `mpos_mod` AFTER UPDATE ON `meme_positions`
WHEN OLD.`status` = 'open' AND NEW.`status` = 'open' AND OLD.`notional_usd` <> NEW.`notional_usd` BEGIN
  UPDATE `ledger_permit` SET `flag` = 1;
  UPDATE `exposure_ledger` SET
    `total_notional_usd` = `total_notional_usd` + NEW.`notional_usd` - OLD.`notional_usd`
    WHERE `server` = 'meme';
  SELECT RAISE(ABORT, 'exposure ledger row missing for server') WHERE changes() = 0;
  UPDATE `ledger_permit` SET `flag` = 0;
END;
--> statement-breakpoint
CREATE TRIGGER `mpos_reopen` AFTER UPDATE ON `meme_positions` WHEN OLD.`status` = 'closed' AND NEW.`status` = 'open' BEGIN
  UPDATE `ledger_permit` SET `flag` = 1;
  UPDATE `exposure_ledger` SET `open_count` = `open_count` + 1,
    `total_notional_usd` = `total_notional_usd` + NEW.`notional_usd`
    WHERE `server` = 'meme';
  SELECT RAISE(ABORT, 'exposure ledger row missing for server') WHERE changes() = 0;
  UPDATE `ledger_permit` SET `flag` = 0;
END;
--> statement-breakpoint

-- ---- Execution requests: durable decision/execution-request states (C-8.4). ----
CREATE TABLE `execution_requests` (
  `id` integer PRIMARY KEY AUTOINCREMENT,
  `idempotency_key` text NOT NULL,
  `server` text NOT NULL,
  `decision_id` integer,
  `asset` text NOT NULL DEFAULT '',
  `direction` text NOT NULL DEFAULT '',
  `origin` text NOT NULL DEFAULT 'council',
  `status` text NOT NULL DEFAULT 'pending',
  `position_id` integer,
  `rejection_reason` text,
  `created_at` integer NOT NULL,
  `updated_at` integer NOT NULL
);
--> statement-breakpoint
CREATE UNIQUE INDEX `execution_requests_idempotency_key_unique` ON `execution_requests` (`idempotency_key`);
--> statement-breakpoint
CREATE INDEX `execution_requests_decision_idx` ON `execution_requests` (`server`, `decision_id`);
--> statement-breakpoint

-- ---- Settlement outbox (C-2/C-8.2): exactly-once settlement claims. ----
CREATE TABLE `settlement_outbox` (
  `settlement_id` text PRIMARY KEY NOT NULL,
  `server` text NOT NULL,
  `position_id` integer NOT NULL,
  `pnl` real NOT NULL DEFAULT 0,
  `close_price` real,
  `close_reason` text,
  `status` text NOT NULL DEFAULT 'pending',
  `created_at` integer NOT NULL,
  `processed_at` integer
);
--> statement-breakpoint
CREATE INDEX `settlement_outbox_position_idx` ON `settlement_outbox` (`server`, `position_id`);
--> statement-breakpoint

-- ---- Append-only audit events (T-02). Hash chain computed by the app; ----
-- ---- external anchoring is a separate store (see C-8.6, D-7 open). ----
CREATE TABLE `audit_events` (
  `id` integer PRIMARY KEY AUTOINCREMENT,
  `seq` integer NOT NULL,
  `actor` text NOT NULL DEFAULT 'system',
  `action` text NOT NULL,
  `entity` text NOT NULL DEFAULT '',
  `entity_id` integer,
  `before_json` text NOT NULL DEFAULT '',
  `after_json` text NOT NULL DEFAULT '',
  `prev_hash` text NOT NULL DEFAULT '',
  `hash` text NOT NULL DEFAULT '',
  `created_at` integer NOT NULL
);
--> statement-breakpoint
CREATE UNIQUE INDEX `audit_events_seq_unique` ON `audit_events` (`seq`);
--> statement-breakpoint

-- ---- Position provenance columns (C-7): decision_id nullable; manual ----
-- ---- positions carry NULL decision_id + origin='manual', never a ----
-- ---- fabricated decision. Idempotency keys NOT NULL, globally unique. ----
ALTER TABLE `positions` ADD COLUMN `decision_id` integer;
--> statement-breakpoint
ALTER TABLE `positions` ADD COLUMN `idempotency_key` text NOT NULL DEFAULT '';
--> statement-breakpoint
ALTER TABLE `positions` ADD COLUMN `settlement_id` text;
--> statement-breakpoint
ALTER TABLE `positions` ADD COLUMN `origin` text NOT NULL DEFAULT 'council';
--> statement-breakpoint
CREATE UNIQUE INDEX `positions_decision_id_unique` ON `positions` (`decision_id`) WHERE `decision_id` IS NOT NULL;
--> statement-breakpoint
CREATE UNIQUE INDEX `positions_idempotency_key_unique` ON `positions` (`idempotency_key`) WHERE `idempotency_key` <> '';
--> statement-breakpoint
-- E1 per-asset exposure (Rev 2.2 T-03): at most one OPEN position per
-- asset+direction. NOTE: E1/E2 remain PENDING OWNER APPROVAL in the spec;
-- this index implements the Rev 2.2 default so the historical duplicate
-- defect (same asset, concurrent decisions) cannot recur. If the owner
-- rejects E1, drop this index in a follow-up migration (see register).
CREATE UNIQUE INDEX `positions_open_asset_unique` ON `positions` (`pair`, `direction`) WHERE `status` = 'open';
--> statement-breakpoint
ALTER TABLE `meme_positions` ADD COLUMN `decision_id` integer;
--> statement-breakpoint
ALTER TABLE `meme_positions` ADD COLUMN `idempotency_key` text NOT NULL DEFAULT '';
--> statement-breakpoint
ALTER TABLE `meme_positions` ADD COLUMN `settlement_id` text;
--> statement-breakpoint
ALTER TABLE `meme_positions` ADD COLUMN `origin` text NOT NULL DEFAULT 'council';
--> statement-breakpoint
CREATE UNIQUE INDEX `meme_positions_decision_id_unique` ON `meme_positions` (`decision_id`) WHERE `decision_id` IS NOT NULL;
--> statement-breakpoint
CREATE UNIQUE INDEX `meme_positions_idempotency_key_unique` ON `meme_positions` (`idempotency_key`) WHERE `idempotency_key` <> '';
--> statement-breakpoint
-- E1 per-asset exposure, Meme side (see note above).
CREATE UNIQUE INDEX `meme_positions_open_asset_unique` ON `meme_positions` (`coin`, `direction`) WHERE `status` = 'open';
--> statement-breakpoint
-- Backfill: historical rows predate idempotency keys; give each a stable
-- derived key so the NOT NULL/UNIQUE constraint holds without inventing
-- a decision link. Labelled inferred in the reconciliation report.
UPDATE `positions` SET `idempotency_key` = 'legacy-forex-' || `id` WHERE `idempotency_key` = '';
--> statement-breakpoint
UPDATE `meme_positions` SET `idempotency_key` = 'legacy-meme-' || `id` WHERE `idempotency_key` = '';
--> statement-breakpoint
-- Lessons: canonical decision-level uniqueness (C-8.5). Position-level
-- identity survives only for settlement/outbox.
ALTER TABLE `agent_lessons` ADD COLUMN `decision_id` integer;
--> statement-breakpoint
ALTER TABLE `meme_agent_lessons` ADD COLUMN `decision_id` integer;
--> statement-breakpoint
CREATE UNIQUE INDEX `agent_lessons_decision_agent_unique` ON `agent_lessons` (`decision_id`, `agent_id`) WHERE `decision_id` IS NOT NULL;
--> statement-breakpoint
CREATE UNIQUE INDEX `meme_agent_lessons_decision_agent_unique` ON `meme_agent_lessons` (`decision_id`, `agent_id`) WHERE `decision_id` IS NOT NULL;
--> statement-breakpoint
-- Genesis audit event for this migration (prev_hash empty = chain genesis).
INSERT INTO `audit_events` (`seq`, `actor`, `action`, `entity`, `entity_id`, `before_json`, `after_json`, `prev_hash`, `hash`, `created_at`)
VALUES (1, 'system', 'migration_0016_applied', 'schema', 16, '', '{"migration":"0016_remediation_exposure_audit_settlement"}', '', 'GENESIS', unixepoch('now') * 1000);
