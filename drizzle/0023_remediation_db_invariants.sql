-- Migration 0023 — Remediation Section 12 Phase 3: repair database invariants
-- (F-01 divergences D-1..D-5 + permit forgery). ISOLATED ONLY.
-- Never apply to the production database.
--
-- D-1 (delete triggers): 0016 has no pos_del / mpos_del trigger (its header
-- comment implied one exists; it does not). DECISION: MAINTAIN, do not
-- reject. resetAccount / resetMemePortfolio deliberately hard-delete ALL
-- positions (open included, without settling) as their documented reset
-- semantics (actions.ts resetAccount, resetMemePortfolio), so rejecting
-- deletes of open positions would break a legitimate owner operation.
-- The new pos_del / mpos_del triggers therefore RECOMPUTE both ledgers
-- from the remaining open positions after any delete, so the invariant
-- "ledger == recompute(open positions)" holds after every delete.
-- Deleting a CLOSED position is a no-op for the ledgers (closed rows are
-- excluded from the recompute). Residual, NOT solved here: a hard delete
-- removes the position row with no audit trace (B-05, action layer).
--
-- D-2 (currency ledger on modify): pos_mod / mpos_mod now maintain
-- currency_exposure_ledger, and pos_reopen / mpos_reopen (which in 0016
-- updated exposure_ledger but NOT the currency ledger) now upsert it too.
-- Exposure-relevant columns — Forex positions: pair, direction, lot_size,
-- entry_price, status. Meme positions: coin, direction, notional_usd,
-- status. Meme has no FX pair legs: its currency ledger's `currency` IS
-- the coin (0016 seed maps meme coin -> currency). Non-exposure columns
-- (stop_loss, take_profit, pnl, close_price, ...) never touch a ledger.
-- The value-verifying guards below reject any intermediate ledger state,
-- so a same-currency modify uses ONE delta UPDATE (never subtract-then-add
-- on the same row); a base-currency/coin change subtracts the OLD leg and
-- upserts the NEW leg, each step leaving its row exactly recomputed.
--
-- D-3 (audit append-only): audit_events gets BEFORE UPDATE / BEFORE DELETE
-- guard triggers (no legitimate writer updates or deletes audit rows:
-- grep over server/src finds only writeAuditEvent INSERTs). Prevention
-- ends at the trigger: a DB writer can DROP it. Detection is provided by
-- server/src/ledgerVerify.ts (audit anchor + trigger inventory + ledger
-- recompute); the C-8 external anchor STORE does not exist in code yet
-- (0016 only comments it as pending, D-7) — the module is the mechanism
-- with an in-memory reference store, production store pending.
--
-- D-4 (upper notional caps): per-position CHECKs, added by table rebuild
-- (SQLite has no ADD CHECK). Forex positions: lot_size > 0 AND <= 0.3
-- (owner-applied raise, actions.ts applyRiskRaise: maxLotPerTrade 0.3,
-- maxTotalLots 0.9 — the 0.9 total is already the exposure_ledger CHECK).
-- Meme positions: notional_usd >= 0 AND <= 150. $150 is the
-- owner-approved raise (§11A stored meme risk row maxPositionUsd $150,
-- actions.ts applyRiskRaise MEME). DISAGREEMENT FLAGGED: the code default
-- for a fresh DB is $100 (schema.ts memeRiskSettings, actions.ts seed);
-- the stored/approved value is $150. The DB ceiling uses the APPROVED
-- $150 (the $100 default is a tighter app-level default, not the cap);
-- the owner should confirm whether fresh DBs should seed $150. Aggregate
-- Meme notional <= $450 (3 open x $150) is NOT a separate CHECK: it is
-- emergent from per-position CHECK + open_count CHECK + the value guard
-- below, and is proved by test D4-09. Forex aggregate notional has no
-- fixed USD cap (0.9 lots of EUR/USD is ~$97k, of USD/JPY ~$90k); none
-- is invented here. A legacy row violating a new CHECK fails this
-- migration loudly (fail-closed); the isolated repo DB is clean
-- (max lot 0.1, max meme notional $74.80, all entry prices > 0).
--
-- Permit forgery (A2V — A2 + value verification): the 0016 guard only
-- checks the permit flag, which any direct-SQL writer can flip (P1 probe:
-- flag=1 then total_notional_usd=424242 SUCCEEDS). The new guards keep
-- the permit check AND verify every NEW ledger value equals a recompute
-- from the positions tables (tolerances: lots 1e-9, USD 1e-6 — above
-- float noise, far below one cent). A forged INCONSISTENT write is now
-- rejected even with the permit flipped; a forged CONSISTENT write
-- succeeds but leaves the ledger true, so it is harmless. The temp-table
-- permit alternative was evaluated empirically and REJECTED: SQLite binds
-- unqualified names in a persistent trigger body to the trigger table's
-- schema (main), so a persistent guard cannot see a temp table (every
-- guarded write errors "no such table: main.tmp_permit"), and TEMP
-- triggers are per-connection (a second connection never fires them —
-- the A1 fail-open, re-confirmed). Residual: DROP TRIGGER (detected by
-- ledgerVerify.ts checkTriggerInventory / verifyLedgerConsistency, not
-- prevented) and corrupting the positions tables themselves (the ledger
-- then stays consistent with corrupted positions; detection needs
-- app-level reconciliation). D1: UNVERIFIED, as for all of F-01.
--
-- D-5: the extended V2 matrix (original 80 + new currency cases) is
-- produced by tests/remediation-0012b.test.ts into
-- ../evidence/section12-p3-db-invariants-matrix.json.
--
-- cur_g_ins UPSERT FIX (2026-12-09): SQLite fires BEFORE INSERT triggers on
-- INSERT ... ON CONFLICT DO UPDATE even when the row exists and the DO UPDATE
-- path is taken (verified empirically, dbg26). The position triggers upsert
-- currency rows with a single-position contribution, so cur_g_ins's value
-- check compared that contribution against the whole-currency recompute and
-- wrongly aborted whenever a second open position shared the currency
-- (dbg24: EUR/GBP 8500 vs recompute 19300). The value check therefore
-- applies only to a TRUE fresh insert (row does not exist yet); when the
-- row exists the DO UPDATE path fires cur_g_upd, which verifies the final
-- values. A forged fresh insert with the permit flipped is still rejected
-- unless its values equal the recompute.
--
-- Ledger reconcile (end of this migration): both ledgers are recomputed
-- from the positions tables under the permit (flag 1, restored to 0), so
-- 0023 is recoverable after a failed first attempt (a fix applied between
-- attempts fires no trigger and would otherwise leave a stale ledger —
-- MG-02b). The reconcile is itself verified by the A2V guards.
--> statement-breakpoint

-- ---- Drop the 0016 guards and position triggers (recreated below). ----
DROP TRIGGER IF EXISTS `led_g_ins`;
--> statement-breakpoint
DROP TRIGGER IF EXISTS `led_g_upd`;
--> statement-breakpoint
DROP TRIGGER IF EXISTS `led_g_del`;
--> statement-breakpoint
DROP TRIGGER IF EXISTS `cur_g_ins`;
--> statement-breakpoint
DROP TRIGGER IF EXISTS `cur_g_upd`;
--> statement-breakpoint
DROP TRIGGER IF EXISTS `cur_g_del`;
--> statement-breakpoint
DROP TRIGGER IF EXISTS `pos_ins`;
--> statement-breakpoint
DROP TRIGGER IF EXISTS `pos_close`;
--> statement-breakpoint
DROP TRIGGER IF EXISTS `pos_mod`;
--> statement-breakpoint
DROP TRIGGER IF EXISTS `pos_reopen`;
--> statement-breakpoint
DROP TRIGGER IF EXISTS `mpos_ins`;
--> statement-breakpoint
DROP TRIGGER IF EXISTS `mpos_close`;
--> statement-breakpoint
DROP TRIGGER IF EXISTS `mpos_mod`;
--> statement-breakpoint
DROP TRIGGER IF EXISTS `mpos_reopen`;
--> statement-breakpoint

-- ---- D-4: rebuild `positions` with the per-position CHECK (D-4). ----
-- Column list is the exact 0001-0021 DDL (see sqlite_master dump); only
-- the CHECK is new. No foreign keys reference this table. The rebuild is
-- re-runnable after a failed attempt (leftover *_new table dropped first).
DROP TABLE IF EXISTS `positions_new`;
--> statement-breakpoint
CREATE TABLE `positions_new` (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  agent_id INTEGER,
  agent_name TEXT NOT NULL DEFAULT 'Manual',
  pair TEXT NOT NULL,
  direction TEXT NOT NULL,
  lot_size REAL NOT NULL DEFAULT 0.1,
  entry_price REAL NOT NULL,
  close_price REAL,
  stop_loss REAL,
  take_profit REAL,
  pnl REAL NOT NULL DEFAULT 0,
  status TEXT NOT NULL DEFAULT 'open',
  close_reason TEXT,
  opened_at INTEGER NOT NULL,
  closed_at INTEGER,
  `decision_id` integer,
  `idempotency_key` text NOT NULL DEFAULT '',
  `settlement_id` text,
  `origin` text NOT NULL DEFAULT 'council',
  `requested_risk_usd` real,
  `effective_risk_usd` real,
  `requested_risk_pct` real,
  `effective_risk_pct` real,
  `monetary_risk_usd` real,
  `conversion_rate` real,
  `conversion_at` integer,
  `price_source` text,
  `price_at` integer,
  `trigger_price` real,
  `fill_price` real,
  `slippage` real,
  CHECK(`lot_size` > 0 AND `lot_size` <= 0.3 AND `entry_price` > 0)
);
--> statement-breakpoint
INSERT INTO `positions_new` SELECT * FROM `positions`;
--> statement-breakpoint
DROP TABLE `positions`;
--> statement-breakpoint
ALTER TABLE `positions_new` RENAME TO `positions`;
--> statement-breakpoint
CREATE INDEX IF NOT EXISTS `idx_positions_status` ON `positions` (`status`);
--> statement-breakpoint
CREATE INDEX IF NOT EXISTS `idx_positions_agent` ON `positions` (`agent_id`);
--> statement-breakpoint
CREATE INDEX IF NOT EXISTS `idx_positions_closed_at` ON `positions` (`closed_at`);
--> statement-breakpoint
CREATE UNIQUE INDEX IF NOT EXISTS `positions_decision_id_unique` ON `positions` (`decision_id`) WHERE `decision_id` IS NOT NULL;
--> statement-breakpoint
CREATE UNIQUE INDEX IF NOT EXISTS `positions_idempotency_key_unique` ON `positions` (`idempotency_key`) WHERE `idempotency_key` <> '';
--> statement-breakpoint
CREATE UNIQUE INDEX IF NOT EXISTS `positions_open_asset_unique` ON `positions` (`pair`, `direction`) WHERE `status` = 'open';
--> statement-breakpoint

-- ---- D-4: rebuild `meme_positions` with the per-position CHECK. ----
DROP TABLE IF EXISTS `meme_positions_new`;
--> statement-breakpoint
CREATE TABLE `meme_positions_new` (
  `id` integer PRIMARY KEY AUTOINCREMENT NOT NULL,
  `agent_id` integer,
  `agent_name` text DEFAULT 'Manual' NOT NULL,
  `coin` text NOT NULL,
  `direction` text NOT NULL,
  `notional_usd` real DEFAULT 0 NOT NULL,
  `quantity` real DEFAULT 0 NOT NULL,
  `entry_price` real NOT NULL,
  `close_price` real,
  `stop_loss_price` real,
  `take_profit_price` real,
  `pnl` real DEFAULT 0 NOT NULL,
  `status` text DEFAULT 'open' NOT NULL,
  `close_reason` text,
  `opened_at` integer NOT NULL,
  `closed_at` integer,
  `token_address` text DEFAULT '' NOT NULL,
  `decision_id` integer,
  `idempotency_key` text NOT NULL DEFAULT '',
  `settlement_id` text,
  `origin` text NOT NULL DEFAULT 'council',
  `requested_risk_usd` real,
  `effective_risk_usd` real,
  `requested_risk_pct` real,
  `effective_risk_pct` real,
  `monetary_risk_usd` real,
  `conversion_rate` real,
  `conversion_at` integer,
  `price_source` text,
  `price_at` integer,
  `trigger_price` real,
  `fill_price` real,
  `slippage` real,
  CHECK(`notional_usd` >= 0 AND `notional_usd` <= 150 AND `entry_price` > 0)
);
--> statement-breakpoint
INSERT INTO `meme_positions_new` SELECT * FROM `meme_positions`;
--> statement-breakpoint
DROP TABLE `meme_positions`;
--> statement-breakpoint
ALTER TABLE `meme_positions_new` RENAME TO `meme_positions`;
--> statement-breakpoint
CREATE INDEX IF NOT EXISTS `meme_positions_status_idx` ON `meme_positions` (`status`);
--> statement-breakpoint
CREATE INDEX IF NOT EXISTS `meme_positions_agent_idx` ON `meme_positions` (`agent_id`);
--> statement-breakpoint
CREATE UNIQUE INDEX IF NOT EXISTS `meme_positions_decision_id_unique` ON `meme_positions` (`decision_id`) WHERE `decision_id` IS NOT NULL;
--> statement-breakpoint
CREATE UNIQUE INDEX IF NOT EXISTS `meme_positions_idempotency_key_unique` ON `meme_positions` (`idempotency_key`) WHERE `idempotency_key` <> '';
--> statement-breakpoint
CREATE UNIQUE INDEX IF NOT EXISTS `meme_positions_open_asset_unique` ON `meme_positions` (`coin`, `direction`) WHERE `status` = 'open';
--> statement-breakpoint

-- ---- A2V ledger guards: permit AND value verification (see header). ----
-- Tolerances: lots 1e-9, USD 1e-6 (above float noise, far below $0.01).
CREATE TRIGGER `led_g_ins` BEFORE INSERT ON `exposure_ledger` BEGIN
  SELECT RAISE(ABORT, 'ledger direct write prohibited')
  WHERE NOT EXISTS (SELECT 1 FROM `ledger_permit` WHERE `flag` = 1);
  SELECT RAISE(ABORT, 'ledger direct write prohibited: unknown server')
  WHERE NEW.`server` NOT IN ('forex', 'meme');
  SELECT RAISE(ABORT, 'ledger value mismatch: write does not equal recomputed exposure')
  WHERE NEW.`open_count` <> CASE WHEN NEW.`server` = 'forex'
      THEN (SELECT COUNT(*) FROM `positions` WHERE `status` = 'open')
      ELSE (SELECT COUNT(*) FROM `meme_positions` WHERE `status` = 'open') END
     OR ABS(NEW.`total_lots` - CASE WHEN NEW.`server` = 'forex'
      THEN (SELECT COALESCE(SUM(`lot_size`), 0) FROM `positions` WHERE `status` = 'open')
      ELSE 0 END) > 0.000000001
     OR ABS(NEW.`total_notional_usd` - CASE WHEN NEW.`server` = 'forex'
      THEN (SELECT COALESCE(SUM(CASE WHEN `pair` LIKE 'USD/%' THEN `lot_size` * 100000 WHEN `pair` = 'XAU/USD' THEN `lot_size` * 100 * `entry_price` ELSE `lot_size` * 100000 * `entry_price` END), 0) FROM `positions` WHERE `status` = 'open')
      ELSE (SELECT COALESCE(SUM(`notional_usd`), 0) FROM `meme_positions` WHERE `status` = 'open') END) > 0.000001;
END;
--> statement-breakpoint
CREATE TRIGGER `led_g_upd` BEFORE UPDATE ON `exposure_ledger` BEGIN
  SELECT RAISE(ABORT, 'ledger direct write prohibited')
  WHERE NOT EXISTS (SELECT 1 FROM `ledger_permit` WHERE `flag` = 1);
  SELECT RAISE(ABORT, 'ledger direct write prohibited: unknown server')
  WHERE NEW.`server` NOT IN ('forex', 'meme');
  SELECT RAISE(ABORT, 'ledger value mismatch: write does not equal recomputed exposure')
  WHERE NEW.`open_count` <> CASE WHEN NEW.`server` = 'forex'
      THEN (SELECT COUNT(*) FROM `positions` WHERE `status` = 'open')
      ELSE (SELECT COUNT(*) FROM `meme_positions` WHERE `status` = 'open') END
     OR ABS(NEW.`total_lots` - CASE WHEN NEW.`server` = 'forex'
      THEN (SELECT COALESCE(SUM(`lot_size`), 0) FROM `positions` WHERE `status` = 'open')
      ELSE 0 END) > 0.000000001
     OR ABS(NEW.`total_notional_usd` - CASE WHEN NEW.`server` = 'forex'
      THEN (SELECT COALESCE(SUM(CASE WHEN `pair` LIKE 'USD/%' THEN `lot_size` * 100000 WHEN `pair` = 'XAU/USD' THEN `lot_size` * 100 * `entry_price` ELSE `lot_size` * 100000 * `entry_price` END), 0) FROM `positions` WHERE `status` = 'open')
      ELSE (SELECT COALESCE(SUM(`notional_usd`), 0) FROM `meme_positions` WHERE `status` = 'open') END) > 0.000001;
END;
--> statement-breakpoint
CREATE TRIGGER `led_g_del` BEFORE DELETE ON `exposure_ledger` BEGIN
  SELECT RAISE(ABORT, 'ledger direct delete prohibited: no legitimate ledger-row delete exists');
END;
--> statement-breakpoint
CREATE TRIGGER `cur_g_ins` BEFORE INSERT ON `currency_exposure_ledger` BEGIN
  SELECT RAISE(ABORT, 'ledger direct write prohibited')
  WHERE NOT EXISTS (SELECT 1 FROM `ledger_permit` WHERE `flag` = 1);
  SELECT RAISE(ABORT, 'ledger direct write prohibited: unknown server')
  WHERE NEW.`server` NOT IN ('forex', 'meme');
  -- UPSERT NOTE (0023 fix, 2026-12-09): SQLite fires BEFORE INSERT triggers
  -- on INSERT ... ON CONFLICT DO UPDATE even when the row already exists and
  -- the statement takes the DO UPDATE path (verified empirically, dbg26).
  -- The position triggers upsert currency rows with a SINGLE-position
  -- contribution, so comparing the proposed row against the whole-currency
  -- recompute here would wrongly abort whenever a second open position shares
  -- the currency (dbg24: EUR/GBP 8500 vs recompute 19300). The value check
  -- therefore applies only to a TRUE fresh insert (row does not exist yet);
  -- when the row exists the DO UPDATE path fires cur_g_upd, which verifies
  -- the FINAL values against the recompute. A forged fresh insert with the
  -- permit flipped is still rejected unless its values equal the recompute.
  SELECT RAISE(ABORT, 'ledger value mismatch: write does not equal recomputed currency exposure')
  WHERE NOT EXISTS (SELECT 1 FROM `currency_exposure_ledger` WHERE `server` = NEW.`server` AND `currency` = NEW.`currency`)
    AND (ABS(NEW.`net_usd` - CASE WHEN NEW.`server` = 'forex'
      THEN (SELECT COALESCE(SUM(CASE WHEN `direction` = 'buy' THEN CASE WHEN `pair` LIKE 'USD/%' THEN `lot_size` * 100000 WHEN `pair` = 'XAU/USD' THEN `lot_size` * 100 * `entry_price` ELSE `lot_size` * 100000 * `entry_price` END ELSE -(CASE WHEN `pair` LIKE 'USD/%' THEN `lot_size` * 100000 WHEN `pair` = 'XAU/USD' THEN `lot_size` * 100 * `entry_price` ELSE `lot_size` * 100000 * `entry_price` END) END), 0) FROM `positions` WHERE `status` = 'open' AND SUBSTR(`pair`, 1, 3) = NEW.`currency`)
      ELSE (SELECT COALESCE(SUM(CASE WHEN `direction` = 'buy' THEN `notional_usd` ELSE -`notional_usd` END), 0) FROM `meme_positions` WHERE `status` = 'open' AND `coin` = NEW.`currency`) END) > 0.000001
     OR ABS(NEW.`gross_usd` - CASE WHEN NEW.`server` = 'forex'
      THEN (SELECT COALESCE(SUM(CASE WHEN `pair` LIKE 'USD/%' THEN `lot_size` * 100000 WHEN `pair` = 'XAU/USD' THEN `lot_size` * 100 * `entry_price` ELSE `lot_size` * 100000 * `entry_price` END), 0) FROM `positions` WHERE `status` = 'open' AND SUBSTR(`pair`, 1, 3) = NEW.`currency`)
      ELSE (SELECT COALESCE(SUM(`notional_usd`), 0) FROM `meme_positions` WHERE `status` = 'open' AND `coin` = NEW.`currency`) END) > 0.000001);
END;
--> statement-breakpoint
CREATE TRIGGER `cur_g_upd` BEFORE UPDATE ON `currency_exposure_ledger` BEGIN
  SELECT RAISE(ABORT, 'ledger direct write prohibited')
  WHERE NOT EXISTS (SELECT 1 FROM `ledger_permit` WHERE `flag` = 1);
  SELECT RAISE(ABORT, 'ledger direct write prohibited: unknown server')
  WHERE NEW.`server` NOT IN ('forex', 'meme');
  SELECT RAISE(ABORT, 'ledger value mismatch: write does not equal recomputed currency exposure')
  WHERE ABS(NEW.`net_usd` - CASE WHEN NEW.`server` = 'forex'
      THEN (SELECT COALESCE(SUM(CASE WHEN `direction` = 'buy' THEN CASE WHEN `pair` LIKE 'USD/%' THEN `lot_size` * 100000 WHEN `pair` = 'XAU/USD' THEN `lot_size` * 100 * `entry_price` ELSE `lot_size` * 100000 * `entry_price` END ELSE -(CASE WHEN `pair` LIKE 'USD/%' THEN `lot_size` * 100000 WHEN `pair` = 'XAU/USD' THEN `lot_size` * 100 * `entry_price` ELSE `lot_size` * 100000 * `entry_price` END) END), 0) FROM `positions` WHERE `status` = 'open' AND SUBSTR(`pair`, 1, 3) = NEW.`currency`)
      ELSE (SELECT COALESCE(SUM(CASE WHEN `direction` = 'buy' THEN `notional_usd` ELSE -`notional_usd` END), 0) FROM `meme_positions` WHERE `status` = 'open' AND `coin` = NEW.`currency`) END) > 0.000001
     OR ABS(NEW.`gross_usd` - CASE WHEN NEW.`server` = 'forex'
      THEN (SELECT COALESCE(SUM(CASE WHEN `pair` LIKE 'USD/%' THEN `lot_size` * 100000 WHEN `pair` = 'XAU/USD' THEN `lot_size` * 100 * `entry_price` ELSE `lot_size` * 100000 * `entry_price` END), 0) FROM `positions` WHERE `status` = 'open' AND SUBSTR(`pair`, 1, 3) = NEW.`currency`)
      ELSE (SELECT COALESCE(SUM(`notional_usd`), 0) FROM `meme_positions` WHERE `status` = 'open' AND `coin` = NEW.`currency`) END) > 0.000001;
END;
--> statement-breakpoint
CREATE TRIGGER `cur_g_del` BEFORE DELETE ON `currency_exposure_ledger` BEGIN
  SELECT RAISE(ABORT, 'ledger direct delete prohibited: no legitimate ledger-row delete exists');
END;
--> statement-breakpoint

-- ---- Position triggers: the ONLY ledger writers (Forex). ----
-- pos_ins / pos_close are the 0016 bodies verbatim. pos_mod is extended
-- to every exposure-relevant column (D-2) and pos_reopen now maintains
-- the currency ledger (0016 did not). pos_del is new (D-1, recompute).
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
  AND (OLD.`pair` <> NEW.`pair` OR OLD.`direction` <> NEW.`direction`
    OR OLD.`lot_size` <> NEW.`lot_size` OR OLD.`entry_price` <> NEW.`entry_price`) BEGIN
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
  UPDATE `currency_exposure_ledger` SET
    `net_usd` = `net_usd`
      - CASE WHEN OLD.`direction` = 'buy' THEN 1 ELSE -1 END * CASE WHEN OLD.`pair` LIKE 'USD/%' THEN OLD.`lot_size` * 100000 WHEN OLD.`pair` = 'XAU/USD' THEN OLD.`lot_size` * 100 * OLD.`entry_price` ELSE OLD.`lot_size` * 100000 * OLD.`entry_price` END
      + CASE WHEN NEW.`direction` = 'buy' THEN 1 ELSE -1 END * CASE WHEN NEW.`pair` LIKE 'USD/%' THEN NEW.`lot_size` * 100000 WHEN NEW.`pair` = 'XAU/USD' THEN NEW.`lot_size` * 100 * NEW.`entry_price` ELSE NEW.`lot_size` * 100000 * NEW.`entry_price` END,
    `gross_usd` = `gross_usd`
      - CASE WHEN OLD.`pair` LIKE 'USD/%' THEN OLD.`lot_size` * 100000 WHEN OLD.`pair` = 'XAU/USD' THEN OLD.`lot_size` * 100 * OLD.`entry_price` ELSE OLD.`lot_size` * 100000 * OLD.`entry_price` END
      + CASE WHEN NEW.`pair` LIKE 'USD/%' THEN NEW.`lot_size` * 100000 WHEN NEW.`pair` = 'XAU/USD' THEN NEW.`lot_size` * 100 * NEW.`entry_price` ELSE NEW.`lot_size` * 100000 * NEW.`entry_price` END
    WHERE `server` = 'forex' AND `currency` = SUBSTR(NEW.`pair`, 1, 3)
      AND SUBSTR(OLD.`pair`, 1, 3) = SUBSTR(NEW.`pair`, 1, 3);
  UPDATE `currency_exposure_ledger` SET
    `net_usd` = `net_usd` - CASE WHEN OLD.`direction` = 'buy' THEN 1 ELSE -1 END * CASE WHEN OLD.`pair` LIKE 'USD/%' THEN OLD.`lot_size` * 100000 WHEN OLD.`pair` = 'XAU/USD' THEN OLD.`lot_size` * 100 * OLD.`entry_price` ELSE OLD.`lot_size` * 100000 * OLD.`entry_price` END,
    `gross_usd` = `gross_usd` - CASE WHEN OLD.`pair` LIKE 'USD/%' THEN OLD.`lot_size` * 100000 WHEN OLD.`pair` = 'XAU/USD' THEN OLD.`lot_size` * 100 * OLD.`entry_price` ELSE OLD.`lot_size` * 100000 * OLD.`entry_price` END
    WHERE `server` = 'forex' AND `currency` = SUBSTR(OLD.`pair`, 1, 3)
      AND SUBSTR(OLD.`pair`, 1, 3) <> SUBSTR(NEW.`pair`, 1, 3);
  INSERT INTO `currency_exposure_ledger` (`server`, `currency`, `net_usd`, `gross_usd`)
    SELECT 'forex', SUBSTR(NEW.`pair`, 1, 3),
      CASE WHEN NEW.`direction` = 'buy' THEN 1 ELSE -1 END * CASE WHEN NEW.`pair` LIKE 'USD/%' THEN NEW.`lot_size` * 100000 WHEN NEW.`pair` = 'XAU/USD' THEN NEW.`lot_size` * 100 * NEW.`entry_price` ELSE NEW.`lot_size` * 100000 * NEW.`entry_price` END,
      CASE WHEN NEW.`pair` LIKE 'USD/%' THEN NEW.`lot_size` * 100000 WHEN NEW.`pair` = 'XAU/USD' THEN NEW.`lot_size` * 100 * NEW.`entry_price` ELSE NEW.`lot_size` * 100000 * NEW.`entry_price` END
    WHERE SUBSTR(OLD.`pair`, 1, 3) <> SUBSTR(NEW.`pair`, 1, 3)
    ON CONFLICT(`server`, `currency`) DO UPDATE SET
      `net_usd` = `net_usd` + excluded.`net_usd`,
      `gross_usd` = `gross_usd` + excluded.`gross_usd`;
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
CREATE TRIGGER `pos_del` AFTER DELETE ON `positions` WHEN OLD.`status` = 'open' BEGIN
  UPDATE `ledger_permit` SET `flag` = 1;
  UPDATE `exposure_ledger` SET
    `open_count` = (SELECT COUNT(*) FROM `positions` WHERE `status` = 'open'),
    `total_lots` = (SELECT COALESCE(SUM(`lot_size`), 0) FROM `positions` WHERE `status` = 'open'),
    `total_notional_usd` = (SELECT COALESCE(SUM(CASE WHEN `pair` LIKE 'USD/%' THEN `lot_size` * 100000 WHEN `pair` = 'XAU/USD' THEN `lot_size` * 100 * `entry_price` ELSE `lot_size` * 100000 * `entry_price` END), 0) FROM `positions` WHERE `status` = 'open')
    WHERE `server` = 'forex';
  SELECT RAISE(ABORT, 'exposure ledger row missing for server') WHERE changes() = 0;
  UPDATE `currency_exposure_ledger` SET
    `net_usd` = (SELECT COALESCE(SUM(CASE WHEN `direction` = 'buy' THEN CASE WHEN `pair` LIKE 'USD/%' THEN `lot_size` * 100000 WHEN `pair` = 'XAU/USD' THEN `lot_size` * 100 * `entry_price` ELSE `lot_size` * 100000 * `entry_price` END ELSE -(CASE WHEN `pair` LIKE 'USD/%' THEN `lot_size` * 100000 WHEN `pair` = 'XAU/USD' THEN `lot_size` * 100 * `entry_price` ELSE `lot_size` * 100000 * `entry_price` END) END), 0) FROM `positions` WHERE `status` = 'open' AND SUBSTR(`pair`, 1, 3) = SUBSTR(OLD.`pair`, 1, 3)),
    `gross_usd` = (SELECT COALESCE(SUM(CASE WHEN `pair` LIKE 'USD/%' THEN `lot_size` * 100000 WHEN `pair` = 'XAU/USD' THEN `lot_size` * 100 * `entry_price` ELSE `lot_size` * 100000 * `entry_price` END), 0) FROM `positions` WHERE `status` = 'open' AND SUBSTR(`pair`, 1, 3) = SUBSTR(OLD.`pair`, 1, 3))
    WHERE `server` = 'forex' AND `currency` = SUBSTR(OLD.`pair`, 1, 3);
  UPDATE `ledger_permit` SET `flag` = 0;
END;
--> statement-breakpoint

-- ---- Position triggers: the ONLY ledger writers (Meme). ----
-- mpos_ins / mpos_close are the 0016 bodies verbatim. mpos_mod is
-- extended to every exposure-relevant column (D-2) and mpos_reopen now
-- maintains the currency ledger (0016 did not). mpos_del is new (D-1).
-- Meme currency legs: the currency IS the coin (no FX pair legs).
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
WHEN OLD.`status` = 'open' AND NEW.`status` = 'open'
  AND (OLD.`coin` <> NEW.`coin` OR OLD.`direction` <> NEW.`direction`
    OR OLD.`notional_usd` <> NEW.`notional_usd`) BEGIN
  UPDATE `ledger_permit` SET `flag` = 1;
  UPDATE `exposure_ledger` SET
    `total_notional_usd` = `total_notional_usd` + NEW.`notional_usd` - OLD.`notional_usd`
    WHERE `server` = 'meme';
  SELECT RAISE(ABORT, 'exposure ledger row missing for server') WHERE changes() = 0;
  UPDATE `currency_exposure_ledger` SET
    `net_usd` = `net_usd`
      - CASE WHEN OLD.`direction` = 'buy' THEN OLD.`notional_usd` ELSE -OLD.`notional_usd` END
      + CASE WHEN NEW.`direction` = 'buy' THEN NEW.`notional_usd` ELSE -NEW.`notional_usd` END,
    `gross_usd` = `gross_usd` - OLD.`notional_usd` + NEW.`notional_usd`
    WHERE `server` = 'meme' AND `currency` = NEW.`coin` AND OLD.`coin` = NEW.`coin`;
  UPDATE `currency_exposure_ledger` SET
    `net_usd` = `net_usd` - CASE WHEN OLD.`direction` = 'buy' THEN OLD.`notional_usd` ELSE -OLD.`notional_usd` END,
    `gross_usd` = `gross_usd` - OLD.`notional_usd`
    WHERE `server` = 'meme' AND `currency` = OLD.`coin` AND OLD.`coin` <> NEW.`coin`;
  INSERT INTO `currency_exposure_ledger` (`server`, `currency`, `net_usd`, `gross_usd`)
    SELECT 'meme', NEW.`coin`,
      CASE WHEN NEW.`direction` = 'buy' THEN NEW.`notional_usd` ELSE -NEW.`notional_usd` END,
      NEW.`notional_usd`
    WHERE OLD.`coin` <> NEW.`coin`
    ON CONFLICT(`server`, `currency`) DO UPDATE SET
      `net_usd` = `net_usd` + excluded.`net_usd`,
      `gross_usd` = `gross_usd` + excluded.`gross_usd`;
  UPDATE `ledger_permit` SET `flag` = 0;
END;
--> statement-breakpoint
CREATE TRIGGER `mpos_reopen` AFTER UPDATE ON `meme_positions` WHEN OLD.`status` = 'closed' AND NEW.`status` = 'open' BEGIN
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
CREATE TRIGGER `mpos_del` AFTER DELETE ON `meme_positions` WHEN OLD.`status` = 'open' BEGIN
  UPDATE `ledger_permit` SET `flag` = 1;
  UPDATE `exposure_ledger` SET
    `open_count` = (SELECT COUNT(*) FROM `meme_positions` WHERE `status` = 'open'),
    `total_lots` = 0,
    `total_notional_usd` = (SELECT COALESCE(SUM(`notional_usd`), 0) FROM `meme_positions` WHERE `status` = 'open')
    WHERE `server` = 'meme';
  SELECT RAISE(ABORT, 'exposure ledger row missing for server') WHERE changes() = 0;
  UPDATE `currency_exposure_ledger` SET
    `net_usd` = (SELECT COALESCE(SUM(CASE WHEN `direction` = 'buy' THEN `notional_usd` ELSE -`notional_usd` END), 0) FROM `meme_positions` WHERE `status` = 'open' AND `coin` = OLD.`coin`),
    `gross_usd` = (SELECT COALESCE(SUM(`notional_usd`), 0) FROM `meme_positions` WHERE `status` = 'open' AND `coin` = OLD.`coin`)
    WHERE `server` = 'meme' AND `currency` = OLD.`coin`;
  UPDATE `ledger_permit` SET `flag` = 0;
END;
--> statement-breakpoint

-- ---- D-3: audit_events append-only guards (no legitimate UPDATE/DELETE). ----
CREATE TRIGGER `aud_g_upd` BEFORE UPDATE ON `audit_events` BEGIN
  SELECT RAISE(ABORT, 'audit_events are append-only: UPDATE prohibited');
END;
--> statement-breakpoint
CREATE TRIGGER `aud_g_del` BEFORE DELETE ON `audit_events` BEGIN
  SELECT RAISE(ABORT, 'audit_events are append-only: DELETE prohibited');
END;
--> statement-breakpoint

-- ---- Ledger reconcile (migration self-heal, added 2026-12-09). ----
-- Recompute BOTH ledgers from the positions tables and leave them exactly
-- equal to the recompute. This makes 0023 recoverable after a FAILED first
-- attempt: a failed attempt drops the old triggers before the table rebuild
-- fails on a violating legacy row, so a manual fix applied in between (e.g.
-- UPDATE positions SET lot_size=0.3) fires NO trigger and leaves the ledgers
-- stale; without this step the re-applied migration would leave the stale
-- ledger in place (MG-02b). The reconcile runs under the permit (flag 1,
-- restored to 0 at the end) and is itself verified by the A2V guards: the
-- exposure upserts must equal the recompute (led_g_ins/led_g_upd), the
-- currency upserts likewise (cur_g_ins/cur_g_upd), and the zero-out UPDATE
-- must equal a zero recompute (cur_g_upd). Currency rows for a currency with
-- no open positions are zeroed, NOT deleted: cur_g_del unconditionally
-- rejects ledger deletes (no legitimate ledger-row delete exists), and the
-- position triggers follow the same convention (zero rows, not row deletes).
-- On a DB whose ledgers were already consistent this step is a no-op.
UPDATE `ledger_permit` SET `flag` = 1;
--> statement-breakpoint
INSERT INTO `exposure_ledger` (`server`, `open_count`, `total_lots`, `total_notional_usd`)
  VALUES ('forex',
    (SELECT COUNT(*) FROM `positions` WHERE `status` = 'open'),
    (SELECT COALESCE(SUM(`lot_size`), 0) FROM `positions` WHERE `status` = 'open'),
    (SELECT COALESCE(SUM(CASE WHEN `pair` LIKE 'USD/%' THEN `lot_size` * 100000 WHEN `pair` = 'XAU/USD' THEN `lot_size` * 100 * `entry_price` ELSE `lot_size` * 100000 * `entry_price` END), 0) FROM `positions` WHERE `status` = 'open'))
  ON CONFLICT(`server`) DO UPDATE SET `open_count` = excluded.`open_count`, `total_lots` = excluded.`total_lots`, `total_notional_usd` = excluded.`total_notional_usd`;
--> statement-breakpoint
INSERT INTO `exposure_ledger` (`server`, `open_count`, `total_lots`, `total_notional_usd`)
  VALUES ('meme',
    (SELECT COUNT(*) FROM `meme_positions` WHERE `status` = 'open'),
    0,
    (SELECT COALESCE(SUM(`notional_usd`), 0) FROM `meme_positions` WHERE `status` = 'open'))
  ON CONFLICT(`server`) DO UPDATE SET `open_count` = excluded.`open_count`, `total_lots` = excluded.`total_lots`, `total_notional_usd` = excluded.`total_notional_usd`;
--> statement-breakpoint
INSERT INTO `currency_exposure_ledger` (`server`, `currency`, `net_usd`, `gross_usd`)
  SELECT 'forex', SUBSTR(`pair`, 1, 3),
    COALESCE(SUM(CASE WHEN `direction` = 'buy' THEN CASE WHEN `pair` LIKE 'USD/%' THEN `lot_size` * 100000 WHEN `pair` = 'XAU/USD' THEN `lot_size` * 100 * `entry_price` ELSE `lot_size` * 100000 * `entry_price` END ELSE -(CASE WHEN `pair` LIKE 'USD/%' THEN `lot_size` * 100000 WHEN `pair` = 'XAU/USD' THEN `lot_size` * 100 * `entry_price` ELSE `lot_size` * 100000 * `entry_price` END) END), 0),
    COALESCE(SUM(CASE WHEN `pair` LIKE 'USD/%' THEN `lot_size` * 100000 WHEN `pair` = 'XAU/USD' THEN `lot_size` * 100 * `entry_price` ELSE `lot_size` * 100000 * `entry_price` END), 0)
  FROM `positions` WHERE `status` = 'open' GROUP BY SUBSTR(`pair`, 1, 3)
  ON CONFLICT(`server`, `currency`) DO UPDATE SET `net_usd` = excluded.`net_usd`, `gross_usd` = excluded.`gross_usd`;
--> statement-breakpoint
INSERT INTO `currency_exposure_ledger` (`server`, `currency`, `net_usd`, `gross_usd`)
  SELECT 'meme', `coin`,
    COALESCE(SUM(CASE WHEN `direction` = 'buy' THEN `notional_usd` ELSE -`notional_usd` END), 0),
    COALESCE(SUM(`notional_usd`), 0)
  FROM `meme_positions` WHERE `status` = 'open' GROUP BY `coin`
  ON CONFLICT(`server`, `currency`) DO UPDATE SET `net_usd` = excluded.`net_usd`, `gross_usd` = excluded.`gross_usd`;
--> statement-breakpoint
UPDATE `currency_exposure_ledger` SET `net_usd` = 0, `gross_usd` = 0
  WHERE (`server` = 'forex' AND NOT EXISTS (SELECT 1 FROM `positions` WHERE `status` = 'open' AND SUBSTR(`pair`, 1, 3) = `currency_exposure_ledger`.`currency`))
     OR (`server` = 'meme' AND NOT EXISTS (SELECT 1 FROM `meme_positions` WHERE `status` = 'open' AND `coin` = `currency_exposure_ledger`.`currency`));
--> statement-breakpoint
UPDATE `ledger_permit` SET `flag` = 0;
