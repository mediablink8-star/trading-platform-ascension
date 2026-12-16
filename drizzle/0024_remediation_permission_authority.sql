-- Migration 0024 — Remediation Section 12, task 12A-35: protect
-- `execution_permissions` against direct database modification.
--
-- THREAT (12A-35, §11B B-03 at the DB-file level): before this migration
-- any SQL writer could flip `rules_only` (turning a rejected fallback
-- entry into an accepted one) or INSERT `apply_survivor` (enabling
-- optimizer-driven configuration) with a single statement. The action
-- layer (Phase 2) made owner-only `setExecutionPermission` the sole
-- writer, but nothing at the DB boundary enforced it.
--
-- MECHANISM (A2V, same pattern as the 0023 ledger guards: guard triggers
-- + permit + value verification — but the "value" here cannot be
-- recomputed from another table, because the permission IS the authority
-- record. The value is therefore verified against the hash-chained audit
-- log instead: a permission change is only valid if the latest
-- `execution_permission_set` audit event for that key authorises exactly
-- the new value):
--
-- 1. `permission_permit` — single-row flag, 0 at rest (mirrors
--    `ledger_permit`). A SEPARATE permit from the ledger one: a ledger
--    maintenance window must never be leverageable into a permission
--    write. `setExecutionPermission` raises it, writes, lowers it.
--    It is a REFCOUNT, not a boolean (trigger checks flag >= 1):
--    the ledger permit is flipped inside triggers, which run atomically
--    per statement and so never nest — but the permission permit is
--    flipped by app code across awaits, where two concurrent legitimate
--    owner changes CAN nest; a boolean would let one call's finally
--    lower the flag under the other call and spuriously reject its
--    write. At rest it must be exactly 0 (verifyPermissionState flags
--    anything else).
-- 2. `perm_g_ins` / `perm_g_upd` BEFORE triggers — reject any
--    INSERT/UPDATE unless ALL hold:
--      (a) the permission permit flag is 1;
--      (b) the key is a known permission (`rules_only`, `apply_survivor`);
--      (c) enabled is 0 or 1;
--      (d) the LATEST `execution_permission_set` audit event for that
--          key records exactly the NEW enabled value (json_extract on
--          after_json). A direct flip has no such event and is rejected;
--          a flip to a STALE value (e.g. re-enabling after the owner
--          disabled it) is rejected too, because only the latest event
--          counts — an old enablement event cannot re-authorise.
--    UPDATE additionally rejects renaming the key (OLD.key <> NEW.key):
--    the key is the row's identity and no legitimate flow renames it.
-- 3. `perm_g_del` BEFORE DELETE — unconditional reject. No legitimate
--    flow deletes a permission row; disabling (enabled=0) is the removal
--    path. Resets never touch this table (verified by grep: the sole
--    writer is setExecutionPermission).
-- 4. Table rebuild with CHECKs — `key` IN ('rules_only',
--    'apply_survivor') AND `enabled` IN (0, 1). A CHECK survives a
--    DROP TRIGGER where a trigger does not (removing it needs a table
--    rebuild), so the permission vocabulary and value domain hold even
--    if the guards are dropped. Adding a new permission key requires a
--    migration — deliberate, for a security-critical vocabulary.
--
-- LEGITIMATE FLOW (server/src/actions.ts setExecutionPermission):
-- permit=1 -> write the `execution_permission_set` audit event FIRST
-- (the trigger verifies against it) -> write the permission row -> permit=0
-- (finally). If the permission write fails AFTER the audit event was
-- recorded, a compensating audit event restoring the before-state is
-- written, so the audit replay still yields the true permission state.
-- No SDK transaction exists, so the audit-first + compensate ordering is
-- the atomicity substitute (see the handler comment).
--
-- DETECTION (server/src/permissionVerify.ts verifyPermissionState,
-- wired into getHealth integrity): replays every
-- `execution_permission_set` audit event from the 0017 seed baseline
-- (rules_only=0, apply_survivor absent=disabled) and compares the
-- expected state with the actual rows; also verifies the audit hash
-- chain (verifyAuditChain) and that the permit is 0 at rest. A flip
-- with no authorising event is flagged on the next health read. A
-- forged audit event with a WRONG hash breaks the chain and is flagged.
--
-- RESIDUAL — READ BEFORE CLAIMING CLOSURE (honest, not downgraded):
-- SQLite has no privilege system. An actor with unrestricted write
-- access to the DB file can still (a) DROP the perm_g_* triggers and
-- then flip, or (b) flip the permit AND forge a hash-correct
-- `execution_permission_set` audit event (the hash algorithm is in
-- server/src/execution.ts) AND flip the permission — in which case no
-- in-DB mechanism can distinguish the forgery from a legitimate owner
-- change. Case (a) is DETECTED by the trigger inventory in getHealth
-- integrity. Case (b) is detectable ONLY by human review of the audit
-- trail (an unexplained `execution_permission_set` event with an actor /
-- reason no owner recognises). The trusted boundary is therefore the DB
-- file itself and the process that holds it. Full prevention needs an
-- authority OUTSIDE this database (e.g. D1 with separate credentials,
-- or an external append-only anchor store the DB writer cannot write
-- to) — an owner/platform decision, not implemented here. What 0024
-- DOES close: the single-statement direct SQL flip (the 12A-35 finding
-- as stated), and any flip that does not also forge the audit trail.
--
-- MIGRATION NOTES:
-- - Existing permission rows are copied VERBATIM (INSERT ... SELECT *):
--   a pre-existing flipped value is NOT silently blessed or silently
--   reset — verifyPermissionState flags it on the next health read and
--   the owner must re-authorise it through setExecutionPermission.
-- - A legacy row with an unknown key or an enabled value outside 0/1
--   fails this migration LOUDLY at the CHECK (fail-closed, same posture
--   as 0023 MG-02): remove the bogus row, then re-apply.
-- - The rebuild is re-runnable after a failed attempt (leftover *_new
--   table dropped first).
-- - §14 T4: the migration is ALSO re-runnable after a SUCCESSFUL apply.
--   Before this fix, a re-apply failed at CREATE TABLE
--   `permission_permit` (already exists) — AFTER the DROP TABLE
--   `execution_permissions` step had already dropped the perm_g_*
--   triggers, so the failed re-apply silently left the permission table
--   unguarded and a direct flip then SUCCEEDED (proven in §14 T4,
--   S14-P-01). The permit table / seed row / triggers are therefore
--   created IF NOT EXISTS / OR IGNORE, so a replay is a no-op that
--   leaves the guards intact. NOTE: editing this file changes its
--   content hash vs drizzle/meta/_journal.json — the coordinator must
--   decide how the journal is reconciled for already-migrated
--   databases (which never re-run this file and are unaffected).
--> statement-breakpoint
DROP TABLE IF EXISTS `execution_permissions_new`;
--> statement-breakpoint
CREATE TABLE `execution_permissions_new` (
  `key` text PRIMARY KEY NOT NULL,
  `enabled` integer NOT NULL DEFAULT 0,
  `actor` text NOT NULL DEFAULT '',
  `reason` text NOT NULL DEFAULT '',
  `updated_at` integer NOT NULL,
  CHECK (`key` IN ('rules_only', 'apply_survivor')),
  CHECK (`enabled` IN (0, 1))
);
--> statement-breakpoint
INSERT INTO `execution_permissions_new` SELECT * FROM `execution_permissions`;
--> statement-breakpoint
DROP TABLE `execution_permissions`;
--> statement-breakpoint
ALTER TABLE `execution_permissions_new` RENAME TO `execution_permissions`;
--> statement-breakpoint
CREATE TABLE IF NOT EXISTS `permission_permit` (
  `flag` integer PRIMARY KEY NOT NULL
);
--> statement-breakpoint
INSERT OR IGNORE INTO `permission_permit` (`flag`) VALUES (0);
--> statement-breakpoint
CREATE TRIGGER IF NOT EXISTS `perm_g_ins` BEFORE INSERT ON `execution_permissions` BEGIN
  SELECT RAISE(ABORT, 'execution_permissions direct write prohibited: permission permit not held')
  WHERE NOT EXISTS (SELECT 1 FROM `permission_permit` WHERE `flag` >= 1);
  SELECT RAISE(ABORT, 'execution_permissions direct write prohibited: unknown permission key')
  WHERE NEW.`key` NOT IN ('rules_only', 'apply_survivor');
  SELECT RAISE(ABORT, 'execution_permissions direct write prohibited: enabled must be 0 or 1')
  WHERE NEW.`enabled` NOT IN (0, 1);
  SELECT RAISE(ABORT, 'execution_permissions write rejected: no matching execution_permission_set audit event authorises this change')
  WHERE (SELECT CAST(json_extract(`after_json`, '$.enabled') AS INTEGER) FROM `audit_events`
         WHERE `action` = 'execution_permission_set'
           AND json_extract(`after_json`, '$.key') = NEW.`key`
         ORDER BY `seq` DESC LIMIT 1) IS NOT NEW.`enabled`;
END;
--> statement-breakpoint
CREATE TRIGGER IF NOT EXISTS `perm_g_upd` BEFORE UPDATE ON `execution_permissions` BEGIN
  SELECT RAISE(ABORT, 'execution_permissions direct write prohibited: permission permit not held')
  WHERE NOT EXISTS (SELECT 1 FROM `permission_permit` WHERE `flag` >= 1);
  SELECT RAISE(ABORT, 'execution_permissions direct write prohibited: permission key is immutable')
  WHERE OLD.`key` <> NEW.`key`;
  SELECT RAISE(ABORT, 'execution_permissions direct write prohibited: unknown permission key')
  WHERE NEW.`key` NOT IN ('rules_only', 'apply_survivor');
  SELECT RAISE(ABORT, 'execution_permissions direct write prohibited: enabled must be 0 or 1')
  WHERE NEW.`enabled` NOT IN (0, 1);
  SELECT RAISE(ABORT, 'execution_permissions write rejected: no matching execution_permission_set audit event authorises this change')
  WHERE (SELECT CAST(json_extract(`after_json`, '$.enabled') AS INTEGER) FROM `audit_events`
         WHERE `action` = 'execution_permission_set'
           AND json_extract(`after_json`, '$.key') = NEW.`key`
         ORDER BY `seq` DESC LIMIT 1) IS NOT NEW.`enabled`;
END;
--> statement-breakpoint
CREATE TRIGGER IF NOT EXISTS `perm_g_del` BEFORE DELETE ON `execution_permissions` BEGIN
  SELECT RAISE(ABORT, 'execution_permissions direct delete prohibited: no legitimate permission-row delete exists (disable with enabled=0 instead)');
END;
