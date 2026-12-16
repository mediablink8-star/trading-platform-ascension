/**
 * Section 12, task 12A-35 — protect execution_permissions against direct
 * database modification. Migration 0024
 * (drizzle/0024_remediation_permission_authority.sql).
 * Runs ONLY against fresh temp databases. Never touches production.
 * Run with Bun from the repo copy root:
 *   bun tests/remediation-0013a.test.ts
 *
 * Bun here reports 1.4.4 (the programme pins 1.3.10; no 1.3.10 binary
 * exists in this environment — only /opt/hatch-image/bin/bun, 1.4.4).
 * The version below is recorded from Bun.version at runtime, honestly.
 *
 * Method — BEFORE / AFTER on separate fresh databases:
 *   DB-pre  migrations 0001-0023 only: the bypass as it stood (the 0012a
 *           12A-35 before-evidence, reproduced here so the fix can be
 *           measured against it). These BF-* checks are NOT remediation
 *           evidence — they demonstrate the hole.
 *   DB-main migrations 0001-0024: the fix. PF-* / CC-* / AU-* / RS-*.
 *   DB-forge1/2/3  migrations 0001-0024, one forgery each (wrong-hash
 *           audit forgery, hash-correct audit forgery, dropped trigger).
 *   DB-legacy  migrations 0001-0023, flipped pre-0024, then 0024 applied.
 *   DB-reset  migrations 0001-0024, reset actions vs permissions.
 *   DB-restart  file DB, closed + reopened.
 *
 * Case groups:
 *   BF-*  before-fix bypass (pre DB): single-statement flip / insert /
 *         delete all succeed, and the flip takes real effect
 *         (isRulesOnlyAuthorised turns true).
 *   PF-*  post-fix prevention: every direct write path rejected; the
 *         legitimate owner action still works (insert + update paths);
 *         non-owners still denied; applySurvivor still AT-14-gated;
 *         trigger inventory + getHealth integrity green.
 *   FG-*  forgery ladder (the honesty boundary): permit-only forgery
 *         rejected; permit + WRONG-hash audit forgery passes the
 *         trigger but is DETECTED by the chain check; permit +
 *         HASH-CORRECT audit forgery is UNDETECTABLE in-DB (residual,
 *         proven not hidden — only the audit trail itself records it);
 *         dropped trigger + flip succeeds but is DETECTED by inventory
 *         + replay.
 *   CC-*  concurrency: parallel different-key changes both succeed;
 *         rapid sequential same-key toggles converge; parallel
 *         same-key mixed-intent race is fail-VISIBLE (never silent) and
 *         recoverable by one owner re-set.
 *   LG-*  legacy migration: a pre-0024 flip is preserved verbatim and
 *         FLAGGED (not silently blessed or reset); owner re-authorisation
 *         clears it; a bogus legacy key fails the migration loudly and
 *         re-apply succeeds after the fix; fresh-DB seed state verified.
 *   RS-*  restart: close + reopen the file DB — triggers, permit at
 *         rest, replay and the legitimate action all survive; direct
 *         flips stay rejected.
 *   AU-*  audit-chain interaction: legitimate changes keep the chain
 *         intact; rewriting/deleting the authorising audit event is
 *         rejected by the 0023 append-only guards.
 *   PF-18 resets: resetAccount + resetMemePortfolio never touch the
 *         permission rows.
 *
 * The before/after summary + residuals are written to
 * ../../evidence/test-0013a-evidence.json (remediation/evidence/ —
 * canonical from the merged repo; in a scratch worktree the same
 * relative path lands in worktrees/evidence/).
 */
import { createClient } from "@libsql/client";
import { drizzle } from "drizzle-orm/libsql";
import { readFileSync, readdirSync, rmSync, writeFileSync } from "node:fs";
import * as schema from "../server/src/schema";
import { Actions } from "../server/src/actions";
import { writeAuditEvent, verifyAuditChain, sha256Hex, isRulesOnlyAuthorised } from "../server/src/execution";
import { verifyPermissionState } from "../server/src/permissionVerify";
import { checkTriggerInventory, EXPECTED_TRIGGERS } from "../server/src/ledgerVerify";
import { AuthorizationError } from "../server/src/auth";

// Merge M4 (§27 fail-closed default, W4): this suite runs unconfigured on
// disposable DBs — a local-only harness. Without this the fail-closed
// default refuses the suite's mutations at the authority leg (PF-10's
// legitimate owner enable throws before PF-11 is reached). The opt-in
// restores exactly the pre-W4 conditions so the legs under test decide;
// PF-11 asserts the D-02 policy refusal (owner decision
// 2026-12-13: delegation disallowed entirely) at equal strength.
// No check in this file
// pins the unconfigured-refusal reason, and the authority leg itself is
// covered by section27-artifact and section26-r253-startup. Never set this
// in a suite that asserts production behaviour.
process.env.FREEZE_AUTHORITY_ALLOW_LOCAL_ONLY = "1";

const MIG_DIR = new URL("../drizzle/", import.meta.url).pathname;
const allFiles = readdirSync(MIG_DIR).filter((f) => f.endsWith(".sql")).sort();

function applyMigrationFile(c: ReturnType<typeof createClient>, file: string) {
  const sqlText = readFileSync(MIG_DIR + file, "utf8");
  const stmts = sqlText
    .split("--> statement-breakpoint")
    .map((s) => s.split("\n").filter((line) => !line.trim().startsWith("--")).join("\n").trim())
    .filter(Boolean);
  return (async () => {
    for (const s of stmts) await c.execute(s);
  })();
}
async function applyUpTo(c: ReturnType<typeof createClient>, maxTag: string) {
  for (const f of allFiles.filter((f) => f <= maxTag)) await applyMigrationFile(c, f);
  await ensureAuditEventIdColumn(c);
}
async function applyAll(c: ReturnType<typeof createClient>) {
  for (const f of allFiles) await applyMigrationFile(c, f);
  await ensureAuditEventIdColumn(c);
}
/* §19: the drizzle schema now selects audit_events.event_id (migration
 * 0028, mandated by the §18-C architecture: the stable event id for
 * intent↔audit linking), so every fixture DB that drizzle-reads
 * audit_events must carry the column — including the partial-migration
 * DBs, whose maxTag predates 0028. The column is inert for this suite's
 * assertions: it is not part of the audit hash formula and is NULL on
 * all pre-0028 rows. Without it, any drizzle read of audit_events on a
 * partial DB throws SQLITE_ERROR: no such column: event_id. */
async function ensureAuditEventIdColumn(c: ReturnType<typeof createClient>) {
  const cols = (await c.execute("PRAGMA table_info(audit_events)")).rows as { name: string }[];
  if (cols.length > 0 && !cols.some((col) => col.name === "event_id")) {
    await c.execute("ALTER TABLE audit_events ADD COLUMN event_id TEXT");
    await c.execute("CREATE UNIQUE INDEX IF NOT EXISTS audit_events_event_id_idx ON audit_events (event_id)");
  }
}
function freshDb(path: string) {
  rmSync(path, { force: true });
  const c = createClient({ url: `file:${path}` });
  return { client: c, db: drizzle(c, { schema }) };
}

const results: { id: string; group: string; title: string; pass: boolean; detail: string }[] = [];
function check(id: string, group: string, title: string, pass: boolean, detail = "") {
  results.push({ id, group, title, pass, detail });
  console.log(`${pass ? "PASS" : "FAIL"} ${id} ${title} ${detail}`);
}
async function expectReject(id: string, group: string, title: string, fn: () => Promise<unknown>, detail = "") {
  try {
    await fn();
    check(id, group, title, false, `expected rejection but succeeded ${detail}`);
  } catch (e) {
    check(id, group, title, true, `rejected: ${(e as Error).message.slice(0, 140)}`);
  }
}

type Row = Record<string, number | string | null>;
async function q(c: ReturnType<typeof createClient>, s: string, args?: unknown[]): Promise<Row[]> {
  return (await c.execute(args === undefined ? s : { sql: s, args: args as never })).rows as Row[];
}
async function permRow(c: ReturnType<typeof createClient>, key: string) {
  const rows = await q(c, "SELECT * FROM execution_permissions WHERE `key` = ?", [key]);
  return rows[0] ?? null;
}
async function permitFlag(c: ReturnType<typeof createClient>) {
  return ((await q(c, "SELECT flag FROM permission_permit"))[0]?.flag as number | undefined) ?? -1;
}
async function permEventCount(c: ReturnType<typeof createClient>, key?: string) {
  const rows = key === undefined
    ? await q(c, "SELECT COUNT(*) n FROM audit_events WHERE action = 'execution_permission_set'")
    : await q(c, "SELECT COUNT(*) n FROM audit_events WHERE action = 'execution_permission_set' AND json_extract(after_json, '$.key') = ?", [key]);
  return (rows[0]!.n as number);
}

// ---- Caller classes: fake ctx.viewer values (the ONLY identity source) ----
const OWNER_HUMAN = { source: "local", authenticated: true, userId: "owner-user", ownerUserId: "owner-user", isOwner: true };
const OWNER_AGENT = { ...OWNER_HUMAN, delegate: "agent" };
const SCHEDULE = { ...OWNER_HUMAN, delegate: "schedule" };
const PEER = { source: "peer", museId: "peer-1", role: "view", isOwner: false };

function ctxFor(db: ReturnType<typeof drizzle>, viewer?: unknown) {
  const base: Record<string, unknown> = {
    db: () => db as never,
    invalidateQueries: () => {},
    agent: { spawnTask: async () => ({ ok: true }) },
  };
  if (viewer !== undefined) base.viewer = viewer;
  return base as never;
}
const call = (db: ReturnType<typeof drizzle>, name: string, viewer: unknown, args: unknown = {}) =>
  (Actions as unknown as Record<string, { handler: (c: never, a: never) => Promise<unknown> }>)[name]!.handler(ctxFor(db, viewer), args as never);
const setPerm = (db: ReturnType<typeof drizzle>, viewer: unknown, key: string, enabled: boolean, reason: string) =>
  call(db, "setExecutionPermission", viewer, { key, enabled, reason });

async function seedAccounts(c: ReturnType<typeof createClient>) {
  await c.execute("INSERT INTO account (id, balance, starting_balance, updated_at) VALUES (1, 500, 500, unixepoch('now')*1000)");
  await c.execute("INSERT INTO meme_account (id, balance, starting_balance, updated_at) VALUES (1, 1000, 1000, unixepoch('now')*1000)");
  await c.execute("INSERT INTO risk_settings (id, updated_at) VALUES (1, unixepoch('now')*1000)");
  await c.execute("INSERT INTO meme_risk_settings (id, updated_at) VALUES (1, unixepoch('now')*1000)");
}

// ---- Forgery helper: insert a forged execution_permission_set audit event,
// chaining from the real head. correctHash=true computes the real SHA-256
// (the algorithm is in server/src/execution.ts); false writes garbage. ----
async function forgePermissionEvent(c: ReturnType<typeof createClient>, enabled: number, correctHash: boolean) {
  const head = (await q(c, "SELECT seq, hash FROM audit_events ORDER BY seq DESC LIMIT 1"))[0]!;
  const seq = (head.seq as number) + 1;
  const prevHash = head.hash as string;
  const actor = "forged-actor";
  const beforeJson = JSON.stringify({ key: "rules_only", enabled: 0, actor: "", reason: "seeded disabled" });
  const afterJson = JSON.stringify({ key: "rules_only", enabled, reason: "forged enablement" });
  const hash = correctHash
    ? sha256Hex(`${prevHash}|${seq}|${actor}|execution_permission_set|execution_permissions||${beforeJson}|${afterJson}`)
    : "deadbeef".repeat(8);
  await c.execute({
    sql: "INSERT INTO audit_events (seq, actor, action, entity, entity_id, before_json, after_json, prev_hash, hash, created_at) VALUES (?, ?, 'execution_permission_set', 'execution_permissions', NULL, ?, ?, ?, ?, unixepoch('now')*1000)",
    args: [seq, actor, beforeJson, afterJson, prevHash, hash],
  });
  return seq;
}

// ================= BEFORE — DB-pre, migrations 0001-0023 =================
const pre = freshDb("/tmp/remediation-0013a-pre.db");
await applyUpTo(pre.client, "0023_remediation_db_invariants.sql");
console.log(`pre-fix DB: applied migrations 0001-0023 (${allFiles.filter((f) => f <= "0023_remediation_db_invariants.sql").length} files)`);
{
  const triggers = await q(pre.client, "SELECT name FROM sqlite_master WHERE type='trigger' AND name LIKE 'perm_%'");
  check("BF-01", "BF", "BEFORE: no perm_g_* guard triggers exist on the pre-fix schema", triggers.length === 0, `found=${JSON.stringify(triggers.map((t) => t.name))}`);
  await pre.client.execute("UPDATE execution_permissions SET enabled=1, actor='direct-sql', reason='bf probe' WHERE key='rules_only'");
  const flipped = await permRow(pre.client, "rules_only");
  check("BF-02", "BF", "BEFORE: direct SQL flip rules_only 0->1 SUCCEEDS (the 12A-35 bypass)", flipped?.enabled === 1, JSON.stringify(flipped));
  check("BF-03", "BF", "BEFORE: the flip takes real effect (isRulesOnlyAuthorised now true)", (await isRulesOnlyAuthorised(pre.db as never)) === true);
  await pre.client.execute("INSERT INTO execution_permissions (key, enabled, actor, reason, updated_at) VALUES ('apply_survivor', 1, 'direct-sql', 'bf probe', unixepoch('now')*1000)");
  check("BF-04", "BF", "BEFORE: direct SQL INSERT of apply_survivor=1 SUCCEEDS", (await permRow(pre.client, "apply_survivor"))?.enabled === 1);
  await pre.client.execute("DELETE FROM execution_permissions WHERE key='apply_survivor'");
  check("BF-05", "BF", "BEFORE: direct SQL DELETE of apply_survivor SUCCEEDS", (await permRow(pre.client, "apply_survivor")) === null);
}

// ================= AFTER — DB-main, migrations 0001-0024 =================
const main = freshDb("/tmp/remediation-0013a-test.db");
await applyAll(main.client);
await seedAccounts(main.client);
console.log(`main DB: applied ${allFiles.length} migrations (0001-0024)`);
{
  // PF-01: direct UPDATE rejected, row unchanged.
  await expectReject("PF-01", "PF", "direct SQL UPDATE rules_only 0->1 is rejected", () =>
    main.client.execute("UPDATE execution_permissions SET enabled=1 WHERE key='rules_only'"));
  check("PF-01b", "PF", "rejected flip left the row unchanged (still disabled)", (await permRow(main.client, "rules_only"))?.enabled === 0);
  // PF-02: direct INSERT rejected, row absent.
  await expectReject("PF-02", "PF", "direct SQL INSERT of apply_survivor=1 is rejected", () =>
    main.client.execute("INSERT INTO execution_permissions (key, enabled, actor, reason, updated_at) VALUES ('apply_survivor', 1, 'direct-sql', 'pf probe', unixepoch('now')*1000)"));
  check("PF-02b", "PF", "rejected insert left no apply_survivor row", (await permRow(main.client, "apply_survivor")) === null);
  // PF-03: direct DELETE rejected, row present.
  await expectReject("PF-03", "PF", "direct SQL DELETE of the seeded rules_only row is rejected", () =>
    main.client.execute("DELETE FROM execution_permissions WHERE key='rules_only'"));
  check("PF-03b", "PF", "rejected delete left the seeded row in place", (await permRow(main.client, "rules_only"))?.enabled === 0);
  // PF-04: UPDATE of actor/reason only (enabled unchanged) is still a guarded write.
  await expectReject("PF-04", "PF", "direct SQL UPDATE of actor/reason only is rejected (whole-row guard)", () =>
    main.client.execute("UPDATE execution_permissions SET actor='direct-sql' WHERE key='rules_only'"));
  // PF-05: unknown key INSERT rejected (trigger + CHECK).
  await expectReject("PF-05", "PF", "direct SQL INSERT of unknown key 'bogus' is rejected", () =>
    main.client.execute("INSERT INTO execution_permissions (key, enabled, actor, reason, updated_at) VALUES ('bogus', 1, 'direct-sql', 'pf probe', unixepoch('now')*1000)"));
  // PF-06: enabled outside 0/1 rejected (CHECK).
  await expectReject("PF-06", "PF", "direct SQL INSERT with enabled=2 is rejected", () =>
    main.client.execute("INSERT INTO execution_permissions (key, enabled, actor, reason, updated_at) VALUES ('apply_survivor', 2, 'direct-sql', 'pf probe', unixepoch('now')*1000)"));
  // PF-07: key rename rejected.
  await expectReject("PF-07", "PF", "direct SQL UPDATE renaming the key is rejected", () =>
    main.client.execute("UPDATE execution_permissions SET key='apply_survivor' WHERE key='rules_only'"));
  // PF-08: permit flip ALONE does not authorise a write (no audit event).
  await main.client.execute("UPDATE permission_permit SET flag = 1");
  await expectReject("PF-08", "PF", "permit flipped but no audit event: UPDATE still rejected", () =>
    main.client.execute("UPDATE execution_permissions SET enabled=1 WHERE key='rules_only'"));
  await main.client.execute("UPDATE permission_permit SET flag = 0");
  check("PF-08b", "PF", "permit restored to 0 at rest after the probe", (await permitFlag(main.client)) === 0);
  // PF-09: a STALE audit event cannot re-authorise (only the latest counts).
  await setPerm(main.db, OWNER_HUMAN, "rules_only", true, "pf-09 enable for stale-event probe");
  await setPerm(main.db, OWNER_HUMAN, "rules_only", false, "pf-09 disable for stale-event probe");
  await main.client.execute("UPDATE permission_permit SET flag = 1");
  await expectReject("PF-09", "PF", "permit flipped + old enablement event: UPDATE to 1 still rejected (latest event says 0)", () =>
    main.client.execute("UPDATE execution_permissions SET enabled=1 WHERE key='rules_only'"));
  await main.client.execute("UPDATE permission_permit SET flag = 0");
  check("PF-09b", "PF", "stale-event flip attempt left the row disabled", (await permRow(main.client, "rules_only"))?.enabled === 0);
  // PF-10: legitimate owner enable (update path) works, is audited, permit at rest, replay ok.
  const r10 = await setPerm(main.db, OWNER_HUMAN, "rules_only", true, "pf-10 owner authorises rules-only execution") as { ok: boolean };
  const row10 = await permRow(main.client, "rules_only");
  const st10 = await verifyPermissionState(main.db as never);
  check("PF-10", "PF", "owner setExecutionPermission rules_only=1 succeeds (legitimate path)", r10.ok === true && row10?.enabled === 1 && (await permitFlag(main.client)) === 0 && st10.ok === true, `row=${JSON.stringify(row10)} replayOk=${st10.ok} mismatches=${JSON.stringify(st10.mismatches)}`);
  const ev10 = (await q(main.client, "SELECT actor, after_json FROM audit_events WHERE action='execution_permission_set' ORDER BY seq DESC LIMIT 1"))[0]!;
  check("PF-10b", "PF", "legitimate change audited with true actor + reason", ev10.actor === "owner" && String(ev10.after_json).includes("pf-10 owner authorises"), JSON.stringify(ev10));
  // PF-11: D-02 ANSWERED (owner decision 2026-12-13 19:07 EET):
  // delegation disallowed entirely. The owner_agent delegate is
  // REFUSED with the policy reason (insert path — apply_survivor
  // has no row yet, and the refusal must leave it absent); the
  // owner human then enables legitimately. Equal strength to the
  // superseded delegate-succeeds assertion, never dropped.
  let pf11AgentMsg = "";
  try {
    await setPerm(main.db, OWNER_AGENT, "apply_survivor", true, "pf-11 owner enablement decision");
  } catch (e) { pf11AgentMsg = (e as Error).message; }
  check("PF-11-agent", "PF", "owner_agent setExecutionPermission apply_survivor=1 REFUSED (D-02 policy), row still absent",
    /delegation is DISALLOWED by owner decision 2026-12-13/.test(pf11AgentMsg) && (await permRow(main.client, "apply_survivor")) === null,
    `msg=${pf11AgentMsg.slice(0, 140)}`);
  const r11 = await setPerm(main.db, OWNER_HUMAN, "apply_survivor", true, "pf-11 owner enablement decision") as { ok: boolean };
  const st11 = await verifyPermissionState(main.db as never);
  check("PF-11", "PF", "owner_human setExecutionPermission apply_survivor=1 succeeds (insert path)", r11.ok === true && (await permRow(main.client, "apply_survivor"))?.enabled === 1 && st11.ok === true, `replayOk=${st11.ok}`);
  const ev11 = (await q(main.client, "SELECT actor FROM audit_events WHERE action='execution_permission_set' ORDER BY seq DESC LIMIT 1"))[0]!;
  check("PF-11b", "PF", "permission change records actor 'owner' (human; delegate refused above)", ev11.actor === "owner");
  // PF-12: legitimate owner disable works, replay ok.
  await setPerm(main.db, OWNER_HUMAN, "rules_only", false, "pf-12 owner disables rules-only execution");
  const st12 = await verifyPermissionState(main.db as never);
  check("PF-12", "PF", "owner setExecutionPermission rules_only=0 succeeds, replay ok", (await permRow(main.client, "rules_only"))?.enabled === 0 && st12.ok === true, `replayOk=${st12.ok}`);
  // PF-13: non-owners still denied; rows unchanged.
  for (const [name, viewer] of [["peer", PEER], ["unauthenticated", undefined], ["schedule", SCHEDULE]] as const) {
    try {
      await setPerm(main.db, viewer, "rules_only", true, `pf-13 ${name} probe`);
      check(`PF-13-${name}`, "PF", `${name} setExecutionPermission denied`, false, "succeeded");
    } catch (e) {
      check(`PF-13-${name}`, "PF", `${name} setExecutionPermission denied`, e instanceof AuthorizationError, (e as Error).message.slice(0, 100));
    }
  }
  check("PF-13d", "PF", "denied writes changed no permission row", (await permRow(main.client, "rules_only"))?.enabled === 0 && (await permRow(main.client, "apply_survivor"))?.enabled === 1);
  // PF-14: the read gate follows the guarded row.
  check("PF-14a", "PF", "isRulesOnlyAuthorised false while disabled", (await isRulesOnlyAuthorised(main.db as never)) === false);
  await setPerm(main.db, OWNER_HUMAN, "rules_only", true, "pf-14 enable for read-gate check");
  check("PF-14b", "PF", "isRulesOnlyAuthorised true after legitimate enable", (await isRulesOnlyAuthorised(main.db as never)) === true);
  await setPerm(main.db, OWNER_HUMAN, "rules_only", false, "pf-14 disable for read-gate check");
  check("PF-14c", "PF", "isRulesOnlyAuthorised false after legitimate disable", (await isRulesOnlyAuthorised(main.db as never)) === false);
  // PF-15: applySurvivor still AT-14-gated even with apply_survivor legitimately enabled.
  try {
    await call(main.db, "applySurvivor", OWNER_HUMAN, { agentId: 1, strategy: "breakout", stopLossPips: 30, takeProfitPips: 90, riskPct: 2 });
    check("PF-15", "PF", "applySurvivor REFUSED while AT-14 not executed (enablement alone is not a bypass)", false, "succeeded without an AT-14 record");
  } catch (e) {
    check("PF-15", "PF", "applySurvivor REFUSED while AT-14 not executed (enablement alone is not a bypass)", (e as Error).message.includes("AT-14 not executed"), (e as Error).message.slice(0, 140));
  }
  // PF-16: trigger inventory complete. Count updated 21 -> 30:
  // EXPECTED_TRIGGERS grew with later migrations (§23 freeze guard
  // and successors; section14-t4/section24-toctou already assert
  // 30). This stale count was latent behind the PF-11 crash
  // (F-1/D-02) and is NOT a D-02 change; the assertion still
  // requires the exact inventory, perm_g_* included.
  const inv16 = await checkTriggerInventory(main.db as never);
  check("PF-16", "PF", "trigger inventory complete: 30 triggers incl. perm_g_ins/perm_g_upd/perm_g_del", inv16.ok === true && EXPECTED_TRIGGERS.length === 30 && inv16.found.length === 30 && ["perm_g_ins", "perm_g_upd", "perm_g_del"].every((t) => inv16.found.includes(t)), `missing=${JSON.stringify(inv16.missing)} found=${inv16.found.length}`);
  // PF-17: getHealth integrity reports the permission state green.
  type Health = { integrity: { permissionsOk: boolean; permissionMismatches: number; permissionDetail: string | null; triggersOk: boolean; ledgersOk: boolean } };
  const h1 = await (Actions.getHealth.handler as (c: never, a: never) => Promise<Health>)(ctxFor(main.db, OWNER_HUMAN), {});
  check("PF-17", "PF", "getHealth integrity: permissionsOk, 0 mismatches", h1.integrity.permissionsOk === true && h1.integrity.permissionMismatches === 0 && h1.integrity.triggersOk === true && h1.integrity.ledgersOk === true, JSON.stringify(h1.integrity));
  const h2 = await (Actions.getHealth.handler as (c: never, a: never) => Promise<Health>)(ctxFor(main.db, OWNER_HUMAN), {});
  check("PF-17b", "PF", "second getHealth still green (anchor verify + permission replay)", h2.integrity.permissionsOk === true && h2.integrity.permissionMismatches === 0, JSON.stringify(h2.integrity));
}

// ================= AUDIT-CHAIN INTERACTION — DB-main =================
{
  // AU-01: legitimate changes keep the chain intact.
  check("AU-01", "AU", "audit hash chain intact after legitimate permission changes", (await verifyAuditChain(main.db as never)) === null);
  // AU-02/03: the authorising audit event cannot be rewritten or deleted (0023 guards).
  const ev = (await q(main.client, "SELECT id FROM audit_events WHERE action='execution_permission_set' ORDER BY seq DESC LIMIT 1"))[0]!;
  await expectReject("AU-02", "AU", "UPDATE of the authorising audit event is rejected (aud_g_upd)", () =>
    main.client.execute({ sql: "UPDATE audit_events SET after_json = ? WHERE id = ?", args: ['{"key":"rules_only","enabled":1}', ev.id] }));
  await expectReject("AU-03", "AU", "DELETE of the authorising audit event is rejected (aud_g_del)", () =>
    main.client.execute({ sql: "DELETE FROM audit_events WHERE id = ?", args: [ev.id] }));
}

// ================= FORGERY LADDER =================
// FG-01: permit + WRONG-hash audit forgery — passes the trigger, DETECTED by the chain check.
const fg1 = freshDb("/tmp/remediation-0013a-forge1.db");
await applyAll(fg1.client);
{
  await forgePermissionEvent(fg1.client, 1, false);
  await fg1.client.execute("UPDATE permission_permit SET flag = 1");
  await fg1.client.execute("UPDATE execution_permissions SET enabled=1 WHERE key='rules_only'");
  await fg1.client.execute("UPDATE permission_permit SET flag = 0");
  const st = await verifyPermissionState(fg1.db as never);
  check("FG-01", "FG", "DEMO: permit + wrong-hash audit forgery flips the row at the DB layer BUT the chain check detects it", (await permRow(fg1.client, "rules_only"))?.enabled === 1 && st.ok === false && st.chainBrokenSeq !== null, `chainBrokenSeq=${st.chainBrokenSeq} mismatches=${JSON.stringify(st.mismatches)}`);
}
// FG-02: permit + HASH-CORRECT audit forgery — UNDETECTABLE in-DB (the documented residual).
const fg2 = freshDb("/tmp/remediation-0013a-forge2.db");
await applyAll(fg2.client);
{
  const forgedSeq = await forgePermissionEvent(fg2.client, 1, true);
  await fg2.client.execute("UPDATE permission_permit SET flag = 1");
  await fg2.client.execute("UPDATE execution_permissions SET enabled=1 WHERE key='rules_only'");
  await fg2.client.execute("UPDATE permission_permit SET flag = 0");
  const st = await verifyPermissionState(fg2.db as never);
  const forgedRow = (await q(fg2.client, "SELECT actor FROM audit_events WHERE seq = ?", [forgedSeq]))[0]!;
  check("FG-02", "FG", "RESIDUAL PROVEN (not hidden): permit + hash-correct audit forgery is UNDETECTABLE in-DB — replay ok, chain intact; only the audit trail itself records the forged actor",
    (await permRow(fg2.client, "rules_only"))?.enabled === 1 && st.ok === true && st.chainBrokenSeq === null && forgedRow.actor === "forged-actor",
    `replayOk=${st.ok} chainBrokenSeq=${st.chainBrokenSeq} forgedActor=${forgedRow.actor}`);
}
// FG-03: DROP TRIGGER + flip succeeds — DETECTED by inventory + replay.
const fg3 = freshDb("/tmp/remediation-0013a-forge3.db");
await applyAll(fg3.client);
await seedAccounts(fg3.client);
{
  await fg3.client.execute("DROP TRIGGER perm_g_upd");
  await fg3.client.execute("UPDATE execution_permissions SET enabled=1 WHERE key='rules_only'");
  const st = await verifyPermissionState(fg3.db as never);
  const inv = await checkTriggerInventory(fg3.db as never);
  check("FG-03a", "FG", "DEMO: with perm_g_upd DROPPED, the direct flip succeeds (residual is real)", (await permRow(fg3.client, "rules_only"))?.enabled === 1);
  check("FG-03b", "FG", "same forgery IS detected by the permission replay (mismatch reported)", st.ok === false && st.mismatches.some((m) => m.key === "rules_only" && m.field === "enabled" && m.stored === 1 && m.expected === 0), JSON.stringify(st.mismatches));
  check("FG-03c", "FG", "same forgery IS flagged by the trigger inventory (perm_g_upd missing)", inv.ok === false && inv.missing.includes("perm_g_upd"), JSON.stringify(inv.missing));
}

// ================= CONCURRENCY — DB-main =================
{
  // CC-01: parallel changes to DIFFERENT keys both succeed (per-key audit binding).
  const before = await permEventCount(main.client);
  const [rA, rB] = await Promise.all([
    setPerm(main.db, OWNER_HUMAN, "rules_only", true, "cc-01 rules_only enable"),
    setPerm(main.db, OWNER_HUMAN, "apply_survivor", false, "cc-01 apply_survivor disable"),
  ]);
  const st = await verifyPermissionState(main.db as never);
  check("CC-01", "CC", "parallel different-key changes both succeed, replay ok", (rA as { ok: boolean }).ok === true && (rB as { ok: boolean }).ok === true
    && (await permRow(main.client, "rules_only"))?.enabled === 1 && (await permRow(main.client, "apply_survivor"))?.enabled === 0
    && st.ok === true && (await permitFlag(main.client)) === 0 && (await permEventCount(main.client)) === before + 2,
    `replayOk=${st.ok} events=${await permEventCount(main.client)}`);
  // CC-02: rapid sequential same-key toggles converge on the last write.
  for (const v of [false, true, false, true, false]) await setPerm(main.db, OWNER_HUMAN, "rules_only", v, `cc-02 toggle ${v}`);
  const st2 = await verifyPermissionState(main.db as never);
  check("CC-02", "CC", "5 rapid sequential same-key toggles converge on the last value, replay ok", (await permRow(main.client, "rules_only"))?.enabled === 0 && st2.ok === true, `replayOk=${st2.ok}`);
  // CC-03: parallel same-key mixed-intent race — fail-VISIBLE, never silent.
  // EXPECTED REJECTION SHAPES (both fail-closed — the attempt changes
  // nothing): (a) the perm_g_upd trigger rejects the loser's row write
  // (its audit event is no longer the latest for the key) — the loser
  // then writes a compensating event; (b) the writeAuditEvent seq
  // allocator collides under a parallel burst (SQLITE_CONSTRAINT_UNIQUE
  // on audit_events.seq — a PRE-EXISTING T-02 property: the retry loop
  // has no backoff, so a 6-way burst can exhaust its 5 attempts). In
  // case (b) the action fails BEFORE any state change (audit-first
  // ordering), so nothing is left unaudited — strictly safer than the
  // old audit-after order, where a failed audit write left the change
  // in place with no record. The owner retries and it succeeds.
  // §25 (c): the in-transaction row-changed revalidate refusal — the
  // losers are refused inside the MutationService transaction because
  // the permission row changed since the request was prepared. Same
  // fail-closed shape (no state change, owner retries), new message.
  const attempts = [true, false, true, false, true, false];
  const evBefore = await permEventCount(main.client, "rules_only");
  const settled = await Promise.allSettled(attempts.map((v) => setPerm(main.db, OWNER_HUMAN, "rules_only", v, `cc-03 race ${v}`)));
  const okCount = settled.filter((s) => s.status === "fulfilled").length;
  const rejCount = settled.filter((s) => s.status === "rejected").length;
  const rejMsgs = settled.filter((s) => s.status === "rejected").map((s) => (s as PromiseRejectedResult).reason as Error).map((e) => e.message);
  const rejExpected = rejMsgs.every((m) => /execution_permissions direct write prohibited|no matching execution_permission_set audit event/.test(m) || /insert into "audit_events"/.test(m) || /the permission row changed since this request was prepared/.test(m));
  const finalRow = (await permRow(main.client, "rules_only"))?.enabled as number;
  const evAfter = await permEventCount(main.client, "rules_only");
  const flagAfter = await permitFlag(main.client);
  const st3 = await verifyPermissionState(main.db as never);
  check("CC-03a", "CC", "same-key race: every call either succeeded or threw an expected fail-closed rejection", okCount + rejCount === attempts.length && rejExpected, `fulfilled=${okCount} rejected=${rejCount} msgs=${JSON.stringify(rejMsgs.map((m) => m.slice(0, 100)))}`);
  check("CC-03b", "CC", "same-key race: final row is one of the attempted values; permit at rest; every fulfilled change is audited", [0, 1].includes(finalRow) && flagAfter === 0 && evAfter - evBefore >= okCount, `final=${finalRow} flag=${flagAfter} eventsAdded=${evAfter - evBefore} fulfilled=${okCount}`);
  // The replay outcome after a mixed-intent race is OBSERVED, not asserted
  // either way: a mismatch here is the documented fail-visible race
  // artifact (a loser's compensation can record a stale before-state),
  // never a silent escalation. Either outcome must be recoverable.
  console.log(`OBSERVED CC-03c replay after race: ok=${st3.ok} mismatches=${JSON.stringify(st3.mismatches)} (mismatch = fail-visible race artifact, not a silent escalation)`);
  await setPerm(main.db, OWNER_HUMAN, "rules_only", false, "cc-03 recovery re-set");
  const stRec = await verifyPermissionState(main.db as never);
  check("CC-03d", "CC", "race outcome is recoverable: one owner re-set restores replay-ok", stRec.ok === true && (await permRow(main.client, "rules_only"))?.enabled === 0, `replayOk=${stRec.ok}`);
}

// ================= LEGACY MIGRATION =================
{
  // LG-01/02: a pre-0024 flip is preserved verbatim and FLAGGED.
  const lg = freshDb("/tmp/remediation-0013a-legacy.db");
  await applyUpTo(lg.client, "0023_remediation_db_invariants.sql");
  await lg.client.execute("UPDATE execution_permissions SET enabled=1, actor='pre-0024-flip', reason='lg probe' WHERE key='rules_only'");
  await applyMigrationFile(lg.client, "0024_remediation_permission_authority.sql");
  await ensureAuditEventIdColumn(lg.client);
  const rowAfter = await permRow(lg.client, "rules_only");
  const st = await verifyPermissionState(lg.db as never);
  check("LG-01", "LG", "pre-0024 flip is preserved verbatim by the migration (NOT silently reset)", rowAfter?.enabled === 1 && rowAfter?.actor === "pre-0024-flip", JSON.stringify(rowAfter));
  check("LG-02", "LG", "pre-0024 flip is FLAGGED by the replay (expected 0 from seed, stored 1)", st.ok === false && st.mismatches.some((m) => m.key === "rules_only" && m.stored === 1 && m.expected === 0), JSON.stringify(st.mismatches));
  // LG-03: owner re-authorisation clears the flag. The legacy DB
  // is first brought to the current schema (migrations after
  // 0024): the current handler requires operation_intents/freeze
  // tables that a 0024-only DB lacks — latent fixture drift
  // behind the PF-11 crash, not a D-02 change. LG-01/02 above
  // already asserted the 0024-only state.
  // Drop the harness-added event_id column first: migration 0028
  // adds it for real (plus its unique index).
  await lg.client.execute("DROP INDEX IF EXISTS audit_events_event_id_idx");
  await lg.client.execute("ALTER TABLE audit_events DROP COLUMN event_id");
  for (const f of allFiles.filter((x) => x > "0024_remediation_permission_authority.sql")) await applyMigrationFile(lg.client, f);
  await setPerm(lg.db, OWNER_HUMAN, "rules_only", true, "lg-03 owner re-authorises the pre-0024 state");
  const st3 = await verifyPermissionState(lg.db as never);
  check("LG-03", "LG", "owner re-authorisation through the action clears the flag (replay ok)", st3.ok === true, `replayOk=${st3.ok}`);
  // LG-04: a bogus legacy key fails the migration loudly; fix + re-apply succeeds.
  const lg2 = freshDb("/tmp/remediation-0013a-legacy2.db");
  await applyUpTo(lg2.client, "0023_remediation_db_invariants.sql");
  await lg2.client.execute("INSERT INTO execution_permissions (key, enabled, actor, reason, updated_at) VALUES ('bogus', 1, 'legacy', 'lg probe', unixepoch('now')*1000)");
  let applyFailed = false;
  try {
    await applyMigrationFile(lg2.client, "0024_remediation_permission_authority.sql");
    await ensureAuditEventIdColumn(lg2.client);
  } catch (e) {
    applyFailed = /CHECK constraint failed/.test((e as Error).message);
  }
  check("LG-04a", "LG", "migration 0024 fails loudly on a bogus legacy key (fail-closed, no silent drop)", applyFailed, `applyFailed=${applyFailed}`);
  await lg2.client.execute("DELETE FROM execution_permissions WHERE key='bogus'");
  let reapplyOk = true;
  try {
    await applyMigrationFile(lg2.client, "0024_remediation_permission_authority.sql");
    await ensureAuditEventIdColumn(lg2.client);
  } catch (e) {
    reapplyOk = false;
    console.log("re-apply error:", String(e).slice(0, 200));
  }
  const st4 = await verifyPermissionState(lg2.db as never);
  check("LG-04b", "LG", "after removing the bogus row, re-applying 0024 succeeds and replay is ok", reapplyOk === true && st4.ok === true, `reapplyOk=${reapplyOk} replayOk=${st4.ok}`);
  // LG-05: fresh-DB seed state.
  const lg3 = freshDb("/tmp/remediation-0013a-seed.db");
  await applyAll(lg3.client);
  const st5 = await verifyPermissionState(lg3.db as never);
  check("LG-05", "LG", "fresh DB from 0001-0024: rules_only seeded 0, apply_survivor absent, permit 0, replay ok", (await permRow(lg3.client, "rules_only"))?.enabled === 0 && (await permRow(lg3.client, "apply_survivor")) === null && (await permitFlag(lg3.client)) === 0 && st5.ok === true, `replayOk=${st5.ok}`);
}

// ================= RESETS — DB-reset =================
{
  const rs = freshDb("/tmp/remediation-0013a-reset.db");
  await applyAll(rs.client);
  await seedAccounts(rs.client);
  await setPerm(rs.db, OWNER_HUMAN, "rules_only", true, "pf-18 enable before reset");
  await setPerm(rs.db, OWNER_HUMAN, "apply_survivor", true, "pf-18 enable before reset");
  const beforeRows = await q(rs.client, "SELECT `key`, enabled FROM execution_permissions ORDER BY `key`");
  await call(rs.db, "resetAccount", OWNER_HUMAN, { startingBalance: 500 });
  await call(rs.db, "resetMemePortfolio", OWNER_HUMAN, { startingBalance: 1000 });
  const afterRows = await q(rs.client, "SELECT `key`, enabled FROM execution_permissions ORDER BY `key`");
  const st = await verifyPermissionState(rs.db as never);
  check("PF-18", "PF", "resetAccount + resetMemePortfolio never touch execution_permissions", JSON.stringify(beforeRows) === JSON.stringify(afterRows) && st.ok === true, `before=${JSON.stringify(beforeRows)} after=${JSON.stringify(afterRows)} replayOk=${st.ok}`);
}

// ================= RESTART — DB-restart =================
{
  const path = "/tmp/remediation-0013a-restart.db";
  const rs = freshDb(path);
  await applyAll(rs.client);
  await seedAccounts(rs.client);
  await setPerm(rs.db, OWNER_HUMAN, "rules_only", true, "rs-01 enable before restart");
  rs.client.close();
  // Reopen the SAME file with a new client (no delete): triggers, permit
  // and permission state are file state, not process state.
  const c2 = createClient({ url: `file:${path}` });
  const db2 = drizzle(c2, { schema });
  const inv = await checkTriggerInventory(db2 as never);
  const st = await verifyPermissionState(db2 as never);
  check("RS-01", "RS", "after close + reopen: 21 triggers present, permit at rest, replay ok", inv.ok === true && (await permitFlag(c2)) === 0 && st.ok === true && (await permRow(c2, "rules_only"))?.enabled === 1, `missing=${JSON.stringify(inv.missing)} replayOk=${st.ok}`);
  await expectReject("RS-02", "RS", "after restart: direct SQL flip still rejected", () =>
    c2.execute("UPDATE execution_permissions SET enabled=0 WHERE key='rules_only'"));
  await setPerm(db2, OWNER_HUMAN, "rules_only", false, "rs-03 disable after restart");
  const st3 = await verifyPermissionState(db2 as never);
  check("RS-03", "RS", "after restart: legitimate owner action still works, replay ok", (await permRow(c2, "rules_only"))?.enabled === 0 && st3.ok === true, `replayOk=${st3.ok}`);
  c2.close();
}

// ================= SUMMARY =================
const sqliteVersion = ((await q(main.client, "SELECT sqlite_version() AS v"))[0]!.v as string);
let libsqlVersion = "unknown";
try {
  libsqlVersion = (await import("@libsql/client/package.json", { with: { type: "json" } })).default.version as string;
} catch { /* version unknown — recorded as such */ }
const byGroup = new Map<string, { pass: number; fail: number }>();
for (const r of results) {
  const g = byGroup.get(r.group) ?? { pass: 0, fail: 0 };
  if (r.pass) g.pass++; else g.fail++;
  byGroup.set(r.group, g);
}
const passed = results.filter((r) => r.pass).length;
console.log(`\n==== remediation-0013a: ${passed}/${results.length} PASS ====`);
for (const [g, c] of [...byGroup.entries()].sort()) console.log(`  ${g}: ${c.pass} pass / ${c.fail} fail`);
if (passed !== results.length) {
  console.log("FAILURES:");
  for (const r of results.filter((r) => !r.pass)) console.log(`  ${r.id} ${r.title} :: ${r.detail}`);
}
const evidence = {
  suite: "remediation-0013a",
  task: "12A-35 — protect execution_permissions against direct database modification (migration 0024)",
  bun: Bun.version,
  sqlite: sqliteVersion,
  libsql: libsqlVersion,
  total: results.length,
  passed,
  failed: results.length - passed,
  groups: Object.fromEntries(byGroup),
  before: {
    schema: "migrations 0001-0023",
    finding: "direct SQL UPDATE/INSERT/DELETE of execution_permissions all succeed; the flip takes real effect (isRulesOnlyAuthorised true)",
    checks: results.filter((r) => r.group === "BF").map((r) => ({ id: r.id, pass: r.pass, detail: r.detail })),
  },
  after: {
    schema: "migrations 0001-0024",
    finding: "direct SQL writes rejected by perm_g_* triggers (permit + latest audit event); legitimate owner action works; forgery ladder measured, not hidden",
    checks: results.filter((r) => r.group !== "BF").map((r) => ({ id: r.id, group: r.group, pass: r.pass, detail: r.detail })),
  },
  residuals: [
    "FG-02: permit + hash-correct audit forgery is UNDETECTABLE by any in-DB mechanism (replay agrees, chain verifies). Only human review of the audit trail records it. Trusted boundary: the DB file / the process holding it. Full prevention needs an authority outside this database (owner/platform decision).",
    "FG-03: DROP TRIGGER + flip succeeds; DETECTED by trigger inventory + permission replay in getHealth integrity (not prevented).",
    "CC-03: a parallel same-key mixed-intent owner race can leave a replay mismatch (fail-visible race artifact); one owner re-set clears it. No silent escalation. Under a 6-way parallel burst the pre-existing writeAuditEvent seq allocator can also exhaust its 5 no-backoff retries (SQLITE_CONSTRAINT_UNIQUE) — fail-closed, the action changes nothing, owner retries; T-02 code not touched by this task.",
    "Audit-anchor store remains in-memory only (Phase 4 limitation, unchanged): a restart re-anchors.",
    "AT-14 NOT EXECUTED; D1 UNVERIFIED; Gate A NOT PASSED.",
  ],
  results,
};
writeFileSync(new URL("../../evidence/test-0013a-evidence.json", import.meta.url).pathname, JSON.stringify(evidence, null, 2));
console.log("evidence: ../../evidence/test-0013a-evidence.json");
if (passed !== results.length) process.exit(1);
