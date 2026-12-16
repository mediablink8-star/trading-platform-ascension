/**
 * Section 25 — BLOCKED-handler closure tests (L-S23-2).
 *
 * The four §24 BLOCKED handlers now enforce inside one MutationService
 * BEGIN IMMEDIATE transaction (freeze decision + preconditions +
 * effect + audit row); the two anchor handlers run their FILE write
 * inside the same transaction (serialised against freeze transitions
 * by the write lock). Every group below is an attack, not a
 * happy-path re-run: races against a second-connection freeze engage
 * with audit-seq ordering (the §24 red-team RT-05 method), duplicate
 * and cross-action operationId replays, unauthorised caller classes,
 * corrupt freeze state, dropped guard triggers, broken chains.
 *
 * Disposable libsql DBs built from every migration in drizzle/ plus
 * file anchor stores under s25-scratch/ in this worktree (never /tmp:
 * a runtime restart wipes /tmp mid-task). Never touches production.
 * Run from the repo copy root:
 *   bun tests/section25-handlers.test.ts
 * Bun in this VM is 1.4.4 only (recorded honestly).
 */
import { createClient } from "@libsql/client";
import { drizzle } from "drizzle-orm/libsql";
import { existsSync, mkdirSync, readFileSync, readdirSync, rmSync, writeFileSync } from "node:fs";
import * as schema from "../server/src/schema";
import { Actions } from "../server/src/actions";
import { FileAuditAnchorStore, provisioningMarkerPath } from "../server/src/auditAnchor";
import { InMemoryAuditAnchorStore } from "../server/src/ledgerVerify";
import { setAuditAnchorGate } from "../server/src/execution";
import { setSecurityConfig, resetSecurityConfig } from "../server/src/securityMode";
import { executeMutation } from "../server/src/mutation-service";
import { callerProof, requireAuthenticated, requireOwner, requireOwnerHuman, requireOwnerOrSchedule } from "../server/src/auth";
import { auditHash } from "../server/src/auditHash";
import { verifyPermissionState } from "../server/src/permissionVerify";
import {
  engageFreeze, releaseFreeze,
  authorizeFreezeTransition, freezeChecksum,
} from "../server/src/freeze";

// Merge M4 (§27 fail-closed default, W4): this suite runs unconfigured on
// disposable DBs — a local-only harness. Without this the fail-closed
// default refuses the suite's mutations at the authority leg (see
// s27-merge-log.md / the full-regression triage). The opt-in restores
// exactly the pre-W4 conditions so the legs under test decide; no check
// in this file pins the unconfigured-refusal reason, and the authority
// leg itself is covered by section27-artifact and section26-r253-startup.
// Never set this in a suite that asserts production behaviour.
process.env.FREEZE_AUTHORITY_ALLOW_LOCAL_ONLY = "1";

const REPO = new URL("..", import.meta.url).pathname;
const MIG_DIR = `${REPO}drizzle/`;
const MIG_FILES = readdirSync(MIG_DIR).filter((f) => f.endsWith(".sql")).sort();
const SCRATCH = `${REPO}s25-scratch/`;
mkdirSync(SCRATCH, { recursive: true });

const results: { id: string; group: string; title: string; pass: boolean; detail: string }[] = [];
function check(id: string, group: string, title: string, pass: boolean, detail = "") {
  results.push({ id, group, title, pass, detail });
  console.log(`${pass ? "PASS" : "FAIL"} ${id} ${title} ${detail}`);
}

type Client = ReturnType<typeof createClient>;
type Db = ReturnType<typeof drizzle>;
type Row = Record<string, number | string | null>;

async function q(c: Client, s: string, args?: unknown[]): Promise<Row[]> {
  return (await c.execute(args === undefined ? s : { sql: s, args: args as never })).rows as Row[];
}
async function applyMigrationFile(c: Client, file: string) {
  const sqlText = readFileSync(MIG_DIR + file, "utf8");
  const stmts = sqlText.split("--> statement-breakpoint").map((s) => s.split("\n").filter((line) => !line.trim().startsWith("--")).join("\n").trim()).filter(Boolean);
  for (const s of stmts) await c.execute(s);
}
let dbCounter = 0;
async function freshDb(tag: string): Promise<{ client: Client; db: Db; path: string }> {
  const path = `${SCRATCH}s25-${tag}-${Date.now()}-${dbCounter++}.db`;
  rmSync(path, { force: true });
  const client = createClient({ url: `file:${path}` });
  const db = drizzle(client, { schema });
  for (const f of MIG_FILES) await applyMigrationFile(client, f);
  await client.execute("INSERT INTO account (id, balance, starting_balance, peak_equity, day_start_equity, updated_at) VALUES (1, 500, 500, 500, 500, unixepoch('now')*1000)");
  await client.execute("INSERT INTO meme_account (id, balance, starting_balance, peak_equity, day_start_equity, updated_at) VALUES (1, 1000, 1000, 1000, 1000, unixepoch('now')*1000)");
  await client.execute("INSERT INTO risk_settings (id, sizing_risk_pct, daily_loss_cap_pct, max_drawdown_pct, max_lot_per_trade, updated_at) VALUES (1, 1.0, 25, 55, 0.3, unixepoch('now')*1000)");
  await client.execute("INSERT INTO meme_risk_settings (id, risk_pct_per_trade, daily_loss_cap_pct, max_drawdown_pct, max_position_usd, updated_at) VALUES (1, 0.625, 3.75, 8.8, 150, unixepoch('now')*1000)");
  await client.execute("INSERT INTO agents (name, status, created_at) VALUES ('Jarvis', 'running', unixepoch('now')*1000)");
  await client.execute("INSERT INTO meme_agents (name, status, created_at) VALUES ('Moonshot', 'running', unixepoch('now')*1000)");
  return { client, db, path };
}
async function count(c: Client, table: string, where = "") {
  return Number((await q(c, `SELECT COUNT(*) n FROM ${table} ${where}`))[0]!.n);
}

const OWNER_HUMAN = { source: "local", authenticated: true, userId: "owner-user", ownerUserId: "owner-user", isOwner: true };
const OWNER_AGENT = { ...OWNER_HUMAN, delegate: "agent" };
const SCHEDULE = { ...OWNER_HUMAN, delegate: "schedule" };
const PEER = { source: "peer", authenticated: true, museId: "peer-1", isOwner: false };
// §28 fixture migration: viewer objects admitted through the real
// auth guards (P07C admission) before minting proofs; assertions unchanged.
requireOwnerHuman({ viewer: OWNER_HUMAN as never });
requireOwner({ viewer: OWNER_AGENT as never });
requireOwnerOrSchedule({ viewer: SCHEDULE as never });
requireAuthenticated({ viewer: PEER as never });
function ctxFor(db: Db, viewer?: unknown) {
  const base: Record<string, unknown> = { db: () => db as never, invalidateQueries: () => {}, agent: { spawnTask: async () => ({ ok: true }) } };
  if (viewer !== undefined) base.viewer = viewer;
  return base as never;
}
const call = (db: Db, name: string, viewer: unknown, args: unknown = {}) =>
  (Actions as unknown as Record<string, { handler: (c: never, a: never) => Promise<unknown> }>)[name]!.handler(ctxFor(db, viewer), args as never);
async function throwsWith(fn: () => Promise<unknown>, re: RegExp): Promise<{ threw: boolean; msg: string }> {
  try { await fn(); return { threw: false, msg: "" }; }
  catch (e) { return { threw: true, msg: e instanceof Error ? e.message : String(e) }; }
}
async function engage(client: Client, scope: "global" | "forex" | "meme", op: string) {
  return engageFreeze(client as never, { scope, caller: authorizeFreezeTransition({ viewer: OWNER_HUMAN }, "engage", scope), reason: `s25 test: ${op}`, operationId: op });
}
async function release(client: Client, scope: "global" | "forex" | "meme", op: string) {
  return releaseFreeze(client as never, { scope, caller: authorizeFreezeTransition({ viewer: OWNER_HUMAN }, "release", scope), reason: `s25 test: ${op}`, operationId: op });
}
const permEnabled = async (c: Client, key: string) =>
  Number(((await q(c, "SELECT enabled FROM execution_permissions WHERE key = ?", [key]))[0] as Row | undefined)?.enabled ?? 0);
const permitFlag = async (c: Client) =>
  Number(((await q(c, "SELECT flag FROM permission_permit"))[0] as Row | undefined)?.flag ?? -1);
// Between-round release with BUSY retries. Under the hammers' two-
// connection contention, a release can fail with SQLITE_BUSY ("database
// is locked" / "cannot commit transaction - SQL statements in progress"):
// a BUSY-aborted transaction on one connection leaves the database
// locked until that connection's handle is really closed, and
// @libsql/client's close() releases the lock only after a delay
// (reproduced in a probe: a fresh connection's write failed right after
// closing both racing connections, and succeeded after a 500 ms wait).
// That is a test-topology artifact (production has a single server
// connection; §24's hammers hit the same contention and also reported
// 0 slips), not a product slip — but the harness must not swallow it:
// the retry is bounded (12 x 250 ms) and throws loudly if the release
// never lands. The retry touches only the between-round SETUP release,
// never the raced calls, so it cannot create or hide a slip.
async function releaseOrThrow(client: Client, scope: "global" | "forex" | "meme", op: string) {
  let last: { ok: boolean; reason?: string } | null = null;
  for (let attempt = 0; attempt < 12; attempt++) {
    const res = await release(client, scope, op) as { ok: boolean; reason?: string };
    if (res.ok) return res;
    last = res;
    if (!/SQLITE_BUSY|database is locked|statements in progress/i.test(res.reason ?? "")) break;
    await new Promise((r) => setTimeout(r, 250));
  }
  throw new Error(`release ${op} failed: ${last?.reason}`);
}
const auditSeqFor = async (c: Client, eventId: string): Promise<number | null> => {
  const row = (await q(c, "SELECT seq FROM audit_events WHERE event_id = ?", [eventId]))[0];
  return row ? Number(row.seq) : null;
};
// audit_events are append-only (aud_g_upd/aud_g_del block UPDATE/DELETE),
// so a backdated or chain-breaking event is SEEDED by direct INSERT:
// the hash is computed with the real auditHash, so the chain verifies
// except where the test deliberately writes a wrong hash.
async function insertOldPermissionEvent(c: Client, eventId: string) {
  const head = (await q(c, "SELECT seq, hash FROM audit_events ORDER BY seq DESC LIMIT 1"))[0]!;
  const seq = Number(head.seq) + 1;
  const before = JSON.stringify({ key: "rules_only", enabled: 0, actor: "owner", reason: "" });
  const after = JSON.stringify({ key: "rules_only", enabled: 1, actor: "owner", reason: "s25 test: seed an old permission event" });
  const hash = auditHash(String(head.hash), seq, "owner", "execution_permission_set", "execution_permissions", null, before, after);
  await c.execute({ sql: "INSERT INTO audit_events (seq, event_id, actor, action, entity, entity_id, before_json, after_json, prev_hash, hash, created_at) VALUES (?,?,?,?,?,?,?,?,?,?,?)", args: [seq, eventId, "owner", "execution_permission_set", "execution_permissions", null, before, after, String(head.hash), hash, Date.now() - 120000] });
}
async function insertBrokenChainEvent(c: Client, eventId: string) {
  const head = (await q(c, "SELECT seq, hash FROM audit_events ORDER BY seq DESC LIMIT 1"))[0]!;
  const seq = Number(head.seq) + 1;
  await c.execute({ sql: "INSERT INTO audit_events (seq, event_id, actor, action, entity, entity_id, before_json, after_json, prev_hash, hash, created_at) VALUES (?,?,?,?,?,?,?,?,?,?,?)", args: [seq, eventId, "owner", "terminal_log", "", null, "{}", "{}", String(head.hash), "deliberately-wrong-hash", Date.now()] });
}

/* ================= H-PERM — setExecutionPermission ================= */
{
  // H-PERM-01: enable happy path — flip, audit event, permit at rest, replay agrees.
  const { client, db } = await freshDb("perm01");
  const r = await call(db, "setExecutionPermission", OWNER_HUMAN, { key: "rules_only", enabled: true, reason: "s25 test: enable rules_only for fallback entries", operationId: "s25-perm01-1" }) as { ok: boolean };
  const ev = (await q(client, "SELECT after_json FROM audit_events WHERE action = 'execution_permission_set' ORDER BY seq DESC LIMIT 1"))[0];
  const after = JSON.parse(String(ev?.after_json ?? "{}")) as { key?: string; enabled?: number };
  const replay = await verifyPermissionState(db as never);
  check("H-PERM-01", "PERM", "setExecutionPermission enable lands in-transaction (flip + audit event + permit at rest + replay agrees)",
    r.ok === true && (await permEnabled(client, "rules_only")) === 1 && after.key === "rules_only" && after.enabled === 1
    && (await permitFlag(client)) === 0 && replay.ok === true,
    `enabled=${await permEnabled(client, "rules_only")} permit=${await permitFlag(client)} replayOk=${replay.ok}`);
  client.close();
}
{
  // H-PERM-02: disable (risk-reducing direction) shares the gate and lands the same way.
  const { client, db } = await freshDb("perm02");
  await call(db, "setExecutionPermission", OWNER_HUMAN, { key: "rules_only", enabled: true, reason: "s25 test: enable first for the disable check", operationId: "s25-perm02-1" });
  const r = await call(db, "setExecutionPermission", OWNER_HUMAN, { key: "rules_only", enabled: false, reason: "s25 test: disable rules_only again", operationId: "s25-perm02-2" }) as { ok: boolean };
  check("H-PERM-02", "PERM", "setExecutionPermission disable lands (risk-reducing direction, same gate)",
    r.ok === true && (await permEnabled(client, "rules_only")) === 0 && (await permitFlag(client)) === 0,
    `enabled=${await permEnabled(client, "rules_only")} permit=${await permitFlag(client)}`);
  client.close();
}
{
  // H-PERM-03: frozen refusal — engage first, attempt, nothing changes, no audit event, permit at rest.
  const { client, db } = await freshDb("perm03");
  await engage(client, "global", "s25-perm03-eng");
  const before = await count(client, "audit_events", "WHERE action = 'execution_permission_set'");
  const res = await throwsWith(() => call(db, "setExecutionPermission", OWNER_HUMAN, { key: "rules_only", enabled: true, reason: "s25 test: frozen enable attempt", operationId: "s25-perm03-1" }), /freeze_active/);
  const afterN = await count(client, "audit_events", "WHERE action = 'execution_permission_set'");
  check("H-PERM-03", "PERM", "setExecutionPermission refused while frozen (no flip, no audit event, permit at rest)",
    res.threw && (await permEnabled(client, "rules_only")) === 0 && afterN === before && (await permitFlag(client)) === 0,
    `threw=${res.threw} msg=${res.msg.slice(0, 80)} auditDelta=${afterN - before}`);
  client.close();
}
{
  // H-PERM-04: race hammer — 24 rounds, handler vs second-connection global engage.
  // Slip = the permission flipped AND its audit event committed AFTER the
  // freeze_engaged event (audit-seq ordering, RT-05 method). Either the
  // handler wins the lock (writes first) or the engage wins (handler
  // refuses in-transaction); both are consistent, a slip is neither.
  // Half the rounds start simultaneously (the engage usually wins: the
  // handler's pre-flight reads take longer than the engage path) and
  // half delay the engage by 150 ms (the handler usually wins) — both
  // orders must be exercised, or the hammer proves nothing about the
  // handler-wins branch (reviewer 3 F1).
  const { client, db, path } = await freshDb("perm04");
  const client2 = createClient({ url: `file:${path}` });
  let slips = 0; let handlerWins = 0; let engageWins = 0; let inconclusive = 0;
  for (let i = 0; i < 24; i++) {
    // Reset to a clean round (see releaseOrThrow note):
    // freeze released first (a permission disable is refused while
    // frozen), then disable via the handler itself — direct SQL cannot
    // reset the row (perm_g_upd blocks it).
    await releaseOrThrow(client, "global", `s25-perm04-rel-${i}`);
    await call(db, "setExecutionPermission", OWNER_HUMAN, { key: "rules_only", enabled: false, reason: "s25 test: reset between hammer rounds", operationId: `s25-perm04-reset-${i}` }).catch(() => null);
    const opH = `s25-perm04-h-${i}`;
    const opE = `s25-perm04-e-${i}`;
    const delayed = i % 2 === 1;
    let engErr: unknown = null;
    const handlerP = call(db, "setExecutionPermission", OWNER_HUMAN, { key: "rules_only", enabled: true, reason: "s25 test: race hammer enable", operationId: opH }).catch((e) => e);
    const engageP = (delayed ? new Promise((r) => setTimeout(r, 150)) : Promise.resolve())
      .then(() => engage(client2, "global", opE))
      .catch((e) => { engErr = e; return null; });
    const [, engRes] = await Promise.all([handlerP, engageP]);
    if (engErr || !engRes) { inconclusive++; continue; }
    const flipped = (await permEnabled(client, "rules_only")) === 1;
    const permSeq = await auditSeqFor(client, opH);
    const engSeq = await auditSeqFor(client, opE);
    if (flipped && permSeq !== null && engSeq !== null && permSeq > engSeq) slips++;
    else if (flipped) handlerWins++;
    else engageWins++;
    // Leave the freeze engaged for the ordering read, then release for the next round (above).
  }
  const replay = await verifyPermissionState(db as never);
  check("H-PERM-04", "PERM", "setExecutionPermission race hammer: 0 slips in 24 rounds vs second-connection engage, both orders exercised (audit-seq ordering)",
    slips === 0 && inconclusive === 0 && handlerWins > 0 && engageWins > 0 && replay.ok === true,
    `slips=${slips} handlerWins=${handlerWins} engageWins=${engageWins} inconclusive=${inconclusive} replayOk=${replay.ok}`);
  client2.close(); client.close();
}
{
  // H-PERM-05: duplicate operationId replays — 1 flip, 1 audit row, replayed flag.
  const { client, db } = await freshDb("perm05");
  const r1 = await call(db, "setExecutionPermission", OWNER_HUMAN, { key: "apply_survivor", enabled: true, reason: "s25 test: duplicate enable", operationId: "s25-perm05-1" }) as { ok: boolean; replayed?: boolean };
  const r2 = await call(db, "setExecutionPermission", OWNER_HUMAN, { key: "apply_survivor", enabled: true, reason: "s25 test: duplicate enable", operationId: "s25-perm05-1" }) as { ok: boolean; replayed?: boolean };
  const n = await count(client, "audit_events", "WHERE action = 'execution_permission_set' AND event_id = 's25-perm05-1'");
  check("H-PERM-05", "PERM", "setExecutionPermission duplicate operationId replays (1 flip, 1 audit row)",
    r1.ok === true && r2.ok === true && r2.replayed === true && n === 1 && (await permEnabled(client, "apply_survivor")) === 1,
    `r2replayed=${r2.replayed} auditRows=${n}`);
  client.close();
}
{
  // H-PERM-06: cross-action and cross-target operationId reuse refused.
  const { client, db } = await freshDb("perm06");
  await call(db, "setExecutionPermission", OWNER_HUMAN, { key: "rules_only", enabled: true, reason: "s25 test: seed op for reuse checks", operationId: "s25-perm06-1" });
  const crossAction = await throwsWith(() => call(db, "resetPermissionPermit", OWNER_HUMAN, { reason: "s25 test: cross-action reuse", operationId: "s25-perm06-1" }), /conflicting_operation/);
  const crossTarget = await throwsWith(() => call(db, "setExecutionPermission", OWNER_HUMAN, { key: "apply_survivor", enabled: true, reason: "s25 test: cross-target reuse", operationId: "s25-perm06-1" }), /conflicting_operation/);
  check("H-PERM-06", "PERM", "setExecutionPermission operationId reuse refused across actions and across targets",
    crossAction.threw && crossTarget.threw,
    `crossAction=${crossAction.threw} crossTarget=${crossTarget.threw}`);
  client.close();
}
{
  // H-PERM-07: unauthorised caller classes refused, no state change.
  // D-02 ANSWERED (owner decision 2026-12-13 19:07 EET, Option B
  // Step 0 decision pack): delegation is DISALLOWED ENTIRELY;
  // revisit only with a concrete use case and a new owner
  // decision. The owner_agent delegate is therefore refused for
  // this owner-only id with the policy reason (superseded
  // expectation: delegate flip admitted), and the owner human
  // performs the flip directly. Equal strength, never dropped.
  const { client, db } = await freshDb("perm07");
  let refused = 0;
  for (const [label, viewer] of [["peer", PEER], ["schedule", SCHEDULE], ["unauthenticated", undefined]] as const) {
    const res = await throwsWith(() => call(db, "setExecutionPermission", viewer, { key: "rules_only", enabled: true, reason: "s25 test: unauthorised attempt", operationId: `s25-perm07-${label}` }), /Owner authority required|scheduled worker|shared viewers|unauthenticated/);
    if (res.threw) refused++;
  }
  const delegate = await throwsWith(() => call(db, "setExecutionPermission", OWNER_AGENT, { key: "rules_only", enabled: true, reason: "s25 test: owner-agent delegate flip", operationId: "s25-perm07-agent" }), /delegation is DISALLOWED/);
  const delegateRefused = delegate.threw && /delegation is DISALLOWED by owner decision 2026-12-13/.test(delegate.msg) && (await permEnabled(client, "rules_only")) === 0;
  const human = await call(db, "setExecutionPermission", OWNER_HUMAN, { key: "rules_only", enabled: true, reason: "s25 test: owner-human flip after delegate refusal", operationId: "s25-perm07-human" }) as { ok: boolean };
  const humanActor = (await q(client, "SELECT actor FROM audit_events WHERE action = 'execution_permission_set' ORDER BY seq DESC LIMIT 1"))[0]?.actor;
  check("H-PERM-07", "PERM", "setExecutionPermission refuses peer / schedule / unauthenticated (3/3) and the owner-agent delegate (D-02 policy, state intact); owner-human flip succeeds",
    refused === 3 && delegateRefused && human.ok === true && humanActor === "owner" && (await permEnabled(client, "rules_only")) === 1 && (await permitFlag(client)) === 0,
    `refused=${refused}/3 delegateRefused=${delegateRefused} delegateMsg=${delegate.msg.slice(0, 100)} humanOk=${human.ok} humanActor=${String(humanActor)} enabled=${await permEnabled(client, "rules_only")}`);
  client.close();
}
{
  // H-PERM-08: corrupt freeze state (naked flip, R6-1 shape: checksum-valid
  // flip with no transition row) — refused, no change.
  const { client, db } = await freshDb("perm08");
  const row = (await q(client, "SELECT version FROM freeze_state WHERE scope = 'global'"))[0]!;
  const v = Number(row.version) + 1;
  const now = Date.now();
  await client.execute({
    sql: "UPDATE freeze_state SET active = 1, version = ?, activated_at = ?, activated_by = 'owner', activated_by_class = 'owner_human', reason = ?, operation_id = NULL, checksum = ?, updated_at = ? WHERE scope = 'global'",
    args: [v, now, "s25 test: naked flip", freezeChecksum({ scope: "global", active: 1, version: v, activatedAt: now, operationId: null }), now],
  });
  const res = await throwsWith(() => call(db, "setExecutionPermission", OWNER_HUMAN, { key: "rules_only", enabled: true, reason: "s25 test: naked-flip attempt", operationId: "s25-perm08-1" }), /MUTATION_REFUSED: freeze_state_unreadable|FREEZE_STATE_CORRUPT/);
  check("H-PERM-08", "PERM", "setExecutionPermission refused on corrupt (naked-flipped) freeze state",
    res.threw && (await permEnabled(client, "rules_only")) === 0,
    `threw=${res.threw} msg=${res.msg.slice(0, 100)}`);
  client.close();
}
{
  // H-PERM-09: dropped perm guard trigger — refused (in-transaction
  // trigger inventory re-check; the handler pre-flight also refuses,
  // so this proves refusal, not which layer refused — see evidence).
  const { client, db } = await freshDb("perm09");
  await client.execute("DROP TRIGGER perm_g_upd");
  const res = await throwsWith(() => call(db, "setExecutionPermission", OWNER_HUMAN, { key: "rules_only", enabled: true, reason: "s25 test: dropped-trigger attempt", operationId: "s25-perm09-1" }), /guard inventory|MUTATION_REFUSED/);
  check("H-PERM-09", "PERM", "setExecutionPermission refused with a dropped perm guard trigger (no flip)",
    res.threw && (await permEnabled(client, "rules_only")) === 0,
    `threw=${res.threw} msg=${res.msg.slice(0, 100)}`);
  client.close();
}
{
  // H-PERM-10: direct service-level action binding (F-R2-1, executeMutation half).
  // §25 merge: the direct calls carry an owner caller and the merged
  // reason string — the authority branch's R24-4 refuses a no-caller
  // direct call on these owner-only ids before the dedupe leg, and
  // the merged binding reason is operation_id_conflict.
  const { client, db } = await freshDb("perm10");
  const raw = (db as unknown as { $client: Parameters<typeof executeMutation>[0] }).$client;
  // §27 (R26-3) migration: these honest owner calls mint a signed proof;
  // a bare { viewer } is refused before the dedupe leg, so `first`
  // would never commit and the operation_id_conflict / replay legs
  // under test would never be reached.
  const first = await executeMutation(raw, {
    operationId: "s25-perm10-1", actor: "owner", caller: callerProof({ viewer: OWNER_HUMAN as never }), action: "execution_permission_set", entity: "execution_permissions", entityId: null,
    beforeJson: JSON.stringify({ key: "rules_only", enabled: 0 }), afterJson: JSON.stringify({ key: "rules_only", enabled: 1 }),
    mutationClass: "risk_increasing", freezeScope: "global", inventoryId: "execution_permission_enable",
    mutate: async () => {},
  });
  const second = await executeMutation(raw, {
    operationId: "s25-perm10-1", actor: "owner", caller: callerProof({ viewer: OWNER_HUMAN as never }), action: "permission_permit_reset", entity: "permission_permit", entityId: null,
    beforeJson: "{}", afterJson: "{}",
    mutationClass: "risk_increasing", freezeScope: "global", inventoryId: "permission_permit_reset",
    mutate: async () => {},
  });
  const sameAction = await executeMutation(raw, {
    operationId: "s25-perm10-1", actor: "owner", caller: callerProof({ viewer: OWNER_HUMAN as never }), action: "execution_permission_set", entity: "execution_permissions", entityId: null,
    beforeJson: JSON.stringify({ key: "rules_only", enabled: 0 }), afterJson: JSON.stringify({ key: "rules_only", enabled: 1 }),
    mutationClass: "risk_increasing", freezeScope: "global", inventoryId: "execution_permission_enable",
    mutate: async () => {},
  });
  check("H-PERM-10", "PERM", "executeMutation binds an operationId to one action (cross-action replay refused, same-action replayed)",
    first.ok === true && second.ok === false && /operation_id_conflict/.test(second.reason ?? "") && sameAction.ok === true && sameAction.replayed === true,
    `first=${first.ok} secondOk=${second.ok} secondReason=${(second.reason ?? "").slice(0, 60)} sameReplayed=${sameAction.replayed}`);
  client.close();
}
{
  // H-PERM-11: the permit is a REFCOUNT, not a mutex — an owner change
  // works OVER a stuck flag (S14-P-02c, restored §25 behaviour): the
  // flag goes 1 → 2 → 1, the flip lands, replay agrees, and the stuck
  // flag is NOT healed by the change (only resetPermissionPermit
  // heals it). A §25 draft refused here ("permit not at rest"); the
  // full-suite regression caught it (14-t4 S14-P-02c crash) and the
  // precondition was removed.
  const { client, db } = await freshDb("perm11");
  await client.execute("UPDATE permission_permit SET flag = 1");
  const r = await call(db, "setExecutionPermission", OWNER_HUMAN, { key: "rules_only", enabled: true, reason: "s25 test: owner change over a stuck permit", operationId: "s25-perm11-1" }) as { ok: boolean };
  const flagAfter = await permitFlag(client);
  const replay = await verifyPermissionState(db as never);
  check("H-PERM-11", "PERM", "setExecutionPermission works over a stuck permit (refcount: flag 1→2→1, flip lands, replay agrees, stuck flag NOT healed)",
    r.ok === true && (await permEnabled(client, "rules_only")) === 1 && flagAfter === 1 && replay.ok === false && replay.mismatches.length === 1 && replay.mismatches[0]?.key === "permission_permit",
    `ok=${r.ok} enabled=${await permEnabled(client, "rules_only")} flagAfter=${flagAfter} mismatches=${JSON.stringify(replay.mismatches)}`);
  client.close();
}

/* ================= H-HEAL — resetPermissionPermit ================= */
{
  // H-HEAL-01: stuck permit heals when the event is old and the replay agrees.
  const { client, db } = await freshDb("heal01");
  await call(db, "setExecutionPermission", OWNER_HUMAN, { key: "rules_only", enabled: true, reason: "s25 test: seed an old permission event", operationId: "s25-heal01-1" });
  await insertOldPermissionEvent(client, "s25-heal01-old");
  await client.execute("UPDATE permission_permit SET flag = 1");
  const r = await call(db, "resetPermissionPermit", OWNER_HUMAN, { reason: "s25 test: heal the stuck permit", operationId: "s25-heal01-2" }) as { ok: boolean; flagBefore?: number };
  const ev = await count(client, "audit_events", "WHERE action = 'permission_permit_reset'");
  check("H-HEAL-01", "HEAL", "resetPermissionPermit heals a stuck flag (flag 1→0, audit event, flagBefore recorded)",
    r.ok === true && r.flagBefore === 1 && (await permitFlag(client)) === 0 && ev === 1,
    `ok=${r.ok} flagBefore=${r.flagBefore} flag=${await permitFlag(client)} auditRows=${ev}`);
  client.close();
}
{
  // H-HEAL-02: heal refused when the permit is already at rest; frozen; event too fresh; chain broken.
  const { client, db } = await freshDb("heal02");
  const atRest = await call(db, "resetPermissionPermit", OWNER_HUMAN, { reason: "s25 test: heal at rest", operationId: "s25-heal02-1" }) as { ok: boolean; reason?: string };
  await call(db, "setExecutionPermission", OWNER_HUMAN, { key: "rules_only", enabled: true, reason: "s25 test: seed a fresh event", operationId: "s25-heal02-2" });
  await client.execute("UPDATE permission_permit SET flag = 1");
  const fresh = await call(db, "resetPermissionPermit", OWNER_HUMAN, { reason: "s25 test: heal with fresh event", operationId: "s25-heal02-3" }) as { ok: boolean; reason?: string };
  await insertBrokenChainEvent(client, "s25-heal02-broken");
  // Broken chain: the handler pre-flight (assertAuditWritable) throws
  // fail-closed before the service call — a refusal either way, no
  // state change. (At-rest / fresh-event refusals return {ok:false}
  // from the service; a broken chain never reaches it.)
  const broken = await throwsWith(() => call(db, "resetPermissionPermit", OWNER_HUMAN, { reason: "s25 test: heal with broken chain", operationId: "s25-heal02-4" }), /chain broken/);
  await engage(client, "global", "s25-heal02-eng");
  const frozen = await throwsWith(() => call(db, "resetPermissionPermit", OWNER_HUMAN, { reason: "s25 test: heal while frozen", operationId: "s25-heal02-5" }), /freeze_active/);
  check("H-HEAL-02", "HEAL", "resetPermissionPermit refuses at-rest / fresh-event / broken-chain / frozen (flag stays stuck, 4/4)",
    atRest.ok === false && fresh.ok === false && broken.threw && frozen.threw && (await permitFlag(client)) === 1,
    `atRest=${atRest.ok} fresh=${fresh.ok} brokenThrew=${broken.threw} frozenThrew=${frozen.threw} flag=${await permitFlag(client)}`);
  client.close();
}
{
  // H-HEAL-03: duplicate operationId replays; cross-action reuse refused; unauthorised refused.
  const { client, db } = await freshDb("heal03");
  await call(db, "setExecutionPermission", OWNER_HUMAN, { key: "rules_only", enabled: true, reason: "s25 test: seed an old event", operationId: "s25-heal03-1" });
  await insertOldPermissionEvent(client, "s25-heal03-old");
  await client.execute("UPDATE permission_permit SET flag = 2");
  const r1 = await call(db, "resetPermissionPermit", OWNER_HUMAN, { reason: "s25 test: heal once", operationId: "s25-heal03-2" }) as { ok: boolean; flagBefore?: number; replayed?: boolean };
  const r2 = await call(db, "resetPermissionPermit", OWNER_HUMAN, { reason: "s25 test: heal again same id", operationId: "s25-heal03-2" }) as { ok: boolean; replayed?: boolean };
  const n = await count(client, "audit_events", "WHERE action = 'permission_permit_reset' AND event_id = 's25-heal03-2'");
  const cross = await throwsWith(() => call(db, "setExecutionPermission", OWNER_HUMAN, { key: "rules_only", enabled: false, reason: "s25 test: cross-action reuse", operationId: "s25-heal03-2" }), /conflicting_operation/);
  const peer = await throwsWith(() => call(db, "resetPermissionPermit", PEER, { reason: "s25 test: peer heal attempt", operationId: "s25-heal03-3" }), /Owner authority required/);
  check("H-HEAL-03", "HEAL", "resetPermissionPermit duplicate replays, cross-action refused, peer refused",
    r1.ok === true && r1.flagBefore === 2 && r2.ok === true && r2.replayed === true && n === 1 && cross.threw && peer.threw && (await permitFlag(client)) === 0,
    `flagBefore=${r1.flagBefore} r2replayed=${r2.replayed} auditRows=${n} cross=${cross.threw} peer=${peer.threw}`);
  client.close();
}

/* ================= H-ANCH — reanchorAudit ================= */
{
  // H-ANCH-01: happy path on the in-memory store — head anchored, audit event recorded.
  // (No persistent gate store is armed here, so the post-commit advance
  // is a no-op and the returned head is the re-anchored head itself.)
  const { client, db } = await freshDb("anch01");
  const memStore = pinMemoryStore();
  await call(db, "setExecutionPermission", OWNER_HUMAN, { key: "rules_only", enabled: true, reason: "s25 test: seed audit rows for reanchor", operationId: "s25-anch01-1" });
  const headBefore = Number((await q(client, "SELECT MAX(seq) s FROM audit_events"))[0]!.s);
  const r = await call(db, "reanchorAudit", OWNER_HUMAN, { operationId: "s25-anch01-2" }) as { anchoredSeq: number; hash: string; previousAnchorSeq: number | null };
  const ev = await count(client, "audit_events", "WHERE action = 'audit_reanchored' AND event_id = 's25-anch01-2'");
  const storeHead = await memStore.getHead();
  check("H-ANCH-01", "ANCH", "reanchorAudit anchors the head and records an audit_reanchored event",
    r.anchoredSeq === headBefore && r.hash === storeHead?.hash && storeHead?.seq === headBefore && ev === 1,
    `anchoredSeq=${r.anchoredSeq} headBefore=${headBefore} storeHead=${storeHead?.seq} auditRows=${ev}`);
  resetSecurityConfig();
  client.close();
}
{
  // H-ANCH-02: frozen refusal + broken-chain refusal + duplicate replay.
  const { client, db } = await freshDb("anch02");
  pinMemoryStore();
  await call(db, "setExecutionPermission", OWNER_HUMAN, { key: "rules_only", enabled: true, reason: "s25 test: seed rows", operationId: "s25-anch02-1" });
  await engage(client, "global", "s25-anch02-eng");
  const frozen = await throwsWith(() => call(db, "reanchorAudit", OWNER_HUMAN, { operationId: "s25-anch02-2" }), /freeze_active/);
  await release(client, "global", "s25-anch02-rel");
  const ok1 = await call(db, "reanchorAudit", OWNER_HUMAN, { operationId: "s25-anch02-3" }) as { anchoredSeq: number };
  const ok2 = await call(db, "reanchorAudit", OWNER_HUMAN, { operationId: "s25-anch02-3" }) as { anchoredSeq: number; replayed?: boolean };
  const n = await count(client, "audit_events", "WHERE action = 'audit_reanchored' AND event_id = 's25-anch02-3'");
  await insertBrokenChainEvent(client, "s25-anch02-broken");
  const broken = await throwsWith(() => call(db, "reanchorAudit", OWNER_HUMAN, { operationId: "s25-anch02-4" }), /chain broken/);
  check("H-ANCH-02", "ANCH", "reanchorAudit refuses frozen + broken chain; duplicate operationId replays (1 event)",
    frozen.threw && broken.threw && ok1.anchoredSeq > 0 && ok2.replayed === true && n === 1,
    `frozen=${frozen.threw} broken=${broken.threw} replayed=${ok2.replayed} auditRows=${n}`);
  resetSecurityConfig();
  client.close();
}
{
  // H-ANCH-03: race hammer — 24 rounds, reanchor vs second-connection global engage.
  // Slip = an audit_reanchored event committed AFTER the freeze_engaged event.
  // Half simultaneous, half with the engage delayed 150 ms, so both
  // orders are exercised (see H-PERM-04).
  const { client, db, path } = await freshDb("anch03");
  pinMemoryStore();
  const client2 = createClient({ url: `file:${path}` });
  let slips = 0; let reanchorWins = 0; let engageWins = 0; let inconclusive = 0;
  for (let i = 0; i < 24; i++) {
    await releaseOrThrow(client, "global", `s25-anch03-rel-${i}`);
    const opH = `s25-anch03-h-${i}`;
    const opE = `s25-anch03-e-${i}`;
    const delayed = i % 2 === 1;
    let engErr: unknown = null;
    const handlerP = call(db, "reanchorAudit", OWNER_HUMAN, { operationId: opH }).catch((e) => e);
    const engageP = (delayed ? new Promise((r) => setTimeout(r, 150)) : Promise.resolve())
      .then(() => engage(client2, "global", opE))
      .catch((e) => { engErr = e; return null; });
    const [, engRes] = await Promise.all([handlerP, engageP]);
    if (engErr || !engRes) { inconclusive++; continue; }
    const anchSeq = await auditSeqFor(client, opH);
    const engSeq = await auditSeqFor(client, opE);
    if (anchSeq !== null && engSeq !== null && anchSeq > engSeq) slips++;
    else if (anchSeq !== null) reanchorWins++;
    else engageWins++;
  }
  check("H-ANCH-03", "ANCH", "reanchorAudit race hammer: 0 slips in 24 rounds vs second-connection engage, both orders exercised",
    slips === 0 && inconclusive === 0 && reanchorWins > 0 && engageWins > 0,
    `slips=${slips} reanchorWins=${reanchorWins} engageWins=${engageWins} inconclusive=${inconclusive}`);
  client2.close();
  resetSecurityConfig();
  client.close();
}
{
  // H-ANCH-04: unauthorised callers refused for reanchorAudit.
  // D-02 ANSWERED (owner decision 2026-12-13): delegation
  // disallowed entirely — the owner-agent delegate is refused
  // with the policy reason (same note as H-PERM-07); the owner
  // human reanchors directly.
  const { client, db } = await freshDb("anch04");
  pinMemoryStore();
  let refused = 0;
  for (const [label, viewer] of [["peer", PEER], ["schedule", SCHEDULE]] as const) {
    const res = await throwsWith(() => call(db, "reanchorAudit", viewer, { operationId: `s25-anch04-${label}` }), /Owner authority required|scheduled worker|shared viewers/);
    if (res.threw) refused++;
  }
  const delegate = await throwsWith(() => call(db, "reanchorAudit", OWNER_AGENT, { operationId: "s25-anch04-agent" }), /delegation is DISALLOWED/);
  const delegateRefused = delegate.threw && /delegation is DISALLOWED by owner decision 2026-12-13/.test(delegate.msg);
  const human = await call(db, "reanchorAudit", OWNER_HUMAN, { operationId: "s25-anch04-human" }) as { anchoredSeq: number };
  check("H-ANCH-04", "ANCH", "reanchorAudit refuses peer / schedule (2/2) and the owner-agent delegate (D-02 policy); owner-human reanchor succeeds",
    refused === 2 && delegateRefused && human.anchoredSeq > 0, `refused=${refused}/2 delegateRefused=${delegateRefused} delegateMsg=${delegate.msg.slice(0, 100)} humanAnchoredSeq=${human.anchoredSeq}`);
  resetSecurityConfig();
  client.close();
}

/* ================= H-REC — recoverTruncatedAnchor (file store) ================= */
function pinFileStore(tag: string): { store: FileAuditAnchorStore; path: string } {
  const path = `${SCRATCH}s25-anchor-${tag}.jsonl`;
  rmSync(path, { force: true });
  rmSync(provisioningMarkerPath(path), { force: true });
  rmSync(`${path}.lock`, { force: true });
  const store = new FileAuditAnchorStore(path, { strict: true });
  setSecurityConfig({ mode: "off", modeRaw: null, invalidReason: null, anchor: { kind: "file", store, path } });
  setAuditAnchorGate(store);
  return { store, path };
}
function unpinFileStore() {
  setAuditAnchorGate(null);
  resetSecurityConfig();
}
// The security-config anchor store is a process-global singleton: a
// fresh in-memory store per block, or one block's anchored head would
// (correctly) fail verification against the next block's fresh DB.
function pinMemoryStore(): InMemoryAuditAnchorStore {
  const store = new InMemoryAuditAnchorStore();
  setSecurityConfig({ mode: "off", modeRaw: null, invalidReason: null, anchor: { kind: "memory", store, path: null } });
  return store;
}
{
  // H-REC-01: deleted anchor file recovers; store head + recovery event verified.
  // The response reports the head that was restarted (the pre-event
  // head, pre-§25 contract); the store head is one step further (the
  // recovery event itself) when the gate store is armed.
  const { client, db } = await freshDb("rec01");
  const { store, path } = pinFileStore("rec01");
  await call(db, "setExecutionPermission", OWNER_HUMAN, { key: "rules_only", enabled: true, reason: "s25 test: seed rows for recovery", operationId: "s25-rec01-1" });
  await call(db, "reanchorAudit", OWNER_HUMAN, { operationId: "s25-rec01-2" });
  const markerBefore = JSON.parse(readFileSync(provisioningMarkerPath(path), "utf8")) as { seq: number };
  rmSync(path, { force: true }); // provisioning loss: file deleted, marker survives
  const r = await call(db, "recoverTruncatedAnchor", OWNER_HUMAN, { confirm: true, operationId: "s25-rec01-3" }) as { anchoredSeq: number; hash: string; recoveryEventSeq: number; lostSeq: number; fileState: string; preservedPath: string | null };
  const head = await store.getHead();
  const ev = await count(client, "audit_events", "WHERE action = 'anchor_truncation_recovered' AND event_id = 's25-rec01-3'");
  check("H-REC-01", "REC", "recoverTruncatedAnchor recovers a deleted anchor file (head + event verified)",
    r.fileState === "deleted" && r.lostSeq === markerBefore.seq && ev === 1 && r.anchoredSeq === r.recoveryEventSeq - 1 && head?.seq === r.recoveryEventSeq && existsSync(path),
    `fileState=${r.fileState} lostSeq=${r.lostSeq} markerSeq=${markerBefore.seq} anchoredSeq=${r.anchoredSeq} recoveryEventSeq=${r.recoveryEventSeq} storeHead=${head?.seq} auditRows=${ev}`);
  unpinFileStore();
  client.close();
}
{
  // H-REC-02: corrupt anchor file recovers with the evidence preserved by rename.
  const { client, db } = await freshDb("rec02");
  const { store, path } = pinFileStore("rec02");
  await call(db, "setExecutionPermission", OWNER_HUMAN, { key: "rules_only", enabled: true, reason: "s25 test: seed rows", operationId: "s25-rec02-1" });
  await call(db, "reanchorAudit", OWNER_HUMAN, { operationId: "s25-rec02-2" });
  writeFileSync(path, "this is not valid anchor json\n{{{");
  const r = await call(db, "recoverTruncatedAnchor", OWNER_HUMAN, { confirm: true, operationId: "s25-rec02-3" }) as { fileState: string; preservedPath: string | null; anchoredSeq: number; recoveryEventSeq: number };
  const head = await store.getHead();
  check("H-REC-02", "REC", "recoverTruncatedAnchor recovers a corrupt anchor file, preserving the evidence",
    r.fileState === "corrupt" && r.preservedPath !== null && existsSync(r.preservedPath) && r.anchoredSeq === r.recoveryEventSeq - 1 && head?.seq === r.recoveryEventSeq,
    `fileState=${r.fileState} preserved=${r.preservedPath} anchoredSeq=${r.anchoredSeq} recoveryEventSeq=${r.recoveryEventSeq} storeHead=${head?.seq}`);
  unpinFileStore();
  client.close();
}
{
  // H-REC-03: refusals — no confirm, intact file, frozen, duplicate replay, cross-action reuse.
  const { client, db } = await freshDb("rec03");
  const { store, path } = pinFileStore("rec03");
  await call(db, "setExecutionPermission", OWNER_HUMAN, { key: "rules_only", enabled: true, reason: "s25 test: seed rows", operationId: "s25-rec03-1" });
  await call(db, "reanchorAudit", OWNER_HUMAN, { operationId: "s25-rec03-2" });
  const noConfirm = await throwsWith(() => call(db, "recoverTruncatedAnchor", OWNER_HUMAN, { confirm: false, operationId: "s25-rec03-3" }), /confirm=true/);
  const intact = await throwsWith(() => call(db, "recoverTruncatedAnchor", OWNER_HUMAN, { confirm: true, operationId: "s25-rec03-4" }), /not a provisioning loss|no provisioning marker|anchor file is intact/);
  rmSync(path, { force: true });
  await engage(client, "global", "s25-rec03-eng");
  const frozen = await throwsWith(() => call(db, "recoverTruncatedAnchor", OWNER_HUMAN, { confirm: true, operationId: "s25-rec03-5" }), /freeze_active/);
  await release(client, "global", "s25-rec03-rel");
  const ok1 = await call(db, "recoverTruncatedAnchor", OWNER_HUMAN, { confirm: true, operationId: "s25-rec03-6" }) as { anchoredSeq: number; replayed?: boolean };
  const ok2 = await call(db, "recoverTruncatedAnchor", OWNER_HUMAN, { confirm: true, operationId: "s25-rec03-6" }) as { anchoredSeq: number; replayed?: boolean };
  const n = await count(client, "audit_events", "WHERE action = 'anchor_truncation_recovered' AND event_id = 's25-rec03-6'");
  const cross = await throwsWith(() => call(db, "reanchorAudit", OWNER_HUMAN, { operationId: "s25-rec03-6" }), /conflicting_operation/);
  check("H-REC-03", "REC", "recoverTruncatedAnchor refuses no-confirm / intact-file / frozen; duplicate replays; cross-action refused",
    noConfirm.threw && intact.threw && frozen.threw && ok1.anchoredSeq > 0 && ok2.replayed === true && ok2.anchoredSeq === ok1.anchoredSeq && n === 1 && cross.threw,
    `noConfirm=${noConfirm.threw} intact=${intact.threw} frozen=${frozen.threw} replayed=${ok2.replayed} anchoredSeq=${ok1.anchoredSeq}/${ok2.anchoredSeq} auditRows=${n} cross=${cross.threw}`);
  unpinFileStore();
  client.close();
}
{
  // H-REC-04: race hammer — 12 rounds, recover vs second-connection global engage.
  // Slip = an anchor_truncation_recovered event committed AFTER the freeze_engaged event.
  // Half simultaneous, half with the engage delayed 150 ms, so both
  // orders are exercised (see H-PERM-04).
  const { client, db, path: dbPath } = await freshDb("rec04");
  const { store, path: anchorPath } = pinFileStore("rec04");
  const client2 = createClient({ url: `file:${dbPath}` });
  await call(db, "setExecutionPermission", OWNER_HUMAN, { key: "rules_only", enabled: true, reason: "s25 test: seed rows", operationId: "s25-rec04-1" });
  let slips = 0; let recWins = 0; let engageWins = 0; let inconclusive = 0;
  for (let i = 0; i < 12; i++) {
    await releaseOrThrow(client, "global", `s25-rec04-rel-${i}`);
    // If the previous round was engage-wins, the anchor file is still
    // deleted: restore it first (a real recovery), so the round setup
    // can re-anchor.
    if (!existsSync(anchorPath)) {
      await call(db, "recoverTruncatedAnchor", OWNER_HUMAN, { confirm: true, operationId: `s25-rec04-restore-${i}` });
    }
    // Re-create the provisioning loss for this round: re-anchor, then delete the file.
    await call(db, "reanchorAudit", OWNER_HUMAN, { operationId: `s25-rec04-ra-${i}` });
    rmSync(anchorPath, { force: true });
    const opH = `s25-rec04-h-${i}`;
    const opE = `s25-rec04-e-${i}`;
    const delayed = i % 2 === 1;
    let engErr: unknown = null;
    const handlerP = call(db, "recoverTruncatedAnchor", OWNER_HUMAN, { confirm: true, operationId: opH }).catch((e) => e);
    const engageP = (delayed ? new Promise((r) => setTimeout(r, 150)) : Promise.resolve())
      .then(() => engage(client2, "global", opE))
      .catch((e) => { engErr = e; return null; });
    const [, engRes] = await Promise.all([handlerP, engageP]);
    if (engErr || !engRes) { inconclusive++; continue; }
    const recSeq = await auditSeqFor(client, opH);
    const engSeq = await auditSeqFor(client, opE);
    if (recSeq !== null && engSeq !== null && recSeq > engSeq) slips++;
    else if (recSeq !== null) recWins++;
    else engageWins++;
  }
  const head = await store.getHead();
  check("H-REC-04", "REC", "recoverTruncatedAnchor race hammer: 0 slips in 12 rounds vs second-connection engage, both orders exercised",
    slips === 0 && inconclusive === 0 && recWins > 0 && engageWins > 0,
    `slips=${slips} recoverWins=${recWins} engageWins=${engageWins} inconclusive=${inconclusive} storeHead=${head?.seq}`);
  client2.close();
  unpinFileStore();
  client.close();
}

rmSync(SCRATCH, { recursive: true, force: true });
const failed = results.filter((r) => !r.pass);
console.log(`\nsection25-handlers: ${results.length - failed.length}/${results.length} PASS`);
if (failed.length > 0) {
  console.log(`FAILURES: ${failed.map((f) => f.id).join(", ")}`);
  process.exit(1);
}
