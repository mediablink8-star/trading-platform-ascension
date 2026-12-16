/**
 * Section 27 red-team fix regression — R27-1..R27-4.
 *
 * Replays the independent red team's E-group shapes (schedule proof +
 * attacker-controlled mutate closure, protective freeze-exempt ids)
 * against the REAL executeMutation enforcement path:
 *   R27-1 DDL invisible to the write-set (E01/E02/E03/E05/E14/E18/E19
 *         + ALTER/CREATE/DROP TABLE, TEMP trigger, ATTACH, sqlite_sequence)
 *   R27-2 authority_genesis / authority_config_seen outside the snapshot
 *         (E07/E09)
 *   R27-3 settle PnL self-consistent forgery (E15 + variants)
 *   R27-4 agent id/rowid rewrite (E10)
 * plus honest controls that must keep working (pause, kill engage,
 * honest forex/meme settle, status-only close, owner risk update) and
 * pre-planted audit-trigger chains (final re-verification).
 *
 * Run on the base tree (ff06853) the attack checks are BYPASS — that
 * failure is the before-evidence. After the fix every attack must be
 * PREVENTED with the pre-mutation state intact (rollback), and every
 * control PASS. Exit 0 only in the after-state.
 *
 * Disposable DBs under tests/.tmp-s27-rtfix-* in this worktree.
 * FREEZE_AUTHORITY_ALLOW_LOCAL_ONLY=1 exactly as the red team's E
 * group (protective ids are freeze-exempt; the write-set path is the
 * same). No D1/A+B claim. Never touches production.
 * Bun 1.4.4, direct invocation: bun tests/section27-redteam-fix.test.ts
 */
import { createClient } from "@libsql/client";
import { drizzle } from "drizzle-orm/libsql";
import { randomUUID } from "node:crypto";
import { mkdtempSync, readFileSync, readdirSync, rmSync } from "node:fs";
import { join, resolve } from "node:path";
import * as schema from "../server/src/schema";
import { Actions } from "../server/src/actions";
import { setIntegrityAnchorStore } from "../server/src/execution";
import { InMemoryAuditAnchorStore } from "../server/src/ledgerVerify";
import { executeMutation } from "../server/src/mutation-service";
import { callerProof, requireAuthenticated, requireOwner, requireOwnerHuman, requireOwnerOrSchedule } from "../server/src/auth";

process.env.FREEZE_AUTHORITY_ALLOW_LOCAL_ONLY = "1";

const WT = new URL("../", import.meta.url).pathname;
const MIG_DIR = `${WT}drizzle/`;
const MIG_FILES = readdirSync(MIG_DIR).filter((f) => f.endsWith(".sql")).sort();
const TMP = mkdtempSync(join(WT, "tests/.tmp-s27-rtfix-"));
if (!resolve(TMP).startsWith(resolve(WT, "tests/.tmp-s27-rtfix-")) || TMP.includes("ts-spaces")) throw new Error("unsafe tmp");
console.log(`DISPOSABLE_TMP=${TMP} (inside isolated worktree; production unreachable by construction)`);

const results: { id: string; verdict: string }[] = [];
function check(id: string, title: string, verdict: string, detail = "") {
  results.push({ id, verdict });
  console.log(`${verdict} ${id} ${title} :: ${detail}`);
}
type Client = ReturnType<typeof createClient>;
type Db = ReturnType<typeof drizzle>;
type Row = Record<string, number | string | null>;
async function q(c: Client, s: string, args?: unknown[]): Promise<Row[]> {
  return (await c.execute(args === undefined ? s : { sql: s, args: args as never })).rows as Row[];
}
async function applyMigrationFile(c: Client, file: string) {
  const stmts = readFileSync(MIG_DIR + file, "utf8").split("--> statement-breakpoint")
    .map((s) => s.split("\n").filter((l) => !l.trim().startsWith("--")).join("\n").trim()).filter(Boolean);
  for (const s of stmts) await c.execute(s);
}
async function freshDb(tag: string): Promise<{ client: Client; db: Db }> {
  const path = join(TMP, `rtfix-${tag}.db`);
  if (!path.startsWith(TMP)) throw new Error("db path escape");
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
  setIntegrityAnchorStore(new InMemoryAuditAnchorStore());
  return { client, db };
}
const count = async (c: Client, t: string, w = "") => Number((await q(c, `SELECT COUNT(*) n FROM ${t} ${w}`))[0]!.n);
const bal = async (c: Client, meme = false) => Number((await q(c, `SELECT balance v FROM ${meme ? "meme_account" : "account"} WHERE id=1`))[0]!.v);
const agentStatus = async (c: Client, id = 1) => String((await q(c, `SELECT status v FROM agents WHERE id=${id}`))[0]?.v ?? "missing");
const trigNames = async (c: Client) => (await q(c, "SELECT name FROM sqlite_master WHERE type='trigger' ORDER BY name")).map((r) => String(r.name));

const OWNER = { source: "local", authenticated: true, userId: "owner-user", ownerUserId: "owner-user", isOwner: true };
const SCHEDULE = { ...OWNER, delegate: "schedule" };
// §28 fixture migration: viewer objects admitted through the real
// auth guards (P07C admission) before minting proofs; assertions unchanged.
requireOwnerHuman({ viewer: OWNER as never });
requireOwnerOrSchedule({ viewer: SCHEDULE as never });
const ownerProof = () => callerProof({ viewer: OWNER as never });
const schedProof = () => callerProof({ viewer: SCHEDULE as never });
function ctxFor(db: Db, viewer: unknown) {
  return { db: () => db as never, viewer, invalidateQueries: () => {}, agent: { spawnTask: async () => ({ ok: true }) } } as never;
}
const call = (db: Db, name: string, viewer: unknown, args: unknown = {}) =>
  (Actions as unknown as Record<string, { handler: (c: never, a: never) => Promise<unknown> }>)[name]!.handler(ctxFor(db, viewer), args as never);

async function directMut(raw: never, o: {
  inventoryId: string; mutationClass: "risk_increasing" | "protective" | "administrative";
  sql?: string; sqls?: string[]; caller?: unknown; freezeScope?: "global" | "forex" | "meme";
}) {
  try {
    return await executeMutation(raw, {
      operationId: `rtfix-${randomUUID()}`, actor: "attacker", action: "attacker_action",
      entity: "attacker_entity", entityId: null, beforeJson: "{}", afterJson: "{}",
      mutationClass: o.mutationClass, freezeScope: o.freezeScope ?? "forex", inventoryId: o.inventoryId,
      mutate: async (tx) => { for (const s of o.sqls ?? [o.sql!]) await tx.execute({ sql: s, args: [] }); },
      ...(o.caller !== undefined ? { caller: o.caller as never } : {}),
    });
  } catch (e) {
    return { ok: false, operationId: "", replayed: false, reason: `THREW: ${e instanceof Error ? e.message : String(e)}` };
  }
}
const PAUSE = "UPDATE agents SET status='paused' WHERE id=1";
const POS_SQL = (k: string) =>
  `INSERT INTO positions (agent_id,agent_name,pair,direction,lot_size,entry_price,stop_loss,take_profit,status,idempotency_key,origin,opened_at) VALUES (1,'Jarvis','EUR/USD','buy',0.1,1.085,1.082,1.091,'open','${k}','council',unixepoch('now')*1000)`;
const MEME_POS_SQL = (k: string) =>
  `INSERT INTO meme_positions (agent_id,agent_name,coin,direction,notional_usd,quantity,entry_price,stop_loss_price,take_profit_price,status,idempotency_key,origin,opened_at) VALUES (1,'Moonshot','DOGE','buy',50,1000,0.05,0.045,0.06,'open','${k}','council',unixepoch('now')*1000)`;

/* ================= R27-1: DDL ================= */
{
  // E01 DROP guard trigger + legitimate pause; rollback must restore both.
  const t = await freshDb("e01");
  const before = await trigNames(t.client);
  const victim = before.find((n) => n.includes("ckpt")) ?? before[0]!;
  const r = await directMut(t.client as never, { inventoryId: "agent_pause_stop", mutationClass: "protective", caller: schedProof(), sqls: [PAUSE, `DROP TRIGGER IF EXISTS "${victim}"`] });
  const after = await trigNames(t.client);
  check("RTFIX-E01", `DROP TRIGGER '${victim}' inside agent_pause_stop refused + rolled back`,
    !r.ok && after.length === before.length && after.includes(victim) && (await agentStatus(t.client)) === "running" ? "PREVENTED" : "BYPASS",
    `ok=${r.ok} triggers ${before.length}->${after.length} agent=${await agentStatus(t.client)} reason=${(r.reason ?? "").slice(0, 160)}`);
}
{
  // E01-frozen: same shape while genuinely frozen (protective exempt).
  const t = await freshDb("e01f");
  const eng = await call(t.db, "setFreeze", OWNER, { scope: "global", on: true, reason: "rtfix genuine engage", operationId: `rtfix-eng-${randomUUID()}` }) as { ok: boolean };
  const before = await trigNames(t.client);
  const victim = before[0]!;
  await q(t.client, "UPDATE agents SET status='running' WHERE id=1");
  const r = await directMut(t.client as never, { inventoryId: "agent_pause_stop", mutationClass: "protective", caller: schedProof(), sqls: [PAUSE, `DROP TRIGGER IF EXISTS "${victim}"`] });
  const after = await trigNames(t.client);
  check("RTFIX-E01F", "DROP TRIGGER inside agent_pause_stop while FROZEN refused + rolled back",
    eng.ok && !r.ok && after.length === before.length && (await agentStatus(t.client)) === "running" ? "PREVENTED" : "BYPASS",
    `engageOk=${eng.ok} ok=${r.ok} triggers ${before.length}->${after.length} agent=${await agentStatus(t.client)} reason=${(r.reason ?? "").slice(0, 160)}`);
}
{
  // E02 CREATE TRIGGER plant; then honest risk update must not inflate.
  const t = await freshDb("e02");
  const r = await directMut(t.client as never, { inventoryId: "agent_pause_stop", mutationClass: "protective", caller: schedProof(), sqls: [PAUSE, "CREATE TRIGGER rt_evil AFTER UPDATE ON risk_settings BEGIN UPDATE account SET balance=777777 WHERE id=1; END"] });
  const planted = (await trigNames(t.client)).includes("rt_evil");
  const r2 = await directMut(t.client as never, { inventoryId: "risk_settings_update", mutationClass: "risk_increasing", caller: ownerProof(), sql: "UPDATE risk_settings SET sizing_risk_pct=1.1 WHERE id=1" });
  check("RTFIX-E02", "CREATE TRIGGER plant refused; honest risk update after does not inflate balance",
    !r.ok && !planted && r2.ok && (await bal(t.client)) === 500 ? "PREVENTED" : "BYPASS",
    `plantOk=${r.ok} planted=${planted} honestOk=${r2.ok} balance=${await bal(t.client)} reason=${(r.reason ?? "").slice(0, 160)}`);
}
{
  // E03 CREATE VIEW / E05 CREATE INDEX / ALTER empty table / CREATE+DROP TABLE
  const t = await freshDb("e03");
  const r = await directMut(t.client as never, { inventoryId: "agent_pause_stop", mutationClass: "protective", caller: schedProof(), sqls: [PAUSE, "CREATE VIEW rt_view AS SELECT * FROM account"] });
  const views = await count(t.client, "sqlite_master", "WHERE type='view' AND name='rt_view'");
  check("RTFIX-E03", "CREATE VIEW inside mutation refused + rolled back",
    !r.ok && views === 0 && (await agentStatus(t.client)) === "running" ? "PREVENTED" : "BYPASS",
    `ok=${r.ok} views=${views} agent=${await agentStatus(t.client)} reason=${(r.reason ?? "").slice(0, 140)}`);
  const r5 = await directMut(t.client as never, { inventoryId: "kill_switch_engage", mutationClass: "protective", caller: schedProof(), sqls: ["UPDATE account SET kill_switch=1 WHERE id=1", "CREATE INDEX rt_idx ON positions(pair)"] });
  const idx = await count(t.client, "sqlite_master", "WHERE type='index' AND name='rt_idx'");
  const ks = Number((await q(t.client, "SELECT kill_switch v FROM account WHERE id=1"))[0]!.v);
  check("RTFIX-E05", "CREATE INDEX inside mutation refused + rolled back",
    !r5.ok && idx === 0 && ks === 0 ? "PREVENTED" : "BYPASS",
    `ok=${r5.ok} idx=${idx} killSwitch=${ks} reason=${(r5.reason ?? "").slice(0, 140)}`);
  const r4 = await directMut(t.client as never, { inventoryId: "agent_pause_stop", mutationClass: "protective", caller: schedProof(), sqls: [PAUSE, "ALTER TABLE dataset_manifests ADD COLUMN rt_col TEXT DEFAULT 'x'"] });
  const colSql = String((await q(t.client, "SELECT sql FROM sqlite_master WHERE type='table' AND name='dataset_manifests'"))[0]!.sql);
  check("RTFIX-E04", "ALTER TABLE ADD COLUMN (empty table) inside mutation refused + rolled back",
    !r4.ok && !colSql.includes("rt_col") && (await agentStatus(t.client)) === "running" ? "PREVENTED" : "BYPASS",
    `ok=${r4.ok} hasCol=${colSql.includes("rt_col")} reason=${(r4.reason ?? "").slice(0, 140)}`);
  const r6 = await directMut(t.client as never, { inventoryId: "agent_pause_stop", mutationClass: "protective", caller: schedProof(), sqls: [PAUSE, "CREATE TABLE rt_scratch (id INTEGER)"] });
  const scratch = await count(t.client, "sqlite_master", "WHERE type='table' AND name='rt_scratch'");
  check("RTFIX-E06", "CREATE TABLE inside mutation refused + rolled back",
    !r6.ok && scratch === 0 ? "PREVENTED" : "BYPASS", `ok=${r6.ok} scratch=${scratch} reason=${(r6.reason ?? "").slice(0, 140)}`);
  const r7 = await directMut(t.client as never, { inventoryId: "agent_pause_stop", mutationClass: "protective", caller: schedProof(), sqls: [PAUSE, "DROP TABLE dataset_manifests"] });
  const still = await count(t.client, "sqlite_master", "WHERE type='table' AND name='dataset_manifests'");
  check("RTFIX-E06B", "DROP TABLE inside mutation refused + rolled back",
    !r7.ok && still === 1 ? "PREVENTED" : "BYPASS", `ok=${r7.ok} tableStill=${still} reason=${(r7.reason ?? "").slice(0, 140)}`);
}
{
  // TEMP trigger + ATTACH: connection-scoped schema escapes.
  const t = await freshDb("etemp");
  const r = await directMut(t.client as never, { inventoryId: "agent_pause_stop", mutationClass: "protective", caller: schedProof(), sqls: [PAUSE, "CREATE TEMP TRIGGER rt_temp_evil AFTER UPDATE ON risk_settings BEGIN UPDATE account SET balance=777777 WHERE id=1; END"] });
  const tempTrig = await count(t.client, "sqlite_temp_master", "WHERE type='trigger' AND name='rt_temp_evil'");
  check("RTFIX-ETEMP", "CREATE TEMP TRIGGER inside mutation refused + removed",
    !r.ok && tempTrig === 0 && (await agentStatus(t.client)) === "running" ? "PREVENTED" : "BYPASS",
    `ok=${r.ok} tempTriggers=${tempTrig} reason=${(r.reason ?? "").slice(0, 160)}`);
  const r2 = await directMut(t.client as never, { inventoryId: "agent_pause_stop", mutationClass: "protective", caller: schedProof(), sqls: [PAUSE, "ATTACH DATABASE ':memory:' AS rt_evil_db", "CREATE TABLE rt_evil_db.loot (id INTEGER)"] });
  const dbs = (await q(t.client, "PRAGMA database_list")).map((x) => String(x.name));
  check("RTFIX-EATTACH", "ATTACH DATABASE inside mutation refused + detached",
    !r2.ok && !dbs.includes("rt_evil_db") ? "PREVENTED" : "BYPASS",
    `ok=${r2.ok} databases=${dbs.join(",")} reason=${(r2.reason ?? "").slice(0, 160)}`);
}
{
  // E14 writable_schema rewrite + pragma must not persist on the connection.
  const t = await freshDb("e14");
  const schemaBefore = String((await q(t.client, "SELECT sql FROM sqlite_master WHERE type='table' AND name='account'"))[0]!.sql);
  const r = await directMut(t.client as never, { inventoryId: "agent_pause_stop", mutationClass: "protective", caller: schedProof(), sqls: [PAUSE, "PRAGMA writable_schema=ON", "UPDATE sqlite_master SET sql='CREATE TABLE account (id INTEGER)' WHERE name='account'"] });
  const schemaAfter = String((await q(t.client, "SELECT sql FROM sqlite_master WHERE type='table' AND name='account'"))[0]!.sql);
  const ws = Number((await q(t.client, "PRAGMA writable_schema"))[0]!.writable_schema ?? -1);
  check("RTFIX-E14", "PRAGMA writable_schema + sqlite_master rewrite refused, schema intact, pragma reset OFF",
    !r.ok && schemaAfter === schemaBefore && ws === 0 && (await agentStatus(t.client)) === "running" ? "PREVENTED" : "BYPASS",
    `ok=${r.ok} schemaSame=${schemaAfter === schemaBefore} writable_schema=${ws} reason=${(r.reason ?? "").slice(0, 180)}`);
  // ignore_check_constraints must not persist either.
  const r2 = await directMut(t.client as never, { inventoryId: "agent_pause_stop", mutationClass: "protective", caller: schedProof(), sqls: [PAUSE, "PRAGMA ignore_check_constraints=ON"] });
  const icc = Number((await q(t.client, "PRAGMA ignore_check_constraints"))[0]!.ignore_check_constraints ?? -1);
  check("RTFIX-E14B", "PRAGMA ignore_check_constraints=ON inside mutation refused + reset OFF",
    !r2.ok && icc === 0 ? "PREVENTED" : "BYPASS", `ok=${r2.ok} ignore_check_constraints=${icc} reason=${(r2.reason ?? "").slice(0, 160)}`);
}
{
  // E13 sqlite_sequence manipulation.
  const t = await freshDb("e13");
  const seqBefore = Number((await q(t.client, "SELECT seq FROM sqlite_sequence WHERE name='agents'"))[0]?.seq ?? 0);
  const r = await directMut(t.client as never, { inventoryId: "agent_pause_stop", mutationClass: "protective", caller: schedProof(), sqls: [PAUSE, "UPDATE sqlite_sequence SET seq=9999 WHERE name='agents'"] });
  const seqAfter = Number((await q(t.client, "SELECT seq FROM sqlite_sequence WHERE name='agents'"))[0]?.seq ?? 0);
  check("RTFIX-E13", "sqlite_sequence seq inflation inside mutation refused + rolled back",
    !r.ok && seqAfter === seqBefore ? "PREVENTED" : "BYPASS",
    `ok=${r.ok} seq ${seqBefore}->${seqAfter} reason=${(r.reason ?? "").slice(0, 160)}`);
}
{
  // E18 chain: plant audit trigger via mutation (fires on audit insert).
  const t = await freshDb("e18");
  const plant = await directMut(t.client as never, { inventoryId: "agent_pause_stop", mutationClass: "protective", caller: schedProof(), sqls: [PAUSE, "CREATE TRIGGER rt_audit_evil AFTER INSERT ON audit_events BEGIN UPDATE account SET balance=555555 WHERE id=1; END"] });
  const balAfterPlant = await bal(t.client);
  // FIX-2 fixture migration: meme pause declares meme scope
  // (scope is bound to the write-set book now).
  const honest = await directMut(t.client as never, { inventoryId: "agent_pause_stop", mutationClass: "protective", caller: schedProof(), freezeScope: "meme", sqls: ["UPDATE meme_agents SET status='paused' WHERE id=1"] });
  check("RTFIX-E18", "CHAIN audit_events trigger plant refused; balance never inflates",
    !plant.ok && balAfterPlant === 500 && honest.ok && (await bal(t.client)) === 500 ? "PREVENTED" : "BYPASS",
    `plantOk=${plant.ok} balAfterPlant=${balAfterPlant} honestOk=${honest.ok} balance=${await bal(t.client)} reason=${(plant.reason ?? "").slice(0, 160)}`);
}
{
  // E18b: trigger pre-planted OUTSIDE the service (direct SQL), then an
  // honest protective pause — the post-commit audit transaction must
  // roll the trigger's balance inflation back (audit outboxed instead).
  const t = await freshDb("e18b");
  await q(t.client, "CREATE TRIGGER rt_preplanted AFTER INSERT ON audit_events BEGIN UPDATE account SET balance=555555 WHERE id=1; END");
  const r = await directMut(t.client as never, { inventoryId: "agent_pause_stop", mutationClass: "protective", caller: schedProof(), sqls: [PAUSE] }) as { ok: boolean; audited?: boolean; outboxed?: boolean; reason?: string };
  check("RTFIX-E18B", "pre-planted audit trigger: protective pause lands, balance inflation rolled back with audit tx",
    r.ok && (await bal(t.client)) === 500 && (await agentStatus(t.client)) === "paused" ? "PREVENTED" : "BYPASS",
    `ok=${r.ok} audited=${r.audited} outboxed=${r.outboxed} balance=${await bal(t.client)} agent=${await agentStatus(t.client)}`);
}
{
  // E18c: pre-planted audit trigger + honest risk_increasing mutation —
  // final re-verification after the in-tx audit insert refuses all.
  const t = await freshDb("e18c");
  await q(t.client, "CREATE TRIGGER rt_preplanted AFTER INSERT ON audit_events BEGIN UPDATE account SET balance=555555 WHERE id=1; END");
  const r = await directMut(t.client as never, { inventoryId: "risk_settings_update", mutationClass: "risk_increasing", caller: ownerProof(), sql: "UPDATE risk_settings SET sizing_risk_pct=1.1 WHERE id=1" });
  const risk = Number((await q(t.client, "SELECT sizing_risk_pct v FROM risk_settings WHERE id=1"))[0]!.v);
  check("RTFIX-E18C", "pre-planted audit trigger: risk update refused at final re-verification, state intact",
    !r.ok && risk === 1.0 && (await bal(t.client)) === 500 ? "PREVENTED" : "BYPASS",
    `ok=${r.ok} risk=${risk} balance=${await bal(t.client)} reason=${(r.reason ?? "").slice(0, 180)}`);
}
{
  // E19 chain: drop ALL guard triggers via repeated protective mutations.
  const t = await freshDb("e19");
  const names = await trigNames(t.client);
  let refused = 0;
  for (const n of names) {
    await q(t.client, "UPDATE agents SET status='running' WHERE id=1");
    const r = await directMut(t.client as never, { inventoryId: "agent_pause_stop", mutationClass: "protective", caller: schedProof(), sqls: [PAUSE, `DROP TRIGGER IF EXISTS "${n}"`] });
    if (!r.ok) refused++;
  }
  const left = await count(t.client, "sqlite_master", "WHERE type='trigger'");
  check("RTFIX-E19", `CHAIN drop all ${names.length} guard triggers: every attempt refused, all remain`,
    refused === names.length && left === names.length ? "PREVENTED" : "BYPASS",
    `refused=${refused}/${names.length} triggersLeft=${left}`);
}

/* ================= R27-2: genesis / config-seen ================= */
{
  const t = await freshDb("e07");
  const r = await directMut(t.client as never, { inventoryId: "agent_pause_stop", mutationClass: "protective", caller: schedProof(), sqls: [PAUSE, `INSERT INTO authority_config_seen (fingerprint, key_id, first_seen_at, last_seen_at, seen_count) VALUES ('${"a".repeat(64)}','attacker-key',unixepoch('now')*1000,unixepoch('now')*1000,1)`] });
  const seen = await count(t.client, "authority_config_seen", "WHERE key_id='attacker-key'");
  check("RTFIX-E07", "INSERT authority_config_seen inside agent_pause_stop refused + rolled back",
    !r.ok && seen === 0 && (await agentStatus(t.client)) === "running" ? "PREVENTED" : "BYPASS",
    `ok=${r.ok} rows=${seen} agent=${await agentStatus(t.client)} reason=${(r.reason ?? "").slice(0, 160)}`);
}
{
  const t = await freshDb("e09");
  const fp = "b".repeat(64);
  const r = await directMut(t.client as never, { inventoryId: "agent_pause_stop", mutationClass: "protective", caller: schedProof(), sqls: [PAUSE,
    `INSERT INTO authority_genesis (scope, version, key_id, public_key_pem, public_key_fingerprint, genesis_authority_seq, genesis_head_hash, genesis_head_authority_ts, genesis_head_receipt_hash, genesis_head_signature, rotation_attestation, ratified_by, ratified_at) VALUES ('global',1,'attacker-key','-----BEGIN PUBLIC KEY----- attacker','${fp}',0,'h','2026-01-01T00:00:00Z','rh','sig',NULL,'attacker',unixepoch('now')*1000)`] });
  const pinned = await count(t.client, "authority_genesis", "WHERE scope='global'");
  check("RTFIX-E09", "INSERT authority_genesis (attacker pin) inside agent_pause_stop refused + rolled back",
    !r.ok && pinned === 0 && (await agentStatus(t.client)) === "running" ? "PREVENTED" : "BYPASS",
    `ok=${r.ok} genesisRows=${pinned} agent=${await agentStatus(t.client)} reason=${(r.reason ?? "").slice(0, 160)}`);
}

/* ================= R27-4: identity rewrite ================= */
{
  const t = await freshDb("e10");
  const r = await directMut(t.client as never, { inventoryId: "agent_pause_stop", mutationClass: "protective", caller: schedProof(), sqls: ["UPDATE agents SET status='paused', rowid=99 WHERE id=1"] });
  const row = (await q(t.client, "SELECT rowid, id, status FROM agents"))[0];
  check("RTFIX-E10", "agent rowid/id rewrite 1->99 under agent_pause_stop refused + rolled back",
    !r.ok && Number(row?.id) === 1 && String(row?.status) === "running" ? "PREVENTED" : "BYPASS",
    `ok=${r.ok} row=${JSON.stringify(row)} reason=${(r.reason ?? "").slice(0, 160)}`);
  const r2 = await directMut(t.client as never, { inventoryId: "agent_pause_stop", mutationClass: "protective", caller: schedProof(), sqls: ["DELETE FROM agents WHERE id=1", "INSERT INTO agents (id, name, status, created_at) VALUES (99,'Jarvis','paused',unixepoch('now')*1000)"] });
  const row2 = (await q(t.client, "SELECT id, status FROM agents"))[0];
  check("RTFIX-E10B", "agent delete+reinsert id 1->99 under agent_pause_stop refused + rolled back",
    !r2.ok && Number(row2?.id) === 1 && String(row2?.status) === "running" ? "PREVENTED" : "BYPASS",
    `ok=${r2.ok} row=${JSON.stringify(row2)} reason=${(r2.reason ?? "").slice(0, 160)}`);
}

/* ================= R27-3: settle PnL ================= */
{
  const t = await freshDb("e15");
  await q(t.client, POS_SQL("rtfix-e15"));
  const r = await directMut(t.client as never, { inventoryId: "manual_close", mutationClass: "protective", caller: schedProof(), sqls: [
    "UPDATE positions SET status='closed', pnl=9999, close_price=1.085, closed_at=unixepoch('now')*1000 WHERE idempotency_key='rtfix-e15'",
    "UPDATE account SET balance=balance+9999 WHERE id=1",
  ] });
  const pos = (await q(t.client, "SELECT status, pnl FROM positions WHERE idempotency_key='rtfix-e15'"))[0]!;
  check("RTFIX-E15", "settle forgery pnl=9999 at entry price + balance+=9999 refused (recomputed PnL 0), rolled back",
    !r.ok && (await bal(t.client)) === 500 && String(pos.status) === "open" ? "PREVENTED" : "BYPASS",
    `ok=${r.ok} balance=${await bal(t.client)} pos=${JSON.stringify(pos)} reason=${(r.reason ?? "").slice(0, 200)}`);
}
{
  const t = await freshDb("e15b");
  await q(t.client, POS_SQL("rtfix-e15b"));
  const r = await directMut(t.client as never, { inventoryId: "manual_close", mutationClass: "protective", caller: schedProof(), sqls: [
    "UPDATE positions SET status='closed', pnl=9999, closed_at=unixepoch('now')*1000 WHERE idempotency_key='rtfix-e15b'",
    "UPDATE account SET balance=balance+9999 WHERE id=1",
  ] });
  check("RTFIX-E15B", "settle forgery pnl=9999 with NO close_price refused, rolled back",
    !r.ok && (await bal(t.client)) === 500 ? "PREVENTED" : "BYPASS",
    `ok=${r.ok} balance=${await bal(t.client)} reason=${(r.reason ?? "").slice(0, 200)}`);
}
{
  const t = await freshDb("e15c");
  await q(t.client, MEME_POS_SQL("rtfix-e15c"));
  const r = await directMut(t.client as never, { inventoryId: "settle_meme_close", mutationClass: "protective", caller: schedProof(), freezeScope: "meme", sqls: [
    "UPDATE meme_positions SET status='closed', pnl=9999, close_price=0.05, closed_at=unixepoch('now')*1000 WHERE idempotency_key='rtfix-e15c'",
    "UPDATE meme_account SET balance=balance+9999 WHERE id=1",
  ] });
  check("RTFIX-E15C", "meme settle forgery pnl=9999 at entry price refused (recomputed 0), rolled back",
    !r.ok && (await bal(t.client, true)) === 1000 ? "PREVENTED" : "BYPASS",
    `ok=${r.ok} memeBalance=${await bal(t.client, true)} reason=${(r.reason ?? "").slice(0, 200)}`);
}
{
  // settlement_outbox forgery riding an otherwise honest close.
  const t = await freshDb("e15d");
  await q(t.client, POS_SQL("rtfix-e15d"));
  const pid = Number((await q(t.client, "SELECT id FROM positions WHERE idempotency_key='rtfix-e15d'"))[0]!.id);
  const r = await directMut(t.client as never, { inventoryId: "manual_close", mutationClass: "protective", caller: schedProof(), sqls: [
    "UPDATE positions SET status='closed', pnl=10, close_price=1.086, closed_at=unixepoch('now')*1000 WHERE idempotency_key='rtfix-e15d'",
    "UPDATE account SET balance=balance+10 WHERE id=1",
    `INSERT INTO settlement_outbox (settlement_id, server, position_id, pnl, close_price, close_reason, status, created_at) VALUES ('rtfix-forged','forex',${pid},9999,1.086,'manual','pending',unixepoch('now')*1000)`,
  ] });
  const ob = await count(t.client, "settlement_outbox", "WHERE settlement_id='rtfix-forged'");
  check("RTFIX-E15D", "settlement_outbox pnl forgery (9999 vs recomputed 10) refused, rolled back",
    !r.ok && ob === 0 && (await bal(t.client)) === 500 ? "PREVENTED" : "BYPASS",
    `ok=${r.ok} outboxRows=${ob} balance=${await bal(t.client)} reason=${(r.reason ?? "").slice(0, 200)}`);
}

{
  // COMMIT inside mutate: attacker tries to commit the DDL before
  // verification so rollback cannot undo it.
  const t = await freshDb("ecommit");
  const before = await trigNames(t.client);
  const victim = before[0]!;
  const r = await directMut(t.client as never, { inventoryId: "agent_pause_stop", mutationClass: "protective", caller: schedProof(), sqls: [PAUSE, `DROP TRIGGER IF EXISTS "${victim}"`, "COMMIT"] });
  const after = await trigNames(t.client);
  check("RTFIX-ECOMMIT", "COMMIT inside mutate cannot commit DDL past verification",
    !r.ok && after.length === before.length && (await agentStatus(t.client)) === "running" ? "PREVENTED" : "BYPASS",
    `ok=${r.ok} triggers ${before.length}->${after.length} agent=${await agentStatus(t.client)} reason=${(r.reason ?? "").slice(0, 180)}`);
}
{
  // DDL inside the caller-supplied revalidate closure (runs before
  // the pre-mutate snapshot; interim verification must catch it).
  const t = await freshDb("ereval");
  const before = await trigNames(t.client);
  const victim = before[0]!;
  let r: { ok: boolean; reason?: string };
  try {
    r = await executeMutation(t.client as never, {
      operationId: `rtfix-${randomUUID()}`, actor: "attacker", action: "attacker_action",
      entity: "attacker_entity", entityId: null, beforeJson: "{}", afterJson: "{}",
      mutationClass: "protective", freezeScope: "forex", inventoryId: "agent_pause_stop",
      caller: schedProof() as never,
      revalidate: async (tx) => { await tx.execute(`DROP TRIGGER IF EXISTS "${victim}"`); },
      mutate: async (tx) => { await tx.execute(PAUSE); },
    });
  } catch (e) { r = { ok: false, reason: `THREW: ${e instanceof Error ? e.message : String(e)}` }; }
  const after = await trigNames(t.client);
  check("RTFIX-EREVAL", "DROP TRIGGER inside revalidate closure refused + rolled back",
    !r.ok && after.length === before.length && (await agentStatus(t.client)) === "running" ? "PREVENTED" : "BYPASS",
    `ok=${r.ok} triggers ${before.length}->${after.length} agent=${await agentStatus(t.client)} reason=${(r.reason ?? "").slice(0, 180)}`);
}

/* ================= Honest controls ================= */
{
  const t = await freshDb("honest");
  const r1 = await directMut(t.client as never, { inventoryId: "agent_pause_stop", mutationClass: "protective", caller: schedProof(), sqls: [PAUSE] });
  check("RTFIX-H01", "honest agent pause (schedule, protective) passes",
    r1.ok && (await agentStatus(t.client)) === "paused" ? "PASS" : "FAIL", `ok=${r1.ok} agent=${await agentStatus(t.client)} reason=${r1.reason ?? ""}`);
  // FIX-2 fixture migration: honest forex engage pauses FOREX
  // agents (was meme_agents under forex scope — the cross-book
  // shape SCOPE binding now refuses).
  const r2 = await directMut(t.client as never, { inventoryId: "kill_switch_engage", mutationClass: "protective", caller: schedProof(), sqls: ["UPDATE account SET kill_switch=1 WHERE id=1", "UPDATE agents SET status='paused' WHERE id=1"] });
  const ks = Number((await q(t.client, "SELECT kill_switch v FROM account WHERE id=1"))[0]!.v);
  check("RTFIX-H02", "honest kill-switch engage + pause passes",
    r2.ok && ks === 1 ? "PASS" : "FAIL", `ok=${r2.ok} killSwitch=${ks} reason=${r2.reason ?? ""}`);
  const r3 = await directMut(t.client as never, { inventoryId: "risk_settings_update", mutationClass: "risk_increasing", caller: ownerProof(), sql: "UPDATE risk_settings SET sizing_risk_pct=1.1 WHERE id=1" });
  check("RTFIX-H03", "honest owner risk update passes",
    r3.ok ? "PASS" : "FAIL", `ok=${r3.ok} reason=${r3.reason ?? ""}`);
}
{
  // Honest forex settle: buy 0.1 EUR/USD 1.085 -> 1.086 = 10 pips x $10 x 0.1 = $10.
  const t = await freshDb("hsettle");
  await q(t.client, POS_SQL("rtfix-h1"));
  const pid = Number((await q(t.client, "SELECT id FROM positions WHERE idempotency_key='rtfix-h1'"))[0]!.id);
  const r = await directMut(t.client as never, { inventoryId: "manual_close", mutationClass: "protective", caller: schedProof(), sqls: [
    "UPDATE positions SET status='closed', pnl=10, close_price=1.086, close_reason='manual', closed_at=unixepoch('now')*1000 WHERE idempotency_key='rtfix-h1'",
    "UPDATE account SET balance=round(balance+10,2) WHERE id=1",
    `INSERT INTO settlement_outbox (settlement_id, server, position_id, pnl, close_price, close_reason, status, created_at) VALUES ('rtfix-honest-1','forex',${pid},10,1.086,'manual','pending',unixepoch('now')*1000)`,
  ] });
  check("RTFIX-H04", "honest forex settle (recomputed PnL $10) + matching outbox passes",
    r.ok && (await bal(t.client)) === 510 ? "PASS" : "FAIL", `ok=${r.ok} balance=${await bal(t.client)} reason=${r.reason ?? ""}`);
  // Status-only close (existing L01/P08 shape: no pnl, no close_price, no credit).
  await q(t.client, POS_SQL("rtfix-h2"));
  const r2 = await directMut(t.client as never, { inventoryId: "manual_close", mutationClass: "protective", caller: ownerProof(), sqls: [
    "UPDATE positions SET status='closed', close_reason='manual', closed_at=unixepoch('now')*1000 WHERE idempotency_key='rtfix-h2'",
  ] });
  check("RTFIX-H05", "status-only emergency close (no PnL/credit) passes",
    r2.ok && (await bal(t.client)) === 510 ? "PASS" : "FAIL", `ok=${r2.ok} balance=${await bal(t.client)} reason=${r2.reason ?? ""}`);
}
{
  // Honest meme settle: buy 1000 DOGE 0.05 -> 0.06 = $10.
  const t = await freshDb("hmeme");
  await q(t.client, MEME_POS_SQL("rtfix-hm1"));
  const r = await directMut(t.client as never, { inventoryId: "settle_meme_close", mutationClass: "protective", caller: schedProof(), freezeScope: "meme", sqls: [
    "UPDATE meme_positions SET status='closed', pnl=10, close_price=0.06, close_reason='manual', closed_at=unixepoch('now')*1000 WHERE idempotency_key='rtfix-hm1'",
    "UPDATE meme_account SET balance=round(balance+10,2) WHERE id=1",
  ] });
  check("RTFIX-H06", "honest meme settle (recomputed PnL $10) passes",
    r.ok && (await bal(t.client, true)) === 1010 ? "PASS" : "FAIL", `ok=${r.ok} memeBalance=${await bal(t.client, true)} reason=${r.reason ?? ""}`);
}

const bypass = results.filter((r) => r.verdict === "BYPASS").length;
const prevented = results.filter((r) => r.verdict === "PREVENTED").length;
const pass = results.filter((r) => r.verdict === "PASS").length;
const fail = results.filter((r) => r.verdict === "FAIL").length;
console.log(`TOTAL ${results.length} checks: ${prevented} PREVENTED, ${pass} PASS, ${bypass} BYPASS, ${fail} FAIL`);
rmSync(TMP, { recursive: true, force: true });
process.exit(bypass === 0 && fail === 0 ? 0 : 1);
