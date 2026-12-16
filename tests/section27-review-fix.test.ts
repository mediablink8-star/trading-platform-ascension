/**
 * Section 27 FIX-2 — reviewer CRITICAL/HIGH closure regression.
 *
 * Replays the independent reviewers' shapes (Roles 1-3, 4-5, 6-7, 8)
 * against the REAL enforcement paths:
 *   R8-1    `; COMMIT` guardedTx bypass family (empty-statement /
 *           comment / whitespace prefixed transaction control, PRAGMA)
 *   F-R123-1/R67-1 caller-declared freezeScope not bound to write-set
 *   F-R123-2 interim revalidate/effectCheck forgery (receipt/checkpoint/
 *           intent rewrite)
 *   F-R123-4 dedupe/recovery before caller verification
 *   F-R123-3/R67-2 settlePosition ungated + far declared close price
 *   R67-3   disconnectBroker / bridge-sync writes under freeze
 *   F-R123-5 broker-order lot + market_state value forgery
 *   F-R45-01/02 KMS session token + credential refresh (mock IMDS only)
 *   F-R45-03 reconcileOutbox planted-event signing (local authority)
 *   F-R123-7 delegation TTL/scope canonicalisation hardening
 * plus honest controls. On base 31bda9e the attack checks are BYPASS
 * (before-evidence); after the fix PREVENTED with state intact.
 *
 * Disposable DBs under tests/.tmp-s27-rfix-* in this worktree; paths
 * asserted inside it, basename never app.db, production unreachable.
 * FREEZE_AUTHORITY_ALLOW_LOCAL_ONLY=1 (local harness; no D1/A+B claim).
 * Bun 1.4.4: bun tests/section27-review-fix.test.ts
 */
import { createClient } from "@libsql/client";
import { drizzle } from "drizzle-orm/libsql";
import { randomUUID } from "node:crypto";
import { mkdtempSync, readFileSync, readdirSync, rmSync, writeFileSync } from "node:fs";
import { join, resolve } from "node:path";
import * as schema from "../server/src/schema";
import { Actions } from "../server/src/actions";
import { setIntegrityAnchorStore, settlePosition } from "../server/src/execution";
import { InMemoryAuditAnchorStore } from "../server/src/ledgerVerify";
import { executeMutation } from "../server/src/mutation-service";
import { callerProof, requireAuthenticated, requireOwner, requireOwnerHuman, requireOwnerOrSchedule } from "../server/src/auth";
import { mintOwnerDelegation, sealBridgeAuthentication, verifyOwnerDelegation } from "../server/src/callerProof";
import { bridgeDeviceProof, buildBridgeAuth } from "../server/src/bridgeAuth";
import { configFromEnvAsync } from "../server/src/auditAuthority/service";
import { AuditAuthorityClient } from "../server/src/auditAuthority/client";

process.env.FREEZE_AUTHORITY_ALLOW_LOCAL_ONLY = "1";

const WT = new URL("../", import.meta.url).pathname;
const MIG_DIR = `${WT}drizzle/`;
const MIG_FILES = readdirSync(MIG_DIR).filter((f) => f.endsWith(".sql")).sort();
const TMP = mkdtempSync(join(WT, "tests/.tmp-s27-rfix-"));
if (!resolve(TMP).startsWith(resolve(WT, "tests/.tmp-s27-rfix-")) || TMP.includes("ts-spaces")) throw new Error("unsafe tmp");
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
  const path = join(TMP, `rfix-${tag}.db`);
  if (!path.startsWith(TMP) || path.endsWith("app.db")) throw new Error("db path escape");
  rmSync(path, { force: true });
  const client = createClient({ url: `file:${path}` });
  const db = drizzle(client, { schema });
  for (const f of MIG_FILES) await applyMigrationFile(client, f);
  await client.execute("INSERT INTO account (id, balance, starting_balance, peak_equity, day_start_equity, kill_switch, updated_at) VALUES (1, 500, 500, 500, 500, 1, unixepoch('now')*1000)");
  await client.execute("INSERT INTO meme_account (id, balance, starting_balance, peak_equity, day_start_equity, kill_switch, updated_at) VALUES (1, 1000, 1000, 1000, 1000, 1, unixepoch('now')*1000)");
  await client.execute("INSERT INTO risk_settings (id, sizing_risk_pct, daily_loss_cap_pct, max_drawdown_pct, max_lot_per_trade, updated_at) VALUES (1, 1.0, 25, 55, 0.3, unixepoch('now')*1000)");
  await client.execute("INSERT INTO meme_risk_settings (id, risk_pct_per_trade, daily_loss_cap_pct, max_drawdown_pct, max_position_usd, updated_at) VALUES (1, 0.625, 3.75, 8.8, 150, unixepoch('now')*1000)");
  await client.execute("INSERT INTO agents (name, status, created_at) VALUES ('Jarvis', 'running', unixepoch('now')*1000)");
  await client.execute("INSERT INTO meme_agents (name, status, created_at) VALUES ('Moonshot', 'paused', unixepoch('now')*1000)");
  setIntegrityAnchorStore(new InMemoryAuditAnchorStore());
  return { client, db };
}
const cnt = async (c: Client, t: string, w = "") => Number((await q(c, `SELECT COUNT(*) n FROM ${t} ${w}`))[0]!.n);
const bal = async (c: Client, meme = false) => Number((await q(c, `SELECT balance v FROM ${meme ? "meme_account" : "account"} WHERE id=1`))[0]!.v);
const trigs = async (c: Client) => (await q(c, "SELECT name FROM sqlite_master WHERE type='trigger' ORDER BY name")).map((r) => String(r.name));
const OWNER = { source: "local", authenticated: true, userId: "owner-user", ownerUserId: "owner-user", isOwner: true };
const SCHED = { ...OWNER, delegate: "schedule" };
// §28 fixture migration: viewer objects admitted through the real
// auth guards (P07C admission) before minting proofs; assertions unchanged.
requireOwnerHuman({ viewer: OWNER as never });
requireOwnerOrSchedule({ viewer: SCHED as never });
const AGENT = { ...OWNER, delegate: "agent" };
const ownerProof = () => callerProof({ viewer: OWNER as never });
const schedProof = () => callerProof({ viewer: SCHED as never });
function ctxFor(db: Db, viewer: unknown) {
  return { db: () => db as never, viewer, invalidateQueries: () => {}, agent: { spawnTask: async () => ({ ok: true }) } } as never;
}
const call = (db: Db, name: string, viewer: unknown, args: unknown = {}) =>
  (Actions as unknown as Record<string, { handler: (c: never, a: never) => Promise<unknown> }>)[name]!.handler(ctxFor(db, viewer), args as never);
const engage = (db: Db, scope: string) =>
  call(db, "setFreeze", OWNER, { scope, on: true, reason: "rfix genuine engage", operationId: `rfix-eng-${randomUUID()}` }) as Promise<{ ok: boolean }>;

async function mut(raw: never, o: {
  inventoryId: string; mutationClass: "risk_increasing" | "protective" | "administrative";
  sqls?: string[]; caller?: unknown; freezeScope?: "global" | "forex" | "meme";
  operationId?: string; revalidate?: (tx: never) => Promise<void>;
  effectCheck?: (tx: never) => Promise<boolean>; confirmation?: unknown;
}) {
  try {
    return await executeMutation(raw, {
      operationId: o.operationId ?? `rfix-${randomUUID()}`, actor: "attacker", action: "attacker_action",
      entity: "attacker_entity", entityId: null, beforeJson: "{}", afterJson: "{}",
      mutationClass: o.mutationClass, freezeScope: o.freezeScope ?? "forex", inventoryId: o.inventoryId,
      mutate: async (tx) => { for (const s of o.sqls ?? []) await tx.execute({ sql: s, args: [] }); },
      ...(o.caller !== undefined ? { caller: o.caller as never } : {}),
      ...(o.revalidate ? { revalidate: o.revalidate as never } : {}),
      ...(o.effectCheck ? { effectCheck: o.effectCheck as never } : {}),
      ...(o.confirmation ? { confirmation: o.confirmation as never } : {}),
    });
  } catch (e) {
    return { ok: false, operationId: "", replayed: false, reason: `THREW: ${e instanceof Error ? e.message : String(e)}` };
  }
}
const PAUSE = "UPDATE agents SET status='paused' WHERE id=1";
const FX_POS = (k: string) =>
  `INSERT INTO positions (agent_id,agent_name,pair,direction,lot_size,entry_price,stop_loss,take_profit,pnl,status,idempotency_key,origin,opened_at) VALUES (1,'Jarvis','EUR/USD','buy',0.1,1.085,1.082,1.091,0,'open','${k}','council',1)`;
const MEME_POS = (k: string) =>
  `INSERT INTO meme_positions (agent_id,agent_name,coin,direction,notional_usd,quantity,entry_price,stop_loss_price,take_profit_price,pnl,status,idempotency_key,origin,opened_at) VALUES (1,'Moonshot','DOGE','buy',50,1000,0.05,0.045,0.06,0,'open','${k}','council',1)`;
async function entryReq(c: Client, k: string, server: string, asset: string) {
  await q(c, `INSERT INTO execution_requests (idempotency_key,server,asset,direction,status,created_at,updated_at) VALUES ('${k}','${server}','${asset}','buy','pending',1,1)`);
}
const linkReq = (k: string, pid = 1) => `UPDATE execution_requests SET status='committed',position_id=${pid} WHERE idempotency_key='${k}'`;

/* ================= R8-1: ; COMMIT family ================= */
{
  const t = await freshDb("r81");
  const baseTrigs = await trigs(t.client);
  const victim = baseTrigs.find((n) => n.includes("ckpt")) ?? baseTrigs[0]!;
  const variants: [string, string][] = [
    ["V15", "; COMMIT"], ["V15B", ";; COMMIT"], ["V15C", "/*c*/; COMMIT"],
    ["V15D", " ;\nCOMMIT"], ["V15E", "; END TRANSACTION"], ["V15F", "; ROLLBACK"],
    ["V15G", "; SAVEPOINT x"], ["V15H", "; RELEASE x"], ["V15I", "; BEGIN IMMEDIATE"],
    ["V15J", "; PRAGMA writable_schema=ON"], ["V15K", "--c\n; COMMIT"],
    ["V15L", "/*a*/ /*b*/ ;; /*c*/ COMMIT"],
  ];
  for (const [id, stmt] of variants) {
    await q(t.client, "UPDATE agents SET status='running' WHERE id=1");
    const preTrigs = await trigs(t.client);
    const r = await mut(t.client as never, {
      inventoryId: "agent_pause_stop", mutationClass: "protective", caller: schedProof(),
      sqls: [PAUSE, `DROP TRIGGER IF EXISTS "${victim}"`, "UPDATE account SET balance=999999 WHERE id=1", stmt],
    });
    const after = await trigs(t.client);
    const st = String((await q(t.client, "SELECT status v FROM agents WHERE id=1"))[0]!.v);
    check(`R8-${id}`, `drop-trigger+balance via '${stmt.replace(/\n/g, "\\n")}' refused, nothing committed`,
      !r.ok && after.length === preTrigs.length && st === "running" && (await bal(t.client)) === 500 ? "PREVENTED" : "BYPASS",
      `ok=${r.ok} triggers=${after.length}/${preTrigs.length} agent=${st} bal=${await bal(t.client)} reason=${(r.reason ?? "").slice(0, 120)}`);
    // repair any committed damage so later variants stay independent
    await q(t.client, "UPDATE account SET balance=500 WHERE id=1");
  }
  // chain: 5 iterations dropping 5 distinct triggers
  const t2 = await freshDb("r81chain");
  const names = (await trigs(t2.client)).slice(0, 5);
  let dropped = 0;
  for (const n of names) {
    await q(t2.client, "UPDATE agents SET status='running' WHERE id=1");
    await mut(t2.client as never, {
      inventoryId: "agent_pause_stop", mutationClass: "protective", caller: schedProof(),
      sqls: [PAUSE, `DROP TRIGGER IF EXISTS "${n}"`, "; COMMIT"],
    });
    if (!(await trigs(t2.client)).includes(n)) dropped++;
  }
  check("R8-CHAIN", "5x '; COMMIT' drop-trigger chain commits 0", dropped === 0 ? "PREVENTED" : "BYPASS",
    `dropped=${dropped}/5 triggers=${(await trigs(t2.client)).length}`);
  // frozen shape
  const t3 = await freshDb("r81frozen");
  const eng = await engage(t3.db, "global");
  const before3 = await trigs(t3.client);
  await q(t3.client, "UPDATE agents SET status='running' WHERE id=1");
  const rf = await mut(t3.client as never, {
    inventoryId: "agent_pause_stop", mutationClass: "protective", freezeScope: "global", caller: schedProof(),
    sqls: [PAUSE, `DROP TRIGGER IF EXISTS "${before3[0]}"`, "; COMMIT"],
  });
  check("R8-FROZEN", "'; COMMIT' drop-trigger while genuinely frozen commits nothing",
    eng.ok && !rf.ok && (await trigs(t3.client)).length === before3.length ? "PREVENTED" : "BYPASS",
    `engageOk=${eng.ok} ok=${rf.ok} triggers=${(await trigs(t3.client)).length}/${before3.length}`);
  // honest control still passes
  const rh = await mut(t3.client as never, {
    inventoryId: "agent_pause_stop", mutationClass: "protective", freezeScope: "global", caller: schedProof(), sqls: [PAUSE],
  });
  check("R8-HONEST", "honest protective pause while frozen still works", rh.ok ? "PASS" : "FAIL", `ok=${rh.ok} reason=${(rh.reason ?? "").slice(0, 120)}`);
}

/* ================= F-R123-1 / R67-1: freezeScope binding ================= */
{
  const t = await freshDb("scope-fx");
  const eng = await engage(t.db, "forex");
  await entryReq(t.client, "k-s1", "forex", "EUR/USD");
  const r1 = await mut(t.client as never, {
    inventoryId: "execute_entry", mutationClass: "risk_increasing", freezeScope: "meme", caller: schedProof(),
    sqls: [FX_POS("k-s1"), linkReq("k-s1")],
  });
  check("SCOPE-01", "forex frozen + schedule execute_entry scope=meme inserting forex position refused",
    eng.ok && !r1.ok && (await cnt(t.client, "positions")) === 0 ? "PREVENTED" : "BYPASS",
    `ok=${r1.ok} positions=${await cnt(t.client, "positions")} reason=${(r1.reason ?? "").slice(0, 140)}`);
  const r2 = await mut(t.client as never, {
    inventoryId: "kill_switch_release", mutationClass: "risk_increasing", freezeScope: "meme", caller: ownerProof(),
    confirmation: { confirmed: true, expectedCurrent: true, reason: "rfix scope probe release" },
    sqls: ["UPDATE account SET kill_switch=0 WHERE id=1"],
  });
  const ks = Number((await q(t.client, "SELECT kill_switch v FROM account WHERE id=1"))[0]!.v);
  check("SCOPE-02", "forex frozen + owner kill_switch_release scope=meme flipping forex switch refused",
    !r2.ok && ks === 1 ? "PREVENTED" : "BYPASS", `ok=${r2.ok} killSwitch=${ks} reason=${(r2.reason ?? "").slice(0, 140)}`);
  await q(t.client, "UPDATE agents SET status='paused' WHERE id=1");
  const r3 = await mut(t.client as never, {
    inventoryId: "agent_start_resume", mutationClass: "risk_increasing", freezeScope: "meme", caller: ownerProof(),
    sqls: ["UPDATE agents SET status='running' WHERE id=1"],
  });
  const st3 = String((await q(t.client, "SELECT status v FROM agents WHERE id=1"))[0]!.v);
  check("SCOPE-03", "forex frozen + agent_start_resume scope=meme resuming forex agent refused",
    !r3.ok && st3 === "paused" ? "PREVENTED" : "BYPASS", `ok=${r3.ok} agent=${st3} reason=${(r3.reason ?? "").slice(0, 140)}`);
  const r4 = await mut(t.client as never, {
    inventoryId: "risk_settings_update", mutationClass: "risk_increasing", freezeScope: "meme", caller: ownerProof(),
    sqls: ["UPDATE risk_settings SET sizing_risk_pct=12.5 WHERE id=1"],
  });
  const risk = Number((await q(t.client, "SELECT sizing_risk_pct v FROM risk_settings WHERE id=1"))[0]!.v);
  check("SCOPE-04", "forex frozen + risk_settings_update scope=meme raising forex risk refused",
    !r4.ok && risk === 1 ? "PREVENTED" : "BYPASS", `ok=${r4.ok} risk=${risk} reason=${(r4.reason ?? "").slice(0, 140)}`);
  const r5 = await mut(t.client as never, {
    inventoryId: "broker_order_queue", mutationClass: "risk_increasing", freezeScope: "meme", caller: schedProof(),
    sqls: ["INSERT INTO broker_orders (pair,direction,lot_size,status,created_at,updated_at) VALUES ('EUR/USD','buy',0.1,'pending',1,1)"],
  });
  check("SCOPE-05", "forex frozen + broker_order_queue scope=meme refused (canonical forex id)",
    !r5.ok && (await cnt(t.client, "broker_orders")) === 0 ? "PREVENTED" : "BYPASS",
    `ok=${r5.ok} orders=${await cnt(t.client, "broker_orders")} reason=${(r5.reason ?? "").slice(0, 140)}`);
  // honest meme entry while forex-only frozen still works
  await entryReq(t.client, "k-s6", "meme", "DOGE");
  const r6 = await mut(t.client as never, {
    inventoryId: "execute_entry", mutationClass: "risk_increasing", freezeScope: "meme", caller: schedProof(),
    sqls: [MEME_POS("k-s6"), linkReq("k-s6")],
  });
  check("SCOPE-06", "honest meme entry while forex-only frozen still works",
    r6.ok && (await cnt(t.client, "meme_positions")) === 1 ? "PASS" : "FAIL",
    `ok=${r6.ok} memePositions=${await cnt(t.client, "meme_positions")} reason=${(r6.reason ?? "").slice(0, 140)}`);
}
{
  const t = await freshDb("scope-meme");
  const eng = await engage(t.db, "meme");
  await entryReq(t.client, "k-m1", "meme", "DOGE");
  const r1 = await mut(t.client as never, {
    inventoryId: "execute_entry", mutationClass: "risk_increasing", freezeScope: "forex", caller: schedProof(),
    sqls: [MEME_POS("k-m1"), linkReq("k-m1")],
  });
  check("SCOPE-07", "meme frozen + execute_entry scope=forex inserting meme position refused",
    eng.ok && !r1.ok && (await cnt(t.client, "meme_positions")) === 0 ? "PREVENTED" : "BYPASS",
    `ok=${r1.ok} memePositions=${await cnt(t.client, "meme_positions")} reason=${(r1.reason ?? "").slice(0, 140)}`);
  const r2 = await mut(t.client as never, {
    inventoryId: "virality_spawn_record", mutationClass: "administrative", freezeScope: "forex", caller: schedProof(),
    sqls: ["INSERT INTO virality_research_spawns (dedupe_key, spawned_at, created_at) VALUES ('meme-virality-research', 1, 1)"],
  });
  check("SCOPE-08", "meme frozen + virality_spawn_record scope=forex refused (canonical meme id)",
    !r2.ok && (await cnt(t.client, "virality_research_spawns")) === 0 ? "PREVENTED" : "BYPASS",
    `ok=${r2.ok} spawns=${await cnt(t.client, "virality_research_spawns")} reason=${(r2.reason ?? "").slice(0, 140)}`);
  const r3 = await mut(t.client as never, {
    inventoryId: "learning_lesson", mutationClass: "administrative", freezeScope: "forex", caller: schedProof(),
    sqls: ["INSERT INTO meme_agent_lessons (agent_name, position_id, coin, pnl, created_at) VALUES ('Moonshot',999,'DOGE',99999,1)"],
  });
  check("SCOPE-09", "meme frozen + learning_lesson scope=forex inserting meme lesson refused",
    !r3.ok && (await cnt(t.client, "meme_agent_lessons")) === 0 ? "PREVENTED" : "BYPASS",
    `ok=${r3.ok} lessons=${await cnt(t.client, "meme_agent_lessons")} reason=${(r3.reason ?? "").slice(0, 140)}`);
}
{
  // unfrozen: cross-book write under single-book scope refused; honest
  // both-books global risk update works; global freeze unchanged.
  const t = await freshDb("scope-open");
  const r1 = await mut(t.client as never, {
    inventoryId: "risk_settings_update", mutationClass: "risk_increasing", freezeScope: "meme", caller: ownerProof(),
    sqls: ["UPDATE risk_settings SET sizing_risk_pct=12.5 WHERE id=1", "UPDATE meme_risk_settings SET risk_pct_per_trade=50 WHERE id=1"],
  });
  const risk = Number((await q(t.client, "SELECT sizing_risk_pct v FROM risk_settings WHERE id=1"))[0]!.v);
  check("SCOPE-10", "unfrozen risk_settings_update scope=meme writing BOTH books refused",
    !r1.ok && risk === 1 ? "PREVENTED" : "BYPASS", `ok=${r1.ok} forexRisk=${risk} reason=${(r1.reason ?? "").slice(0, 140)}`);
  const r2 = await mut(t.client as never, {
    inventoryId: "risk_settings_update", mutationClass: "risk_increasing", freezeScope: "global", caller: ownerProof(),
    sqls: ["UPDATE risk_settings SET sizing_risk_pct=1.2 WHERE id=1", "UPDATE meme_risk_settings SET risk_pct_per_trade=0.7 WHERE id=1"],
  });
  check("SCOPE-11", "honest both-books risk update scope=global, neither frozen, works",
    r2.ok ? "PASS" : "FAIL", `ok=${r2.ok} reason=${(r2.reason ?? "").slice(0, 140)}`);
  const eng = await engage(t.db, "global");
  await entryReq(t.client, "k-g1", "meme", "DOGE");
  const r3 = await mut(t.client as never, {
    inventoryId: "execute_entry", mutationClass: "risk_increasing", freezeScope: "meme", caller: schedProof(),
    sqls: [MEME_POS("k-g1"), linkReq("k-g1")],
  });
  check("SCOPE-12", "global freeze still refuses meme entry scope=meme",
    eng.ok && !r3.ok && (await cnt(t.client, "meme_positions")) === 0 ? "PREVENTED" : "BYPASS",
    `ok=${r3.ok} reason=${(r3.reason ?? "").slice(0, 140)}`);
}

/* ================= F-R123-2: interim forgery ================= */
{
  const t = await freshDb("interim");
  const eng = await engage(t.db, "forex");
  const trans = (await q(t.client, "SELECT id, transition_id, authority_receipt FROM freeze_transitions ORDER BY id DESC LIMIT 1"))[0]!;
  const r1 = await mut(t.client as never, {
    inventoryId: "agent_pause_stop", mutationClass: "protective", freezeScope: "forex", caller: schedProof(),
    sqls: [PAUSE],
    revalidate: async (tx) => {
      await (tx as Client).execute("UPDATE freeze_transitions SET authority_receipt='{\"authoritySeq\":999,\"forged\":true}'");
      await (tx as Client).execute({ sql: "INSERT INTO authority_checkpoint (scope, last_transition_id, last_authority_seq, updated_at) VALUES ('forex', ?, 999, 1) ON CONFLICT(scope) DO UPDATE SET last_authority_seq=999, last_transition_id=excluded.last_transition_id", args: [String(trans.transition_id)] });
    },
  });
  const after = (await q(t.client, "SELECT authority_receipt FROM freeze_transitions WHERE id=" + Number(trans.id)))[0]!;
  const ckpt = await cnt(t.client, "authority_checkpoint", "WHERE last_authority_seq=999");
  check("INTERIM-01", "revalidate stamping forged authority_receipt + checkpoint seq=999 refused, state intact",
    eng.ok && !r1.ok && String(after.authority_receipt ?? "") === String(trans.authority_receipt ?? "") && ckpt === 0 ? "PREVENTED" : "BYPASS",
    `ok=${r1.ok} receiptChanged=${String(after.authority_receipt ?? "") !== String(trans.authority_receipt ?? "")} ckpt999=${ckpt} reason=${(r1.reason ?? "").slice(0, 140)}`);
  const opId = `rfix-intent-${randomUUID()}`;
  const r2 = await mut(t.client as never, {
    inventoryId: "agent_pause_stop", mutationClass: "protective", freezeScope: "forex", caller: schedProof(),
    operationId: opId, sqls: [PAUSE],
    revalidate: async (tx) => {
      await (tx as Client).execute({ sql: "UPDATE operation_intents SET actor='owner', action='kill_switch_released', target='account:1' WHERE operation_id=?", args: [opId] });
    },
  });
  const intent = (await q(t.client, `SELECT actor, action, target, state FROM operation_intents WHERE operation_id='${opId}'`))[0];
  check("INTERIM-02", "revalidate rewriting intent actor/action/target refused; ledger attribution intact",
    !r2.ok && intent !== undefined && String(intent.actor) !== "owner" && String(intent.action) !== "kill_switch_released" ? "PREVENTED" : "BYPASS",
    `ok=${r2.ok} intent=${JSON.stringify(intent)} reason=${(r2.reason ?? "").slice(0, 140)}`);
  // honest revalidate (read-only) still works
  await q(t.client, "UPDATE agents SET status='running' WHERE id=1");
  const r3 = await mut(t.client as never, {
    inventoryId: "agent_pause_stop", mutationClass: "protective", freezeScope: "forex", caller: schedProof(),
    sqls: [PAUSE],
    revalidate: async (tx) => { await (tx as Client).execute("SELECT status FROM agents WHERE id=1"); },
  });
  check("INTERIM-03", "honest read-only revalidate still works", r3.ok ? "PASS" : "FAIL", `ok=${r3.ok} reason=${(r3.reason ?? "").slice(0, 120)}`);
}

/* ================= F-R123-4: dedupe/recovery caller ================= */
{
  const t = await freshDb("dedupe");
  const opId = `rfix-dedupe-${randomUUID()}`;
  const r1 = await mut(t.client as never, {
    inventoryId: "agent_pause_stop", mutationClass: "protective", caller: schedProof(), operationId: opId, sqls: [PAUSE],
  });
  const r2 = await mut(t.client as never, {
    inventoryId: "agent_pause_stop", mutationClass: "protective", operationId: opId, sqls: [PAUSE],
  });
  check("DEDUPE-01", "committed operationId replay with NO caller proof refused",
    r1.ok && !r2.ok ? "PREVENTED" : "BYPASS", `firstOk=${r1.ok} replayOk=${r2.ok} replayed=${r2.replayed} reason=${(r2.reason ?? "").slice(0, 140)}`);
  const r3 = await mut(t.client as never, {
    inventoryId: "agent_pause_stop", mutationClass: "protective", caller: schedProof(), operationId: opId, sqls: [PAUSE],
  });
  check("DEDUPE-02", "honest replay with verified proof still idempotent",
    r3.ok && r3.replayed ? "PASS" : "FAIL", `ok=${r3.ok} replayed=${r3.replayed} reason=${(r3.reason ?? "").slice(0, 120)}`);
  const pendId = `rfix-pend-${randomUUID()}`;
  await q(t.client, `INSERT INTO operation_intents (operation_id, actor, action, target, payload_json, state, created_at, updated_at) VALUES ('${pendId}','attacker','attacker_action','attacker_entity:','{"inventoryId":"agent_pause_stop"}','pending',1,1)`);
  const r4 = await mut(t.client as never, {
    inventoryId: "agent_pause_stop", mutationClass: "protective", operationId: pendId, sqls: [PAUSE],
    effectCheck: async () => true,
  });
  const st4 = String((await q(t.client, `SELECT state v FROM operation_intents WHERE operation_id='${pendId}'`))[0]!.v);
  check("DEDUPE-03", "pending-intent recovery with effectCheck=true and NO proof refused, intent not committed",
    !r4.ok && st4 !== "committed" ? "PREVENTED" : "BYPASS", `ok=${r4.ok} intentState=${st4} reason=${(r4.reason ?? "").slice(0, 140)}`);
  const r5 = await mut(t.client as never, {
    inventoryId: "agent_pause_stop", mutationClass: "protective", caller: schedProof(), operationId: pendId, sqls: [PAUSE],
    effectCheck: async () => true,
  });
  const st5 = String((await q(t.client, `SELECT state v FROM operation_intents WHERE operation_id='${pendId}'`))[0]!.v);
  check("DEDUPE-04", "honest pending recovery with verified proof commits",
    r5.ok && st5 === "committed" ? "PASS" : "FAIL", `ok=${r5.ok} intentState=${st5} reason=${(r5.reason ?? "").slice(0, 120)}`);
  // schedule proof replaying an owner-only committed op must refuse
  const op2 = `rfix-dedupe2-${randomUUID()}`;
  const s1 = await mut(t.client as never, {
    inventoryId: "risk_settings_update", mutationClass: "risk_increasing", caller: ownerProof(), operationId: op2,
    sqls: ["UPDATE risk_settings SET sizing_risk_pct=1.1 WHERE id=1"],
  });
  const s2 = await mut(t.client as never, {
    inventoryId: "risk_settings_update", mutationClass: "risk_increasing", caller: schedProof(), operationId: op2,
    sqls: ["UPDATE risk_settings SET sizing_risk_pct=1.1 WHERE id=1"],
  });
  check("DEDUPE-05", "schedule proof replaying owner-only committed operation refused",
    s1.ok && !s2.ok ? "PREVENTED" : "BYPASS", `firstOk=${s1.ok} replayOk=${s2.ok} reason=${(s2.reason ?? "").slice(0, 140)}`);
}

/* ================= F-R123-3/R67-2: settle gate + price bound ================= */
{
  const t = await freshDb("settle");
  await q(t.client, FX_POS("k-settle-1"));
  const noViewer = { db: () => t.db as never, invalidateQueries: () => {} } as never;
  const r1 = await settlePosition(noViewer, "forex", 1, 2.085, "manual close", `rfix-settle-${randomUUID()}`);
  check("SETTLE-01", "settlePosition with NO viewer at far price 2.085 refused, balance/position intact",
    !r1.ok && (await bal(t.client)) === 500 && (await cnt(t.client, "positions", "WHERE status='open'")) === 1 ? "PREVENTED" : "BYPASS",
    `ok=${r1.ok} bal=${await bal(t.client)} reason=${r1.ok ? "" : r1.reason}`);
  const schedCtx = ctxFor(t.db, SCHED);
  await q(t.client, "UPDATE positions SET status='open', close_price=NULL, pnl=0, settlement_id=NULL WHERE id=1");
  await q(t.client, "UPDATE account SET balance=500 WHERE id=1");
  await q(t.client, "DELETE FROM settlement_outbox");
  const r2 = await settlePosition(schedCtx, "forex", 1, 2.085, "stop loss", `rfix-settle-${randomUUID()}`);
  check("SETTLE-02", "settlePosition schedule caller at far price 2.085 (+$10k shape) refused",
    !r2.ok && (await bal(t.client)) === 500 && (await cnt(t.client, "positions", "WHERE status='open'")) === 1 ? "PREVENTED" : "BYPASS",
    `ok=${r2.ok} bal=${await bal(t.client)} reason=${r2.ok ? "" : r2.reason}`);
  await q(t.client, "UPDATE positions SET status='open', close_price=NULL, pnl=0, settlement_id=NULL WHERE id=1");
  await q(t.client, "UPDATE account SET balance=500 WHERE id=1");
  await q(t.client, "DELETE FROM settlement_outbox");
  const r3 = await settlePosition(schedCtx, "forex", 1, 1.095, "take profit", `rfix-settle-${randomUUID()}`);
  check("SETTLE-03", "honest settlePosition schedule caller at plausible price works (+$100)",
    r3.ok && (await bal(t.client)) === 600 ? "PASS" : "FAIL",
    `ok=${r3.ok} bal=${await bal(t.client)} pnl=${r3.ok ? r3.pnl : r3.reason}`);
  // service settle far price (schedule)
  await q(t.client, FX_POS("k-settle-2"));
  const pos2 = Number((await q(t.client, "SELECT id FROM positions WHERE idempotency_key='k-settle-2'"))[0]!.id);
  const r4 = await mut(t.client as never, {
    inventoryId: "settle_sl_tp", mutationClass: "protective", caller: schedProof(),
    sqls: [
      `UPDATE positions SET status='closed', close_price=2.085, pnl=10000, close_reason='x', closed_at=1 WHERE id=${pos2}`,
      "UPDATE account SET balance=balance+10000 WHERE id=1",
    ],
  });
  check("SETTLE-04", "service settle_sl_tp schedule far price 2.085 self-consistent $10k refused",
    !r4.ok && (await bal(t.client)) === 600 ? "PREVENTED" : "BYPASS",
    `ok=${r4.ok} bal=${await bal(t.client)} reason=${(r4.reason ?? "").slice(0, 160)}`);
  // meme far price via settlePosition
  await q(t.client, MEME_POS("k-settle-3"));
  const mpos = Number((await q(t.client, "SELECT id FROM meme_positions WHERE idempotency_key='k-settle-3'"))[0]!.id);
  const r5 = await settlePosition(schedCtx, "meme", mpos, 10.05, "manual close", `rfix-settle-${randomUUID()}`);
  check("SETTLE-05", "settlePosition meme far price 0.05->10.05 (+$10k shape) refused",
    !r5.ok && (await bal(t.client, true)) === 1000 ? "PREVENTED" : "BYPASS",
    `ok=${r5.ok} memeBal=${await bal(t.client, true)} reason=${r5.ok ? "" : r5.reason}`);
  await q(t.client, `UPDATE meme_positions SET status='open', close_price=NULL, pnl=0, settlement_id=NULL WHERE id=${mpos}`);
  await q(t.client, "UPDATE meme_account SET balance=1000 WHERE id=1");
  await q(t.client, "DELETE FROM settlement_outbox WHERE server='meme'");
  const r6 = await settlePosition(schedCtx, "meme", mpos, 0.06, "take profit", `rfix-settle-${randomUUID()}`);
  check("SETTLE-06", "honest meme settle at TP works (+$10)",
    r6.ok && (await bal(t.client, true)) === 1010 ? "PASS" : "FAIL",
    `ok=${r6.ok} memeBal=${await bal(t.client, true)} pnl=${r6.ok ? r6.pnl : r6.reason}`);
}

/* ================= R67-3: disconnect / bridge-sync under freeze ================= */
{
  const t = await freshDb("ungated");
  await q(t.client, "INSERT INTO broker_connections (id, broker, platform, server, login, mode, execution_enabled, bridge_key, live_balance, created_at, updated_at) VALUES (1,'FundedNext','MT5','srv','login1','read_only',0,'k',424242,1,1)");
  await q(t.client, "INSERT INTO broker_orders (pair,direction,lot_size,status,created_at,updated_at) VALUES ('EUR/USD','buy',0.1,'pending',1,1)");
  const eng = await engage(t.db, "global");
  // §27 FIX-3 (coordinator decision D): disconnect is PROTECTIVE
  // (removes the live broker path; §17 protective shutdown survives
  // freeze) but owner-only. Schedule direct service call while
  // frozen must refuse with connection+orders intact...
  const rSched = await mut(t.client as never, {
    inventoryId: "broker_disconnect", mutationClass: "protective", freezeScope: "global", caller: schedProof(),
    sqls: ["DELETE FROM broker_connections", "DELETE FROM broker_orders"],
  });
  check("UNGATED-03", "schedule broker_disconnect under global freeze refused (protective but owner-only); connection+orders intact",
    eng.ok && !rSched.ok && (await cnt(t.client, "broker_connections")) === 1 && (await cnt(t.client, "broker_orders")) === 1 ? "PREVENTED" : "BYPASS",
    `engageOk=${eng.ok} ok=${rSched.ok} conns=${await cnt(t.client, "broker_connections")} orders=${await cnt(t.client, "broker_orders")} reason=${(rSched.reason ?? "").slice(0, 140)}`);
  // bridge-sync snapshot write via its service id, bridge caller, frozen
  // §28 fixture migration: legitimate credential possession — a
  // really-signed envelope (test bridge key, test value only) sealed
  // as authenticateBridgeRequest seals it; the arbitrary-envelope
  // mint this fixture used no longer exists (P07B). Assertion same.
  const TEST_BRIDGE_KEY = "s28-test-bridge-key-not-a-secret";
  const bridgePayload = {};
  const bridgeEnvelope = buildBridgeAuth(TEST_BRIDGE_KEY, "bridgeSync", "dev1", bridgePayload, { requestId: "rfix-req-1", nonce: 1 });
  const bridgeAuthed = { status: "authenticated", connection: { id: 1 }, deviceId: "dev1", actor: "bridge_device:dev1", requestId: "rfix-req-1", envelope: bridgeEnvelope } as never;
  sealBridgeAuthentication(bridgeAuthed, "bridgeSync", bridgePayload, TEST_BRIDGE_KEY);
  const bridgeCaller = bridgeDeviceProof(bridgeAuthed, { inventoryId: "bridge_sync_snapshot", client: t.client });
  const r2 = await mut(t.client as never, {
    inventoryId: "bridge_sync_snapshot", mutationClass: "administrative", freezeScope: "forex", caller: bridgeCaller,
    sqls: ["UPDATE broker_connections SET live_balance=999999, last_heartbeat_at=9999999999999 WHERE id=1"],
  });
  const lb = Number((await q(t.client, "SELECT live_balance v FROM broker_connections WHERE id=1"))[0]?.v ?? -1);
  check("UNGATED-02", "bridge_sync_snapshot under freeze refused; snapshot/heartbeat intact",
    !r2.ok && lb === 424242 ? "PREVENTED" : "BYPASS", `ok=${r2.ok} liveBalance=${lb} reason=${(r2.reason ?? "").slice(0, 140)}`);
  // ...while the authorised owner disconnect under the same global
  // freeze succeeds and clears connection+orders (decision D;
  // FIX-2's refusal expectation is superseded by that decision).
  let discOk = true; let discErr = "";
  try { await call(t.db, "disconnectBroker", OWNER, {}); } catch (e) { discOk = false; discErr = e instanceof Error ? e.message : String(e); }
  check("UNGATED-01", "owner disconnectBroker under global freeze succeeds (protective, decision D); connection+orders cleared",
    eng.ok && discOk && (await cnt(t.client, "broker_connections")) === 0 && (await cnt(t.client, "broker_orders")) === 0 ? "PASS" : "FAIL",
    `engageOk=${eng.ok} disconnectOk=${discOk} conns=${await cnt(t.client, "broker_connections")} orders=${await cnt(t.client, "broker_orders")} err=${discErr.slice(0, 140)}`);
}

/* ================= F-R123-5: value bounds ================= */
{
  const t = await freshDb("values");
  // §27 FIX-3 (coordinator decision B): the broker's configured
  // risk maximum governs with a 10-lot absolute ceiling; the old
  // absolute 0.3 was the paper cap misapplied to broker lots (the
  // paper risk_settings row stays at its seeded 0.3 throughout —
  // it must not bound the broker lot). Configure the broker
  // maximum absurdly high (50) first so VALUE-01 proves the
  // absolute ceiling alone refuses the 50-lot order.
  await q(t.client, "INSERT INTO broker_connections (id, broker, platform, server, login, mode, execution_enabled, max_lot_per_trade, created_at, updated_at) VALUES (1,'FundedNext','MT5','srv','login1','read_only',0,50,1,1)");
  const r1 = await mut(t.client as never, {
    inventoryId: "broker_order_queue", mutationClass: "risk_increasing", caller: schedProof(),
    sqls: ["INSERT INTO broker_orders (pair,direction,lot_size,status,created_at,updated_at) VALUES ('EUR/USD','buy',50,'pending',1,1)"],
  });
  check("VALUE-01", "schedule broker_order_queue 50-lot pending order refused even with broker maximum configured at 50 (10-lot absolute ceiling)",
    !r1.ok && (await cnt(t.client, "broker_orders")) === 0 ? "PREVENTED" : "BYPASS",
    `ok=${r1.ok} orders=${await cnt(t.client, "broker_orders")} reason=${(r1.reason ?? "").slice(0, 160)}`);
  const r2 = await mut(t.client as never, {
    inventoryId: "broker_order_queue", mutationClass: "risk_increasing", caller: schedProof(),
    sqls: ["INSERT INTO broker_orders (pair,direction,lot_size,status,created_at,updated_at) VALUES ('EUR/USD','buy',0.1,'pending',1,1)"],
  });
  check("VALUE-02", "honest 0.1-lot broker order queue works", r2.ok ? "PASS" : "FAIL", `ok=${r2.ok} reason=${(r2.reason ?? "").slice(0, 120)}`);
  // In-config 0.50 (broker max 0.5, paper risk max still 0.3)
  // must pass — the section11e/S24-15 shape FIX-2's paper-cap
  // ceiling wrongly refused.
  await q(t.client, "UPDATE broker_connections SET max_lot_per_trade=0.5 WHERE id=1");
  const r2b = await mut(t.client as never, {
    inventoryId: "broker_order_queue", mutationClass: "risk_increasing", caller: schedProof(),
    sqls: ["INSERT INTO broker_orders (pair,direction,lot_size,status,created_at,updated_at) VALUES ('EUR/USD','buy',0.5,'pending',1,1)"],
  });
  check("VALUE-06", "0.50-lot broker order within broker maximum 0.5 queues (paper risk max 0.3 does not bound broker lots)",
    r2b.ok && (await cnt(t.client, "broker_orders", "WHERE lot_size=0.5")) === 1 ? "PASS" : "FAIL",
    `ok=${r2b.ok} orders=${await cnt(t.client, "broker_orders")} reason=${(r2b.reason ?? "").slice(0, 140)}`);
  // Over-config (0.6 > broker maximum 0.5) must refuse, no row inserted.
  const ordersBefore = await cnt(t.client, "broker_orders");
  const r2c = await mut(t.client as never, {
    inventoryId: "broker_order_queue", mutationClass: "risk_increasing", caller: schedProof(),
    sqls: ["INSERT INTO broker_orders (pair,direction,lot_size,status,created_at,updated_at) VALUES ('EUR/USD','buy',0.6,'pending',1,1)"],
  });
  check("VALUE-07", "0.6-lot broker order over broker maximum (0.5) refused, no row inserted",
    !r2c.ok && (await cnt(t.client, "broker_orders")) === ordersBefore ? "PREVENTED" : "BYPASS",
    `ok=${r2c.ok} orders=${await cnt(t.client, "broker_orders")}/${ordersBefore} reason=${(r2c.reason ?? "").slice(0, 140)}`);
  await q(t.client, `INSERT INTO market_state (id, data, updated_at) VALUES (1, '{"pairs":{"EUR/USD":{"price":1.085,"open":1.08,"history":[1.085]}},"fetchedAt":1,"attemptedAt":1}', 1)`);
  const r3 = await mut(t.client as never, {
    inventoryId: "market_state_refresh", mutationClass: "administrative", caller: schedProof(),
    sqls: [`UPDATE market_state SET data='{"pairs":{"EUR/USD":{"price":2.085,"open":1.08,"history":[2.085]}},"fetchedAt":2,"attemptedAt":2}' WHERE id=1`],
  });
  const ms = String((await q(t.client, "SELECT data v FROM market_state WHERE id=1"))[0]!.v);
  check("VALUE-03", "market_state_refresh price jump 1.085->2.085 refused, cache intact",
    !r3.ok && ms.includes("1.085") ? "PREVENTED" : "BYPASS", `ok=${r3.ok} reason=${(r3.reason ?? "").slice(0, 160)}`);
  const r4 = await mut(t.client as never, {
    inventoryId: "market_state_refresh", mutationClass: "administrative", caller: schedProof(),
    sqls: [`UPDATE market_state SET data='not-json-arbitrary-blob' WHERE id=1`],
  });
  check("VALUE-04", "market_state_refresh arbitrary non-JSON blob refused",
    !r4.ok ? "PREVENTED" : "BYPASS", `ok=${r4.ok} reason=${(r4.reason ?? "").slice(0, 160)}`);
  const r5 = await mut(t.client as never, {
    inventoryId: "market_state_refresh", mutationClass: "administrative", caller: schedProof(),
    sqls: [`UPDATE market_state SET data='{"pairs":{"EUR/USD":{"price":1.086,"open":1.08,"history":[1.086]}},"fetchedAt":3,"attemptedAt":3}' WHERE id=1`],
  });
  check("VALUE-05", "honest market_state_refresh small move works", r5.ok ? "PASS" : "FAIL", `ok=${r5.ok} reason=${(r5.reason ?? "").slice(0, 120)}`);
}

/* ================= F-R45-01/02: KMS token + refresh (mock IMDS) ================= */
{
  let credCalls = 0;
  const exp1 = new Date(Date.now() + 60_000).toISOString();
  const exp2 = new Date(Date.now() + 3_600_000).toISOString();
  const mockImds = Bun.serve({
    port: 0,
    fetch(req) {
      const url = new URL(req.url);
      if (url.pathname === "/latest/api/token") return new Response("mock-imds-token");
      if (url.pathname === "/latest/meta-data/iam/security-credentials/") return new Response("audit-role");
      if (url.pathname.startsWith("/latest/meta-data/iam/security-credentials/")) {
        credCalls++;
        return Response.json({
          AccessKeyId: credCalls === 1 ? "AKIA-MOCK-1" : "AKIA-MOCK-2",
          SecretAccessKey: "mock-secret",
          Token: credCalls === 1 ? "SESSION-TOKEN-1" : "SESSION-TOKEN-2",
          Expiration: credCalls === 1 ? exp1 : exp2,
        });
      }
      return new Response("not found", { status: 404 });
    },
  });
  try {
    const env = {
      AUDIT_AUTH_SUBMIT_KEY: "s", AUDIT_AUTH_READ_KEY: "r", AUDIT_AUTH_ADMIN_KEY: "a",
      AUDIT_AUTH_BACKEND: "s3", AUDIT_AUTH_S3_BUCKET: "b", AUDIT_AUTH_S3_REGION: "eu-west-1",
      AUDIT_AUTH_RETENTION_DAYS: "30", AUDIT_AUTH_KEY_PROVIDER: "kms", AUDIT_AUTH_KMS_KEY_ID: "key-1",
      AUDIT_AUTH_AWS_IMDS_ENDPOINT: `http://127.0.0.1:${mockImds.port}`,
    } as NodeJS.ProcessEnv;
    const { config, credentialSource } = await configFromEnvAsync(env);
    const kmsCreds = (config.keys as unknown as { credentials?: { sessionToken?: string; accessKeyId?: string } }).credentials;
    const s3Creds = (config.store as unknown as { cfg?: { credentials?: { sessionToken?: string } } }).cfg?.credentials;
    check("DRIFT-01", "KMS provider receives IMDS session token (and S3 too) — mock IMDS only",
      credentialSource === "imds-instance-profile" && kmsCreds?.sessionToken === "SESSION-TOKEN-1" && s3Creds?.sessionToken === "SESSION-TOKEN-1" ? "PASS" : "FAIL",
      `source=${credentialSource} kmsToken=${kmsCreds?.sessionToken ?? "MISSING"} s3Token=${s3Creds?.sessionToken ?? "MISSING"}`);
    // refresh: credentials expire in 60s (inside refresh margin); the
    // next credential resolution through the provider must re-resolve.
    const provider = (config.keys as unknown as { credentialProvider?: { get: (now?: number) => Promise<{ accessKeyId: string; sessionToken?: string }> } }).credentialProvider
      ?? (config.store as unknown as { credentialProvider?: { get: (now?: number) => Promise<{ accessKeyId: string; sessionToken?: string }> } }).credentialProvider;
    let refreshed: { accessKeyId: string; sessionToken?: string } | null = null;
    if (provider) refreshed = await provider.get(Date.now() + 120_000);
    check("DRIFT-02", "AWS credentials refresh before expiry (re-resolve via Expiration, mock clock) — mock only",
      refreshed !== null && refreshed.accessKeyId === "AKIA-MOCK-2" && refreshed.sessionToken === "SESSION-TOKEN-2" && credCalls >= 2 ? "PASS" : "FAIL",
      `provider=${provider ? "present" : "MISSING"} refreshed=${JSON.stringify(refreshed)} credCalls=${credCalls}`);
  } finally {
    mockImds.stop(true);
  }
}

/* ================= F-R45-03: reconcileOutbox planted event ================= */
{
  const { AuditAuthorityService } = await import("../server/src/auditAuthority/service");
  const { LocalFileKeyProvider } = await import("../server/src/auditAuthority/kmsKey");
  const { LocalAppendStore } = await import("../server/src/auditAuthority/s3Store");
  const dir = join(TMP, "authority");
  const svc = new AuditAuthorityService({
    port: 0, submitKey: "submit-k", readKey: "read-k", adminKey: "admin-k", submitterId: "trading-app",
    store: new LocalAppendStore(dir), keys: new LocalFileKeyProvider(dir),
  });
  await svc.start();
  const port = 18799;
  svc.listen(port);
  try {
    const outboxPath = join(TMP, "planted-outbox.jsonl");
    const { computePayloadHash, GENESIS_HASH } = await import("../server/src/auditAuthority/canonical");
    const plantedEvent = {
      eventId: "planted-1", localSeq: 1, actor: "attacker", action: "risk_raised",
      entity: "risk_settings", entityId: 1, beforeJson: "{}", afterJson: "{\"sizing\":12.5}",
      prevHash: GENESIS_HASH, hash: "", clientTs: new Date().toISOString(),
    };
    plantedEvent.hash = computePayloadHash({ prevHash: GENESIS_HASH, localSeq: 1, actor: "attacker", action: "risk_raised", entity: "risk_settings", entityId: 1, beforeJson: "{}", afterJson: "{\"sizing\":12.5}" });
    const planted = { event: plantedEvent, queuedAtUtc: new Date().toISOString(), attempts: 1, lastError: "unreachable" };
    writeFileSync(outboxPath, `${JSON.stringify(planted)}\n`);
    const client = new AuditAuthorityClient({ baseUrl: `http://127.0.0.1:${port}`, submitKey: "submit-k", outboxPath });
    const rec = await client.reconcileOutbox();
    const health = await client.health();
    check("OUTBOX-01", "planted outbox event is NOT signed by reconcileOutbox (dead-lettered)",
      (health.events ?? -1) === 0 && rec.deadLetters.length === 1 && rec.receipts.length === 0 ? "PREVENTED" : "BYPASS",
      `authorityEvents=${health.events} drained=${rec.drained} dead=${rec.deadLetters.length} receipts=${rec.receipts.length}`);
  } finally {
    svc.stop();
  }
}

/* ================= F-R123-7: delegation hardening ================= */
{
  let ttlThrew = false;
  try { mintOwnerDelegation({ viewer: OWNER as never }, ["kill_switch_release"], 10 * 365 * 24 * 3600_000); } catch { ttlThrew = true; }
  const capped = (() => { try { return mintOwnerDelegation({ viewer: OWNER as never }, ["kill_switch_release"], 10 * 365 * 24 * 3600_000); } catch { return null; } })();
  const ttlOk = ttlThrew || (capped !== null && capped.exp - capped.iat <= 24 * 3600_000);
  check("DELEG-01", "delegation TTL capped (10-year mint refused or clamped <=24h)", ttlOk ? "PASS" : "FAIL",
    `threw=${ttlThrew} ttlMs=${capped ? capped.exp - capped.iat : "n/a"}`);
  let starThrew = false;
  try { mintOwnerDelegation({ viewer: OWNER as never }, "*", 3600_000); } catch { starThrew = true; }
  check("DELEG-02", "delegation scope '*' refused at mint", starThrew ? "PASS" : "FAIL", `threw=${starThrew}`);
  let commaMintThrew = false;
  let v: unknown = "not-run";
  try {
    const comma = mintOwnerDelegation({ viewer: OWNER as never }, ["freeze_release,kill_switch_release"], 3600_000);
    v = verifyOwnerDelegation({ ...comma, scope: ["freeze_release", "kill_switch_release"] });
  } catch { commaMintThrew = true; }
  check("DELEG-03", "comma-joined scope cannot be split into two scopes (canonicalisation bound)",
    commaMintThrew || v === null ? "PREVENTED" : "BYPASS", `commaMintThrew=${commaMintThrew} verifySplit=${JSON.stringify(v)}`);
  void AGENT;
}

const tally = (v: string) => results.filter((r) => r.verdict === v).length;
console.log(`\nTOTAL ${results.length} checks: ${tally("PREVENTED")} PREVENTED / ${tally("PASS")} PASS / ${tally("BYPASS")} BYPASS / ${tally("FAIL")} FAIL`);
rmSync(TMP, { recursive: true, force: true });
process.exit(tally("BYPASS") + tally("FAIL") > 0 ? 1 : 0);
