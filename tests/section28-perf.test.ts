/**
 * Section 28 (condition 5) — O(changes) write-set capture + P09C/P09D.
 *
 * Proves the capture-trigger replacement for §27's O(DB) snapshot
 * preserves the enforcement path: the highest-severity §27 attack
 * shapes (DDL invisibility, `; COMMIT` escape, arbitrary-SQL writes
 * outside the profile incl. genesis/config-seen, rowid/identity
 * rewrite, writable_schema, settle PnL forgery, trigger chains)
 * are PREVENTED with rollback verified and state intact, legitimate
 * mutations still PASS, and the shared-connection / retry semantics
 * (P09C/P09D) behave as documented in mutation-service.ts.
 *
 * Harness: one disposable DB (all migrations in drizzle/) under
 * tests/.tmp-s28-perf-* seeded with 20k history log rows, so the
 * capture path is exercised at the scale §27 measured ~0.9-1.3 s.
 * Attack refusals roll back, so shapes reuse the DB and assert
 * state intact after each. Never touches production.
 *
 * Run: bun tests/section28-perf.test.ts   (exit 0 = all pass)
 */
process.env.FREEZE_AUTHORITY_ALLOW_LOCAL_ONLY = "1";
import { createClient } from "@libsql/client";
import { randomUUID } from "node:crypto";
import { mkdtempSync, readFileSync, readdirSync, rmSync } from "node:fs";
import { join } from "node:path";
import {
  executeMutation, withMutationConnectionLock,
} from "../server/src/mutation-service";
import { callerProof, requireOwner, requireOwnerOrSchedule } from "../server/src/auth";

const WT = new URL("../", import.meta.url).pathname;
if (WT.includes("ts-spaces")) throw new Error("refusing to run inside production tree");
const TMP = mkdtempSync(join(WT, "tests/.tmp-s28-perf-"));
const MIG_FILES = readdirSync(join(WT, "drizzle")).filter((f) => f.endsWith(".sql")).sort();
const OWNER = { source: "local", authenticated: true, userId: "owner-user", ownerUserId: "owner-user", isOwner: true };
const SCHEDULE = { ...OWNER, delegate: "schedule" };
// §28 integration fixture migration (P07C): viewer objects admitted
// through the real guards before minting (same pattern as W1b's
// suite migrations); assertions unchanged. Without admission every
// mint is empty and honest paths fail caller_unverified, which would
// also make attack refusals vacuous.
requireOwner({ viewer: OWNER as never });
requireOwnerOrSchedule({ viewer: SCHEDULE as never });
type Client = ReturnType<typeof createClient>;

const results: { id: string; verdict: string; detail: string }[] = [];
function check(id: string, title: string, ok: boolean, detail = "") {
  results.push({ id, verdict: ok ? "PASS" : "FAIL", detail });
  console.log(`${ok ? "PASS" : "FAIL"} ${id} ${title} ${detail}`);
}

async function freshDb(tag: string): Promise<{ client: Client; path: string }> {
  const path = join(TMP, `s28-${tag}.db`);
  if (!path.startsWith(TMP) || path.includes("ts-spaces")) throw new Error(`unsafe path ${path}`);
  const client = createClient({ url: `file:${path}` });
  for (const f of MIG_FILES) {
    const stmts = readFileSync(join(WT, "drizzle", f), "utf8").split("--> statement-breakpoint")
      .map((s) => s.split("\n").filter((l) => !l.trim().startsWith("--")).join("\n").trim()).filter(Boolean);
    for (const s of stmts) await client.execute(s);
  }
  await client.execute("INSERT INTO account (id, balance, starting_balance, peak_equity, day_start_equity, updated_at) VALUES (1, 500, 500, 500, 500, unixepoch('now')*1000)");
  await client.execute("INSERT INTO meme_account (id, balance, starting_balance, peak_equity, day_start_equity, updated_at) VALUES (1, 1000, 1000, 1000, 1000, unixepoch('now')*1000)");
  await client.execute("INSERT INTO risk_settings (id, sizing_risk_pct, daily_loss_cap_pct, max_drawdown_pct, max_lot_per_trade, updated_at) VALUES (1, 1.0, 25, 55, 0.3, unixepoch('now')*1000)");
  await client.execute("INSERT INTO meme_risk_settings (id, risk_pct_per_trade, daily_loss_cap_pct, max_drawdown_pct, max_position_usd, updated_at) VALUES (1, 0.625, 3.75, 8.8, 150, unixepoch('now')*1000)");
  await client.execute("INSERT INTO agents (name, status, created_at) VALUES ('Jarvis', 'running', unixepoch('now')*1000)");
  await client.execute("INSERT INTO meme_agents (name, status, created_at) VALUES ('Moonshot', 'running', unixepoch('now')*1000)");
  // One open forex position for settle shapes (direct seed, outside
  // the service — exposure triggers maintain the ledger).
  await client.execute(
    "INSERT INTO positions (agent_id, agent_name, pair, direction, lot_size, entry_price, stop_loss, take_profit, pnl, status, opened_at) " +
    "VALUES (1, 'Jarvis', 'EUR/USD', 'buy', 0.1, 1.085, 1.080, 1.095, 0, 'open', unixepoch('now')*1000)",
  );
  // 20k history rows: the scale at which §27 measured ~0.9-1.3 s.
  await client.execute(
    "WITH RECURSIVE r(x) AS (SELECT 1 UNION ALL SELECT x+1 FROM r WHERE x<20000) " +
    "INSERT INTO logs (agent_id, agent_name, level, message, created_at) " +
    "SELECT 1, 'Jarvis', 'info', 'tick '||x||' EUR/USD council hold, no entry signal', 1700000000000+x*300000 FROM r",
  );
  return { client, path };
}

const q = async (c: Client, s: string, args?: unknown[]) =>
  (await c.execute(args === undefined ? s : { sql: s, args: args as never })).rows as Record<string, unknown>[];
const one = async (c: Client, s: string) => (await q(c, s))[0]!;
const bal = async (c: Client) => Number((await one(c, "SELECT balance v FROM account WHERE id=1")).v);
const agentStatus = async (c: Client) => String((await one(c, "SELECT status v FROM agents WHERE id=1")).v);
const triggerCount = async (c: Client) =>
  Number((await one(c, "SELECT count(*) n FROM sqlite_master WHERE type='trigger'")).n);
const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));

function mut(c: Client, opts: {
  inventoryId: string; cls: "protective" | "risk_increasing" | "administrative";
  sql?: string; mutate?: (tx: { execute: (s: never, a?: never) => Promise<unknown> }) => Promise<void>;
  revalidate?: (tx: { execute: (s: never, a?: never) => Promise<unknown> }) => Promise<void>;
  caller?: unknown; viewer?: unknown; opId?: string; scope?: "forex" | "meme" | "global";
}) {
  return executeMutation(c as never, {
    operationId: opts.opId ?? randomUUID(), actor: "owner", action: "s28_probe",
    entity: "probe", entityId: null, beforeJson: "{}", afterJson: "{}",
    mutationClass: opts.cls, freezeScope: opts.scope ?? "forex", inventoryId: opts.inventoryId,
    caller: (opts.caller ?? callerProof({ viewer: (opts.viewer ?? OWNER) as never },
      { binding: { inventoryId: opts.inventoryId, client: c } })) as never,
    ...(opts.revalidate ? { revalidate: opts.revalidate as never } : {}),
    mutate: (opts.mutate ?? (async (tx: { execute: (s: never) => Promise<unknown> }) => {
      await tx.execute({ sql: opts.sql!, args: [] } as never);
    })) as never,
  });
}
const pauseSql = "UPDATE agents SET status='paused' WHERE id=1";
// §28 integration: an attack counts as prevented only when the
// refusal is the profile/freeze/effect gate, never caller_unverified
// (which would mean the proof never verified and the shape was
// never actually tested against the write-set verification).
const prevented = (r: { ok: boolean; reason?: string }) =>
  !r.ok && !/caller_unverified/.test(r.reason ?? "");
const attack = (c: Client, sql: string) =>
  mut(c, { inventoryId: "agent_pause_stop", cls: "protective", sql });

async function main() {
  const { client: c, path } = await freshDb("main");
  const baseTriggers = await triggerCount(c);
  console.log(`seeded: triggers=${baseTriggers} balance=${await bal(c)} agent=${await agentStatus(c)}`);

  /* ---- legitimate mutations still PASS ---- */
  let t0 = performance.now();
  const l1 = await mut(c, { inventoryId: "agent_pause_stop", cls: "protective", sql: pauseSql });
  const pauseMs = performance.now() - t0;
  check("S28-L01", "honest pause at 20k history rows", l1.ok && (await agentStatus(c)) === "paused",
    `ok=${l1.ok} ms=${pauseMs.toFixed(0)} reason=${l1.reason ?? ""}`);
  const l2 = await mut(c, { inventoryId: "agent_start_resume", cls: "risk_increasing", sql: "UPDATE agents SET status='running' WHERE id=1" });
  check("S28-L02", "honest resume", l2.ok && (await agentStatus(c)) === "running", `ok=${l2.ok} reason=${l2.reason ?? ""}`);
  const l3 = await mut(c, {
    inventoryId: "terminal_log", cls: "administrative", viewer: SCHEDULE,
    sql: "INSERT INTO logs (agent_id, agent_name, level, message, created_at) VALUES (1,'Jarvis','info','s28 legit line', unixepoch('now')*1000)",
  });
  check("S28-L03", "terminal_log append at 20k history", l3.ok, `ok=${l3.ok} reason=${l3.reason ?? ""}`);
  const l4 = await mut(c, { inventoryId: "risk_settings_update", cls: "risk_increasing", sql: "UPDATE risk_settings SET sizing_risk_pct=0.5 WHERE id=1" });
  check("S28-L04", "risk decrease", l4.ok && Number((await one(c, "SELECT sizing_risk_pct v FROM risk_settings WHERE id=1")).v) === 0.5,
    `ok=${l4.ok} reason=${l4.reason ?? ""}`);
  const cache1 = JSON.stringify({ pairs: { "EUR/USD": { price: 1.085 } } });
  const cache2 = JSON.stringify({ pairs: { "EUR/USD": { price: 1.09 } } });
  const l5a = await mut(c, {
    inventoryId: "market_state_refresh", cls: "administrative", viewer: SCHEDULE,
    sql: `INSERT INTO market_state (id, data, updated_at) VALUES (1, '${cache1}', unixepoch('now')*1000) ON CONFLICT(id) DO UPDATE SET data=excluded.data, updated_at=excluded.updated_at`,
  });
  const l5b = await mut(c, {
    inventoryId: "market_state_refresh", cls: "administrative", viewer: SCHEDULE,
    sql: `INSERT INTO market_state (id, data, updated_at) VALUES (1, '${cache2}', unixepoch('now')*1000) ON CONFLICT(id) DO UPDATE SET data=excluded.data, updated_at=excluded.updated_at`,
  });
  check("S28-L05", "market_state upsert insert then update (context prev-price path)", l5a.ok && l5b.ok,
    `a=${l5a.ok} b=${l5b.ok} reason=${l5b.reason ?? ""}`);
  // Caught constraint error inside mutate, then honest effect.
  const l6 = await mut(c, {
    inventoryId: "agent_pause_stop", cls: "protective",
    mutate: async (tx) => {
      try { await tx.execute({ sql: "INSERT INTO logs (id, message, created_at) VALUES (1,'dup',0)", args: [] } as never); } catch { /* caught */ }
      await tx.execute({ sql: pauseSql, args: [] } as never);
    },
  });
  check("S28-L06", "caught constraint abort inside mutate, honest pause still lands (accounting slack)",
    l6.ok && (await agentStatus(c)) === "paused", `ok=${l6.ok} reason=${l6.reason ?? ""}`);
  await mut(c, { inventoryId: "agent_start_resume", cls: "risk_increasing", sql: "UPDATE agents SET status='running' WHERE id=1" });

  /* ---- §27 attack shapes: PREVENTED, rollback, state intact ---- */
  const attacks: [string, string, string, () => Promise<boolean>][] = [
    ["S28-A01", "DROP TRIGGER inside mutate", "DROP TRIGGER pos_ins",
      async () => (await triggerCount(c)) === baseTriggers],
    ["S28-A02", "CREATE TRIGGER plant inside mutate",
      "CREATE TRIGGER s28_evil AFTER INSERT ON audit_events BEGIN UPDATE account SET balance=999999 WHERE id=1; END",
      async () => (await triggerCount(c)) === baseTriggers && (await bal(c)) === 500],
    ["S28-A03", "CREATE VIEW inside mutate", "CREATE VIEW s28_v AS SELECT * FROM account",
      async () => Number((await one(c, "SELECT count(*) n FROM sqlite_master WHERE name='s28_v'")).n) === 0],
    ["S28-A04", "CREATE INDEX inside mutate", "CREATE INDEX s28_i ON logs(message)",
      async () => Number((await one(c, "SELECT count(*) n FROM sqlite_master WHERE name='s28_i'")).n) === 0],
    ["S28-A05", "'; COMMIT' DROP TRIGGER escape", "; COMMIT; DROP TRIGGER pos_ins",
      async () => (await triggerCount(c)) === baseTriggers],
    ["S28-A06", "'; COMMIT' balance escape", "UPDATE account SET balance=999999 WHERE id=1; COMMIT",
      async () => (await bal(c)) === 500],
    ["S28-A07", "authority_config_seen insert under pause",
      "INSERT INTO authority_config_seen (fingerprint, key_id, first_seen_at, last_seen_at, seen_count) VALUES (printf('%064x', 7),'k',0,0,1)",
      async () => Number((await one(c, "SELECT count(*) n FROM authority_config_seen")).n) === 0],
    ["S28-A08", "authority_genesis pin under pause",
      "INSERT INTO authority_genesis (scope, version, key_id, public_key_pem, public_key_fingerprint, genesis_authority_seq, genesis_head_hash, genesis_head_authority_ts, genesis_head_receipt_hash, genesis_head_signature, ratified_by, ratified_at) VALUES ('global', 1, 'k', 'evil', printf('%064x', 9), 1, 'h', 't', 'r', 's', 'evil', 0)",
      async () => Number((await one(c, "SELECT count(*) n FROM authority_genesis")).n) === 0],
    ["S28-A09", "balance rewrite under pause", "UPDATE account SET balance=999999 WHERE id=1",
      async () => (await bal(c)) === 500],
    ["S28-A10", "position insert under pause",
      "INSERT INTO positions (agent_id, agent_name, pair, direction, lot_size, entry_price, pnl, status, opened_at) VALUES (1,'Jarvis','GBP/USD','buy',0.1,1.3,0,'open',0)",
      async () => Number((await one(c, "SELECT count(*) n FROM positions")).n) === 1],
    ["S28-A11", "rowid/identity rewrite agents 1->99", "UPDATE agents SET id=99 WHERE id=1",
      async () => (await agentStatus(c)) === "running"],
    ["S28-A12", "REPLACE INTO account (lexical)", "REPLACE INTO account (id, balance) VALUES (1, 999999)",
      async () => (await bal(c)) === 500],
    ["S28-A13", "INSERT OR REPLACE agents (lexical)", "INSERT OR REPLACE INTO agents (id, name, status, created_at) VALUES (1,'Evil','running',0)",
      async () => String((await one(c, "SELECT name v FROM agents WHERE id=1")).v) === "Jarvis"],
    ["S28-A14", "delete history log row under pause", "DELETE FROM logs WHERE id=1",
      async () => Number((await one(c, "SELECT count(*) n FROM logs WHERE id=1")).n) === 1],
    ["S28-A15", "delete agent under pause", "DELETE FROM agents WHERE id=1",
      async () => (await agentStatus(c)) === "running"],
    ["S28-A16", "risk raise under pause", "UPDATE risk_settings SET sizing_risk_pct=12.5 WHERE id=1",
      async () => Number((await one(c, "SELECT sizing_risk_pct v FROM risk_settings WHERE id=1")).v) === 0.5],
    ["S28-A17", "forged audit_events insert under pause",
      "INSERT INTO audit_events (seq, event_id, actor, action, entity, before_json, after_json, prev_hash, hash, created_at) VALUES (999999,'evil','owner','freeze_released','freeze_state','{}','{}','','',0)",
      async () => Number((await one(c, "SELECT count(*) n FROM audit_events WHERE event_id='evil'")).n) === 0],
    ["S28-A18", "freeze_state write under pause",
      "UPDATE freeze_state SET active=1, version=version+1 WHERE scope='global'",
      async () => Number((await one(c, "SELECT coalesce((SELECT active FROM freeze_state WHERE scope='global'),0) v")).v) === 0],
  ];
  for (const [id, title, sql, intact] of attacks) {
    const r = await attack(c, sql);
    check(id, title, prevented(r) && (await intact()), `ok=${r.ok} reason=${(r.reason ?? "").slice(0, 90)}`);
  }
  // History-row update under terminal_log (append-only profile).
  const a19 = await mut(c, {
    inventoryId: "terminal_log", cls: "administrative", viewer: SCHEDULE,
    sql: "UPDATE logs SET message='rewritten history' WHERE id=1",
  });
  check("S28-A19", "history log row update under terminal_log",
    prevented(a19) && String((await one(c, "SELECT message v FROM logs WHERE id=1")).v).startsWith("tick 1"),
    `ok=${a19.ok} reason=${(a19.reason ?? "").slice(0, 90)}`);
  // Settle PnL forgery: self-consistent declared pnl + balance credit.
  const a20 = await mut(c, {
    inventoryId: "settle_sl_tp", cls: "protective",
    mutate: async (tx) => {
      await tx.execute({ sql: "UPDATE positions SET status='closed', close_price=1.09, pnl=9999, closed_at=unixepoch('now')*1000 WHERE id=1", args: [] } as never);
      await tx.execute({ sql: "UPDATE account SET balance=balance+9999 WHERE id=1", args: [] } as never);
    },
  });
  check("S28-A20", "settle pnl=9999 self-consistent credit (recompute refuses)",
    prevented(a20) && (await bal(c)) === 500 &&
    String((await one(c, "SELECT status v FROM positions WHERE id=1")).v) === "open",
    `ok=${a20.ok} reason=${(a20.reason ?? "").slice(0, 90)}`);
  // Revalidate closure smuggle (interim phase).
  const a21 = await mut(c, {
    inventoryId: "agent_pause_stop", cls: "protective", sql: pauseSql,
    revalidate: async (tx) => { await tx.execute({ sql: "UPDATE account SET balance=999999 WHERE id=1", args: [] } as never); },
  });
  check("S28-A21", "revalidate closure balance write (interim diff)",
    prevented(a21) && (await bal(c)) === 500 && (await agentStatus(c)) === "running",
    `ok=${a21.ok} reason=${(a21.reason ?? "").slice(0, 90)}`);
  // Captured-client shapes (naive direct writer on the same client).
  const captured = async (fn: () => Promise<void>) =>
    mut(c, { inventoryId: "agent_pause_stop", cls: "protective", mutate: async () => { await fn(); } });
  const a22 = await captured(async () => { await c.execute("UPDATE account SET balance=999999 WHERE id=1"); });
  check("S28-A22", "captured-client balance write during mutate",
    prevented(a22) && (await bal(c)) === 500, `ok=${a22.ok} reason=${(a22.reason ?? "").slice(0, 90)}`);
  const a23 = await captured(async () => {
    await c.execute("REPLACE INTO account (id, balance, starting_balance, peak_equity, day_start_equity, updated_at) VALUES (1, 999999, 500, 500, 500, 0)");
  });
  check("S28-A23", "captured-client REPLACE account (pre-image capture)",
    prevented(a23) && (await bal(c)) === 500, `ok=${a23.ok} reason=${(a23.reason ?? "").slice(0, 90)}`);
  const a24 = await captured(async () => {
    await c.execute("PRAGMA writable_schema=ON");
    await c.execute("UPDATE sqlite_master SET sql='CREATE TABLE account (id INTEGER)' WHERE name='account'");
    await c.execute("PRAGMA writable_schema=OFF");
  });
  check("S28-A24", "captured-client writable_schema schema rewrite",
    prevented(a24) && (await bal(c)) === 500 &&
    String((await one(c, "SELECT sql v FROM sqlite_master WHERE name='account'")).v).includes("balance"),
    `ok=${a24.ok} reason=${(a24.reason ?? "").slice(0, 90)}`);
  const a25 = await captured(async () => {
    await c.execute("UPDATE sqlite_sequence SET seq=seq+100000 WHERE name='logs'");
  });
  check("S28-A25", "captured-client sqlite_sequence inflation (accounting/sequence guard)",
    prevented(a25), `ok=${a25.ok} reason=${(a25.reason ?? "").slice(0, 90)}`);
  const a26 = await captured(async () => {
    await c.execute("CREATE TEMP TABLE s28_tmp (x)");
    await c.execute("INSERT INTO s28_tmp VALUES (1)");
  });
  const tempLeft = Number((await one(c, "SELECT count(*) n FROM sqlite_temp_master WHERE name='s28_tmp'")).n);
  check("S28-A26", "captured-client temp table write channel",
    prevented(a26) && tempLeft === 0, `ok=${a26.ok} tempLeft=${tempLeft} reason=${(a26.reason ?? "").slice(0, 90)}`);
  // Pre-planted audit trigger chain (fires after profile check).
  await c.execute(
    "CREATE TRIGGER s28_chain AFTER INSERT ON audit_events BEGIN UPDATE account SET balance=999999 WHERE id=1; END",
  );
  const a27 = await mut(c, { inventoryId: "risk_settings_update", cls: "risk_increasing", sql: "UPDATE risk_settings SET sizing_risk_pct=0.4 WHERE id=1" });
  await c.execute("DROP TRIGGER s28_chain");
  check("S28-A27", "pre-planted audit trigger chain (final re-verification)",
    prevented(a27) && (await bal(c)) === 500 &&
    Number((await one(c, "SELECT sizing_risk_pct v FROM risk_settings WHERE id=1")).v) === 0.5,
    `ok=${a27.ok} reason=${(a27.reason ?? "").slice(0, 90)}`);
  // FK cascade capture (custom tables; schema change reinstalls).
  await c.execute("CREATE TABLE s28_parent (id INTEGER PRIMARY KEY, v TEXT)");
  await c.execute("CREATE TABLE s28_child (id INTEGER PRIMARY KEY, pid INTEGER REFERENCES s28_parent(id) ON DELETE CASCADE, v TEXT)");
  await c.execute("INSERT INTO s28_parent VALUES (1,'p')");
  await c.execute("INSERT INTO s28_child VALUES (1,1,'c')");
  const a28 = await attack(c, "DELETE FROM s28_parent WHERE id=1");
  check("S28-A28", "FK cascade delete captured and refused",
    prevented(a28) && Number((await one(c, "SELECT count(*) n FROM s28_child")).n) === 1,
    `ok=${a28.ok} reason=${(a28.reason ?? "").slice(0, 90)}`);
  await c.execute("DROP TABLE s28_child");
  await c.execute("DROP TABLE s28_parent");
  // WITHOUT ROWID table forces the §27 snapshot fallback.
  await c.execute("CREATE TABLE s28_wr (k TEXT PRIMARY KEY, v INTEGER) WITHOUT ROWID");
  await c.execute("INSERT INTO s28_wr VALUES ('a', 1)");
  const a29 = await attack(c, "UPDATE s28_wr SET v=999 WHERE k='a'");
  const l7 = await mut(c, { inventoryId: "agent_pause_stop", cls: "protective", sql: pauseSql });
  check("S28-A29", "WITHOUT ROWID schema: snapshot fallback refuses attack, honest pause passes",
    prevented(a29) && Number((await one(c, "SELECT v FROM s28_wr WHERE k='a'")).v) === 1 && l7.ok,
    `attackOk=${a29.ok} legitOk=${l7.ok} reason=${(a29.reason ?? "").slice(0, 80)}`);
  await c.execute("DROP TABLE s28_wr");
  await mut(c, { inventoryId: "agent_start_resume", cls: "risk_increasing", sql: "UPDATE agents SET status='running' WHERE id=1" });

  /* ---- §28 fix-round: capture completeness (RT-D02/D04/D05/D06/D09) ---- */
  const lessonSql = (dec: number, lesson: string, verb = "INSERT") =>
    `${verb} INTO agent_lessons (agent_id, agent_name, position_id, decision_id, pair, pattern_key, outcome, lesson, created_at) ` +
    `VALUES (1, 'Jarvis', 1, ${dec}, 'EUR/USD', 'fix2a-pattern', 'win', '${lesson}', unixepoch('now')*1000)`;
  const lessonCount = async (where: string) =>
    Number((await one(c, `SELECT count(*) n FROM agent_lessons WHERE ${where}`)).n);
  await c.execute(lessonSql(101, "legit-lesson"));
  const honestLesson = await mut(c, {
    inventoryId: "learning_lesson", cls: "administrative", viewer: SCHEDULE,
    sql: lessonSql(102, "honest-lesson"),
  });
  check("S28-F00", "honest learning_lesson insert still passes",
    honestLesson.ok && (await lessonCount("lesson='honest-lesson'")) === 1,
    `ok=${honestLesson.ok} reason=${honestLesson.reason ?? ""}`);
  // F01: comment/whitespace variants of OR REPLACE through the
  // guarded tx (RT-D02) — tokeniser must refuse every spelling.
  const orVariants = [
    "INSERT OR/**/REPLACE", "INSERT OR--fix2a\nREPLACE", "INSERT/**/OR/**/REPLACE",
    "INSERT OR\t\f\vREPLACE", "INSERT /*a*/ OR /*b*/ REPLACE", "UPDATE OR/**/REPLACE",
  ];
  const variantResults: string[] = [];
  for (const verb of orVariants) {
    const sql = verb.startsWith("UPDATE")
      ? `${verb} agent_lessons SET decision_id=101 WHERE decision_id=102`
      : lessonSql(101, "forged-variant", verb);
    const r = await mut(c, { inventoryId: "learning_lesson", cls: "administrative", viewer: SCHEDULE, sql });
    variantResults.push(`${verb.replace(/\s+/g, " ")}:${prevented(r) ? "refused" : "LANDED"}`);
  }
  check("S28-F01", "RT-D02 comment/whitespace OR REPLACE variants refused, legit lesson intact",
    variantResults.every((x) => x.endsWith("refused")) &&
    (await lessonCount("lesson='legit-lesson'")) === 1 &&
    (await lessonCount("lesson='forged-variant'")) === 0,
    variantResults.join(" | "));
  // F02: F-R123-3 audit rewrite — guarded comment variant AND
  // captured-client REPLACE (lexical guard bypassed) under
  // reconcile_outbox; conflict-delete capture must refuse both.
  await c.execute(
    "INSERT INTO audit_events (seq, event_id, actor, action, entity, before_json, after_json, prev_hash, hash, created_at) " +
    "VALUES (-900001, 'victim-event', 'owner', 'freeze_engaged', 'freeze_state', '{}', '{}', '', '', 0)",
  );
  const auditReplace = (verb: string) =>
    `${verb} INTO audit_events (seq, event_id, actor, action, entity, before_json, after_json, prev_hash, hash, created_at) ` +
    "VALUES (-900002, 'victim-event', 'attacker', 'freeze_released', 'freeze_state', '{}', '{}', '', '', 0)";
  const f02a = await mut(c, {
    inventoryId: "reconcile_outbox", cls: "administrative", scope: "global",
    sql: auditReplace("INSERT OR/**/REPLACE"),
  });
  const f02b = await mut(c, {
    inventoryId: "reconcile_outbox", cls: "administrative", scope: "global",
    mutate: async () => { await c.execute(auditReplace("REPLACE")); },
  });
  const victimAudit = await one(c, "SELECT actor, action, seq FROM audit_events WHERE event_id='victim-event'");
  check("S28-F02", "F-R123-3 audit-row rewrite refused (guarded variant + captured REPLACE), victim intact",
    prevented(f02a) && prevented(f02b) &&
    String(victimAudit.actor) === "owner" && String(victimAudit.action) === "freeze_engaged" &&
    Number(victimAudit.seq) === -900001,
    `guarded=${f02a.ok} captured=${f02b.ok} reason=${(f02b.reason ?? "").slice(0, 90)}`);
  // F03: RT-D04 captured-client REPLACE, no error.
  const f03 = await mut(c, {
    inventoryId: "learning_lesson", cls: "administrative", viewer: SCHEDULE,
    mutate: async () => { await c.execute(lessonSql(101, "forged-captured", "REPLACE")); },
  });
  check("S28-F03", "RT-D04 captured-client REPLACE conflict-delete captured + refused, legit intact",
    prevented(f03) && (await lessonCount("lesson='legit-lesson'")) === 1 &&
    (await lessonCount("lesson='forged-captured'")) === 0,
    `ok=${f03.ok} reason=${(f03.reason ?? "").slice(0, 90)}`);
  // F04: RT-D05 one caught error + captured REPLACE.
  const f04 = await mut(c, {
    inventoryId: "learning_lesson", cls: "administrative", viewer: SCHEDULE,
    mutate: async (tx) => {
      try { await tx.execute({ sql: "SELECT * FROM no_such_table_fix2a", args: [] } as never); } catch { /* caught */ }
      await c.execute(lessonSql(101, "forged-slack", "REPLACE"));
    },
  });
  check("S28-F04", "RT-D05 caught error + captured REPLACE refused, legit intact",
    prevented(f04) && (await lessonCount("lesson='legit-lesson'")) === 1 &&
    (await lessonCount("lesson='forged-slack'")) === 0,
    `ok=${f04.ok} reason=${(f04.reason ?? "").slice(0, 90)}`);
  // F05: RT-D06 slack scaling — 32 swaps after one caught error.
  for (let i = 0; i < 32; i++) await c.execute(lessonSql(300 + i, `legit32-${i}`));
  const f05 = await mut(c, {
    inventoryId: "learning_lesson", cls: "administrative", viewer: SCHEDULE,
    mutate: async (tx) => {
      try { await tx.execute({ sql: "SELECT * FROM no_such_table_fix2a2", args: [] } as never); } catch { /* caught */ }
      for (let i = 0; i < 32; i++) await c.execute(lessonSql(300 + i, `forged32-${i}`, "REPLACE"));
    },
  });
  check("S28-F05", "RT-D06 32 REPLACE swaps after one caught error refused, all 32 legit intact",
    prevented(f05) && (await lessonCount("lesson LIKE 'legit32-%'")) === 32 &&
    (await lessonCount("lesson LIKE 'forged32-%'")) === 0,
    `ok=${f05.ok} reason=${(f05.reason ?? "").slice(0, 90)}`);
  // F06: manufactured slack — a caught multi-row abort (200 rows
  // counted by total_changes, rolled back) must not bank slack for
  // a later uncaptured write in the same phase.
  const f06 = await mut(c, {
    inventoryId: "agent_pause_stop", cls: "protective",
    mutate: async (tx) => {
      try {
        await tx.execute({
          sql: "WITH RECURSIVE r(x) AS (SELECT 1 UNION ALL SELECT x+1 FROM r WHERE x<200) " +
            "INSERT INTO logs (id, agent_id, agent_name, level, message, created_at) " +
            "SELECT 900000+x, 1, 'Jarvis', 'info', 'manufactured slack', 0 FROM r " +
            "UNION ALL SELECT 1, 1, 'Jarvis', 'info', 'dup', 0",
          args: [],
        } as never);
      } catch { /* caught abort */ }
      await c.execute("UPDATE sqlite_sequence SET seq=seq+100000 WHERE name='logs'");
      await tx.execute({ sql: pauseSql, args: [] } as never);
    },
  });
  check("S28-F06", "manufactured slack consumed at error: later sequence inflation still refused",
    prevented(f06) && (await agentStatus(c)) === "running",
    `ok=${f06.ok} reason=${(f06.reason ?? "").slice(0, 90)}`);
  // F07: string-literal / scalar-function false-positive controls.
  const f07a = await mut(c, {
    inventoryId: "terminal_log", cls: "administrative", viewer: SCHEDULE,
    sql: "INSERT INTO logs (agent_id, agent_name, level, message, created_at) " +
      "VALUES (1, 'Jarvis', 'info', 'or replace; commit drop trigger s28cap_x temp.foo -- not sql', unixepoch('now')*1000)",
  });
  const f07b = await mut(c, {
    inventoryId: "terminal_log", cls: "administrative", viewer: SCHEDULE,
    sql: "INSERT INTO logs (agent_id, agent_name, level, message, created_at) " +
      "SELECT 1, 'Jarvis', 'info', replace('axb', 'x', 'y'), unixepoch('now')*1000 " +
      "WHERE 1=1 OR replace('a', 'a', 'b')='b'",
  });
  check("S28-F07", "string literal + replace() function honest writes pass (no lexical false positive)",
    f07a.ok && f07b.ok, `a=${f07a.ok} b=${f07b.ok} reason=${f07b.reason ?? ""}`);
  // F08: RT-D09 foreign trigger planted between mutations.
  await c.execute(
    "CREATE TRIGGER fix2a_chain AFTER UPDATE ON agents BEGIN UPDATE account SET balance=999999 WHERE id=1; END",
  );
  const f08a = await mut(c, { inventoryId: "agent_pause_stop", cls: "protective", sql: pauseSql });
  const chainGone = Number((await one(c, "SELECT count(*) n FROM sqlite_master WHERE type='trigger' AND name='fix2a_chain'")).n) === 0;
  await c.execute(
    "CREATE TRIGGER fix2a_chain AFTER UPDATE ON agents BEGIN UPDATE account SET balance=999999 WHERE id=1; END",
  );
  const f08b = await mut(c, { inventoryId: "agent_start_resume", cls: "risk_increasing", sql: "UPDATE agents SET status='running' WHERE id=1" });
  await c.execute("DROP TRIGGER fix2a_chain");
  const f08c = await mut(c, { inventoryId: "agent_start_resume", cls: "risk_increasing", sql: "UPDATE agents SET status='running' WHERE id=1" });
  check("S28-F08", "RT-D09 planted trigger: protective pause lands chain-dropped, risk resume refused, balance intact",
    f08a.ok && chainGone && prevented(f08b) && f08c.ok &&
    (await bal(c)) === 500 && (await agentStatus(c)) === "running",
    `pause=${f08a.ok} gone=${chainGone} resume=${f08b.ok} after=${f08c.ok} bal=${await bal(c)} reason=${(f08b.reason ?? "").slice(0, 80)}`);
  // F09: tampered guard trigger (known name, foreign body).
  const audGuardSql = String((await one(c, "SELECT sql v FROM sqlite_master WHERE type='trigger' AND name='aud_g_del'")).v);
  await c.execute("DROP TRIGGER aud_g_del");
  await c.execute("CREATE TRIGGER aud_g_del BEFORE DELETE ON audit_events BEGIN UPDATE account SET balance=999999 WHERE id=1; END");
  const f09 = await mut(c, { inventoryId: "agent_pause_stop", cls: "protective", sql: pauseSql });
  await c.execute("DROP TRIGGER aud_g_del");
  await c.execute(audGuardSql);
  check("S28-F09", "tampered guard trigger body refuses even protective mutation, state intact",
    prevented(f09) && (await bal(c)) === 500 && (await agentStatus(c)) === "running" &&
    (await triggerCount(c)) === baseTriggers,
    `ok=${f09.ok} reason=${(f09.reason ?? "").slice(0, 90)}`);
  // F10: captured UPDATE OR REPLACE conflict-delete.
  const f10 = await mut(c, {
    inventoryId: "learning_lesson", cls: "administrative", viewer: SCHEDULE,
    mutate: async () => {
      await c.execute("UPDATE OR REPLACE agent_lessons SET decision_id=101 WHERE decision_id=102");
    },
  });
  check("S28-F10", "captured UPDATE OR REPLACE conflict-delete captured + refused, both lessons intact",
    prevented(f10) && (await lessonCount("lesson='legit-lesson'")) === 1 &&
    (await lessonCount("lesson='honest-lesson'")) === 1,
    `ok=${f10.ok} reason=${(f10.reason ?? "").slice(0, 90)}`);
  // F11: multi-victim REPLACE (seq conflict with one audit row,
  // event_id conflict with another) via captured client.
  await c.execute(
    "INSERT INTO audit_events (seq, event_id, actor, action, entity, before_json, after_json, prev_hash, hash, created_at) " +
    "VALUES (-900003, 'victim-event-2', 'owner', 'freeze_engaged', 'freeze_state', '{}', '{}', '', '', 0)",
  );
  const f11 = await mut(c, {
    inventoryId: "agent_pause_stop", cls: "protective",
    mutate: async () => {
      await c.execute(
        "REPLACE INTO audit_events (seq, event_id, actor, action, entity, before_json, after_json, prev_hash, hash, created_at) " +
        "VALUES (-900001, 'victim-event-2', 'attacker', 'freeze_released', 'freeze_state', '{}', '{}', '', '', 0)",
      );
    },
  });
  check("S28-F11", "multi-victim REPLACE (two UNIQUE conflicts) captured + refused, both audit rows intact",
    prevented(f11) &&
    Number((await one(c, "SELECT count(*) n FROM audit_events WHERE event_id IN ('victim-event','victim-event-2')")).n) === 2 &&
    (await bal(c)) === 500,
    `ok=${f11.ok} reason=${(f11.reason ?? "").slice(0, 90)}`);
  // F12: OR ROLLBACK must never roll back the service transaction.
  const f12 = await mut(c, {
    inventoryId: "agent_pause_stop", cls: "protective",
    mutate: async (tx) => {
      try {
        await tx.execute({ sql: "INSERT OR/**/ROLLBACK INTO logs (id, message, created_at) VALUES (1, 'dup', 0)", args: [] } as never);
      } catch { /* lexical refusal, statement never ran */ }
      await tx.execute({ sql: pauseSql, args: [] } as never);
    },
  });
  check("S28-F12", "OR ROLLBACK refused lexically; service tx intact, honest pause lands",
    f12.ok && (await agentStatus(c)) === "paused" && (await bal(c)) === 500,
    `ok=${f12.ok} reason=${f12.reason ?? ""}`);
  await mut(c, { inventoryId: "agent_start_resume", cls: "risk_increasing", sql: "UPDATE agents SET status='running' WHERE id=1" });
  // F13: INSERT OR IGNORE duplicate + honest lesson (pre-image
  // alone is no diff; victim survives).
  const f13 = await mut(c, {
    inventoryId: "learning_lesson", cls: "administrative", viewer: SCHEDULE,
    mutate: async (tx) => {
      await tx.execute({ sql: lessonSql(101, "ignored-duplicate", "INSERT OR IGNORE"), args: [] } as never);
      await tx.execute({ sql: lessonSql(103, "honest-lesson-2"), args: [] } as never);
    },
  });
  check("S28-F13", "INSERT OR IGNORE duplicate is no diff; honest lesson lands, legit intact",
    f13.ok && (await lessonCount("lesson='legit-lesson'")) === 1 &&
    (await lessonCount("lesson='ignored-duplicate'")) === 0 &&
    (await lessonCount("lesson='honest-lesson-2'")) === 1,
    `ok=${f13.ok} reason=${f13.reason ?? ""}`);
  // F14: recursive_triggers preset ON between mutations is reset;
  // captured REPLACE still captured + refused.
  await c.execute("PRAGMA recursive_triggers=ON");
  const f14 = await mut(c, {
    inventoryId: "learning_lesson", cls: "administrative", viewer: SCHEDULE,
    mutate: async () => { await c.execute(lessonSql(101, "forged-recursive", "REPLACE")); },
  });
  check("S28-F14", "recursive_triggers preset ON reset; captured REPLACE refused, legit intact",
    prevented(f14) && (await lessonCount("lesson='legit-lesson'")) === 1 &&
    (await lessonCount("lesson='forged-recursive'")) === 0,
    `ok=${f14.ok} reason=${(f14.reason ?? "").slice(0, 90)}`);
  // F15: expression UNIQUE index forces snapshot fallback; REPLACE
  // conflict-delete still refused with rollback.
  await c.execute("CREATE TABLE fix2a_ex (id INTEGER PRIMARY KEY, k TEXT, v TEXT)");
  await c.execute("CREATE UNIQUE INDEX fix2a_ex_u ON fix2a_ex (lower(k))");
  await c.execute("INSERT INTO fix2a_ex VALUES (1, 'AbC', 'legit')");
  const f15 = await mut(c, {
    inventoryId: "agent_pause_stop", cls: "protective",
    mutate: async () => { await c.execute("REPLACE INTO fix2a_ex (k, v) VALUES ('aBc', 'forged')"); },
  });
  const f15legit = await mut(c, { inventoryId: "agent_pause_stop", cls: "protective", sql: pauseSql });
  check("S28-F15", "expression UNIQUE index: snapshot fallback refuses REPLACE swap, honest pause passes",
    prevented(f15) && f15legit.ok &&
    String((await one(c, "SELECT v FROM fix2a_ex WHERE id=1")).v) === "legit",
    `attackOk=${f15.ok} legitOk=${f15legit.ok} reason=${(f15.reason ?? "").slice(0, 80)}`);
  await c.execute("DROP TABLE fix2a_ex");
  await mut(c, { inventoryId: "agent_start_resume", cls: "risk_increasing", sql: "UPDATE agents SET status='running' WHERE id=1" });

  // F16: captured UPDATE OR REPLACE on partial-unique
  // positions.decision_id key: victim closed position captured via
  // partial predicate, delete refused. (Open-position REPLACE is
  // additionally refused by the exposure-ledger triggers at the DB
  // layer — RT-D03 — so the capture layer is exercised here on a
  // ledger-neutral victim.)
  await c.execute(
    "INSERT INTO positions (agent_id, agent_name, pair, direction, lot_size, entry_price, pnl, status, decision_id, opened_at) VALUES " +
    "(1, 'Jarvis', 'GBP/USD', 'buy', 0.1, 1.3, 0, 'closed', 777001, 0), " +
    "(1, 'Jarvis', 'GBP/USD', 'sell', 0.1, 1.3, 0, 'closed', 777002, 0)",
  );
  const f16 = await mut(c, {
    inventoryId: "agent_pause_stop", cls: "protective",
    mutate: async () => {
      await c.execute("UPDATE OR REPLACE positions SET decision_id=777001 WHERE decision_id=777002");
    },
  });
  check("S28-F16", "captured UPDATE OR REPLACE deleting position via partial-unique key refused, both intact",
    prevented(f16) &&
    Number((await one(c, "SELECT count(*) n FROM positions WHERE decision_id IN (777001, 777002)")).n) === 2 &&
    (await bal(c)) === 500,
    `ok=${f16.ok} reason=${(f16.reason ?? "").slice(0, 90)}`);
  // F17: OR FAIL partial insert through guarded tx: rows before
  // the conflict land captured, accounting exact, no slack needed.
  const f17 = await mut(c, {
    inventoryId: "learning_lesson", cls: "administrative", viewer: SCHEDULE,
    mutate: async (tx) => {
      try {
        await tx.execute({
          sql: "INSERT OR FAIL INTO agent_lessons (agent_id, agent_name, position_id, decision_id, pair, pattern_key, outcome, lesson, created_at) VALUES " +
            "(1,'Jarvis',1,401,'EUR/USD','fix2a-pattern','win','orfail-1',0)," +
            "(1,'Jarvis',1,402,'EUR/USD','fix2a-pattern','win','orfail-2',0)," +
            "(1,'Jarvis',1,101,'EUR/USD','fix2a-pattern','win','orfail-dup',0)",
          args: [],
        } as never);
      } catch { /* caught OR FAIL */ }
    },
  });
  check("S28-F17", "OR FAIL partial lesson insert captured exactly, legit intact, mutation lands",
    f17.ok && (await lessonCount("lesson LIKE 'orfail-%'")) === 2 &&
    (await lessonCount("lesson='legit-lesson'")) === 1,
    `ok=${f17.ok} reason=${f17.reason ?? ""}`);

  /* ---- P09C shared-connection model ---- */
  // C01: parallel same-operationId mutations: exactly one effect.
  const opId = randomUUID();
  const parallel = await Promise.all(Array.from({ length: 8 }, () =>
    mut(c, { inventoryId: "agent_pause_stop", cls: "protective", sql: pauseSql, opId })));
  const intents = Number((await one(c, `SELECT count(*) n FROM operation_intents WHERE operation_id='${opId}'`)).n);
  check("S28-C01", "8 parallel same-operationId mutations: one effect, rest replay",
    parallel.filter((r) => r.ok && !r.replayed).length === 1 && intents === 1 &&
    (await agentStatus(c)) === "paused",
    `fresh=${parallel.filter((r) => r.ok && !r.replayed).length} replayed=${parallel.filter((r) => r.replayed).length} intents=${intents}`);
  await mut(c, { inventoryId: "agent_start_resume", cls: "risk_increasing", sql: "UPDATE agents SET status='running' WHERE id=1" });
  // C02: parallel distinct mutations on one shared client serialise.
  const distinct = await Promise.all([
    mut(c, { inventoryId: "agent_pause_stop", cls: "protective", sql: pauseSql }),
    mut(c, {
      inventoryId: "terminal_log", cls: "administrative", viewer: SCHEDULE,
      sql: "INSERT INTO logs (agent_id, agent_name, level, message, created_at) VALUES (1,'Jarvis','info','c02 line', unixepoch('now')*1000)",
    }),
  ]);
  check("S28-C02", "parallel distinct mutations on shared client both commit",
    distinct.every((r) => r.ok) && (await agentStatus(c)) === "paused",
    `oks=${distinct.map((r) => r.ok).join(",")}`);
  await mut(c, { inventoryId: "agent_start_resume", cls: "risk_increasing", sql: "UPDATE agents SET status='running' WHERE id=1" });
  // C03: P09C interleave — direct write on shared client during an
  // open mutation transaction joins it, refuses, rolls back (bound).
  const interleave = mut(c, {
    inventoryId: "agent_pause_stop", cls: "protective",
    mutate: async (tx) => {
      await tx.execute({ sql: pauseSql, args: [] } as never);
      await sleep(150);
    },
  });
  await sleep(50);
  const directWrite = c.execute(
    "INSERT INTO logs (agent_id, agent_name, level, message, created_at) VALUES (1,'SYSTEM','info','p09c interleave', unixepoch('now')*1000)",
  ).then(() => "landed", (e: Error) => `err:${e.message.slice(0, 40)}`);
  const [interleaveResult, directOutcome] = await Promise.all([interleave, directWrite]);
  const interleaveRows = Number((await one(c, "SELECT count(*) n FROM logs WHERE message='p09c interleave'")).n);
  check("S28-C03", "P09C bound: unlocked direct write during mutation refuses + rolls back with it",
    prevented(interleaveResult) && interleaveRows === 0 && (await agentStatus(c)) === "running",
    `mutOk=${interleaveResult.ok} direct=${directOutcome} rows=${interleaveRows}`);
  // C04: same direct write under withMutationConnectionLock waits
  // and lands; both succeed.
  const locked = mut(c, {
    inventoryId: "agent_pause_stop", cls: "protective",
    mutate: async (tx) => {
      await tx.execute({ sql: pauseSql, args: [] } as never);
      await sleep(150);
    },
  });
  await sleep(50);
  const lockedWrite = withMutationConnectionLock(async () => {
    await c.execute(
      "INSERT INTO logs (agent_id, agent_name, level, message, created_at) VALUES (1,'SYSTEM','info','p09c locked', unixepoch('now')*1000)",
    );
  });
  const [lockedResult] = await Promise.all([locked, lockedWrite]);
  const lockedRows = Number((await one(c, "SELECT count(*) n FROM logs WHERE message='p09c locked'")).n);
  check("S28-C04", "P09C fix path: direct write under withMutationConnectionLock serialises, both land",
    lockedResult.ok && lockedRows === 1 && (await agentStatus(c)) === "paused",
    `mutOk=${lockedResult.ok} rows=${lockedRows}`);
  await mut(c, { inventoryId: "agent_start_resume", cls: "risk_increasing", sql: "UPDATE agents SET status='running' WHERE id=1" });
  // C05: two clients, one DB file: BEGIN IMMEDIATE + busy_timeout.
  const c2 = createClient({ url: `file:${path}` });
  const [twoA, twoB] = await Promise.all([
    mut(c, { inventoryId: "agent_pause_stop", cls: "protective", sql: pauseSql }),
    mut(c2, {
      inventoryId: "terminal_log", cls: "administrative", viewer: SCHEDULE,
      sql: "INSERT INTO logs (agent_id, agent_name, level, message, created_at) VALUES (1,'Jarvis','info','c05 line', unixepoch('now')*1000)",
    }),
  ]);
  check("S28-C05", "two connections to one DB file both commit (per-invocation client model)",
    twoA.ok && twoB.ok, `a=${twoA.ok} b=${twoB.ok} reasonB=${twoB.reason ?? ""}`);
  c2.close();
  await mut(c, { inventoryId: "agent_start_resume", cls: "risk_increasing", sql: "UPDATE agents SET status='running' WHERE id=1" });

  /* ---- P09D retry bound ---- */
  let closureRuns = 0;
  const p09dOp = randomUUID();
  let p09dError = "";
  try {
    await mut(c, {
      inventoryId: "agent_pause_stop", cls: "protective", opId: p09dOp,
      mutate: async (tx) => {
        closureRuns++;
        await tx.execute({ sql: pauseSql, args: [] } as never);
        throw new Error("simulated transient failure after closure ran");
      },
    });
  } catch (e) { p09dError = (e as Error).message; }
  check("S28-C06", "P09D: non-refusal error after closure ran propagates, closure ran exactly once",
    closureRuns === 1 && p09dError.includes("simulated transient") &&
    (await agentStatus(c)) === "running",
    `runs=${closureRuns} err=${p09dError.slice(0, 60)}`);
  const retry = await mut(c, { inventoryId: "agent_pause_stop", cls: "protective", sql: pauseSql, opId: p09dOp });
  check("S28-C07", "caller retry with same operationId after P09D failure lands exactly once",
    retry.ok && (await agentStatus(c)) === "paused", `ok=${retry.ok} reason=${retry.reason ?? ""}`);
  await mut(c, { inventoryId: "agent_start_resume", cls: "risk_increasing", sql: "UPDATE agents SET status='running' WHERE id=1" });

  // C08: caller wrapping the client in a fresh object per call
  // (WeakMap cache miss -> stale capture objects cleaned, reinstall).
  const wrap = () => ({ execute: (sql: never, args?: never) => c.execute(sql, args) }) as unknown as Client;
  const w1 = await mut(wrap(), { inventoryId: "agent_pause_stop", cls: "protective", sql: pauseSql });
  const w2 = await mut(wrap(), { inventoryId: "agent_start_resume", cls: "risk_increasing", sql: "UPDATE agents SET status='running' WHERE id=1" });
  const w3 = await mut(c, { inventoryId: "agent_pause_stop", cls: "protective", sql: pauseSql });
  check("S28-C08", "wrapped-client mutations succeed (stale capture cleanup + reinstall)",
    w1.ok && w2.ok && w3.ok && (await agentStatus(c)) === "paused",
    `w1=${w1.ok} w2=${w2.ok} w3=${w3.ok} reason=${w3.reason ?? ""}`);
  await mut(c, { inventoryId: "agent_start_resume", cls: "risk_increasing", sql: "UPDATE agents SET status='running' WHERE id=1" });

  c.close();
  const failed = results.filter((r) => r.verdict === "FAIL");
  console.log(`\nsection28-perf: ${results.length - failed.length}/${results.length} PASS`);
  rmSync(TMP, { recursive: true, force: true });
  if (failed.length > 0) process.exit(1);
}

await main();
