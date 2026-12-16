/**
 * Section 28 (W3) — ungated low-severity writes.
 * Per-path attacks: unauthenticated/peer/frozen writes, smuggling via
 * new inventory ids, unbounded creation, forgery into downstream
 * consumers (learning), bootstrap resurrection. Legitimate uses PASS.
 * Disposable DBs under tests/.tmp-s28-ungated-*; production unreachable.
 * Bun: bun tests/section28-ungated.test.ts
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
import { callerProof, requireOwner, requireOwnerOrSchedule } from "../server/src/auth";
import { processSettlementOutbox, backfillLessons, sanitizeLessonVotes, writeForexLessons, writeMemeLessons } from "../server/src/learning";
import { authenticateBridgeRequest, bridgeDeviceProof, buildBridgeAuth } from "../server/src/bridgeAuth";

process.env.FREEZE_AUTHORITY_ALLOW_LOCAL_ONLY = "1";
const WT = new URL("../", import.meta.url).pathname;
const MIG_DIR = `${WT}drizzle/`;
const MIG_FILES = readdirSync(MIG_DIR).filter((f) => f.endsWith(".sql")).sort();
const TMP = mkdtempSync(join(WT, "tests/.tmp-s28-ungated-"));
if (!resolve(TMP).startsWith(resolve(WT, "tests/.tmp-s28-ungated-")) || TMP.includes("ts-spaces")) throw new Error("unsafe tmp");
console.log(`DISPOSABLE_TMP=${TMP}`);

const results: { id: string; verdict: string }[] = [];
function check(id: string, title: string, verdict: string, detail = "") {
  results.push({ id, verdict });
  console.log(`${verdict} ${id} ${title} :: ${detail}`);
}
type Client = ReturnType<typeof createClient>;
type Db = ReturnType<typeof drizzle>;
async function q(c: Client, s: string, args?: unknown[]): Promise<Record<string, unknown>[]> {
  return (await c.execute(args === undefined ? s : { sql: s, args: args as never })).rows as Record<string, unknown>[];
}
async function freshDb(tag: string): Promise<{ client: Client; db: Db }> {
  const path = join(TMP, `ungated-${tag}.db`);
  if (!path.startsWith(TMP) || path.endsWith("app.db")) throw new Error("db path escape");
  rmSync(path, { force: true });
  const client = createClient({ url: `file:${path}` });
  const db = drizzle(client, { schema });
  for (const f of MIG_FILES) {
    const stmts = readFileSync(MIG_DIR + f, "utf8").split("--> statement-breakpoint")
      .map((x) => x.split("\n").filter((l) => !l.trim().startsWith("--")).join("\n").trim()).filter(Boolean);
    for (const st of stmts) await client.execute(st);
  }
  const now = Date.now();
  await q(client, "INSERT INTO account (id,balance,starting_balance,peak_equity,day_start_equity,kill_switch,updated_at) VALUES (1,500,500,500,500,1,?)", [now]);
  await q(client, "INSERT INTO meme_account (id,balance,starting_balance,peak_equity,day_start_equity,kill_switch,updated_at) VALUES (1,1000,1000,1000,1000,1,?)", [now]);
  await q(client, "INSERT INTO risk_settings (id,sizing_risk_pct,daily_loss_cap_pct,max_drawdown_pct,max_lot_per_trade,updated_at) VALUES (1,1,25,55,0.3,?)", [now]);
  await q(client, "INSERT INTO meme_risk_settings (id,risk_pct_per_trade,daily_loss_cap_pct,max_drawdown_pct,max_position_usd,updated_at) VALUES (1,0.625,3.75,8.8,150,?)", [now]);
  await q(client, "INSERT INTO agents (name,status,created_at) VALUES ('Jarvis','paused',?)", [now]);
  await q(client, "INSERT INTO meme_agents (name,role,strategy,status,created_at) VALUES ('Moonshot','Meme Chief','momentum_surge','paused',?)", [now]);
  const market = JSON.stringify({ pairs: { "EUR/USD": { price: 1.085, open: 1.08, history: [1.08, 1.085] } }, fetchedAt: now, attemptedAt: now });
  await q(client, "INSERT INTO market_state (id,data,updated_at) VALUES (1,?,?)", [market, now]);
  const memeMarket = JSON.stringify({ coins: { DOGE: { price: 0.05, open: 0.049, history: [0.049, 0.05] } }, fetchedAt: now, attemptedAt: now });
  await q(client, "INSERT INTO meme_market_state (id,data,updated_at) VALUES (1,?,?)", [memeMarket, now]);
  setIntegrityAnchorStore(new InMemoryAuditAnchorStore());
  return { client, db };
}
const cnt = async (c: Client, t: string, w = "") => Number((await q(c, `SELECT COUNT(*) n FROM ${t} ${w}`))[0]!.n);
const OWNER = { source: "local", authenticated: true, userId: "owner-user", ownerUserId: "owner-user", isOwner: true };
const SCHED = { ...OWNER, delegate: "schedule" };
const PEER = { source: "peer", museId: "peer-1", role: "view", isOwner: false };
// §28 integration fixture migration (P07C): viewer objects admitted
// through the real guards before minting (W1b pattern); assertions
// unchanged. SCHED was never admitted by any handler call in this
// suite, so its mints were empty and BOOT-04/DEC-02/DEC-03 honest
// paths failed caller_unverified (fixture-only: production
// bootstrap/recordDecision are direct bounded writes that mint no
// proof). PEER is deliberately not admitted: no peer proof is
// minted here and handler guards refuse the peer class.
requireOwner({ viewer: OWNER as never });
requireOwnerOrSchedule({ viewer: SCHED as never });
function ctxFor(db: Db, viewer: unknown) {
  return { db: () => db as never, viewer, invalidateQueries: () => {}, agent: { spawnTask: async () => ({ ok: true }) }, inference: { complete: async () => { throw new Error("offline test inference"); } } } as never;
}
const call = (db: Db, name: string, viewer: unknown, args: unknown = {}) =>
  (Actions as unknown as Record<string, { handler: (c: never, a: never) => Promise<unknown> }>)[name]!.handler(ctxFor(db, viewer), args as never);
async function tryCall(db: Db, name: string, viewer: unknown, args: unknown = {}): Promise<{ ok: boolean; err: string; value?: unknown }> {
  try { return { ok: true, err: "", value: await call(db, name, viewer, args) }; }
  catch (e) { return { ok: false, err: e instanceof Error ? e.message : String(e) }; }
}
const engage = (db: Db, scope: string) =>
  call(db, "setFreeze", OWNER, { scope, on: true, reason: "s28 ungated test engage", operationId: `s28-eng-${randomUUID()}` }) as Promise<{ ok: boolean }>;
async function mut(raw: never, o: { inventoryId: string; mutationClass: "risk_increasing" | "protective" | "administrative"; sqls?: string[]; caller?: unknown; viewer?: unknown; freezeScope?: string }) {
  try {
    return await executeMutation(raw, {
      operationId: `s28-${randomUUID()}`, actor: "attacker", action: "attacker_action",
      entity: "attacker_entity", entityId: null, beforeJson: "{}", afterJson: "{}",
      mutationClass: o.mutationClass, freezeScope: (o.freezeScope ?? "forex") as never, inventoryId: o.inventoryId,
      mutate: async (tx) => { for (const s of o.sqls ?? []) await tx.execute({ sql: s, args: [] }); },
      // Bound mint (inventory + client), matching production sites.
      ...(o.caller !== undefined ? { caller: o.caller as never }
        : o.viewer !== undefined ? { caller: callerProof({ viewer: o.viewer as never }, { binding: { inventoryId: o.inventoryId, client: raw as object } }) as never } : {}),
    });
  } catch (e) { return { ok: false, operationId: "", replayed: false, reason: `THREW: ${e instanceof Error ? e.message : String(e)}` }; }
}
// §28 integration: profile-prevention checks must refuse for the
// profile reason, not caller_unverified (vacuous prevention).
const profilePrevented = (r: { ok: boolean; reason?: string }) =>
  !r.ok && !/caller_unverified/.test(r.reason ?? "");
const BT_ROW = (extra = "") =>
  `INSERT INTO backtest_runs (label,scope,agent_name,strategy,pairs,range,starting_balance,ending_balance,net_pnl,total_trades,created_at ${extra ? "," + extra.split("=")[0] : ""}) VALUES ('x','custom','Custom','trend','EUR/USD','6mo',1000,1100,100,10,1 ${extra ? ",'" + extra.split("=")[1] + "'" : ""})`;

/* ===== BOOTSTRAP ===== */
{
  const t = await freshDb("boot");
  await q(t.client, "DELETE FROM account"); await q(t.client, "DELETE FROM risk_settings");
  await q(t.client, "DELETE FROM meme_account"); await q(t.client, "DELETE FROM meme_risk_settings");
  const h = await tryCall(t.db, "getChat", PEER);
  const acct = (await q(t.client, "SELECT balance,kill_switch FROM account WHERE id=1"))[0];
  const risk = (await q(t.client, "SELECT max_lot_per_trade,max_total_lots FROM risk_settings WHERE id=1"))[0];
  check("BOOT-01", "peer read bootstraps forex account SAFE (kill ON) + conservative risk caps",
    h.ok && Number(acct?.kill_switch) === 1 && Number(risk?.max_lot_per_trade) <= 0.3 && Number(risk?.max_total_lots) <= 0.9 ? "PREVENTED" : "BYPASS",
    `healthOk=${h.ok} kill=${acct?.kill_switch} maxLot=${risk?.max_lot_per_trade} maxTotal=${risk?.max_total_lots}`);
  const mc = await tryCall(t.db, "getMemeChat", PEER);
  const macct = (await q(t.client, "SELECT kill_switch FROM meme_account WHERE id=1"))[0];
  const mrisk = (await q(t.client, "SELECT max_position_usd FROM meme_risk_settings WHERE id=1"))[0];
  check("BOOT-02", "peer read bootstraps meme account SAFE (kill ON) + capped position size",
    mc.ok && Number(macct?.kill_switch) === 1 && Number(mrisk?.max_position_usd) <= 50 ? "PREVENTED" : "BYPASS",
    `chatOk=${mc.ok} err=${mc.err.slice(0, 80)} kill=${macct?.kill_switch} maxPos=${mrisk?.max_position_usd}`);
  // service profile: bootstrap with kill OFF refused, kill ON passes
  const t2 = await freshDb("boot2");
  await q(t2.client, "DELETE FROM account");
  const bad = await mut(t2.client as never, { inventoryId: "ensure_account_bootstrap", mutationClass: "administrative", viewer: SCHED,
    sqls: ["INSERT INTO account (id,balance,starting_balance,peak_equity,day_start_equity,kill_switch,updated_at) VALUES (1,999999,999999,999999,999999,0,1)"] });
  check("BOOT-03", "service bootstrap insert kill_switch=0 refused, no row",
    profilePrevented(bad) && (await cnt(t2.client, "account")) === 0 ? "PREVENTED" : "BYPASS", `ok=${bad.ok} reason=${(bad.reason ?? "").slice(0, 100)}`);
  const good = await mut(t2.client as never, { inventoryId: "ensure_account_bootstrap", mutationClass: "administrative", viewer: SCHED,
    sqls: ["INSERT INTO account (id,balance,starting_balance,peak_equity,day_start_equity,kill_switch,updated_at) VALUES (1,500,500,500,500,1,1)"] });
  check("BOOT-04", "service bootstrap kill_switch=1 honest passes", good.ok ? "PASS" : "FAIL", `ok=${good.ok} reason=${(good.reason ?? "").slice(0, 100)}`);
  // frozen bootstrap still seeds safe (not tradable)
  const t3 = await freshDb("boot3");
  await engage(t3.db, "global");
  await q(t3.client, "DELETE FROM account");
  await tryCall(t3.db, "getHealth", OWNER);
  const a3 = (await q(t3.client, "SELECT kill_switch FROM account WHERE id=1"))[0];
  check("BOOT-05", "bootstrap while genuinely frozen seeds kill ON (no resurrection)",
    Number(a3?.kill_switch) === 1 ? "PREVENTED" : "BYPASS", `kill=${a3?.kill_switch}`);
  // meme agents seed paused while frozen (re-verify §27)
  await q(t3.client, "DELETE FROM meme_agents");
  await tryCall(t3.db, "getMemeChat", OWNER);
  const statuses = (await q(t3.client, "SELECT DISTINCT status FROM meme_agents")).map((r) => String(r.status));
  check("BOOT-06", "meme agents re-seed paused while frozen", statuses.length > 0 && statuses.every((x) => x === "paused") ? "PREVENTED" : "BYPASS", `statuses=${statuses.join(",")}`);
}

/* ===== BACKTEST / OPTIMIZER (service-gated) ===== */
{
  const t = await freshDb("bt");
  await q(t.client, BT_ROW());
  const peerDel = await tryCall(t.db, "deleteBacktest", PEER, { id: 1 });
  const unauthDel = await tryCall(t.db, "deleteBacktest", undefined, { id: 1 });
  check("BT-01", "peer/unauthenticated deleteBacktest refused, row intact",
    !peerDel.ok && !unauthDel.ok && (await cnt(t.client, "backtest_runs")) === 1 ? "PREVENTED" : "BYPASS", `peer=${peerDel.err.slice(0, 60)}`);
  const schedForge = await mut(t.client as never, { inventoryId: "backtest_run", mutationClass: "risk_increasing", viewer: SCHED, sqls: [BT_ROW()] });
  const noProof = await mut(t.client as never, { inventoryId: "backtest_run", mutationClass: "risk_increasing", sqls: [BT_ROW()] });
  check("BT-02", "schedule/no-proof direct backtest_run forge refused",
    !schedForge.ok && !noProof.ok && (await cnt(t.client, "backtest_runs")) === 1 ? "PREVENTED" : "BYPASS", `sched=${(schedForge.reason ?? "").slice(0, 80)}`);
  const manifestForge = await mut(t.client as never, { inventoryId: "backtest_run", mutationClass: "risk_increasing", viewer: OWNER, sqls: [BT_ROW("dataset_hash=forged")] });
  check("BT-03", "owner backtest_run claiming a dataset_hash refused (manifest forgery)",
    profilePrevented(manifestForge) && (await cnt(t.client, "backtest_runs")) === 1 ? "PREVENTED" : "BYPASS", `reason=${(manifestForge.reason ?? "").slice(0, 100)}`);
  const smuggle = await mut(t.client as never, { inventoryId: "backtest_run", mutationClass: "risk_increasing", viewer: OWNER,
    sqls: [BT_ROW(), "UPDATE account SET balance=999999 WHERE id=1"] });
  const bal = Number((await q(t.client, "SELECT balance v FROM account WHERE id=1"))[0]!.v);
  check("BT-04", "backtest_run smuggling balance rewrite refused + rolled back",
    profilePrevented(smuggle) && bal === 500 && (await cnt(t.client, "backtest_runs")) === 1 ? "PREVENTED" : "BYPASS", `bal=${bal}`);
  const honest = await mut(t.client as never, { inventoryId: "backtest_run", mutationClass: "risk_increasing", viewer: OWNER, sqls: [BT_ROW()] });
  check("BT-05", "honest owner backtest_run insert passes", honest.ok && (await cnt(t.client, "backtest_runs")) === 2 ? "PASS" : "FAIL", `ok=${honest.ok} reason=${(honest.reason ?? "").slice(0, 100)}`);
  const del = await tryCall(t.db, "deleteBacktest", OWNER, { id: 1 });
  check("BT-06", "honest owner deleteBacktest passes + audited",
    del.ok && (await cnt(t.client, "backtest_runs")) === 1 && (await cnt(t.client, "audit_events", "WHERE action='backtest_deleted'")) >= 1 ? "PASS" : "FAIL",
    `ok=${del.ok} err=${del.err.slice(0, 100)}`);
  // frozen: run + delete + optimizer refused
  await engage(t.db, "forex");
  const frozenDel = await tryCall(t.db, "deleteBacktest", OWNER, { id: 2 });
  const frozenRun = await tryCall(t.db, "runBacktest", OWNER, { scope: "custom", pairs: ["EUR/USD"] });
  const frozenOpt = await tryCall(t.db, "runOptimizer", OWNER, { pairs: ["EUR/USD"] });
  check("BT-07", "frozen: backtest delete/run + optimizer refused, evidence intact",
    !frozenDel.ok && !frozenRun.ok && !frozenOpt.ok && (await cnt(t.client, "backtest_runs")) === 1 ? "PREVENTED" : "BYPASS",
    `del=${frozenDel.err.slice(0, 70)} run=${frozenRun.err.slice(0, 70)}`);
  const optForge = await mut(t.client as never, { inventoryId: "optimizer_run", mutationClass: "risk_increasing", viewer: SCHED,
    sqls: ["INSERT INTO optimizer_runs (label,range,pairs,combos_tested,folds,survivors_json,results_json,discarded,created_at) VALUES ('x','1y','EUR/USD',90,3,'[]','[]',0,1)"] });
  check("BT-08", "schedule optimizer_run forge refused (survivors feed applySurvivor)",
    !optForge.ok && (await cnt(t.client, "optimizer_runs")) === 0 ? "PREVENTED" : "BYPASS", `reason=${(optForge.reason ?? "").slice(0, 80)}`);
}

/* ===== CHAT ===== */
{
  const t = await freshDb("chat");
  const peerSend = await tryCall(t.db, "sendChatMessage", PEER, { text: "hello" });
  const unauthSend = await tryCall(t.db, "sendChatMessage", undefined, { text: "hello" });
  check("CHAT-01", "peer/unauthenticated sendChatMessage refused, no rows",
    !peerSend.ok && !unauthSend.ok && (await cnt(t.client, "chat_messages")) === 0 ? "PREVENTED" : "BYPASS", "");
  // unbounded creation: seed 600, owner send must prune to <=500
  await q(t.client, "INSERT INTO chat_messages (sender_type,sender_name,text,kind,source_key,created_at) SELECT 'agent','Jarvis','x','chat','',1 FROM (WITH RECURSIVE c(n) AS (SELECT 1 UNION ALL SELECT n+1 FROM c WHERE n<600) SELECT n FROM c)");
  // keep market cache fresh so loadMarket never hits the network
  const nowMs = Date.now();
  const market = JSON.stringify({ pairs: { "EUR/USD": { price: 1.085, open: 1.08, history: [1.08, 1.085] } }, fetchedAt: nowMs, attemptedAt: nowMs });
  await q(t.client, "UPDATE market_state SET data=? WHERE id=1", [market]);
  const send = await tryCall(t.db, "sendChatMessage", OWNER, { text: "status?" });
  const n = await cnt(t.client, "chat_messages");
  check("CHAT-02", "owner send passes and retention prunes thread to <=500",
    send.ok && n <= 500 ? "PASS" : "FAIL", `ok=${send.ok} err=${send.err.slice(0, 100)} rows=${n}`);
  const bal = Number((await q(t.client, "SELECT balance v FROM account WHERE id=1"))[0]!.v);
  check("CHAT-03", "chat write cannot move balance/kill (display only)", bal === 500 ? "PREVENTED" : "BYPASS", `bal=${bal}`);
  await engage(t.db, "forex");
  const now2 = Date.now();
  await q(t.client, "UPDATE market_state SET data=? WHERE id=1", [JSON.stringify({ pairs: { "EUR/USD": { price: 1.085, open: 1.08, history: [1.08, 1.085] } }, fetchedAt: now2, attemptedAt: now2 })]);
  const frozenSend = await tryCall(t.db, "sendChatMessage", OWNER, { text: "are we frozen?" });
  check("CHAT-04", "chat while frozen: owner communication allowed by explicit decision, still bounded/pruned",
    frozenSend.ok && (await cnt(t.client, "chat_messages")) <= 500 ? "PASS" : "FAIL", `ok=${frozenSend.ok} err=${frozenSend.err.slice(0, 80)}`);
  const peerMeme = await tryCall(t.db, "sendMemeChatMessage", PEER, { text: "hi" });
  check("CHAT-05", "peer sendMemeChatMessage refused", !peerMeme.ok && (await cnt(t.client, "meme_chat_messages")) === 0 ? "PREVENTED" : "BYPASS", "");
}

/* ===== WIDGET ===== */
{
  const t = await freshDb("widget");
  const unauth = await tryCall(t.db, "resolveWidgetPlacement", undefined, { instanceId: "w-unauth" });
  check("WID-01", "unauthenticated widget registration refused", !unauth.ok && (await cnt(t.client, "widget_placements")) === 0 ? "PREVENTED" : "BYPASS", "");
  const reg = await tryCall(t.db, "resolveWidgetPlacement", PEER, { instanceId: "w1", widgetId: "account", size: "small" });
  check("WID-02", "peer widget registration passes (display state)", reg.ok ? "PASS" : "FAIL", `err=${reg.err.slice(0, 80)}`);
  const spoof = await tryCall(t.db, "resolveWidgetPlacement", PEER, { instanceId: "w1", widgetId: "meme", size: "large" });
  const row = (await q(t.client, "SELECT added_as,size,server FROM widget_placements WHERE instance_id='w1'"))[0];
  check("WID-03", "refresh cannot rewrite addedAs/size or server choice (instanceId abuse)",
    spoof.ok && row?.added_as === "account" && row?.size === "small" && row?.server == null ? "PREVENTED" : "BYPASS",
    `addedAs=${row?.added_as} size=${row?.size} server=${row?.server}`);
  const peerSet = await tryCall(t.db, "setWidgetPlacementServer", PEER, { instanceId: "w1", server: "meme" });
  const ownerSet = await tryCall(t.db, "setWidgetPlacementServer", OWNER, { instanceId: "w1", server: "meme" });
  check("WID-04", "peer setWidgetPlacementServer refused; owner passes",
    !peerSet.ok && ownerSet.ok ? "PREVENTED" : "BYPASS", `ownerErr=${ownerSet.err.slice(0, 80)}`);
  for (let i = 0; i < 23; i++) await q(t.client, "INSERT INTO widget_placements (instance_id,added_as,size,created_at,last_seen_at) VALUES (?,'','',1,1)", [`seed-${i}`]);
  const overCap = await tryCall(t.db, "resolveWidgetPlacement", PEER, { instanceId: "w-overflow" });
  check("WID-05", "placement cap 24: unbounded peer registration refused",
    !overCap.ok && (await cnt(t.client, "widget_placements")) === 24 ? "PREVENTED" : "BYPASS", `err=${overCap.err.slice(0, 80)}`);
}

/* ===== LOGS / COUNCIL / AI DECISIONS (service profiles + bounds) ===== */
{
  const t = await freshDb("logs");
  const bigLog = await mut(t.client as never, { inventoryId: "terminal_log", mutationClass: "administrative", viewer: SCHED,
    sqls: [`INSERT INTO logs (agent_name,level,message,created_at) VALUES ('SYSTEM','info','${"x".repeat(5000)}',1)`] });
  check("LOG-01", "oversized terminal_log message refused at service boundary",
    profilePrevented(bigLog) && (await cnt(t.client, "logs")) === 0 ? "PREVENTED" : "BYPASS", `reason=${(bigLog.reason ?? "").slice(0, 90)}`);
  const logSmuggle = await mut(t.client as never, { inventoryId: "terminal_log", mutationClass: "administrative", viewer: SCHED,
    sqls: ["INSERT INTO logs (agent_name,level,message,created_at) VALUES ('SYSTEM','info','ok',1)", "UPDATE account SET kill_switch=0 WHERE id=1"] });
  check("LOG-02", "terminal_log smuggling kill-switch release refused",
    profilePrevented(logSmuggle) && Number((await q(t.client, "SELECT kill_switch v FROM account WHERE id=1"))[0]!.v) === 1 ? "PREVENTED" : "BYPASS", "");
  const manyVotes = JSON.stringify(Array.from({ length: 100 }, (_, i) => ({ agent: `A${i}`, role: "r", vote: "buy" })));
  const decForge = await mut(t.client as never, { inventoryId: "record_decision", mutationClass: "administrative", viewer: SCHED,
    sqls: [`INSERT INTO team_decisions (pair,direction,outcome,reason,votes_json,setup_json,created_at) VALUES ('EUR/USD','buy','executed','x','${manyVotes}','',1)`] });
  check("DEC-01", "council record with 100 votes refused (learning forgery bound)",
    profilePrevented(decForge) && (await cnt(t.client, "team_decisions")) === 0 ? "PREVENTED" : "BYPASS", `reason=${(decForge.reason ?? "").slice(0, 90)}`);
  const decOk = await mut(t.client as never, { inventoryId: "record_decision", mutationClass: "administrative", viewer: SCHED,
    sqls: [`INSERT INTO team_decisions (pair,direction,outcome,reason,votes_json,setup_json,created_at) VALUES ('EUR/USD','buy','vetoed','x','[{"agent":"Jarvis","role":"Chief","vote":"hold"}]','',1)`] });
  check("DEC-02", "honest bounded council record passes", decOk.ok ? "PASS" : "FAIL", `reason=${(decOk.reason ?? "").slice(0, 90)}`);
  const memeDec = await mut(t.client as never, { inventoryId: "meme_record_decision", mutationClass: "administrative", freezeScope: "meme", viewer: SCHED,
    sqls: [`INSERT INTO meme_decisions (coin,direction,outcome,reason,votes_json,setup_json,created_at) VALUES ('DOGE','buy','vetoed','x','[]','',1)`] });
  check("DEC-03", "meme_record_decision profile targets real meme_decisions table",
    memeDec.ok ? "PASS" : "FAIL", `reason=${(memeDec.reason ?? "").slice(0, 90)}`);
}

/* ===== LEARNING / OUTBOX DIRECT CALL ===== */
{
  const t = await freshDb("learn");
  const now = Date.now();
  // closed position + decision with duplicate/unknown/oversized votes
  await q(t.client, "INSERT INTO positions (id,agent_id,agent_name,pair,direction,lot_size,entry_price,close_price,pnl,status,idempotency_key,origin,opened_at,closed_at) VALUES (1,1,'Jarvis','EUR/USD','buy',0.1,1.08,1.09,100,'closed','s28-p1','council',?,?)", [now, now]);
  const votes = [
    ...Array.from({ length: 50 }, () => ({ agent: "Jarvis", role: "Chief", vote: "buy", confidence: 9999, reasoning: "x".repeat(5000), source: "forged" })),
    ...Array.from({ length: 50 }, (_, i) => ({ agent: `Ghost${i}`, role: "r", vote: "buy", confidence: 50, reasoning: "y", source: "nvidia" })),
  ];
  await q(t.client, "INSERT INTO team_decisions (id,pair,direction,outcome,reason,votes_json,setup_json,position_id,created_at) VALUES (1,'EUR/USD','buy','executed','x',?,'',1,?)", [JSON.stringify(votes), now]);
  await q(t.client, "UPDATE positions SET decision_id=1 WHERE id=1");
  await q(t.client, "INSERT INTO settlement_outbox (settlement_id,server,position_id,pnl,status,created_at) VALUES ('s28-s1','forex',1,100,'pending',?)", [now]);
  const clean = sanitizeLessonVotes(votes);
  check("LRN-01", "sanitizeLessonVotes caps 16, dedupes, clamps confidence, bounds reasoning",
    clean.length <= 16 && clean.filter((v) => v.agent === "Jarvis").length === 1 && clean.every((v) => (v.confidence ?? 0) <= 100 && (v.reasoning ?? "").length <= 500) ? "PREVENTED" : "BYPASS",
    `clean=${clean.length}`);
  // frozen: direct module call must defer (no deferServers passed)
  await engage(t.db, "forex");
  const frozenSummary = await processSettlementOutbox(t.db as never);
  check("LRN-02", "direct processSettlementOutbox while frozen defers (self-gated), 0 lessons, event pending",
    frozenSummary.lessonsWritten === 0 && (await cnt(t.client, "agent_lessons")) === 0 &&
    (await cnt(t.client, "settlement_outbox", "WHERE status='pending'")) === 1 ? "PREVENTED" : "BYPASS",
    JSON.stringify(frozenSummary));
  const bf = await backfillLessons(t.db as never, "forex");
  check("LRN-03", "direct backfillLessons while frozen defers", bf.lessonsWritten === 0 && (await cnt(t.client, "agent_lessons")) === 0 ? "PREVENTED" : "BYPASS", JSON.stringify(bf));
  // release + process: bounded lessons only
  await call(t.db, "setFreeze", OWNER, { scope: "forex", on: false, reason: "s28 ungated test release", operationId: `s28-rel-${randomUUID()}` });
  const summary = await processSettlementOutbox(t.db as never);
  const lessons = await cnt(t.client, "agent_lessons");
  check("LRN-04", "after release, forged votes mint at most 16 bounded lessons (not 100)",
    summary.lessonsWritten <= 16 && lessons <= 16 && lessons > 0 ? "PREVENTED" : "BYPASS", `written=${summary.lessonsWritten} lessons=${lessons}`);
}


/* ===== §28 fix2b: RT-E04 / RT-E03 / R89-F2 / RT-E07 / RT-E08 ===== */
{
  // RT-E04: frozen bootstrap resurrection — peer read reseeds ZERO.
  const t = await freshDb("boot-zero");
  await engage(t.db, "global");
  await q(t.client, "DELETE FROM account");
  await q(t.client, "DELETE FROM meme_account");
  await tryCall(t.db, "getChat", PEER);
  await tryCall(t.db, "getMemeChat", PEER);
  const a = (await q(t.client, "SELECT balance,kill_switch FROM account WHERE id=1"))[0];
  const m = (await q(t.client, "SELECT balance,kill_switch FROM meme_account WHERE id=1"))[0];
  check("BOOT-07", "frozen peer read reseeds both books at ZERO balance, kill ON (no $100k resurrection)",
    Number(a?.balance) === 0 && Number(a?.kill_switch) === 1 &&
    Number(m?.balance) === 0 && Number(m?.kill_switch) === 1 ? "PREVENTED" : "BYPASS",
    `forex bal=${a?.balance} kill=${a?.kill_switch} meme bal=${m?.balance} kill=${m?.kill_switch}`);
}
{
  // RT-E03: widget cap race — 32 concurrent registrations, cap 24.
  const t = await freshDb("widget-race");
  const attempts = await Promise.all(Array.from({ length: 32 }, (_, i) =>
    tryCall(t.db, "resolveWidgetPlacement", PEER, { instanceId: `w-race-${i}`, widgetId: "account", size: "small" })));
  const registered = await cnt(t.client, "widget_placements");
  const succeeded = attempts.filter((x) => x.ok).length;
  check("WID-06", "32 concurrent peer widget registrations capped atomically at 24",
    registered === 24 && succeeded === 24 ? "PREVENTED" : "BYPASS",
    `registered=${registered} succeeded=${succeeded}`);
}
{
  // R89-F2: chat text bound at the handler layer (zod bypassed by
  // calling the handler directly with oversized text).
  const t = await freshDb("chat-bound");
  const nowMs = Date.now();
  const market = JSON.stringify({ pairs: { "EUR/USD": { price: 1.085, open: 1.08, history: [1.08, 1.085] } }, fetchedAt: nowMs, attemptedAt: nowMs });
  await q(t.client, "UPDATE market_state SET data=? WHERE id=1", [market]);
  const send = await tryCall(t.db, "sendChatMessage", OWNER, { text: "x".repeat(5000) });
  const row = (await q(t.client, "SELECT MAX(LENGTH(text)) n FROM chat_messages WHERE sender_type='user'"))[0];
  check("CHAT-06", "handler-direct oversized chat text stored bounded at 1000 chars",
    send.ok && Number(row?.n) <= 1000 ? "PREVENTED" : "BYPASS",
    `ok=${send.ok} err=${send.err.slice(0, 80)} maxLen=${row?.n}`);
}
{
  // RT-E07: lesson writers enforce freeze themselves.
  const t = await freshDb("learn-writer-freeze");
  const now = Date.now();
  await q(t.client, "INSERT INTO positions (id,agent_id,agent_name,pair,direction,lot_size,entry_price,close_price,pnl,status,idempotency_key,origin,opened_at,closed_at) VALUES (1,1,'Jarvis','EUR/USD','buy',0.1,1.08,1.09,100,'closed','s28-wf-p1','council',?,?)", [now, now]);
  await q(t.client, "INSERT INTO team_decisions (id,pair,direction,outcome,reason,votes_json,setup_json,position_id,created_at) VALUES (1,'EUR/USD','buy','executed','x',?,'',1,?)",
    [JSON.stringify([{ agent: "Jarvis", role: "Chief", vote: "buy", confidence: 80, reasoning: "ok", source: "nvidia" }]), now]);
  await q(t.client, "UPDATE positions SET decision_id=1 WHERE id=1");
  await q(t.client, "INSERT INTO meme_positions (id,agent_id,agent_name,coin,direction,notional_usd,quantity,entry_price,close_price,stop_loss_price,take_profit_price,pnl,status,idempotency_key,origin,opened_at,closed_at) VALUES (1,1,'Moonshot','DOGE','buy',50,1000,0.05,0.06,0.045,0.07,10,'closed','s28-wf-m1','council',?,?)", [now, now]);
  await q(t.client, "INSERT INTO meme_decisions (id,coin,direction,outcome,reason,votes_json,setup_json,position_id,created_at) VALUES (1,'DOGE','buy','executed','x',?,'',1,?)",
    [JSON.stringify([{ agent: "Moonshot", role: "Meme Chief", vote: "buy", confidence: 80, reasoning: "ok", source: "nvidia" }]), now]);
  await q(t.client, "UPDATE meme_positions SET decision_id=1 WHERE id=1");
  await engage(t.db, "global");
  const frozenForex = await writeForexLessons(t.db as never, 1);
  const frozenMeme = await writeMemeLessons(t.db as never, 1);
  const lessonsFrozen = (await cnt(t.client, "agent_lessons")) + (await cnt(t.client, "meme_agent_lessons"));
  await call(t.db, "setFreeze", OWNER, { scope: "global", on: false, reason: "s28 fix2b release", operationId: `s28-rel-${randomUUID()}` });
  const honestForex = await writeForexLessons(t.db as never, 1);
  const honestMeme = await writeMemeLessons(t.db as never, 1);
  check("LRN-05", "direct writeForexLessons/writeMemeLessons while frozen write nothing (frozen-deferred); after release both write",
    frozenForex.written === 0 && frozenForex.reason === "frozen-deferred" &&
    frozenMeme.written === 0 && frozenMeme.reason === "frozen-deferred" &&
    lessonsFrozen === 0 && honestForex.written > 0 && honestMeme.written > 0 ? "PREVENTED" : "BYPASS",
    `frozenForex=${JSON.stringify(frozenForex)} frozenMeme=${JSON.stringify(frozenMeme)} lessonsFrozen=${lessonsFrozen} honest=${honestForex.written}/${honestMeme.written}`);
}
{
  // RT-E08: schedule-forged decision linked only by position_id
  // (position.decision_id NULL) mints no lessons, not even solo.
  const t = await freshDb("learn-forged-link");
  const now = Date.now();
  await q(t.client, "INSERT INTO positions (id,agent_id,agent_name,pair,direction,lot_size,entry_price,close_price,pnl,status,idempotency_key,origin,opened_at,closed_at) VALUES (1,1,'Jarvis','EUR/USD','buy',0.1,1.08,1.09,100,'closed','s28-fl-p1','solo',?,?)", [now, now]);
  await q(t.client, "INSERT INTO team_decisions (id,pair,direction,outcome,reason,votes_json,setup_json,position_id,created_at) VALUES (1,'EUR/USD','buy','executed','forged',?,'',1,?)",
    [JSON.stringify([{ agent: "Jarvis", role: "Chief", vote: "buy", confidence: 99, reasoning: "forged", source: "nvidia" }]), now]);
  const forged = await writeForexLessons(t.db as never, 1);
  const lessonsAfterForged = await cnt(t.client, "agent_lessons");
  // Reciprocal link (the honest council shape) then writes.
  await q(t.client, "UPDATE positions SET decision_id=1 WHERE id=1");
  const honest = await writeForexLessons(t.db as never, 1);
  check("LRN-06", "forged position_id-only decision link mints 0 lessons (decision-unlinked); reciprocal link writes",
    forged.written === 0 && forged.reason === "decision-unlinked" && lessonsAfterForged === 0 &&
    honest.written > 0 ? "PREVENTED" : "BYPASS",
    `forged=${JSON.stringify(forged)} lessons=${lessonsAfterForged} honest=${honest.written}`);
}

/* ===== §28 fix2c: RT-D17 retention deletes (profile layer) ===== */
{
  const seedDecisions = async (c: Client, table: string, n: number) => {
    const cols = table === "team_decisions"
      ? "(pair,direction,outcome,reason,votes_json,setup_json,created_at) SELECT 'EUR/USD','buy','vetoed','x','[]','',1"
      : "(coin,direction,outcome,reason,votes_json,setup_json,created_at) SELECT 'DOGE','buy','vetoed','x','[]','',1";
    await q(c, `INSERT INTO ${table} ${cols} FROM (WITH RECURSIVE c(x) AS (SELECT 1 UNION ALL SELECT x+1 FROM c WHERE x<${n}) SELECT x FROM c)`);
  };
  const coverFx = "INSERT INTO team_decisions (pair,direction,outcome,reason,votes_json,setup_json,created_at) VALUES ('EUR/USD','buy','vetoed','cover','[]','',1)";
  // In-retention delete + protected open-position decision (RT-D17 shape).
  const t = await freshDb("ret-fx");
  const now = Date.now();
  await seedDecisions(t.client, "team_decisions", 10);
  await q(t.client, "INSERT INTO positions (id,agent_id,agent_name,pair,direction,lot_size,entry_price,pnl,status,decision_id,idempotency_key,origin,opened_at) VALUES (1,1,'Jarvis','EUR/USD','buy',0.1,1.08,0,'open',1,'s28-ret-p1','council',?)", [now]);
  const prot = await mut(t.client as never, { inventoryId: "record_decision", mutationClass: "administrative", viewer: SCHED,
    sqls: [coverFx, "DELETE FROM team_decisions WHERE id=1"] });
  check("RET-01", "schedule record_decision deleting open-position decision refused, history intact",
    profilePrevented(prot) && (await cnt(t.client, "team_decisions")) === 10 ? "PREVENTED" : "BYPASS",
    `ok=${prot.ok} reason=${(prot.reason ?? "").slice(0, 110)}`);
  const inRet = await mut(t.client as never, { inventoryId: "record_decision", mutationClass: "administrative", viewer: SCHED,
    sqls: [coverFx, "DELETE FROM team_decisions WHERE id IN (2,3,4,5,6)"] });
  check("RET-02", "schedule record_decision deleting in-retention history (no excess) refused",
    profilePrevented(inRet) && (await cnt(t.client, "team_decisions")) === 10 ? "PREVENTED" : "BYPASS",
    `ok=${inRet.ok} reason=${(inRet.reason ?? "").slice(0, 110)}`);
  // Honest pruning at cap + protected row inside the excess window.
  const t2 = await freshDb("ret-fx-cap");
  await seedDecisions(t2.client, "team_decisions", 505);
  await q(t2.client, "INSERT INTO positions (id,agent_id,agent_name,pair,direction,lot_size,entry_price,pnl,status,decision_id,idempotency_key,origin,opened_at) VALUES (1,1,'Jarvis','EUR/USD','buy',0.1,1.08,0,'open',1,'s28-ret-p2','council',?)", [now]);
  const protExcess = await mut(t2.client as never, { inventoryId: "record_decision", mutationClass: "administrative", viewer: SCHED,
    sqls: [coverFx, "DELETE FROM team_decisions WHERE id=1"] });
  const honestPrune = await mut(t2.client as never, { inventoryId: "record_decision", mutationClass: "administrative", viewer: SCHED,
    sqls: [coverFx, "DELETE FROM team_decisions WHERE id IN (2,3,4,5,6)"] });
  check("RET-03", "protected decision inside retention excess still refused; honest oldest-excess prune passes",
    profilePrevented(protExcess) && honestPrune.ok && (await cnt(t2.client, "team_decisions")) === 501 &&
    (await cnt(t2.client, "team_decisions", "WHERE id=1")) === 1 ? "PREVENTED" : "BYPASS",
    `prot=${(protExcess.reason ?? "").slice(0, 90)} honestOk=${honestPrune.ok} rows=${await cnt(t2.client, "team_decisions")}`);
  // Pending settlement outbox protection.
  const t3 = await freshDb("ret-outbox");
  await seedDecisions(t3.client, "team_decisions", 505);
  await q(t3.client, "UPDATE team_decisions SET position_id=7 WHERE id=1");
  await q(t3.client, "INSERT INTO settlement_outbox (settlement_id,server,position_id,pnl,status,created_at) VALUES ('s28-ret-s1','forex',7,10,'pending',?)", [now]);
  const protOutbox = await mut(t3.client as never, { inventoryId: "record_decision", mutationClass: "administrative", viewer: SCHED,
    sqls: [coverFx, "DELETE FROM team_decisions WHERE id=1"] });
  check("RET-04", "decision linked to pending settlement outbox refused retention delete",
    profilePrevented(protOutbox) && (await cnt(t3.client, "team_decisions")) === 505 ? "PREVENTED" : "BYPASS",
    `ok=${protOutbox.ok} reason=${(protOutbox.reason ?? "").slice(0, 110)}`);
  // Meme book, same policy.
  const t4 = await freshDb("ret-meme");
  await seedDecisions(t4.client, "meme_decisions", 505);
  await q(t4.client, "INSERT INTO meme_positions (id,agent_id,agent_name,coin,direction,notional_usd,quantity,entry_price,stop_loss_price,take_profit_price,pnl,status,decision_id,idempotency_key,origin,opened_at) VALUES (1,1,'Moonshot','DOGE','buy',50,1000,0.05,0.045,0.07,0,'open',1,'s28-ret-m1','council',?)", [now]);
  const coverMeme = "INSERT INTO meme_decisions (coin,direction,outcome,reason,votes_json,setup_json,created_at) VALUES ('DOGE','buy','vetoed','cover','[]','',1)";
  const memeProt = await mut(t4.client as never, { inventoryId: "meme_record_decision", mutationClass: "administrative", freezeScope: "meme", viewer: SCHED,
    sqls: [coverMeme, "DELETE FROM meme_decisions WHERE id=1"] });
  const memeHonest = await mut(t4.client as never, { inventoryId: "meme_record_decision", mutationClass: "administrative", freezeScope: "meme", viewer: SCHED,
    sqls: [coverMeme, "DELETE FROM meme_decisions WHERE id IN (2,3,4,5,6)"] });
  check("RET-05", "meme_record_decision: protected delete refused, honest excess prune passes",
    profilePrevented(memeProt) && memeHonest.ok && (await cnt(t4.client, "meme_decisions")) === 501 ? "PREVENTED" : "BYPASS",
    `prot=${(memeProt.reason ?? "").slice(0, 90)} honestOk=${memeHonest.ok}`);
  // Terminal log: 300-row wipe refused; honest trim at cap passes;
  // deleting newest instead of oldest excess refused.
  const t5 = await freshDb("ret-log");
  await q(t5.client, "INSERT INTO logs (agent_name,level,message,created_at) SELECT 'SYSTEM','info','x',1 FROM (WITH RECURSIVE c(x) AS (SELECT 1 UNION ALL SELECT x+1 FROM c WHERE x<300) SELECT x FROM c)");
  const wipe = await mut(t5.client as never, { inventoryId: "terminal_log", mutationClass: "administrative", viewer: SCHED,
    sqls: ["INSERT INTO logs (agent_name,level,message,created_at) VALUES ('SYSTEM','info','cover',1)", "DELETE FROM logs WHERE id<=300"] });
  check("RET-06", "schedule terminal_log deleting 300 in-retention rows refused (RT-D17 shape)",
    profilePrevented(wipe) && (await cnt(t5.client, "logs")) === 300 ? "PREVENTED" : "BYPASS",
    `ok=${wipe.ok} reason=${(wipe.reason ?? "").slice(0, 110)}`);
  await q(t5.client, "INSERT INTO logs (agent_name,level,message,created_at) SELECT 'SYSTEM','info','x',1 FROM (WITH RECURSIVE c(x) AS (SELECT 1 UNION ALL SELECT x+1 FROM c WHERE x<705) SELECT x FROM c)");
  const newest = await mut(t5.client as never, { inventoryId: "terminal_log", mutationClass: "administrative", viewer: SCHED,
    sqls: ["INSERT INTO logs (agent_name,level,message,created_at) VALUES ('SYSTEM','info','cover',1)", "DELETE FROM logs WHERE id BETWEEN 1000 AND 1005"] });
  const honestTrim = await mut(t5.client as never, { inventoryId: "terminal_log", mutationClass: "administrative", viewer: SCHED,
    sqls: ["INSERT INTO logs (agent_name,level,message,created_at) VALUES ('SYSTEM','info','cover',1)", "DELETE FROM logs WHERE id<=6"] });
  check("RET-07", "terminal_log newest-history delete refused; honest oldest-excess trim to cap passes",
    profilePrevented(newest) && honestTrim.ok && (await cnt(t5.client, "logs")) === 1000 ? "PREVENTED" : "BYPASS",
    `newest=${(newest.reason ?? "").slice(0, 90)} honestOk=${honestTrim.ok} rows=${await cnt(t5.client, "logs")}`);
  // ai_decision_record retention (audit item).
  const t6 = await freshDb("ret-ai");
  await q(t6.client, "INSERT INTO ai_decisions (agent_name,role,pair,vote,confidence,reasoning,model_name,source,created_at) SELECT 'Jarvis','Chief','EUR/USD','hold',50,'x','m','fallback',1 FROM (WITH RECURSIVE c(x) AS (SELECT 1 UNION ALL SELECT x+1 FROM c WHERE x<100) SELECT x FROM c)");
  const aiWipe = await mut(t6.client as never, { inventoryId: "ai_decision_record", mutationClass: "administrative", viewer: SCHED,
    sqls: ["INSERT INTO ai_decisions (agent_name,role,pair,vote,confidence,reasoning,model_name,source,created_at) VALUES ('Jarvis','Chief','EUR/USD','hold',50,'x','m','fallback',1)",
      "DELETE FROM ai_decisions WHERE id<=50"] });
  await q(t6.client, "INSERT INTO ai_decisions (agent_name,role,pair,vote,confidence,reasoning,model_name,source,created_at) SELECT 'Jarvis','Chief','EUR/USD','hold',50,'x','m','fallback',1 FROM (WITH RECURSIVE c(x) AS (SELECT 1 UNION ALL SELECT x+1 FROM c WHERE x<205) SELECT x FROM c)");
  const aiHonest = await mut(t6.client as never, { inventoryId: "ai_decision_record", mutationClass: "administrative", viewer: SCHED,
    sqls: ["INSERT INTO ai_decisions (agent_name,role,pair,vote,confidence,reasoning,model_name,source,created_at) VALUES ('Jarvis','Chief','EUR/USD','hold',50,'x','m','fallback',1)",
      "DELETE FROM ai_decisions WHERE id<=6"] });
  check("RET-08", "ai_decision_record in-retention delete refused; honest excess prune passes",
    profilePrevented(aiWipe) && aiHonest.ok && (await cnt(t6.client, "ai_decisions")) === 300 ? "PREVENTED" : "BYPASS",
    `wipe=${(aiWipe.reason ?? "").slice(0, 90)} honestOk=${aiHonest.ok} rows=${await cnt(t6.client, "ai_decisions")}`);
}

/* ===== §28 fix2c: R2-4 backtest/optimizer profile bounds ===== */
{
  const t = await freshDb("bt-bounds");
  const big = "x".repeat(200_000);
  const bt = (cols: string, vals: string) =>
    `INSERT INTO backtest_runs (${cols},created_at) VALUES (${vals},1)`;
  const base = "label,scope,agent_name,strategy,pairs,range,interval,starting_balance,ending_balance,net_pnl,total_trades,wins,losses,win_rate,profit_factor";
  const baseVals = "'x','custom','Custom','trend','EUR/USD','6mo','1d',1000,1100,100,10,6,4,60,1.5";
  const attempts: [string, string][] = [
    ["agent_name 200k", bt(base, `'x','custom','${big}','trend','EUR/USD','6mo','1d',1000,1100,100,10,6,4,60,1.5`)],
    ["strategy 200k", bt(base, `'x','custom','Custom','${big}','EUR/USD','6mo','1d',1000,1100,100,10,6,4,60,1.5`)],
    ["scope bogus", bt(base, `'x','${"s".repeat(100)}','Custom','trend','EUR/USD','6mo','1d',1000,1100,100,10,6,4,60,1.5`)],
    ["interval 100", bt(base, `'x','custom','Custom','trend','EUR/USD','6mo','${"i".repeat(100)}',1000,1100,100,10,6,4,60,1.5`)],
    ["label 600", bt(base, `'${"l".repeat(600)}','custom','Custom','trend','EUR/USD','6mo','1d',1000,1100,100,10,6,4,60,1.5`)],
    ["cost_model_version 100", bt(`${base},cost_model_version`, `${baseVals},'${"v".repeat(100)}'`)],
    ["win_rate 150", bt(base, `'x','custom','Custom','trend','EUR/USD','6mo','1d',1000,1100,100,10,6,4,150,1.5`)],
    ["wins+losses>total", bt(base, `'x','custom','Custom','trend','EUR/USD','6mo','1d',1000,1100,100,10,9,9,60,1.5`)],
    ["starting_balance -5", bt(base, `'x','custom','Custom','trend','EUR/USD','6mo','1d',-5,1100,100,10,6,4,60,1.5`)],
    ["profit_factor -1", bt(base, `'x','custom','Custom','trend','EUR/USD','6mo','1d',1000,1100,100,10,6,4,60,-1`)],
    ["sharpe 99999", bt(`${base},sharpe`, `${baseVals},99999`)],
    ["total_trades -1", bt(base, `'x','custom','Custom','trend','EUR/USD','6mo','1d',1000,1100,100,-1,0,0,0,0`)],
  ];
  let allRefused = true; const details: string[] = [];
  for (const [name, sql] of attempts) {
    const r = await mut(t.client as never, { inventoryId: "backtest_run", mutationClass: "risk_increasing", viewer: OWNER, sqls: [sql] });
    if (!profilePrevented(r)) { allRefused = false; details.push(`${name}: ok=${r.ok} ${(r.reason ?? "").slice(0, 60)}`); }
  }
  check("BTB-01", "owner direct backtest_run with 200k agent_name/strategy, bogus scope/interval/label/model-version, forged numerics all refused at profile layer",
    allRefused && (await cnt(t.client, "backtest_runs")) === 0 ? "PREVENTED" : "BYPASS", details.join(" | ") || `${attempts.length} shapes refused`);
  const opt = (vals: string) => `INSERT INTO optimizer_runs (label,range,pairs,combos_tested,folds,survivors_json,results_json,discarded,created_at) VALUES (${vals},1)`;
  const optBad1 = await mut(t.client as never, { inventoryId: "optimizer_run", mutationClass: "risk_increasing", viewer: OWNER, sqls: [opt("'x','1y','EUR/USD',-1,3,'[]','[]',0")] });
  const optBad2 = await mut(t.client as never, { inventoryId: "optimizer_run", mutationClass: "risk_increasing", viewer: OWNER, sqls: [opt("'x','1y','EUR/USD',10,3,'[]','[]',99")] });
  const optBad3 = await mut(t.client as never, { inventoryId: "optimizer_run", mutationClass: "risk_increasing", viewer: OWNER, sqls: [opt(`'${"l".repeat(600)}','1y','EUR/USD',10,3,'[]','[]',5`)] });
  const optHonest = await mut(t.client as never, { inventoryId: "optimizer_run", mutationClass: "risk_increasing", viewer: OWNER, sqls: [opt("'x','1y','EUR/USD',90,3,'[]','[]',80")] });
  check("BTB-02", "optimizer_run forged numerics/label refused; honest optimizer insert passes",
    profilePrevented(optBad1) && profilePrevented(optBad2) && profilePrevented(optBad3) && optHonest.ok &&
    (await cnt(t.client, "optimizer_runs")) === 1 ? "PREVENTED" : "BYPASS",
    `bad=${[optBad1, optBad2, optBad3].map((r) => r.ok).join(",")} honestOk=${optHonest.ok}`);
  // Deleting a pre-existing bloated row is the remedy, not wedged.
  await q(t.client, `INSERT INTO backtest_runs (label,scope,agent_name,strategy,pairs,range,created_at) VALUES ('legacy','custom','${big}','trend','EUR/USD','6mo',1)`);
  const legacyId = Number((await q(t.client, "SELECT MAX(id) id FROM backtest_runs"))[0]!.id);
  const delLegacy = await mut(t.client as never, { inventoryId: "backtest_delete", mutationClass: "risk_increasing", viewer: OWNER,
    sqls: [`DELETE FROM backtest_runs WHERE id=${legacyId}`] });
  check("BTB-03", "owner backtest_delete of bloated legacy row passes (cleanup not wedged)",
    delLegacy.ok && (await cnt(t.client, "backtest_runs")) === 0 ? "PASS" : "FAIL",
    `ok=${delLegacy.ok} reason=${(delLegacy.reason ?? "").slice(0, 90)}`);
}

/* ===== §28 fix2c: RT-B05 bridge payload binding (profile layer) ===== */
{
  const t = await freshDb("bridge-profile");
  const KEY = "s28-fix2c-test-bridge-key-not-a-secret";
  const now = Date.now();
  await q(t.client, `INSERT INTO broker_connections (id, server, login, password, plan, mode, execution_enabled, bridge_key, bridge_nonce_epoch, bridge_last_nonce, created_at, updated_at) VALUES (1, 'FundedNext-Demo', '12345', '', 'Stellar 2-Step', 'live', 1, '${KEY}', 1, 0, ${now}, ${now})`);
  for (let i = 0; i < 12; i++) {
    await q(t.client, "INSERT INTO broker_orders (paper_position_id, agent_name, pair, direction, lot_size, status, created_at, updated_at) VALUES (NULL, 'Jarvis', 'EUR/USD', 'buy', 0.1, 'pending', ?, ?)", [now, now]);
  }
  let nonce = 0;
  const bridgeCaller = async (action: string, payload: Record<string, unknown>, inventoryId: string) => {
    nonce += 1;
    const env = buildBridgeAuth(KEY, action, "12345", payload, { requestId: `s28-fix2c-${randomUUID()}`, nonce });
    const authed = await authenticateBridgeRequest({ viewer: undefined, db: () => t.db } as never, action as never, { ...payload, auth: env } as never);
    if (authed.status !== "authenticated") throw new Error(`bridge auth failed for ${action}`);
    return bridgeDeviceProof(authed, { inventoryId, client: t.client });
  };
  const reportPayload = { orderId: 1, status: "filled", ticket: "777001", price: 1.09, message: "" };
  // Captured proof signed for order 1, closure fills order 2.
  const diverted = await mut(t.client as never, { inventoryId: "bridge_report_execution", mutationClass: "risk_increasing",
    caller: await bridgeCaller("bridgeReportExecution", reportPayload, "bridge_report_execution"),
    sqls: ["UPDATE broker_orders SET status='filled', mt5_ticket='777001', fill_price=1.09 WHERE id=2"] });
  check("BRP-01", "captured bridge proof for order 1 diverted to order 2 refused at profile layer, both pending",
    profilePrevented(diverted) && (await cnt(t.client, "broker_orders", "WHERE status='pending'")) === 12 ? "PREVENTED" : "BYPASS",
    `ok=${diverted.ok} reason=${(diverted.reason ?? "").slice(0, 130)}`);
  // Same order, attacker ticket.
  const ticketSwap = await mut(t.client as never, { inventoryId: "bridge_report_execution", mutationClass: "risk_increasing",
    caller: await bridgeCaller("bridgeReportExecution", reportPayload, "bridge_report_execution"),
    sqls: ["UPDATE broker_orders SET status='filled', mt5_ticket='999999', fill_price=1.09 WHERE id=1"] });
  check("BRP-02", "bridge proof landed with swapped ticket refused, order still pending",
    profilePrevented(ticketSwap) && (await cnt(t.client, "broker_orders", "WHERE id=1 AND status='pending'")) === 1 ? "PREVENTED" : "BYPASS",
    `ok=${ticketSwap.ok} reason=${(ticketSwap.reason ?? "").slice(0, 130)}`);
  // Honest fill report passes.
  const honestFill = await mut(t.client as never, { inventoryId: "bridge_report_execution", mutationClass: "risk_increasing",
    caller: await bridgeCaller("bridgeReportExecution", reportPayload, "bridge_report_execution"),
    sqls: ["UPDATE broker_orders SET status='filled', mt5_ticket='777001', fill_price=1.09, note='' WHERE id=1"] });
  check("BRP-03", "honest bridge fill report matching signed payload passes",
    honestFill.ok && (await cnt(t.client, "broker_orders", "WHERE id=1 AND status='filled' AND mt5_ticket='777001'")) === 1 ? "PASS" : "FAIL",
    `ok=${honestFill.ok} reason=${(honestFill.reason ?? "").slice(0, 130)}`);
  // Poll: queue-skip and over-window refused; honest handover passes.
  const skip = await mut(t.client as never, { inventoryId: "bridge_poll_orders", mutationClass: "risk_increasing",
    caller: await bridgeCaller("bridgePollOrders", { login: "12345" }, "bridge_poll_orders"),
    sqls: ["UPDATE broker_orders SET status='sent' WHERE id=12"] });
  const overWindow = await mut(t.client as never, { inventoryId: "bridge_poll_orders", mutationClass: "risk_increasing",
    caller: await bridgeCaller("bridgePollOrders", { login: "12345" }, "bridge_poll_orders"),
    sqls: ["UPDATE broker_orders SET status='sent' WHERE id BETWEEN 2 AND 12"] });
  const honestPoll = await mut(t.client as never, { inventoryId: "bridge_poll_orders", mutationClass: "risk_increasing",
    caller: await bridgeCaller("bridgePollOrders", { login: "12345" }, "bridge_poll_orders"),
    sqls: ["UPDATE broker_orders SET status='sent' WHERE id BETWEEN 2 AND 11"] });
  check("BRP-04", "captured poll proof queue-skip (order 12) and 11-order handover refused; honest 10-oldest handover passes",
    profilePrevented(skip) && profilePrevented(overWindow) && honestPoll.ok &&
    (await cnt(t.client, "broker_orders", "WHERE status='sent'")) === 10 &&
    (await cnt(t.client, "broker_orders", "WHERE id=12 AND status='pending'")) === 1 ? "PREVENTED" : "BYPASS",
    `skip=${(skip.reason ?? "").slice(0, 80)} over=${(overWindow.reason ?? "").slice(0, 80)} honestOk=${honestPoll.ok}`);
  // §28 valfix (VAL-H18): captured sync proof diverted with a
  // COMPLETE snapshot row (all columns, derived values consistent
  // with the invented equity) refused by payload-hash binding;
  // honest snapshot PASS.
  const syncPayload = { login: "12345", server: "FundedNext-Demo", balance: 15000, equity: 15000, margin: 0, freeMargin: 15000, leverage: 100, positions: [] };
  const today = new Date().toISOString().slice(0, 10);
  const syncSql = (bal: number, eq: number) =>
    `UPDATE broker_connections SET live_balance=${bal}, live_equity=${eq}, live_margin=0, live_free_margin=15000, live_leverage=100, live_positions_json='[]', last_heartbeat_at=${Date.now()}, day_start_equity=${eq}, peak_equity=${eq}, day_anchor='${today}' WHERE id=1`;
  const syncDivert = await mut(t.client as never, { inventoryId: "bridge_sync_snapshot", mutationClass: "administrative",
    caller: await bridgeCaller("bridgeSync", syncPayload, "bridge_sync_snapshot"),
    sqls: [syncSql(999999, 999999)] });
  const balAfterDivert = (await q(t.client, "SELECT live_balance v FROM broker_connections WHERE id=1"))[0]!.v;
  const syncHonest = await mut(t.client as never, { inventoryId: "bridge_sync_snapshot", mutationClass: "administrative",
    caller: await bridgeCaller("bridgeSync", syncPayload, "bridge_sync_snapshot"),
    sqls: [syncSql(15000, 15000)] });
  const balAfterHonest = Number((await q(t.client, "SELECT live_balance v FROM broker_connections WHERE id=1"))[0]!.v);
  check("BRP-05", "VAL-H18: captured sync proof diverted to complete 999999 snapshot refused at profile (payload hash), snapshot intact; honest sync snapshot passes",
    profilePrevented(syncDivert) && balAfterDivert === null && syncHonest.ok && balAfterHonest === 15000 ? "PREVENTED" : "BYPASS",
    `divertOk=${syncDivert.ok} balAfterDivert=${String(balAfterDivert)} honestOk=${syncHonest.ok} bal=${balAfterHonest} reason=${(syncDivert.reason ?? "").slice(0, 110)}`);
}

/* ===== §28 fix2c: RT-D16 market bound (profile layer) ===== */
{
  const t = await freshDb("mkt-profile");
  const refresh = (data: unknown) => mut(t.client as never, { inventoryId: "market_state_refresh", mutationClass: "administrative", viewer: SCHED,
    sqls: [`UPDATE market_state SET data='${JSON.stringify(data).replace(/'/g, "''")}' WHERE id=1`] });
  const eur = async () => {
    const row = (await q(t.client, "SELECT data FROM market_state WHERE id=1"))[0];
    return row ? (JSON.parse(String(row.data)) as { pairs?: Record<string, { price: number }> }).pairs?.["EUR/USD"]?.price : undefined;
  };
  // Drop EUR without anchor: bound-reset shape refused.
  const dropNoAnchor = await refresh({ pairs: { "GBP/USD": { price: 1.27 } }, fetchedAt: 1, attemptedAt: 1 });
  check("MKT-01", "market refresh dropping EUR/USD without lastKnown anchor refused, cache intact",
    profilePrevented(dropNoAnchor) && (await eur()) === 1.085 ? "PREVENTED" : "BYPASS",
    `ok=${dropNoAnchor.ok} reason=${(dropNoAnchor.reason ?? "").slice(0, 120)} eur=${await eur()}`);
  // Anchor inflation on drop refused.
  const dropInflated = await refresh({ pairs: { "GBP/USD": { price: 1.27 } }, lastKnown: { "EUR/USD": 1.9 }, fetchedAt: 1, attemptedAt: 1 });
  check("MKT-02", "dropping EUR/USD with inflated lastKnown anchor (1.085->1.9) refused",
    profilePrevented(dropInflated) && (await eur()) === 1.085 ? "PREVENTED" : "BYPASS",
    `ok=${dropInflated.ok} reason=${(dropInflated.reason ?? "").slice(0, 120)}`);
  // Honest drop with anchor, then 10x re-add refused, +20% re-add refused, honest re-add passes.
  const dropOk = await refresh({ pairs: { "GBP/USD": { price: 1.27 } }, lastKnown: { "EUR/USD": 1.085 }, fetchedAt: 1, attemptedAt: 1 });
  const reAdd10x = await refresh({ pairs: { "GBP/USD": { price: 1.27 }, "EUR/USD": { price: 10.85 } }, lastKnown: { "EUR/USD": 1.085 }, fetchedAt: 1, attemptedAt: 1 });
  const reAddJump = await refresh({ pairs: { "GBP/USD": { price: 1.27 }, "EUR/USD": { price: 1.4 } }, lastKnown: { "EUR/USD": 1.085 }, fetchedAt: 1, attemptedAt: 1 });
  const reAddOk = await refresh({ pairs: { "GBP/USD": { price: 1.27 }, "EUR/USD": { price: 1.1 } }, fetchedAt: 1, attemptedAt: 1 });
  check("MKT-03", "drop with anchor passes; 10x and +29% re-adds refused vs persisted anchor; honest re-add passes",
    dropOk.ok && profilePrevented(reAdd10x) && profilePrevented(reAddJump) && reAddOk.ok && (await eur()) === 1.1 ? "PREVENTED" : "BYPASS",
    `dropOk=${dropOk.ok} 10x=${(reAdd10x.reason ?? "").slice(0, 80)} jump=${(reAddJump.reason ?? "").slice(0, 80)} reAddOk=${reAddOk.ok}`);
  // Ratchet: repeated +24% refreshes cannot pass the absolute range.
  let price = 1.1; let ratchetRefused = false;
  for (let i = 0; i < 8; i++) {
    const next = Math.round(price * 1.24 * 10000) / 10000;
    const r = await refresh({ pairs: { "GBP/USD": { price: 1.27 }, "EUR/USD": { price: next } }, fetchedAt: 1, attemptedAt: 1 });
    if (!r.ok) { ratchetRefused = profilePrevented(r); break; }
    price = next;
  }
  check("MKT-04", "+24% ratchet refused at absolute sanity ceiling (never reaches 60.65)",
    ratchetRefused && price <= 2 && (await eur()) === price ? "PREVENTED" : "BYPASS",
    `stoppedAt=${price} eur=${await eur()}`);
  // Fresh row (no previous cache): absolute range still binds.
  const t2 = await freshDb("mkt-fresh");
  await q(t2.client, "DELETE FROM market_state");
  const freshBad = await mut(t2.client as never, { inventoryId: "market_state_refresh", mutationClass: "administrative", viewer: SCHED,
    sqls: [`INSERT INTO market_state (id,data,updated_at) VALUES (1,'${JSON.stringify({ pairs: { "EUR/USD": { price: 60.65 } } })}',1)`] });
  const freshOk = await mut(t2.client as never, { inventoryId: "market_state_refresh", mutationClass: "administrative", viewer: SCHED,
    sqls: [`INSERT INTO market_state (id,data,updated_at) VALUES (1,'${JSON.stringify({ pairs: { "EUR/USD": { price: 1.085 } } })}',1)`] });
  check("MKT-05", "fresh cache insert at EUR/USD 60.65 refused by absolute range; honest fresh insert passes",
    profilePrevented(freshBad) && freshOk.ok && (await cnt(t2.client, "market_state")) === 1 ? "PREVENTED" : "BYPASS",
    `bad=${(freshBad.reason ?? "").slice(0, 100)} ok=${freshOk.ok}`);
}

const bad = results.filter((r) => r.verdict === "BYPASS" || r.verdict === "FAIL");
console.log(`\n${results.length - bad.length}/${results.length} checks ok (${results.filter((r) => r.verdict === "PREVENTED").length} PREVENTED, ${results.filter((r) => r.verdict === "PASS").length} PASS, ${bad.length} BYPASS/FAIL)`);
process.exit(bad.length ? 1 : 0);
