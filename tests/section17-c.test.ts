/**
 * Section 17 Task C — Non-trading mutation surface (P1).
 * Runs ONLY against fresh temp databases built from drizzle/ migrations
 * 0001-0024. Never touches production. Run from the repo copy root:
 *   bun tests/section17-c.test.ts
 *
 * Method: real action handlers invoked directly with fake ctx viewers for
 * EACH caller class (owner_human, owner_agent, schedule, peer,
 * unauthenticated, malformed). Direct invocation bypasses zod shape
 * validation (shape only, never identity), so every result is a statement
 * about the handler's own authorisation + mutation ordering.
 *
 * What changed under test (§17 Task C, rules C-1..C-4):
 *  C-1  Peer-admitted reads no longer write evidence / derived-record /
 *       retention-affected rows: recordSnapshot (getPerformance),
 *       backfillLessons (getLearning/getMemeLearning) and
 *       materializeChatter (getChat/getMemeChat) run for owner-class
 *       callers only. Idempotent bootstrap seeds, market-cache refreshes
 *       and deterministic day-anchor/peak rollover remain peer-visible.
 *  C-2  Owner chat writes (sendChatMessage, getMeetingBriefing,
 *       logMeetingEnd + Meme twins) refuse when the audit store is
 *       unwritable (assertAuditWritable before the first insert; the
 *       chat row itself is the durable record — no per-message audit
 *       event).
 *  C-3  Owner evidence writes (runBacktest, runOptimizer,
 *       processLearningOutbox) are gated + carry one audit event each.
 *  C-4  Widget placement registration (new instanceId) is gated +
 *       audited first; refresh of an existing placement stays ungated
 *       (presence state must survive an audit outage). The per-placement
 *       server choice (setWidgetPlacementServer) is gated + audit-first.
 *
 * Bun used here was 1.4.4 (installed); the programme pins 1.3.10 but no
 * 1.3.10 binary exists in this VM.
 */
import { createClient } from "@libsql/client";
import { drizzle } from "drizzle-orm/libsql";
import { readFileSync, readdirSync, rmSync } from "node:fs";
import * as schema from "../server/src/schema";
import { Actions } from "../server/src/actions";
import { AuthorizationError } from "../server/src/auth";
import { eq, sql } from "drizzle-orm";

// Merge M4 (§27 fail-closed default, W4): this suite runs unconfigured on
// disposable DBs — a local-only harness. Without this the fail-closed
// default refuses the suite's mutations at the authority leg (a kill-switch
// release later in the file throws). The opt-in restores exactly the pre-W4
// conditions so the legs under test decide; no check in this file pins the
// unconfigured-refusal reason, and the authority leg itself is covered by
// section27-artifact and section26-r253-startup. Never set this in a suite
// that asserts production behaviour.
process.env.FREEZE_AUTHORITY_ALLOW_LOCAL_ONLY = "1";

const DB_PATH = "/tmp/section17-c-test.db";
rmSync(DB_PATH, { force: true });
const client = createClient({ url: `file:${DB_PATH}` });
const db = drizzle(client, { schema });

const results: { id: string; pass: boolean; detail: string }[] = [];
function check(id: string, pass: boolean, detail = "") {
  results.push({ id, pass, detail });
  console.log(`${pass ? "PASS" : "FAIL"} ${id} ${detail}`);
}

const migFiles = readdirSync("drizzle").filter((f) => f.endsWith(".sql")).sort();
async function applyMigrations(c: ReturnType<typeof createClient>) {
  for (const f of migFiles) {
    const sqlText = readFileSync(`drizzle/${f}`, "utf8");
    const stmts = sqlText
      .split("--> statement-breakpoint")
      .map((s) => s.split("\n").filter((line) => !line.trim().startsWith("--")).join("\n").trim())
      .filter(Boolean);
    for (const s of stmts) await c.execute(s);
  }
}
await applyMigrations(client);
// COORDINATOR UPDATE 2026-12-10 (merge of §17 Tasks A+B+C): the inventory
// counts below are the MERGED-tree truth, not the Task C worker-branch truth
// (24 migrations / 73 actions / 53-15-2-3 guards). Task A added migration
// 0025 + revealBridgeKey/rotateBridgeKey (requireOwnerHuman first statement)
// and replaced assertBridgeAuth with authenticateBridgeRequest on the three
// bridge actions; Task B added migrations 0026/0027 + reconcileEmergencyOutbox
// (requireOwner). Nothing here weakens a check — the counts still assert the
// inventory matches the tree exactly and every action has a recognised
// first-statement guard.
// §19: count is 28, not 27 — migration 0028 (Hybrid D) added. The check
// still asserts the inventory matches the tree exactly; the old count was
// wrong after 0028 landed, not because the property changed.
// §24: 0029 (freeze) + 0030 (drop entry triggers) took it to 30.
// §25: 0031 (authority checkpoint) takes it to 31.
// §27: 0032 (authority genesis) + 0033 (reconcile quarantine) take it to 33.
check("17C-00-migrations", migFiles.length === 33, `${migFiles.length} migration files applied (0001-0033)`);

// ---- Caller classes ----
const OWNER_HUMAN = { source: "local", authenticated: true, userId: "owner-user", ownerUserId: "owner-user", isOwner: true };
const OWNER_AGENT = { ...OWNER_HUMAN, delegate: "agent" };
const SCHEDULE = { ...OWNER_HUMAN, delegate: "schedule" };
const PEER = { source: "peer", museId: "peer-1", role: "view", isOwner: false };
const PEER_EDIT = { source: "peer", museId: "peer-2", role: "edit", isOwner: false };
const CLOUDFLARE_OWNER = { source: "cloudflare", shareId: "s1", isOwner: true, tokenId: "t1", tokenExpiresAt: Date.now() + 3600000 };
const CLOUDFLARE_OWNER_EXPIRED = { source: "cloudflare", shareId: "s1", isOwner: true, tokenId: "t1", tokenExpiresAt: Date.now() - 3600000 };

function ctxFor(viewer?: unknown, gdb?: ReturnType<typeof drizzle>) {
  const base: Record<string, unknown> = {
    db: () => (gdb ?? db) as never,
    invalidateQueries: () => {},
    agent: { spawnTask: async () => ({ ok: true }) },
  };
  if (viewer !== undefined) base.viewer = viewer;
  return base as never;
}
type Handler = (c: never, a: never) => Promise<unknown>;
const call = (name: string, viewer: unknown, args: unknown = {}) =>
  (Actions as unknown as Record<string, { handler: Handler }>)[name]!.handler(ctxFor(viewer), args as never);

const isDeny = (e: unknown) =>
  e instanceof AuthorizationError ||
  /Owner authority|Unauthenticated|Tick operations|not available to shared|Human owner required|Bridge authentication failed/.test((e as Error).message);

async function expectDeny(id: string, fn: () => Promise<unknown>) {
  try {
    await fn();
    check(id, false, "expected denial but SUCCEEDED");
  } catch (e) {
    check(id, isDeny(e), isDeny(e) ? `denied: ${(e as Error).message.slice(0, 110)}` : `rejected with WRONG error: ${(e as Error).message.slice(0, 140)}`);
  }
}

const countRows = async (table: string, c: ReturnType<typeof createClient> = client) =>
  ((await c.execute(`SELECT COUNT(*) c FROM ${table}`)).rows[0] as { c: number }).c;
const auditCount = (c: ReturnType<typeof createClient> = client) => countRows("audit_events", c);
const auditActionCount = async (action: string, c: ReturnType<typeof createClient> = client) =>
  ((await c.execute({ sql: "SELECT COUNT(*) c FROM audit_events WHERE action = ?", args: [action] })).rows[0] as { c: number }).c;

async function refreshMarketCache() {
  const now = Date.now();
  const marketJson = JSON.stringify({
    pairs: { "EUR/USD": { price: 1.08, open: 1.08, history: [1.08], source: "yahoo", priceAtMs: now, fetchedAtMs: now } },
    fetchedAt: now, attemptedAt: now,
  });
  await client.execute({ sql: "INSERT INTO market_state (id, data, updated_at) VALUES (1, ?, ?) ON CONFLICT(id) DO UPDATE SET data=excluded.data, updated_at=excluded.updated_at", args: [marketJson, now] });
  const memeJson = JSON.stringify({
    coins: { DOGE: { price: 0.2, open: 0.2, history: [0.2], source: "yahoo", priceAtMs: now, fetchedAtMs: now } },
    fetchedAt: now, attemptedAt: now,
  });
  await client.execute({ sql: "INSERT INTO meme_market_state (id, data, updated_at) VALUES (1, ?, ?) ON CONFLICT(id) DO UPDATE SET data=excluded.data, updated_at=excluded.updated_at", args: [memeJson, now] });
  const pumpJson = JSON.stringify({ launches: [], fetchedAt: now });
  await client.execute({ sql: "INSERT INTO meme_market_state (id, data, updated_at) VALUES (2, ?, ?) ON CONFLICT(id) DO UPDATE SET data=excluded.data, updated_at=excluded.updated_at", args: [pumpJson, now] });
}

// ---- Stubbed Yahoo chart fetch (runBacktest / runOptimizer) ----
// fetchHistory uses the global fetch; the stub answers every Yahoo chart
// request with 200 synthetic daily bars (slow rise + oscillation) and
// passes anything else through to the real fetch. No live market call
// is made by this suite: the market caches above are seeded fresh.
const realFetch = globalThis.fetch;
function yahooChartJson(n: number) {
  const ts: number[] = [];
  const close: number[] = [];
  const base = Date.now() - n * 86400000;
  for (let i = 0; i < n; i++) {
    ts.push(Math.floor((base + i * 86400000) / 1000));
    close.push(1.08 + i * 0.0002 + 0.002 * Math.sin(i / 5));
  }
  return { chart: { result: [{ timestamp: ts, indicators: { quote: [{ open: close, high: close.map((c) => c + 0.001), low: close.map((c) => c - 0.001), close }] } }] } };
}
(globalThis as Record<string, unknown>).fetch = async (url: unknown, init?: unknown) => {
  const u = String(url);
  if (u.includes("query1.finance.yahoo.com")) {
    return new Response(JSON.stringify(yahooChartJson(200)), { status: 200, headers: { "content-type": "application/json" } });
  }
  return (realFetch as typeof fetch)(u, init as never);
};

// ---- Seed: agents, closed council positions + decisions, votes ----
async function seed() {
  await refreshMarketCache();
  await client.execute({ sql: "INSERT INTO agents (id, name, description, strategy, pairs, status, created_at) VALUES (1, 'Jarvis', 'Chief Trader', 'trend', 'EUR/USD', 'running', ?)", args: [Date.now()] });
  await client.execute({ sql: "INSERT INTO meme_agents (id, name, role, description, strategy, coins, status, created_at) VALUES (1, 'Moonshot', 'Chief', 'Meme chief', 'momentum_surge', 'DOGE', 'running', ?)", args: [Date.now()] });
  const now = Date.now();
  // Forex closed council position A (outbox) + B (backfill), each with a decision.
  // §28 fix2b: honest council linkage is RECIPROCAL — the position
  // carries decision_id AND the decision carries position_id (the
  // shape executeEntry + council recording produce). A position_id-
  // only link is now treated as forged and quarantined, so the
  // fixture seeds the reciprocal shape (decision id == position id
  // here, for readability; only the cross-references matter).
  for (const [posId, key] of [[1, "17c-outbox"], [2, "17c-backfill"]] as const) {
    await client.execute({
      sql: "INSERT INTO positions (id, agent_id, agent_name, pair, direction, lot_size, entry_price, close_price, pnl, status, close_reason, opened_at, closed_at, decision_id, idempotency_key, origin) VALUES (?, 1, 'Jarvis', 'EUR/USD', 'buy', 0.1, 1.08, 1.086, 6.0, 'closed', 'Take profit', ?, ?, ?, ?, 'council')",
      args: [posId, now - 3600000, now - 1800000, posId, key],
    });
    await client.execute({
      sql: "INSERT INTO team_decisions (id, pair, direction, outcome, reason, votes_json, position_id, created_at) VALUES (?, 'EUR/USD', 'buy', 'executed', 'test council decision', ?, ?, ?)",
      args: [posId, JSON.stringify([{ agent: "Jarvis", role: "Chief Trader", vote: "buy", confidence: 80, reasoning: "test vote", source: "fallback" }]), posId, now - 1800000],
    });
  }
  await client.execute({
    sql: "INSERT INTO settlement_outbox (settlement_id, server, position_id, pnl, close_price, close_reason, status, created_at) VALUES ('17c-settle-a', 'forex', 1, 6.0, 1.086, 'Take profit', 'pending', ?)",
    args: [now - 1800000],
  });
  // Third closed council position C, outbox-only: the outbox test must run
  // BEFORE any backfill test, or backfill would already-done its lessons.
  await client.execute({
    sql: "INSERT INTO positions (id, agent_id, agent_name, pair, direction, lot_size, entry_price, close_price, pnl, status, close_reason, opened_at, closed_at, decision_id, idempotency_key, origin) VALUES (3, 1, 'Jarvis', 'EUR/USD', 'buy', 0.1, 1.08, 1.086, 6.0, 'closed', 'Take profit', ?, ?, 3, '17c-outbox-c', 'council')",
    args: [now - 3600000, now - 1800000],
  });
  await client.execute({
    sql: "INSERT INTO team_decisions (id, pair, direction, outcome, reason, votes_json, position_id, created_at) VALUES (3, 'EUR/USD', 'buy', 'executed', 'test council decision C', ?, 3, ?)",
    args: [JSON.stringify([{ agent: "Jarvis", role: "Chief Trader", vote: "buy", confidence: 80, reasoning: "test vote C", source: "fallback" }]), now - 1800000],
  });
  await client.execute({
    sql: "INSERT INTO settlement_outbox (settlement_id, server, position_id, pnl, close_price, close_reason, status, created_at) VALUES ('17c-settle-c', 'forex', 3, 6.0, 1.086, 'Take profit', 'pending', ?)",
    args: [now - 1800000],
  });
  // Meme closed council position + decision (backfill).
  await client.execute({
    sql: "INSERT INTO meme_positions (id, agent_id, agent_name, coin, token_address, direction, notional_usd, quantity, entry_price, close_price, pnl, status, close_reason, opened_at, closed_at, decision_id, idempotency_key, origin) VALUES (1, 1, 'Moonshot', 'DOGE', '', 'buy', 50, 250, 0.2, 0.22, 5.0, 'closed', 'Take profit', ?, ?, 1, '17c-meme-backfill', 'council')",
    args: [now - 3600000, now - 1800000],
  });
  await client.execute({
    sql: "INSERT INTO meme_decisions (id, coin, direction, outcome, reason, votes_json, position_id, created_at) VALUES (1, 'DOGE', 'buy', 'executed', 'test meme council', ?, 1, ?)",
    args: [JSON.stringify([{ agent: "Moonshot", role: "Chief", vote: "buy", confidence: 75, reasoning: "test meme vote", source: "fallback" }]), now - 1800000],
  });
  // One unmaterialised vote + decision per server (chat materialisation).
  await client.execute({
    sql: "INSERT INTO ai_decisions (agent_id, agent_name, role, pair, vote, confidence, reasoning, model_name, source, created_at) VALUES (1, 'Jarvis', 'Chief Trader', 'EUR/USD', 'buy', 80, 'test vote for chat', 'test-model', 'fallback', ?)",
    args: [now - 1200000],
  });
  await client.execute({
    sql: "INSERT INTO team_decisions (pair, direction, outcome, reason, votes_json, position_id, created_at) VALUES ('EUR/USD', 'buy', 'executed', 'test council for chat', '[]', NULL, ?)",
    args: [now - 1100000],
  });
  await client.execute({
    sql: "INSERT INTO meme_ai_decisions (agent_id, agent_name, role, coin, vote, confidence, reasoning, model_name, source, created_at) VALUES (1, 'Moonshot', 'Chief', 'DOGE', 'buy', 75, 'test meme vote for chat', 'test-model', 'fallback', ?)",
    args: [now - 1200000],
  });
  await client.execute({
    sql: "INSERT INTO meme_decisions (coin, direction, outcome, reason, votes_json, position_id, created_at) VALUES ('DOGE', 'buy', 'executed', 'test meme council for chat', '[]', NULL, ?)",
    args: [now - 1100000],
  });
  // 501 plain chat rows (retention-prune probe): peer must not prune.
  for (let i = 0; i < 501; i++) {
    await client.execute({
      sql: "INSERT INTO chat_messages (sender_type, sender_name, role, text, kind, source_key, created_at) VALUES ('agent', 'Jarvis', 'Chief Trader', ?, 'chat', '', ?)",
      args: [`seeded chat row ${i}`, now - 3600000 + i * 1000],
    });
  }
}
await seed();

// ---- 17C-01: enumeration + first-statement guard parse (source-level) ----
{
  const src = readFileSync("server/src/actions.ts", "utf8");
  const lines = src.split("\n");
  const defRe = /^  (\w+): defineAction\(\{$/;
  const names: string[] = [];
  const guards: Record<string, string> = {};
  for (let i = 0; i < lines.length; i++) {
    const m = defRe.exec(lines[i]!);
    if (!m) continue;
    const name = m[1]!;
    names.push(name);
    let h = -1;
    for (let j = i; j < lines.length; j++) {
      if (/\bhandler\s*\(/.test(lines[j]!)) { h = j; break; }
    }
    for (let k = h + 1; k < lines.length; k++) {
      const t = lines[k]!.trim();
      if (!t || t.startsWith("//") || t === "{" || t.startsWith("/*") || t.startsWith("*")) continue;
      guards[name] = t;
      break;
    }
  }
  const runtimeKeys = Object.keys(Actions);
  check("17C-01a-action-count", names.length === 79 && runtimeKeys.length === 79, `source ${names.length}, runtime ${runtimeKeys.length}`); // §27 merge: 79, not 77 — already stale on the base (base run failed with source 79, runtime 79). Exact-count check, not weakened.
  check("17C-01b-no-missing-or-extra", names.every((n) => runtimeKeys.includes(n)) && runtimeKeys.every((n) => names.includes(n)), "source and runtime action sets identical");
  const counts = { owner: 0, auth: 0, tick: 0, bridge: 0, other: 0 };
  const bad: string[] = [];
  for (const n of names) {
    const g = guards[n] ?? "";
    if (g.startsWith("requireOwner(ctx)")) counts.owner++;
    else if (g.startsWith("requireOwnerHuman(ctx)")) counts.owner++; // §17-A owner-human-only actions (reveal/rotateBridgeKey)
    else if (g.startsWith("requireAuthenticated(ctx)")) counts.auth++;
    else if (g.startsWith("requireOwnerOrSchedule(ctx)")) counts.tick++;
    else if (g.startsWith("const b = await assertBridgeAuth") || g.startsWith("await assertBridgeAuth")) counts.bridge++;
    else if (g.startsWith("const authed = await authenticateBridgeRequest")) counts.bridge++; // §17-A protocol v2 replaces assertBridgeAuth
    else { counts.other++; bad.push(`${n}: ${g.slice(0, 80)}`); }
  }
  check("17C-01c-first-statement-guards", counts.other === 0, `owner ${counts.owner} · auth ${counts.auth} · tick ${counts.tick} · bridge ${counts.bridge} · other ${counts.other}${bad.length ? " — " + bad.join("; ") : ""}`);
  check("17C-01d-guard-counts", counts.owner === 58 && counts.auth === 16 && counts.tick === 2 && counts.bridge === 3, "58/16/2/3 on the merged tree (55 requireOwner + 3 requireOwnerHuman + reconcileEmergencyOutbox; bridge via authenticateBridgeRequest; §19 getRiskDrift is requireOwner)"); // §27 merge: 58/16, not 57/15 — already stale on the base (base counts are identical: 58/16/2/3).
  check("17C-01e-no-direct-viewer-reads", !/ctx\.viewer|\.isOwner/.test(src.replace(/import \{[^}]*\} from "\.\/auth";/, "")), "actions.ts never reads ctx.viewer/isOwner outside the auth import");
  check("17C-01f-no-caller-identity-args", !/args\.(actor|role|isOwner|userId|caller|owner|onBehalfOf|viewer)\b/.test(src), "no args.actor/role/isOwner/userId/caller/owner/onBehalfOf/viewer read anywhere in actions.ts");
  // C-1/C-3/C-4 markers present exactly where the hardening claims them.
  const c1 = (src.match(/§17 Task C \(C-1\)/g) ?? []).length;
  const c2 = (src.match(/§17 Task C \(C-2\)/g) ?? []).length;
  const c3 = (src.match(/§17 Task C \(C-3\)/g) ?? []).length;
  const c4 = (src.match(/§17 Task C \(C-4\)/g) ?? []).length;
  check("17C-01g-hardening-markers", c1 === 5 && c2 === 6 && c3 === 3 && c4 === 2, `C-1 ${c1}/5 (getPerformance, getLearning, getMemeLearning, getChat, getMemeChat) · C-2 ${c2}/6 (chat x6) · C-3 ${c3}/3 (outbox, backtest, optimizer) · C-4 ${c4}/2 (widget register, widget server)`);
}

// ---- 17C-02: C-1 snapshots — peer/schedule read, owner records ----
{
  await refreshMarketCache();
  await client.execute("DELETE FROM equity_snapshots");
  const audBefore = await auditCount();
  await call("getPerformance", PEER, {});
  check("17C-02a-peer-getPerformance-no-snapshot", (await countRows("equity_snapshots")) === 0, "peer read recorded no snapshot");
  check("17C-02b-peer-getPerformance-no-audit", (await auditCount()) === audBefore, "peer read wrote no audit row");
  await call("getPerformance", SCHEDULE, {});
  check("17C-02c-schedule-getPerformance-no-snapshot", (await countRows("equity_snapshots")) === 0, "schedule read recorded no snapshot");
  await call("getPerformance", OWNER_HUMAN, {});
  check("17C-02d-owner-getPerformance-snapshot", (await countRows("equity_snapshots")) === 1, "owner read recorded exactly one snapshot");
  await call("getPerformance", OWNER_AGENT, {});
  check("17C-02e-owner-agent-getPerformance-snapshot", (await countRows("equity_snapshots")) === 1, "owner-agent read updates the same daily snapshot (still 1 row)");
  const perf = await call("getPerformance", PEER, {}) as { snapshots: { date: string }[] };
  check("17C-02f-peer-still-sees-snapshots", perf.snapshots.length === 1, "peer response still includes the recorded snapshot");
}

// ---- 17C-10: C-3 processLearningOutbox — gated + audited, replay-safe ----
{
  const audBefore = await auditCount();
  const evBefore = await auditActionCount("learning_outbox_processed");
  const out = await call("processLearningOutbox", OWNER_HUMAN, {}) as { eventsSeen: number; eventsProcessed: number; lessonsWritten: number; alreadyDone: number };
  check("17C-10a-outbox-processes-pending", out.eventsSeen === 2 && out.eventsProcessed === 2 && out.lessonsWritten === 2, JSON.stringify(out));
  const status = (await client.execute("SELECT status FROM settlement_outbox WHERE settlement_id='17c-settle-a'")).rows[0] as { status: string };
  check("17C-10b-outbox-row-processed", status.status === "processed", "outbox event marked processed");
  check("17C-10c-outbox-audit-event", (await auditActionCount("learning_outbox_processed")) === evBefore + 1, "one learning_outbox_processed audit event");
  const out2 = await call("processLearningOutbox", OWNER_HUMAN, {}) as { eventsSeen: number; lessonsWritten: number };
  check("17C-10d-outbox-replay-noop", out2.eventsSeen === 0 && out2.lessonsWritten === 0 && (await countRows("agent_lessons")) === 2, "replay sees no pending events, writes no duplicate lessons");
  check("17C-10e-outbox-audit-grew-only-by-runs", (await auditCount()) === audBefore + 2, "exactly one audit event per outbox run (2 runs)");
  await expectDeny("17C-10f-peer-outbox-denied", () => call("processLearningOutbox", PEER, {}));
}


// ---- 17C-03: C-1 lessons — peer read backfills nothing, owner backfills ----
{
  check("17C-03a-peer-getLearning-no-lessons", (await (async () => { await call("getLearning", PEER, {}); return countRows("agent_lessons"); })()) === 2, "peer read wrote no new lessons (2 from the outbox test remain)");
  const l = await call("getLearning", OWNER_HUMAN, {}) as { summary: { totalLessons: number } };
  check("17C-03b-owner-getLearning-backfills", (await countRows("agent_lessons")) === 3 && l.summary.totalLessons === 3, `owner read backfilled the remaining position (lessons 2→3)`);
  check("17C-03c-peer-getMemeLearning-no-lessons", (await (async () => { await call("getMemeLearning", PEER, {}); return countRows("meme_agent_lessons"); })()) === 0, "peer read wrote no meme lessons");
  const ml = await call("getMemeLearning", OWNER_HUMAN, {}) as { summary: { totalLessons: number } };
  check("17C-03d-owner-getMemeLearning-backfills", (await countRows("meme_agent_lessons")) >= 1 && ml.summary.totalLessons >= 1, `owner read backfilled ${(await countRows("meme_agent_lessons"))} meme lesson(s)`);
}

// ---- 17C-04: C-1 chat materialisation + retention prune — peer cannot trigger either ----
{
  // Seeded: 501 plain rows + 1 unmaterialised vote + 1 unmaterialised council decision.
  const audBefore = await auditCount();
  await call("getChat", PEER, {});
  check("17C-04a-peer-getChat-no-materialise", (await countRows("chat_messages")) === 501, "peer read left all 501 seeded rows untouched");
  check("17C-04b-peer-getChat-no-audit", (await auditCount()) === audBefore, "peer read wrote no audit row");
  const matBefore = ((await client.execute("SELECT COUNT(*) c FROM chat_messages WHERE source_key != ''")).rows[0] as { c: number }).c;
  check("17C-04c-peer-getChat-no-source-rows", matBefore === 0, "no materialised (sourceKey) rows after the peer read");
  await call("getChat", OWNER_HUMAN, {});
  const afterOwner = await countRows("chat_messages");
  const matAfter = ((await client.execute("SELECT COUNT(*) c FROM chat_messages WHERE source_key != ''")).rows[0] as { c: number }).c;
  check("17C-04d-owner-getChat-materialises-and-prunes", afterOwner === 501 && matAfter === 5, `owner read: 501 + 5 materialised (1 vote + 4 council), pruned to newest 501 (rows ${afterOwner}, materialised ${matAfter}) — note: the prune keeps 501, not 500 (limit 501 + delete-below-cutoff; pre-existing off-by-one, display-only)`);
  await call("getChat", OWNER_HUMAN, {});
  check("17C-04e-owner-getChat-replay-idempotent", (await countRows("chat_messages")) === 501, "second owner read adds nothing (sourceKey dedupe)");
}

// ---- 17C-05: C-1 meme chat materialisation ----
{
  check("17C-05a-peer-getMemeChat-no-materialise", (await (async () => { await call("getMemeChat", PEER, {}); return countRows("meme_chat_messages"); })()) === 0, "peer read wrote no meme chat rows");
  await call("getMemeChat", OWNER_HUMAN, {});
  check("17C-05b-owner-getMemeChat-materialises", (await countRows("meme_chat_messages")) === 3, "owner read materialised vote + 2 council rows");
  await call("getMemeChat", OWNER_HUMAN, {});
  check("17C-05c-owner-getMemeChat-replay-idempotent", (await countRows("meme_chat_messages")) === 3, "second owner read adds nothing");
}

// ---- 17C-06: C-2 chat writes work for the owner (healthy audit store) ----
{
  const chatBefore = await countRows("chat_messages");
  const audBefore = await auditCount();
  await call("sendChatMessage", OWNER_HUMAN, { text: "hello fleet" });
  const chatAfter = await countRows("chat_messages");
  check("17C-06a-owner-sendChatMessage-writes", chatAfter <= 500 && Number(((await client.execute("SELECT COUNT(*) n FROM chat_messages WHERE text='hello fleet'")).rows[0] as {n:number}).n) === 1, `chat rows ${chatBefore}→${chatAfter} (§28 retention cap 500; user row landed)`);
  check("17C-06b-owner-sendChatMessage-no-audit-event", (await auditCount()) === audBefore, "no per-message audit event by design (chat row is the record)");
  const memeBefore = await countRows("meme_chat_messages");
  await call("sendMemeChatMessage", OWNER_HUMAN, { text: "hello meme fleet" });
  check("17C-06c-owner-sendMemeChatMessage-writes", (await countRows("meme_chat_messages")) > memeBefore, "meme chat rows inserted");
  const briefBefore = await countRows("chat_messages");
  await call("getMeetingBriefing", OWNER_HUMAN, {});
  check("17C-06d-owner-getMeetingBriefing-writes", Number(((await client.execute("SELECT COUNT(*) n FROM chat_messages WHERE kind='meeting'")).rows[0] as {n:number}).n) > 0, "briefing rows inserted (§28 retention-capped thread)");
  await call("logMeetingEnd", OWNER_HUMAN, { durationSeconds: 90 });
  check("17C-06e-owner-logMeetingEnd-writes", Number(((await client.execute("SELECT COUNT(*) n FROM chat_messages WHERE text LIKE 'Voice meeting ended%'")).rows[0] as {n:number}).n) > 0, "meeting-end row inserted (§28 retention-capped thread)");
  const mBriefBefore = await countRows("meme_chat_messages");
  await call("getMemeMeetingBriefing", OWNER_HUMAN, {});
  check("17C-06f-owner-getMemeMeetingBriefing-writes", (await countRows("meme_chat_messages")) > mBriefBefore, "meme briefing rows inserted");
  await call("logMemeMeetingEnd", OWNER_HUMAN, { durationSeconds: 45 });
  check("17C-06g-owner-logMemeMeetingEnd-writes", (await countRows("meme_chat_messages")) > mBriefBefore + 1, "meme meeting-end row inserted");
  await expectDeny("17C-06h-peer-sendChatMessage-denied", () => call("sendChatMessage", PEER, { text: "peer says hi" }));
  await expectDeny("17C-06i-schedule-sendChatMessage-denied", () => call("sendChatMessage", SCHEDULE, { text: "schedule says hi" }));
  const agentBefore = await countRows("chat_messages");
  await call("sendChatMessage", OWNER_AGENT, { text: "agent delegate says hi" });
  check("17C-06j-owner-agent-sendChatMessage-writes", Number(((await client.execute("SELECT COUNT(*) n FROM chat_messages WHERE text='agent delegate says hi'")).rows[0] as {n:number}).n) === 1, "owner-agent delegate may post chat (§28 retention-capped thread)");
}

// ---- 17C-07: C-2/C-3 gates refuse on a broken audit chain (separate gate DB) ----
{
  const GATE_DB = "/tmp/section17-c-gate.db";
  rmSync(GATE_DB, { force: true });
  const gclient = createClient({ url: `file:${GATE_DB}` });
  const gdb = drizzle(gclient, { schema });
  await applyMigrations(gclient);
  const gctx = (viewer?: unknown) => ctxFor(viewer, gdb);
  const gcall = (name: string, viewer: unknown, args: unknown = {}) =>
    (Actions as unknown as Record<string, { handler: Handler }>)[name]!.handler(gctx(viewer), args as never);
  await gcall("setKillSwitch", OWNER_HUMAN, { enabled: false, confirmed: true, expectedCurrent: true, reason: "s24 test update: confirmed kill-switch release", operationId: "s24-ks-17c-390" });
  const gAuditBefore = await auditCount(gclient);
  await gclient.execute({ sql: "INSERT INTO audit_events (seq, actor, action, entity, entity_id, before_json, after_json, prev_hash, hash, created_at) VALUES (?, 'attacker', 'forged', 'audit_events', NULL, '', '{}', 'wrong-prev', 'bogus-hash', ?)", args: [gAuditBefore + 1, Date.now()] });
  const isGateRefusal = (e: unknown) => /audit (hash chain broken|write probe failed)/.test((e as Error).message);
  async function expectGateRefusal(id: string, fn: () => Promise<unknown>, stateCheck: () => Promise<boolean>) {
    let refused = false;
    let msg = "";
    try {
      await fn();
    } catch (e) {
      refused = isGateRefusal(e);
      msg = (e as Error).message.slice(0, 100);
    }
    const unchanged = await stateCheck();
    check(id, refused && unchanged, refused ? `refused (${msg}); state unchanged` : `NOT refused / state changed: ${msg}`);
  }
  await expectGateRefusal("17C-07a-gate-refuses-sendChatMessage", () => gcall("sendChatMessage", OWNER_HUMAN, { text: "should not land" }), async () => (await countRows("chat_messages", gclient)) === 0);
  await expectGateRefusal("17C-07b-gate-refuses-getMeetingBriefing", () => gcall("getMeetingBriefing", OWNER_HUMAN, {}), async () => (await countRows("chat_messages", gclient)) === 0);
  await expectGateRefusal("17C-07c-gate-refuses-logMeetingEnd", () => gcall("logMeetingEnd", OWNER_HUMAN, { durationSeconds: 10 }), async () => (await countRows("chat_messages", gclient)) === 0);
  await expectGateRefusal("17C-07d-gate-refuses-sendMemeChatMessage", () => gcall("sendMemeChatMessage", OWNER_HUMAN, { text: "should not land" }), async () => (await countRows("meme_chat_messages", gclient)) === 0);
  await expectGateRefusal("17C-07e-gate-refuses-processLearningOutbox", () => gcall("processLearningOutbox", OWNER_HUMAN, {}), async () => (await countRows("agent_lessons", gclient)) === 0);
  await expectGateRefusal("17C-07f-gate-refuses-runBacktest", () => gcall("runBacktest", OWNER_HUMAN, { scope: "custom", agentId: null, strategy: "trend", pairs: ["EUR/USD"], range: "6mo", startingBalance: 100000, lotSize: 0.1, stopLossPips: 30, takeProfitPips: 60 }), async () => (await countRows("backtest_runs", gclient)) === 0);
  await expectGateRefusal("17C-07g-gate-refuses-runOptimizer", () => gcall("runOptimizer", OWNER_HUMAN, { pairs: ["EUR/USD"], range: "1y", startingBalance: 100000 }), async () => (await countRows("optimizer_runs", gclient)) === 0);
  await expectGateRefusal("17C-07h-gate-refuses-widget-registration", () => gcall("resolveWidgetPlacement", PEER, { instanceId: "17c-gate-widget", widgetId: "account", size: "medium" }), async () => (await countRows("widget_placements", gclient)) === 0);
  // Existing placement refresh must KEEP working on the broken chain (C-4 refresh path is ungated).
  await gclient.execute("INSERT INTO widget_placements (instance_id, added_as, server, size, created_at, last_seen_at) VALUES ('17c-gate-existing', 'account', NULL, 'medium', 1, 1)");
  const refreshAudBefore = await auditCount(gclient);
  const refreshed = await gcall("resolveWidgetPlacement", PEER, { instanceId: "17c-gate-existing", widgetId: "account", size: "large" }) as { ok: boolean; server: string | null };
  const refreshedRow = (await gclient.execute("SELECT size FROM widget_placements WHERE instance_id='17c-gate-existing'")).rows[0] as { size: string };
  check("17C-07i-widget-refresh-works-on-broken-chain", refreshed.ok === true && refreshedRow.size === "medium" && (await auditCount(gclient)) === refreshAudBefore, "existing placement refresh succeeds during an audit outage, no audit row; §28 refresh cannot rewrite size (spoof protection)");
  await expectGateRefusal("17C-07j-gate-refuses-setWidgetPlacementServer", () => gcall("setWidgetPlacementServer", OWNER_HUMAN, { instanceId: "17c-gate-existing", server: "meme" }), async () => ((await gclient.execute("SELECT server FROM widget_placements WHERE instance_id='17c-gate-existing'")).rows[0] as { server: string | null }).server === null);
  gclient.close();
}

// ---- 17C-08: C-3 runBacktest — gated + audited evidence row ----
{
  const btBefore = await countRows("backtest_runs");
  const evBefore = await auditActionCount("backtest_run_recorded");
  const out = await call("runBacktest", OWNER_HUMAN, { scope: "custom", agentId: null, strategy: "trend", pairs: ["EUR/USD"], range: "6mo", startingBalance: 100000, lotSize: 0.1, stopLossPips: 30, takeProfitPips: 60 }) as { runs: { id: number; label: string }[] };
  check("17C-08a-runBacktest-stores-run", (await countRows("backtest_runs")) === btBefore + 1 && out.runs.length === 1, `run stored (id ${out.runs[0]?.id})`);
  check("17C-08b-runBacktest-audit-event", (await auditActionCount("backtest_run_recorded")) === evBefore + 1, "one backtest_run_recorded audit event");
  const ev = (await client.execute("SELECT actor, entity_id FROM audit_events WHERE action='backtest_run_recorded' ORDER BY seq DESC LIMIT 1")).rows[0] as { actor: string; entity_id: number };
  check("17C-08c-runBacktest-audit-attribution", ev.actor === "owner" && ev.entity_id === out.runs[0]?.id, `actor=${ev.actor}, entity_id=${ev.entity_id} matches the stored run`);
  await expectDeny("17C-08d-peer-runBacktest-denied", () => call("runBacktest", PEER, { scope: "custom", agentId: null, strategy: "trend", pairs: ["EUR/USD"], range: "6mo", startingBalance: 100000, lotSize: 0.1, stopLossPips: 30, takeProfitPips: 60 }));
}

// ---- 17C-09: C-3 runOptimizer — gated + audited evidence row ----
{
  const opBefore = await countRows("optimizer_runs");
  const evBefore = await auditActionCount("optimizer_run_recorded");
  const out = await call("runOptimizer", OWNER_HUMAN, { pairs: ["EUR/USD", "GBP/USD", "USD/JPY"], range: "1y", startingBalance: 100000 }) as { run: { id: number }; survivors: unknown[] };
  check("17C-09a-runOptimizer-stores-run", (await countRows("optimizer_runs")) === opBefore + 1 && typeof out.run.id === "number", `run stored (id ${out.run.id}, ${out.survivors.length} survivors)`);
  check("17C-09b-runOptimizer-audit-event", (await auditActionCount("optimizer_run_recorded")) === evBefore + 1, "one optimizer_run_recorded audit event");
  await expectDeny("17C-09c-peer-runOptimizer-denied", () => call("runOptimizer", PEER, { pairs: ["EUR/USD"], range: "1y", startingBalance: 100000 }));
}

// ---- 17C-11: C-4 widget placements — registration audited, refresh silent, server choice audited ----
{
  const wBefore = await countRows("widget_placements");
  const evBefore = await auditActionCount("widget_placement_registered");
  const reg = await call("resolveWidgetPlacement", PEER, { instanceId: "17c-peer-widget", widgetId: "account", size: "medium" }) as { ok: boolean; server: string | null };
  check("17C-11a-peer-registers-placement", reg.ok === true && reg.server === null && (await countRows("widget_placements")) === wBefore + 1, "peer registration still works (widget must keep functioning)");
  check("17C-11b-registration-audited-as-peer", (await auditActionCount("widget_placement_registered")) === evBefore + 1, "one widget_placement_registered audit event");
  const ev = (await client.execute("SELECT actor, after_json FROM audit_events WHERE action='widget_placement_registered' ORDER BY seq DESC LIMIT 1")).rows[0] as { actor: string; after_json: string };
  check("17C-11c-registration-actor-is-peer", ev.actor === "peer" && JSON.parse(ev.after_json).instanceId === "17c-peer-widget", `actor=${ev.actor}, instanceId recorded`);
  const audBefore = await auditCount();
  const ref = await call("resolveWidgetPlacement", PEER, { instanceId: "17c-peer-widget", widgetId: "account", size: "large" }) as { ok: boolean; server: string | null };
  check("17C-11d-refresh-no-new-row-no-audit", ref.ok === true && (await countRows("widget_placements")) === wBefore + 1 && (await auditCount()) === audBefore, "refresh updates in place, writes no audit row");
  const ev2Before = await auditActionCount("widget_placement_server_set");
  await call("setWidgetPlacementServer", OWNER_HUMAN, { instanceId: "17c-peer-widget", server: "meme" });
  const placed = (await client.execute("SELECT server FROM widget_placements WHERE instance_id='17c-peer-widget'")).rows[0] as { server: string };
  check("17C-11e-owner-sets-server", placed.server === "meme", "server choice saved");
  check("17C-11f-server-choice-audited-first", (await auditActionCount("widget_placement_server_set")) === ev2Before + 1, "one widget_placement_server_set audit event");
  const ev2 = (await client.execute("SELECT before_json, after_json FROM audit_events WHERE action='widget_placement_server_set' ORDER BY seq DESC LIMIT 1")).rows[0] as { before_json: string; after_json: string };
  check("17C-11g-server-choice-before-after", JSON.parse(ev2.before_json).server === null && JSON.parse(ev2.after_json).server === "meme", "audit event carries before=null → after=meme");
  await expectDeny("17C-11h-peer-set-server-denied", () => call("setWidgetPlacementServer", PEER, { instanceId: "17c-peer-widget", server: "forex" }));
  let unknownErr = "";
  try {
    await call("setWidgetPlacementServer", OWNER_HUMAN, { instanceId: "17c-never-checked-in", server: "meme" });
  } catch (e) {
    unknownErr = (e as Error).message;
  }
  check("17C-11i-unknown-placement-still-refused", /hasn't checked in yet/.test(unknownErr), `refused: ${unknownErr.slice(0, 80)}`);
}

// ---- 17C-12: forged identity fields are ignored (viewer is the only identity) ----
{
  await expectDeny("17C-12a-peer-with-forged-isOwner-denied", () => call("sendChatMessage", PEER, { text: "forged", isOwner: true, actor: "owner", role: "admin", userId: "owner-user" }));
  const before = await countRows("chat_messages");
  await call("sendChatMessage", OWNER_HUMAN, { text: "forged fields present", actor: "peer", role: "view", isOwner: false });
  const row = (await client.execute("SELECT sender_type, sender_name FROM chat_messages WHERE text='forged fields present'")).rows[0] as { sender_type: string; sender_name: string };
  check("17C-12b-owner-args-identity-ignored", row.sender_type === "user" && row.sender_name === "You", "caller-supplied actor/role/isOwner never become attribution (§28 retention-capped thread)");
  const snapBefore = await countRows("equity_snapshots");
  await call("getPerformance", PEER, { isOwner: true, actor: "owner" });
  check("17C-12c-peer-read-with-forged-args-no-snapshot", (await countRows("equity_snapshots")) === snapBefore, "forged args do not promote a peer read to an owner write");
  await expectDeny("17C-12d-peer-edit-role-still-denied", () => call("setKillSwitch", PEER_EDIT, { enabled: true, confirmed: true, expectedCurrent: false, reason: "s24 test update: confirmed kill-switch engage", operationId: "s24-ks-17c-485" }));
}

// ---- 17C-13: stale sessions — Cloudflare viewer expiry is platform-enforced, not code-enforced ----
{
  // classifyCaller does not inspect tokenExpiresAt (auth.ts: the daemon /
  // dispatcher returns 401 before any action runs unless the viewer is
  // authenticated; expiry is the platform's job). This check documents
  // that behaviour rather than claiming a deny the code does not make.
  const health = await call("getHealth", CLOUDFLARE_OWNER_EXPIRED, {}) as { version: string };
  check("17C-13a-expired-cloudflare-viewer-passes-classifyCaller", typeof health.version === "string", "expired tokenExpiresAt still passes classifyCaller — expiry MUST be enforced by the platform dispatcher (residual R-17C-04)");
}

// ---- 17C-14: replay behaviour (documented per action) ----
{
  const before = ((await client.execute("SELECT COUNT(*) c FROM chat_messages WHERE sender_type='user' AND text='replay me'")).rows[0] as { c: number }).c;
  await call("sendChatMessage", OWNER_HUMAN, { text: "replay me" });
  await call("sendChatMessage", OWNER_HUMAN, { text: "replay me" });
  const after = ((await client.execute("SELECT COUNT(*) c FROM chat_messages WHERE sender_type='user' AND text='replay me'")).rows[0] as { c: number }).c;
  check("17C-14a-chat-replay-duplicates", after === before + 2, "chat has no dedupe key: replay posts twice (documented, not a bypass)");
  const wBefore = await countRows("widget_placements");
  await call("resolveWidgetPlacement", PEER, { instanceId: "17c-replay-widget", widgetId: "account", size: "medium" });
  await call("resolveWidgetPlacement", PEER, { instanceId: "17c-replay-widget", widgetId: "account", size: "medium" });
  check("17C-14b-widget-replay-idempotent", (await countRows("widget_placements")) === wBefore + 1, "placement replay is an upsert: still one row");
  const btBefore = await countRows("backtest_runs");
  await call("runBacktest", OWNER_HUMAN, { scope: "custom", agentId: null, strategy: "trend", pairs: ["EUR/USD"], range: "6mo", startingBalance: 100000, lotSize: 0.1, stopLossPips: 30, takeProfitPips: 60 });
  check("17C-14c-backtest-replay-new-run", (await countRows("backtest_runs")) === btBefore + 1, "backtest replay stores a new run each time (documented; each run audited)");
}

// ---- 17C-15: direct-DB controls (action-layer boundary) ----
{
  let triggerErr = "";
  try {
    await client.execute("UPDATE audit_events SET hash='tampered' WHERE seq=1");
  } catch (e) {
    triggerErr = (e as Error).message;
  }
  check("17C-15a-append-only-trigger-blocks-update", /append-only/.test(triggerErr), `rejected: ${triggerErr.slice(0, 90)}`);
  // A direct SQL INSERT into widget_placements bypasses every action
  // guard by construction — the action layer cannot guard the DB file.
  // This is the documented §15 T2 single-process boundary (FG-02/D-7),
  // not an action-layer bypass: it needs the same filesystem access
  // that could rewrite audit_events outright.
  await client.execute("INSERT INTO widget_placements (instance_id, added_as, server, size, created_at, last_seen_at) VALUES ('17c-direct-db', 'account', NULL, 'medium', 1, 1)");
  check("17C-15b-direct-db-insert-bypasses-actions", (await countRows("widget_placements")) >= 1, "direct SQL insert succeeds — documented boundary, not an action bypass (needs DB-file access)");
}

// ---- 17C-16: regression — legitimate flows still work; ticks unaffected by C-1 ----
{
  const dash = await call("getDashboard", PEER, {}) as { account: { balance: number } };
  check("17C-16a-peer-getDashboard-still-reads", typeof dash.account.balance === "number", "peer dashboard read unchanged");
  const mdash = await call("getMemeDashboard", PEER, {}) as { account: { balance: number } };
  check("17C-16b-peer-getMemeDashboard-still-reads", typeof mdash.account.balance === "number", "peer meme dashboard read unchanged");
  const chat = await call("getChat", PEER, {}) as { messages: unknown[] };
  check("17C-16c-peer-getChat-still-reads", Array.isArray(chat.messages), "peer chat read unchanged");
  const learn = await call("getLearning", PEER, {}) as { summary: { totalLessons: number } };
  check("17C-16d-peer-getLearning-still-reads", learn.summary.totalLessons >= 0, "peer learning read unchanged");
  // The schedule tick still records its own snapshot (C-1 gates only the
  // getPerformance call site, never the tick path).
  await refreshMarketCache();
  await client.execute("DELETE FROM equity_snapshots");
  const t = await call("tickEngine", SCHEDULE, {}) as { ok: boolean; opened: number; closed: number };
  check("17C-16e-schedule-tick-still-records-snapshot", t.ok === true && (await countRows("equity_snapshots")) === 1, `tick ok=${t.ok}, snapshots=1`);
  const tm = await call("tickMeme", SCHEDULE, {}) as { ok: boolean; opened: number; closed: number };
  check("17C-16f-schedule-tickMeme-ok", tm.ok === true, `tickMeme ok=${tm.ok}`);
  // Owner dashboard/perf/chat reads still work after the hardening.
  await call("getDashboard", OWNER_HUMAN, {});
  await call("getPerformance", OWNER_HUMAN, {});
  await call("getChat", OWNER_HUMAN, {});
  check("17C-16g-owner-reads-still-work", true, "owner getDashboard/getPerformance/getChat all returned");
}

// ---- 17C-17: peer reads across the whole read surface write no audit rows ----
{
  const audBefore = await auditCount();
  await call("getDashboard", PEER, {});
  await call("getMemeDashboard", PEER, {});
  await call("getPerformance", PEER, {});
  await call("getMemePerformance", PEER, {});
  await call("getChat", PEER, {});
  await call("getMemeChat", PEER, {});
  await call("getLearning", PEER, {});
  await call("getMemeLearning", PEER, {});
  await call("listWidgetPlacements", PEER, {});
  await call("listBacktests", PEER, {});
  await call("getTeam", PEER, {});
  check("17C-17a-peer-reads-write-no-audit", (await auditCount()) === audBefore, "11 peer reads, audit count unchanged (widget registration above is the only peer-audited write, and it is explicit)");
}

// ---- summary ----
(globalThis as Record<string, unknown>).fetch = realFetch;
const passed = results.filter((r) => r.pass).length;
console.log(`\nsection17-c: ${passed}/${results.length} PASS`);
if (passed !== results.length) {
  for (const r of results.filter((r) => !r.pass)) console.log(`FAILED: ${r.id} ${r.detail}`);
  process.exit(1);
}
