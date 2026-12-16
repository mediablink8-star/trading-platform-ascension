/**
 * Isolated verification for migration 0019 + T-10 learning hygiene
 * (C-8.5, AT-16 / AT-10 L1-L2 / AT-04 learning stage).
 * Runs ONLY against fresh temp databases built from migrations
 * 0001-0019 (plus a second DB built 0001-0018 to test the 0019
 * backfill/dedupe path). Never touches production.
 * Run with Bun 1.3.10 from the repo root:
 *   bun tests/remediation-0019.test.ts
 *
 * Coverage: exactly-once lessons via the settlement outbox consumer
 * (one lesson per voting agent per decision, UNIQUE(decision_id,
 * agent_id)); duplicate/redelivery writes nothing new (L1/L2);
 * manual positions mint zero lessons; decision-missing positions
 * are quarantined, never given fabricated lessons; solo trades
 * learn once from the executing agent's signal; backfill completes
 * missing lessons and never duplicates; historical restatement on a
 * unique-decision basis; migration 0019 dedupe (superseded marking
 * + partial unique index); learning influence frozen at weight 1.
 */
import { createClient } from "@libsql/client";
import { drizzle } from "drizzle-orm/libsql";
import { eq } from "drizzle-orm";
import { readFileSync, readdirSync, rmSync } from "node:fs";
import * as schema from "../server/src/schema";
import {
  writeForexLessons, writeMemeLessons, processSettlementOutbox,
  backfillLessons, restateLessons, LEARNING_INFLUENCE_FROZEN,
} from "../server/src/learning";

const DB_PATH = "/tmp/remediation-0019-test.db";
rmSync(DB_PATH, { force: true });
const client = createClient({ url: `file:${DB_PATH}` });
const db = drizzle(client, { schema });

function applyMigration(c: ReturnType<typeof createClient>, file: string) {
  const sql = readFileSync(file, "utf8");
  const stmts = sql
    .split("--> statement-breakpoint")
    .map((s) => s.split("\n").filter((line) => !line.trim().startsWith("--")).join("\n").trim())
    .filter(Boolean);
  return (async () => {
    for (const s of stmts) await c.execute(s);
  })();
}

const results: { id: string; pass: boolean; detail: string }[] = [];
function check(id: string, pass: boolean, detail = "") {
  results.push({ id, pass, detail });
  console.log(`${pass ? "PASS" : "FAIL"} ${id} ${detail}`);
}

const MIG_DIR = new URL("../drizzle/", import.meta.url).pathname;
const files = readdirSync(MIG_DIR).filter((f) => f.endsWith(".sql")).sort();
for (const f of files) await applyMigration(client, MIG_DIR + f);
console.log(`applied ${files.length} migrations`);

// ---------- Seed ----------
await db.insert(schema.agents).values([
  { id: 1, name: "Jarvis", strategy: "trend", pairs: "EUR/USD", status: "running" },
  { id: 2, name: "Analyst", strategy: "momentum", pairs: "EUR/USD", status: "running" },
]);
await db.insert(schema.memeAgents).values([
  { id: 1, name: "Moonshot", role: "Chief", strategy: "momentum_surge", coins: "DOGE", status: "running" },
  { id: 2, name: "Degen Scout", role: "Scout", strategy: "breakout_chase", coins: "DOGE", status: "running" },
]);
const votesJson = JSON.stringify([
  { agent: "Jarvis", role: "Chief Trader", vote: "buy", confidence: 80, reasoning: "Trend up", source: "nvidia" },
  { agent: "Analyst", role: "Analyst", vote: "buy", confidence: 70, reasoning: "Momentum up", source: "nvidia" },
  { agent: "Guardian", role: "Risk Guardian", vote: "hold", confidence: 60, reasoning: "Watching risk", source: "fallback" },
]);
// Council position P1 linked to decision D1.
const [pos1] = await db.insert(schema.positions).values({
  agentId: 1, agentName: "Jarvis", pair: "EUR/USD", direction: "buy", lotSize: 0.1,
  entryPrice: 1.08, closePrice: 1.086, stopLoss: 1.077, takeProfit: 1.086,
  pnl: 60, status: "closed", closeReason: "Take profit",
  decisionId: null, idempotencyKey: "t10-p1", origin: "council",
  openedAt: new Date("2026-12-09T10:00:00Z"), closedAt: new Date("2026-12-09T11:00:00Z"),
}).returning({ id: schema.positions.id });
const [dec1] = await db.insert(schema.teamDecisions).values({
  pair: "EUR/USD", direction: "buy", outcome: "executed", reason: "council", votesJson,
  positionId: pos1!.id,
}).returning({ id: schema.teamDecisions.id });
await db.update(schema.positions).set({ decisionId: dec1!.id }).where(eq(schema.positions.id, pos1!.id));
await db.insert(schema.settlementOutbox).values({
  settlementId: "settle-p1", server: "forex", positionId: pos1!.id, pnl: 60,
  closePrice: 1.086, closeReason: "Take profit", status: "pending",
});
// Solo position P2 (no decision) and manual position P3.
const [pos2] = await db.insert(schema.positions).values({
  agentId: 1, agentName: "Jarvis", pair: "EUR/USD", direction: "sell", lotSize: 0.1,
  entryPrice: 1.09, closePrice: 1.087, pnl: 30, status: "closed", closeReason: "Take profit",
  decisionId: null, idempotencyKey: "t10-p2", origin: "solo",
  openedAt: new Date("2026-12-09T12:00:00Z"), closedAt: new Date("2026-12-09T13:00:00Z"),
}).returning({ id: schema.positions.id });
await db.insert(schema.settlementOutbox).values({
  settlementId: "settle-p2", server: "forex", positionId: pos2!.id, pnl: 30,
  closePrice: 1.087, closeReason: "Take profit", status: "pending",
});
const [pos3] = await db.insert(schema.positions).values({
  agentId: null, agentName: "Manual", pair: "EUR/USD", direction: "buy", lotSize: 0.1,
  entryPrice: 1.08, closePrice: 1.079, pnl: -10, status: "closed", closeReason: "Manual close",
  decisionId: null, idempotencyKey: "t10-p3", origin: "manual",
  openedAt: new Date("2026-12-09T14:00:00Z"), closedAt: new Date("2026-12-09T15:00:00Z"),
}).returning({ id: schema.positions.id });
await db.insert(schema.settlementOutbox).values({
  settlementId: "settle-p3", server: "forex", positionId: pos3!.id, pnl: -10,
  closePrice: 1.079, closeReason: "Manual close", status: "pending",
});
// Quarantine case P4: decisionId points at a decision row that does not exist.
const [pos4] = await db.insert(schema.positions).values({
  agentId: 1, agentName: "Jarvis", pair: "EUR/USD", direction: "buy", lotSize: 0.1,
  entryPrice: 1.08, closePrice: 1.082, pnl: 20, status: "closed", closeReason: "Take profit",
  decisionId: 9999, idempotencyKey: "t10-p4", origin: "council",
  openedAt: new Date("2026-12-09T16:00:00Z"), closedAt: new Date("2026-12-09T17:00:00Z"),
}).returning({ id: schema.positions.id });
await db.insert(schema.settlementOutbox).values({
  settlementId: "settle-p4", server: "forex", positionId: pos4!.id, pnl: 20,
  closePrice: 1.082, closeReason: "Take profit", status: "pending",
});

// ---------- AT-10-L1: one lesson set per decision ----------
const summary1 = await processSettlementOutbox(db as never);
check("AT10-consumer processes 3 of 4 events (1 quarantined)", summary1.eventsProcessed === 3 && summary1.eventsSeen === 4, JSON.stringify(summary1));
check("AT10-consumer writes council + solo lessons", summary1.lessonsWritten === 4, `written=${summary1.lessonsWritten}`); // P1: Jarvis+Analyst+Guardian(hold) = 3, P2 solo = 1
check("AT10-manual position skipped, zero lessons", summary1.manualSkipped === 1);
check("AT10-decision-missing position quarantined", summary1.quarantined.length === 1 && summary1.quarantined[0]?.positionId === pos4!.id, JSON.stringify(summary1.quarantined));
const decLessons = await db.select().from(schema.agentLessons).where(eq(schema.agentLessons.decisionId, dec1!.id));
check("AT16-L1 exactly one lesson per voting agent for the decision", decLessons.length === 3 && new Set(decLessons.map((l) => l.agentId)).size === 3, `lessons=${decLessons.length}`);
const manualLessons = await db.select().from(schema.agentLessons).where(eq(schema.agentLessons.positionId, pos3!.id));
check("AT16-manual position minted no lessons", manualLessons.length === 0);
const p4Lessons = await db.select().from(schema.agentLessons).where(eq(schema.agentLessons.positionId, pos4!.id));
check("AT10-quarantined position got no fabricated lessons", p4Lessons.length === 0);
const p4Event = (await db.select().from(schema.settlementOutbox).where(eq(schema.settlementOutbox.settlementId, "settle-p4")))[0];
check("AT10-quarantined event stays pending", p4Event?.status === "pending");

// ---------- AT-10-L2: redelivery is a no-op ----------
// Simulate the crash window: lessons already written, event still
// pending (re-insert a pending event for P1), then re-run.
await db.insert(schema.settlementOutbox).values({
  settlementId: "settle-p1-redelivery", server: "forex", positionId: pos1!.id, pnl: 60,
  closePrice: 1.086, closeReason: "Take profit", status: "pending",
});
const beforeCount = (await db.select().from(schema.agentLessons)).length;
const summary2 = await processSettlementOutbox(db as never);
const afterCount = (await db.select().from(schema.agentLessons)).length;
check("AT10-L2 redelivery writes nothing new", afterCount === beforeCount && summary2.alreadyDone === 1, `before=${beforeCount} after=${afterCount} alreadyDone=${summary2.alreadyDone}`);
check("AT10-L2 redelivered event then marked processed", (await db.select().from(schema.settlementOutbox).where(eq(schema.settlementOutbox.settlementId, "settle-p1-redelivery")))[0]?.status === "processed");
// Direct duplicate writer invocation is also a no-op.
const dup = await writeForexLessons(db as never, pos1!.id);
check("AT10-writer re-invocation is already-done", dup.reason === "already-done" && dup.written === 0, JSON.stringify(dup));

// ---------- Backfill ----------
// A closed council position with NO outbox event at all.
const [pos5] = await db.insert(schema.positions).values({
  agentId: 2, agentName: "Analyst", pair: "EUR/USD", direction: "buy", lotSize: 0.1,
  entryPrice: 1.08, closePrice: 1.084, pnl: 40, status: "closed", closeReason: "Take profit",
  decisionId: null, idempotencyKey: "t10-p5", origin: "council",
  openedAt: new Date("2026-12-09T18:00:00Z"), closedAt: new Date("2026-12-09T19:00:00Z"),
}).returning({ id: schema.positions.id });
const [dec5] = await db.insert(schema.teamDecisions).values({
  pair: "EUR/USD", direction: "buy", outcome: "executed", reason: "council",
  votesJson: JSON.stringify([{ agent: "Analyst", role: "Analyst", vote: "buy", confidence: 75, reasoning: "Momentum", source: "nvidia" }]),
  positionId: pos5!.id,
}).returning({ id: schema.teamDecisions.id });
await db.update(schema.positions).set({ decisionId: dec5!.id }).where(eq(schema.positions.id, pos5!.id));
const bf1 = await backfillLessons(db as never, "forex");
const bf2 = await backfillLessons(db as never, "forex");
check("AT10-backfill completes the missing decision's lessons", bf1.lessonsWritten >= 1, JSON.stringify(bf1));
check("AT10-backfill second run writes nothing new", bf2.lessonsWritten === 0, JSON.stringify(bf2));

// ---------- Meme consumer ----------
const memeVotes = JSON.stringify([
  { agent: "Moonshot", role: "Chief", vote: "buy", confidence: 80, reasoning: "Surge", source: "nvidia" },
  { agent: "Degen Scout", role: "Scout", vote: "hold", confidence: 50, reasoning: "Waiting", source: "fallback" },
]);
const [mpos1] = await db.insert(schema.memePositions).values({
  agentId: 1, agentName: "Moonshot", coin: "DOGE", direction: "buy", quantity: 1000,
  entryPrice: 0.2, closePrice: 0.22, pnl: 20, status: "closed", closeReason: "Take profit",
  decisionId: null, idempotencyKey: "t10-m1", origin: "council",
  openedAt: new Date("2026-12-09T10:00:00Z"), closedAt: new Date("2026-12-09T11:00:00Z"),
}).returning({ id: schema.memePositions.id });
const [mdec1] = await db.insert(schema.memeDecisions).values({
  coin: "DOGE", direction: "buy", outcome: "executed", reason: "council", votesJson: memeVotes,
  positionId: mpos1!.id,
}).returning({ id: schema.memeDecisions.id });
await db.update(schema.memePositions).set({ decisionId: mdec1!.id }).where(eq(schema.memePositions.id, mpos1!.id));
await db.insert(schema.settlementOutbox).values({
  settlementId: "settle-m1", server: "meme", positionId: mpos1!.id, pnl: 20,
  closePrice: 0.22, closeReason: "Take profit", status: "pending",
});
const [mpos2] = await db.insert(schema.memePositions).values({
  agentId: null, agentName: "Manual", coin: "DOGE", direction: "buy", quantity: 500,
  entryPrice: 0.2, closePrice: 0.19, pnl: -5, status: "closed", closeReason: "Manual close",
  decisionId: null, idempotencyKey: "t10-m2", origin: "manual",
  openedAt: new Date("2026-12-09T12:00:00Z"), closedAt: new Date("2026-12-09T13:00:00Z"),
}).returning({ id: schema.memePositions.id });
await db.insert(schema.settlementOutbox).values({
  settlementId: "settle-m2", server: "meme", positionId: mpos2!.id, pnl: -5,
  closePrice: 0.19, closeReason: "Manual close", status: "pending",
});
const summaryM = await processSettlementOutbox(db as never);
check("AT10-meme consumer writes one lesson per voting agent", summaryM.lessonsWritten === 2 && summaryM.manualSkipped === 1, JSON.stringify(summaryM));
const memeDecLessons = await db.select().from(schema.memeAgentLessons).where(eq(schema.memeAgentLessons.decisionId, mdec1!.id));
check("AT10-meme decision lessons keyed by decision", memeDecLessons.length === 2, `lessons=${memeDecLessons.length}`);
const memeManual = await db.select().from(schema.memeAgentLessons).where(eq(schema.memeAgentLessons.positionId, mpos2!.id));
check("AT10-meme manual minted no lessons", memeManual.length === 0);
const memeDup = await writeMemeLessons(db as never, mpos1!.id);
check("AT10-meme writer re-invocation is already-done", memeDup.reason === "already-done" && memeDup.written === 0);

// ---------- Restatement (unique-decision basis) ----------
const rest = await restateLessons(db as never, "forex");
check("AT16-restatement: 2 unique decisions covered", rest.uniqueDecisions === 2, JSON.stringify(rest));
check("AT16-restatement: original rows preserved beside live rows", rest.originalRows === rest.liveRows && rest.supersededRows === 0, `orig=${rest.originalRows} live=${rest.liveRows} sup=${rest.supersededRows}`);
check("AT16-restatement: Jarvis trend-buy pattern = 1 decision endorsement", rest.patterns["trend|EUR/USD|buy"]?.trades === 1, JSON.stringify(rest.patterns));
check("AT16-restatement: Analyst momentum-buy pattern = 2 decisions", rest.patterns["momentum|EUR/USD|buy"]?.trades === 2, JSON.stringify(rest.patterns));
check("AT16-restatement: solo sell pattern counted once", rest.patterns["trend|EUR/USD|sell"]?.trades === 1, JSON.stringify(rest.patterns));

// ---------- Learning influence frozen ----------
check("T10-learning influence frozen at weight 1 (Gate A9)", LEARNING_INFLUENCE_FROZEN === true);

// ---------- Migration 0019 dedupe path (separate DB, 0001-0018 first) ----------
const DB2_PATH = "/tmp/remediation-0019-migration.db";
rmSync(DB2_PATH, { force: true });
const client2 = createClient({ url: `file:${DB2_PATH}` });
const files18 = files.filter((f) => f <= "0018_remediation_validation_manifests.sql");
for (const f of files18) await applyMigration(client2, MIG_DIR + f);
// Simulate a pre-index database state: drop the 0016 unique index so
// the historical duplicate rows (created before any unique index
// existed) can be inserted, exactly the state migration 0019's
// drop -> backfill -> mark -> recreate sequence is written for.
await client2.execute("DROP INDEX IF EXISTS agent_lessons_decision_agent_unique");
// Historical duplicate lessons: same (decision, agent) twice, plus a solo row.
await client2.execute("INSERT INTO team_decisions (id, pair, direction, outcome, reason, votes_json, position_id, created_at) VALUES (1, 'EUR/USD', 'buy', 'executed', '', '[]', 1, 1)");
await client2.execute("INSERT INTO positions (id, agent_id, agent_name, pair, direction, lot_size, entry_price, close_price, pnl, status, decision_id, idempotency_key, origin, opened_at, closed_at) VALUES (1, 1, 'Jarvis', 'EUR/USD', 'buy', 0.1, 1.08, 1.086, 60, 'closed', 1, 'k1', 'council', 1, 2)");
await client2.execute("INSERT INTO positions (id, agent_id, agent_name, pair, direction, lot_size, entry_price, close_price, pnl, status, decision_id, idempotency_key, origin, opened_at, closed_at) VALUES (2, 1, 'Jarvis', 'EUR/USD', 'sell', 0.1, 1.09, 1.087, 30, 'closed', NULL, 'k2', 'solo', 1, 2)");
await client2.execute("INSERT INTO agent_lessons (id, agent_id, agent_name, position_id, decision_id, pair, direction, agent_vote, pattern_key, pnl, outcome, lesson, created_at) VALUES (1, 1, 'Jarvis', 1, 1, 'EUR/USD', 'buy', 'buy', 'trend|EUR/USD|buy', 60, 'win', 'first', 1)");
await client2.execute("INSERT INTO agent_lessons (id, agent_id, agent_name, position_id, decision_id, pair, direction, agent_vote, pattern_key, pnl, outcome, lesson, created_at) VALUES (2, 1, 'Jarvis', 1, 1, 'EUR/USD', 'buy', 'buy', 'trend|EUR/USD|buy', 60, 'win', 'duplicate', 2)");
await client2.execute("INSERT INTO agent_lessons (id, agent_id, agent_name, position_id, decision_id, pair, direction, agent_vote, pattern_key, pnl, outcome, lesson, created_at) VALUES (3, 1, 'Jarvis', 2, NULL, 'EUR/USD', 'sell', 'sell', 'trend|EUR/USD|sell', 30, 'win', 'solo', 3)");
await applyMigration(client2, MIG_DIR + "0019_remediation_learning_outbox.sql");
const sup = await client2.execute("SELECT id, superseded FROM agent_lessons ORDER BY id");
const supRows = sup.rows as { id: number; superseded: number }[];
check("M19-migration marks the later duplicate superseded, keeps the first live", supRows.find((r) => r.id === 1)?.superseded === 0 && supRows.find((r) => r.id === 2)?.superseded === 1 && supRows.find((r) => r.id === 3)?.superseded === 0, JSON.stringify(supRows));
let dupInsertFailed = false;
try {
  await client2.execute("INSERT INTO agent_lessons (agent_id, agent_name, position_id, decision_id, pair, direction, agent_vote, pattern_key, pnl, outcome, lesson, created_at) VALUES (1, 'Jarvis', 1, 1, 'EUR/USD', 'buy', 'buy', 'trend|EUR/USD|buy', 60, 'win', 'third', 4)");
} catch { dupInsertFailed = true; }
check("M19-partial unique index still rejects a live duplicate", dupInsertFailed);

// ---------- Summary ----------
const failed = results.filter((r) => !r.pass);
console.log(`\n${results.length - failed.length}/${results.length} checks passed`);
if (failed.length) {
  console.log("FAILED:", failed.map((f) => f.id).join(", "));
  process.exit(1);
}
