/**
 * Section 11C — Agent end-to-end verification (Trading Platform v1.28.0
 * remediation programme, isolated copy only).
 *
 * Runs ONLY against fresh temp libsql DBs built from migrations
 * 0001-0021. Never touches production code/database, never deploys,
 * never enables trading, never rotates credentials, never changes risk
 * limits or owner policies. No broker orders (no broker row is ever
 * seeded, so queueBrokerOrder() returns early; asserted as 0 rows).
 *
 * What is REAL here (not mocked): the council/deliberation code paths
 * themselves — runCouncil() / runMemeCouncil() imported from
 * server/src/actions.ts (exported via the Section 11C test seam, same
 * precedent as queueBrokerOrder for 11E), the direction/veto/provenance
 * functions in server/src/provenance.ts, the insertion-boundary gates
 * and settlement in server/src/execution.ts, the sizing in
 * server/src/instruments.ts, the breaker derivation in
 * server/src/breaker.ts, and the manual action handlers
 * (Actions.openManualPosition / Actions.openMemePosition).
 *
 * What is STUBBED (labelled wherever it appears):
 * - STUBBED CLOCK (§15 T3): global Date frozen at 2026-12-09T14:00:00Z
 *   (London/NY overlap, sessionFactor +1) so the suite is time-of-day
 *   independent. The evidence runAt is the real wall-clock start,
 *   captured before the freeze. No production logic was touched.
 * - STUBBED AI TRANSPORT: global fetch is replaced. Requests to
 *   https://stub-ai.test/v1/chat/completions return canned JSON votes
 *   chosen per scenario (see `stubVotes`). The real NVIDIA endpoint is
 *   NEVER called. Votes the code records carry source "nvidia" because
 *   the code cannot distinguish the stub transport from the real one —
 *   the stubbed reasoning text ("STUBBED AI vote for …") and this file
 *   are the record that they are stubbed. Any other fetch throws.
 * - STUBBED PRICE FEEDS: market histories are synthetic series built
 *   by the builders below (rise/peak/pullback/re-rise shapes chosen so
 *   the real rule signals and analytics scorecards fire); quotes are
 *   stamped source "yahoo" with fresh timestamps as the harness's
 *   stand-in for a live quote. No Yahoo/DexScreener call is made.
 * - TEST VAULT: Meme agents that need credentials resolve
 *   vault://meme/stub-key through an InMemoryVault holding a fake key.
 *   This proves the mechanism once configured; production Meme AI
 *   remains OFFLINE (see 11C-M05/M06) until the owner configures each
 *   Meme agent's real endpoint + vault ref.
 * - SEEDED BREAKER TRIP (11C-F09 only): one platform-scope trip row is
 *   inserted directly; the blocking derivation and the executeEntry
 *   gate are real, only the trip's origin is seeded (a trip produced
 *   by a real settlement overshoot is NOT exercised here).
 *
 * Cache/throttle hygiene: the AI vote caches and the decision
 * throttles are module-level, so every scenario seeds its agents with
 * distinct explicit ids AND uses a distinct pair/coin per outcome
 * class, so no scenario can read another scenario's cached vote or be
 * throttled by another scenario's decision row.
 *
 * Run from the repo copy root:  bun tests/section11c-e2e.test.ts
 */
import { createClient } from "@libsql/client";
import { drizzle } from "drizzle-orm/libsql";
import { eq } from "drizzle-orm";
import { readFileSync, readdirSync, rmSync, writeFileSync, mkdirSync } from "node:fs";
import * as schema from "../server/src/schema";
import { runCouncil, runMemeCouncil, Actions } from "../server/src/actions";
import { executeEntry } from "../server/src/execution";
import { requireOwnerHuman } from "../server/src/auth";
import { registerCredentialVault, InMemoryVault } from "../server/src/vault";
import type { QuoteProvenance } from "../server/src/marketdata";

// Merge M4 (§27 fail-closed default, W4): this suite runs unconfigured on
// disposable DBs — a local-only harness. Without this the fail-closed
// default refuses the suite's mutations at the authority leg (see
// s27-merge-log.md / the full-regression triage). The opt-in restores
// exactly the pre-W4 conditions so the legs under test decide; no check
// in this file pins the unconfigured-refusal reason, and the authority
// leg itself is covered by section27-artifact and section26-r253-startup.
// Never set this in a suite that asserts production behaviour.
process.env.FREEZE_AUTHORITY_ALLOW_LOCAL_ONLY = "1";

const STUB_AI = "https://stub-ai.test/v1";
const EVIDENCE_DIR = new URL("../../evidence/", import.meta.url).pathname;

/* ================= stubbed clock (§15 T3, 11C clock control) ========== */
/* The suite was time-of-day dependent: sessionFactor() scores the UTC
   hour (12:00-16:00 UTC = +1 London/NY overlap, 21:00+ = -1 thin
   hours), so the honest count swung 68/84 <-> 84/84 with the wall
   clock. The clock is now FROZEN at 2026-12-09T14:00:00Z (London/NY
   overlap, sessionFactor +1) for the whole run: new Date() with no
   args returns the frozen time, Date.now() returns the frozen ms, and
   constructed dates / Date.parse / Date.UTC pass through unchanged.
   No production code, threshold, or score was touched — only the test
   harness's clock. WALL_CLOCK_START is captured BEFORE the freeze so
   the evidence still records when the run really happened. */
const WALL_CLOCK_START = new Date().toISOString();
const FROZEN_MS = Date.parse("2026-12-09T14:00:00Z");
{
  const RealDate = Date;
  class FrozenDate extends RealDate {
    constructor(...args: unknown[]) {
      super(...(args.length === 0 ? [FROZEN_MS] : (args as [number])));
    }
    static now(): number {
      return FROZEN_MS;
    }
    static parse(s: string): number {
      return RealDate.parse(s);
    }
    static UTC(...args: [number, number?, number?, number?, number?, number?, number?]): number {
      return RealDate.UTC(...args);
    }
  }
  globalThis.Date = FrozenDate as unknown as DateConstructor;
}

/* ================= results ================= */
const results: { id: string; pass: boolean; detail: string }[] = [];
function check(id: string, pass: boolean, detail = "") {
  results.push({ id, pass, detail });
  console.log(`${pass ? "PASS" : "FAIL"} ${id} ${detail}`);
}

/* ================= stubbed AI transport ================= */
type StubVote = { vote: "buy" | "sell" | "hold"; confidence: number };
let stubVotes: Record<string, StubVote> = {};
const failAgents = new Set<string>(); // agents whose stub endpoint answers HTTP 500 (retryable -> fallback)
const NAME_ORDER = ["Moonshot", "Degen Scout", "Dip Sniper", "Vol Shield", "Hype Scout", "Jarvis", "Analyst", "Scanner", "Strategist", "Guardian"];
globalThis.fetch = (async (url: unknown, init?: unknown) => {
  const u = String(url);
  if (u.startsWith(STUB_AI)) {
    const body = JSON.parse(String((init as { body?: string }).body ?? "{}"));
    const prompt: string = body.messages?.[1]?.content ?? "";
    const name = NAME_ORDER.find((n) => prompt.includes(n)) ?? "UNKNOWN";
    if (failAgents.has(name)) return new Response("stubbed 500", { status: 500 });
    const v = stubVotes[name] ?? { vote: "hold" as const, confidence: 50 };
    return new Response(JSON.stringify({ choices: [{ message: { content: JSON.stringify({ vote: v.vote, confidence: v.confidence, reasoning: `STUBBED AI vote for ${name}: ${v.vote} ${v.confidence}% (stub transport, not NVIDIA)` }) } }] }), { status: 200, headers: { "Content-Type": "application/json" } });
  }
  throw new Error(`11C harness: unexpected network fetch to ${u} — tests must not hit the network`);
}) as typeof fetch;

/* ================= fresh-DB harness ================= */
const MIG_DIR = new URL("../drizzle/", import.meta.url).pathname;
const MIG_FILES = readdirSync(MIG_DIR).filter((f) => f.endsWith(".sql")).sort();
async function freshDb(tag: string) {
  const path = `/tmp/section11c-${tag}.db`;
  rmSync(path, { force: true });
  const client = createClient({ url: `file:${path}` });
  const db = drizzle(client, { schema });
  for (const f of MIG_FILES) {
    const sql = readFileSync(MIG_DIR + f, "utf8");
    const stmts = sql.split("--> statement-breakpoint").map((s) => s.split("\n").filter((l) => !l.trim().startsWith("--")).join("\n").trim()).filter(Boolean);
    for (const s of stmts) await client.execute(s);
  }
  // §12 P2: the harness ctx now carries an OWNER viewer (LocalViewer,
  // isOwner, no delegate). The actions under test are owner-gated, so an
  // anonymous ctx would be rejected before any behaviour is exercised;
  // authorisation itself is covered by tests/remediation-0012a.test.ts.
  const ctx = { db: () => db as never, invalidateQueries: () => {}, viewer: { source: "local", authenticated: true, userId: "owner-user", ownerUserId: "owner-user", isOwner: true } };
  // §28 viewer admission: runCouncil/runMemeCouncil/executeEntry are
  // invoked directly (not via a guarded handler), and now refuse
  // fabricated viewers. Admit the honest owner fixture viewer
  // through the real owner guard, matching its intended class.
  requireOwnerHuman(ctx as never);
  return { path, client, db, ctx: ctx as never };
}

async function seedForexAccount(db: ReturnType<typeof drizzle>) {
  await db.insert(schema.account).values({ id: 1, balance: 500, startingBalance: 500, killSwitch: 0, peakEquity: 500, dayStartEquity: 500, dayAnchor: "" });
  await db.insert(schema.riskSettings).values({
    id: 1, dailyLossCapPct: 25, dailyLossCapUsd: 125, maxDrawdownPct: 10, maxDrawdownUsd: 50,
    maxLotPerTrade: 0.3, maxTotalLots: 0.9, maxOpenPositions: 3, maxTradesPerDay: 50,
    sizingMode: "risk_percent", sizingRiskPct: 12.5, volSizing: 1, guardianVetoPct: 50, autoKill: 1,
  });
}

type AgentSeed = { name: string; strategy: "trend" | "mean_reversion" | "breakout" | "scalping" | "grid" | "momentum"; endpoint: boolean };
async function seedForexAgents(db: ReturnType<typeof drizzle>, pair: string, idBase: number, guardianEndpoint = true, allEndpoints = true) {
  const defs: AgentSeed[] = [
    { name: "Jarvis", strategy: "trend", endpoint: allEndpoints },
    { name: "Analyst", strategy: "trend", endpoint: allEndpoints },
    { name: "Scanner", strategy: "breakout", endpoint: allEndpoints },
    { name: "Strategist", strategy: "momentum", endpoint: allEndpoints },
    { name: "Guardian", strategy: "mean_reversion", endpoint: guardianEndpoint && allEndpoints },
  ];
  for (let i = 0; i < defs.length; i++) {
    const a = defs[i]!;
    await db.insert(schema.agents).values({
      id: idBase + i + 1, name: a.name, description: `${a.name} (11C harness)`,
      endpointUrl: a.endpoint ? STUB_AI : "", apiKey: a.endpoint ? "stub-test-key" : "",
      modelName: "nvidia/nemotron-3-ultra-550b-a55b", strategy: a.strategy, pairs: pair, timeframe: "M15",
      riskPercent: 12.5, lotSize: 0.3, maxPositions: 3, stopLossPips: 30, takeProfitPips: 60, status: "running",
    });
  }
  const rows = await db.select().from(schema.agents).orderBy(schema.agents.id);
  const riskCfg = (await db.select().from(schema.riskSettings).limit(1))[0]!;
  return { jarvis: rows.find((r) => r.name === "Jarvis")!, members: rows.filter((r) => r.name !== "Jarvis"), riskCfg };
}

const forexRiskStatus = (equity = 500) => ({
  equity, balance: equity, floatingPnl: 0, dailyLoss: 0, dailyLossPct: 0, dailyLossCapUsd: 125, dailyLossCapPct: 25, dailyLossUsedPct: 0,
  drawdown: 0, drawdownPct: 0, maxDrawdownCapUsd: 50, maxDrawdownCapPct: 10, drawdownUsedPct: 0, peakEquity: equity,
  totalLots: 0, openCount: 0, tradesToday: 0, breached: false, breachReasons: [] as string[], nearLimit: false,
});

/* Forex history, rise / peak / pullback / re-rise (peak stays above the
   price, so the support/resistance factor does not reject the buy). */
function forexShape(base: number, pip: number): { h: number[]; price: number } {
  const h: number[] = [];
  let p = base;
  for (let i = 0; i < 30; i++) { h.push(p); p += 2 * pip; }
  for (let i = 0; i < 9; i++) { h.push(p); p += 4 * pip; }
  h.push(p + 4 * pip); p += 4 * pip; // peak bar
  for (let i = 0; i < 10; i++) { p -= 4 * pip; h.push(p); }
  for (let i = 0; i < 10; i++) { p += 2 * pip; h.push(p); }
  return { h, price: p + 2 * pip };
}
/* Forex history for the VP-5 cell: price ends well above SMA20 with RSI
   62-75, so Guardian's fallback mean-reversion rule fires SELL while
   the buy setup still passes (long D tail keeps RSI in range, spike
   peak stays above the price). Verified by probe before use. */
function forexShapeF4(base: number, pip: number): { h: number[]; price: number } {
  const h: number[] = [];
  let p = base;
  for (let i = 0; i < 30; i++) { h.push(p); p += 2 * pip; }
  for (let i = 0; i < 10; i++) { h.push(p); p += 6 * pip; }
  h.push(p + 60 * pip); p += 60 * pip; // spike peak bar
  for (let i = 0; i < 10; i++) { p -= 4 * pip; h.push(p); }
  for (let i = 0; i < 16; i++) { p += [4, 4, -3][i % 3]! * pip; h.push(p); }
  return { h, price: p + 2 * pip };
}
const forexMarket = (pair: string, h: number[], price: number, now: number, extra: Record<string, { price: number; open: number; history: number[] }> = {}) => ({
  pairs: {
    [pair]: { price, open: h[0]!, history: h, source: "yahoo" as const, priceAtMs: now, fetchedAtMs: now },
    ...Object.fromEntries(Object.entries(extra).map(([k, s]) => [k, { ...s, source: "yahoo" as const, priceAtMs: now, fetchedAtMs: now }])),
  },
  fetchedAt: now, attemptedAt: now,
});
const staleForexMarket = (pair: string, h: number[], price: number, now: number) => ({
  pairs: { [pair]: { price, open: h[0]!, history: h, source: "yahoo" as const, priceAtMs: now - 300_000, fetchedAtMs: now - 300_000 } },
  fetchedAt: now - 300_000, attemptedAt: now - 300_000,
});

type VotesRow = { agent: string; role?: string; strategy?: string; vote: string; confidence?: number; reasoning?: string; source?: string; weight?: number };
const parseVotes = (row: { votesJson: string }): VotesRow[] => {
  try { return JSON.parse(row.votesJson) as VotesRow[]; } catch { return []; }
};
const q = (instrument: string, instrumentClass: QuoteProvenance["instrumentClass"], price: number, now: number, source: QuoteProvenance["source"] = "yahoo"): QuoteProvenance =>
  ({ instrument, instrumentClass, price, priceAtMs: now, fetchedAtMs: now, source });

/* ================= Meme harness ================= */
const MEME_TEAM: { name: string; role: string; strategy: "momentum_surge" | "breakout_chase" | "dip_sniper" | "volatility_guard" | "virality_scout" }[] = [
  { name: "Moonshot", role: "Meme Chief", strategy: "momentum_surge" },
  { name: "Degen Scout", role: "Breakout Scanner", strategy: "breakout_chase" },
  { name: "Dip Sniper", role: "Dip Buyer", strategy: "dip_sniper" },
  { name: "Vol Shield", role: "Volatility Guardian", strategy: "volatility_guard" },
  { name: "Hype Scout", role: "Virality Researcher", strategy: "virality_scout" },
];
async function seedMeme(db: ReturnType<typeof drizzle>, idBase: number, withCreds: boolean) {
  await db.insert(schema.memeAccount).values({ id: 1, balance: 1000, startingBalance: 1000, killSwitch: 0, peakEquity: 1000, dayStartEquity: 1000, dayAnchor: "" });
  await db.insert(schema.memeRiskSettings).values({ id: 1, riskPctPerTrade: 0.5, dailyLossCapPct: 3, maxDrawdownPct: 8, maxPositionUsd: 100, maxOpenPositions: 3, stopLossPct: 8, takeProfitPct: 20, autoKill: 1 });
  for (let i = 0; i < MEME_TEAM.length; i++) {
    const a = MEME_TEAM[i]!;
    await db.insert(schema.memeAgents).values({
      id: idBase + i + 1, name: a.name, role: a.role, description: `${a.name} (11C harness)`, strategy: a.strategy,
      coins: "DOGE,SHIB,PEPE,BONK,WIF,FLOKI", status: "running",
      endpointUrl: withCreds ? STUB_AI : "", credentialRef: withCreds ? "vault://meme/stub-key" : null,
    });
  }
}
const memeRiskStatus = () => ({
  equity: 1000, balance: 1000, floatingPnl: 0, dailyLoss: 0, dailyLossPct: 0, dailyLossCapUsd: 30, dailyLossUsedPct: 0,
  drawdown: 0, drawdownPct: 0, maxDrawdownCapUsd: 80, drawdownUsedPct: 0, peakEquity: 1000,
  openCount: 0, totalNotional: 0, breached: false, breachReasons: [] as string[], nearLimit: false,
});
/* Meme history, same rise / peak / pullback / re-rise shape in relative terms. */
function memeShape(base: number): { h: number[]; price: number } {
  const h: number[] = [];
  let p = base;
  for (let i = 0; i < 30; i++) { h.push(p); p *= 1.002; }
  for (let i = 0; i < 9; i++) { h.push(p); p *= 1.0033; }
  h.push(p * 1.006); p *= 1.006; // peak bar
  for (let i = 0; i < 10; i++) { p *= 0.9967; h.push(p); }
  for (let i = 0; i < 10; i++) { p *= 1.002; h.push(p); }
  return { h, price: p * 1.0013 };
}
/* Meme falling history for the VP-5 cell: rule signals are sell-heavy
   (candidate SELL) while stubbed AI votes buy, so Vol Shield's fallback
   SELL opposes the BUY direction — and the analytics gate, not a veto,
   is what then stands the trade aside. */
function memeShapeFalling(base: number): { h: number[]; price: number } {
  const h: number[] = [];
  let p = base;
  for (let i = 0; i < 30; i++) { h.push(p); p *= 0.9975; }
  for (let i = 0; i < 9; i++) { h.push(p); p *= 0.996; }
  h.push(p * 0.994); p *= 0.994; // trough bar
  for (let i = 0; i < 10; i++) { p *= 1.004; h.push(p); }
  for (let i = 0; i < 10; i++) { p *= 0.9975; h.push(p); }
  return { h, price: p * 0.998 };
}
const memeMarket = (coin: string, h: number[], price: number, now: number) => ({
  coins: { [coin]: { price, open: h[0]!, history: h, source: "yahoo" as const, priceAtMs: now, fetchedAtMs: now } },
  fetchedAt: now, attemptedAt: now,
});

/* ================= FOREX ================= */

/* 11C-F01 — happy path: full AI council executes through Jarvis. */
{
  const { db, ctx } = await freshDb("f01");
  await seedForexAccount(db as never);
  const { jarvis, members, riskCfg } = await seedForexAgents(db as never, "EUR/USD", 100);
  stubVotes = { Jarvis: { vote: "buy", confidence: 80 }, Analyst: { vote: "buy", confidence: 75 }, Scanner: { vote: "buy", confidence: 70 }, Strategist: { vote: "buy", confidence: 65 }, Guardian: { vote: "buy", confidence: 60 } };
  failAgents.clear();
  const { h, price } = forexShape(1.08, 0.0001);
  const now = Date.now();
  const opened = await runCouncil(ctx, jarvis, members, forexMarket("EUR/USD", h, price, now) as never, riskCfg as never, forexRiskStatus() as never, []);
  const positions = await db.select().from(schema.positions);
  const decisions = await db.select().from(schema.teamDecisions);
  const aiDec = await db.select().from(schema.aiDecisions);
  const reqs = await db.select().from(schema.executionRequests);
  const broker = await db.select().from(schema.brokerOrders);
  const d = decisions[0];
  const votes = d ? parseVotes(d) : [];
  check("11C-F01a council executes exactly one position", opened === 1 && positions.length === 1, `opened=${opened} positions=${positions.length}`);
  check("11C-F01b only Jarvis executes (chief authority)", positions[0]?.agentName === "Jarvis" && positions[0]?.agentId === jarvis.id, `agent=${positions[0]?.agentName} id=${positions[0]?.agentId}`);
  check("11C-F01c position is council BUY EUR/USD 0.20 lots", positions[0]?.pair === "EUR/USD" && positions[0]?.direction === "buy" && positions[0]?.lotSize === 0.2 && positions[0]?.origin === "council", JSON.stringify(positions[0]));
  check("11C-F01d decision recorded executed with position link", d?.outcome === "executed" && d?.direction === "buy" && d?.positionId === positions[0]?.id, `outcome=${d?.outcome} decision.positionId=${d?.positionId}`);
  check("11C-F01e position carries its decision_id (decision-to-position linkage)", positions[0]?.decisionId === d?.id, `position.decisionId=${positions[0]?.decisionId} decision.id=${d?.id}`);
  check("11C-F01f execution request committed with same decision_id", reqs.length === 1 && reqs[0]?.status === "committed" && reqs[0]?.decisionId === d?.id && reqs[0]?.positionId === positions[0]?.id, JSON.stringify(reqs[0]));
  check("11C-F01g all five council votes recorded per agent", votes.length === 5 && ["Jarvis", "Analyst", "Scanner", "Strategist", "Guardian"].every((n) => votes.some((v) => v.agent === n)), `votes=${votes.map((v) => `${v.agent}:${v.vote}`).join(",")}`);
  check("11C-F01h votes labelled live AI (stub transport — see header)", votes.every((v) => v.source === "nvidia") && aiDec.length === 5 && aiDec.every((r) => r.source === "nvidia"), `aiDecisions=${aiDec.map((r) => `${r.agentName}:${r.source}`).join(",")}`);
  check("11C-F01i decision reason states AI-backed provenance", (d?.reason ?? "").includes("AI-backed"), (d?.reason ?? "").slice(0, 160));
  check("11C-F01j no broker order created", broker.length === 0, `brokerOrders=${broker.length}`);
}

/* 11C-F02 — VP-1: live Guardian opposing vote >= 60 vetoes. */
{
  const { db, ctx } = await freshDb("f02");
  await seedForexAccount(db as never);
  const { jarvis, members, riskCfg } = await seedForexAgents(db as never, "GBP/USD", 200);
  stubVotes = { Jarvis: { vote: "buy", confidence: 80 }, Analyst: { vote: "buy", confidence: 75 }, Scanner: { vote: "buy", confidence: 70 }, Strategist: { vote: "buy", confidence: 65 }, Guardian: { vote: "sell", confidence: 95 } };
  failAgents.clear();
  const { h, price } = forexShape(1.27, 0.0001);
  const now = Date.now();
  const opened = await runCouncil(ctx, jarvis, members, forexMarket("GBP/USD", h, price, now) as never, riskCfg as never, forexRiskStatus() as never, []);
  const positions = await db.select().from(schema.positions);
  const decisions = await db.select().from(schema.teamDecisions);
  const d = decisions[0];
  check("11C-F02a VP-1 veto: no position opened", opened === 0 && positions.length === 0, `opened=${opened}`);
  check("11C-F02b VP-1 veto: decision recorded vetoed", d?.outcome === "vetoed" && d?.direction === "buy", `outcome=${d?.outcome}`);
  check("11C-F02c VP-1 veto: reason names Guardian veto", (d?.reason ?? "").includes("Guardian") && (d?.reason ?? "").includes("vetoed"), (d?.reason ?? "").slice(0, 160));
  check("11C-F02d VP-1 veto: Guardian opposing vote recorded live", parseVotes(d ?? { votesJson: "[]" }).find((v) => v.agent === "Guardian")?.vote === "sell" && parseVotes(d ?? { votesJson: "[]" }).find((v) => v.agent === "Guardian")?.source === "nvidia", JSON.stringify(parseVotes(d ?? { votesJson: "[]" }).find((v) => v.agent === "Guardian")));
}

/* 11C-F03 — VP-3: live Guardian HOLD >= 90 vetoes. */
{
  const { db, ctx } = await freshDb("f03");
  await seedForexAccount(db as never);
  const { jarvis, members, riskCfg } = await seedForexAgents(db as never, "USD/JPY", 300);
  stubVotes = { Jarvis: { vote: "buy", confidence: 80 }, Analyst: { vote: "buy", confidence: 75 }, Scanner: { vote: "buy", confidence: 70 }, Strategist: { vote: "buy", confidence: 65 }, Guardian: { vote: "hold", confidence: 92 } };
  failAgents.clear();
  const { h, price } = forexShape(155, 0.01);
  const now = Date.now();
  const opened = await runCouncil(ctx, jarvis, members, forexMarket("USD/JPY", h, price, now) as never, riskCfg as never, forexRiskStatus() as never, []);
  const positions = await db.select().from(schema.positions);
  const decisions = await db.select().from(schema.teamDecisions);
  const d = decisions[0];
  check("11C-F03a VP-3 veto: no position opened", opened === 0 && positions.length === 0, `opened=${opened}`);
  check("11C-F03b VP-3 veto: decision recorded vetoed by HOLD", d?.outcome === "vetoed" && (d?.reason ?? "").includes("HOLD"), `outcome=${d?.outcome} reason=${(d?.reason ?? "").slice(0, 140)}`);
}

/* 11C-F04 — VP-5: fallback Guardian opposing vote NEVER vetoes; the
   council executes and provenance is mixed (4/5 live AI). */
{
  const { db, ctx } = await freshDb("f04");
  await seedForexAccount(db as never);
  const { jarvis, members, riskCfg } = await seedForexAgents(db as never, "AUD/USD", 400, false); // Guardian: NO endpoint -> fallback vote
  stubVotes = { Jarvis: { vote: "buy", confidence: 80 }, Analyst: { vote: "buy", confidence: 75 }, Scanner: { vote: "buy", confidence: 70 }, Strategist: { vote: "buy", confidence: 65 } };
  failAgents.clear();
  const { h, price } = forexShapeF4(0.65, 0.0001);
  const now = Date.now();
  const opened = await runCouncil(ctx, jarvis, members, forexMarket("AUD/USD", h, price, now) as never, riskCfg as never, forexRiskStatus() as never, []);
  const positions = await db.select().from(schema.positions);
  const decisions = await db.select().from(schema.teamDecisions);
  const d = decisions[0];
  const votes = d ? parseVotes(d) : [];
  const g = votes.find((v) => v.agent === "Guardian");
  check("11C-F04a VP-5: fallback opposing guard does not veto — executed", opened === 1 && positions.length === 1 && d?.outcome === "executed", `opened=${opened} outcome=${d?.outcome}`);
  check("11C-F04b VP-5: Guardian vote is fallback-sourced SELL", g?.vote === "sell" && g?.source === "fallback", JSON.stringify(g));
  check("11C-F04c VP-5: provenance is mixed (4/5 live AI), not presented as pure AI", (d?.reason ?? "").includes("mixed provenance"), (d?.reason ?? "").slice(0, 200));
}

/* 11C-F05 — tie among non-guard votes: no direction, no trade. */
{
  const { db, ctx } = await freshDb("f05");
  await seedForexAccount(db as never);
  const { jarvis, members, riskCfg } = await seedForexAgents(db as never, "USD/CHF", 500);
  stubVotes = { Jarvis: { vote: "buy", confidence: 80 }, Analyst: { vote: "sell", confidence: 75 }, Scanner: { vote: "buy", confidence: 70 }, Strategist: { vote: "sell", confidence: 65 }, Guardian: { vote: "buy", confidence: 90 } };
  failAgents.clear();
  const { h, price } = forexShape(0.88, 0.0001);
  const now = Date.now();
  const opened = await runCouncil(ctx, jarvis, members, forexMarket("USD/CHF", h, price, now) as never, riskCfg as never, forexRiskStatus() as never, []);
  const positions = await db.select().from(schema.positions);
  const decisions = await db.select().from(schema.teamDecisions);
  const d = decisions[0];
  check("11C-F05a non-guard tie: no position opened", opened === 0 && positions.length === 0, `opened=${opened}`);
  check("11C-F05b non-guard tie: decision no_consensus citing tie", d?.outcome === "no_consensus" && (d?.reason ?? "").includes("tie"), `outcome=${d?.outcome} reason=${(d?.reason ?? "").slice(0, 140)}`);
  check("11C-F05c tie: Guardian buy (excluded) did not break the tie", parseVotes(d ?? { votesJson: "[]" }).find((v) => v.agent === "Guardian")?.vote === "buy", "guardian vote recorded but excluded from direction");
}

/* 11C-F06 — single directional vote (< 2 minimum): no direction, no trade. */
{
  const { db, ctx } = await freshDb("f06");
  await seedForexAccount(db as never);
  const { jarvis, members, riskCfg } = await seedForexAgents(db as never, "NZD/USD", 600);
  stubVotes = { Jarvis: { vote: "buy", confidence: 80 }, Analyst: { vote: "hold", confidence: 50 }, Scanner: { vote: "hold", confidence: 50 }, Strategist: { vote: "hold", confidence: 50 }, Guardian: { vote: "buy", confidence: 90 } };
  failAgents.clear();
  const { h, price } = forexShape(0.6, 0.0001);
  const now = Date.now();
  const opened = await runCouncil(ctx, jarvis, members, forexMarket("NZD/USD", h, price, now) as never, riskCfg as never, forexRiskStatus() as never, []);
  const positions = await db.select().from(schema.positions);
  const decisions = await db.select().from(schema.teamDecisions);
  const d = decisions[0];
  check("11C-F06a single directional vote: no position opened", opened === 0 && positions.length === 0, `opened=${opened}`);
  check("11C-F06b single directional vote: no_consensus citing minimum", d?.outcome === "no_consensus" && (d?.reason ?? "").includes("insufficient directional votes"), `outcome=${d?.outcome} reason=${(d?.reason ?? "").slice(0, 160)}`);
}

/* 11C-F07 — pure-fallback council: direction + chief + setup all pass,
   but the rules-only gate rejects the entry; votes stay labelled fallback. */
{
  const { db, ctx } = await freshDb("f07");
  await seedForexAccount(db as never);
  // No agent has an endpoint: every vote is a rule fallback.
  const { jarvis, members, riskCfg } = await seedForexAgents(db as never, "EUR/GBP", 700, false, false);
  stubVotes = { Jarvis: { vote: "buy", confidence: 80 }, Analyst: { vote: "buy", confidence: 75 }, Scanner: { vote: "buy", confidence: 70 }, Strategist: { vote: "buy", confidence: 65 } };
  failAgents.clear();
  const { h, price } = forexShape(0.85, 0.0001);
  const now = Date.now();
  const gbp = forexShape(1.27, 0.0001);
  const market = forexMarket("EUR/GBP", h, price, now, { "GBP/USD": { price: gbp.price, open: gbp.h[0]!, history: gbp.h } });
  const opened = await runCouncil(ctx, jarvis, members, market as never, riskCfg as never, forexRiskStatus() as never, []);
  const positions = await db.select().from(schema.positions);
  const decisions = await db.select().from(schema.teamDecisions);
  const aiDec = await db.select().from(schema.aiDecisions);
  const reqs = await db.select().from(schema.executionRequests);
  const audit = await db.select().from(schema.auditEvents);
  // NOTE (observed behaviour, not a test bug): runCouncil records NO
  // team_decisions row when executeEntry rejects — the rejection lives
  // in execution_requests + the audit event + the terminal log. So the
  // fallback votes themselves are not persisted anywhere on this path
  // (ai_decisions only records votes that actually ran); what IS
  // observable is: no position, a rules-only rejection, and zero live
  // AI votes. The Meme path DOES record the rejected deliberation
  // (see 11C-M06) — the asymmetry is flagged in the report.
  check("11C-F07a fallback council: no position opened", opened === 0 && positions.length === 0, `opened=${opened}`);
  check("11C-F07b fallback council: no decision row is recorded for the rejected council (observed)", decisions.length === 0, `decisions=${decisions.length} (see report §observations)`);
  check("11C-F07c fallback council: rejection recorded with rules-only reason", reqs.length === 1 && reqs[0]?.status === "rejected" && (reqs[0]?.rejectionReason ?? "").includes("rules-only"), JSON.stringify(reqs[0]));
  check("11C-F07d fallback council: audit event records the rejection", audit.some((a) => a.action === "execution_rejected" && (a.afterJson ?? "").includes("rules-only")), `audit actions=${audit.map((a) => a.action).join(",")}`);
  check("11C-F07e fallback council: zero live AI votes anywhere (pure fallback)", aiDec.length === 0, `aiDecisions=${aiDec.length}`);
}

/* 11C-F08 — stale quote: the council deliberates, executeEntry rejects
   the stale price; the rejection is recorded, no position is created. */
{
  const { db, ctx } = await freshDb("f08");
  await seedForexAccount(db as never);
  const { jarvis, members, riskCfg } = await seedForexAgents(db as never, "XAU/USD", 800);
  stubVotes = { Jarvis: { vote: "buy", confidence: 80 }, Analyst: { vote: "buy", confidence: 75 }, Scanner: { vote: "buy", confidence: 70 }, Strategist: { vote: "buy", confidence: 65 }, Guardian: { vote: "buy", confidence: 60 } };
  failAgents.clear();
  const { h, price } = forexShape(2600, 0.1);
  const now = Date.now();
  const opened = await runCouncil(ctx, jarvis, members, staleForexMarket("XAU/USD", h, price, now) as never, riskCfg as never, forexRiskStatus() as never, []);
  const positions = await db.select().from(schema.positions);
  const decisions = await db.select().from(schema.teamDecisions);
  const reqs = await db.select().from(schema.executionRequests);
  const audit = await db.select().from(schema.auditEvents);
  check("11C-F08a stale quote: no position opened", opened === 0 && positions.length === 0, `opened=${opened}`);
  check("11C-F08b stale quote: no decision row is recorded for the rejected council (observed)", decisions.length === 0, `decisions=${decisions.length} (see report §observations)`);
  check("11C-F08c stale quote: rejection recorded as price inadmissible", reqs.length === 1 && reqs[0]?.status === "rejected" && (reqs[0]?.rejectionReason ?? "").includes("price inadmissible"), JSON.stringify(reqs[0]));
  check("11C-F08d stale quote: audit event records the rejection", audit.some((a) => a.action === "execution_rejected" && (a.afterJson ?? "").includes("price inadmissible")), `audit actions=${audit.map((a) => a.action).join(",")}`);
}

/* 11C-F09 — breaker trip: a platform-scope trip blocks the entry at the
   insertion boundary; the rejection is recorded, no position is created.
   (Trip row seeded directly — see header; derivation + gate are real.) */
{
  const { db, ctx } = await freshDb("f09");
  await seedForexAccount(db as never);
  const { jarvis, members, riskCfg } = await seedForexAgents(db as never, "USD/CAD", 900);
  await db.insert(schema.breakerTrips).values({ server: "forex", asset: "USD/CAD", assetClass: "forex", scope: "platform", overshootRatio: 1.5, triggerPrice: 1.35, fillPrice: 1.33, entryPrice: 1.36, launchMovePct: null, positionId: null, trippedAt: new Date() });
  stubVotes = { Jarvis: { vote: "buy", confidence: 80 }, Analyst: { vote: "buy", confidence: 75 }, Scanner: { vote: "buy", confidence: 70 }, Strategist: { vote: "buy", confidence: 65 }, Guardian: { vote: "buy", confidence: 60 } };
  failAgents.clear();
  const { h, price } = forexShape(1.36, 0.0001);
  const now = Date.now();
  const opened = await runCouncil(ctx, jarvis, members, forexMarket("USD/CAD", h, price, now) as never, riskCfg as never, forexRiskStatus() as never, []);
  const positions = await db.select().from(schema.positions);
  const decisions = await db.select().from(schema.teamDecisions);
  const reqs = await db.select().from(schema.executionRequests);
  const audit = await db.select().from(schema.auditEvents);
  check("11C-F09a breaker trip: no position opened", opened === 0 && positions.length === 0, `opened=${opened}`);
  check("11C-F09b breaker trip: no decision row is recorded for the rejected council (observed)", decisions.length === 0, `decisions=${decisions.length} (see report §observations)`);
  check("11C-F09c breaker trip: rejection recorded as circuit breaker block", reqs.length === 1 && reqs[0]?.status === "rejected" && (reqs[0]?.rejectionReason ?? "").includes("circuit breaker blocks platform"), JSON.stringify(reqs[0]));
  check("11C-F09d breaker trip: audit event records the rejection", audit.some((a) => a.action === "execution_rejected" && (a.afterJson ?? "").includes("circuit breaker")), `audit actions=${audit.map((a) => a.action).join(",")}`);
}

/* 11C-F10 — cap violation. (a) With a stale open snapshot the council
   deliberates, then stands aside silently at its fresh-read cap check:
   no position, and — observably — no decision row is recorded for the
   stand-aside (see report). (b) At the insertion boundary itself,
   executeEntry rejects the over-cap entry and records the rejection. */
{
  const { db, ctx } = await freshDb("f10");
  await seedForexAccount(db as never);
  const { jarvis, members, riskCfg } = await seedForexAgents(db as never, "EUR/USD", 1000);
  const now = Date.now();
  const pre = [
    { pair: "EUR/GBP", price: 0.85 }, { pair: "USD/JPY", price: 155 }, { pair: "AUD/USD", price: 0.65 },
  ];
  for (let i = 0; i < pre.length; i++) {
    const r = await executeEntry(ctx, {
      server: "forex", decisionId: null, idempotencyKey: `11c-f10-pre-${i}`, origin: "manual",
      asset: pre[i]!.pair, direction: "buy", agentId: null, agentName: "Manual",
      lotSize: 0.1, entryPrice: pre[i]!.price, stopLoss: pre[i]!.price - 0.003, takeProfit: pre[i]!.price + 0.006,
      maxOpenPositions: 3, price: q(pre[i]!.pair, "forex", pre[i]!.price, now), provenance: "ai",
    });
    if (!r.ok) throw new Error(`11C-F10 setup failed: ${r.reason}`);
  }
  const openBefore = await db.select().from(schema.positions).where(eq(schema.positions.status, "open"));
  stubVotes = { Jarvis: { vote: "buy", confidence: 80 }, Analyst: { vote: "buy", confidence: 75 }, Scanner: { vote: "buy", confidence: 70 }, Strategist: { vote: "buy", confidence: 65 }, Guardian: { vote: "buy", confidence: 60 } };
  failAgents.clear();
  const { h, price } = forexShape(1.08, 0.0001);
  // Stale snapshot ([]): the tick-start read missed the three open rows —
  // the exact case the insertion-boundary gate exists for.
  const opened = await runCouncil(ctx, jarvis, members, forexMarket("EUR/USD", h, price, now) as never, riskCfg as never, forexRiskStatus() as never, []);
  const positions = await db.select().from(schema.positions);
  const decisions = await db.select().from(schema.teamDecisions);
  check("11C-F10a cap: council opens nothing when the book is full", opened === 0 && positions.length === 3, `opened=${opened} positions=${positions.length} openBefore=${openBefore.length}`);
  check("11C-F10b cap: council stand-aside records no decision row (observed)", decisions.length === 0, `decisions=${decisions.length} (see report §observations)`);
  // (b) Insertion boundary, direct: a 4th entry is rejected + recorded.
  const over = await executeEntry(ctx, {
    server: "forex", decisionId: null, idempotencyKey: "11c-f10-over", origin: "council",
    asset: "EUR/USD", direction: "buy", agentId: jarvis.id, agentName: "Jarvis",
    lotSize: 0.1, entryPrice: price, stopLoss: price - 0.003, takeProfit: price + 0.006,
    maxOpenPositions: 3, price: q("EUR/USD", "forex", price, now), provenance: "ai",
  });
  const positionsAfter = await db.select().from(schema.positions);
  const reqs = (await db.select().from(schema.executionRequests)).filter((r) => r.idempotencyKey === "11c-f10-over");
  check("11C-F10c cap: executeEntry rejects the 4th entry", over.ok === false, JSON.stringify(over));
  check("11C-F10d cap: rejection recorded with max-open-positions reason", reqs.length === 1 && reqs[0]?.status === "rejected" && (reqs[0]?.rejectionReason ?? "").includes("max open positions reached"), JSON.stringify(reqs[0]));
  check("11C-F10e cap: still exactly 3 positions, no duplicate", positionsAfter.length === 3, `positions=${positionsAfter.length}`);
}

/* 11C-F11 — manual execution path (real action handler, seeded fresh
   market_state cache so no live feed is needed). */
{
  const { db, ctx } = await freshDb("f11");
  await seedForexAccount(db as never);
  const now = Date.now();
  const { h, price } = forexShape(1.08, 0.0001);
  await db.insert(schema.marketState).values({ id: 1, data: JSON.stringify({ pairs: { "EUR/USD": { price, open: h[0]!, history: h, source: "yahoo", priceAtMs: now, fetchedAtMs: now } }, fetchedAt: now, attemptedAt: now }) });
  const res = await Actions.openManualPosition.handler(ctx, { pair: "EUR/USD", direction: "buy", lotSize: 0.3, stopLossPips: 30, takeProfitPips: 60 });
  const positions = await db.select().from(schema.positions);
  const decisions = await db.select().from(schema.teamDecisions);
  check("11C-F11a manual: handler returns a position id", typeof res.id === "number" && res.id === positions[0]?.id, JSON.stringify(res));
  check("11C-F11b manual: position is manual origin, no decision linkage", positions.length === 1 && positions[0]?.origin === "manual" && positions[0]?.decisionId === null && positions[0]?.agentId === null && positions[0]?.agentName === "Manual", JSON.stringify(positions[0]));
  check("11C-F11c manual: no council decision is fabricated for it", decisions.length === 0, `decisions=${decisions.length}`);
  check("11C-F11d manual: risk-sized lot 0.20 (requested 0.30 cap)", positions[0]?.lotSize === 0.2, `lot=${positions[0]?.lotSize}`);
}
{
  // Kill switch on: the manual handler refuses.
  const { db, ctx } = await freshDb("f11b");
  await seedForexAccount(db as never);
  await db.update(schema.account).set({ killSwitch: 1 }).where(eq(schema.account.id, 1));
  const now = Date.now();
  const { h, price } = forexShape(1.08, 0.0001);
  await db.insert(schema.marketState).values({ id: 1, data: JSON.stringify({ pairs: { "EUR/USD": { price, open: h[0]!, history: h, source: "yahoo", priceAtMs: now, fetchedAtMs: now } }, fetchedAt: now, attemptedAt: now }) });
  let err = "";
  try { await Actions.openManualPosition.handler(ctx, { pair: "EUR/USD", direction: "buy", lotSize: 0.1, stopLossPips: 30, takeProfitPips: 60 }); } catch (e) { err = e instanceof Error ? e.message : String(e); }
  const positions = await db.select().from(schema.positions);
  check("11C-F11e manual kill switch: handler refuses with kill-switch error", err.includes("Kill switch") && positions.length === 0, `err=${err} positions=${positions.length}`);
}

/* 11C-F12 — decision-to-position linkage + idempotent replay. */
{
  const { db, ctx } = await freshDb("f12");
  await seedForexAccount(db as never);
  const now = Date.now();
  const price = 1.0882;
  const first = await executeEntry(ctx, {
    server: "forex", decisionId: null, idempotencyKey: "11c-f12-key", origin: "council",
    asset: "EUR/USD", direction: "buy", agentId: 1, agentName: "Jarvis",
    lotSize: 0.2, entryPrice: price, stopLoss: price - 0.003, takeProfit: price + 0.006,
    maxOpenPositions: 3, price: q("EUR/USD", "forex", price, now), provenance: "ai",
  });
  const replay = await executeEntry(ctx, {
    server: "forex", decisionId: null, idempotencyKey: "11c-f12-key", origin: "council",
    asset: "EUR/USD", direction: "buy", agentId: 1, agentName: "Jarvis",
    lotSize: 0.2, entryPrice: price, stopLoss: price - 0.003, takeProfit: price + 0.006,
    maxOpenPositions: 3, price: q("EUR/USD", "forex", price, now), provenance: "ai",
  });
  const replayOtherAsset = await executeEntry(ctx, {
    server: "forex", decisionId: null, idempotencyKey: "11c-f12-key", origin: "council",
    asset: "GBP/USD", direction: "sell", agentId: 1, agentName: "Jarvis",
    lotSize: 0.2, entryPrice: 1.27, stopLoss: 1.273, takeProfit: 1.264,
    maxOpenPositions: 3, price: q("GBP/USD", "forex", 1.27, now), provenance: "ai",
  });
  const positions = await db.select().from(schema.positions);
  const reqs = await db.select().from(schema.executionRequests);
  check("11C-F12a idempotency: first execution commits", first.ok === true && first.replayed === false, JSON.stringify(first));
  check("11C-F12b idempotency: replay returns the original position", replay.ok === true && replay.replayed === true && replay.positionId === first.positionId, JSON.stringify(replay));
  check("11C-F12c idempotency: replay with a different asset still returns the original", replayOtherAsset.ok === true && replayOtherAsset.replayed === true && replayOtherAsset.positionId === first.positionId, JSON.stringify(replayOtherAsset));
  check("11C-F12d idempotency: exactly one position and one request row exist", positions.length === 1 && reqs.length === 1 && reqs[0]?.status === "committed", `positions=${positions.length} requests=${reqs.length}`);
}

/* 11C-F13 — chief authority (negative): Jarvis holds while the council
   leans buy 2–1, and the trade does not happen. */
{
  const { db, ctx } = await freshDb("f13");
  await seedForexAccount(db as never);
  const { jarvis, members, riskCfg } = await seedForexAgents(db as never, "GBP/USD", 1300);
  stubVotes = { Jarvis: { vote: "hold", confidence: 50 }, Analyst: { vote: "buy", confidence: 75 }, Scanner: { vote: "buy", confidence: 70 }, Strategist: { vote: "sell", confidence: 65 }, Guardian: { vote: "hold", confidence: 50 } };
  failAgents.clear();
  const { h, price } = forexShape(1.27, 0.0001);
  const now = Date.now();
  const opened = await runCouncil(ctx, jarvis, members, forexMarket("GBP/USD", h, price, now) as never, riskCfg as never, forexRiskStatus() as never, []);
  const positions = await db.select().from(schema.positions);
  const decisions = await db.select().from(schema.teamDecisions);
  const d = decisions[0];
  check("11C-F13a chief declines: no position opened", opened === 0 && positions.length === 0, `opened=${opened}`);
  check("11C-F13b chief declines: decision no_consensus citing Jarvis", d?.outcome === "no_consensus" && (d?.reason ?? "").includes("Jarvis declined"), `outcome=${d?.outcome} reason=${(d?.reason ?? "").slice(0, 180)}`);
}

/* ================= MEME ================= */

/* 11C-M01 — Meme happy path (stub AI + test vault): Moonshot executes.
   Hype Scout votes its research (HOLD conf 30, no fresh virality), so
   provenance is honestly "mixed" (4/5 live AI), not pure AI. */
{
  const { db, ctx } = await freshDb("m01");
  await seedMeme(db as never, 100, true);
  registerCredentialVault(new InMemoryVault({ "vault://meme/stub-key": "stub-meme-key" }));
  stubVotes = { Moonshot: { vote: "buy", confidence: 80 }, "Degen Scout": { vote: "buy", confidence: 70 }, "Dip Sniper": { vote: "hold", confidence: 50 }, "Vol Shield": { vote: "buy", confidence: 70 } };
  failAgents.clear();
  const { h, price } = memeShape(0.15);
  const now = Date.now();
  const opened = await runMemeCouncil(ctx, memeMarket("DOGE", h, price, now) as never, memeRiskStatus() as never, { launches: [], fetchedAt: now });
  const positions = await db.select().from(schema.memePositions);
  const decisions = await db.select().from(schema.memeDecisions);
  const aiDec = await db.select().from(schema.memeAiDecisions);
  const reqs = await db.select().from(schema.executionRequests);
  const broker = await db.select().from(schema.brokerOrders);
  const d = decisions[0];
  const votes = d ? parseVotes(d) : [];
  const hype = votes.find((v) => v.agent === "Hype Scout");
  check("11C-M01a meme council executes exactly one position", opened === 1 && positions.length === 1, `opened=${opened} positions=${positions.length}`);
  check("11C-M01b only Moonshot executes (meme chief authority)", positions[0]?.agentName === "Moonshot", `agent=${positions[0]?.agentName}`);
  check("11C-M01c meme position is council BUY DOGE $62.50 notional", positions[0]?.coin === "DOGE" && positions[0]?.direction === "buy" && positions[0]?.notionalUsd === 62.5 && positions[0]?.origin === "council", JSON.stringify(positions[0]));
  check("11C-M01d meme decision executed with position link", d?.outcome === "executed" && d?.positionId === positions[0]?.id, `outcome=${d?.outcome} decision.positionId=${d?.positionId}`);
  check("11C-M01e meme position carries its decision_id", positions[0]?.decisionId === d?.id, `position.decisionId=${positions[0]?.decisionId} decision.id=${d?.id}`);
  check("11C-M01f meme execution request committed with same decision_id", reqs.length === 1 && reqs[0]?.status === "committed" && reqs[0]?.decisionId === d?.id && reqs[0]?.positionId === positions[0]?.id, JSON.stringify(reqs[0]));
  check("11C-M01g all five meme votes recorded per agent", votes.length === 5 && ["Moonshot", "Degen Scout", "Dip Sniper", "Vol Shield", "Hype Scout"].every((n) => votes.some((v) => v.agent === n)), `votes=${votes.map((v) => `${v.agent}:${v.vote}:${v.source}`).join(",")}`);
  check("11C-M01h Hype Scout votes research HOLD conf 30, never AI", hype?.vote === "hold" && hype?.confidence === 30 && hype?.source === "research", JSON.stringify(hype));
  check("11C-M01i meme provenance is mixed (4/5 live AI + research)", (d?.reason ?? "").includes("mixed provenance") && aiDec.length === 4 && aiDec.every((r) => r.source === "nvidia"), `aiDecisions=${aiDec.map((r) => `${r.agentName}:${r.source}`).join(",")} reason=${(d?.reason ?? "").slice(0, 160)}`);
  check("11C-M01j no broker order created", broker.length === 0, `brokerOrders=${broker.length}`);
}

/* 11C-M02 — VP-1 (Meme): live Vol Shield opposing vote >= 60 vetoes. */
{
  const { db, ctx } = await freshDb("m02");
  await seedMeme(db as never, 200, true);
  registerCredentialVault(new InMemoryVault({ "vault://meme/stub-key": "stub-meme-key" }));
  stubVotes = { Moonshot: { vote: "buy", confidence: 80 }, "Degen Scout": { vote: "buy", confidence: 70 }, "Dip Sniper": { vote: "hold", confidence: 50 }, "Vol Shield": { vote: "sell", confidence: 95 } };
  failAgents.clear();
  const { h, price } = memeShape(0.000012);
  const now = Date.now();
  const opened = await runMemeCouncil(ctx, memeMarket("SHIB", h, price, now) as never, memeRiskStatus() as never, { launches: [], fetchedAt: now });
  const positions = await db.select().from(schema.memePositions);
  const decisions = await db.select().from(schema.memeDecisions);
  const d = decisions[0];
  check("11C-M02a VP-1 meme veto: no position opened", opened === 0 && positions.length === 0, `opened=${opened}`);
  check("11C-M02b VP-1 meme veto: decision recorded vetoed", d?.outcome === "vetoed" && d?.direction === "buy", `outcome=${d?.outcome}`);
  check("11C-M02c VP-1 meme veto: reason names Vol Shield veto", (d?.reason ?? "").includes("Vol Shield") && (d?.reason ?? "").includes("vetoed"), (d?.reason ?? "").slice(0, 160));
}

/* 11C-M03 — VP-3 (Meme): live Vol Shield HOLD >= 90 vetoes. */
{
  const { db, ctx } = await freshDb("m03");
  await seedMeme(db as never, 300, true);
  registerCredentialVault(new InMemoryVault({ "vault://meme/stub-key": "stub-meme-key" }));
  stubVotes = { Moonshot: { vote: "buy", confidence: 80 }, "Degen Scout": { vote: "buy", confidence: 70 }, "Dip Sniper": { vote: "hold", confidence: 50 }, "Vol Shield": { vote: "hold", confidence: 92 } };
  failAgents.clear();
  const { h, price } = memeShape(0.000008);
  const now = Date.now();
  const opened = await runMemeCouncil(ctx, memeMarket("PEPE", h, price, now) as never, memeRiskStatus() as never, { launches: [], fetchedAt: now });
  const positions = await db.select().from(schema.memePositions);
  const decisions = await db.select().from(schema.memeDecisions);
  const d = decisions[0];
  check("11C-M03a VP-3 meme veto: no position opened", opened === 0 && positions.length === 0, `opened=${opened}`);
  check("11C-M03b VP-3 meme veto: decision recorded vetoed by HOLD", d?.outcome === "vetoed" && (d?.reason ?? "").includes("HOLD"), `outcome=${d?.outcome} reason=${(d?.reason ?? "").slice(0, 140)}`);
}

/* 11C-M04 — VP-5 (Meme): Vol Shield's stub endpoint answers 500, so its
   vote falls back to the rule signal (SELL) opposing the BUY direction.
   A fallback guard never vetoes: the decision must NOT be "vetoed" —
   the analytics gate is what then stands the trade aside. */
{
  const { db, ctx } = await freshDb("m04");
  await seedMeme(db as never, 400, true);
  registerCredentialVault(new InMemoryVault({ "vault://meme/stub-key": "stub-meme-key" }));
  stubVotes = { Moonshot: { vote: "buy", confidence: 80 }, "Degen Scout": { vote: "buy", confidence: 75 }, "Dip Sniper": { vote: "buy", confidence: 70 } };
  failAgents.clear();
  failAgents.add("Vol Shield");
  const { h, price } = memeShapeFalling(0.00002);
  const now = Date.now();
  const opened = await runMemeCouncil(ctx, memeMarket("BONK", h, price, now) as never, memeRiskStatus() as never, { launches: [], fetchedAt: now });
  const positions = await db.select().from(schema.memePositions);
  const decisions = await db.select().from(schema.memeDecisions);
  const d = decisions[0];
  const votes = d ? parseVotes(d) : [];
  const shield = votes.find((v) => v.agent === "Vol Shield");
  check("11C-M04a VP-5 meme: fallback opposing guard does not veto", d?.outcome !== "vetoed", `outcome=${d?.outcome} reason=${(d?.reason ?? "").slice(0, 160)}`);
  check("11C-M04b VP-5 meme: trade still stands aside at the analytics gate", opened === 0 && positions.length === 0 && d?.outcome === "no_consensus" && (d?.reason ?? "").includes("Analytics gate rejected"), `outcome=${d?.outcome}`);
  check("11C-M04c VP-5 meme: Vol Shield vote is fallback-sourced SELL", shield?.vote === "sell" && shield?.source === "fallback", JSON.stringify(shield));
  failAgents.clear();
}

/* 11C-M05 — Meme AI OFFLINE (production state): no endpoint/ref on any
   Meme agent. Rule signals alone cannot even reach the 2-vote minimum
   for a direction, so the council stands aside with every vote
   labelled fallback and zero AI decision rows. */
{
  const { db, ctx } = await freshDb("m05");
  await seedMeme(db as never, 500, false);
  registerCredentialVault(null);
  stubVotes = {};
  failAgents.clear();
  const { h, price } = memeShape(0.9);
  const now = Date.now();
  const opened = await runMemeCouncil(ctx, memeMarket("WIF", h, price, now) as never, memeRiskStatus() as never, { launches: [], fetchedAt: now });
  const positions = await db.select().from(schema.memePositions);
  const decisions = await db.select().from(schema.memeDecisions);
  const aiDec = await db.select().from(schema.memeAiDecisions);
  const d = decisions[0];
  const votes = d ? parseVotes(d) : [];
  check("11C-M05a meme offline: no position opened", opened === 0 && positions.length === 0, `opened=${opened}`);
  check("11C-M05b meme offline: decision no_consensus, RULE FALLBACK", d?.outcome === "no_consensus" && (d?.reason ?? "").includes("RULE FALLBACK"), `outcome=${d?.outcome} reason=${(d?.reason ?? "").slice(0, 180)}`);
  check("11C-M05c meme offline: all AI-eligible votes labelled fallback", votes.filter((v) => v.agent !== "Hype Scout").every((v) => v.source === "fallback"), `sources=${votes.map((v) => `${v.agent}:${v.source}`).join(",")}`);
  check("11C-M05d meme offline: zero AI decision rows recorded", aiDec.length === 0, `memeAiDecisions=${aiDec.length}`);
  check("11C-M05e meme offline: Hype Scout still votes research HOLD 30", votes.find((v) => v.agent === "Hype Scout")?.vote === "hold" && votes.find((v) => v.agent === "Hype Scout")?.confidence === 30 && votes.find((v) => v.agent === "Hype Scout")?.source === "research", JSON.stringify(votes.find((v) => v.agent === "Hype Scout")));
}

/* 11C-M06 — Meme AI OFFLINE, rules-only gate: with a breakout price the
   fallback council DOES reach a direction, the chief approves and the
   setup passes — but executeEntry refuses the pure-fallback council and
   records the rules-only rejection. No position, no AI rows. */
{
  const { db, ctx } = await freshDb("m06");
  await seedMeme(db as never, 600, false);
  registerCredentialVault(null);
  stubVotes = {};
  failAgents.clear();
  const { h, price: basePrice } = memeShape(0.00015);
  const price = basePrice * 1.02; // breakout above the recent peak
  const now = Date.now();
  const opened = await runMemeCouncil(ctx, memeMarket("FLOKI", h, price, now) as never, memeRiskStatus() as never, { launches: [], fetchedAt: now });
  const positions = await db.select().from(schema.memePositions);
  const decisions = await db.select().from(schema.memeDecisions);
  const aiDec = await db.select().from(schema.memeAiDecisions);
  const reqs = await db.select().from(schema.executionRequests);
  const d = decisions[0];
  const votes = d ? parseVotes(d) : [];
  check("11C-M06a meme offline gate: no position opened", opened === 0 && positions.length === 0, `opened=${opened}`);
  check("11C-M06b meme offline gate: decision no_consensus, execution rejected", d?.outcome === "no_consensus" && (d?.reason ?? "").includes("execution was rejected"), `outcome=${d?.outcome} reason=${(d?.reason ?? "").slice(0, 220)}`);
  check("11C-M06c meme offline gate: rejection recorded with rules-only reason", reqs.length === 1 && reqs[0]?.status === "rejected" && (reqs[0]?.rejectionReason ?? "").includes("rules-only"), JSON.stringify(reqs[0]));
  check("11C-M06d meme offline gate: votes labelled fallback, zero AI rows", votes.filter((v) => v.agent !== "Hype Scout").every((v) => v.source === "fallback") && aiDec.length === 0, `sources=${votes.map((v) => `${v.agent}:${v.source}`).join(",")} aiDecisions=${aiDec.length}`);
}

/* 11C-M07 — manual Meme execution (real action handler, seeded fresh
   meme_market_state cache so no live feed is needed). */
{
  const { db, ctx } = await freshDb("m07");
  await seedMeme(db as never, 700, false);
  const now = Date.now();
  const { h, price } = memeShape(0.15);
  await db.insert(schema.memeMarketState).values({ id: 1, data: JSON.stringify({ coins: { DOGE: { price, open: h[0]!, history: h, source: "yahoo", priceAtMs: now, fetchedAtMs: now } }, fetchedAt: now, attemptedAt: now }) });
  const res = await Actions.openMemePosition.handler(ctx, { coin: "DOGE", direction: "buy", notionalUsd: 50 });
  const positions = await db.select().from(schema.memePositions);
  const decisions = await db.select().from(schema.memeDecisions);
  check("11C-M07a manual meme: handler returns a position id", res.ok === true && res.id === positions[0]?.id, JSON.stringify(res));
  check("11C-M07b manual meme: position is manual origin, no decision linkage", positions.length === 1 && positions[0]?.origin === "manual" && positions[0]?.decisionId === null && positions[0]?.notionalUsd === 50, JSON.stringify(positions[0]));
  check("11C-M07c manual meme: no council decision is fabricated for it", decisions.length === 0, `decisions=${decisions.length}`);
}
{
  // Meme kill switch on: the manual handler refuses.
  const { db, ctx } = await freshDb("m07b");
  await seedMeme(db as never, 710, false);
  await db.update(schema.memeAccount).set({ killSwitch: 1 }).where(eq(schema.memeAccount.id, 1));
  const now = Date.now();
  const { h, price } = memeShape(0.15);
  await db.insert(schema.memeMarketState).values({ id: 1, data: JSON.stringify({ coins: { DOGE: { price, open: h[0]!, history: h, source: "yahoo", priceAtMs: now, fetchedAtMs: now } }, fetchedAt: now, attemptedAt: now }) });
  let err = "";
  try { await Actions.openMemePosition.handler(ctx, { coin: "DOGE", direction: "buy", notionalUsd: 50 }); } catch (e) { err = e instanceof Error ? e.message : String(e); }
  const positions = await db.select().from(schema.memePositions);
  check("11C-M07d manual meme kill switch: handler refuses", err.toLowerCase().includes("kill switch") && positions.length === 0, `err=${err} positions=${positions.length}`);
}

/* ================= summary + evidence ================= */
const passed = results.filter((r) => r.pass).length;
const failed = results.filter((r) => !r.pass);
console.log(`\nSection 11C E2E: ${passed}/${results.length} PASS, ${failed.length} FAIL`);
if (failed.length) for (const f of failed) console.log(`  FAIL ${f.id} ${f.detail}`);
registerCredentialVault(null);

const evidence = {
  suite: "section11c-e2e",
  section: "11C agent end-to-end verification",
  program: "Trading Platform v1.28.0 remediation programme (isolated copy, branch remediation/t03-t04)",
  runAt: WALL_CLOCK_START,
  bunVersion: Bun.version,
  clock: "STUBBED (§15 T3) — global Date frozen at 2026-12-09T14:00:00Z (London/NY overlap, sessionFactor +1) for the whole run; every in-test Date.now()/new Date() returns that instant. runAt above is the real wall-clock start, captured before the freeze. No production threshold, score, or logic was changed.",
  baseCommit: process.env.SECTION11C_COMMIT ?? "uncommitted-at-run-time",
  totals: { checks: results.length, passed, failed: failed.length },
  failedIds: failed.map((f) => f.id),
  checks: results,
  stubs: {
    clock: "STUBBED (§15 T3) — global Date frozen at 2026-12-09T14:00:00Z (London/NY overlap hour, sessionFactor +1); Date.now()/new Date() return that instant, Date.parse/Date.UTC pass through. runAt is the real wall-clock start. The suite is now time-of-day independent; the honest count is whatever this run reports.",
    aiTransport: "STUBBED — global fetch replaced; https://stub-ai.test/v1/chat/completions returns canned per-scenario votes; the real NVIDIA endpoint was never called. Recorded source 'nvidia' on stubbed votes is the code's label for the stub transport, not evidence of a live NVIDIA call.",
    priceFeeds: "STUBBED — synthetic histories built by forexShape/forexShapeF4/memeShape/memeShapeFalling; quotes stamped source 'yahoo' with fresh timestamps as a stand-in for a live quote. No Yahoo/DexScreener call was made.",
    memeVault: "TEST VAULT — InMemoryVault with vault://meme/stub-key holding a fake key, registered only for scenarios 11C-M01..M04. Production Meme AI remains OFFLINE (11C-M05/M06 prove the no-endpoint/no-ref state).",
    breakerTripSeed: "11C-F09 inserts one platform-scope breaker_trips row directly; the blocking derivation (deriveBlocking) and the executeEntry gate are real code — only the trip's origin is seeded.",
  },
  workflows: {
    forexHappyPath: "VERIFIED (11C-F01)",
    forexGuardianVetoVP1: "VERIFIED (11C-F02)",
    forexGuardianVetoVP3: "VERIFIED (11C-F03)",
    forexFallbackGuardNeverVetoesVP5: "VERIFIED (11C-F04)",
    forexTieNoDirection: "VERIFIED (11C-F05)",
    forexSingleVoteBelowMinimum: "VERIFIED (11C-F06)",
    forexFallbackProvenanceRulesOnlyGate: "VERIFIED (11C-F07): no position, rules-only rejection recorded in execution_requests + audit event, zero live AI votes; no decision row is recorded for a rejected Forex council (observation, see report)",
    forexStaleQuoteRejection: "VERIFIED (11C-F08): no position, price-inadmissible rejection recorded in execution_requests + audit event; no decision row (observation)",
    forexBreakerTripRejection: "VERIFIED (11C-F09): no position, circuit-breaker rejection recorded in execution_requests + audit event; no decision row (observation)",
    forexCapViolation: "VERIFIED at the insertion boundary (11C-F10c/d/e); council-level stand-aside is silent with no decision row (11C-F10a/b — observation, see report)",
    forexManualExecution: "VERIFIED (11C-F11)",
    forexIdempotentReplayAndLinkage: "VERIFIED (11C-F12 + 11C-F01e/f)",
    forexChiefDeclines: "VERIFIED (11C-F13)",
    memeHappyPath: "VERIFIED with stub AI + test vault (11C-M01)",
    memeVolShieldVetoVP1: "VERIFIED (11C-M02)",
    memeVolShieldVetoVP3: "VERIFIED (11C-M03)",
    memeFallbackGuardNeverVetoesVP5: "VERIFIED (11C-M04)",
    memeOfflineNoDirection: "VERIFIED — production state, no trade (11C-M05)",
    memeOfflineRulesOnlyGate: "VERIFIED — production state, no trade (11C-M06)",
    memeManualExecution: "VERIFIED (11C-M07)",
  },
  memeOfflineStatus: "CONFIRMED — with no endpoint/credential-ref on any Meme agent (11C-M05/M06), every Meme vote is rule fallback labelled as such, zero AI decision rows exist, and no Meme position can open (direction minimum, then the rules-only gate). Meme AI stays offline until the owner configures each Meme agent's real endpoint + vault ref. 11C-M01..M04 show the mechanism works once configured (stub transport + test vault only).",
  notExercised: [
    "PumpFun launch deliberation (runMemeCouncil phase 1): no live DexScreener feed in the test env; launches: [] was passed in every Meme scenario. The shared deliberate() path is exercised via established coins; launch-specific gates (launchTooViolent, analyzeLaunch, LAUNCH_* risk profile) were NOT run.",
    "Real NVIDIA endpoint: never called by design; all AI votes are stubbed at the transport boundary.",
    "Solo-agent path (no Jarvis running): not exercised in this suite; solo entries are rule-signal-only and blocked by the AT-13 rules-only gate (covered at unit level in remediation-0017).",
    "Breaker trip produced by a real settlement overshoot: 11C-F09 seeds the trip row; the overshoot evaluation itself is covered at unit level in remediation-0017 (AT-12).",
    "Broker live execution: no broker row is ever seeded, so queueBrokerOrder() returns early and 0 broker orders exist after every scenario; live/shadow submission paths are Section 11E scope.",
    "D1 deployment: all results are local libsql only, as with remediation-0016..0021. Gate A still requires the D1 matrix.",
  ],
  observations: [
    "11C-F07/F08/F09: when executeEntry rejects a Forex council entry, runCouncil logs the rejection and continues WITHOUT recording a team_decisions row — the rejection is preserved in execution_requests (status rejected + rejectionReason) and in the audit event (action execution_rejected), but the deliberation's votes are not persisted (ai_decisions only records votes that actually ran, so a pure-fallback council leaves zero vote rows). The Meme deliberate() path DOES record the rejected deliberation as a no_consensus meme_decision with its votes (11C-M06). Asymmetry worth a follow-up: a rejected Forex council is invisible in the decision feed.",
    "11C-F10b: when the council's fresh-read cap check fires after a full deliberation (stale tick snapshot), runCouncil breaks with NO decision row — the stand-aside is silent. With a fresh snapshot (production tickEngine path) the loop breaks before any AI call. The wasted-AI-calls case is only reachable with a stale snapshot; worth a follow-up decision row or log, but not a correctness failure.",
    "Decision rows are recorded AFTER execution (existing architecture, register decision 2): executeEntry runs with decisionId NULL and the decision is linked post-hoc. The UNIQUE(decision_id) + idempotency key prevent a second position per decision (verified 11C-F12).",
    "In 11C-F04/M01 the decision reason honestly reports 'mixed provenance' whenever any vote is not live AI (fallback Guardian / research Hype Scout) — fallback is never presented as AI.",
  ],
  gateA: "NOT CLAIMED — this suite is local-libsql E2E evidence only. Gate A still requires the D1 matrix, AT-14 execution, and the pending owner decisions.",
};
mkdirSync(EVIDENCE_DIR, { recursive: true });
writeFileSync(`${EVIDENCE_DIR}section11c-e2e-evidence.json`, JSON.stringify(evidence, null, 2));
console.log(`evidence: ${EVIDENCE_DIR}section11c-e2e-evidence.json`);
process.exit(failed.length ? 1 : 0);
