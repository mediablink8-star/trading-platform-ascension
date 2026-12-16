/**
 * Learning hygiene — Remediation T-10 (Rev 2.2 + C-8.5, AT-16/AT-04/AT-10).
 *
 * Lessons are the T-04 settlement outbox consumer's effect, NOT a
 * synchronous side effect of the settle wrappers:
 *   1. settlePosition() writes exactly one settlement_outbox row
 *      (status 'pending') as part of the conditional settlement.
 *   2. processSettlementOutbox() reads the event, loads the position,
 *      reads its decision_id — NULL (manual) means stop, no lessons;
 *      a decision_id with no decision row means QUARANTINE (never
 *      fabricate lessons); otherwise one lesson per voting agent
 *      under UNIQUE(decision_id, agent_id).
 *   3. The outbox event is marked 'processed' ONLY after the lesson
 *      inserts commit. A crash between insert and marking redelivers
 *      the event and the unique constraint — not consumer memory —
 *      prevents duplicate lessons (AT-10-L2).
 *   4. Solo trades have no council decision: the executing agent's
 *      own signal IS its vote, and exactly-once rests on the
 *      position-level guard (one lesson set per position). Manual
 *      positions can never acquire lessons, even by later association
 *      with a decision.
 *
 * Learning influence is FROZEN at weight 1 (Gate A9): lessons are
 * recorded and displayed, but do not move votes, until a forward
 * evaluation design is approved. The clamp is the single named
 * constant LEARNING_INFLUENCE_FROZEN below; actions.ts
 * applyLearningToVote reads it.
 *
 * This module imports only schema / drizzle-orm / instruments, never
 * actions.ts, so the harness can test the consumer directly.
 */
import { and, asc, eq } from "drizzle-orm";
import type { Ctx } from "@hatch/space-sdk";
import * as schema from "./schema";
import { instrumentFor } from "./instruments";
import { readFreezeStateStandalone, effectiveFrozen } from "./freeze";

export type LessonDb = ReturnType<Ctx["db"]>;

/** Gate A9: learning influence frozen at weight 1 until a forward
 *  evaluation design is approved (owner decision, audited). */
export const LEARNING_INFLUENCE_FROZEN = true;

type LessonVote = { agent: string; role: string; vote: string; confidence?: number; reasoning?: string; source?: string; strategy?: string };

/** §28: votes_json is a downstream input to lessons/pattern stats, so
 * it is sanitised at consumption regardless of who wrote the decision
 * row: at most 16 votes, one per agent name (duplicates cannot mint
 * duplicate lessons for unknown agents with agentId NULL), bounded
 * strings, clamped confidence, allowlisted source. */
export function sanitizeLessonVotes(raw: unknown): LessonVote[] {
  if (!Array.isArray(raw)) return [];
  const seen = new Set<string>();
  const out: LessonVote[] = [];
  for (const v of raw.slice(0, 64)) {
    if (!v || typeof v !== "object") continue;
    const r = v as Record<string, unknown>;
    const agent = typeof r.agent === "string" ? r.agent.slice(0, 128) : "";
    // §28 fix2b (RT-E08): case-variant duplicates (Jarvis/jarvis/
    // JARVIS) are one voter, not three lessons.
    if (!agent || seen.has(agent.toLowerCase())) continue;
    seen.add(agent.toLowerCase());
    out.push({
      agent,
      role: typeof r.role === "string" ? r.role.slice(0, 128) : "",
      vote: typeof r.vote === "string" ? r.vote : "hold",
      confidence: typeof r.confidence === "number" && Number.isFinite(r.confidence)
        ? Math.min(100, Math.max(0, r.confidence)) : 0,
      reasoning: typeof r.reasoning === "string" ? r.reasoning.slice(0, 500) : "",
      source: r.source === "nvidia" || r.source === "research" ? r.source : "fallback",
      strategy: typeof r.strategy === "string" ? r.strategy.slice(0, 64) : undefined,
    });
    if (out.length >= 16) break;
  }
  return out;
}

/** §28: freeze deferral is enforced inside the consumer itself, not
 * only by action-layer callers passing deferServers — a direct module
 * call while a book is frozen (or freeze state is unreadable) defers
 * that book's lessons. Fail-closed: no raw client / unreadable freeze
 * defers BOTH books (lessons are derived data; deferral is safe). */
export async function frozenLessonServers(db: LessonDb): Promise<Set<"forex" | "meme">> {
  const raw = (db as unknown as { $client?: { execute: unknown } }).$client;
  if (!raw || typeof raw.execute !== "function") return new Set(["forex", "meme"]);
  try {
    const snap = await readFreezeStateStandalone(raw as never);
    const out = new Set<"forex" | "meme">();
    if (effectiveFrozen(snap, "forex")) out.add("forex");
    if (effectiveFrozen(snap, "meme")) out.add("meme");
    return out;
  } catch {
    return new Set(["forex", "meme"]);
  }
}

/** Agent role from name/strategy — the same mapping as actions.ts
 *  roleFor, duplicated here so this module stays independent. */
function roleForName(agent: { name: string; strategy: string }): string {
  const n = agent.name.toLowerCase();
  if (n.includes("jarvis")) return "Chief Trader";
  if (n.includes("analyst")) return "Analyst";
  if (n.includes("scanner")) return "Market Scanner";
  if (n.includes("strateg")) return "Strategist";
  if (n.includes("guardian") || n.includes("risk")) return "Risk Guardian";
  switch (agent.strategy) {
    case "breakout": return "Market Scanner";
    case "mean_reversion": return "Risk Guardian";
    case "momentum": return "Analyst";
    case "grid": return "Strategist";
    case "scalping": return "Execution Scout";
    default: return "Trader";
  }
}

const decimalsForPipSize = (pipSize: number) => (pipSize >= 0.1 ? 2 : pipSize >= 0.01 ? 3 : 5);
const forexPatternKey = (strategy: string, pair: string, direction: string) => `${strategy}|${pair}|${direction}`;
const forexPatternLabel = (strategy: string, pair: string, direction: string) => `${strategy ? strategy.replace(/_/g, " ") : "council"} · ${pair} · ${direction.toUpperCase()}`;
const memePatternSymbol = (coin: string, tokenAddress: string) => (tokenAddress ? "NEW_PAIR" : coin);
const memePatternKey = (strategy: string, symbol: string, direction: string) => `${strategy}|${symbol}|${direction}`;
const memePatternLabel = (strategy: string, symbol: string, direction: string) => `${strategy ? strategy.replace(/_/g, " ") : "meme council"} · ${symbol === "NEW_PAIR" ? "New pairs (PumpFun)" : symbol} · ${direction.toUpperCase()}`;

function isUniqueViolation(err: unknown): boolean {
  const msg = err instanceof Error ? err.message : String(err);
  return msg.includes("UNIQUE constraint failed");
}

export type LessonWriteResult = {
  written: number;
  reason: "ok" | "manual" | "not-settled" | "decision-missing" | "decision-unlinked" | "frozen-deferred" | "no-agent" | "already-done";
  decisionId: number | null;
};

/** One lesson per voting agent for a settled Forex position.
 *  Decision-keyed: inserts carry decisionId and rely on the partial
 *  UNIQUE(decision_id, agent_id) index (superseded = 0). A constraint
 *  hit is already-done, not an error. */
export async function writeForexLessons(db: LessonDb, positionId: number): Promise<LessonWriteResult> {
  // §28 fix2b (F-R123-6/RT-E07): freeze deferral is enforced in
  // the writer itself, like the consumer — a direct call while
  // the forex book is frozen (or freeze is unreadable) writes
  // nothing and reports the deferral explicitly.
  if ((await frozenLessonServers(db)).has("forex")) {
    return { written: 0, reason: "frozen-deferred", decisionId: null };
  }
  const pos = (await db.select().from(schema.positions).where(eq(schema.positions.id, positionId)))[0];
  if (!pos || pos.status !== "closed" || pos.closePrice == null) return { written: 0, reason: "not-settled", decisionId: null };
  if (pos.agentId == null) return { written: 0, reason: "manual", decisionId: null };
  // §28 fix2b (RT-E08): decision provenance must be RECIPROCAL.
  // The position's decision_id (written by the gated entry path)
  // names the decision, and that decision must claim this
  // position. A schedule-forged decision that merely sets
  // position_id on a closed position (position.decision_id null
  // or different) mints no lessons — not even the solo fallback.
  const claiming = (await db.select().from(schema.teamDecisions).where(eq(schema.teamDecisions.positionId, positionId)).limit(1))[0];
  if (pos.decisionId == null) {
    if (claiming) return { written: 0, reason: "decision-unlinked", decisionId: claiming.id };
  }
  const decision = pos.decisionId != null
    ? (await db.select().from(schema.teamDecisions).where(eq(schema.teamDecisions.id, pos.decisionId)).limit(1))[0]
    : undefined;
  // A position linked to a decision id whose decision row is missing
  // is quarantined: never fabricate lessons for it.
  if (pos.decisionId != null && !decision) return { written: 0, reason: "decision-missing", decisionId: pos.decisionId };
  if (decision && decision.positionId !== positionId) {
    return { written: 0, reason: "decision-unlinked", decisionId: decision.id };
  }
  const decisionId = decision?.id ?? null;
  if (decisionId !== null) {
    const existing = await db.select({ id: schema.agentLessons.id }).from(schema.agentLessons)
      .where(and(eq(schema.agentLessons.decisionId, decisionId), eq(schema.agentLessons.superseded, 0))).limit(1);
    if (existing.length > 0) return { written: 0, reason: "already-done", decisionId };
  } else {
    const existing = await db.select({ id: schema.agentLessons.id }).from(schema.agentLessons)
      .where(and(eq(schema.agentLessons.positionId, positionId), eq(schema.agentLessons.superseded, 0))).limit(1);
    if (existing.length > 0) return { written: 0, reason: "already-done", decisionId };
  }
  const outcome: "win" | "loss" | "flat" = pos.pnl > 0 ? "win" : pos.pnl < 0 ? "loss" : "flat";
  const instrument = instrumentFor(pos.pair);
  const pipSize = instrument?.pipSize ?? 0.0001;
  const decimals = decimalsForPipSize(pipSize);
  const movePips = Math.round((((pos.closePrice - pos.entryPrice) / pipSize) * (pos.direction === "buy" ? 1 : -1)) * 10) / 10;
  let votes: LessonVote[] = [];
  if (decision) { try { votes = sanitizeLessonVotes(JSON.parse(decision.votesJson)); } catch { votes = []; } }
  const agentRows = await db.select().from(schema.agents);
  if (votes.length === 0) {
    // Solo trade (no council sat): the executing agent's own signal IS its vote.
    const exec = agentRows.find((a) => a.id === pos.agentId);
    if (!exec) return { written: 0, reason: "no-agent", decisionId };
    votes = [{ agent: exec.name, role: roleForName(exec), vote: pos.direction, confidence: 50, reasoning: `Solo ${exec.strategy.replace(/_/g, " ")} signal — no council sat for this trade.`, source: "fallback" }];
  }
  let written = 0;
  for (const v of votes) {
    if (v.vote !== "buy" && v.vote !== "sell" && v.vote !== "hold") continue;
    const agent = agentRows.find((a) => a.name === v.agent) ?? null;
    const strategy = agent?.strategy ?? "";
    const patternKey = forexPatternKey(strategy, pos.pair, pos.direction);
    const patternLabel = forexPatternLabel(strategy, pos.pair, pos.direction);
    const aligned = v.vote === pos.direction;
    let standing = "";
    if (aligned) {
      const prior = await db.select({ pnl: schema.agentLessons.pnl }).from(schema.agentLessons)
        .where(and(eq(schema.agentLessons.patternKey, patternKey), eq(schema.agentLessons.agentVote, pos.direction), eq(schema.agentLessons.direction, pos.direction), eq(schema.agentLessons.superseded, 0), agent ? eq(schema.agentLessons.agentId, agent.id) : eq(schema.agentLessons.agentName, v.agent)));
      const all = [...prior.map((p) => p.pnl), pos.pnl];
      const w = all.filter((x) => x > 0).length;
      const l = all.filter((x) => x < 0).length;
      standing = ` Endorsed record on this pattern is now ${w}W–${l}L across ${all.length} closed endorsements (${Math.round((w / all.length) * 100)}% wins) net ${all.reduce((a, x) => a + x, 0) >= 0 ? "+" : ""}$${all.reduce((a, x) => a + x, 0).toFixed(2)}.`;
    }
    const moveText = `entry ${pos.entryPrice.toFixed(decimals)} → close ${pos.closePrice.toFixed(decimals)} (${movePips >= 0 ? "+" : ""}${movePips.toFixed(1)} pips ${movePips >= 0 ? "in the trade's favour" : "against the trade"})`;
    const pnlText = `${pos.pnl >= 0 ? "+" : ""}$${pos.pnl.toFixed(2)}`;
    const lesson = aligned
      ? `You backed ${pos.direction.toUpperCase()} ${pos.pair} (${patternLabel}) and the trade ${outcome === "win" ? `won ${pnlText}` : outcome === "loss" ? `lost ${pnlText}` : "closed flat"} — ${moveText}, closed by ${pos.closeReason ?? "settlement"}.${standing}`
      : v.vote === "hold"
        ? `You held on ${pos.pair} while the council's ${pos.direction.toUpperCase()} ${outcome === "win" ? `won ${pnlText}` : outcome === "loss" ? `lost ${pnlText}` : "closed flat"} — ${moveText}. ${outcome === "loss" ? "Staying out was the right call." : outcome === "win" ? "Caution missed this one — but a hold is not an endorsement, so your pattern stats are unchanged." : "No harm either way."}`
        : `You voted ${v.vote.toUpperCase()} against this ${pos.direction.toUpperCase()} ${pos.pair} trade, which ${outcome === "win" ? `won ${pnlText}` : outcome === "loss" ? `lost ${pnlText}` : "closed flat"} — ${moveText}. ${outcome === "loss" ? "Standing against it was the right call." : outcome === "win" ? "Your opposition missed this move." : "Neither side was proven right."}`;
    try {
      await db.insert(schema.agentLessons).values({
        agentId: agent?.id ?? null, agentName: v.agent, role: v.role ?? (agent ? roleForName(agent) : ""), strategy,
        positionId: pos.id, decisionId, pair: pos.pair, direction: pos.direction, agentVote: v.vote,
        confidence: typeof v.confidence === "number" ? v.confidence : 0,
        reasoning: (v.reasoning ?? "").slice(0, 500), source: v.source ?? "",
        patternKey, patternLabel, entryPrice: pos.entryPrice, closePrice: pos.closePrice,
        marketMovePips: movePips, pnl: pos.pnl, outcome, closeReason: pos.closeReason ?? "", lesson,
        createdAt: pos.closedAt ?? new Date(),
      });
      written++;
    } catch (err) {
      // The unique key is the exactly-once guarantee: a concurrent
      // consumer already wrote this agent's lesson for the decision.
      if (!isUniqueViolation(err)) throw err;
    }
  }
  return { written, reason: "ok", decisionId };
}

/** One lesson per voting agent for a settled Meme position. Same
 *  decision-keyed contract as the Forex writer. */
export async function writeMemeLessons(db: LessonDb, positionId: number): Promise<LessonWriteResult> {
  // §28 fix2b (F-R123-6/RT-E07): writer-level freeze deferral,
  // same as the forex writer and the consumer.
  if ((await frozenLessonServers(db)).has("meme")) {
    return { written: 0, reason: "frozen-deferred", decisionId: null };
  }
  const pos = (await db.select().from(schema.memePositions).where(eq(schema.memePositions.id, positionId)))[0];
  if (!pos || pos.status !== "closed" || pos.closePrice == null) return { written: 0, reason: "not-settled", decisionId: null };
  if (pos.agentId == null) return { written: 0, reason: "manual", decisionId: null };
  // §28 fix2b (RT-E08): reciprocal decision provenance, as forex.
  const claiming = (await db.select().from(schema.memeDecisions).where(eq(schema.memeDecisions.positionId, positionId)).limit(1))[0];
  if (pos.decisionId == null && claiming) {
    return { written: 0, reason: "decision-unlinked", decisionId: claiming.id };
  }
  const decision = pos.decisionId != null
    ? (await db.select().from(schema.memeDecisions).where(eq(schema.memeDecisions.id, pos.decisionId)).limit(1))[0]
    : undefined;
  if (pos.decisionId != null && !decision) return { written: 0, reason: "decision-missing", decisionId: pos.decisionId };
  if (decision && decision.positionId !== positionId) {
    return { written: 0, reason: "decision-unlinked", decisionId: decision.id };
  }
  const decisionId = decision?.id ?? null;
  if (decisionId !== null) {
    const existing = await db.select({ id: schema.memeAgentLessons.id }).from(schema.memeAgentLessons)
      .where(and(eq(schema.memeAgentLessons.decisionId, decisionId), eq(schema.memeAgentLessons.superseded, 0))).limit(1);
    if (existing.length > 0) return { written: 0, reason: "already-done", decisionId };
  } else {
    const existing = await db.select({ id: schema.memeAgentLessons.id }).from(schema.memeAgentLessons)
      .where(and(eq(schema.memeAgentLessons.positionId, positionId), eq(schema.memeAgentLessons.superseded, 0))).limit(1);
    if (existing.length > 0) return { written: 0, reason: "already-done", decisionId };
  }
  const outcome: "win" | "loss" | "flat" = pos.pnl > 0 ? "win" : pos.pnl < 0 ? "loss" : "flat";
  const movePct = pos.entryPrice > 0 ? Math.round((((pos.closePrice - pos.entryPrice) / pos.entryPrice) * 100 * (pos.direction === "buy" ? 1 : -1)) * 100) / 100 : 0;
  let votes: (LessonVote & { strategy?: string })[] = [];
  if (decision) { try { votes = sanitizeLessonVotes(JSON.parse(decision.votesJson)) as (LessonVote & { strategy?: string })[]; } catch { votes = []; } }
  const agentRows = await db.select().from(schema.memeAgents);
  if (votes.length === 0) {
    const exec = agentRows.find((a) => a.id === pos.agentId);
    if (!exec) return { written: 0, reason: "no-agent", decisionId };
    votes = [{ agent: exec.name, role: exec.role, strategy: exec.strategy, vote: pos.direction, confidence: 50, reasoning: `Meme council execution by ${exec.name} — recorded from the position itself (no separate vote record survived).`, source: "fallback" }];
  }
  const symbol = memePatternSymbol(pos.coin, pos.tokenAddress);
  let written = 0;
  for (const v of votes) {
    if (v.vote !== "buy" && v.vote !== "sell" && v.vote !== "hold") continue;
    const agent = agentRows.find((a) => a.name === v.agent) ?? null;
    const strategy = agent?.strategy ?? v.strategy ?? "";
    const patternKey = memePatternKey(strategy, symbol, pos.direction);
    const patternLabel = memePatternLabel(strategy, symbol, pos.direction);
    const aligned = v.vote === pos.direction;
    let standing = "";
    if (aligned) {
      const prior = await db.select({ pnl: schema.memeAgentLessons.pnl }).from(schema.memeAgentLessons)
        .where(and(eq(schema.memeAgentLessons.patternKey, patternKey), eq(schema.memeAgentLessons.agentVote, pos.direction), eq(schema.memeAgentLessons.direction, pos.direction), eq(schema.memeAgentLessons.superseded, 0), agent ? eq(schema.memeAgentLessons.agentId, agent.id) : eq(schema.memeAgentLessons.agentName, v.agent)));
      const all = [...prior.map((p) => p.pnl), pos.pnl];
      const w = all.filter((x) => x > 0).length;
      const l = all.filter((x) => x < 0).length;
      standing = ` Endorsed record on this pattern is now ${w}W–${l}L across ${all.length} closed endorsements (${Math.round((w / all.length) * 100)}% wins) net ${all.reduce((a, x) => a + x, 0) >= 0 ? "+" : ""}$${all.reduce((a, x) => a + x, 0).toFixed(2)}.`;
    }
    const subject = pos.tokenAddress ? `${pos.coin} (NEW PAIR · PumpFun launch)` : pos.coin;
    const moveText = `entry $${pos.entryPrice.toPrecision(4)} → close $${pos.closePrice.toPrecision(4)} (${movePct >= 0 ? "+" : ""}${movePct.toFixed(2)}% ${movePct >= 0 ? "in the trade's favour" : "against the trade"})`;
    const pnlText = `${pos.pnl >= 0 ? "+" : ""}$${pos.pnl.toFixed(2)}`;
    const lesson = aligned
      ? `You backed ${pos.direction.toUpperCase()} ${subject} (${patternLabel}) and the trade ${outcome === "win" ? `won ${pnlText}` : outcome === "loss" ? `lost ${pnlText}` : "closed flat"} — ${moveText}, closed by ${pos.closeReason ?? "settlement"}.${standing}`
      : v.vote === "hold"
        ? `You held on ${subject} while the meme council's ${pos.direction.toUpperCase()} ${outcome === "win" ? `won ${pnlText}` : outcome === "loss" ? `lost ${pnlText}` : "closed flat"} — ${moveText}. ${outcome === "loss" ? "Staying out was the right call." : outcome === "win" ? "Caution missed this one — but a hold is not an endorsement, so your pattern stats are unchanged." : "No harm either way."}`
        : `You voted ${v.vote.toUpperCase()} against this ${pos.direction.toUpperCase()} ${subject} trade, which ${outcome === "win" ? `won ${pnlText}` : outcome === "loss" ? `lost ${pnlText}` : "closed flat"} — ${moveText}. ${outcome === "loss" ? "Standing against it was the right call." : outcome === "win" ? "Your opposition missed this move." : "Neither side was proven right."}`;
    try {
      await db.insert(schema.memeAgentLessons).values({
        agentId: agent?.id ?? null, agentName: v.agent, role: v.role ?? agent?.role ?? "", strategy,
        positionId: pos.id, decisionId, coin: pos.coin, tokenAddress: pos.tokenAddress, direction: pos.direction, agentVote: v.vote,
        confidence: typeof v.confidence === "number" ? v.confidence : 0,
        reasoning: (v.reasoning ?? "").slice(0, 500), source: v.source ?? "",
        patternKey, patternLabel, entryPrice: pos.entryPrice, closePrice: pos.closePrice,
        marketMovePct: movePct, pnl: pos.pnl, outcome, closeReason: pos.closeReason ?? "", lesson,
        createdAt: pos.closedAt ?? new Date(),
      });
      written++;
    } catch (err) {
      if (!isUniqueViolation(err)) throw err;
    }
  }
  return { written, reason: "ok", decisionId };
}

/* ================= Settlement outbox consumer (C-8.5) ================= */

export type OutboxSummary = {
  eventsSeen: number;
  eventsProcessed: number;
  lessonsWritten: number;
  manualSkipped: number;
  alreadyDone: number;
  quarantined: { settlementId: string; positionId: number; reason: string }[];
  errors: { settlementId: string; positionId: number; error: string }[];
};

/** Consume pending settlement_outbox rows. Each event is marked
 *  'processed' ONLY after its lesson inserts commit; a crash or an
 *  error leaves the event pending for redelivery, and the unique
 *  key makes redelivery a no-op. One bad event never blocks the
 *  rest of the batch. */
export async function processSettlementOutbox(
  db: LessonDb,
  opts: { deferServers?: ReadonlySet<"forex" | "meme"> } = {},
): Promise<OutboxSummary> {
  const selfDefer = await frozenLessonServers(db);
  const defer = new Set<"forex" | "meme">([...(opts.deferServers ?? []), ...selfDefer]);
  const pending = await db.select().from(schema.settlementOutbox)
    .where(eq(schema.settlementOutbox.status, "pending")).orderBy(asc(schema.settlementOutbox.createdAt));
  const summary: OutboxSummary = {
    eventsSeen: pending.length, eventsProcessed: 0, lessonsWritten: 0,
    manualSkipped: 0, alreadyDone: 0, quarantined: [], errors: [],
  };
  for (const event of pending) {
    // §27 FIX-2 (R67-3/M07a): lessons for a frozen book are
    // deferred — the event stays pending for redelivery after
    // release, never written under freeze.
    if (defer.has(event.server === "meme" ? "meme" : "forex")) continue;
    const writer = event.server === "meme" ? writeMemeLessons : writeForexLessons;
    let result: LessonWriteResult;
    try {
      result = await writer(db, event.positionId);
    } catch (err) {
      summary.errors.push({ settlementId: event.settlementId, positionId: event.positionId, error: err instanceof Error ? err.message : String(err) });
      continue; // left pending for redelivery
    }
    if (result.reason === "frozen-deferred") {
      continue; // freeze engaged mid-batch: left pending for redelivery
    }
    if (result.reason === "decision-missing" || result.reason === "decision-unlinked") {
      summary.quarantined.push({ settlementId: event.settlementId, positionId: event.positionId, reason: result.reason === "decision-missing"
        ? "decision row missing for a decision-linked position — never fabricate lessons"
        : "decision linkage is not reciprocal (forged position_id link) — never fabricate lessons" });
      continue; // left pending, quarantined and reported
    }
    if (result.reason === "manual") summary.manualSkipped++;
    if (result.reason === "already-done") summary.alreadyDone++;
    summary.lessonsWritten += result.written;
    await db.update(schema.settlementOutbox).set({ status: "processed", processedAt: new Date() })
      .where(and(eq(schema.settlementOutbox.settlementId, event.settlementId), eq(schema.settlementOutbox.status, "pending")));
    summary.eventsProcessed++;
  }
  return summary;
}

/** Idempotent backfill: every real closed trade an agent took part
 *  in gets its lessons, including trades that settled before the
 *  outbox consumer existed. Shares the one writer with the consumer,
 *  so it can complete a settled decision's missing lessons and can
 *  never duplicate them. */
export async function backfillLessons(db: LessonDb, server: "forex" | "meme"): Promise<OutboxSummary> {
  const summary: OutboxSummary = {
    eventsSeen: 0, eventsProcessed: 0, lessonsWritten: 0,
    manualSkipped: 0, alreadyDone: 0, quarantined: [], errors: [],
  };
  if ((await frozenLessonServers(db)).has(server)) return summary;
  if (server === "forex") {
    const closed = await db.select({ id: schema.positions.id }).from(schema.positions)
      .where(eq(schema.positions.status, "closed")).orderBy(asc(schema.positions.id));
    summary.eventsSeen = closed.length;
    for (const row of closed) {
      try {
        const r = await writeForexLessons(db, row.id);
        if (r.reason === "manual") summary.manualSkipped++;
        else if (r.reason === "already-done") summary.alreadyDone++;
        else if (r.reason === "frozen-deferred") { /* freeze engaged mid-batch: deferred, not processed */ }
        else if (r.reason === "decision-missing" || r.reason === "decision-unlinked") summary.quarantined.push({ settlementId: "", positionId: row.id, reason: r.reason });
        else { summary.lessonsWritten += r.written; summary.eventsProcessed++; }
      } catch (err) {
        summary.errors.push({ settlementId: "", positionId: row.id, error: err instanceof Error ? err.message : String(err) });
      }
    }
  } else {
    const closed = await db.select({ id: schema.memePositions.id }).from(schema.memePositions)
      .where(eq(schema.memePositions.status, "closed")).orderBy(asc(schema.memePositions.id));
    summary.eventsSeen = closed.length;
    for (const row of closed) {
      try {
        const r = await writeMemeLessons(db, row.id);
        if (r.reason === "manual") summary.manualSkipped++;
        else if (r.reason === "already-done") summary.alreadyDone++;
        else if (r.reason === "frozen-deferred") { /* freeze engaged mid-batch: deferred, not processed */ }
        else if (r.reason === "decision-missing" || r.reason === "decision-unlinked") summary.quarantined.push({ settlementId: "", positionId: row.id, reason: r.reason });
        else { summary.lessonsWritten += r.written; summary.eventsProcessed++; }
      } catch (err) {
        summary.errors.push({ settlementId: "", positionId: row.id, error: err instanceof Error ? err.message : String(err) });
      }
    }
  }
  return summary;
}

/* ================= Historical restatement (unique-decision basis) =================
 * The original lesson rows stay visible as the inflated record;
 * this reports the restated counts beside them: live (non-superseded)
 * lessons, unique decisions covered, and per-pattern counts on the
 * unique-decision basis (one lesson per voting agent per decision). */

export type LessonRestatement = {
  originalRows: number;
  liveRows: number;
  supersededRows: number;
  uniqueDecisions: number;
  soloLessons: number;
  patterns: Record<string, { trades: number; wins: number; losses: number }>;
};

export async function restateLessons(db: LessonDb, server: "forex" | "meme"): Promise<LessonRestatement> {
  const table = server === "forex" ? schema.agentLessons : schema.memeAgentLessons;
  const rows = await db.select().from(table);
  const live = rows.filter((r) => r.superseded === 0);
  const decisions = new Set(live.filter((r) => r.decisionId !== null).map((r) => r.decisionId as number));
  const solo = live.filter((r) => r.decisionId === null).length;
  const patterns: Record<string, { trades: number; wins: number; losses: number }> = {};
  for (const r of live) {
    const p = patterns[r.patternKey] ?? { trades: 0, wins: 0, losses: 0 };
    // Pattern counts count endorsements (agent voted the trade's
    // direction) on the unique-decision basis; holds/opposing votes
    // are recorded as lessons but are not endorsements.
    if (r.agentVote === r.direction) {
      p.trades++;
      if (r.pnl > 0) p.wins++;
      else if (r.pnl < 0) p.losses++;
    }
    patterns[r.patternKey] = p;
  }
  return {
    originalRows: rows.length, liveRows: live.length,
    supersededRows: rows.length - live.length,
    uniqueDecisions: decisions.size, soloLessons: solo, patterns,
  };
}
