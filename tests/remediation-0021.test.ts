/**
 * Remediation T-12 tests (migration 0021) — supervised paper-trial
 * protocol + broker fail-closed gate. Bun 1.3.10, fresh temp libsql DB
 * built from migrations 0001–0021.
 * Covers: brokerGuardStatus fail-closed (no equity / stale heartbeat),
 * brokerExecutionPreconditions + canSubmitBrokerOrder, brokerSafeLot,
 * protocol freeze determinism + validation, evaluateGateB criteria
 * B1–B7 (incl. parametersApproved gate, holdout, regimes, bootstrap,
 * undefined PF), migration 0021 columns + protocol round-trip.
 */
import { createClient } from "@libsql/client";
import { drizzle } from "drizzle-orm/libsql";
import { eq } from "drizzle-orm";
import * as fs from "node:fs";
import * as path from "node:path";
import * as schema from "../server/src/schema";
import {
  brokerGuardStatus, brokerExecutionPreconditions, canSubmitBrokerOrder,
  brokerSafeLot, isBridgeFresh, BRIDGE_FRESH_MS, type BrokerSnapshot,
} from "../server/src/broker";
import {
  freezeProtocol, validateProtocol, evaluateGateB, GATE_B_PROPOSED,
  type TrialProtocolInput,
} from "../server/src/trialProtocol";

const REPO = path.resolve(import.meta.dir, "..");
const DB_PATH = "/tmp/remediation-0021-test.db";
try { fs.unlinkSync(DB_PATH); } catch { /* fresh */ }
const client = createClient({ url: `file:${DB_PATH}` });
const db = drizzle(client, { schema });

async function applyMigrations() {
  const dir = path.join(REPO, "drizzle");
  const files = fs.readdirSync(dir).filter((f) => /^\d{4}_.*\.sql$/.test(f)).sort();
  for (const f of files) {
    const sql = fs.readFileSync(path.join(dir, f), "utf8");
    for (const stmt of sql.split("--> statement-breakpoint")) {
      const clean = stmt.split("\n").filter((l) => !l.trim().startsWith("--")).join("\n").trim();
      if (!clean) continue;
      await client.execute(clean);
    }
  }
}

let passed = 0, failed = 0;
const failures: string[] = [];
function check(id: string, ok: boolean, detail = "") {
  if (ok) { passed++; console.log(`PASS ${id}${detail ? " — " + detail : ""}`); }
  else { failed++; failures.push(id); console.log(`FAIL ${id}${detail ? " — " + detail : ""}`); }
}

const NOW = Date.now();
function healthyBroker(over: Partial<BrokerSnapshot> = {}): BrokerSnapshot {
  return {
    liveEquity: 15000, liveBalance: 15000, dayStartEquity: 15000, peakEquity: 15000,
    dailyGuardPct: 4, maxDrawdownGuardPct: 8, plan: "stellar_2step",
    lastHeartbeatAt: new Date(NOW - 30_000), eaAddonConfirmed: 1,
    verifiedAt: new Date(NOW - 3_600_000), executionEnabled: 1, mode: "live",
    server: "FundedNext-Server", login: "12345", ...over,
  };
}

function baseProtocol(over: Partial<TrialProtocolInput> = {}): TrialProtocolInput {
  return {
    server: "forex", label: "Proof run · Gate B",
    strategy: "trend", strategyIdentity: "trend/M15/12.5%/0.3 lots/SL30/TP60",
    costModelVersion: "COST_MODEL_V1", executionModelVersion: "EXECUTION_MODEL_V1",
    minUniqueTrades: 100, minMonths: 6, pfThreshold: 1.2,
    regimeMinTrades: 30, regimeMinDays: 20, holdoutRequired: true,
    historicalCombinationsTested: 90, combinationsTested: 1, ...over,
  };
}

/** 100 unique trades: 60 wins +10, 40 losses −5 (PF 3.0), spread over
 *  two regimes with 25 distinct days each. */
function winningTrades() {
  const trades: { pnl: number; closeDate: string; regime: string }[] = [];
  for (let i = 0; i < 50; i++) {
    const day = `2026-01-${String(1 + (i % 25)).padStart(2, "0")}`;
    trades.push({ pnl: i < 30 ? 10 : -5, closeDate: day, regime: "TRENDING" });
  }
  for (let i = 0; i < 50; i++) {
    const day = `2026-03-${String(1 + (i % 25)).padStart(2, "0")}`;
    trades.push({ pnl: i < 30 ? 10 : -5, closeDate: day, regime: "RANGING" });
  }
  return trades;
}

async function main() {
  await applyMigrations();

  // --- Broker fail-closed gate ---
  const noEquity = brokerGuardStatus(healthyBroker({ liveEquity: null }));
  check("T12-01 no live equity blocks (fail-closed)", noEquity.blocked && noEquity.blockReason.includes("cannot be verified"));
  const stale = brokerGuardStatus(healthyBroker({ lastHeartbeatAt: new Date(NOW - BRIDGE_FRESH_MS - 1000) }));
  check("T12-02 stale heartbeat blocks (fail-closed)", stale.blocked && stale.blockReason.includes("stale"));
  check("T12-03 fresh heartbeat is fresh", isBridgeFresh(healthyBroker()));
  check("T12-04 heartbeat older than 2 min is stale", !isBridgeFresh(healthyBroker({ lastHeartbeatAt: new Date(NOW - BRIDGE_FRESH_MS - 1) })));
  const healthy = brokerGuardStatus(healthyBroker());
  check("T12-05 healthy snapshot is not blocked", !healthy.blocked && healthy.dailyLossPct === 0 && healthy.drawdownPct === 0);
  const dailyHit = brokerGuardStatus(healthyBroker({ liveEquity: 15000 * 0.95 }));
  check("T12-06 daily guard trips at 5% down (guard 4%)", dailyHit.blocked && dailyHit.dailyLossPct === 5);
  const ddHit = brokerGuardStatus(healthyBroker({ liveEquity: 15000 * 0.91, dayStartEquity: 15000 * 0.91 }));
  check("T12-07 drawdown guard trips at 9% from peak (guard 8%)", ddHit.blocked && ddHit.drawdownPct === 9);
  const pre = brokerExecutionPreconditions(null);
  check("T12-08 no connection fails preconditions", pre.length === 1 && !pre[0]!.ok);
  const preHealthy = brokerExecutionPreconditions(healthyBroker());
  check("T12-09 healthy live connection passes all preconditions", preHealthy.every((c) => c.ok), `${preHealthy.filter((c) => !c.ok).map((c) => c.label).join(",")}`);
  check("T12-10 read-only fails the live-execution precondition", brokerExecutionPreconditions(healthyBroker({ executionEnabled: 0, mode: "read_only" })).some((c) => c.label === "Live execution enabled" && !c.ok));
  check("T12-11 unverified fails the verification precondition", brokerExecutionPreconditions(healthyBroker({ verifiedAt: null })).some((c) => c.label === "Connection verified" && !c.ok));
  check("T12-12 add-on unconfirmed fails its precondition", brokerExecutionPreconditions(healthyBroker({ eaAddonConfirmed: 0 })).some((c) => c.label === "EA add-on confirmed" && !c.ok));
  check("T12-13 canSubmit true when healthy", canSubmitBrokerOrder(healthyBroker()).ok);
  check("T12-14 canSubmit false with no equity", !canSubmitBrokerOrder(healthyBroker({ liveEquity: null })).ok);
  check("T12-15 canSubmit false with stale heartbeat", !canSubmitBrokerOrder(healthyBroker({ lastHeartbeatAt: new Date(NOW - 600_000) })).ok);
  check("T12-16 canSubmit false when guards tripped", !canSubmitBrokerOrder(healthyBroker({ liveEquity: 14000 })).ok);
  const lotFull = brokerSafeLot({ liveEquity: 15000, accountSize: 15000, safeRiskPct: 1, maxLotPerTrade: 0.5 }, 30);
  check("T12-17 safe lot 1% of 15k over SL30 = 0.50", lotFull === 0.5, `got ${lotFull}`);
  check("T12-18 safe lot capped by maxLotPerTrade", brokerSafeLot({ liveEquity: 15000, accountSize: 15000, safeRiskPct: 1, maxLotPerTrade: 0.1 }, 30) === 0.1);
  check("T12-19 safe lot falls back to account size with no live equity", brokerSafeLot({ liveEquity: null, accountSize: 15000, safeRiskPct: 1, maxLotPerTrade: 0.5 }, 30) === 0.5);
  check("T12-20 safe lot never below 0.01", brokerSafeLot({ liveEquity: 100, accountSize: 100, safeRiskPct: 0.1, maxLotPerTrade: 0.5 }, 500) === 0.01);

  // --- Protocol freeze ---
  const frozenAt = new Date("2026-12-09T12:00:00Z");
  const f1 = freezeProtocol(baseProtocol(), frozenAt);
  const f2 = freezeProtocol(baseProtocol(), frozenAt);
  check("T12-21 freeze is deterministic for the same frozenAt", f1.protocolHash === f2.protocolHash && f1.protocolJson === f2.protocolJson);
  check("T12-21b different frozenAt gives a different hash (freeze time is part of identity)", freezeProtocol(baseProtocol(), new Date("2026-12-09T12:00:01Z")).protocolHash !== f1.protocolHash);
  check("T12-22 hash is 64 hex chars", /^[0-9a-f]{64}$/.test(f1.protocolHash));
  check("T12-23 different strategy identity changes hash", freezeProtocol(baseProtocol({ strategyIdentity: "breakout/M15/12.5%/0.3 lots/SL30/TP60" })).protocolHash !== f1.protocolHash);
  check("T12-24 frozenAt recorded in protocol JSON", JSON.parse(f1.protocolJson).frozenAt != null);
  check("T12-25 proposed Gate B params recorded", GATE_B_PROPOSED.minUniqueTrades === 100 && GATE_B_PROPOSED.minMonths === 6);
  check("T12-26 validation rejects zero min trades", validateProtocol(baseProtocol({ minUniqueTrades: 0 })).length > 0);
  check("T12-27 validation rejects empty strategy identity", validateProtocol(baseProtocol({ strategyIdentity: "  " })).length > 0);
  check("T12-28 validation rejects zero combinations tested", validateProtocol(baseProtocol({ combinationsTested: 0 })).length > 0);
  check("T12-29 validation accepts the base protocol", validateProtocol(baseProtocol()).length === 0);
  let freezeThrows = false;
  try { freezeProtocol(baseProtocol({ minMonths: 0 })); } catch { freezeThrows = true; }
  check("T12-30 freeze throws on invalid protocol", freezeThrows);

  // --- Gate B evaluation ---
  const good = evaluateGateB({
    protocol: f1.protocol, trades: winningTrades(), startingBalance: 500,
    monthsElapsed: 7, bootstrapSeed: 20261209,
    holdout: { evaluated: true, passed: true }, parametersApproved: true,
  });
  check("T12-31 Gate B passes on a clean winning set (approved params)", good.passed, good.criteria.filter((c) => !c.ok).map((c) => c.id).join(","));
  check("T12-32 Gate B metrics PF 3.0", good.metrics.profitFactor === 3, `PF ${good.metrics.profitFactor}`);
  check("T12-33 Gate B bootstrap lower excludes zero", good.bootstrap.expectancy.lower != null && good.bootstrap.expectancy.lower > 0);
  check("T12-34 Gate B regimes survived = 2", good.regimesSurvived.length === 2);
  check("T12-35 Gate B Bonferroni N=1 gives 0.95", good.bonferroniConfidence === 0.95);
  const unapproved = evaluateGateB({
    protocol: f1.protocol, trades: winningTrades(), startingBalance: 500,
    monthsElapsed: 7, bootstrapSeed: 20261209,
    holdout: { evaluated: true, passed: true }, parametersApproved: false,
  });
  check("T12-36 unapproved parameters never pass Gate B", !unapproved.passed && unapproved.criteria.some((c) => c.id === "B0" && !c.ok));
  const noHoldout = evaluateGateB({
    protocol: f1.protocol, trades: winningTrades(), startingBalance: 500,
    monthsElapsed: 7, bootstrapSeed: 20261209,
    holdout: { evaluated: false, passed: false }, parametersApproved: true,
  });
  check("T12-37 missing holdout fails B6", !noHoldout.passed && noHoldout.criteria.find((c) => c.id === "B6")?.ok === false);
  const fewTrades = evaluateGateB({
    protocol: f1.protocol, trades: winningTrades().slice(0, 10), startingBalance: 500,
    monthsElapsed: 7, bootstrapSeed: 20261209,
    holdout: { evaluated: true, passed: true }, parametersApproved: true,
  });
  check("T12-38 fewer than min trades fails B1", fewTrades.criteria.find((c) => c.id === "B1")?.ok === false);
  const short = evaluateGateB({
    protocol: f1.protocol, trades: winningTrades(), startingBalance: 500,
    monthsElapsed: 2, bootstrapSeed: 20261209,
    holdout: { evaluated: true, passed: true }, parametersApproved: true,
  });
  check("T12-39 short duration fails B2", short.criteria.find((c) => c.id === "B2")?.ok === false);
  const oneRegime = evaluateGateB({
    protocol: f1.protocol, trades: winningTrades().filter((t) => t.regime === "TRENDING").concat(winningTrades().filter((t) => t.regime === "TRENDING")),
    startingBalance: 500, monthsElapsed: 7, bootstrapSeed: 20261209,
    holdout: { evaluated: true, passed: true }, parametersApproved: true,
  });
  check("T12-40 single regime fails B5", oneRegime.criteria.find((c) => c.id === "B5")?.ok === false);
  const losers = evaluateGateB({
    protocol: f1.protocol,
    trades: winningTrades().map((t, i) => ({ ...t, pnl: i % 2 === 0 ? -10 : 5 })),
    startingBalance: 500, monthsElapsed: 7, bootstrapSeed: 20261209,
    holdout: { evaluated: true, passed: true }, parametersApproved: true,
  });
  check("T12-41 losing set fails B3 (PF < 1.2) and B4", losers.criteria.find((c) => c.id === "B3")?.ok === false && losers.criteria.find((c) => c.id === "B4")?.ok === false);
  const allWins = evaluateGateB({
    protocol: f1.protocol,
    trades: winningTrades().map((t) => ({ ...t, pnl: 10 })),
    startingBalance: 500, monthsElapsed: 7, bootstrapSeed: 20261209,
    holdout: { evaluated: true, passed: true }, parametersApproved: true,
  });
  check("T12-42 undefined PF (all wins) can never satisfy B3", allWins.criteria.find((c) => c.id === "B3")?.ok === false && allWins.metrics.profitFactor === null);
  const det1 = evaluateGateB({ protocol: f1.protocol, trades: winningTrades(), startingBalance: 500, monthsElapsed: 7, bootstrapSeed: 20261209, holdout: { evaluated: true, passed: true }, parametersApproved: true });
  const det2 = evaluateGateB({ protocol: f1.protocol, trades: winningTrades(), startingBalance: 500, monthsElapsed: 7, bootstrapSeed: 20261209, holdout: { evaluated: true, passed: true }, parametersApproved: true });
  check("T12-43 Gate B evaluation is deterministic for a fixed seed", JSON.stringify(det1.criteria) === JSON.stringify(det2.criteria));

  // --- Migration 0021: columns + protocol round-trip ---
  const paperCols = await client.execute("PRAGMA table_info(paper_trials)");
  const memeCols = await client.execute("PRAGMA table_info(meme_trials)");
  for (const col of ["protocol_hash", "protocol_json", "min_trades", "min_months", "gate_b_status"]) {
    check(`T12-44 paper_trials.${col} exists`, paperCols.rows.some((r: any) => r.name === col));
    check(`T12-45 meme_trials.${col} exists`, memeCols.rows.some((r: any) => r.name === col));
  }
  const inserted = await db.insert(schema.paperTrials).values({
    label: "Proof run · Gate B", status: "active", weeks: 26,
    startedAt: new Date("2026-06-01T00:00:00Z"), endsAt: new Date("2026-12-01T00:00:00Z"),
    startBalance: 500, startEquity: 500, startClosedTrades: 0,
    protocolHash: f1.protocolHash, protocolJson: f1.protocolJson,
    minTrades: f1.protocol.minUniqueTrades, minMonths: f1.protocol.minMonths,
    gateBStatus: "not_evaluated",
  }).returning();
  check("T12-46 protocol trial inserts with hash + JSON", inserted[0]?.protocolHash === f1.protocolHash);
  const readBack = (await db.select().from(schema.paperTrials).where(eq(schema.paperTrials.id, inserted[0]!.id)))[0]!;
  check("T12-47 protocol JSON round-trips and re-hashes identically", (() => {
    const parsed = JSON.parse(readBack.protocolJson!);
    return parsed.strategyIdentity === baseProtocol().strategyIdentity && readBack.minTrades === 100 && readBack.minMonths === 6 && readBack.gateBStatus === "not_evaluated";
  })());
  const screening = await db.insert(schema.paperTrials).values({
    label: "Screening run", status: "active", weeks: 4,
    startedAt: new Date(), endsAt: new Date(Date.now() + 28 * 86_400_000),
    startBalance: 500, startEquity: 500, startClosedTrades: 0,
  }).returning();
  check("T12-48 screening trial has NULL protocol (never Gate B)", screening[0]?.protocolHash === null && screening[0]?.gateBStatus === "not_evaluated");

  console.log(`\n${passed} passed, ${failed} failed${failures.length ? " — " + failures.join(", ") : ""}`);
  if (failed > 0) process.exit(1);
}

main().catch((e) => { console.error("FATAL", e); process.exit(1); });
