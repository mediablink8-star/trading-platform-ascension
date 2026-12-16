/**
 * Pre-registered paper-trial protocol + Gate B evaluation — Remediation
 * T-12 (Rev 2.2 §6, §9 Gate B).
 *
 * A trial is either:
 *   - SCREENING-ONLY: started with no protocol (protocol_hash NULL).
 *     The old verdict criteria apply (30+ trades, PF >= 1.20, Sharpe,
 *     drawdown) and the result can never be presented as Gate B proof.
 *   - PROTOCOL-LOCKED: started with a frozen protocol (protocol_json +
 *     protocol_hash recorded at creation). The protocol is the complete
 *     pre-registered evaluation contract: strategy identity, cost and
 *     execution model versions, minimum sample, minimum duration,
 *     thresholds, regime minima and the holdout requirement. It is
 *     immutable — changing any field requires a NEW trial; there is no
 *     edit path.
 *
 * Gate B parameters (100 unique trades, 6 months, regime minima 30
 * trades / 20 days, ER >= 0.30, 24-month reference window) are
 * PROPOSED values, pending owner approval. This module validates
 * structural completeness only; it does not assert the proposed
 * values are approved. A protocol carrying unapproved values is still
 * recorded verbatim, and gateBReport flags `parametersApproved:
 * false` so the result cannot be mistaken for an approved Gate B run.
 *
 * Gate B evaluation (evaluateGateB) is computed from UNIQUE trades
 * only (countUniqueTrades), AT-15 metrics (computeMetrics), the block
 * bootstrap (blockBootstrap: exactly D day-blocks, 10,000 replicates,
 * fixed recorded seed, undefined-PF replicates retained as null, 5%
 * instability flag) and regime classification (classifyRegime).
 * Criteria:
 *   B1  >= minUniqueTrades unique trades
 *   B2  duration >= minMonths months
 *   B3  PF >= threshold (undefined PF can never pass)
 *   B4  bootstrap lower bound excludes zero (conditional interval
 *       when undefined-PF replicates exist; unstable when >5% of
 *       replicates are undefined-PF)
 *   B5  survival in >= 2 regimes, each meeting its trade/day minima
 *   B6  untouched holdout evaluated exactly once for this locked
 *       strategy (evaluateHoldoutOnce seal)
 *   B7  multiple-testing disclosure (Bonferroni where applicable)
 * A trial passes Gate B only when every criterion passes.
 */
import { sha256Hex, stableStringify, computeMetrics, blockBootstrap, type ValidatedMetrics } from "./validation";

export interface TrialProtocolInput {
  server: "forex" | "meme";
  label: string;
  strategy: string;
  /** e.g. "trend/M15/12.5%/0.3 lots/SL30/TP60" — the locked strategy identity. */
  strategyIdentity: string;
  costModelVersion: string;
  executionModelVersion: string;
  minUniqueTrades: number;
  minMonths: number;
  pfThreshold: number;
  /** Minimum trades and days a regime must contain to count as survived. */
  regimeMinTrades: number;
  regimeMinDays: number;
  holdoutRequired: boolean;
  /** Historical (pre-protocol) combinations tested, disclosed separately from N. */
  historicalCombinationsTested: number;
  /** Combinations tested under this protocol (N for Bonferroni). */
  combinationsTested: number;
}

export interface TrialProtocol extends TrialProtocolInput {
  frozenAt: string;
}

/** PROPOSED Gate B parameters (Rev 2.2 §9) — NOT owner-approved.
 *  Recorded here so a protocol built from them is explicit about it. */
export const GATE_B_PROPOSED = {
  minUniqueTrades: 100,
  minMonths: 6,
  pfThreshold: 1.2,
  regimeMinTrades: 30,
  regimeMinDays: 20,
} as const;

export function validateProtocol(input: TrialProtocolInput): string[] {
  const errors: string[] = [];
  if (!input.label.trim()) errors.push("label is required");
  if (!input.strategyIdentity.trim()) errors.push("strategyIdentity is required");
  if (!input.costModelVersion.trim()) errors.push("costModelVersion is required");
  if (!input.executionModelVersion.trim()) errors.push("executionModelVersion is required");
  if (!Number.isInteger(input.minUniqueTrades) || input.minUniqueTrades < 1) errors.push("minUniqueTrades must be a positive integer");
  if (!(input.minMonths > 0)) errors.push("minMonths must be positive");
  if (!(input.pfThreshold > 0)) errors.push("pfThreshold must be positive");
  if (!Number.isInteger(input.regimeMinTrades) || input.regimeMinTrades < 1) errors.push("regimeMinTrades must be a positive integer");
  if (!Number.isInteger(input.regimeMinDays) || input.regimeMinDays < 1) errors.push("regimeMinDays must be a positive integer");
  if (!Number.isInteger(input.combinationsTested) || input.combinationsTested < 1) errors.push("combinationsTested must be a positive integer (N for Bonferroni)");
  if (!Number.isInteger(input.historicalCombinationsTested) || input.historicalCombinationsTested < 0) errors.push("historicalCombinationsTested must be a non-negative integer");
  return errors;
}

export function freezeProtocol(input: TrialProtocolInput, frozenAt = new Date()): { protocol: TrialProtocol; protocolJson: string; protocolHash: string } {
  const errors = validateProtocol(input);
  if (errors.length) throw new Error(`Invalid trial protocol: ${errors.join("; ")}`);
  const protocol: TrialProtocol = { ...input, frozenAt: frozenAt.toISOString() };
  const protocolJson = stableStringify(protocol);
  return { protocol, protocolJson, protocolHash: sha256Hex(protocolJson) };
}

export interface GateBTrade {
  pnl: number;
  /** ISO date (YYYY-MM-DD) of the trade's close, for day-blocks. */
  closeDate: string;
  /** Regime label from classifyRegime for the trade's period. */
  regime: string;
}

export interface GateBCriterion {
  id: string;
  label: string;
  ok: boolean;
  detail: string;
}

export interface GateBResult {
  passed: boolean;
  criteria: GateBCriterion[];
  uniqueTrades: number;
  metrics: ValidatedMetrics;
  bootstrap: ReturnType<typeof blockBootstrap>;
  bonferroniConfidence: number;
  regimesSurvived: string[];
}

/**
 * Evaluate Gate B for one locked strategy from its UNIQUE closed
 * trades. `startingBalance` is the trial's start equity (ruin
 * truncation applies per AT-15). `holdout` describes the sealed
 * holdout evaluation: { evaluated: boolean, passed: boolean } — a
 * trial with holdoutRequired=true and no single sealed evaluation
 * fails B6. `parametersApproved` records whether the owner approved
 * the protocol's numeric parameters; when false the result is
 * reported with that flag and can never count as an approved Gate B
 * pass even if every criterion is green.
 */
export function evaluateGateB(args: {
  protocol: TrialProtocol;
  trades: GateBTrade[];
  startingBalance: number;
  monthsElapsed: number;
  bootstrapSeed: number;
  holdout: { evaluated: boolean; passed: boolean };
  parametersApproved: boolean;
}): GateBResult {
  const { protocol, trades, startingBalance, monthsElapsed, bootstrapSeed, holdout, parametersApproved } = args;
  const criteria: GateBCriterion[] = [];
  // Callers pass one row per UNIQUE closed trade (deduped upstream by
  // position id via countUniqueTrades); the row count IS the unique
  // trade count.
  const uniqueTrades = trades.length;
  const pnls = trades.map((t) => t.pnl);
  const metrics = computeMetrics(pnls, startingBalance);
  // Block bootstrap over the trades themselves (one BootstrapTrade per
  // unique closed trade, day = close date): exactly D day-blocks,
  // 10,000 replicates, fixed recorded seed (validation.ts).
  const bootstrapTrades = trades.map((t) => ({ day: t.closeDate, pnl: t.pnl }));
  const bootstrap = bootstrapTrades.length > 0
    ? blockBootstrap(bootstrapTrades, { seed: bootstrapSeed })
    : blockBootstrap([{ day: "1970-01-01", pnl: 0 }], { seed: bootstrapSeed });
  const N = Math.max(1, protocol.combinationsTested);
  const bonferroniConfidence = 1 - 0.05 / N;

  criteria.push({
    id: "B1", label: `At least ${protocol.minUniqueTrades} unique trades`,
    ok: uniqueTrades >= protocol.minUniqueTrades,
    detail: `${uniqueTrades} unique trades (minimum ${protocol.minUniqueTrades})`,
  });
  criteria.push({
    id: "B2", label: `At least ${protocol.minMonths} months elapsed`,
    ok: monthsElapsed >= protocol.minMonths,
    detail: `${monthsElapsed} months elapsed (minimum ${protocol.minMonths})`,
  });
  criteria.push({
    id: "B3", label: `Profit factor >= ${protocol.pfThreshold}`,
    ok: metrics.profitFactor != null && metrics.profitFactor >= protocol.pfThreshold,
    detail: metrics.profitFactor == null ? "Profit factor undefined (no gross loss — cannot satisfy a PF threshold)" : `PF ${metrics.profitFactor} (threshold ${protocol.pfThreshold})`,
  });
  // B4 uses the EXPECTANCY bootstrap interval: its lower bound must
  // exclude zero. The PF interval is reported alongside; when >5% of
  // replicates have undefined PF the result is flagged unstable and
  // the PF interval is conditional (undefined-PF replicates excluded).
  const lowerExcludesZero = bootstrap.expectancy.lower != null && bootstrap.expectancy.lower > 0;
  criteria.push({
    id: "B4", label: "Block-bootstrap expectancy lower bound excludes zero",
    ok: lowerExcludesZero && !bootstrap.profitFactor.unstable,
    detail: bootstrap.profitFactor.unstable
      ? `Bootstrap unstable: ${bootstrap.profitFactor.undefinedPct}% of replicates have undefined PF (>5%) — interval not trustworthy`
      : bootstrap.expectancy.lower == null
        ? "Bootstrap expectancy lower bound undefined"
        : `Bootstrap expectancy 95% CI [${bootstrap.expectancy.lower}, ${bootstrap.expectancy.upper}] · PF 95% CI [${bootstrap.profitFactor.lower}, ${bootstrap.profitFactor.upper}]${bootstrap.profitFactor.conditionalLabel ? ` (${bootstrap.profitFactor.conditionalLabel})` : ""}`,
  });
  const regimeCounts = new Map<string, { trades: number; days: Set<string> }>();
  for (const t of trades) {
    const c = regimeCounts.get(t.regime) ?? { trades: 0, days: new Set<string>() };
    c.trades++;
    c.days.add(t.closeDate);
    regimeCounts.set(t.regime, c);
  }
  const survived = [...regimeCounts.entries()]
    .filter(([, c]) => c.trades >= protocol.regimeMinTrades && c.days.size >= protocol.regimeMinDays)
    .map(([r]) => r);
  criteria.push({
    id: "B5", label: `Survival in at least 2 regimes (>= ${protocol.regimeMinTrades} trades, >= ${protocol.regimeMinDays} days each)`,
    ok: survived.length >= 2,
    detail: survived.length ? `Survived in: ${survived.join(", ")}` : `No regime met the minima (regimes seen: ${[...regimeCounts.keys()].join(", ") || "none"})`,
  });
  criteria.push({
    id: "B6", label: "Untouched holdout evaluated exactly once",
    ok: !protocol.holdoutRequired || (holdout.evaluated && holdout.passed),
    detail: !protocol.holdoutRequired
      ? "Holdout not required by this protocol (screening protocol)"
      : holdout.evaluated
        ? holdout.passed ? "Holdout evaluated once and passed" : "Holdout evaluated once and FAILED"
        : "Holdout not evaluated — Gate B cannot pass",
  });
  criteria.push({
    id: "B7", label: "Multiple-testing disclosure (Bonferroni)",
    ok: true,
    detail: `N=${protocol.combinationsTested} combinations tested under this protocol (Bonferroni confidence ${bonferroniConfidence.toFixed(4)}); ${protocol.historicalCombinationsTested} historical combinations disclosed separately and NOT counted in N`,
  });
  const passed = criteria.every((c) => c.ok) && parametersApproved;
  if (!parametersApproved) {
    criteria.push({
      id: "B0", label: "Protocol parameters owner-approved",
      ok: false,
      detail: "Gate B numeric parameters (100 trades / 6 months / regime minima) are PROPOSED and pending owner approval — this evaluation is a mechanism check only, not an approved Gate B pass",
    });
  }
  return { passed, criteria, uniqueTrades, metrics, bootstrap, bonferroniConfidence, regimesSurvived: survived };
}
