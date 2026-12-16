/**
 * Validation rebuild — Remediation T-09 (Rev 2.2 + C-6/C-8.7, AT-14/AT-15)
 * and Gate B statistics — Rev 2.2 §9.1/§9.2/§9.3 as corrected by C-4/C-5
 * (T-12 evaluation functions; the trial/broker actions that call them
 * live in actions.ts).
 *
 * Contents:
 *  - Dataset manifests: complete experiment identity (C-8.7), canonical
 *    bar serialisation, SHA-256 dataset/partition/manifest hashes,
 *    missing/duplicate-bar accounting. A manifest with any UNKNOWN or
 *    missing field means the run was NOT EXECUTED — no result from it
 *    may be reported, even informally.
 *  - AT-15 metrics (computeMetrics): the normative metric definitions.
 *    Undefined metrics are null — never 0, never 99, never infinity.
 *    Ruin truncates the series; non-finite inputs throw.
 *  - True walk-forward selection (runWalkForward): parameters are
 *    selected on folds strictly before the test fold and tested once
 *    on it. Holdout bars are never read by selection or validation;
 *    evaluateHoldoutOnce enforces the single-evaluation seal.
 *  - Shared cost / execution model versions (COST_MODEL_V1 /
 *    EXECUTION_MODEL_V1) — the same model backtest, optimizer and
 *    forward reporting must use (REM-16).
 *  - Gate B: day-block bootstrap (exactly D blocks, 10,000 replicates,
 *    fixed seed, undefined-PF replicates retained as null, 5%
 *    instability flag), regime classification (RV20, efficiency ratio
 *    >= 0.30, frozen terciles from a 24-month pre-evaluation reference),
 *    Bonferroni adjustment, unique-trade accounting.
 *
 * Historical note (final-review correction, plan §24): the Dec 8 2026
 * optimizer results (90 combos, 6 survivors) are selection-contaminated
 * historical/pre-rebuild data. They are NEVER an untouched holdout. A
 * genuine holdout is only data that did not exist or was never loaded
 * before the T-09 dataset freeze. No boundary dates, hashes or
 * universes are invented in this module: until datasets are frozen at
 * pre-registration every such value is UNKNOWN and AT-14 is NOT
 * EXECUTED.
 *
 * Owner decisions NOT made here (PENDING OWNER APPROVAL, never
 * defaulted): Gate B trial parameters (100 trades / 6 months are
 * PROPOSED thresholds), regime minima (30 trades / 20 days), ER
 * threshold 0.30, 24-month reference window, provenance threshold,
 * applySurvivor enablement (see actions.ts gate).
 */
import { createHash } from "node:crypto";

/* ================= Shared cost / execution model =================
 * COST_MODEL_V1 (recorded in every manifest; a run using a different
 * cost model is a different experiment, C-6):
 *  - spread on BOTH sides, from the pair's configured spreadPips
 *    (entry: buy pays ask / sell receives bid; exit: the closing
 *    trade pays the spread again). runBacktestOnBars applies this.
 *  - commission: $0.00 per lot — the paper model charges no
 *    commission. Recorded as an explicit 0, never omitted.
 *  - slippage: 0 pips inside the bar replay — a daily/hourly bar
 *    cannot observe fill slippage. Live slippage is recorded per
 *    close by T-07 and must be reported alongside, never folded in
 *    silently.
 * EXECUTION_MODEL_V1: bar-execution assumptions — signal at bar i
 * uses closes up to i only (no look-ahead); entry at the signal
 * bar's close; exits checked on bar highs/lows with the stop
 * checked first when both are inside one bar (conservative);
 * forced close at the final bar; one open position per pair.
 * Bar resolution is the live decision timeframe's aggregation only
 * where the manifest says so; the 1d-vs-5m discrepancy is resolved
 * by recording the validation timeframe per instrument in the
 * manifest (plan T-09 field 5(3)). */
export const COST_MODEL_VERSION = "cost-model-v1";
export const COST_MODEL_V1 = {
  version: COST_MODEL_VERSION,
  spreadBothSides: true,
  spreadSource: "pair spreadPips (instruments/PAIRS config)",
  commissionPerLotUsd: 0,
  slippagePipsInBarReplay: 0,
  slippageNote: "Bar replay cannot observe fill slippage; live slippage is recorded per close (T-07) and reported alongside.",
} as const;
export const EXECUTION_MODEL_VERSION = "execution-model-v1";
export const EXECUTION_MODEL_V1 = {
  version: EXECUTION_MODEL_VERSION,
  lookahead: "none — signal at bar i uses closes up to and including i",
  entry: "signal bar close, spread-adjusted",
  exitCheck: "bar high/low; stop checked before target when both inside one bar",
  forcedClose: "final bar close",
  maxOpenPerInstrument: 1,
} as const;

/* ================= Canonical form + hashing ================= */

export function sha256Hex(input: string): string {
  return createHash("sha256").update(input, "utf8").digest("hex");
}

/** Deterministic JSON: object keys sorted recursively, so the same
 *  value always hashes to the same bytes regardless of insertion order. */
export function stableStringify(value: unknown): string {
  if (value === null || typeof value !== "object") return JSON.stringify(value) ?? "null";
  if (Array.isArray(value)) return `[${value.map(stableStringify).join(",")}]`;
  const obj = value as Record<string, unknown>;
  return `{${Object.keys(obj).sort().map((k) => `${JSON.stringify(k)}:${stableStringify(obj[k])}`).join(",")}}`;
}

export type Bar = { instrument: string; ts: number; open: number; high: number; low: number; close: number };

/** Canonical bar serialisation (C-8.7): sort key (instrument, then bar
 *  open timestamp ascending); one JSON object per line; numbers via
 *  JSON.stringify (decimal representation fixed); LF line endings;
 *  UTF-8. The same bars always serialise to the same bytes. */
export function canonicalBars(bars: Bar[]): string {
  const sorted = [...bars].sort((a, b) =>
    a.instrument === b.instrument ? a.ts - b.ts : a.instrument < b.instrument ? -1 : 1);
  return sorted.map((b) => JSON.stringify({
    instrument: b.instrument, ts: b.ts, open: b.open, high: b.high, low: b.low, close: b.close,
  })).join("\n") + (sorted.length ? "\n" : "");
}

export function hashDataset(bars: Bar[]): string {
  return sha256Hex(canonicalBars(bars));
}

/* ================= Dataset manifest (C-6 / C-8.7) ================= */

export type ManifestPartition = { startMs: number; endMs: number; startIso: string; endIso: string };
export type DatasetManifest = {
  version: string;
  server: string;
  universe: string[];
  timeframes: Record<string, string>;
  partitions: { training: ManifestPartition; walkForward: ManifestPartition; holdout: ManifestPartition };
  missingBarRule: string;
  missingBars: { count: number; locations: string[] };
  duplicateBarRule: string;
  duplicateBars: { count: number; resolution: string };
  timezone: string;
  timestampConvention: string;
  dstHandling: string;
  source: Record<string, { source: string; retrievedAt: string; revision: string }>;
  rawResponseRef: string;
  canonicalOrdering: string;
  fileFormat: string;
  encoding: string;
  decimalRepresentation: string;
  lineEnding: string;
  datasetHash: string;
  partitionHashes: { training: string; walkForward: string; holdout: string };
  codeHash: string;
  codeVersion: string;
  costModelVersion: string;
  costModelParams: Record<string, unknown>;
  executionModelVersion: string;
  executionModelParams: Record<string, unknown>;
};

export const MANIFEST_FIELDS: (keyof DatasetManifest)[] = [
  "version", "server", "universe", "timeframes", "partitions",
  "missingBarRule", "missingBars", "duplicateBarRule", "duplicateBars",
  "timezone", "timestampConvention", "dstHandling", "source",
  "rawResponseRef", "canonicalOrdering", "fileFormat", "encoding",
  "decimalRepresentation", "lineEnding", "datasetHash", "partitionHashes",
  "codeHash", "codeVersion", "costModelVersion", "costModelParams",
  "executionModelVersion", "executionModelParams",
];

function isUnknown(value: unknown): boolean {
  if (value === undefined || value === null) return true;
  if (typeof value === "string") return value.trim() === "" || value.trim().toUpperCase() === "UNKNOWN";
  if (Array.isArray(value)) return value.length === 0;
  if (typeof value === "object") return Object.keys(value as Record<string, unknown>).length === 0;
  return false;
}

/** A manifest with any UNKNOWN or missing field means the run was NOT
 *  EXECUTED (C-8.7). Returns the list of offending fields; empty means
 *  the manifest is complete. Partition boundaries must also be
 *  contiguous, non-overlapping and chronologically ordered, with the
 *  bar containing a boundary instant belonging to the later partition. */
export function validateManifest(manifest: Partial<DatasetManifest>): { ok: boolean; unknownFields: string[]; errors: string[] } {
  const unknownFields: string[] = [];
  const errors: string[] = [];
  for (const f of MANIFEST_FIELDS) {
    if (isUnknown((manifest as Record<string, unknown>)[f])) unknownFields.push(f);
  }
  const p = manifest.partitions;
  if (p && !isUnknown(p)) {
    const { training, walkForward, holdout } = p;
    if (!(training.startMs < training.endMs && training.endMs === walkForward.startMs &&
      walkForward.startMs < walkForward.endMs && walkForward.endMs === holdout.startMs &&
      holdout.startMs < holdout.endMs)) {
      errors.push("partitions must be contiguous, non-overlapping and chronologically ordered: [T0,T1)/[T1,T2)/[T2,T3)");
    }
  }
  if (manifest.datasetHash && manifest.partitionHashes && !isUnknown(manifest.partitionHashes)) {
    // The full hash must be over the same canonical form as the
    // partitions; recomputation is the caller's M1 check, not a
    // field-presence check — nothing to verify from the manifest alone.
  }
  return { ok: unknownFields.length === 0 && errors.length === 0, unknownFields, errors };
}

export function manifestHash(manifest: DatasetManifest): string {
  return sha256Hex(stableStringify(manifest));
}

/** AT-14-M3 refusal: a run whose manifest contains an UNKNOWN or
 *  missing field is NOT EXECUTED — this throws before any backtest
 *  computation occurs. Call it at the top of every validation run. */
export function assertManifestExecutable(manifest: Partial<DatasetManifest>): DatasetManifest {
  const v = validateManifest(manifest);
  if (!v.ok) {
    const reasons = [...v.unknownFields.map((f) => `UNKNOWN/missing field: ${f}`), ...v.errors];
    throw new Error(`Dataset manifest incomplete — run NOT EXECUTED (C-8.7): ${reasons.join("; ")}`);
  }
  return manifest as DatasetManifest;
}

/** Split bars into the C-6 partitions. The bar containing a boundary
 *  instant belongs to the LATER partition (no boundary leakage). */
export function partitionBars(bars: Bar[], partitions: DatasetManifest["partitions"]): {
  training: Bar[]; walkForward: Bar[]; holdout: Bar[];
} {
  const inRange = (b: Bar, p: ManifestPartition) => b.ts >= p.startMs && b.ts < p.endMs;
  return {
    training: bars.filter((b) => inRange(b, partitions.training)),
    walkForward: bars.filter((b) => inRange(b, partitions.walkForward)),
    holdout: bars.filter((b) => inRange(b, partitions.holdout)),
  };
}

export type BarIssueReport = {
  totalBars: number;
  duplicateBars: number;
  duplicateKeys: string[];
  missingBars: number;
  missingTimestamps: number[];
};

/** Independent recount (AT-14-M4): duplicates are two bars with the
 *  same (instrument, ts); missing bars are expected timestamps with
 *  no bar. The expected calendar is supplied by the caller (the
 *  manifest's expected bar calendar per instrument) — this function
 *  never invents a calendar. No forward-fill, back-fill or
 *  interpolation anywhere: missing bars are reported, not filled. */
export function recountBars(bars: Bar[], expectedTimestampsByInstrument: Record<string, number[]>): BarIssueReport {
  const seen = new Map<string, number>();
  const duplicateKeys: string[] = [];
  for (const b of bars) {
    const k = `${b.instrument}|${b.ts}`;
    const n = (seen.get(k) ?? 0) + 1;
    seen.set(k, n);
    if (n === 2) duplicateKeys.push(k);
  }
  let missing = 0;
  const missingTimestamps: number[] = [];
  for (const [instrument, expected] of Object.entries(expectedTimestampsByInstrument)) {
    const have = new Set(bars.filter((b) => b.instrument === instrument).map((b) => b.ts));
    for (const ts of expected) {
      if (!have.has(ts)) { missing++; missingTimestamps.push(ts); }
    }
  }
  return {
    totalBars: bars.length,
    duplicateBars: duplicateKeys.length,
    duplicateKeys,
    missingBars: missing,
    missingTimestamps,
  };
}

/** M1: rebuild check — the rebuilt canonical serialisation must hash
 *  to the recorded dataset hash, per partition and in full. */
export function verifyDatasetHash(bars: Bar[], recordedHash: string): boolean {
  return hashDataset(bars) === recordedHash;
}

/* ================= AT-15 metrics (normative) =================
 * Definitions (Rev 2.2 §7, AT-15 as corrected by Rev 2.1/2.2):
 *  - period return r(t) = P&Lt / equity(t-1), defined only while
 *    equity(t-1) > 0; mean = arithmetic mean; SD = sample SD
 *    (denominator n-1); Sharpe = (mean - rf) / SD, rf = 0 unless a
 *    pre-registered protocol states otherwise, annualised ONLY for
 *    daily returns (via explicit annualiseFactor) and NEVER for
 *    per-trade series; maximum drawdown = (peak - trough) / peak.
 *  - profit factor = gross profit / gross loss when gross loss > 0,
 *    null when gross loss = 0 (never 99, never infinity); all
 *    metrics null when the trade count is zero.
 *  - Ruin: when equity reaches <= 0 the series stops at ruin; later
 *    trades are excluded and flagged; drawdown is capped at 100%;
 *    returns against zero or negative starting equity are undefined.
 *  - Non-finite inputs (NaN, +/-Infinity, missing P&L) are rejected
 *    with an error, never silently treated as zero.
 *  - Sharpe sign is NOT required to match net P&L sign anywhere. */

export type ValidatedMetrics = {
  totalTrades: number; evaluatedTrades: number; wins: number; losses: number;
  winRate: number | null; grossProfit: number | null; grossLoss: number | null;
  profitFactor: number | null; netPnl: number | null; avgWin: number | null; avgLoss: number | null;
  largestWin: number | null; largestLoss: number | null; expectancy: number | null;
  maxDrawdown: number | null; maxDrawdownPct: number | null;
  sharpe: number | null; sortino: number | null; totalReturnPct: number | null;
  meanReturnPct: number | null; returnSdPct: number | null;
  ruined: boolean; excludedAfterRuin: number;
};

const round2 = (n: number) => Math.round(n * 100) / 100;
const round4 = (n: number) => Math.round(n * 10000) / 10000;

export function computeMetrics(
  pnls: number[],
  startingBalance: number,
  opts: { riskFreeRate?: number; annualiseFactor?: number } = {},
): ValidatedMetrics {
  for (const p of pnls) {
    if (typeof p !== "number" || !Number.isFinite(p)) {
      throw new Error("Non-finite P&L entry — metric computation rejected, never treated as zero (AT-15)");
    }
  }
  if (typeof startingBalance !== "number" || !Number.isFinite(startingBalance)) {
    throw new Error("Non-finite starting balance — metric computation rejected (AT-15)");
  }
  const rf = opts.riskFreeRate ?? 0;
  const annualise = opts.annualiseFactor ?? 1; // 1 = per-period (per-trade) Sharpe, never annualised
  const totalTrades = pnls.length;
  const nullMetrics: ValidatedMetrics = {
    totalTrades, evaluatedTrades: 0, wins: 0, losses: 0,
    winRate: null, grossProfit: null, grossLoss: null, profitFactor: null,
    netPnl: null, avgWin: null, avgLoss: null, largestWin: null, largestLoss: null,
    expectancy: null, maxDrawdown: null, maxDrawdownPct: null, sharpe: null,
    sortino: null, totalReturnPct: null, meanReturnPct: null, returnSdPct: null,
    ruined: false, excludedAfterRuin: 0,
  };
  if (totalTrades === 0) return nullMetrics;
  // AT-15 case (v): a negative starting equity means the account is
  // already ruined before the first trade — no trade is evaluated,
  // every metric is null, and all trades are excluded as post-ruin.
  // (Starting equity of exactly 0 is evaluated trade by trade: the
  // first trade decides whether the series continues.)
  if (startingBalance < 0) return { ...nullMetrics, ruined: true, excludedAfterRuin: totalTrades };

  // Ruin truncation: stop at the first trade that takes equity <= 0.
  let evaluated: number[] = pnls;
  let ruined = false;
  let excludedAfterRuin = 0;
  {
    let eq = startingBalance;
    for (let i = 0; i < pnls.length; i++) {
      eq += pnls[i]!;
      if (eq <= 0) { evaluated = pnls.slice(0, i + 1); ruined = true; excludedAfterRuin = pnls.length - (i + 1); break; }
    }
  }
  const winsArr = evaluated.filter((p) => p > 0);
  const lossesArr = evaluated.filter((p) => p < 0);
  const wins = winsArr.length;
  const losses = lossesArr.length;
  const grossProfit = winsArr.reduce((a, b) => a + b, 0);
  const grossLoss = Math.abs(lossesArr.reduce((a, b) => a + b, 0));
  const netPnl = evaluated.reduce((a, b) => a + b, 0);

  // Equity curve + max drawdown (denominator = peak; capped at 100%).
  let equity = startingBalance;
  let peak = startingBalance;
  let maxDd = 0;
  let maxDdPct = 0;
  const returns: number[] = [];
  for (const p of evaluated) {
    const prev = equity;
    equity += p;
    if (prev > 0) returns.push(p / prev);
    if (equity > peak) peak = equity;
    const dd = peak - equity;
    if (dd > maxDd) maxDd = dd;
    if (peak > 0) maxDdPct = Math.max(maxDdPct, (dd / peak) * 100);
  }
  if (ruined) maxDdPct = Math.min(100, Math.max(maxDdPct, 100)); // ruin => 100% drawdown
  else maxDdPct = Math.min(100, maxDdPct);

  // Returns-based statistics. Undefined when starting equity is not
  // positive, when fewer than 2 returns exist, or when SD is 0.
  let meanReturn: number | null = null;
  let sd: number | null = null;
  let sharpe: number | null = null;
  let sortino: number | null = null;
  if (startingBalance > 0 && returns.length >= 1) {
    meanReturn = returns.reduce((a, b) => a + b, 0) / returns.length;
  }
  if (returns.length >= 2 && meanReturn !== null) {
    const variance = returns.reduce((a, b) => a + (b - meanReturn!) ** 2, 0) / (returns.length - 1);
    sd = Math.sqrt(variance);
    if (sd > 0) sharpe = round4(((meanReturn - rf) / sd) * annualise);
    const downside = returns.filter((r) => r < 0);
    if (downside.length) {
      const dVar = downside.reduce((a, b) => a + b * b, 0) / returns.length;
      const dStd = Math.sqrt(dVar);
      if (dStd > 0) sortino = round4(((meanReturn - rf) / dStd) * annualise);
    }
    // No downside steps: Sortino is undefined (not 0, not infinity).
  }

  return {
    totalTrades, evaluatedTrades: evaluated.length, wins, losses,
    winRate: round2((wins / evaluated.length) * 100),
    grossProfit: round2(grossProfit), grossLoss: round2(grossLoss),
    profitFactor: grossLoss > 0 ? round4(grossProfit / grossLoss) : null,
    netPnl: round2(netPnl),
    avgWin: wins ? round2(grossProfit / wins) : null,
    avgLoss: losses ? round2(grossLoss / losses) : null,
    largestWin: winsArr.length ? round2(Math.max(...winsArr)) : null,
    largestLoss: lossesArr.length ? round2(Math.min(...lossesArr)) : null,
    expectancy: round2(netPnl / evaluated.length),
    maxDrawdown: round2(maxDd),
    maxDrawdownPct: startingBalance > 0 || peak > 0 ? round4(maxDdPct) : null,
    sharpe, sortino,
    totalReturnPct: startingBalance > 0 ? round2((netPnl / startingBalance) * 100) : null,
    meanReturnPct: meanReturn !== null ? round4(meanReturn * 100) : null,
    returnSdPct: sd !== null ? round4(sd * 100) : null,
    ruined, excludedAfterRuin,
  };
}

/* ================= True walk-forward selection =================
 * Folds are chronological slices. For test fold k (>= 1), the
 * selected combo is the best (aggregate profit factor, then net P&L,
 * then combo id for determinism) over folds [0, k) ONLY — parameters
 * are never selected on the fold that judges them, and the holdout
 * is never an input. A combo qualifies for selection only with a
 * defined aggregate PF above minFoldPf and at least minTrades
 * evaluated trades on the prior folds. Fold 0 has no prior fold and
 * is in-sample context only. The pooled aggregate over all folds is
 * reported as IN-SAMPLE and is never a survivor criterion. */

export type WalkForwardCombo = { id: string; params: Record<string, number | string> };
export type WalkForwardSelection = {
  foldIndex: number;
  selectedComboId: string | null;
  selectionBasis: string;
  foldMetrics: ValidatedMetrics | null;
  foldTrades: number;
  passed: boolean;
};
export type WalkForwardResult = {
  selections: WalkForwardSelection[];
  inSampleLeaderboard: { comboId: string; metrics: ValidatedMetrics }[];
  survivors: { comboId: string; foldsPassed: number; foldPfs: (number | null)[] }[];
};

export function runWalkForward<T>(opts: {
  folds: T[][];
  combos: WalkForwardCombo[];
  evaluate: (combo: WalkForwardCombo, foldData: T[]) => number[];
  minTradesPerFold?: number;
  minFoldPf?: number;
  startingBalance?: number; // equity base for the metric computation; must be large enough that ordinary P&L cannot ruin-truncate the series (default 100000)
}): WalkForwardResult {
  const minTrades = opts.minTradesPerFold ?? 5;
  const minPf = opts.minFoldPf ?? 1.1;
  const startingBalance = opts.startingBalance ?? 100000;
  const { folds, combos } = opts;
  // In-sample leaderboard (pooled over ALL folds) — reported only,
  // never used for selection.
  const inSampleLeaderboard = combos.map((combo) => {
    const allPnls = folds.flatMap((f) => opts.evaluate(combo, f));
    return { comboId: combo.id, metrics: computeMetrics(allPnls, startingBalance) };
  }).sort((a, b) => (b.metrics.profitFactor ?? -1) - (a.metrics.profitFactor ?? -1));

  const selections: WalkForwardSelection[] = [];
  const foldResults = new Map<string, { passed: number; selected: number; foldPfs: (number | null)[] }>();
  for (let k = 1; k < folds.length; k++) {
    const prior = folds.slice(0, k);
    let best: { combo: WalkForwardCombo; metrics: ValidatedMetrics; selPf: number } | null = null;
    for (const combo of combos) {
      const priorPnls = prior.flatMap((f) => opts.evaluate(combo, f));
      const m = computeMetrics(priorPnls, startingBalance);
      if (m.evaluatedTrades < minTrades) continue;
      // Selection PF: a defined PF must exceed minPf. A combo with
      // zero losses on the prior folds has an UNDEFINED PF (AT-15) —
      // it qualifies on a positive net with no losses, ranked above
      // any finite PF, rather than being silently dropped or coerced.
      const selPf = m.profitFactor ?? (m.netPnl !== null && m.netPnl > 0 && m.grossLoss === 0 ? Number.POSITIVE_INFINITY : null);
      if (selPf === null || selPf <= minPf) continue;
      if (!best || selPf > best.selPf ||
        (selPf === best.selPf && (m.netPnl ?? 0) > (best.metrics.netPnl ?? 0))) {
        best = { combo, metrics: m, selPf };
      }
    }
    if (!best) {
      selections.push({ foldIndex: k, selectedComboId: null, selectionBasis: "no combo qualified on prior folds", foldMetrics: null, foldTrades: 0, passed: false });
      continue;
    }
    const foldPnls = opts.evaluate(best.combo, folds[k]!);
    const fm = computeMetrics(foldPnls, startingBalance);
    const passed = (fm.netPnl ?? 0) > 0 && fm.profitFactor !== null && fm.profitFactor > minPf && fm.evaluatedTrades >= minTrades;
    selections.push({
      foldIndex: k, selectedComboId: best.combo.id,
      selectionBasis: `selected on folds [0,${k}) only: aggregate PF ${best.metrics.profitFactor}, ${best.metrics.evaluatedTrades} trades`,
      foldMetrics: fm, foldTrades: fm.evaluatedTrades, passed,
    });
    const rec = foldResults.get(best.combo.id) ?? { passed: 0, selected: 0, foldPfs: [] };
    rec.selected++;
    if (passed) rec.passed++;
    rec.foldPfs.push(fm.profitFactor);
    foldResults.set(best.combo.id, rec);
  }
  // Survivor rule (new protocol): a combo survives only if it was
  // selected on prior folds AND passed every test fold it faced.
  // Being strong in-sample is not survival — the in-sample
  // leaderboard is reported separately and never selects.
  const survivors = [...foldResults.entries()]
    .filter(([, r]) => r.selected >= 1 && r.passed === r.selected)
    .map(([comboId, r]) => ({ comboId, foldsPassed: r.passed, foldPfs: r.foldPfs }));
  return { selections, inSampleLeaderboard, survivors };
}

/* ================= Holdout seal (AT-14 / C-6) =================
 * The holdout is evaluated ONCE, for ONE locked variant, after
 * selection is frozen. The seal is a state machine: sealed ->
 * evaluated. A second evaluation attempt is refused, and an
 * evaluation against an incomplete manifest is NOT EXECUTED. The
 * persistent record lives in dataset_manifests (status column); this
 * pure guard is what tests and the evaluation action both use. */

export type HoldoutState = {
  manifestHash: string;
  status: "sealed" | "evaluated";
  evaluatedVariantHash: string | null;
  evaluatedAt: string | null;
};

export function evaluateHoldoutOnce<T>(
  state: HoldoutState,
  variantHash: string,
  run: () => T,
): { result: T; newState: HoldoutState } {
  if (state.status !== "sealed") {
    throw new Error(`Holdout already evaluated (variant ${state.evaluatedVariantHash ?? "?"}) — a second evaluation would convert the holdout into selection data and is refused (AT-14)`);
  }
  const result = run();
  return {
    result,
    newState: { ...state, status: "evaluated", evaluatedVariantHash: variantHash, evaluatedAt: new Date().toISOString() },
  };
}

/* ================= Gate B: block bootstrap (C-4 / §9.1) =================
 * Resampling unit is the calendar trading day (Europe/Athens — the
 * caller supplies day keys in that timezone): all unique trades
 * opened on the same day form one block and are always resampled
 * together. Exactly D day-blocks are sampled with replacement per
 * replicate (D = the original number of eligible day-blocks); the
 * replicate trade count varies naturally — never topped up, trimmed
 * or re-drawn. 10,000 replicates; fixed recorded seed. Undefined-PF
 * replicates are retained as null, never discarded, never replaced
 * (not 99, not 0, not a cap). The PF interval is computed over
 * defined replicates only and labelled conditional; if undefined
 * replicates exceed 5% the PF interval is flagged unstable. */

export type BootstrapTrade = { day: string; pnl: number };
export type BootstrapResult = {
  seed: number; replicates: number; dayBlocks: number; tradeCount: number;
  blockMembershipHash: string;
  expectancy: { point: number | null; lower: number | null; upper: number | null; definedReplicates: number };
  profitFactor: {
    point: number | null; lower: number | null; upper: number | null;
    definedReplicates: number; undefinedReplicates: number; undefinedPct: number;
    unstable: boolean; conditionalLabel: string;
  };
  noTradeReplicates: number;
  confidence: number;
};

function mulberry32(seed: number): () => number {
  let a = seed >>> 0;
  return () => {
    a |= 0; a = (a + 0x6d2b79f5) | 0;
    let t = Math.imul(a ^ (a >>> 15), 1 | a);
    t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

function percentile(sorted: number[], q: number): number {
  // Linear interpolation (type 7), the standard percentile definition.
  if (sorted.length === 0) throw new Error("percentile of empty sample");
  if (sorted.length === 1) return sorted[0]!;
  const pos = q * (sorted.length - 1);
  const lo = Math.floor(pos);
  const hi = Math.ceil(pos);
  if (lo === hi) return sorted[lo]!;
  return sorted[lo]! + (sorted[hi]! - sorted[lo]!) * (pos - lo);
}

export function blockBootstrap(
  trades: BootstrapTrade[],
  opts: { seed: number; replicates?: number; confidence?: number },
): BootstrapResult {
  const replicates = opts.replicates ?? 10000;
  const confidence = opts.confidence ?? 0.95;
  for (const t of trades) {
    if (typeof t.pnl !== "number" || !Number.isFinite(t.pnl)) throw new Error("Non-finite P&L in bootstrap input — rejected (AT-15)");
  }
  const byDay = new Map<string, number[]>();
  for (const t of trades) {
    const arr = byDay.get(t.day) ?? [];
    arr.push(t.pnl);
    byDay.set(t.day, arr);
  }
  const days = [...byDay.keys()].sort();
  const D = days.length;
  const blockMembershipHash = sha256Hex(stableStringify(days.map((d) => ({ day: d, trades: byDay.get(d)!.length }))));
  // Equity base for metric computation: D x total gross loss + 1, so
  // no replicate can ruin-truncate (a replicate can repeat the worst
  // losing block D times). Ruin truncation is a property of a real
  // account path, not of a bootstrap replicate.
  const totalLoss = trades.filter((t) => t.pnl < 0).reduce((a, t) => a + Math.abs(t.pnl), 0);
  const safeBase = Math.max(1, D * totalLoss + 1);
  const point = computeMetrics(trades.map((t) => t.pnl), safeBase);
  const rng = mulberry32(opts.seed);
  const expValues: number[] = [];
  const pfValues: number[] = [];
  let undefinedPf = 0;
  let noTrade = 0;
  for (let r = 0; r < replicates; r++) {
    const repPnls: number[] = [];
    for (let i = 0; i < D; i++) {
      const day = days[Math.floor(rng() * D)]!;
      repPnls.push(...byDay.get(day)!);
    }
    if (repPnls.length === 0) { noTrade++; undefinedPf++; continue; }
    const m = computeMetrics(repPnls, safeBase);
    expValues.push(m.expectancy ?? 0);
    if (m.profitFactor === null) undefinedPf++;
    else pfValues.push(m.profitFactor);
  }
  const alpha = 1 - confidence;
  const expSorted = [...expValues].sort((a, b) => a - b);
  const pfSorted = [...pfValues].sort((a, b) => a - b);
  const undefinedPct = replicates ? (undefinedPf / replicates) * 100 : 0;
  return {
    seed: opts.seed, replicates, dayBlocks: D, tradeCount: trades.length,
    blockMembershipHash,
    expectancy: {
      point: point.expectancy,
      lower: expSorted.length ? percentile(expSorted, alpha / 2) : null,
      upper: expSorted.length ? percentile(expSorted, 1 - alpha / 2) : null,
      definedReplicates: expValues.length,
    },
    profitFactor: {
      point: point.profitFactor,
      lower: pfSorted.length ? percentile(pfSorted, alpha / 2) : null,
      upper: pfSorted.length ? percentile(pfSorted, 1 - alpha / 2) : null,
      definedReplicates: pfValues.length,
      undefinedReplicates: undefinedPf,
      undefinedPct: round2(undefinedPct),
      unstable: undefinedPct > 5,
      conditionalLabel: "percentile interval over defined-PF replicates only, conditional on a defined profit factor",
    },
    noTradeReplicates: noTrade,
    confidence,
  };
}

/** Bonferroni adjustment (C-5): when the locked-strategy rule is not
 *  followed and N variants were evaluated on trial/holdout evidence,
 *  the selected variant's expectancy interval is reported at
 *  confidence 1 - 0.05 / N. N = 1 (locked strategy) leaves 0.95. */
export function bonferroniConfidence(variantsEvaluated: number): number {
  if (!Number.isFinite(variantsEvaluated) || variantsEvaluated < 1) throw new Error("Bonferroni N must be >= 1");
  return 1 - 0.05 / Math.floor(variantsEvaluated);
}

/* ================= Gate B: regime classification (§9.2) =================
 * Per trade, from data available BEFORE it opened only: the last
 * usable daily bar is the last completed daily bar strictly before
 * the trade's opening date. RV20 = sqrt((252/20) * sum(r_k^2)) over
 * exactly 20 daily log returns; R20 = P_last/P_first - 1 over the
 * same window (21 closes); ER = |P_last - P_first| /
 * sum(|P_k - P_{k-1}|); TRENDING iff ER >= 0.30, RANGING iff ER <
 * 0.30; ER undefined (zero denominator) => UNCLASSIFIED. Primary
 * regime is the universe-median RV20 tercile (LOW <= q33, MEDIUM
 * q33 < RV <= q66, HIGH > q66) with tercile boundaries frozen from
 * the 24-month pre-evaluation reference distribution. ER 0.30,
 * 24-month window and regime minima (30 trades / 20 days, §9.3) are
 * PROPOSED protocol parameters, pending owner approval. */

export function realisedVolatility20(dailyLogReturns: number[]): number | null {
  if (dailyLogReturns.length !== 20) return null;
  for (const r of dailyLogReturns) if (!Number.isFinite(r)) return null;
  return Math.sqrt((252 / 20) * dailyLogReturns.reduce((a, r) => a + r * r, 0));
}

export function efficiencyRatio(closes21: number[]): number | null {
  if (closes21.length !== 21) return null;
  let denom = 0;
  for (let i = 1; i < 21; i++) denom += Math.abs(closes21[i]! - closes21[i - 1]!);
  if (denom === 0) return null;
  return Math.abs(closes21[20]! - closes21[0]!) / denom;
}

export function tercileBoundaries(referenceRv20: number[]): { q33: number; q66: number } {
  if (referenceRv20.length < 3) throw new Error("Tercile boundaries need at least 3 reference RV20 values");
  const sorted = [...referenceRv20].sort((a, b) => a - b);
  return { q33: percentile(sorted, 1 / 3), q66: percentile(sorted, 2 / 3) };
}

export type RegimeClass = {
  primary: "LOW" | "MEDIUM" | "HIGH" | "UNCLASSIFIED";
  trend: "TRENDING-UP" | "TRENDING-DOWN" | "RANGING" | "UNCLASSIFIED";
  rv20: number | null;
  efficiencyRatio: number | null;
  reason: string | null;
};

export function classifyRegime(opts: {
  closes21: number[]; // 21 daily closes ending the day before the trade opened
  universeRv20: number | null; // median RV20 across the server universe that day
  q33: number; q66: number;
  missingBarsInWindow: number;
  historyDays: number; // days of instrument history before the trade opened
  universeValidFraction: number; // fraction of universe instruments with a valid RV20 that day
  erThreshold?: number; // default 0.30 (PROPOSED, pending owner approval)
}): RegimeClass {
  const erThreshold = opts.erThreshold ?? 0.3;
  if (opts.closes21.length < 21) return { primary: "UNCLASSIFIED", trend: "UNCLASSIFIED", rv20: null, efficiencyRatio: null, reason: "fewer than 21 usable daily closes" };
  if (opts.missingBarsInWindow > 2) return { primary: "UNCLASSIFIED", trend: "UNCLASSIFIED", rv20: null, efficiencyRatio: null, reason: "more than 2 missing daily bars within the 25 calendar days preceding the window end" };
  if (opts.historyDays < 21) return { primary: "UNCLASSIFIED", trend: "UNCLASSIFIED", rv20: null, efficiencyRatio: null, reason: "instrument history begins less than 21 days before the trade opened" };
  if (opts.universeValidFraction < 0.5) return { primary: "UNCLASSIFIED", trend: "UNCLASSIFIED", rv20: null, efficiencyRatio: null, reason: "fewer than half the universe instruments have a valid RV20 that day" };
  if (opts.universeRv20 === null || !Number.isFinite(opts.universeRv20)) return { primary: "UNCLASSIFIED", trend: "UNCLASSIFIED", rv20: null, efficiencyRatio: null, reason: "universe-median RV20 unavailable" };
  const logReturns: number[] = [];
  for (let i = 1; i < 21; i++) {
    const prev = opts.closes21[i - 1]!;
    const cur = opts.closes21[i]!;
    if (prev <= 0 || cur <= 0) return { primary: "UNCLASSIFIED", trend: "UNCLASSIFIED", rv20: null, efficiencyRatio: null, reason: "non-positive close in regime window" };
    logReturns.push(Math.log(cur / prev));
  }
  const rv20 = realisedVolatility20(logReturns);
  const er = efficiencyRatio(opts.closes21);
  const r20 = opts.closes21[20]! / opts.closes21[0]! - 1;
  const trend: RegimeClass["trend"] = er === null ? "UNCLASSIFIED"
    : er >= erThreshold ? (r20 > 0 ? "TRENDING-UP" : r20 < 0 ? "TRENDING-DOWN" : "RANGING") : "RANGING";
  const primary = opts.universeRv20 <= opts.q33 ? "LOW" : opts.universeRv20 <= opts.q66 ? "MEDIUM" : "HIGH";
  return { primary, trend, rv20, efficiencyRatio: er, reason: null };
}

/* ================= Unique-trade accounting (AT-16 / §8) =================
 * Gate B counts UNIQUE trades only: one per council decision
 * (decision_id), never per position row. Manual closes and solo
 * trades are reported separately, never pooled. */

export type UniqueTradeCount = {
  uniqueDecisionTrades: number;
  soloTrades: number;
  manualTrades: number;
  duplicateRows: number;
  totalRows: number;
};

export function countUniqueTrades(rows: { decisionId: number | null; agentId: number | null }[]): UniqueTradeCount {
  const decisions = new Set<number>();
  let solo = 0;
  let manual = 0;
  let duplicateRows = 0;
  for (const r of rows) {
    if (r.decisionId !== null && r.decisionId !== undefined) {
      if (decisions.has(r.decisionId)) duplicateRows++;
      else decisions.add(r.decisionId);
    } else if (r.agentId === null || r.agentId === undefined) manual++;
    else solo++;
  }
  return { uniqueDecisionTrades: decisions.size, soloTrades: solo, manualTrades: manual, duplicateRows, totalRows: rows.length };
}
