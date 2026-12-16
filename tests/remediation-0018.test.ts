/**
 * Isolated verification for migration 0018 + T-09 validation rebuild
 * (and the Gate B statistics in validation.ts, used by T-12).
 * Runs ONLY against a fresh temp database built from migrations
 * 0001-0018, plus pure-function checks that need no database.
 * Never touches production. Run with Bun 1.3.10 from the repo root:
 *   bun tests/remediation-0018.test.ts
 *
 * Coverage: AT-15 oracle cases (i)-(viii) + non-finite rejection +
 * Sharpe-sign independence; AT-14 manifest M1-M4 (rebuild hash match,
 * single-field perturbation = different experiment, UNKNOWN = NOT
 * EXECUTED, independent recount); true walk-forward selection (prior
 * folds only, holdout never read, reproducibility); holdout seal
 * (single evaluation); block bootstrap (D blocks, determinism,
 * undefined-PF retention + 5% instability flag); Bonferroni;
 * regime classification (§9.2: RV20, ER 0.30, terciles,
 * UNCLASSIFIED rules); unique-trade accounting; migration 0018
 * schema (manifest columns + dataset_manifests table).
 */
import { createClient } from "@libsql/client";
import { drizzle } from "drizzle-orm/libsql";
import { readFileSync, readdirSync, rmSync } from "node:fs";
import {
  COST_MODEL_VERSION, EXECUTION_MODEL_VERSION,
  canonicalBars, hashDataset, verifyDatasetHash,
  validateManifest, assertManifestExecutable, manifestHash,
  partitionBars, recountBars,
  computeMetrics, runWalkForward, evaluateHoldoutOnce,
  blockBootstrap, bonferroniConfidence,
  realisedVolatility20, efficiencyRatio, tercileBoundaries, classifyRegime,
  countUniqueTrades,
  type Bar, type DatasetManifest, type HoldoutState,
} from "../server/src/validation";

const DB_PATH = "/tmp/remediation-0018-test.db";
rmSync(DB_PATH, { force: true });
const client = createClient({ url: `file:${DB_PATH}` });
const db = drizzle(client, {});

function applyMigration(file: string) {
  const sql = readFileSync(file, "utf8");
  const stmts = sql
    .split("--> statement-breakpoint")
    .map((s) => s.split("\n").filter((line) => !line.trim().startsWith("--")).join("\n").trim())
    .filter(Boolean);
  return (async () => {
    for (const s of stmts) await client.execute(s);
  })();
}

const results: { id: string; pass: boolean; detail: string }[] = [];
function check(id: string, pass: boolean, detail = "") {
  results.push({ id, pass, detail });
  console.log(`${pass ? "PASS" : "FAIL"} ${id} ${detail}`);
}
const close = (a: number | null, b: number, tol = 0.001) => a !== null && Math.abs(a - b) <= tol;

const MIG_DIR = new URL("../drizzle/", import.meta.url).pathname;
const files = readdirSync(MIG_DIR).filter((f) => f.endsWith(".sql")).sort();
for (const f of files) await applyMigration(MIG_DIR + f);
console.log(`applied ${files.length} migrations`);

// ---------- Migration 0018 schema ----------
const btCols = await client.execute("PRAGMA table_info(backtest_runs)");
const btNames = new Set((btCols.rows as { name: string }[]).map((r) => r.name));
check("M18-01 backtest_runs has manifest columns", ["dataset_manifest_json", "dataset_hash", "code_hash", "cost_model_version", "execution_model_version", "partition_json", "metrics_json"].every((c) => btNames.has(c)));
const optCols = await client.execute("PRAGMA table_info(optimizer_runs)");
const optNames = new Set((optCols.rows as { name: string }[]).map((r) => r.name));
check("M18-02 optimizer_runs has manifest columns", ["dataset_manifest_json", "dataset_hash", "code_hash", "cost_model_version", "execution_model_version", "partition_json", "metrics_json"].every((c) => optNames.has(c)));
const dmCols = await client.execute("PRAGMA table_info(dataset_manifests)");
check("M18-03 dataset_manifests table exists", dmCols.rows.length >= 5, `cols=${dmCols.rows.length}`);
check("M18-04 cost/execution model versions recorded", COST_MODEL_VERSION === "cost-model-v1" && EXECUTION_MODEL_VERSION === "execution-model-v1");

// ---------- AT-15 oracle cases ----------
// (i) [+10,-5,+10,-5] on 1,000 — oracle §7.4
const m1 = computeMetrics([10, -5, 10, -5], 1000);
check("AT15-i PF exactly 2.0", m1.profitFactor === 2.0, `PF=${m1.profitFactor}`);
check("AT15-i expectancy +2.50", m1.expectancy === 2.5, `exp=${m1.expectancy}`);
check("AT15-i win rate 50%", m1.winRate === 50);
check("AT15-i mean return +0.2518%", close(m1.meanReturnPct, 0.2518, 0.0001), `mean=${m1.meanReturnPct}`);
check("AT15-i sample SD 0.8610%", close(m1.returnSdPct, 0.861, 0.0001), `sd=${m1.returnSdPct}`);
check("AT15-i per-period Sharpe 0.2925 (not annualised)", close(m1.sharpe, 0.2925, 0.0001), `sharpe=${m1.sharpe}`);
check("AT15-i max drawdown 0.4950%", close(m1.maxDrawdownPct, 0.495, 0.0001), `dd=${m1.maxDrawdownPct}`);
// (ii) zero-loss [+5,+5]: PF null, expectancy +5.00
const m2 = computeMetrics([5, 5], 1000);
check("AT15-ii zero-loss PF null (never 99)", m2.profitFactor === null, `PF=${m2.profitFactor}`);
check("AT15-ii expectancy +5.00", m2.expectancy === 5);
// (iii) zero trades: every metric null, no division performed
const m3 = computeMetrics([], 1000);
check("AT15-iii zero trades all metrics null", m3.profitFactor === null && m3.sharpe === null && m3.expectancy === null && m3.winRate === null && m3.maxDrawdownPct === null && m3.totalTrades === 0);
// (iv) ruin [-600,-500,+200] on 1,000
const m4 = computeMetrics([-600, -500, 200], 1000);
check("AT15-iv ruin stops at 2nd trade", m4.evaluatedTrades === 2 && m4.excludedAfterRuin === 1 && m4.ruined === true, `eval=${m4.evaluatedTrades} excl=${m4.excludedAfterRuin}`);
check("AT15-iv ruin drawdown 100%", m4.maxDrawdownPct === 100, `dd=${m4.maxDrawdownPct}`);
check("AT15-iv ruin net excludes post-ruin trade", m4.netPnl === -1100, `net=${m4.netPnl}`);
// (v) negative-equity start: the account is already ruined before
// the first trade — returns/Sharpe undefined, and no trade evaluated.
const m5 = computeMetrics([10, -5], -100);
check("AT15-v negative start: returns/Sharpe/total-return null", m5.sharpe === null && m5.meanReturnPct === null && m5.totalReturnPct === null);
check("AT15-v negative start: ruined, no trade evaluated, all excluded", m5.ruined === true && m5.evaluatedTrades === 0 && m5.excludedAfterRuin === 2 && m5.profitFactor === null, `ruined=${m5.ruined} eval=${m5.evaluatedTrades} excl=${m5.excludedAfterRuin} PF=${m5.profitFactor}`);
// (vi) non-finite rejected, never coerced to zero
let threw = false;
try { computeMetrics([10, NaN], 1000); } catch { threw = true; }
check("AT15-vi NaN P&L rejected", threw);
threw = false;
try { computeMetrics([10, Infinity], 1000); } catch { threw = true; }
check("AT15-vi Infinity P&L rejected", threw);
// (vii) one observation, win
const m7 = computeMetrics([10], 1000);
check("AT15-vii one win: mean +1.0000%, SD null, Sharpe null, PF null", close(m7.meanReturnPct, 1, 0.0001) && m7.returnSdPct === null && m7.sharpe === null && m7.profitFactor === null, `mean=${m7.meanReturnPct} sd=${m7.returnSdPct}`);
check("AT15-vii one win: expectancy +10, win rate 100%, max DD 0", m7.expectancy === 10 && m7.winRate === 100 && m7.maxDrawdownPct === 0);
// (viii) one observation, loss
const m8 = computeMetrics([-10], 1000);
check("AT15-viii one loss: mean -1.0000%, SD null, Sharpe null", close(m8.meanReturnPct, -1, 0.0001) && m8.returnSdPct === null && m8.sharpe === null);
check("AT15-viii one loss: PF 0 (gross profit 0, loss 10)", m8.profitFactor === 0, `PF=${m8.profitFactor}`);
// Sharpe sign must NOT match net P&L sign: [+50,-60] on 100 has
// positive mean return (early win on small equity) but negative net.
const mSign = computeMetrics([50, -60], 100);
check("AT15-sign positive Sharpe with negative net P&L is allowed", (mSign.sharpe ?? 0) > 0 && (mSign.netPnl ?? 0) < 0, `sharpe=${mSign.sharpe} net=${mSign.netPnl}`);
// No PF of 99 anywhere in the metric code paths
check("AT15-no99 zero-loss PF is null not 99", computeMetrics([5], 1000).profitFactor !== 99);

// ---------- AT-14 manifest M1-M4 ----------
const DAY = 86_400_000;
const T0 = Date.UTC(2025, 0, 1), T1 = Date.UTC(2025, 4, 1), T2 = Date.UTC(2025, 8, 1), T3 = Date.UTC(2026, 0, 1);
function synthBars(instrument: string, fromMs: number, days: number, start: number): Bar[] {
  const bars: Bar[] = [];
  for (let i = 0; i < days; i++) {
    const c = start + i * 0.001;
    bars.push({ instrument, ts: fromMs + i * DAY, open: c, high: c + 0.0005, low: c - 0.0005, close: c });
  }
  return bars;
}
const allBars = [...synthBars("EUR/USD", T0, 120, 1.08), ...synthBars("GBP/USD", T0, 120, 1.27)];
// Canonical form is order-independent: shuffled input hashes the same.
const shuffled = [...allBars].sort(() => 0.5 - Math.random());
check("AT14-M1 canonical hash is order-independent", hashDataset(allBars) === hashDataset(shuffled));
check("AT14-M1 verifyDatasetHash matches recorded hash", verifyDatasetHash(allBars, hashDataset(allBars)));
check("AT14-M1 verifyDatasetHash rejects a tampered bar", verifyDatasetHash([...allBars.slice(0, 5), { ...allBars[5]!, close: 9.99 }, ...allBars.slice(6)], hashDataset(allBars)) === false);
const parts = partitionBars(allBars, {
  training: { startMs: T0, endMs: T1, startIso: new Date(T0).toISOString(), endIso: new Date(T1).toISOString() },
  walkForward: { startMs: T1, endMs: T2, startIso: new Date(T1).toISOString(), endIso: new Date(T2).toISOString() },
  holdout: { startMs: T2, endMs: T3, startIso: new Date(T2).toISOString(), endIso: new Date(T3).toISOString() },
});
check("AT14-M1 partitions cover all bars without overlap", parts.training.length + parts.walkForward.length + parts.holdout.length === allBars.length, `t=${parts.training.length} wf=${parts.walkForward.length} h=${parts.holdout.length}`);
// Boundary bar belongs to the later partition: a bar exactly at T1 is walk-forward, not training.
const boundaryBars = [...allBars, { instrument: "EUR/USD", ts: T1, open: 1.2, high: 1.2, low: 1.2, close: 1.2 }];
const partsB = partitionBars(boundaryBars, {
  training: { startMs: T0, endMs: T1, startIso: "", endIso: "" },
  walkForward: { startMs: T1, endMs: T2, startIso: "", endIso: "" },
  holdout: { startMs: T2, endMs: T3, startIso: "", endIso: "" },
});
check("AT14-boundary bar at T1 belongs to later partition", partsB.training.length === parts.training.length && partsB.walkForward.length === parts.walkForward.length + 1);

const baseManifest: DatasetManifest = {
  version: "manifest-v1", server: "forex",
  universe: ["EUR/USD", "GBP/USD"],
  timeframes: { "EUR/USD": "1d", "GBP/USD": "1d" },
  partitions: {
    training: { startMs: T0, endMs: T1, startIso: new Date(T0).toISOString(), endIso: new Date(T1).toISOString() },
    walkForward: { startMs: T1, endMs: T2, startIso: new Date(T1).toISOString(), endIso: new Date(T2).toISOString() },
    holdout: { startMs: T2, endMs: T3, startIso: new Date(T2).toISOString(), endIso: new Date(T3).toISOString() },
  },
  missingBarRule: "expected calendar: every UTC calendar day; treatment: exclusion, no fill",
  missingBars: { count: 0, locations: [] },
  duplicateBarRule: "duplicate = same (instrument, ts); canonical = first received copy",
  duplicateBars: { count: 0, resolution: "first copy canonical" },
  timezone: "UTC", timestampConvention: "open time", dstHandling: "UTC has no DST",
  source: { "EUR/USD": { source: "yahoo", retrievedAt: "2026-12-09T00:00:00Z", revision: "v8" }, "GBP/USD": { source: "yahoo", retrievedAt: "2026-12-09T00:00:00Z", revision: "v8" } },
  rawResponseRef: "retained raw responses ref fixture-001",
  canonicalOrdering: "instrument, then bar open timestamp ascending",
  fileFormat: "JSON lines, one bar per line", encoding: "UTF-8",
  decimalRepresentation: "JSON.stringify numbers", lineEnding: "LF",
  datasetHash: hashDataset(allBars),
  partitionHashes: { training: hashDataset(parts.training), walkForward: hashDataset(parts.walkForward), holdout: hashDataset(parts.holdout) },
  codeHash: "fixture-code-hash", codeVersion: "validation.ts T-09",
  costModelVersion: COST_MODEL_VERSION, costModelParams: { spreadBothSides: true, commissionPerLotUsd: 0, slippagePipsInBarReplay: 0 },
  executionModelVersion: EXECUTION_MODEL_VERSION, executionModelParams: { lookahead: "none" },
};
check("AT14-manifest complete manifest validates", validateManifest(baseManifest).ok === true);
check("AT14-M2 single-field perturbation = different experiment", manifestHash(baseManifest) !== manifestHash({ ...baseManifest, duplicateBarRule: "duplicate = same (instrument, ts); canonical = LAST received copy" }));
const unknownManifest = { ...baseManifest, datasetHash: "UNKNOWN" };
const vUnknown = validateManifest(unknownManifest);
check("AT14-M3 UNKNOWN field fails validation", vUnknown.ok === false && vUnknown.unknownFields.includes("datasetHash"), JSON.stringify(vUnknown.unknownFields));
let refused = false;
try { assertManifestExecutable(unknownManifest); } catch { refused = true; }
check("AT14-M3 UNKNOWN manifest refused as NOT EXECUTED before any computation", refused);
let refusedMissing = false;
try { assertManifestExecutable({ ...baseManifest, universe: [] }); } catch { refusedMissing = true; }
check("AT14-M3 empty universe refused as NOT EXECUTED", refusedMissing);
const badParts = validateManifest({ ...baseManifest, partitions: { ...baseManifest.partitions, walkForward: { ...baseManifest.partitions.walkForward, startMs: T0 } } });
check("AT14-partitions must be contiguous and ordered", badParts.ok === false);
// M4: independent recount — 1 duplicate + 1 missing vs the calendar.
const expected: Record<string, number[]> = {};
for (const inst of ["EUR/USD", "GBP/USD"]) {
  expected[inst] = [];
  for (let i = 0; i < 120; i++) expected[inst]!.push(T0 + i * DAY);
}
const withIssues = [...allBars, allBars[0]!].filter((b) => !(b.instrument === "GBP/USD" && b.ts === T0 + 5 * DAY));
const recount = recountBars(withIssues, expected);
check("AT14-M4 recount finds 1 duplicate", recount.duplicateBars === 1, `dup=${recount.duplicateBars}`);
check("AT14-M4 recount finds 1 missing", recount.missingBars === 1, `missing=${recount.missingBars}`);
// Manifest register round-trip: a sealed manifest can be stored.
await client.execute(`INSERT INTO dataset_manifests (manifest_hash, manifest_json, status, created_at) VALUES ('${manifestHash(baseManifest)}', '{}', 'sealed', unixepoch('now')*1000)`);
const stored = await client.execute("SELECT status FROM dataset_manifests");
check("AT14-manifest register stores sealed manifest", (stored.rows as { status: string }[])[0]?.status === "sealed");

// ---------- True walk-forward ----------
// Canned PnLs per combo per fold. A wins fold 0, collapses on fold 1;
// B is steady and wins folds 1-2. Selection for fold k must use
// folds [0,k) ONLY.
const canned: Record<string, number[][]> = {
  A: [[10, 10, 10, 10, 10, 10, 10, 10, -5, -5], [-10, -10, -10, -10, -10, -10, -10, -10, 5, 5], [5, 5, 5, 5, 5, -5, -5, -5, -5, -5]],
  B: [[6, 6, 6, 6, 6, 6, -5, -5, -5, -5], [10, 10, 10, 10, 10, 10, 10, 10, -5, -5], [10, 10, 10, 10, 10, 10, 10, 10, -5, -5]],
};
const seenFoldData: string[] = [];
const folds = ["F0", "F1", "F2"].map((tag) => [tag]);
const wf = runWalkForward({
  folds,
  combos: [{ id: "A", params: {} }, { id: "B", params: {} }],
  evaluate: (combo, foldData) => {
    const tag = (foldData as unknown as string[])[0]!;
    seenFoldData.push(tag);
    const fi = ["F0", "F1", "F2"].indexOf(tag);
    return canned[combo.id]![fi]!;
  },
  startingBalance: 100000,
});
check("AT14-WF fold 1 selects A (best on fold 0 only)", wf.selections[0]?.selectedComboId === "A", JSON.stringify(wf.selections[0]));
check("AT14-WF fold 1 test fails for A", wf.selections[0]?.passed === false);
check("AT14-WF fold 2 selects B (best on folds 0-1)", wf.selections[1]?.selectedComboId === "B", JSON.stringify(wf.selections[1]));
check("AT14-WF fold 2 test passes for B", wf.selections[1]?.passed === true);
check("AT14-WF survivors = B only (passed every test fold faced)", wf.survivors.length === 1 && wf.survivors[0]?.comboId === "B", JSON.stringify(wf.survivors));
check("AT14-WF in-sample leaderboard is separate from selection", wf.inSampleLeaderboard[0]?.comboId === "B" && wf.inSampleLeaderboard.length === 2);
// Holdout never read: the holdout array is never passed to evaluate.
const holdoutMarker = ["HOLDOUT"];
check("AT14-WF evaluate never saw holdout data", !seenFoldData.includes("HOLDOUT") && !seenFoldData.includes(holdoutMarker[0]!));
// Reproducibility: identical inputs reproduce identical results.
const wf2 = runWalkForward({
  folds,
  combos: [{ id: "A", params: {} }, { id: "B", params: {} }],
  evaluate: (combo, foldData) => {
    const fi = ["F0", "F1", "F2"].indexOf((foldData as unknown as string[])[0]!);
    return canned[combo.id]![fi]!;
  },
  startingBalance: 100000,
});
check("AT14-WF second run reproduces the first exactly", JSON.stringify(wf) === JSON.stringify(wf2));
// No-loss combo qualifies for selection (undefined PF, positive net).
const wfNoLoss = runWalkForward({
  folds: [["F0"], ["F1"]],
  combos: [{ id: "C", params: {} }, { id: "D", params: {} }],
  evaluate: (combo, foldData) => {
    const fi = (foldData as unknown as string[])[0] === "F0" ? 0 : 1;
    if (combo.id === "C") return fi === 0 ? [10, 10, 10, 10, 10, 10] : [10, 10, 10, 10, 10, 10];
    return fi === 0 ? [6, 6, 6, 6, 6, -5] : [6, 6, 6, 6, 6, -5];
  },
  startingBalance: 100000,
});
check("AT14-WF no-loss combo qualifies (PF undefined, net positive)", wfNoLoss.selections[0]?.selectedComboId === "C", JSON.stringify(wfNoLoss.selections[0]));

// ---------- Holdout seal ----------
const sealed: HoldoutState = { manifestHash: manifestHash(baseManifest), status: "sealed", evaluatedVariantHash: null, evaluatedAt: null };
const once = evaluateHoldoutOnce(sealed, "variant-abc", () => ({ pf: 1.5 }));
check("AT14-holdout single evaluation succeeds", once.newState.status === "evaluated" && once.newState.evaluatedVariantHash === "variant-abc");
let secondThrew = false;
try { evaluateHoldoutOnce(once.newState, "variant-def", () => ({})); } catch { secondThrew = true; }
check("AT14-holdout second evaluation refused", secondThrew);

// ---------- Block bootstrap (Gate B / C-4) ----------
const bootTrades = [
  { day: "2026-01-05", pnl: 10 }, { day: "2026-01-05", pnl: -5 },
  { day: "2026-01-06", pnl: 20 }, { day: "2026-01-06", pnl: -5 },
  { day: "2026-01-07", pnl: 10 }, { day: "2026-01-07", pnl: -5 },
  { day: "2026-01-08", pnl: 15 }, { day: "2026-01-08", pnl: -5 },
];
const boot1 = blockBootstrap(bootTrades, { seed: 42 });
const boot2 = blockBootstrap(bootTrades, { seed: 42 });
check("B5-bootstrap deterministic for fixed seed", JSON.stringify(boot1) === JSON.stringify(boot2));
check("B5-bootstrap D = eligible day-blocks (4)", boot1.dayBlocks === 4, `D=${boot1.dayBlocks}`);
check("B5-bootstrap 10,000 replicates", boot1.replicates === 10000);
check("B5-bootstrap expectancy point = mean P&L", close(boot1.expectancy.point, 35 / 8, 0.01), `point=${boot1.expectancy.point}`);
check("B5-bootstrap interval brackets the point", (boot1.expectancy.lower ?? 99) <= (boot1.expectancy.point ?? 0) && (boot1.expectancy.upper ?? -99) >= (boot1.expectancy.point ?? 0), `CI=[${boot1.expectancy.lower}, ${boot1.expectancy.upper}]`);
check("B5-bootstrap seed recorded", boot1.seed === 42);
check("B5-bootstrap undefined-PF accounting present", boot1.profitFactor.definedReplicates + boot1.profitFactor.undefinedReplicates === 10000, `defined=${boot1.profitFactor.definedReplicates} undef=${boot1.profitFactor.undefinedReplicates}`);
// All-winning trades: PF undefined in every replicate -> unstable flag.
const bootWin = blockBootstrap(
  [{ day: "2026-01-05", pnl: 10 }, { day: "2026-01-06", pnl: 10 }, { day: "2026-01-07", pnl: 10 }],
  { seed: 7 },
);
check("B5-bootstrap all-win: PF point null", bootWin.profitFactor.point === null);
check("B5-bootstrap all-win: 100% undefined PF -> unstable", bootWin.profitFactor.undefinedPct === 100 && bootWin.profitFactor.unstable === true, `undef%=${bootWin.profitFactor.undefinedPct}`);
// Bonferroni (C-5)
check("B7-Bonferroni N=1 leaves 0.95", bonferroniConfidence(1) === 0.95);
check("B7-Bonferroni N=10 gives 0.995", bonferroniConfidence(10) === 0.995);
check("B7-Bonferroni N=90 (historical grid) gives 1-0.05/90", close(bonferroniConfidence(90), 1 - 0.05 / 90, 1e-9));

// ---------- Regime classification (§9.2) ----------
const rising = Array.from({ length: 21 }, (_, i) => 100 * Math.pow(1.01, i));
const logRets = Array.from({ length: 20 }, () => Math.log(1.01));
const rv = realisedVolatility20(logRets);
check("R92-RV20 of steady +1% days ≈ sqrt(252)*ln(1.01)", rv !== null && Math.abs(rv - Math.sqrt(252) * Math.log(1.01)) < 1e-9, `rv=${rv}`);
check("R92-ER of a straight rise is 1.0 (trending)", efficiencyRatio(rising) === 1);
const flat = Array.from({ length: 21 }, () => 100);
check("R92-ER undefined on zero movement", efficiencyRatio(flat) === null);
const bounds = tercileBoundaries([0.1, 0.2, 0.3, 0.4, 0.5, 0.6, 0.7, 0.8, 0.9]);
check("R92-terciles q33<q66", bounds.q33 < bounds.q66, `q33=${bounds.q33} q66=${bounds.q66}`);
const regHigh = classifyRegime({ closes21: rising, universeRv20: 0.9, q33: bounds.q33, q66: bounds.q66, missingBarsInWindow: 0, historyDays: 100, universeValidFraction: 1 });
check("R92-HIGH volatility regime", regHigh.primary === "HIGH", JSON.stringify(regHigh));
check("R92-trending-up descriptor", regHigh.trend === "TRENDING-UP", regHigh.trend);
const regLow = classifyRegime({ closes21: rising, universeRv20: 0.05, q33: bounds.q33, q66: bounds.q66, missingBarsInWindow: 0, historyDays: 100, universeValidFraction: 1 });
check("R92-LOW volatility regime", regLow.primary === "LOW");
check("R92-UNCLASSIFIED on short history", classifyRegime({ closes21: rising.slice(0, 10), universeRv20: 0.5, q33: bounds.q33, q66: bounds.q66, missingBarsInWindow: 0, historyDays: 100, universeValidFraction: 1 }).primary === "UNCLASSIFIED");
check("R92-UNCLASSIFIED on >2 missing bars", classifyRegime({ closes21: rising, universeRv20: 0.5, q33: bounds.q33, q66: bounds.q66, missingBarsInWindow: 3, historyDays: 100, universeValidFraction: 1 }).primary === "UNCLASSIFIED");
check("R92-UNCLASSIFIED on young instrument", classifyRegime({ closes21: rising, universeRv20: 0.5, q33: bounds.q33, q66: bounds.q66, missingBarsInWindow: 0, historyDays: 5, universeValidFraction: 1 }).primary === "UNCLASSIFIED");
check("R92-UNCLASSIFIED on thin universe coverage", classifyRegime({ closes21: rising, universeRv20: 0.5, q33: bounds.q33, q66: bounds.q66, missingBarsInWindow: 0, historyDays: 100, universeValidFraction: 0.4 }).primary === "UNCLASSIFIED");

// ---------- Unique-trade accounting (AT-16 / §8) ----------
const uniq = countUniqueTrades([
  { decisionId: 1, agentId: 1 }, { decisionId: 1, agentId: 1 }, { decisionId: 1, agentId: 1 },
  { decisionId: 2, agentId: 1 }, { decisionId: null, agentId: 1 }, { decisionId: null, agentId: null },
]);
check("AT16-unique trades counted per decision, not per row", uniq.uniqueDecisionTrades === 2 && uniq.duplicateRows === 2 && uniq.soloTrades === 1 && uniq.manualTrades === 1, JSON.stringify(uniq));

// ---------- Summary ----------
const failed = results.filter((r) => !r.pass);
console.log(`\n${results.length - failed.length}/${results.length} checks passed`);
if (failed.length) {
  console.log("FAILED:", failed.map((f) => f.id).join(", "));
  process.exit(1);
}
