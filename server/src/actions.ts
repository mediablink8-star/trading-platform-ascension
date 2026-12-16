import { defineAction, z, type ActionsModule, type Ctx } from "@hatch/space-sdk";
import { randomUUID } from "node:crypto";
import { and, asc, desc, eq, gte, lt, lte, sql } from "drizzle-orm";
import * as schema from "./schema";
import { executeEntry, settlePosition, writeAuditEvent, recordBreakerReset, sha256Hex, verifyAuditChain, setIntegrityAnchorStore, isStartupAnchorVerified, assertAuditWritable, runStartupRecoveryOnce, assertTickStartupAudit, engageProtectiveShutdown, assertRiskIncreasingAllowed, recordProtectiveEvent, reconcileEmergencyOutbox, advanceAuditAnchor } from "./execution";
import { requireAuthenticated, requireOwner, requireOwnerHuman, requireOwnerOrSchedule, auditActor, classifyCaller, isOwnerClass, rejectCallerSuppliedIdentity, callerProof } from "./auth";
import { authenticateBridgeRequest, bridgeDeviceProof, completeBridgeRequest, failBridgeRequest, maskBridgeKey, signBridgeResponse, verifyBridgeProofPayload, type BridgeResponseEnvelope } from "./bridgeAuth";
import { isFeedLive, type QuoteProvenance } from "./marketdata";
import { sizeForRisk, sizeMemeForRisk, pnlForInstrument, instrumentFor } from "./instruments";
import { computeDirectionWeighted, evaluateGuardVeto, evaluateRiskVeto, classifyProvenance, type VoteLike } from "./provenance";
import { computeMetrics, COST_MODEL_VERSION, EXECUTION_MODEL_VERSION, runWalkForward, type ValidatedMetrics } from "./validation";
import { processSettlementOutbox, backfillLessons, LEARNING_INFLUENCE_FROZEN } from "./learning";
import { isVaultRef, maskRef, resolveAgentApiKey, resolveMemeBrainCredentials, getCredentialVault } from "./vault";
import { brokerGuardStatus, canSubmitBrokerOrder, brokerSafeLot, BRIDGE_FRESH_MS } from "./broker";
import { executeRiskChange, executeMutation, checkRiskDrift, type RawClient } from "./mutation-service";
// §23: central freeze authority. The in-transaction enforcement lives in
// freeze.ts / mutation-service.ts; the handler-level gates below are the
// fail-closed read for Class 2 actions not yet migrated (L-S23-2).
import { engageFreeze, releaseFreeze, readFreezeStateStandalone, effectiveFrozen, assertFreezeClearStandalone, verifyFreezeAtStartup, authorizeFreezeTransition, authorizeCompensatingReengage } from "./freeze";
import { getFreezeAuthorityVerifier, makeFreezeAuthorityHooks } from "./freezeAuthority";
import { ensureFreezeAuthorityInitialized, getFreezeAuthorityInitStatus, requireFreezeAuthorityAtStartup } from "./authorityConfig";
import { assertKillSwitchConfirmation, decideKillSwitchTransition, findKillSwitchIntent, checkKillSwitchIntentReuse, recordKillSwitchEngageIntent } from "./killSwitch";
import { freezeProtocol, evaluateGateB } from "./trialProtocol";
import { anchorAuditHead, verifyFullIntegrity, type IntegrityReport } from "./ledgerVerify";
import { verifyPermissionState } from "./permissionVerify";
// §25: in-transaction raw verifiers + operation-id reuse check for the
// four BLOCKED handlers (L-S23-2 closure). See section25Handlers.ts.
import { verifyAuditChainRaw, verifyPermissionStateRaw, checkPermTriggersRaw, latestPermissionEventAgeMs, readAuditHeadRaw, findOperationIntent, checkOperationIntentReuse } from "./section25Handlers";
import { FileAuditAnchorStore, resolveAuditAnchorStore, verifyAnchorStatus } from "./auditAnchor";
import { getSecurityConfig, resolveSecurityMode, setSecurityConfig } from "./securityMode";
import { parseBackupManifest, verifyRestoredPair, type BackupManifest } from "./auditBackup";
import { setAuditAnchorGate } from "./execution";

/** §12 P4 / Task 2: audit-anchor store for getHealth integrity reporting.
 * Resolved once at module load from `AUDIT_ANCHOR_PATH`:
 * - set → `FileAuditAnchorStore` (append-only file, checksummed records,
 *   fsync on append; see `server/src/auditAnchor.ts` for its threat
 *   model — it stops a DB-only attacker, NOT anyone with VM filesystem
 *   write access) and the fail-closed write gate in execution.ts is
 *   armed, so new audit entries are refused while anchor verification
 *   fails or the store is unavailable/corrupt.
 * - unset → `InMemoryAuditAnchorStore` (mechanism-only, exactly as in
 *   Phase 4: a restart re-anchors, the write gate stays open, and the
 *   anchor proves the mechanism within one worker lifetime only).
 * The production store the SQL writer cannot reach at all (separate
 * credentials/host, object-lock storage, or a timestamping service) is
 * still an owner/platform decision (D-7, OPEN); implementing
 * `AuditAnchorStore` against it and pointing `AUDIT_ANCHOR_PATH` — or
 * the platform's equivalent — at it is the integration step.
 *
 * Section 14 Task 2: production security mode (see securityMode.ts).
 * The mode is resolved first, then the store — in production mode the
 * file store is strict (re-reads on every access, so a mid-run file
 * replacement is detected). The pinned security config holds the ONE
 * store instance shared by the execution gate, the integrity checks
 * and getHealth; a second instance over the same file would disagree
 * about what it has seen. */
const secMode = resolveSecurityMode();
const auditAnchor = resolveAuditAnchorStore(process.env, { strict: secMode.mode === "production" });
setSecurityConfig({ mode: secMode.mode, modeRaw: secMode.raw, invalidReason: secMode.invalidReason, anchor: auditAnchor });

/** §27 FIX-2 (R67-3): books whose learning writes must defer under
 * freeze. Unreadable freeze state defers BOTH books (lessons are
 * derived data; deferral is always safe, writing under an
 * unverified freeze is not). */
async function frozenLearningServers(ctx: Ctx): Promise<Set<"forex" | "meme">> {
  try {
    const snap = await readFreezeStateStandalone(rawMutationClient(ctx.db<typeof schema>()));
    const out = new Set<"forex" | "meme">();
    if (effectiveFrozen(snap, "forex")) out.add("forex");
    if (effectiveFrozen(snap, "meme")) out.add("meme");
    return out;
  } catch {
    return new Set(["forex", "meme"]);
  }
}
const auditAnchorStore = auditAnchor.store;
if (auditAnchor.kind === "file") setAuditAnchorGate(auditAnchorStore);

// §13C Task 3: the executeEntry Critical-integrity gate verifies
// against this same store (read-only — the gate never advances it).
// Same in-memory limits as above: Task 2's durable external store
// plugs in here by replacing this instance.
setIntegrityAnchorStore(auditAnchorStore);

// §26 R25-3 — freeze-authority startup arming (STRICT-OR-FAIL).
// THE production startup path: the Hatch worker loads this module
// at boot (`loadActions` in the runtime's worker.js — a load
// failure writes "[ts-worker] failed to load actions" and the
// worker exits 1, so a throw here FAILS THE BOOT). This top-level
// await runs `requireFreezeAuthorityAtStartup()`, which throws
// unless strict mode is explicitly configured, valid, and armed:
// missing, malformed, incomplete, or audit-only config all fail
// the process. No silent fallback to permissive mode, of any kind.
// An unreachable authority does NOT fail the boot (outage is not
// misconfiguration; the in-transaction receipt checks need no
// network and stay fail-closed).
//
// The gate runs whenever this module boots as a Hatch worker:
// `HATCH_SPACE_SLUG` is required by the worker (`requireEnv`) and
// is never set by `bun tests/...`. A test harness importing this
// module as a library is NOT a server boot — it must stay able to
// construct audit-only / malformed / unconfigured states to test
// the enforcement layer, which is exactly what the §25/§26 suites
// do. The in-transaction refusal in `assertFreezeForMutation` is
// the context-independent protection; the startup gate is the
// deployment-level guarantee that a real boot never comes up
// unenforced.
//
// §27 (F06) — there is NO probe carve-out any more. Before §27 the
// `"__probe__"` value (the ctx-probe tool's synthetic slug) skipped
// the gate, and a fresh process with `HATCH_SPACE_SLUG='__probe__'`
// and no config executed the forgery (red-team F06). A probe mode
// that can execute mutations is not a probe mode: any set slug is
// a worker-shaped boot and must pass the strict-or-fail gate. A
// probe that needs to inspect this module must supply a valid
// strict configuration, or it fails at import — loudly, not
// silently unenforced.
const __workerSlug = process.env.HATCH_SPACE_SLUG;
if (__workerSlug) {
  await requireFreezeAuthorityAtStartup();
}

const APP_VERSION = "1.28.0";

/** Normalise a council vote row to provenance.ts VoteLike. A vote with
 *  no recorded source is a rule vote (source "fallback"); anything that
 *  is not buy/sell is a hold (abstention). */
const toVoteLike = (v: { agent: string; vote: string; confidence?: number; source?: string }): VoteLike => ({
  agent: v.agent,
  vote: v.vote === "buy" || v.vote === "sell" ? v.vote : "hold",
  confidence: typeof v.confidence === "number" ? v.confidence : 0,
  source: v.source === "nvidia" ? "nvidia" : v.source === "research" ? "research" : "fallback",
});

/* ---------------- Market config ---------------- */

type PairCfg = { pair: string; symbol: string; pipSize: number; decimals: number; spreadPips: number };
const PAIRS: PairCfg[] = [
  { pair: "EUR/USD", symbol: "EURUSD=X", pipSize: 0.0001, decimals: 5, spreadPips: 1.2 },
  { pair: "GBP/USD", symbol: "GBPUSD=X", pipSize: 0.0001, decimals: 5, spreadPips: 1.6 },
  { pair: "USD/JPY", symbol: "USDJPY=X", pipSize: 0.01, decimals: 3, spreadPips: 1.4 },
  { pair: "AUD/USD", symbol: "AUDUSD=X", pipSize: 0.0001, decimals: 5, spreadPips: 1.8 },
  { pair: "USD/CHF", symbol: "USDCHF=X", pipSize: 0.0001, decimals: 5, spreadPips: 1.7 },
  { pair: "USD/CAD", symbol: "USDCAD=X", pipSize: 0.0001, decimals: 5, spreadPips: 1.9 },
  { pair: "NZD/USD", symbol: "NZDUSD=X", pipSize: 0.0001, decimals: 5, spreadPips: 2.0 },
  { pair: "EUR/GBP", symbol: "EURGBP=X", pipSize: 0.0001, decimals: 5, spreadPips: 1.5 },
  { pair: "XAU/USD", symbol: "GC=F", pipSize: 0.1, decimals: 2, spreadPips: 25 },
];
const cfgOf = (pair: string): PairCfg => PAIRS.find((p) => p.pair === pair) ?? PAIRS[0]!;

/* ---------------- Live market feed ----------------
   Prices come from Yahoo Finance's public chart API (one call per pair,
   5-minute intraday bars for the current day). XAU/USD uses the COMEX
   gold futures contract GC=F, the standard live gold reference, because
   Yahoo has no spot XAUUSD ticker. If a pair's Yahoo fetch fails and no
   cached price exists, the spot rate is derived from the ExchangeRate
   API's free USD table (open.er-api.com). Prices are cached in the
   market_state row and refetched at most once every 45 seconds; between
   fetches the last real quote is served — prices never move artificially. */

type PairState = { price: number; open: number; history: number[];
  // T-05 quote provenance: where the price came from and when it was
  // observed. Rows persisted before this change lack these fields and
  // are treated as source "cache" with the row's fetchedAt timestamp.
  source?: QuoteProvenance["source"]; priceAtMs?: number; fetchedAtMs?: number };
type MarketData = { pairs: Record<string, PairState>; fetchedAt: number; attemptedAt: number };
const FEED_STALE_MS = 45_000;
const FEED_SOURCE = "Yahoo Finance";

async function fetchYahooPair(cfg: PairCfg): Promise<PairState | null> {
  try {
    const url = `https://query1.finance.yahoo.com/v8/finance/chart/${encodeURIComponent(cfg.symbol)}?interval=5m&range=1d`;
    const res = await fetch(url, { headers: { "User-Agent": "Mozilla/5.0" }, signal: AbortSignal.timeout(9000) });
    if (!res.ok) return null;
    const json = (await res.json()) as {
      chart?: { result?: Array<{ meta?: { regularMarketPrice?: unknown }; indicators?: { quote?: Array<{ close?: unknown[] }> } }> | null };
    };
    const result = json.chart?.result?.[0];
    if (!result) return null;
    const price = result.meta?.regularMarketPrice;
    if (typeof price !== "number" || !(price > 0)) return null;
    const closes = result.indicators?.quote?.[0]?.close ?? [];
    const history = closes.filter((c): c is number => typeof c === "number" && c > 0).slice(-120);
    if (history.length === 0) history.push(price);
    else if (history[history.length - 1] !== price) history.push(price);
    const nowMs = Date.now();
    return { price, open: history[0] ?? price, history, source: "yahoo", priceAtMs: nowMs, fetchedAtMs: nowMs };
  } catch {
    return null;
  }
}

async function fetchFallbackRates(): Promise<Record<string, number> | null> {
  try {
    const res = await fetch("https://open.er-api.com/v6/latest/USD", { signal: AbortSignal.timeout(9000) });
    if (!res.ok) return null;
    const json = (await res.json()) as { rates?: Record<string, number> };
    return json.rates ?? null;
  } catch {
    return null;
  }
}

function priceFromRates(pair: string, rates: Record<string, number>): number | null {
  const [base, quote] = pair.split("/");
  if (!base || !quote) return null;
  const perUsd = (code: string): number | null => (code === "USD" ? 1 : typeof rates[code] === "number" && rates[code]! > 0 ? rates[code]! : null);
  const b = perUsd(base);
  const q = perUsd(quote);
  if (b == null || q == null) return null;
  // rates are units per 1 USD: price of 1 base in quote = (quote per USD) / (base per USD)
  const price = q / b;
  return price > 0 ? price : null;
}

/** §28 fix2b (RT-D16): per-pair absolute sanity ranges + a
 *  process-lifetime last-accepted price per pair. Dropping a pair
 *  from the cache row (or deleting the row) does not reset the
 *  bound: a reappearing pair is checked against the last accepted
 *  price this process saw and against its absolute range, and a
 *  >25% jump from either is refused (the previous cached price is
 *  kept). The service-profile equivalent (direct
 *  market_state_refresh mutations) is flagged for the
 *  mutation-service owner in the fix2b report. */
const PAIR_SANITY_RANGE: Record<string, [number, number]> = {
  "EUR/USD": [0.5, 2], "GBP/USD": [0.8, 2.5], "USD/JPY": [50, 300],
  "AUD/USD": [0.3, 1.5], "USD/CHF": [0.5, 1.5], "USD/CAD": [0.8, 2],
  "NZD/USD": [0.3, 1.2], "EUR/GBP": [0.5, 1.5], "XAU/USD": [500, 10000],
};
const lastAcceptedPairPrice = new Map<string, number>();
function pairPriceAdmissible(pair: string, price: number, cachedPrice?: number): boolean {
  if (!Number.isFinite(price) || price <= 0) return false;
  const range = PAIR_SANITY_RANGE[pair];
  if (range && (price < range[0] || price > range[1])) return false;
  const reference = cachedPrice ?? lastAcceptedPairPrice.get(pair);
  if (reference != null && reference > 0) {
    const ratio = price / reference;
    if (ratio > 1.25 || ratio < 0.8) return false;
  }
  return true;
}

async function refreshMarket(current: MarketData | null): Promise<MarketData> {
  const now = Date.now();
  const results = await Promise.all(PAIRS.map(async (cfg) => ({ cfg, state: await fetchYahooPair(cfg) })));
  const pairs: Record<string, PairState> = { ...(current?.pairs ?? {}) };
  // Seed the last-accepted map from the cache being refreshed, so
  // a pair present now stays bound even if a later cache write
  // drops it.
  for (const [pair, st] of Object.entries(pairs)) {
    if (st && typeof st.price === "number" && st.price > 0 && !lastAcceptedPairPrice.has(pair)) {
      lastAcceptedPairPrice.set(pair, st.price);
    }
  }
  let got = 0;
  let fallbackRates: Record<string, number> | null | undefined;
  for (const { cfg, state } of results) {
    if (state) {
      // §28 fix2b (RT-D16): an inadmissible jump keeps the
      // previous cached price instead of poisoning the cache.
      if (!pairPriceAdmissible(cfg.pair, state.price, pairs[cfg.pair]?.price)) continue;
      pairs[cfg.pair] = state;
      lastAcceptedPairPrice.set(cfg.pair, state.price);
      got++;
      continue;
    }
    if (!pairs[cfg.pair]) {
      if (fallbackRates === undefined) fallbackRates = await fetchFallbackRates();
      if (fallbackRates) {
        const p = priceFromRates(cfg.pair, fallbackRates);
        if (p != null && pairPriceAdmissible(cfg.pair, p)) {
          pairs[cfg.pair] = { price: p, open: p, history: [p], source: "fallback-rates", priceAtMs: now, fetchedAtMs: now };
          lastAcceptedPairPrice.set(cfg.pair, p);
          got++;
        }
      }
    }
  }
  if (Object.keys(pairs).length === 0) {
    throw new Error("Live price feed is unavailable right now — please retry in a moment.");
  }
  return { pairs, fetchedAt: got > 0 ? now : (current?.fetchedAt ?? 0), attemptedAt: now };
}

async function loadMarket(ctx: Ctx): Promise<MarketData> {
  const db = ctx.db<typeof schema>();
  const rows = await db.select().from(schema.marketState).limit(1);
  const row = rows[0];
  let current: MarketData | null = null;
  let wasLegacySimulated = false;
  if (row) {
    try {
      const parsed = JSON.parse(row.data) as Partial<MarketData> & Record<string, PairState>;
      if (parsed && typeof parsed === "object" && parsed.pairs && typeof parsed.pairs === "object") {
        current = { pairs: parsed.pairs, fetchedAt: parsed.fetchedAt ?? 0, attemptedAt: parsed.attemptedAt ?? 0 };
      } else if (parsed && parsed["EUR/USD"]) {
        // Legacy simulated-feed cache. Simulated prices must not survive as a
        // fallback, so the refresh starts from an empty cache.
        wasLegacySimulated = true;
        current = null;
      }
    } catch {
      current = null;
    }
  }
  if (current && Object.keys(current.pairs).length > 0 && Date.now() - current.attemptedAt < FEED_STALE_MS) {
    return current;
  }
  const fresh = await refreshMarket(current);
  if (row) {
    await db.update(schema.marketState).set({ data: JSON.stringify(fresh), updatedAt: new Date() }).where(eq(schema.marketState.id, 1));
  } else {
    await db.insert(schema.marketState).values({ id: 1, data: JSON.stringify(fresh) });
  }
  if (wasLegacySimulated) {
    // §12 P2 (B-11): the one-time legacy-sim flat close is DELETED. A read
    // path (getDashboard via loadMarket) must never close positions: the
    // simulated-feed era ended long before v1.28.0, and any position open
    // at a live-feed transition stays open at live prices. The stale
    // simulated cache itself is still discarded (refresh starts from an
    // empty cache above); only the position mutation is gone.
    await addLog(ctx, "SYSTEM", "warn", `Feed switched from simulated to LIVE prices (${FEED_SOURCE}) — simulated cache discarded; open positions left untouched (no flat close since §12 P2)`);
  }
  return fresh;
}

async function ensureAccount(ctx: Ctx) {
  const db = ctx.db<typeof schema>();
  const rows = await db.select().from(schema.account).limit(1);
  if (!rows[0]) {
    // §28 + fix2b (RT-E04): bootstrap seeds the SAFE state — kill
    // switch ON and a ZERO balance. The pre-fix2b seed was the
    // legacy $100,000 starting balance, so deleting the account
    // row and letting any peer read reseed it resurrected a
    // tradable-scale balance (kill ON, but balance evidence
    // forged). A missing row now reseeds nothing tradable,
    // whatever the caller or freeze state; funding the paper
    // account is the owner's explicit resetAccount act.
    await db.insert(schema.account).values({ id: 1, balance: 0, startingBalance: 0, killSwitch: 1, peakEquity: 0, dayStartEquity: 0, dayAnchor: "" }).onConflictDoNothing();
    const seeded = (await db.select().from(schema.account).limit(1))[0];
    if (seeded) return seeded;
    return { id: 1, balance: 0, startingBalance: 0, killSwitch: 1, peakEquity: 0, dayStartEquity: 0, dayAnchor: "", updatedAt: new Date() };
  }
  return rows[0];
}

const DEFAULT_RISK = {
  // §28: conservative bootstrap — lot caps at the platform bounds
  // (0.3/trade, 0.9 total), not the pre-§28 1/3 lots.
  id: 1, dailyLossCapPct: 2, dailyLossCapUsd: 2000, maxDrawdownPct: 10, maxDrawdownUsd: 10000,
  maxLotPerTrade: 0.3, maxTotalLots: 0.9, maxOpenPositions: 5, maxTradesPerDay: 20,
  sizingMode: "risk_percent" as const, sizingRiskPct: 0.5, volSizing: 1, guardianVetoPct: 50, autoKill: 1,
};

async function ensureRisk(ctx: Ctx) {
  const db = ctx.db<typeof schema>();
  const rows = await db.select().from(schema.riskSettings).limit(1);
  if (!rows[0]) {
    await db.insert(schema.riskSettings).values({ ...DEFAULT_RISK });
    return { ...DEFAULT_RISK, updatedAt: new Date() };
  }
  return rows[0];
}

const round2 = (n: number) => Math.round(n * 100) / 100;
const round4 = (n: number) => Math.round(n * 10000) / 10000;
const todayKey = () => new Date().toISOString().slice(0, 10);

/* ---------------- Performance metrics ----------------
   All metrics are computed from real closed-trade P&L and the equity curve
   built from those trades in chronological order. Sharpe / Sortino use the
   per-step equity returns (one step per closed trade), annualised with
   sqrt(252) trading periods — labelled as an estimate in the UI. */

/* ---------------- Performance metrics ----------------
   All metrics are computed from real closed-trade P&L and the equity curve
   built from those trades in chronological order.
   T-09 (AT-15): the normative implementation is computeMetrics in
   server/src/validation.ts — profit factor is null when gross loss is 0
   (never 99, never infinity), Sharpe/Sortino are per-period (never
   annualised for a per-trade series) and null when undefined (fewer
   than 2 returns, zero SD, no downside), the series stops at ruin,
   and non-finite inputs throw instead of being coerced to zero.
   metricsFromPnls below is a NUMERIC ADAPTER over computeMetrics:
   11D — undefined profitFactor/sharpe/sortino are now NULL all the
   way to the client (never 0, never 99, never infinity), so the UI
   renders them as "—" instead of a fake 0.00. The remaining fields
   stay numeric (0 when there are no trades). Gate decisions (trial
   verdicts, optimizer survival, Gate B) MUST use computeMetrics
   directly and treat null as "cannot be evaluated", never as 0.
   The PF-99 sentinel is deleted everywhere; a Sharpe-sign check
   must never be reintroduced (AT-15 forbids it). */

type Metrics = {
  totalTrades: number; wins: number; losses: number; winRate: number;
  grossProfit: number; grossLoss: number; profitFactor: number | null; netPnl: number;
  avgWin: number; avgLoss: number; largestWin: number; largestLoss: number;
  expectancy: number; maxDrawdown: number; maxDrawdownPct: number;
  sharpe: number | null; sortino: number | null; totalReturnPct: number;
  // T-09: ruin flags from computeMetrics, surfaced on the legacy type
  // so trial verdicts can report a truncated series honestly.
  ruined?: boolean; excludedAfterRuin?: number;
};

export function metricsFromPnls(pnls: number[], startingBalance: number): Metrics {
  const m = computeMetrics(pnls, startingBalance);
  return {
    totalTrades: m.totalTrades, wins: m.wins, losses: m.losses,
    winRate: m.winRate ?? 0,
    grossProfit: m.grossProfit ?? 0, grossLoss: m.grossLoss ?? 0,
    profitFactor: m.profitFactor, // 11D: null preserved — undefined PF is "—" in the UI, never 0
    netPnl: m.netPnl ?? 0,
    avgWin: m.avgWin ?? 0, avgLoss: m.avgLoss ?? 0,
    largestWin: m.largestWin ?? 0, largestLoss: m.largestLoss ?? 0,
    expectancy: m.expectancy ?? 0,
    maxDrawdown: m.maxDrawdown ?? 0, maxDrawdownPct: m.maxDrawdownPct ?? 0,
    sharpe: m.sharpe, sortino: m.sortino, // 11D: null preserved (see above)
    totalReturnPct: m.totalReturnPct ?? 0,
    ruined: m.ruined, excludedAfterRuin: m.excludedAfterRuin,
  };
}

/* ---------------- Financial intelligence breakdowns (Phase 6) ----------------
   Period / weekly / monthly / frequency views derived ONLY from real
   closed-trade rows already in the database, in chronological order.
   Nothing here invents a trade, a price or a statistic: an empty period
   returns zero-trade metrics with hasData=false and the UI renders an
   honest unavailable state for it. Equity at a period's start is the
   account starting balance plus every real P&L closed before it, so a
   period's drawdown / return % are measured from where the account
   actually stood when the period began. */

type ClosedLike = { pnl: number; closedAt: Date | null; openedAt: Date };

const MONTH_NAMES = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"];

function mondayOfWeekUTC(d: Date): Date {
  const x = new Date(Date.UTC(d.getUTCFullYear(), d.getUTCMonth(), d.getUTCDate()));
  const dow = x.getUTCDay(); // 0 Sun … 6 Sat
  const diff = dow === 0 ? -6 : 1 - dow;
  x.setUTCDate(x.getUTCDate() + diff);
  return x;
}

type PeriodOut = { key: string; label: string; metrics: Metrics; hasData: boolean };
type BucketOut = { key: string; label: string; pnl: number; trades: number; wins: number; losses: number; winRate: number; profitFactor: number | null; avgWin: number; avgLoss: number };

function bucketFromPnls(key: string, label: string, pnls: number[]): BucketOut {
  const m = metricsFromPnls(pnls, 1);
  return { key, label, pnl: m.netPnl, trades: m.totalTrades, wins: m.wins, losses: m.losses, winRate: m.winRate, profitFactor: m.profitFactor, avgWin: m.avgWin, avgLoss: m.avgLoss };
}

function buildFinancialBreakdown(closedAsc: ClosedLike[], startingBalance: number) {
  const now = new Date();
  const todayStart = new Date(Date.UTC(now.getUTCFullYear(), now.getUTCMonth(), now.getUTCDate()));
  const weekStart = mondayOfWeekUTC(now);
  const monthStart = new Date(Date.UTC(now.getUTCFullYear(), now.getUTCMonth(), 1));
  const last30Start = new Date(now.getTime() - 30 * 86_400_000);
  const closedAtOf = (p: ClosedLike) => p.closedAt ?? p.openedAt;
  const equityBefore = (cutoff: Date) => startingBalance + closedAsc.filter((p) => closedAtOf(p).getTime() < cutoff.getTime()).reduce((a, p) => a + p.pnl, 0);
  const period = (key: string, label: string, from: Date | null): PeriodOut => {
    const rows = from ? closedAsc.filter((p) => closedAtOf(p).getTime() >= from.getTime()) : closedAsc;
    const eqStart = from ? equityBefore(from) : startingBalance;
    return { key, label, metrics: metricsFromPnls(rows.map((p) => p.pnl), eqStart), hasData: rows.length > 0 };
  };
  const periods: PeriodOut[] = [
    period("today", "Today", todayStart),
    period("week", "This week", weekStart),
    period("month", "This month", monthStart),
    period("last30", "Last 30 days", last30Start),
    period("all", "All time", null),
  ];
  // Weekly buckets (Monday-start, UTC) — only weeks that contain a real close.
  const byWeek = new Map<string, { label: string; pnls: number[] }>();
  for (const p of closedAsc) {
    const d = closedAtOf(p);
    const mon = mondayOfWeekUTC(d);
    const key = mon.toISOString().slice(0, 10);
    const label = `Week of ${mon.getUTCDate()} ${MONTH_NAMES[mon.getUTCMonth()] ?? ""} ${mon.getUTCFullYear()}`;
    const b = byWeek.get(key) ?? { label, pnls: [] };
    b.pnls.push(p.pnl);
    byWeek.set(key, b);
  }
  const weekly: BucketOut[] = [...byWeek.entries()].sort((a, b) => a[0].localeCompare(b[0])).slice(-8).map(([key, b]) => bucketFromPnls(key, b.label, b.pnls));
  // Monthly buckets — only months that contain a real close.
  const byMonth = new Map<string, { label: string; pnls: number[] }>();
  for (const p of closedAsc) {
    const d = closedAtOf(p);
    const key = `${d.getUTCFullYear()}-${String(d.getUTCMonth() + 1).padStart(2, "0")}`;
    const label = `${MONTH_NAMES[d.getUTCMonth()] ?? ""} ${d.getUTCFullYear()}`;
    const b = byMonth.get(key) ?? { label, pnls: [] };
    b.pnls.push(p.pnl);
    byMonth.set(key, b);
  }
  const monthly: BucketOut[] = [...byMonth.entries()].sort((a, b) => a[0].localeCompare(b[0])).slice(-6).map(([key, b]) => bucketFromPnls(key, b.label, b.pnls));
  // Trading frequency — calendar span from the first real trade to now.
  const firstAt = closedAsc[0] ? closedAtOf(closedAsc[0]!) : null;
  const calendarDays = firstAt ? Math.max(1, Math.ceil((now.getTime() - firstAt.getTime()) / 86_400_000)) : 0;
  const activeDays = new Set(closedAsc.map((p) => closedAtOf(p).toISOString().slice(0, 10))).size;
  const total = closedAsc.length;
  const holdHours = closedAsc.filter((p) => p.closedAt).map((p) => (p.closedAt!.getTime() - p.openedAt.getTime()) / 3_600_000).filter((h) => h >= 0);
  const frequency = {
    tradesPerDay: calendarDays > 0 ? round2(total / calendarDays) : 0,
    tradesPerWeek: calendarDays > 0 ? round2((total / calendarDays) * 7) : 0,
    tradesPerMonth: calendarDays > 0 ? round2((total / calendarDays) * 30) : 0,
    activeDays, calendarDays,
    tradesToday: periods[0]!.metrics.totalTrades,
    tradesThisWeek: periods[1]!.metrics.totalTrades,
    tradesThisMonth: periods[2]!.metrics.totalTrades,
    avgHoldHours: holdHours.length ? round2(holdHours.reduce((a, b) => a + b, 0) / holdHours.length) : null,
  };
  return { periods, weekly, monthly, frequency };
}

/* ---------------- Historical data (backtests) ----------------
   Real historical OHLC bars from the same Yahoo Finance chart API as the
   live feed. Daily bars for 6mo/1y/2y, hourly bars for 1mo/3mo. */

type Bar = { ts: number; open: number; high: number; low: number; close: number };
const RANGE_CFG: Record<string, { interval: string; periodsPerYear: number }> = {
  "1mo": { interval: "1h", periodsPerYear: 252 * 24 },
  "3mo": { interval: "1h", periodsPerYear: 252 * 24 },
  "6mo": { interval: "1d", periodsPerYear: 252 },
  "1y": { interval: "1d", periodsPerYear: 252 },
  "2y": { interval: "1d", periodsPerYear: 252 },
};

async function fetchHistory(cfg: PairCfg, range: string): Promise<Bar[]> {
  const rc = RANGE_CFG[range] ?? RANGE_CFG["6mo"]!;
  const url = `https://query1.finance.yahoo.com/v8/finance/chart/${encodeURIComponent(cfg.symbol)}?interval=${rc.interval}&range=${range}`;
  const res = await fetch(url, { headers: { "User-Agent": "Mozilla/5.0" }, signal: AbortSignal.timeout(15000) });
  if (!res.ok) throw new Error(`Historical feed returned ${res.status} for ${cfg.pair}`);
  const json = (await res.json()) as {
    chart?: { result?: Array<{ timestamp?: number[]; indicators?: { quote?: Array<{ open?: unknown[]; high?: unknown[]; low?: unknown[]; close?: unknown[] }> } }> | null };
  };
  const result = json.chart?.result?.[0];
  const ts = result?.timestamp ?? [];
  const q = result?.indicators?.quote?.[0];
  const bars: Bar[] = [];
  for (let i = 0; i < ts.length; i++) {
    const o = q?.open?.[i]; const h = q?.high?.[i]; const l = q?.low?.[i]; const c = q?.close?.[i];
    if (typeof o === "number" && typeof h === "number" && typeof l === "number" && typeof c === "number" && c > 0) {
      bars.push({ ts: (ts[i] ?? 0) * 1000, open: o, high: h, low: l, close: c });
    }
  }
  return bars;
}

/* ---------------- Backtest engine ----------------
   Replays the exact same signalFor() strategies the live fleet uses over
   historical bars. One open position per pair at a time (same rule as live),
   entry at the signal bar's close adjusted for the pair's typical spread,
   exits on stop-loss / take-profit using bar highs & lows (stop checked
   first when both are inside one bar — the conservative assumption), or a
   forced close at the final bar. No look-ahead: a signal at bar i can only
   use bars up to i. */

type BtTrade = {
  pair: string; direction: string; entry: number; exit: number; entryTs: number; exitTs: number;
  lotSize: number; pnl: number; reason: string;
};
type BtConfig = {
  strategy: string; lotSize: number; stopLossPips: number; takeProfitPips: number;
  sizingMode: string; sizingRiskPct: number; startingBalance: number;
};

// T-06: lotForSizing DELETED — backtests size through instruments.sizeForRisk
// (instrument-correct pip values, AT-06 cap rejection). The old $10/pip
// flat rule mispriced USD/JPY and EUR/GBP (forensic §4.1).

function conversionCloseAt(bars: Bar[], ts: number): number | null {
  // Exact-timestamp lookup of the conversion instrument's close (EUR/GBP
  // needs the GBP/USD close at the same bar). No forward-fill, no
  // back-fill, no interpolation: a missing bar returns null and the
  // sizing call falls back to the legacy flat rule explicitly.
  for (const b of bars) if (b.ts === ts) return b.close;
  return null;
}

function runBacktestOnBars(pairCfg: PairCfg, bars: Bar[], cfg: BtConfig, equityStart: number, conversionBars?: Bar[]): { trades: BtTrade[]; equityAfter: number } {
  const trades: BtTrade[] = [];
  let equity = equityStart;
  let open: { direction: "buy" | "sell"; entry: number; sl: number; tp: number; lot: number; entryTs: number } | null = null;
  const closes: number[] = [];
  const spread = pairCfg.spreadPips * pairCfg.pipSize;
  for (let i = 0; i < bars.length; i++) {
    const bar = bars[i]!;
    closes.push(bar.close);
    if (equity <= 0) break; // ruined — a real account stops here
    // Exit check on this bar's range (for positions opened on earlier bars)
    if (open) {
      let exitPrice: number | null = null;
      let reason = "";
      if (open.direction === "buy") {
        if (bar.low <= open.sl) { exitPrice = open.sl; reason = "Stop loss"; }
        else if (bar.high >= open.tp) { exitPrice = open.tp; reason = "Take profit"; }
      } else {
        if (bar.high >= open.sl) { exitPrice = open.sl; reason = "Stop loss"; }
        else if (bar.low <= open.tp) { exitPrice = open.tp; reason = "Take profit"; }
      }
      if (exitPrice != null) {
        // T-09 (COST_MODEL_V1, spread both sides): the closing trade
        // pays the spread again — a buy exits by selling at the bid
        // (trigger - spread), a sell exits by buying at the ask
        // (trigger + spread). P&L is instrument-correct with the
        // conversion rate at the exit bar (EUR/GBP); the legacy flat
        // rule applies only inside pnlFor when conversion is
        // unavailable, explicitly.
        const fill = open.direction === "buy" ? exitPrice - spread : exitPrice + spread;
        const convExit = pairCfg.pair === "EUR/GBP" && conversionBars ? conversionCloseAt(conversionBars, bar.ts) : null;
        const pnl = pnlForExit(pairCfg, open.direction, open.entry, fill, open.lot, convExit);
        equity += pnl;
        trades.push({ pair: pairCfg.pair, direction: open.direction, entry: open.entry, exit: fill, entryTs: open.entryTs, exitTs: bar.ts, lotSize: open.lot, pnl, reason });
        open = null;
      }
    }
    // Entry check — signal uses only closes up to and including this bar
    if (!open && i >= 22 && i < bars.length - 1) {
      const sig = signalFor(cfg.strategy, closes, bar.close);
      if (sig) {
        // T-06: backtest sizing is the same instrument-correct function as
        // live sizing. Fixed mode keeps the configured lot; risk-% mode
        // sizes by instrument-correct pip value. A sizing rejection means
        // no backtest entry (AT-06) — never a silently shrunk lot.
        let lot: number;
        if (cfg.sizingMode === "risk_percent" && cfg.stopLossPips > 0) {
          const conversionClose = pairCfg.pair === "EUR/GBP" && conversionBars ? conversionCloseAt(conversionBars, bar.ts) : null;
          const instrumentBt = instrumentFor(pairCfg.pair);
          if (!instrumentBt) continue;
          const sizing = sizeForRisk(instrumentBt, {
            equity, riskPct: cfg.sizingRiskPct, stopDistancePips: cfg.stopLossPips,
            price: bar.close, conversionRate: conversionClose, maxLot: 5,
          });
          if (!sizing.ok) continue;
          lot = sizing.lot;
        } else {
          lot = cfg.lotSize;
        }
        const entry = sig === "buy" ? bar.close + spread : bar.close - spread; // T-09: spread on both sides — a seller receives the bid
        const sl = sig === "buy" ? entry - cfg.stopLossPips * pairCfg.pipSize : entry + cfg.stopLossPips * pairCfg.pipSize;
        const tp = sig === "buy" ? entry + cfg.takeProfitPips * pairCfg.pipSize : entry - cfg.takeProfitPips * pairCfg.pipSize;
        open = { direction: sig, entry, sl, tp, lot, entryTs: bar.ts };
      }
    }
  }
  if (open && bars.length) {
    const last = bars[bars.length - 1]!;
    // T-09: forced close also pays the exit-side spread.
    const fill = open.direction === "buy" ? last.close - spread : last.close + spread;
    const convLast = pairCfg.pair === "EUR/GBP" && conversionBars ? conversionCloseAt(conversionBars, last.ts) : null;
    const pnl = pnlForExit(pairCfg, open.direction, open.entry, fill, open.lot, convLast);
    equity += pnl;
    trades.push({ pair: pairCfg.pair, direction: open.direction, entry: open.entry, exit: fill, entryTs: open.entryTs, exitTs: last.ts, lotSize: open.lot, pnl, reason: "End of data" });
  }
  return { trades, equityAfter: equity };
}

/** Backtest exit P&L: instrument-correct via pnlForInstrument with the
 *  conversion rate at the exit bar; the legacy flat $10/pip rule
 *  applies ONLY inside pnlFor when conversion is unavailable
 *  (EUR/GBP without a GBP/USD bar) — the same explicit fallback as
 *  settlement (T-06/T-09). */
function pnlForExit(pairCfg: PairCfg, direction: "buy" | "sell", entry: number, fill: number, lot: number, conversionRate: number | null): number {
  const instrument = instrumentFor(pairCfg.pair);
  if (instrument) {
    const correct = pnlForInstrument(instrument, direction, entry, fill, lot, conversionRate);
    if (correct != null) return correct;
  }
  return pnlFor(pairCfg.pair, direction, entry, fill, lot);
}

/* ---------------- Risk guard + forward snapshots ---------------- */

type RiskStatus = {
  equity: number; balance: number; floatingPnl: number;
  dailyLoss: number; dailyLossPct: number; dailyLossCapUsd: number; dailyLossCapPct: number; dailyLossUsedPct: number;
  drawdown: number; drawdownPct: number; maxDrawdownCapUsd: number; maxDrawdownCapPct: number; drawdownUsedPct: number;
  peakEquity: number; totalLots: number; openCount: number; tradesToday: number;
  breached: boolean; breachReasons: string[]; nearLimit: boolean;
};

async function computeRiskStatus(ctx: Ctx, market: MarketData | null): Promise<{ status: RiskStatus; risk: Awaited<ReturnType<typeof ensureRisk>>; acct: Awaited<ReturnType<typeof ensureAccount>> }> {
  const db = ctx.db<typeof schema>();
  const acct = await ensureAccount(ctx);
  const risk = await ensureRisk(ctx);
  const openRows = await db.select().from(schema.positions).where(eq(schema.positions.status, "open"));
  let floating = 0;
  let totalLots = 0;
  for (const p of openRows) {
    totalLots += p.lotSize;
    if (market) {
      const price = market.pairs[p.pair]?.price;
      if (price != null) floating += pnlFor(p.pair, p.direction, p.entryPrice, price, p.lotSize);
    }
  }
  const equity = acct.balance + floating;
  // Day anchor rollover
  const today = todayKey();
  let dayStart = acct.dayStartEquity;
  if (acct.dayAnchor !== today) {
    dayStart = equity;
    await db.update(schema.account).set({ dayStartEquity: equity, dayAnchor: today, peakEquity: Math.max(acct.peakEquity, equity), updatedAt: new Date() }).where(eq(schema.account.id, 1));
  }
  const peak = Math.max(acct.peakEquity, equity);
  if (peak > acct.peakEquity) {
    await db.update(schema.account).set({ peakEquity: peak, updatedAt: new Date() }).where(eq(schema.account.id, 1));
  }
  const dailyLoss = Math.max(0, dayStart - equity);
  const dailyLossPct = dayStart > 0 ? (dailyLoss / dayStart) * 100 : 0;
  const dailyCapUsd = Math.min(risk.dailyLossCapUsd, (risk.dailyLossCapPct / 100) * acct.startingBalance);
  const drawdown = Math.max(0, peak - equity);
  const drawdownPct = peak > 0 ? (drawdown / peak) * 100 : 0;
  const ddCapUsd = Math.min(risk.maxDrawdownUsd, (risk.maxDrawdownPct / 100) * acct.startingBalance);
  // Only today's closes are needed for the daily counter — filter in SQL
  // instead of loading the entire closed-trade history on every poll/tick.
  const dayStartUtc = new Date(`${today}T00:00:00.000Z`);
  const closedToday = await db.select({ id: schema.positions.id }).from(schema.positions)
    .where(and(eq(schema.positions.status, "closed"), gte(schema.positions.closedAt, dayStartUtc)));
  const tradesToday = closedToday.length
    + openRows.filter((p) => p.openedAt.toISOString().slice(0, 10) === today).length;
  const reasons: string[] = [];
  if (dailyLoss >= dailyCapUsd && dailyCapUsd > 0) reasons.push(`Daily loss cap hit — down ${"$"}${dailyLoss.toFixed(2)} today (cap ${"$"}${dailyCapUsd.toFixed(2)})`);
  if (drawdown >= ddCapUsd && ddCapUsd > 0) reasons.push(`Max drawdown limit hit — ${drawdownPct.toFixed(2)}% from peak (cap ${risk.maxDrawdownPct}%)`);
  if (openRows.length >= risk.maxOpenPositions) reasons.push(`Max open positions reached (${risk.maxOpenPositions})`);
  if (totalLots >= risk.maxTotalLots) reasons.push(`Max total exposure reached (${risk.maxTotalLots} lots)`);
  if (tradesToday >= risk.maxTradesPerDay) reasons.push(`Max trades per day reached (${risk.maxTradesPerDay})`);
  const dailyUsed = dailyCapUsd > 0 ? (dailyLoss / dailyCapUsd) * 100 : 0;
  const ddUsed = ddCapUsd > 0 ? (drawdown / ddCapUsd) * 100 : 0;
  return {
    risk, acct,
    status: {
      equity: round2(equity), balance: acct.balance, floatingPnl: round2(floating),
      dailyLoss: round2(dailyLoss), dailyLossPct: round2(dailyLossPct),
      dailyLossCapUsd: round2(dailyCapUsd), dailyLossCapPct: risk.dailyLossCapPct, dailyLossUsedPct: round2(Math.min(999, dailyUsed)),
      drawdown: round2(drawdown), drawdownPct: round2(drawdownPct),
      maxDrawdownCapUsd: round2(ddCapUsd), maxDrawdownCapPct: risk.maxDrawdownPct, drawdownUsedPct: round2(Math.min(999, ddUsed)),
      peakEquity: round2(peak), totalLots: round2(totalLots), openCount: openRows.length, tradesToday,
      breached: reasons.length > 0, breachReasons: reasons,
      nearLimit: dailyUsed >= 75 || ddUsed >= 75,
    },
  };
}

async function recordSnapshot(ctx: Ctx, market: MarketData | null) {
  const db = ctx.db<typeof schema>();
  const { status } = await computeRiskStatus(ctx, market);
  const acct = await ensureAccount(ctx);
  const closed = await db.select().from(schema.positions).where(eq(schema.positions.status, "closed"));
  const wins = closed.filter((p) => p.pnl > 0).length;
  const today = todayKey();
  const existing = await db.select().from(schema.equitySnapshots).where(eq(schema.equitySnapshots.snapshotDate, today));
  const row = {
    snapshotDate: today, balance: acct.balance, equity: status.equity, startingBalance: acct.startingBalance,
    totalPnl: round2(acct.balance - acct.startingBalance), dailyPnl: round2(status.equity - acct.dayStartEquity),
    drawdownPct: status.drawdownPct, openPositions: status.openCount, closedTrades: closed.length,
    wins, winRate: closed.length ? round2((wins / closed.length) * 100) : 0,
  };
  if (existing[0]) await db.update(schema.equitySnapshots).set(row).where(eq(schema.equitySnapshots.id, existing[0].id));
  else await db.insert(schema.equitySnapshots).values(row);
}

async function enforceRiskBreach(ctx: Ctx, market: MarketData | null): Promise<RiskStatus> {
  const { status, risk } = await computeRiskStatus(ctx, market);
  const acct = await ensureAccount(ctx);
  const hardBreach = status.breachReasons.some((r) => r.startsWith("Daily loss") || r.startsWith("Max drawdown"));
  if (hardBreach && risk.autoKill === 1 && acct.killSwitch !== 1) {
    // §17 Task B (F-16F-01 fix): auto-kill is Class 1 PROTECTIVE — it
    // must engage even while the audit service is down, and its event
    // must not be silently lost. engageProtectiveShutdown flips first,
    // pauses agents, and records the event via the normal audit write
    // or the durable emergency outbox. It never throws for audit
    // reasons; a failed flip (ok:false) is logged loudly here because
    // the breach is still standing.
    const db = ctx.db<typeof schema>();
    const engaged = await engageProtectiveShutdown(db as never, "forex", "system", `RISK LIMIT BREACHED — auto kill switch engaged. ${status.breachReasons.join(" · ")}`);
    if (!engaged.ok) {
      await addLog(ctx, "SYSTEM", "error", `RISK LIMIT BREACHED but the auto kill switch FAILED to engage: ${engaged.error ?? "unknown error"} — no new trades will open only if the switch is verified manually. ${status.breachReasons.join(" · ")}`);
    } else {
      const auditNote = engaged.event.audited
        ? "engagement audited"
        : engaged.event.outboxed
          ? `engagement queued in the emergency outbox (${engaged.event.eventId}) for reconciliation — audit authority unavailable`
          : `engagement audit record LOST: ${engaged.event.outboxError ?? "unknown audit failure"}`;
      await addLog(ctx, "SYSTEM", "error", `RISK LIMIT BREACHED — auto kill switch engaged. ${status.breachReasons.join(" · ")}. ${engaged.agentsPaused} agent(s) paused, no new trades until the kill switch is released. ${auditNote}${engaged.error ? ` WARNING: ${engaged.error}` : ""}`);
    }
  }
  return status;
}

// T-06: sizedLot DELETED — all live sizing goes through
// instruments.sizeForRisk (one instrument-correct function).

/* ---------------- Volatility (ATR from closes) ----------------
   ATR in pips from a close series: average absolute bar-to-bar move over
   the last 20 bars, expressed in the pair's pips. Used for volatility
   position sizing, spike detection (Guardian veto) and AI context. */

function atrPips(pair: string, history: number[]): number {
  const cfg = cfgOf(pair);
  if (history.length < 6) return 0;
  const steps: number[] = [];
  for (let i = Math.max(1, history.length - 20); i < history.length; i++) {
    steps.push(Math.abs(history[i]! - history[i - 1]!));
  }
  if (!steps.length) return 0;
  const avg = steps.reduce((a, b) => a + b, 0) / steps.length;
  return Math.round((avg / cfg.pipSize) * 10) / 10;
}

/* Volatility-aware sizing: the effective stop distance is the WIDER of the
   configured stop-loss and 2× ATR, so in a volatile market the same risk %
   buys a smaller position; in a quiet market it never exceeds the plain
   risk-% size by more than the configured stop implies. */
// T-06: sizedLotVol DELETED — volatility-aware effective stops
// (max(configured SL, 2x ATR)) now live inside instruments.sizeForRisk.

/* ---------------- AI brains — live Nvidia endpoint reasoning ----------------
   When an agent has an endpoint URL + API key saved, its council vote is
   produced by actually calling that endpoint (OpenAI-compatible chat
   completions — the Nvidia integrate API) with the pair's real market
   context: price, day change, SMA structure, ATR volatility, recent
   closes and the live risk state. Each role gets a role-specific brief.
   Successful votes are cached per agent+pair for 10 minutes (failures for
   1 minute) so the 5-minute engine tick doesn't hammer the endpoint, the
   council deliberates on at most 2 pairs per tick to bound tick latency,
   and every call — or fallback — is recorded in ai_decisions. If the
   endpoint is missing, times out or errors, the agent falls back to its
   rule signal and that fallback is logged as such: the UI never pretends
   a rule vote was AI reasoning. */

type AiVote = { vote: "buy" | "sell" | "hold"; confidence: number; reasoning: string; source: "nvidia" | "fallback" | "research"; model: string };
const aiCache = new Map<string, { at: number; v: AiVote }>();
/* Successful NVIDIA votes are reused for up to 10 minutes: the background
   runner ticks every 5 minutes, so a 3-minute cache expired before every
   single tick and forced a full round of slow endpoint calls each time —
   under that load the calls timed out and the council silently fell back
   to rules. Failures are cached for only 1 minute so a recovered endpoint
   is retried quickly instead of pinning the fleet to rule votes. */
const AI_CACHE_MS = 600_000;
const AI_FALLBACK_CACHE_MS = 60_000;
/* One slow NVIDIA response must not sink the whole council. Council calls
   are staggered (each member starts a few hundred ms after the previous
   one, so the endpoint never takes five simultaneous hits), retried up to
   3 times with growing per-attempt timeouts and jittered backoff (a
   transient timeout is retried; a dead key or retired model is not), and
   the council waits at most COUNCIL_VOTE_DEADLINE_MS for any single
   vote — a call that runs past the deadline counts as a rule fallback
   for that vote while the real call finishes in the background and is
   still cached and recorded when it lands. */
const AI_ATTEMPT_TIMEOUTS_MS = [30_000, 45_000, 60_000];
const AI_COUNCIL_STAGGER_MS = 400;
const COUNCIL_VOTE_DEADLINE_MS = 60_000;
/* Brain status is computed from recorded votes; once the newest recorded
   vote is older than this, the status is a "last known" state, not a
   live reading — the API says so (stale: true) and the UI labels it with
   its real age instead of presenting an old fallback as current. */
const BRAIN_STALE_MS = 15 * 60_000;

const sleep = (ms: number) => new Promise<void>((resolve) => setTimeout(resolve, ms));
/* Deterministic per agent+pair+attempt jitter: the fleet's retries land
   at different moments instead of hammering the endpoint in lockstep. */
function aiJitterMs(seed: string, spread: number): number {
  let h = 0;
  for (let i = 0; i < seed.length; i++) h = (h * 31 + seed.charCodeAt(i)) >>> 0;
  return spread > 0 ? h % spread : 0;
}
/* The fleet model — named by the user (2026-12-08): every agent, Jarvis
   included, reasons through this exact NVIDIA model. Verified live against
   the stored key: with thinking disabled it returns clean vote JSON in
   ~1.7s. (The earlier default, meta/llama-3.3-70b-instruct, is end-of-life
   on this endpoint — HTTP 410.) */
const FLEET_MODEL = "nvidia/nemotron-3-ultra-550b-a55b";

const ROLE_BRIEFS: Record<string, string> = {
  "Analyst": "You are the team's Analyst. Judge the technical structure only: trend direction from the moving averages, momentum, and whether price is extended or coiled. Ignore account risk.",
  "Market Scanner": "You are the team's Market Scanner. Judge whether this pair is breaking out of its recent range or setting up a fresh move right now. Favour decisive range breaks; otherwise hold.",
  "Strategist": "You are the team's Strategist. Judge the bigger picture: does a trade here fit a sensible plan with the stated stop and target, or is this chasing noise? Favour asymmetric setups.",
  "Risk Guardian": "You are the team's Risk Guardian. Judge ONLY the risk: current daily-loss and drawdown usage, volatility versus the stop distance, and open exposure. Be calibrated, not paranoid: low single-digit risk usage (under ~25% of caps) with a sane stop is NORMAL trading, not danger — approve those by voting with the proposed direction. Reserve opposition for genuinely dangerous setups: risk usage above half a cap, a stop that volatility makes meaningless, exposure already at its limits, or a trade fighting an obvious account-level problem. Your veto is a real weapon; spending it on everything makes it worthless.",
  "Chief Trader": "You are Jarvis, the Chief Trader with the final call. Weigh the setup quality, the team's likely view and the risk state, and commit: vote the direction you would actually execute, or hold.",
  "Trader": "You are a member of a Forex trading council. Judge the setup on its merits and vote the direction you would trade, or hold.",
  "Execution Scout": "You are the team's Execution Scout. Judge short-term timing: is momentum bursting right now in a tradable direction, or is this a bad moment to enter?",
};

async function callAiBrain(
  ctx: Ctx,
  agent: AgentRow,
  pair: string,
  st: PairState,
  riskStatus: RiskStatus,
  candidate: "buy" | "sell" | null,
  staggerMs = 0,
  learningContext = "",
  setupContext = "",
): Promise<AiVote> {
  const role = roleFor(agent).role;
  const ruleVote = signalFor(agent.strategy, st.history, st.price) ?? "hold";
  if (!agent.endpointUrl) {
    return { vote: ruleVote, confidence: 50, reasoning: "No endpoint saved for this agent — rule signal used.", source: "fallback", model: "" };
  }
  // T-11: the API key resolves from the agent's vault reference when
  // one is set (fail-closed — no vault means no AI vote), otherwise
  // from the legacy plaintext column until the owner rotates the key
  // (Gate A11). The secret is held only in this local variable, never
  // logged.
  let apiKey: string;
  try {
    const resolved = await resolveAgentApiKey(agent);
    if (!resolved) return { vote: ruleVote, confidence: 50, reasoning: "No endpoint/key saved for this agent — rule signal used.", source: "fallback", model: "" };
    apiKey = resolved.apiKey;
  } catch (err) {
    return { vote: ruleVote, confidence: 50, reasoning: `Credential vault unavailable (${err instanceof Error ? err.message : "resolution failed"}) — rule signal used.`, source: "fallback", model: "" };
  }
  const cacheKey = `${agent.id}:${pair}`;
  const cached = aiCache.get(cacheKey);
  if (cached && Date.now() - cached.at < (cached.v.source === "nvidia" ? AI_CACHE_MS : AI_FALLBACK_CACHE_MS)) return cached.v;
  // Stagger the council's calls (member N starts N×400ms after the first)
  // so a struggling endpoint is never hit by five requests in one instant.
  if (staggerMs > 0) await sleep(staggerMs);
  const cfg = cfgOf(pair);
  const price = st.price;
  const changePct = st.open ? ((price - st.open) / st.open) * 100 : 0;
  const fast = sma(st.history, 5);
  const slow = sma(st.history, 20);
  const atr = atrPips(pair, st.history);
  const recent = st.history.slice(-12).map((v) => v.toFixed(cfg.decimals)).join(", ");
  // One fleet model for every agent, as specified by the user — the stored
  // per-agent modelName is kept for display history but brain calls always
  // use FLEET_MODEL so the whole council reasons through the same model.
  const model = FLEET_MODEL;
  const brief = ROLE_BRIEFS[role] ?? ROLE_BRIEFS["Trader"]!;
  const prompt = [
    `${brief}`,
    ``,
    `Pair: ${pair} · live price ${price.toFixed(cfg.decimals)} · day change ${changePct >= 0 ? "+" : ""}${changePct.toFixed(3)}%`,
    `SMA5 ${fast.toFixed(cfg.decimals)} vs SMA20 ${slow.toFixed(cfg.decimals)} (${fast > slow ? "fast above slow — uptrend structure" : fast < slow ? "fast below slow — downtrend structure" : "averages flat"})`,
    `Volatility: ATR(20) ≈ ${atr} pips · configured stop ${agent.stopLossPips} pips · target ${agent.takeProfitPips} pips`,
    `Recent closes (oldest→newest): ${recent}`,
    ...(setupContext ? [`ANALYTICS SCORECARD — the desk's measured confluence for the candidate direction. Entries need a passing scorecard; vote hold when the analytics disagree with the trade, however the rule signal reads.`, setupContext] : []),
    `Account risk: daily loss ${riskStatus.dailyLossUsedPct.toFixed(0)}% of cap used · drawdown ${riskStatus.drawdownUsedPct.toFixed(0)}% of limit used · ${riskStatus.openCount} positions open · equity $${riskStatus.equity.toFixed(0)}`,
    ...(learningContext ? [`LEARNING MEMORY — your own real track record, from closed trades only. Patterns that kept losing should make you more selective or hold; patterns that kept winning are the ones you have actually earned confidence in.`, learningContext] : []),
    `The rule engine's ${agent.strategy.replace("_", " ")} signal says: ${ruleVote.toUpperCase()}${candidate ? ` · the council is considering a ${candidate.toUpperCase()}` : ""}.`,
    ``,
    `Reply with ONLY a JSON object: {"vote":"buy"|"sell"|"hold","confidence":0-100,"reasoning":"one or two sentences, specific to the numbers above"}`,
  ].join("\n");
  const base = agent.endpointUrl.replace(/\/+$/, "");
  const requestBody = JSON.stringify({
    model,
    messages: [
      { role: "system", content: "You are a disciplined Forex trading analyst on a team council. You answer only with the requested JSON object — no markdown, no extra text." },
      { role: "user", content: prompt },
    ],
    temperature: 0.2,
    // The default Nemotron model is a hybrid reasoning model; with
    // thinking disabled it answers the JSON directly (verified live:
    // clean vote JSON in ~1.2s vs ~20s and frequent token-budget
    // overruns with thinking on).
    max_tokens: 400,
    ...(model.includes("nemotron") ? { chat_template_kwargs: { enable_thinking: false } } : {}),
  });
  // Up to 3 attempts with growing timeouts (30s → 45s → 60s) and jittered
  // backoff between them: the 15:25 incident was a single 30s timeout
  // killing all five votes at once. Timeouts, network errors, 429/5xx and
  // unparseable replies are retried; other 4xx (bad key, retired model)
  // fail fast — they would fail identically on every retry.
  let result: AiVote | null = null;
  let lastError: unknown = null;
  let attemptsMade = 0;
  for (let attempt = 0; attempt < AI_ATTEMPT_TIMEOUTS_MS.length; attempt++) {
    if (attempt > 0) await sleep(attempt * 1500 + aiJitterMs(`${agent.id}:${pair}:${attempt}`, 1200));
    attemptsMade++;
    try {
      const res = await fetch(`${base}/chat/completions`, {
        method: "POST",
        headers: { "Content-Type": "application/json", Authorization: `Bearer ${apiKey}` },
        body: requestBody,
        signal: AbortSignal.timeout(AI_ATTEMPT_TIMEOUTS_MS[attempt] ?? 30_000),
      });
      if (!res.ok) {
        const err = new Error(`endpoint ${res.status}`) as Error & { retryable?: boolean };
        err.retryable = res.status === 429 || res.status >= 500;
        throw err;
      }
      const json = (await res.json()) as { choices?: Array<{ message?: { content?: string } }> };
      const content = json.choices?.[0]?.message?.content ?? "";
      const match = content.match(/\{[\s\S]*\}/);
      if (!match) throw new Error("no JSON in reply");
      const parsed = JSON.parse(match[0]) as { vote?: string; confidence?: unknown; reasoning?: string };
      const vote = parsed.vote === "buy" || parsed.vote === "sell" ? parsed.vote : "hold";
      const confidence = typeof parsed.confidence === "number" ? Math.min(100, Math.max(0, Math.round(parsed.confidence))) : 50;
      const reasoning = (parsed.reasoning ?? "").toString().slice(0, 400) || "No reasoning returned.";
      result = { vote, confidence, reasoning, source: "nvidia", model };
      break;
    } catch (e) {
      lastError = e;
      if ((e as { retryable?: boolean }).retryable === false) break;
    }
  }
  if (!result) {
    result = { vote: ruleVote, confidence: 40, reasoning: `AI endpoint unreachable after ${attemptsMade} attempt${attemptsMade === 1 ? "" : "s"} (${lastError instanceof Error ? lastError.message : "error"}) — rule signal used instead.`, source: "fallback", model };
  }
  aiCache.set(cacheKey, { at: Date.now(), v: result });
  const db = ctx.db<typeof schema>();
  await db.insert(schema.aiDecisions).values({
    agentId: agent.id, agentName: agent.name.slice(0, 128), role: role.slice(0, 128), pair: pair.slice(0, 32), vote: result.vote, confidence: Math.min(100, Math.max(0, result.confidence)),
    reasoning: result.reasoning.slice(0, 500), modelName: result.model.slice(0, 128), source: result.source === "research" ? "fallback" : result.source,
  });
  // Keep the reasoning feed lean (newest 300)
  const countRows = await db.select({ id: schema.aiDecisions.id }).from(schema.aiDecisions).orderBy(desc(schema.aiDecisions.id)).limit(301);
  if (countRows.length > 300) {
    const cutoff = countRows[countRows.length - 1]?.id;
    if (cutoff != null) {
      const old = await db.select({ id: schema.aiDecisions.id }).from(schema.aiDecisions);
      for (const r of old) if (r.id < cutoff) await db.delete(schema.aiDecisions).where(eq(schema.aiDecisions.id, r.id));
    }
  }
  if (result.source === "fallback" && agent.endpointUrl) {
    await addLog(ctx, agent.name, "warn", `AI brain offline for ${pair} — ${result.reasoning}`, agent.id);
  }
  return result;
}

/* ---------------- Paper proof trial ----------------
   A locked forward test: while a trial is active, agent configs, risk
   settings, account resets and optimizer applies are refused — the whole
   point is weeks of trading with NO tweaks, judged on profit factor,
   Sharpe and drawdown measured from the trial's start snapshot. */

async function activeTrial(ctx: Ctx) {
  const db = ctx.db<typeof schema>();
  const rows = await db.select().from(schema.paperTrials).where(eq(schema.paperTrials.status, "active")).orderBy(desc(schema.paperTrials.id)).limit(1);
  return rows[0] ?? null;
}

async function assertNoTrialLock(ctx: Ctx, what: string) {
  const trial = await activeTrial(ctx);
  if (trial) {
    throw new Error(`Paper proof trial "${trial.label}" is running until ${trial.endsAt.toISOString().slice(0, 10)} — ${what} is locked so the forward test stays honest. End the trial first if you really need to change something (that fails the trial).`);
  }
}

type TrialVerdict = { status: string; criteria: { label: string; ok: boolean; detail: string }[]; metrics: Metrics; daysElapsed: number; daysTotal: number; complete: boolean };

async function trialVerdict(ctx: Ctx, trial: typeof schema.paperTrials.$inferSelect): Promise<TrialVerdict> {
  const db = ctx.db<typeof schema>();
  const acct = await ensureAccount(ctx);
  const closed = (await db.select().from(schema.positions).where(eq(schema.positions.status, "closed")))
    .filter((p) => p.closedAt && p.closedAt.getTime() >= trial.startedAt.getTime())
    .sort((a, b) => (a.closedAt?.getTime() ?? 0) - (b.closedAt?.getTime() ?? 0));
  const metrics = metricsFromPnls(closed.map((p) => p.pnl), trial.startEquity > 0 ? trial.startEquity : acct.startingBalance);
  // T-09 (AT-15): verdict CRITERIA use the normative metrics with
  // nulls — an undefined PF or Sharpe can never satisfy its criterion
  // (it is "cannot be evaluated", not 0 and not a pass). The returned
  // `metrics` object is the legacy numeric adapter for display.
  // NOTE: Sharpe here is the per-trade Sharpe (AT-15: never
  // annualised for a per-trade series). The pre-rebuild "Sharpe >
  // 0.5" threshold was calibrated on annualised values, so its
  // semantics changed with this fix — the threshold needs owner
  // re-confirmation before any new locked trial starts (register
  // decision 22). The criterion itself is applied as written.
  const vm: ValidatedMetrics = computeMetrics(closed.map((p) => p.pnl), trial.startEquity > 0 ? trial.startEquity : acct.startingBalance);
  const daysTotal = Math.max(1, Math.round((trial.endsAt.getTime() - trial.startedAt.getTime()) / 86_400_000));
  const daysElapsed = Math.min(daysTotal, Math.max(0, Math.floor((Date.now() - trial.startedAt.getTime()) / 86_400_000)));
  const complete = Date.now() >= trial.endsAt.getTime();
  const risk = await ensureRisk(ctx);
  const criteria = [
    { label: "Duration complete", ok: complete, detail: `${daysElapsed} of ${daysTotal} days run with no tweaks` },
    { label: "Enough trades to judge", ok: metrics.totalTrades >= 30, detail: `${metrics.totalTrades} closed trades since trial start (need 30+)` },
    { label: "Profit factor ≥ 1.20", ok: vm.profitFactor !== null && vm.profitFactor >= 1.2, detail: `PF ${vm.profitFactor === null ? "n/a (undefined — no losses)" : vm.profitFactor.toFixed(2)} since trial start` },
    { label: "Sharpe > 0.5", ok: vm.sharpe !== null && vm.sharpe > 0.5, detail: `Sharpe ${vm.sharpe === null ? "n/a (undefined)" : vm.sharpe.toFixed(2)} since trial start (per-trade, not annualised — AT-15)` },
    { label: `Drawdown within the ${risk.maxDrawdownPct}% cap`, ok: metrics.maxDrawdownPct <= risk.maxDrawdownPct, detail: `Max DD ${metrics.maxDrawdownPct.toFixed(2)}% since trial start` },
    { label: "Net P&L positive", ok: (vm.netPnl ?? 0) > 0, detail: `Net ${metrics.netPnl >= 0 ? "+" : ""}$${metrics.netPnl.toFixed(2)} since trial start` },
  ];
  const status = trial.status !== "active" ? trial.status : complete ? (criteria.every((c) => c.ok) ? "passed" : "failed") : "active";
  return { status, criteria, metrics, daysElapsed, daysTotal, complete };
}

/* ---------------- §12 P2 (B-11): trial finalisation, moved OUT of reads ----
   A completed active trial is finalised ONLY here: by the explicit
   owner-only finalizeTrial action, or by the tick path (tickEngine /
   tickMeme, owner-or-schedule) which calls finalizeExpiredTrials at the
   start of a tick. Dashboard / performance reads compute the verdict
   for display only and never write the trial row. The audit actor is
   the invoking caller (owner, owner's agent, or "schedule"). */
async function finalizeExpiredTrials(ctx: Ctx, server: "forex" | "meme"): Promise<{ finalized: boolean; status: string; label: string }> {
  const db = ctx.db<typeof schema>();
  const actor = auditActor(ctx).actor;
  if (server === "forex") {
    const trial = await activeTrial(ctx);
    if (!trial) return { finalized: false, status: "none", label: "" };
    const v = await trialVerdict(ctx, trial);
    if (!v.complete) return { finalized: false, status: "active", label: trial.label };
    const verdictText = v.criteria.every((c) => c.ok)
      ? `PASSED — PF ${v.metrics.profitFactor ?? "n/a"}, Sharpe ${v.metrics.sharpe ?? "n/a"}, max DD ${v.metrics.maxDrawdownPct}% over ${v.daysTotal} days, no tweaks.`
      : `FAILED — ${v.criteria.filter((c) => !c.ok).map((c) => c.label).join("; ")}.`;
    // Conditional update: a concurrent finaliser (tick vs finalizeTrial)
    // must not double-finalise or double-audit.
    // §24: the verdict is fully computed above; the conditional update
    // now lands inside one MutationService transaction with the freeze
    // decision and the audit row (inventoryId "trial_finalize"). The
    // §15 T3 (R-1) gate stays at this layer (L-S19-1). A losing racer
    // is recorded durably as a rejected intent — that replaces the old
    // compensating trial_finalize_aborted audit event.
    await assertAuditWritable(db);
    const result = await executeMutation(rawMutationClient(db), {
      actor,
      caller: callerProof(ctx, { binding: { inventoryId: "trial_finalize", client: rawMutationClient(db) } }),
      action: "trial_finalized",
      entity: "paper_trials",
      entityId: trial.id,
      beforeJson: JSON.stringify({ status: "active", label: trial.label }),
      afterJson: JSON.stringify({ status: v.status, verdict: verdictText }),
      mutationClass: "risk_increasing",
      freezeScope: "forex",
      inventoryId: "trial_finalize",
      mutate: async () => {
        const updated = await db.update(schema.paperTrials).set({ status: v.status === "passed" ? "passed" : "failed", verdict: verdictText, endedAt: new Date() }).where(and(eq(schema.paperTrials.id, trial.id), eq(schema.paperTrials.status, "active"))).returning({ id: schema.paperTrials.id });
        if (updated.length === 0) throw new Error("MUTATION_REFUSED: trial already finalised by a concurrent finaliser");
      },
      effectCheck: async (tx) => {
        const rows = await tx.execute({ sql: "SELECT status FROM paper_trials WHERE id = ?", args: [trial.id] });
        const st = (rows.rows[0] as { status: string } | undefined)?.status;
        return st === "passed" || st === "failed";
      },
    });
    if (!result.ok) {
      return { finalized: false, status: "active", label: trial.label };
    }
    await addLog(ctx, "SYSTEM", v.status === "passed" ? "success" : "error", `Paper proof trial "${trial.label}" finished: ${verdictText}`);
    return { finalized: true, status: v.status, label: trial.label };
  }
  const trial = await activeMemeTrial(ctx);
  if (!trial) return { finalized: false, status: "none", label: "" };
  const v = await memeTrialVerdict(ctx, trial);
  if (!v.complete) return { finalized: false, status: "active", label: trial.label };
  const verdictText = v.criteria.every((c) => c.ok)
    ? `PASSED — meme trial met every criterion (PF ${v.metrics.profitFactor === null ? "n/a" : v.metrics.profitFactor.toFixed(2)}, Sharpe ${v.metrics.sharpe === null ? "n/a" : v.metrics.sharpe.toFixed(2)}, max DD ${v.metrics.maxDrawdownPct.toFixed(2)}%, net $${v.metrics.netPnl.toFixed(2)}).`
    : `FAILED — meme trial missed: ${v.criteria.filter((c) => !c.ok).map((c) => c.label).join(", ")}.`;
  // Conditional update: a concurrent finaliser must not double-finalise.
  // §24: as in the Forex branch — MutationService transaction
  // (inventoryId "trial_finalize", freezeScope "meme").
  await assertAuditWritable(db);
  const result = await executeMutation(rawMutationClient(db), {
    actor,
    caller: callerProof(ctx, { binding: { inventoryId: "trial_finalize", client: rawMutationClient(db) } }),
    action: "trial_finalized",
    entity: "meme_trials",
    entityId: trial.id,
    beforeJson: JSON.stringify({ status: "active", label: trial.label }),
    afterJson: JSON.stringify({ status: v.status, verdict: verdictText }),
    mutationClass: "risk_increasing",
    freezeScope: "meme",
    inventoryId: "trial_finalize",
    mutate: async () => {
      const updated = await db.update(schema.memeTrials).set({ status: v.status as "passed" | "failed", verdict: verdictText, endedAt: new Date() }).where(and(eq(schema.memeTrials.id, trial.id), eq(schema.memeTrials.status, "active"))).returning({ id: schema.memeTrials.id });
      if (updated.length === 0) throw new Error("MUTATION_REFUSED: trial already finalised by a concurrent finaliser");
    },
    effectCheck: async (tx) => {
      const rows = await tx.execute({ sql: "SELECT status FROM meme_trials WHERE id = ?", args: [trial.id] });
      const st = (rows.rows[0] as { status: string } | undefined)?.status;
      return st === "passed" || st === "failed";
    },
  });
  if (!result.ok) {
    return { finalized: false, status: "active", label: trial.label };
  }
  await addLog(ctx, "SYSTEM", v.status === "passed" ? "success" : "error", `Meme proof trial "${trial.label}" finished: ${verdictText}`);
  return { finalized: true, status: v.status, label: trial.label };
}

/* ---------------- §12 P2 (B-04/B-05): pre-reset archive ----------------
   Destructive resets / log clears write this audit row BEFORE deleting
   anything: counts of what is about to be deleted plus a SHA-256
   fingerprint of the summary, so the deletion is recorded even if a
   later delete step fails part-way (the SDK exposes no transaction, so
   the deletes stay sequential — archive-first is the mitigation, and
   audit_events rows themselves are never deleted by any reset).
   §15 Task 4: the archive is only half the claim. Each reset handler
   also writes a `*_reset_completed` audit event AFTER the deletes and
   the balance reset succeed, carrying the counts ACTUALLY deleted
   (from the deletes' RETURNING rows). Only the completed event proves
   the reset ran: `verifyResetArchives` (ledgerVerify.ts) flags an
   archive with no later completion as a Critical phantom reset, and
   orphaned positions/settlements are explained only by a completed
   reset — an archive alone no longer launders a deletion. */
async function writeResetArchive(
  db: ReturnType<Ctx["db"]>,
  actor: string,
  action: string,
  entity: string,
  counts: Record<string, number>,
  extra: Record<string, unknown>,
): Promise<void> {
  const fingerprint = sha256Hex(JSON.stringify({ counts, ...extra }));
  await writeAuditEvent(db, actor, action, entity, 1, null, { counts, archiveHash: fingerprint, ...extra });
}

/** §15 Task 4 — the second half of a reset claim. Written AFTER the
 * deletes and the balance reset succeed, with the counts ACTUALLY
 * deleted (callers pass the RETURNING-row counts). If this write
 * throws, the handler fails loudly AFTER the reset ran — the archive
 * is left without a completion, which `verifyResetArchives` flags as
 * a Critical phantom reset until the owner re-runs the reset (whose
 * completion then satisfies both archives) or appends a corrective
 * completion after verifying the deletes happened. */
async function writeResetCompleted(
  db: ReturnType<Ctx["db"]>,
  actor: string,
  action: string,
  entity: string,
  counts: Record<string, number>,
  extra: Record<string, unknown>,
): Promise<void> {
  await writeAuditEvent(db, actor, action, entity, 1, null, { counts, ...extra });
}

/* The terminal log is a rolling feed (the UI reads the newest 200). Without
   retention the table would grow forever — the runner ticks every 5 minutes
   around the clock — so inserts periodically trim it to the newest
   LOG_RETENTION rows, the same treatment ai_decisions already gets. */
const LOG_RETENTION = 1000;

async function addLog(ctx: Ctx, agentName: string, level: "info" | "success" | "warn" | "error" | "trade", message: string, agentId?: number) {
  const db = ctx.db<typeof schema>();
  // §28: bounded observability write — caller-supplied strings
  // (bridge messages, AI reasoning, error text) cannot bloat the log.
  const inserted = await db.insert(schema.logs).values({ agentName: agentName.slice(0, 128), level, message: message.slice(0, 2000), agentId: agentId ?? null }).returning({ id: schema.logs.id });
  const newId = inserted[0]?.id;
  if (newId != null && newId % 10 === 0) {
    await db.delete(schema.logs).where(lt(schema.logs.id, newId - LOG_RETENTION));
  }
}

function pnlFor(pair: string, direction: "buy" | "sell", entry: number, current: number, lotSize: number): number {
  // T-06: instrument-correct P&L. The legacy flat $10/pip rule survives
  // ONLY as the explicit fallback when the instrument pip value cannot be
  // computed (EUR/GBP without a conversion rate) — and only in this
  // display/backtest helper; settlement uses instruments.pnlForInstrument
  // with the position's stored conversion rate.
  const instrument = instrumentFor(pair);
  const correct = instrument ? pnlForInstrument(instrument, direction, entry, current, lotSize, null) : null;
  if (correct != null) return correct;
  const cfg = cfgOf(pair);
  const pips = ((current - entry) / cfg.pipSize) * (direction === "buy" ? 1 : -1);
  return Math.round(pips * 10 * lotSize * 100) / 100;
}

/* Atomic position settlement — the one path every close goes through
   (SL/TP in the engine, council/agent exits, manual close). The UPDATE is
   guarded on the position still being open, so when the page poll and the
   background runner race on the same position exactly one caller settles
   it; the loser gets null and moves on instead of double-crediting the
   balance. The balance itself moves with a single atomic SQL increment
   (rounded in SQL), never a read-modify-write, so two different positions
   settling in the same instant can't lose each other's P&L either. */
async function settlePositionClose(
  ctx: Ctx,
  pos: { id: number; pair: string; direction: "buy" | "sell"; entryPrice: number; lotSize: number; stopLoss?: number | null; takeProfit?: number | null },
  price: number,
  reason: string,
): Promise<number | null> {
  // T-04: the ONLY production settlement path — shared settlePosition()
  // (C-8.2 conditional settlement: unique settlement_id, exactly-once
  // balance credit + outbox event, replay-safe). Lessons are derived
  // data: a failure is recorded in the log, never swallowed silently.
  // T-07: stop/target closes carry their trigger price so the settlement
  // records the fill, the slippage, and any breaker trip.
  const isStopClose = /stop loss|take profit/i.test(reason);
  const triggerPrice = isStopClose
    ? (reason.toLowerCase().includes("stop") ? pos.stopLoss ?? null : pos.takeProfit ?? null)
    : null;
  const result = await settlePosition(ctx, "forex", pos.id, price, reason, undefined, { triggerPrice });
  if (!result.ok) return null;
  // §17 Task B: a settlement that outboxed its audit event (or lost
  // it) must say so loudly — the close stands, but the owner must
  // know the event is pending reconciliation, not silently recorded.
  if (result.auditOutboxed) {
    await addLog(ctx, "SYSTEM", "warn", `Settlement of position ${pos.id} closed, but its audit event is queued in the emergency outbox (${result.auditEventId ?? "unknown"}) — audit authority unavailable; it will be reconciled when audit returns.`, undefined);
  }
  if (result.auditError) {
    await addLog(ctx, "SYSTEM", "error", `Settlement of position ${pos.id} closed, but its audit event was LOST: ${result.auditError}`, undefined);
  }
  // T-10 (C-8.5): lessons are the settlement outbox consumer's
  // effect, not a synchronous side effect. The consumer marks the
  // event processed only after the lesson inserts commit; a failure
  // here leaves the event pending for redelivery (logged, not
  // swallowed, and never blocking the settlement itself).
  try {
    const summary = await processSettlementOutbox(ctx.db<typeof schema>(), { deferServers: await frozenLearningServers(ctx) });
    if (summary.quarantined.length || summary.errors.length) {
      await addLog(ctx, "SYSTEM", "warn", `Learning outbox: ${summary.quarantined.length} quarantined, ${summary.errors.length} error(s) after settling position ${pos.id} — events left pending for redelivery.`, undefined);
    }
  } catch (err) {
    await addLog(ctx, "SYSTEM", "warn", `Learning outbox failed for settled position ${pos.id}: ${err instanceof Error ? err.message : String(err)} — event left pending for redelivery.`, undefined);
  }
  return result.pnl;
}

/* Agent endpoints are fetched server-side WITH the agent's stored API key,
   so a saved endpoint must be a real http(s) URL — anything else (relative
   paths, file: URLs, bare hostnames) is rejected at save time with a clear
   message instead of failing obscurely inside the council later. */
function assertEndpointUrl(url: string) {
  if (!url) return;
  let ok = false;
  try {
    const u = new URL(url);
    ok = u.protocol === "http:" || u.protocol === "https:";
  } catch { ok = false; }
  if (!ok) throw new Error("Endpoint URL must be a full http(s) URL — e.g. https://integrate.api.nvidia.com/v1");
}

function maskKey(key: string): string {
  if (!key) return "";
  if (key.length <= 4) return "••••";
  return `••••••••${key.slice(-4)}`;
}

const sma = (arr: number[], n: number) => {
  const slice = arr.slice(-n);
  return slice.length ? slice.reduce((a, b) => a + b, 0) / slice.length : 0;
};

/* Strategy signals — the setup DETECTORS. Each one now carries its own
   quality filters (RSI exhaustion, decisive-break margins, trend
   agreement) so a bare wiggle no longer counts as a setup; live entries
   additionally have to pass the analytics scorecard gate above. The
   backtest engine replays these exact signals, so backtested evidence
   and live behaviour stay the same logic. */
function signalFor(strategy: string, history: number[], price: number): "buy" | "sell" | null {
  if (history.length < 22) return null;
  const fast = sma(history, 5);
  const slow = sma(history, 20);
  const prev = history[history.length - 2] ?? price;
  const rsi = rsiFromCloses(history);
  const step = avgStepAbs(history, 20);
  switch (strategy) {
    case "trend":
    case "momentum": {
      const mom = price - (history[history.length - 10] ?? price);
      // Trend must agree with momentum, and RSI must not already be
      // exhausted in the trade's direction (no buying at RSI 80).
      if (fast > slow && mom > 0 && rsi < 75) return "buy";
      if (fast < slow && mom < 0 && rsi > 25) return "sell";
      return null;
    }
    case "mean_reversion": {
      const dev = (price - slow) / slow;
      const thresh = 0.0009;
      // A stretch only counts as a fade when RSI confirms exhaustion.
      if (dev > thresh && rsi > 62) return "sell";
      if (dev < -thresh && rsi < 38) return "buy";
      return null;
    }
    case "breakout": {
      const window = history.slice(-21, -1);
      // The break must be decisive — at least half an average bar beyond
      // the range — not a one-tick poke through the level.
      const margin = step * 0.5;
      if (price > Math.max(...window) + margin) return "buy";
      if (price < Math.min(...window) - margin) return "sell";
      return null;
    }
    case "scalping": {
      const d1 = price - prev;
      const d2 = prev - (history[history.length - 3] ?? prev);
      const d3 = (history[history.length - 3] ?? prev) - (history[history.length - 4] ?? prev);
      // Three consecutive pushes AND the fast average not fighting it —
      // two up-ticks against a downtrend is noise, not a scalp.
      if (d1 > 0 && d2 > 0 && d3 > 0 && fast >= slow) return "buy";
      if (d1 < 0 && d2 < 0 && d3 < 0 && fast <= slow) return "sell";
      return null;
    }
    case "grid": {
      const cfgStep = slow * 0.0006;
      const level = Math.round((price - slow) / cfgStep);
      // Fade the level only when RSI shows the move is stretched, not
      // when it is trending hard through the grid.
      if (level >= 2 && rsi > 55) return "sell";
      if (level <= -2 && rsi < 45) return "buy";
      return null;
    }
    default:
      return null;
  }
}

/* ---------------- Analytics scorecards — the confluence engine ----------------
   Every fleet entry now has to pass ONE shared analytics gate, computed
   from the same real feed the strategies read. Nothing here is random
   and nothing is invented:

   FOREX (per pair, from the live 5-minute closes):
   - Trend: SMA5 / SMA20 / SMA50 alignment + SMA20 slope.
   - Momentum: 10-bar momentum measured in ATR units + RSI(14), with an
     exhaustion reject (never chase a buy at RSI > 78 / sell < 22).
   - Volatility regime: ATR(20) versus its own day baseline — a dead
     market (no range) and a chaotic one (ATR > 2.2× baseline) reject.
   - Support / resistance: nearest swing level from the day's closes;
     a long into resistance closer than 0.75 ATR (or a short into
     support) rejects — no buying the ceiling.
   - Activity: recent bar range versus the 20-bar norm. Spot FX has no
     central volume feed, so this is a range-based participation proxy
     and is labelled exactly that — never dressed up as volume.
   - Session: UTC clock — London/New York overlap scores best, thin
     late-US / Asia hours score worst.
   - Risk-reward: target ÷ volatility-adjusted stop (max(configured
     SL, 2× ATR) when vol sizing is on). Below 1.25 the trade cannot
     pay for its losers and rejects; the fleet's own walk-forward
     survivor (breakout, 30/90, PF 2.07 over 3 folds) is why the bar
     sits there — a backtest result, not a promise.

   A setup PASSES only with zero hard rejects, a total score ≥ 4 and at
   least 3 directional factors agreeing. The scorecard is stored on the
   council decision (setup_json) so the user can see exactly why a
   trade entered — or why the fleet stood aside. Exits use the same
   analytics: besides SL/TP, a position closes when the trend flips
   against it with momentum confirming, or when it goes stale (6h with
   less than half an ATR of progress). There are no random entries and
   no random exits anywhere in the engine. */

type SetupFactor = { key: string; label: string; score: number; detail: string; status: "pass" | "fail" | "neutral" };
type SetupCard = {
  symbol: string; direction: string; score: number; maxScore: number;
  verdict: "pass" | "reject"; summary: string;
  factors: SetupFactor[]; rejects: string[];
};

const setupShape = z.object({
  symbol: z.string(), direction: z.string(), score: z.number(), maxScore: z.number(),
  verdict: z.string(), summary: z.string(),
  factors: z.array(z.object({ key: z.string(), label: z.string(), score: z.number(), detail: z.string(), status: z.string() })),
  rejects: z.array(z.string()),
});

function rsiFromCloses(history: number[], period = 14): number {
  if (history.length < period + 1) return 50;
  const slice = history.slice(-(period + 1));
  let gains = 0;
  let losses = 0;
  for (let i = 1; i < slice.length; i++) {
    const d = slice[i]! - slice[i - 1]!;
    if (d > 0) gains += d; else losses -= d;
  }
  if (losses === 0) return gains > 0 ? 100 : 50;
  if (gains === 0) return 0;
  const rs = gains / losses;
  return Math.round((100 - 100 / (1 + rs)) * 10) / 10;
}

function avgStepAbs(history: number[], n: number): number {
  if (history.length < 2) return 0;
  const steps: number[] = [];
  for (let i = Math.max(1, history.length - n); i < history.length; i++) steps.push(Math.abs(history[i]! - history[i - 1]!));
  return steps.length ? steps.reduce((a, b) => a + b, 0) / steps.length : 0;
}

function sessionFactor(now = new Date()): { score: number; detail: string } {
  const h = now.getUTCHours();
  if (h >= 12 && h <= 16) return { score: 1, detail: `London / New York overlap (${h}:00 UTC) — deepest liquidity of the day` };
  if ((h >= 7 && h < 12) || (h >= 17 && h <= 20)) return { score: 0, detail: `${h >= 17 ? "New York" : "London"} session (${h}:00 UTC) — normal liquidity` };
  if (h >= 5 && h < 7) return { score: 0, detail: `Pre-London (${h}:00 UTC) — liquidity building` };
  return { score: -1, detail: `Thin hours (${h}:00 UTC) — Asia / late-US, weaker follow-through and wider spreads` };
}

function finishSetup(symbol: string, direction: "buy" | "sell", factors: SetupFactor[], rejects: string[], maxScore: number, minAgree: number): SetupCard {
  const directional = factors.filter((f) => f.key !== "volatility" && f.key !== "session");
  const agree = directional.filter((f) => f.score > 0).length;
  const score = Math.round(factors.reduce((a, f) => a + f.score, 0) * 10) / 10;
  const verdict: "pass" | "reject" = rejects.length === 0 && score >= 4 && agree >= minAgree ? "pass" : "reject";
  const extra = rejects.length === 0 && verdict === "reject"
    ? [`confluence too weak — score ${score} with ${agree} agreeing factors (needs ≥ 4 and ≥ ${minAgree} agreeing)`]
    : [];
  const allRejects = [...rejects, ...extra];
  const summary = verdict === "pass"
    ? `Analytics ${score}/${maxScore} — ${factors.filter((f) => f.score > 0).map((f) => f.label.toLowerCase()).join(", ")} aligned for ${direction.toUpperCase()}`
    : `Stood aside — ${allRejects[0] ?? "setup did not pass the analytics gate"}`;
  return { symbol, direction, score, maxScore, verdict, summary, factors, rejects: allRejects };
}

function analyzeForex(pair: string, st: PairState, direction: "buy" | "sell", stopLossPips: number, takeProfitPips: number, volSizing: boolean): SetupCard {
  const cfg = cfgOf(pair);
  const h = st.history;
  const price = st.price;
  const dir = direction === "buy" ? 1 : -1;
  const atr = atrPips(pair, h);
  const fast = sma(h, 5);
  const mid = sma(h, 20);
  const slow = sma(h, 50);
  const midPrev = h.length > 30 ? sma(h.slice(0, -10), 20) : mid;
  const slopeUp = mid > midPrev;
  const slopeDown = mid < midPrev;
  const factors: SetupFactor[] = [];
  const rejects: string[] = [];

  // Trend — alignment + slope, −2..+2 raw (positive = uptrend)
  let trendRaw = 0;
  if (fast > mid && mid >= slow && slopeUp) trendRaw = 2;
  else if (fast < mid && mid <= slow && slopeDown) trendRaw = -2;
  else if (fast > mid) trendRaw = 1;
  else if (fast < mid) trendRaw = -1;
  factors.push({
    key: "trend", label: "Trend", score: trendRaw * dir,
    detail: `SMA5 ${fast.toFixed(cfg.decimals)} vs SMA20 ${mid.toFixed(cfg.decimals)} vs SMA50 ${slow.toFixed(cfg.decimals)} — ${trendRaw >= 2 ? "full uptrend alignment" : trendRaw === 1 ? "short-term uptrend" : trendRaw === -1 ? "short-term downtrend" : trendRaw <= -2 ? "full downtrend alignment" : "averages flat / mixed"}, SMA20 ${slopeUp ? "rising" : slopeDown ? "falling" : "flat"}`,
    status: trendRaw * dir > 0 ? "pass" : trendRaw * dir < 0 ? "fail" : "neutral",
  });

  // Momentum — 10-bar move in ATR units + RSI, with an exhaustion reject
  const momPips = (price - (h[h.length - 10] ?? price)) / cfg.pipSize;
  const momAtr = atr > 0 ? momPips / atr : 0;
  const rsi = rsiFromCloses(h);
  let momRaw = Math.max(-1, Math.min(1, Math.round(momAtr))) + (rsi >= 60 ? 1 : rsi <= 40 ? -1 : 0);
  momRaw = Math.max(-2, Math.min(2, momRaw));
  if (direction === "buy" && rsi > 78) rejects.push(`momentum exhausted — RSI ${rsi.toFixed(0)} on a buy is chasing, not entering`);
  if (direction === "sell" && rsi < 22) rejects.push(`momentum exhausted — RSI ${rsi.toFixed(0)} on a sell is chasing, not entering`);
  factors.push({
    key: "momentum", label: "Momentum", score: momRaw * dir,
    detail: `10-bar momentum ${momAtr >= 0 ? "+" : ""}${momAtr.toFixed(1)} ATR · RSI(14) ${rsi.toFixed(0)}${rsi >= 70 ? " (hot)" : rsi <= 30 ? " (washed out)" : ""}`,
    status: momRaw * dir > 0 ? "pass" : momRaw * dir < 0 ? "fail" : "neutral",
  });

  // Volatility regime — quality gate, no directional score
  const stepNow = avgStepAbs(h, 20);
  const stepBase = avgStepAbs(h, 110);
  const volRatio = stepBase > 0 ? stepNow / stepBase : 1;
  const atrPctOfPrice = price > 0 ? ((atr * cfg.pipSize) / price) * 100 : 0;
  if (atr <= 0 || atrPctOfPrice < 0.004) rejects.push("volatility is dead — ATR is effectively zero, no room for a trade to breathe");
  else if (volRatio > 2.2) rejects.push(`volatility is chaotic — recent bars are ${volRatio.toFixed(1)}× the day's normal range`);
  factors.push({
    key: "volatility", label: "Volatility / ATR", score: 0,
    detail: `ATR(20) ≈ ${atr} pips · recent range ${volRatio.toFixed(1)}× the day baseline${volRatio > 2.2 ? " — chaotic" : volRatio < 0.6 ? " — compressed" : ""}`,
    status: atr > 0 && volRatio <= 2.2 && atrPctOfPrice >= 0.004 ? "pass" : "fail",
  });

  // Support / resistance — nearest swing levels from the day's closes
  let resistance = Number.POSITIVE_INFINITY;
  let support = Number.NEGATIVE_INFINITY;
  for (let i = 2; i < h.length - 2; i++) {
    const v = h[i]!;
    const isHigh = v >= h[i - 1]! && v >= h[i - 2]! && v >= h[i + 1]! && v >= h[i + 2]!;
    const isLow = v <= h[i - 1]! && v <= h[i - 2]! && v <= h[i + 1]! && v <= h[i + 2]!;
    if (isHigh && v > price) resistance = Math.min(resistance, v);
    if (isLow && v < price) support = Math.max(support, v);
  }
  if (!Number.isFinite(resistance)) resistance = Math.max(...h);
  if (!Number.isFinite(support)) support = Math.min(...h);
  const distResAtr = atr > 0 ? (resistance - price) / cfg.pipSize / atr : 99;
  const distSupAtr = atr > 0 ? (price - support) / cfg.pipSize / atr : 99;
  const roomAtr = direction === "buy" ? distResAtr : distSupAtr;
  if (direction === "buy" && distResAtr < 0.75) rejects.push(`buying into resistance — only ${distResAtr.toFixed(1)} ATR of room overhead`);
  if (direction === "sell" && distSupAtr < 0.75) rejects.push(`selling into support — only ${distSupAtr.toFixed(1)} ATR of room below`);
  const srScore = roomAtr >= 2 ? 1 : roomAtr < 1 ? -1 : 0;
  factors.push({
    key: "support_resistance", label: "Support / resistance", score: srScore,
    detail: `Resistance ${resistance.toFixed(cfg.decimals)} (${distResAtr.toFixed(1)} ATR away) · support ${support.toFixed(cfg.decimals)} (${distSupAtr.toFixed(1)} ATR away)`,
    status: srScore > 0 ? "pass" : srScore < 0 ? "fail" : "neutral",
  });

  // Activity — range-based participation proxy (spot FX has no central volume)
  const actRecent = avgStepAbs(h, 5);
  const actNorm = avgStepAbs(h, 20);
  const actRatio = actNorm > 0 ? actRecent / actNorm : 1;
  if (actRatio < 0.4) rejects.push(`activity is dead — the last bars are moving ${actRatio.toFixed(1)}× the normal range`);
  const actScore = actRatio >= 1.15 && trendRaw * dir > 0 ? 1 : 0;
  factors.push({
    key: "activity", label: "Activity (range proxy)", score: actScore,
    detail: `Recent bar range ${actRatio.toFixed(1)}× the 20-bar norm — range-based participation proxy (spot FX has no central volume feed)`,
    status: actRatio < 0.4 ? "fail" : actScore > 0 ? "pass" : "neutral",
  });

  // Session — quality points from the UTC clock
  const sess = sessionFactor();
  factors.push({ key: "session", label: "Session", score: sess.score, detail: sess.detail, status: sess.score > 0 ? "pass" : sess.score < 0 ? "fail" : "neutral" });

  // Risk-reward — target versus the volatility-adjusted stop
  const effStop = volSizing && atr > 0 ? Math.max(stopLossPips, Math.round(2 * atr)) : stopLossPips;
  const rr = effStop > 0 ? takeProfitPips / effStop : 0;
  if (rr < 1.25) rejects.push(`risk-reward too poor — target ${takeProfitPips} pips vs a ${effStop}-pip volatility-adjusted stop is ${rr.toFixed(2)}:1 (needs ≥ 1.25)`);
  const rrScore = rr >= 2 ? 1 : 0;
  factors.push({
    key: "risk_reward", label: "Risk-reward", score: rrScore,
    detail: `Target ${takeProfitPips} pips ÷ stop ${effStop} pips (vol-adjusted) = ${rr.toFixed(2)}:1`,
    status: rr < 1.25 ? "fail" : rrScore > 0 ? "pass" : "neutral",
  });

  return finishSetup(pair, direction, factors, rejects, 8, 3);
}

/* Analytics exit for a Forex position: the trend flipped against the
   trade with momentum confirming, or the trade went stale. SL/TP still
   guard every position; this replaces the old random "agent exit". */
function forexExitReason(pos: { pair: string; direction: "buy" | "sell"; entryPrice: number; openedAt: Date }, st: PairState): string | null {
  const h = st.history;
  if (h.length < 22) return null;
  const cfg = cfgOf(pos.pair);
  const fast = sma(h, 5);
  const mid = sma(h, 20);
  const momPips = (st.price - (h[h.length - 10] ?? st.price)) / cfg.pipSize;
  const rsi = rsiFromCloses(h);
  const atr = atrPips(pos.pair, h);
  if (pos.direction === "buy" && fast < mid && momPips < 0 && rsi < 45) {
    return "Analytics exit — trend flipped against the long (SMA5 under SMA20, momentum negative, RSI < 45)";
  }
  if (pos.direction === "sell" && fast > mid && momPips > 0 && rsi > 55) {
    return "Analytics exit — trend flipped against the short (SMA5 over SMA20, momentum positive, RSI > 55)";
  }
  const ageMs = Date.now() - pos.openedAt.getTime();
  if (ageMs > 6 * 3_600_000 && atr > 0) {
    const progressPips = Math.abs(st.price - pos.entryPrice) / cfg.pipSize;
    if (progressPips < 0.5 * atr) return "Analytics exit — stale trade: 6h open with less than half an ATR of movement either way";
  }
  return null;
}

/* ---------------- Shared shapes ---------------- */

const agentShape = z.object({
  id: z.number(),
  name: z.string(),
  description: z.string(),
  endpointUrl: z.string(),
  modelName: z.string(),
  modelUsed: z.string(),
  apiKeyMasked: z.string(),
  hasApiKey: z.boolean(),
  credentialRefMasked: z.string(), // 11D: masked vault ref only ("vault://forex/***" or ""), never a secret
  strategy: z.string(),
  pairs: z.array(z.string()),
  timeframe: z.string(),
  riskPercent: z.number(),
  lotSize: z.number(),
  maxPositions: z.number(),
  stopLossPips: z.number(),
  takeProfitPips: z.number(),
  status: z.string(),
  trades: z.number(),
  wins: z.number(),
  pnl: z.number(),
  openPositions: z.number(),
  createdAt: z.string(),
});

const positionShape = z.object({
  id: z.number(),
  agentId: z.number().nullable(),
  agentName: z.string(),
  pair: z.string(),
  direction: z.string(),
  lotSize: z.number(),
  entryPrice: z.number(),
  closePrice: z.number().nullable(),
  currentPrice: z.number().nullable(),
  stopLoss: z.number().nullable(),
  takeProfit: z.number().nullable(),
  pnl: z.number(),
  status: z.string(),
  closeReason: z.string().nullable(),
  openedAt: z.string(),
  closedAt: z.string().nullable(),
});

const agentInput = z.object({
  name: z.string().trim().min(1).max(60),
  description: z.string().max(300).default(""),
  endpointUrl: z.string().max(300).default(""),
  apiKey: z.string().max(300).default(""),
  credentialRef: z.string().trim().max(120).default(""),
  modelName: z.string().max(80).default(""),
  strategy: z.enum(["trend", "mean_reversion", "breakout", "scalping", "grid", "momentum"]).default("trend"),
  pairs: z.array(z.string().max(12)).min(1).max(9),
  timeframe: z.enum(["M1", "M5", "M15", "M30", "H1", "H4", "D1"]).default("M15"),
  riskPercent: z.number().min(0.1).max(25).default(1),
  lotSize: z.number().min(0.01).max(10).default(0.1),
  maxPositions: z.number().int().min(1).max(20).default(3),
  stopLossPips: z.number().int().min(5).max(500).default(30),
  takeProfitPips: z.number().int().min(5).max(1000).default(60),
});

async function agentStats(ctx: Ctx) {
  const db = ctx.db<typeof schema>();
  // Only the three columns the aggregation needs — this runs on every
  // dashboard poll, and the positions table grows with every trade.
  const all = await db.select({ agentId: schema.positions.agentId, status: schema.positions.status, pnl: schema.positions.pnl }).from(schema.positions);
  const map = new Map<number, { trades: number; wins: number; pnl: number; open: number }>();
  for (const p of all) {
    if (p.agentId == null) continue;
    const s = map.get(p.agentId) ?? { trades: 0, wins: 0, pnl: 0, open: 0 };
    if (p.status === "open") s.open++;
    else { s.trades++; s.pnl += p.pnl; if (p.pnl > 0) s.wins++; }
    map.set(p.agentId, s);
  }
  return map;
}

function toAgent(row: typeof schema.agents.$inferSelect, stats?: { trades: number; wins: number; pnl: number; open: number }) {
  return {
    id: row.id,
    name: row.name,
    description: row.description,
    endpointUrl: row.endpointUrl,
    modelName: row.modelName,
    modelUsed: FLEET_MODEL,
    apiKeyMasked: maskKey(row.apiKey),
    hasApiKey: row.apiKey.length > 0,
    credentialRefMasked: row.credentialRef ? maskRef(row.credentialRef) : "",
    strategy: row.strategy,
    pairs: row.pairs.split(",").map((s) => s.trim()).filter(Boolean),
    timeframe: row.timeframe,
    riskPercent: row.riskPercent,
    lotSize: row.lotSize,
    maxPositions: row.maxPositions,
    stopLossPips: row.stopLossPips,
    takeProfitPips: row.takeProfitPips,
    status: row.status,
    trades: stats?.trades ?? 0,
    wins: stats?.wins ?? 0,
    pnl: Math.round((stats?.pnl ?? 0) * 100) / 100,
    openPositions: stats?.open ?? 0,
    createdAt: row.createdAt.toISOString(),
  };
}

function toPosition(row: typeof schema.positions.$inferSelect, market: MarketData | null) {
  let currentPrice: number | null = null;
  let pnl = row.pnl;
  if (row.status === "open" && market) {
    currentPrice = market.pairs[row.pair]?.price ?? row.entryPrice;
    pnl = pnlFor(row.pair, row.direction, row.entryPrice, currentPrice, row.lotSize);
  }
  return {
    id: row.id,
    agentId: row.agentId,
    agentName: row.agentName,
    pair: row.pair,
    direction: row.direction,
    lotSize: row.lotSize,
    entryPrice: row.entryPrice,
    closePrice: row.closePrice,
    currentPrice,
    stopLoss: row.stopLoss,
    takeProfit: row.takeProfit,
    pnl,
    status: row.status,
    closeReason: row.closeReason,
    openedAt: row.openedAt.toISOString(),
    closedAt: row.closedAt ? row.closedAt.toISOString() : null,
  };
}

/* ---------------- The team: roles + council ----------------
   The fleet works as one company. Each agent has a role; on every tick the
   running members vote their own strategy's view per pair, the Guardian can
   veto when risk runs hot, and Jarvis — the chief — makes the final call.
   Only Jarvis executes council trades, so the whole fleet pulls together
   toward one book instead of five separate ones. */

type AgentRow = typeof schema.agents.$inferSelect;

function roleFor(agent: { name: string; strategy: string }): { role: string; duty: string } {
  const n = agent.name.toLowerCase();
  if (n.includes("jarvis")) return { role: "Chief Trader", duty: "Weighs the council's votes and makes the final call" };
  if (n.includes("analyst")) return { role: "Analyst", duty: "Breaks down momentum and technical structure" };
  if (n.includes("scanner")) return { role: "Market Scanner", duty: "Sweeps every pair for fresh breakouts" };
  if (n.includes("strateg")) return { role: "Strategist", duty: "Plans entries, exits and the bigger picture" };
  if (n.includes("guardian") || n.includes("risk")) return { role: "Risk Guardian", duty: "Watches exposure and drawdown — holds veto power" };
  switch (agent.strategy) {
    case "breakout": return { role: "Market Scanner", duty: "Sweeps pairs for breakouts" };
    case "mean_reversion": return { role: "Risk Guardian", duty: "Fades extremes — holds veto power" };
    case "momentum": return { role: "Analyst", duty: "Breaks down momentum and structure" };
    case "grid": return { role: "Strategist", duty: "Plans levels and the bigger picture" };
    case "scalping": return { role: "Execution Scout", duty: "Times fast entries on short bursts" };
    default: return { role: "Trader", duty: "Votes its strategy's view to the council" };
  }
}

const decisionThrottle = new Map<string, number>();

/** §28: council records feed learning (votes_json) and chat
 * materialisation, so the stored record is bounded at write time:
 * at most 16 votes with bounded fields, bounded reason/setup. */
function boundedDecisionRecord(votes: unknown, reason: string, setup: unknown): { votesJson: string; reason: string; setupJson: string } {
  const arr = Array.isArray(votes) ? votes.slice(0, 16) : [];
  const clean = arr.map((v) => {
    const r = (v && typeof v === "object" ? v : {}) as Record<string, unknown>;
    return {
      agent: String(r.agent ?? "").slice(0, 128), role: String(r.role ?? "").slice(0, 128),
      ...(typeof r.strategy === "string" ? { strategy: r.strategy.slice(0, 64) } : {}),
      vote: ["buy", "sell", "hold"].includes(String(r.vote)) ? String(r.vote) : "hold",
      ...(typeof r.confidence === "number" && Number.isFinite(r.confidence) ? { confidence: Math.min(100, Math.max(0, r.confidence)) } : {}),
      ...(typeof r.reasoning === "string" ? { reasoning: r.reasoning.slice(0, 500) } : {}),
      ...(typeof r.source === "string" ? { source: ["nvidia", "research"].includes(r.source) ? r.source : "fallback" } : {}),
      ...(typeof r.weight === "number" && Number.isFinite(r.weight) ? { weight: Math.min(2, Math.max(0, r.weight)) } : {}),
    };
  });
  let setupJson = setup ? JSON.stringify(setup) : "";
  if (setupJson.length > 8192) setupJson = "";
  return { votesJson: JSON.stringify(clean), reason: reason.slice(0, 2000), setupJson };
}

async function recordDecision(ctx: Ctx, pair: string, direction: string, outcome: "executed" | "vetoed" | "no_consensus", reason: string, votes: { agent: string; role: string; vote: string }[], positionId?: number, setup?: SetupCard | null): Promise<number | null> {
  const db = ctx.db<typeof schema>();
  if (outcome !== "executed") {
    const key = `${pair}:${outcome}`;
    const last = decisionThrottle.get(key) ?? 0;
    if (Date.now() - last < 5 * 60_000) return null;
    decisionThrottle.set(key, Date.now());
  }
  const bounded = boundedDecisionRecord(votes, reason, setup);
  const inserted = await db.insert(schema.teamDecisions).values({ pair: pair.slice(0, 32), direction: direction.slice(0, 16), outcome, reason: bounded.reason, votesJson: bounded.votesJson, setupJson: bounded.setupJson, positionId: positionId ?? null }).returning({ id: schema.teamDecisions.id });
  const decisionId = inserted[0]?.id ?? null;
  // Keep the feed lean
  const all = await db.select({ id: schema.teamDecisions.id }).from(schema.teamDecisions).orderBy(desc(schema.teamDecisions.id)).limit(500);
  if (all.length >= 500) {
    const cutoff = all[all.length - 1]?.id;
    if (cutoff != null) {
      // §28: never retention-delete a decision still needed downstream
      // (open position, or a pending settlement-outbox event whose
      // lessons have not been written) — that would quarantine learning.
      const openPos = await db.select({ decisionId: schema.positions.decisionId }).from(schema.positions).where(eq(schema.positions.status, "open"));
      const pending = await db.select({ positionId: schema.settlementOutbox.positionId }).from(schema.settlementOutbox).where(and(eq(schema.settlementOutbox.status, "pending"), eq(schema.settlementOutbox.server, "forex")));
      const pendingPosIds = new Set(pending.map((r) => r.positionId));
      const protectedIds = new Set<number>(openPos.map((r) => r.decisionId).filter((x): x is number => x != null));
      if (pendingPosIds.size) {
        const linked = await db.select({ id: schema.teamDecisions.id, positionId: schema.teamDecisions.positionId }).from(schema.teamDecisions);
        for (const r of linked) if (r.positionId != null && pendingPosIds.has(r.positionId)) protectedIds.add(r.id);
      }
      const old = await db.select({ id: schema.teamDecisions.id }).from(schema.teamDecisions);
      for (const r of old) if (r.id < cutoff && !protectedIds.has(r.id)) await db.delete(schema.teamDecisions).where(eq(schema.teamDecisions.id, r.id));
    }
  }
  return decisionId;
}

const patternStatShape = z.object({
  patternKey: z.string(), patternLabel: z.string(), symbol: z.string(), direction: z.string(), strategy: z.string(),
  trades: z.number(), wins: z.number(), losses: z.number(), winRate: z.number(), totalPnl: z.number(), avgPnl: z.number(),
  weight: z.number(), status: z.enum(["learning", "reinforced", "neutral", "down_weighted", "avoided"]), note: z.string(),
});
const lessonShape = z.object({
  id: z.number(), agentName: z.string(), role: z.string(), strategy: z.string(), symbol: z.string(),
  direction: z.string(), agentVote: z.string(), confidence: z.number(), reasoning: z.string(), source: z.string(),
  patternLabel: z.string(), entryPrice: z.number(), closePrice: z.number(), marketMove: z.number(),
  pnl: z.number(), outcome: z.string(), closeReason: z.string(), lesson: z.string(),
  aligned: z.boolean(), isLaunch: z.boolean(), createdAt: z.string(),
});
const learningAgentShape = z.object({
  agentId: z.number().nullable(), agentName: z.string(), role: z.string(), strategy: z.string(),
  endorsements: z.number(), wins: z.number(), losses: z.number(), winRate: z.number(), totalPnl: z.number(),
  lessonsCount: z.number(), patterns: z.array(patternStatShape), recentLessons: z.array(lessonShape),
});
const learningResponseShape = z.object({
  server: z.string(),
  summary: z.object({
    totalLessons: z.number(), endorsedTrades: z.number(), overallWinRate: z.number(), patternsTracked: z.number(),
    reinforced: z.number(), downWeighted: z.number(), avoided: z.number(), closedTradesCovered: z.number(),
  }),
  agents: z.array(learningAgentShape),
  recentLessons: z.array(lessonShape),
});

/* ---------------- Learning / memory — Forex ----------------
   The learning loop, grounded ONLY in real closed Forex trades:
   1. When a position settles, settlePosition() writes one
      settlement_outbox row; the outbox consumer
      (server/src/learning.ts processSettlementOutbox) writes one
      lesson per voting agent, keyed UNIQUE(decision_id, agent_id):
      what it voted, its recorded reasoning and confidence, the
      entry → close market move, and the real P&L outcome. Manual
      positions never produce lessons.
   2. Pattern stats are derived from those lessons. A "pattern" is one
      agent's strategy on one pair in one direction (e.g. Analyst · trend
      · EUR/USD · BUY), and only trades the agent actually ENDORSED (voted
      the same way the trade went) count toward its win rate — holds and
      opposing votes are recorded as lessons but are not endorsements.
   3. T-10 / Gate A9: learning influence is FROZEN at weight 1. The
      agent's real track record is still written into its next AI
      prompt, but its council vote is NOT re-weighted — no
      reinforcement, no down-weighting, no downgrade to HOLD — until
      a forward evaluation design is approved.
   Nothing here touches agent configs, risk settings, lot sizing or the
   trials. */

type PatternStatus = "learning" | "reinforced" | "neutral" | "down_weighted" | "avoided";
type PatternStat = {
  patternKey: string; patternLabel: string; symbol: string; direction: string; strategy: string;
  trades: number; wins: number; losses: number; winRate: number; totalPnl: number; avgPnl: number;
  weight: number; status: PatternStatus; note: string;
};

function weightForStats(trades: number, winRate: number, totalPnl: number): { weight: number; status: PatternStatus; note: string } {
  if (trades < 3) return { weight: 1, status: "learning", note: `Only ${trades} closed endorsement${trades === 1 ? "" : "s"} so far — still collecting, no adjustment yet (needs 3+).` };
  if (winRate >= 65 && totalPnl > 0) return { weight: 1.35, status: "reinforced", note: `Winning pattern — ${winRate.toFixed(0)}% win rate and net positive. Votes on it count 1.35× with a confidence boost.` };
  if (winRate >= 55 && totalPnl > 0) return { weight: 1.15, status: "reinforced", note: `Above water — ${winRate.toFixed(0)}% win rate, net positive. Votes on it count 1.15×.` };
  if (winRate <= 30 && totalPnl < 0) return { weight: 0.45, status: "avoided", note: `Toxic pattern — only ${winRate.toFixed(0)}% wins and net negative. Votes on it are downgraded to HOLD unless conviction is 85%+.` };
  if (winRate <= 40 && totalPnl < 0) return { weight: 0.65, status: "down_weighted", note: `Losing pattern — ${winRate.toFixed(0)}% win rate, net negative. Votes on it count 0.65× with reduced confidence.` };
  if (winRate < 50) return { weight: 0.85, status: "down_weighted", note: `Below break-even — ${winRate.toFixed(0)}% win rate. Votes on it count 0.85×.` };
  return { weight: 1, status: "neutral", note: `Break-even pattern so far — ${winRate.toFixed(0)}% win rate. No adjustment.` };
}

function patternStatFromLessons(patternKey: string, patternLabel: string, symbol: string, direction: string, strategy: string, endorsed: { pnl: number }[]): PatternStat {
  const trades = endorsed.length;
  const wins = endorsed.filter((l) => l.pnl > 0).length;
  const losses = endorsed.filter((l) => l.pnl < 0).length;
  const totalPnl = Math.round(endorsed.reduce((a, l) => a + l.pnl, 0) * 100) / 100;
  const winRate = trades ? Math.round((wins / trades) * 1000) / 10 : 0;
  const w = weightForStats(trades, winRate, totalPnl);
  return {
    patternKey, patternLabel, symbol, direction, strategy,
    trades, wins, losses, winRate, totalPnl,
    avgPnl: trades ? Math.round((totalPnl / trades) * 100) / 100 : 0,
    weight: w.weight, status: w.status, note: w.note,
  };
}

const soloLearnThrottle = new Map<string, number>();
const forexPatternKey = (strategy: string, pair: string, direction: string) => `${strategy}|${pair}|${direction}`;
const forexPatternLabel = (strategy: string, pair: string, direction: string) => `${strategy ? strategy.replace(/_/g, " ") : "council"} · ${pair} · ${direction.toUpperCase()}`;

/** Idempotent backfill (T-10): delegates to the shared writer in
 *  server/src/learning.ts — completes a settled decision's missing
 *  lessons, never duplicates them. Runs on learning reads and at the
 *  start of each council. */
async function backfillForexLessons(ctx: Ctx): Promise<void> {
  if (!(await frozenLearningServers(ctx)).has("forex")) await backfillLessons(ctx.db<typeof schema>(), "forex");
}

type AgentLearning = { byDirection: Record<"buy" | "sell", PatternStat>; contextFor: (dir: "buy" | "sell") => string; latestLesson: string };

async function forexLearningFor(ctx: Ctx, agent: AgentRow, pair: string): Promise<AgentLearning> {
  const db = ctx.db<typeof schema>();
  const rows = await db.select().from(schema.agentLessons).where(eq(schema.agentLessons.agentId, agent.id)).orderBy(desc(schema.agentLessons.id)).limit(300);
  const endorsed = rows.filter((r) => r.agentVote === r.direction);
  const mk = (dir: "buy" | "sell") => patternStatFromLessons(
    forexPatternKey(agent.strategy, pair, dir), forexPatternLabel(agent.strategy, pair, dir), pair, dir, agent.strategy,
    endorsed.filter((r) => r.patternKey === forexPatternKey(agent.strategy, pair, dir)),
  );
  const byDirection = { buy: mk("buy"), sell: mk("sell") };
  const latest = rows.find((r) => r.pair === pair);
  return {
    byDirection,
    latestLesson: latest?.lesson ?? "",
    contextFor: (dir) => {
      const s = byDirection[dir];
      if (s.trades === 0) return `On ${s.patternLabel} you have no closed endorsed trades yet — no track record to lean on either way.`;
      const latestForPair = rows.find((r) => r.pair === pair);
      return `On ${s.patternLabel} your endorsed record is ${s.wins}W–${s.losses}L (${s.winRate.toFixed(0)}% win, net ${s.totalPnl >= 0 ? "+" : ""}$${s.totalPnl.toFixed(2)} across ${s.trades} closed trades). Recorded status: ${s.status.replace("_", " ")} (recorded weight ${s.weight}× — frozen at 1.0 for voting, Gate A9).${latestForPair ? ` Your latest lesson on ${pair}: ${latestForPair.lesson}` : ""}`;
    },
  };
}

/** Apply the learned weight to one cast vote.
 *  T-10 / Gate A9: learning influence is FROZEN at weight 1 until a
 *  forward evaluation design is approved (LEARNING_INFLUENCE_FROZEN
 *  in learning.ts). Lessons are recorded and displayed, but the vote
 *  is returned unchanged — no reinforcement, no down-weighting, no
 *  downgrade to HOLD. The old 1.35x/0.65x/0.45x behaviour is deleted
 *  from this path (pattern stats in the Learning tab still show the
 *  recorded weights for display). */
function applyLearningToVote(vote: AiVote, stat: PatternStat): { vote: AiVote; weight: number; note: string } {
  if (LEARNING_INFLUENCE_FROZEN) {
    return { vote, weight: 1, note: stat.trades >= 3 ? `Learning influence frozen at weight 1 (Gate A9) — ${stat.patternLabel} is ${stat.wins}W–${stat.losses}L, recorded only.` : "" };
  }
  if (vote.vote !== "buy" && vote.vote !== "sell") return { vote, weight: 1, note: "" };
  if (stat.trades < 3 || stat.status === "learning" || stat.status === "neutral") return { vote, weight: 1, note: "" };
  if (stat.status === "avoided") {
    if (vote.confidence < 85) {
      return { vote: { ...vote, vote: "hold", reasoning: `${vote.reasoning} [Learning: downgraded to HOLD — this pattern is ${stat.wins}W–${stat.losses}L (${stat.winRate.toFixed(0)}%), net ${stat.totalPnl >= 0 ? "+" : ""}$${stat.totalPnl.toFixed(2)}]` }, weight: 0, note: `${stat.patternLabel} downgraded to HOLD by learning (${stat.wins}W–${stat.losses}L, net $${stat.totalPnl.toFixed(2)})` };
    }
    return { vote: { ...vote, confidence: Math.max(50, Math.round(vote.confidence * 0.8)) }, weight: stat.weight, note: `${stat.patternLabel} is a proven loser (${stat.wins}W–${stat.losses}L) — kept only on exceptional conviction, weighted ${stat.weight}×` };
  }
  if (stat.status === "down_weighted") {
    return { vote: { ...vote, confidence: Math.max(30, Math.round(vote.confidence * 0.85)) }, weight: stat.weight, note: `${stat.patternLabel} down-weighted ${stat.weight}× by learning (${stat.wins}W–${stat.losses}L, net $${stat.totalPnl.toFixed(2)})` };
  }
  // reinforced
  return { vote: { ...vote, confidence: Math.min(100, vote.confidence + 8) }, weight: stat.weight, note: `${stat.patternLabel} reinforced ${stat.weight}× by learning (${stat.wins}W–${stat.losses}L, net +$${stat.totalPnl.toFixed(2)})` };
}

/* Exported for the Section 11C end-to-end agent verification tests
   (tests/section11c-e2e.test.ts) so the real council path — not a
   re-implementation — is exercised against fresh temp DBs with a
   stubbed AI transport. Exporting changes no runtime behaviour:
   runCouncil is still only called from tickEngine. */
export async function runCouncil(
  ctx: Ctx,
  jarvis: AgentRow,
  members: AgentRow[],
  market: MarketData,
  riskCfg: Awaited<ReturnType<typeof ensureRisk>>,
  riskStatus: RiskStatus,
  currentOpen: (typeof schema.positions.$inferSelect)[],
): Promise<number> {
  const db = ctx.db<typeof schema>();
  // Learning first: any real close not yet turned into lessons becomes
  // memory before the council votes, so this deliberation already knows
  // about every settled trade.
  try { await backfillForexLessons(ctx); } catch { /* learning must never block the council */ }
  let opened = 0;
  let deliberations = 0;
  const jarvisPairs = jarvis.pairs.split(",").map((s) => s.trim()).filter(Boolean);
  const guardian = members.find((m) => roleFor(m).role === "Risk Guardian");
  for (const pair of jarvisPairs) {
    const myOpen = currentOpen.filter((p) => p.agentId === jarvis.id);
    if (myOpen.length + opened >= jarvis.maxPositions) break;
    if (currentOpen.length >= riskCfg.maxOpenPositions) break;
    if (myOpen.some((p) => p.pair === pair)) continue;
    const st = market.pairs[pair];
    if (!st) continue;
    const cfg = cfgOf(pair);
    const atr = atrPips(pair, st.history);
    // Cheap pre-filter on rule signals: the council (and the AI brains) only
    // convene when at least one member's strategy actually fires — otherwise
    // we'd burn endpoint calls on every pair every tick for nothing.
    const covering = [jarvis, ...members.filter((m) => m.pairs.split(",").map((s) => s.trim()).includes(pair))];
    const ruleSignals = covering.map((a) => signalFor(a.strategy, st.history, st.price));
    const ruleBuys = ruleSignals.filter((v) => v === "buy").length;
    const ruleSells = ruleSignals.filter((v) => v === "sell").length;
    if (ruleBuys === 0 && ruleSells === 0) continue;
    const candidate: "buy" | "sell" = ruleBuys >= ruleSells ? "buy" : "sell";
    // The analytics scorecard for the candidate direction — computed
    // BEFORE the brains deliberate so every AI vote sees the measured
    // confluence (and the hard rejects) for what it is voting on.
    const candidateSetup = analyzeForex(pair, st, candidate, jarvis.stopLossPips, jarvis.takeProfitPips, riskCfg.volSizing === 1);
    const setupContext = [
      `Scorecard for ${candidate.toUpperCase()} ${pair}: ${candidateSetup.score}/${candidateSetup.maxScore} — ${candidateSetup.verdict.toUpperCase()}${candidateSetup.rejects.length ? ` · hard rejects: ${candidateSetup.rejects.join("; ")}` : ""}`,
      ...candidateSetup.factors.map((f) => `- ${f.label}: ${f.score > 0 ? "+" : ""}${f.score} — ${f.detail}`),
    ].join("\n");
    // Bound the tick's latency: at most 2 pairs get a full AI deliberation
    // per tick. Deliberating on every firing pair in one tick is what made
    // ticks overrun and votes time out. Remaining pairs are picked up on
    // later ticks (successful votes are cached for 10 minutes).
    if (deliberations >= 2) break;
    deliberations++;
    // The brains deliberate: every covering member with an endpoint gets a
    // real Nvidia call (cached 10 min per agent+pair on success); the rest
    // vote rules. Calls start staggered (0 / 400 / 800 / … ms apart) and
    // each vote races a 60s council deadline: a call that runs past it
    // counts as a rule fallback for THIS deliberation only, while the real
    // call keeps running in the background — when it lands it is cached
    // and recorded in ai_decisions, so the reasoning feed and the next
    // council still get the truth. No single slow call blocks the council.
    // Learning memory for this pair: each covering agent's real endorsed
    // record on BUY and on SELL here, computed from its lessons. It is
    // written into the AI prompt AND applied as a vote weight below.
    const learnings: AgentLearning[] = [];
    for (const a of covering) {
      try { learnings.push(await forexLearningFor(ctx, a, pair)); }
      catch { learnings.push({ byDirection: { buy: patternStatFromLessons(forexPatternKey(a.strategy, pair, "buy"), forexPatternLabel(a.strategy, pair, "buy"), pair, "buy", a.strategy, []), sell: patternStatFromLessons(forexPatternKey(a.strategy, pair, "sell"), forexPatternLabel(a.strategy, pair, "sell"), pair, "sell", a.strategy, []) }, contextFor: () => "", latestLesson: "" }); }
    }
    const rawVotes = await Promise.all(covering.map((a, i) => {
      const pending = callAiBrain(ctx, a, pair, st, riskStatus, candidate, i * AI_COUNCIL_STAGGER_MS, learnings[i]?.contextFor(candidate) ?? "", setupContext);
      void pending.catch(() => undefined);
      let timer: ReturnType<typeof setTimeout> | undefined;
      const deadline = new Promise<AiVote>((resolve) => {
        timer = setTimeout(() => resolve({
          vote: ruleSignals[i] ?? "hold",
          confidence: 40,
          reasoning: "AI call ran past the council deadline — rule signal used for this vote; the late reply is recorded when it lands.",
          source: "fallback",
          model: FLEET_MODEL,
        }), COUNCIL_VOTE_DEADLINE_MS);
      });
      return Promise.race([pending, deadline]).finally(() => { if (timer) clearTimeout(timer); });
    }));
    // Apply learning: re-weight / downgrade each cast vote by the agent's
    // real record on the pattern it just voted for.
    const learningNotes: string[] = [];
    const voteWeights: number[] = [];
    const aiVotes: AiVote[] = rawVotes.map((v, i) => {
      if (v.vote !== "buy" && v.vote !== "sell") { voteWeights.push(1); return v; }
      const stat = learnings[i]!.byDirection[v.vote];
      const adj = applyLearningToVote(v, stat);
      voteWeights.push(adj.weight);
      if (adj.note) learningNotes.push(`${covering[i]!.name}: ${adj.note}`);
      return adj.vote;
    });
    const learningNote = learningNotes.length ? ` Learning adjusted this vote — ${learningNotes.join(" · ")}.` : "";
    const votes: { agent: string; role: string; vote: string; confidence?: number; reasoning?: string; source?: string; weight?: number }[] =
      covering.map((a, i) => ({ agent: a.name, role: roleFor(a).role, vote: aiVotes[i]!.vote, confidence: aiVotes[i]!.confidence, reasoning: aiVotes[i]!.reasoning, source: aiVotes[i]!.source, weight: voteWeights[i] }));
    // Honest provenance for the whole deliberation: "ai" only when EVERY
    // vote came back from the endpoint, "rules" when none did, else mixed.
    const liveVotes = aiVotes.filter((v) => v.source === "nvidia").length;
    const brainMode: "ai" | "mixed" | "rules" = liveVotes === 0 ? "rules" : liveVotes === aiVotes.length ? "ai" : "mixed";
    const brainTag = brainMode === "ai" ? " · AI" : brainMode === "mixed" ? ` · MIXED ${liveVotes}/${aiVotes.length} AI` : " · RULE FALLBACK";
    const deliberationNote = brainMode === "ai" ? " after AI deliberation" : brainMode === "mixed" ? ` after mixed deliberation (${liveVotes}/${aiVotes.length} votes were live AI, the rest rule fallback)` : " on rule signals only — the AI endpoint returned no live votes";
    const buys = votes.filter((v) => v.vote === "buy").length;
    const sells = votes.filter((v) => v.vote === "sell").length;
    if (buys === 0 && sells === 0) {
      await recordDecision(ctx, pair, "", "no_consensus", `Council all HOLD on ${pair}${deliberationNote} — no trade.${learningNote}`, votes, undefined, candidateSetup);
      continue;
    }
    // Direction is decided by LEARNING-WEIGHTED NON-GUARD votes only
    // (T-08/AT-08): a reinforced pattern counts more, a proven loser
    // counts less or was downgraded to HOLD above; HOLD abstains; no
    // confidence weighting. The Guardian's vote is EXCLUDED from the
    // direction entirely, so it cannot veto a direction it helped create
    // (mechanical circularity check). A weighted tie, or a leading side
    // below the approved minimum of directional votes, is direction NONE
    // and the veto is not evaluated. Minimum directional votes: PROPOSED
    // 2 — PENDING OWNER APPROVAL (provenance.ts).
    const dirOutcome = computeDirectionWeighted(votes.map(toVoteLike), guardian?.name ?? "", voteWeights);
    if (dirOutcome.direction === "none") {
      await recordDecision(ctx, pair, "", "no_consensus", `Council ${dirOutcome.reason}${deliberationNote} — Jarvis stands aside.${learningNote}`, votes, undefined, candidateSetup);
      continue;
    }
    const direction = dirOutcome.direction;
    const support = direction === "buy" ? dirOutcome.buyVotes : dirOutcome.sellVotes;
    const oppose = direction === "buy" ? dirOutcome.sellVotes : dirOutcome.buyVotes;
    // ---- Guardian veto (T-08, VP-1..VP-8) ----
    // The direction above was computed WITHOUT the Guardian, so this
    // evaluation is not circular. Fallback-sourced guard votes NEVER veto
    // (VP-5/VP-6); a research-sourced vote never vetoes. Thresholds
    // 60/90 are the Rev 2.1 VP values — PENDING OWNER APPROVAL.
    const guardianVote = guardian ? votes.find((v) => v.agent === guardian.name) : undefined;
    const vetoAt = riskCfg.guardianVetoPct;
    const riskHot = riskStatus.dailyLossUsedPct >= vetoAt || riskStatus.drawdownUsedPct >= vetoAt;
    const lastStep = st.history.length >= 2 ? Math.abs(st.price - st.history[st.history.length - 2]!) / cfg.pipSize : 0;
    const volSpike = atr > 0 && lastStep > 4 * atr;
    // VP-1..VP-6 + VP-8 live in evaluateGuardVeto; VP-7 (risk veto)
    // is a separate rule: risk hot AND an opposing NON-GUARD vote.
    const vetoEval = guardian ? evaluateGuardVeto({
      direction, guardName: guardian.name, riskHot, volSpike,
      guardVote: guardianVote ? toVoteLike(guardianVote) : null,
    }) : null;
    const riskVetoEval = guardian && !vetoEval?.veto ? evaluateRiskVeto({
      direction, riskHot,
      hasOpposingNonGuardVote: votes.some((v) => v.agent !== guardian.name && v.vote !== "hold" && v.vote !== direction),
      guardName: guardian.name,
      riskDetail: `daily loss ${riskStatus.dailyLossUsedPct.toFixed(0)}% of cap, drawdown ${riskStatus.drawdownUsedPct.toFixed(0)}% of limit, veto threshold ${vetoAt}%`,
    }) : null;
    const vetoed = vetoEval?.veto ? vetoEval : riskVetoEval?.veto ? riskVetoEval : null;
    const vetoReason: string | null = vetoed ? vetoed.reason : null;
    if (vetoReason && guardian) {
      await recordDecision(ctx, pair, direction, "vetoed", `${vetoReason}${learningNote}`, votes, undefined, direction === candidate ? candidateSetup : analyzeForex(pair, st, direction, jarvis.stopLossPips, jarvis.takeProfitPips, riskCfg.volSizing === 1));
      await addLog(ctx, guardian.name, "warn", `VETO — blocked ${direction.toUpperCase()} ${pair}: ${vetoReason}`, guardian.id);
      continue;
    }
    // Jarvis's final decision: his own vote (AI when live) agrees, or a clean supermajority
    const jarvisVote = votes.find((v) => v.agent === jarvis.name)?.vote;
    const jarvisApproves = jarvisVote === direction || (support >= 3 && oppose === 0);
    if (support < 2 || !jarvisApproves) {
      await recordDecision(ctx, pair, direction, "no_consensus", `Council leaned ${direction.toUpperCase()} ${support}–${oppose}${deliberationNote} but Jarvis declined — needs 2+ aligned votes and his approval.${learningNote}`, votes, undefined, direction === candidate ? candidateSetup : analyzeForex(pair, st, direction, jarvis.stopLossPips, jarvis.takeProfitPips, riskCfg.volSizing === 1));
      continue;
    }
    // ---- Analytics gate — the council's enthusiasm is not enough. The
    // setup itself must pass the scorecard (trend, momentum, ATR regime,
    // support/resistance, activity, session, risk-reward) or there is
    // no trade, however the vote went. This replaces the old coin-flip
    // "deliberation cadence" skip: entries are now decided by measured
    // confluence, never by chance.
    const setup = direction === candidate ? candidateSetup : analyzeForex(pair, st, direction, jarvis.stopLossPips, jarvis.takeProfitPips, riskCfg.volSizing === 1);
    if (setup.verdict !== "pass") {
      await recordDecision(ctx, pair, direction, "no_consensus", `Analytics gate rejected ${direction.toUpperCase()} ${pair} — ${setup.rejects.join(" · ")} · scorecard ${setup.score}/${setup.maxScore} (${setup.factors.map((f) => `${f.label} ${f.score > 0 ? "+" : ""}${f.score}`).join(", ")}). The council leaned ${support}–${oppose}${deliberationNote} but the setup did not earn the entry.${learningNote}`, votes, undefined, setup);
      await addLog(ctx, jarvis.name, "warn", `ANALYTICS GATE — no ${direction.toUpperCase()} ${pair}: ${setup.rejects[0] ?? "confluence too weak"} (score ${setup.score}/${setup.maxScore})`, jarvis.id);
      continue;
    }
    const entry = st.price;
    // Exposure is re-read from the DB at the moment of the open, not taken
    // from the tick-start snapshot: the page poll and the background runner
    // can tick concurrently, and a stale snapshot is how the book ended up
    // over the max-total-lots cap (4 × 1.00 lots against a 3-lot cap).
    const freshOpen = await db.select().from(schema.positions).where(eq(schema.positions.status, "open"));
    if (freshOpen.length >= riskCfg.maxOpenPositions) break;
    if (freshOpen.filter((p) => p.agentId === jarvis.id).length >= jarvis.maxPositions) break;
    if (freshOpen.some((p) => p.agentId === jarvis.id && p.pair === pair)) continue;
    const totalLotsNow = freshOpen.reduce((a, p) => a + p.lotSize, 0);
    // T-06: one instrument-correct sizing function. Effective stop =
    // max(configured SL, 2x ATR) when vol sizing is on; the lot is capped
    // at Jarvis's own configured lot size and at the remaining total-lots
    // headroom. A trade whose requested risk cannot be met within the
    // approved caps is REJECTED, not silently shrunk (AT-06 Case D is
    // disabled by default — no owner approval recorded).
    const gbpUsdPrice = pair === "EUR/GBP" ? market.pairs["GBP/USD"]?.price ?? null : null;
    const gbpUsdAt = pair === "EUR/GBP" ? market.pairs["GBP/USD"]?.priceAtMs ?? null : null;
    // Effective stop = max(configured SL, 2x ATR) when vol sizing is on.
    const effStopPips = riskCfg.volSizing === 1 && atr > 0 ? Math.max(jarvis.stopLossPips, Math.round(2 * atr)) : jarvis.stopLossPips;
    const instrument = instrumentFor(pair);
    if (!instrument) { await addLog(ctx, jarvis.name, "warn", `SIZING REJECTED — unknown instrument ${pair}`, jarvis.id); continue; }
    const sizing = sizeForRisk(instrument, {
      equity: riskStatus.equity, riskPct: riskCfg.sizingRiskPct, stopDistancePips: effStopPips,
      price: entry, conversionRate: gbpUsdPrice,
      maxLot: Math.min(riskCfg.maxLotPerTrade, Math.max(0, riskCfg.maxTotalLots - totalLotsNow)),
      agentMaxLot: jarvis.lotSize,
    });
    if (!sizing.ok) {
      await addLog(ctx, jarvis.name, "warn", `SIZING REJECTED — ${direction.toUpperCase()} ${pair}: ${sizing.reason} · no position opened`, jarvis.id);
      continue;
    }
    const lot = sizing.lot;
    const sl = direction === "buy" ? entry - effStopPips * cfg.pipSize : entry + effStopPips * cfg.pipSize;
    const tp = direction === "buy" ? entry + jarvis.takeProfitPips * cfg.pipSize : entry - jarvis.takeProfitPips * cfg.pipSize;
    // T-03: the ONLY production insertion path — shared executeEntry().
    // The decision row is recorded after execution (existing architecture);
    // it is linked to the position immediately afterwards below.
    const idemKey = randomUUID();
    const entryResult = await executeEntry(ctx, {
      server: "forex", decisionId: null, idempotencyKey: idemKey, origin: "council",
      asset: pair, direction, agentId: jarvis.id, agentName: jarvis.name,
      lotSize: lot, entryPrice: entry,
      stopLoss: Math.round(sl * 100000) / 100000, takeProfit: Math.round(tp * 100000) / 100000,
      maxOpenPositions: riskCfg.maxOpenPositions,
      price: { instrument: pair, instrumentClass: "forex", price: entry, priceAtMs: st.priceAtMs ?? st.fetchedAtMs ?? Date.now(), fetchedAtMs: st.fetchedAtMs ?? Date.now(), source: st.source ?? "cache" },
      provenance: classifyProvenance(votes.map(toVoteLike)),
      requestedRiskUsd: sizing.requestedRiskUsd, effectiveRiskUsd: sizing.effectiveRiskUsd,
      requestedRiskPct: sizing.requestedRiskPct, effectiveRiskPct: sizing.effectiveRiskPct,
      monetaryRiskUsd: sizing.effectiveRiskUsd, conversionRate: gbpUsdPrice, conversionAt: gbpUsdAt,
    });
    if (!entryResult.ok) {
      await addLog(ctx, jarvis.name, "warn", `EXECUTION REJECTED — ${direction.toUpperCase()} ${pair}: ${entryResult.reason}`, jarvis.id);
      continue;
    }
    const positionId = entryResult.positionId;
    if (true) {
      currentOpen.push({ id: positionId, agentId: jarvis.id, agentName: jarvis.name, pair, direction, lotSize: lot, entryPrice: entry, closePrice: null, stopLoss: sl, takeProfit: tp, pnl: 0, status: "open", closeReason: null, openedAt: new Date(), closedAt: null, decisionId: null, idempotencyKey: idemKey, settlementId: null, origin: "council", requestedRiskUsd: sizing.requestedRiskUsd, effectiveRiskUsd: sizing.effectiveRiskUsd, requestedRiskPct: sizing.requestedRiskPct, effectiveRiskPct: sizing.effectiveRiskPct, monetaryRiskUsd: sizing.effectiveRiskUsd, conversionRate: gbpUsdPrice, conversionAt: gbpUsdAt ? new Date(gbpUsdAt) : null, priceSource: st.source ?? "cache", priceAt: st.priceAtMs ? new Date(st.priceAtMs) : null, triggerPrice: null, fillPrice: null, slippage: null });
      const voters = votes.filter((v) => v.vote === direction).map((v) => v.agent).join(", ");
      const jarvisAi = votes.find((v) => v.agent === jarvis.name);
      const provenance = brainMode === "ai" ? "AI-backed — every vote came from the live endpoint" : brainMode === "mixed" ? `mixed provenance — ${liveVotes}/${aiVotes.length} votes were live AI, the rest rule fallback` : "RULE FALLBACK — no live AI votes landed, the rule engine decided";
      const decisionId = await recordDecision(ctx, pair, direction, "executed", `Council ${support}–${oppose} for ${direction.toUpperCase()} — Jarvis approved and executed · ${provenance}${jarvisAi?.source === "nvidia" ? ` · Jarvis: "${jarvisAi.reasoning}"` : ""} · vol-sized stop ${effStopPips} pips (ATR ${atr}) · analytics scorecard ${setup.score}/${setup.maxScore} PASSED (${setup.factors.filter((f) => f.score > 0).map((f) => f.label).join(", ")}).${learningNote}`, votes, positionId, setup);
      if (decisionId != null) {
        // Link decision -> position/request (I-1): one decision, one position.
        await db.update(schema.positions).set({ decisionId }).where(eq(schema.positions.id, positionId));
        await db.update(schema.executionRequests).set({ decisionId }).where(eq(schema.executionRequests.idempotencyKey, idemKey));
      }
      await addLog(ctx, jarvis.name, "trade", `COUNCIL ${support}–${oppose}${brainTag} → Jarvis executed ${direction.toUpperCase()} ${pair} ${lot.toFixed(2)} lots @ ${entry.toFixed(cfg.decimals)} · backed by ${voters} · SL ${sl.toFixed(cfg.decimals)} (${effStopPips} pips, ATR ${atr}) · TP ${tp.toFixed(cfg.decimals)}`, jarvis.id);
      await queueBrokerOrder(ctx, { paperPositionId: positionId, agentName: jarvis.name, pair, direction, paperLotSize: lot, stopLossPips: effStopPips, takeProfitPips: jarvis.takeProfitPips, stopLossPrice: Math.round(sl * 100000) / 100000, takeProfitPrice: Math.round(tp * 100000) / 100000 });
      opened++;
    }
  }
  return opened;
}

const metricsShape = z.object({
  totalTrades: z.number(), wins: z.number(), losses: z.number(), winRate: z.number(),
  grossProfit: z.number(), grossLoss: z.number(), profitFactor: z.number().nullable(), netPnl: z.number(),
  avgWin: z.number(), avgLoss: z.number(), largestWin: z.number(), largestLoss: z.number(),
  expectancy: z.number(), maxDrawdown: z.number(), maxDrawdownPct: z.number(),
  sharpe: z.number().nullable(), sortino: z.number().nullable(), totalReturnPct: z.number(),
});

const periodShape = z.object({ key: z.string(), label: z.string(), metrics: metricsShape, hasData: z.boolean() });
const bucketShape = z.object({
  key: z.string(), label: z.string(), pnl: z.number(), trades: z.number(), wins: z.number(), losses: z.number(),
  winRate: z.number(), profitFactor: z.number().nullable(), avgWin: z.number(), avgLoss: z.number(),
});
const frequencyShape = z.object({
  tradesPerDay: z.number(), tradesPerWeek: z.number(), tradesPerMonth: z.number(),
  activeDays: z.number(), calendarDays: z.number(),
  tradesToday: z.number(), tradesThisWeek: z.number(), tradesThisMonth: z.number(),
  avgHoldHours: z.number().nullable(),
});
const classificationShape = z.object({
  accountType: z.enum(["paper", "live"]), isPaper: z.boolean(), isLiveTrading: z.boolean(),
  liveDetail: z.string(), forwardType: z.string(), backtestType: z.string(),
  priceFeed: z.string(), hasVerifiedForward: z.boolean(), verifiedDetail: z.string(),
});

const riskStatusShape = z.object({
  equity: z.number(), balance: z.number(), floatingPnl: z.number(),
  dailyLoss: z.number(), dailyLossPct: z.number(), dailyLossCapUsd: z.number(), dailyLossCapPct: z.number(), dailyLossUsedPct: z.number(),
  drawdown: z.number(), drawdownPct: z.number(), maxDrawdownCapUsd: z.number(), maxDrawdownCapPct: z.number(), drawdownUsedPct: z.number(),
  peakEquity: z.number(), totalLots: z.number(), openCount: z.number(), tradesToday: z.number(),
  breached: z.boolean(), breachReasons: z.array(z.string()), nearLimit: z.boolean(),
});

const riskSettingsShape = z.object({
  dailyLossCapPct: z.number().min(0.1).max(50),
  dailyLossCapUsd: z.number().min(10).max(1000000),
  maxDrawdownPct: z.number().min(1).max(90),
  maxDrawdownUsd: z.number().min(10).max(10000000),
  maxLotPerTrade: z.number().min(0.01).max(50),
  maxTotalLots: z.number().min(0.01).max(200),
  maxOpenPositions: z.number().int().min(1).max(100),
  maxTradesPerDay: z.number().int().min(1).max(1000),
  sizingMode: z.enum(["fixed", "risk_percent"]),
  sizingRiskPct: z.number().min(0.05).max(25),
  volSizing: z.boolean(),
  guardianVetoPct: z.number().min(10).max(90),
});

const riskSettingsWithKillShape = riskSettingsShape.extend({ autoKill: z.boolean() });

const backtestSummaryShape = z.object({
  id: z.number(), label: z.string(), scope: z.string(), agentId: z.number().nullable(), agentName: z.string(),
  strategy: z.string(), pairs: z.array(z.string()), range: z.string(), interval: z.string(),
  startingBalance: z.number(), endingBalance: z.number(), netPnl: z.number(),
  totalTrades: z.number(), wins: z.number(), losses: z.number(), winRate: z.number(),
  profitFactor: z.number().nullable(), maxDrawdown: z.number(), maxDrawdownPct: z.number(),
  sharpe: z.number().nullable(), sortino: z.number().nullable(), avgWin: z.number(), avgLoss: z.number(),
  largestWin: z.number(), largestLoss: z.number(), expectancy: z.number(), barsUsed: z.number(),
  createdAt: z.string(),
});

function toBacktestSummary(row: typeof schema.backtestRuns.$inferSelect) {
  // 11D: the stored metricsJson is authoritative for PF/Sharpe/Sortino
  // (it preserves nulls); the legacy numeric DB columns cannot tell an
  // undefined PF from a real 0.00, so they are only the fallback for
  // runs stored before metricsJson existed.
  let vmPf: number | null = null, vmSharpe: number | null = null, vmSortino: number | null = null, hasVm = false;
  try {
    const vm = JSON.parse(row.metricsJson ?? "null") as { profitFactor?: number | null; sharpe?: number | null; sortino?: number | null } | null;
    if (vm && typeof vm === "object") { vmPf = vm.profitFactor ?? null; vmSharpe = vm.sharpe ?? null; vmSortino = vm.sortino ?? null; hasVm = true; }
  } catch { /* fall back to the legacy columns below */ }
  return {
    id: row.id, label: row.label, scope: row.scope, agentId: row.agentId, agentName: row.agentName,
    strategy: row.strategy, pairs: row.pairs.split(",").map((s) => s.trim()).filter(Boolean),
    range: row.range, interval: row.interval, startingBalance: row.startingBalance, endingBalance: row.endingBalance,
    netPnl: row.netPnl, totalTrades: row.totalTrades, wins: row.wins, losses: row.losses, winRate: row.winRate,
    profitFactor: hasVm ? vmPf : row.profitFactor, maxDrawdown: row.maxDrawdown, maxDrawdownPct: row.maxDrawdownPct,
    sharpe: hasVm ? vmSharpe : row.sharpe, sortino: hasVm ? vmSortino : row.sortino, avgWin: row.avgWin, avgLoss: row.avgLoss,
    largestWin: row.largestWin, largestLoss: row.largestLoss, expectancy: row.expectancy,
    barsUsed: row.barsUsed, createdAt: row.createdAt.toISOString(),
  };
}

/* ---------------- FundedNext / MT5 broker bridge ----------------
   The platform cannot talk to MetaTrader directly — no MT5 terminal runs
   here. The connection is an MT5 Expert Advisor (the MQL5 source below,
   handed to the user in the Broker tab) that runs inside the user's own
   MT5, reads the FundedNext account locally with the login already saved
   in that terminal, and syncs balance / equity / open positions to this
   platform through the bridge actions (bridgeSync), authenticated with a
   per-connection bridge key. In live mode the EA also polls
   bridgePollOrders and executes the agents' decisions.

   Safety model, deliberately separate from the paper account:
   - The connection starts in READ-ONLY mode: the EA only reports. Agent
     decisions are recorded as SHADOW broker orders at FundedNext-safe
     sizes — nothing is sent to MT5.
   - Live execution requires a verified read (fresh EA heartbeat whose
     login matches the saved login), the EA add-on confirmation, and an
     explicit in-UI go-ahead (setBrokerExecution). Nothing else enables it.
   - Broker sizing never reads the paper risk settings: it uses its own
     safe profile on the $15k account — 1% risk per trade by default
     (hard-capped at 1%), a daily-loss guard and a max-drawdown guard set
     BELOW the FundedNext plan limits, and its own max-lot cap.
   - The MT5 password is stored server-side only and never returned; the
     EA itself does not need it (MT5 is already logged in locally). */

const FN_PLAN_LIMITS: Record<string, { label: string; dailyLossPct: number; maxDrawdownPct: number }> = {
  stellar_2step: { label: "Stellar 2-Step", dailyLossPct: 5, maxDrawdownPct: 10 },
  stellar_1step: { label: "Stellar 1-Step", dailyLossPct: 3, maxDrawdownPct: 6 },
  stellar_lite: { label: "Stellar Lite", dailyLossPct: 4, maxDrawdownPct: 8 },
  other: { label: "Other / demo", dailyLossPct: 5, maxDrawdownPct: 10 },
};

type BrokerRow = typeof schema.brokerConnections.$inferSelect;

async function ensureBroker(ctx: Ctx): Promise<BrokerRow | null> {
  const db = ctx.db<typeof schema>();
  const rows = await db.select().from(schema.brokerConnections).limit(1);
  return rows[0] ?? null;
}

function newBridgeKey(): string {
  const bytes = new Uint8Array(24);
  crypto.getRandomValues(bytes);
  return Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
}

type BrokerLivePosition = { ticket: string; pair: string; direction: string; lotSize: number; entryPrice: number; currentPrice: number; stopLoss: number | null; takeProfit: number | null; pnl: number; openedAt: string };

function brokerStatusOf(b: BrokerRow | null): "not_configured" | "saved" | "waiting_for_ea" | "verified_readonly" | "live" {
  if (!b || !b.server || !b.login) return "not_configured";
  if (b.executionEnabled === 1 && b.mode === "live" && b.verifiedAt) return "live";
  if (b.verifiedAt) return "verified_readonly";
  return b.bridgeKey ? "waiting_for_ea" : "saved";
}

/* Called whenever the paper engine (council, solo agent or manual) opens a
   position. In read-only mode the decision is mirrored as a SHADOW broker
   order at the FundedNext-safe size so the user can see exactly what
   would be sent; in live mode it becomes a PENDING order the EA polls
   for — unless the FundedNext guards are already breached, in which case
   it is BLOCKED and never reaches MT5. The paper trade itself is never
   affected by the broker state. */
/* Exported for the Section 11E broker-isolation verification tests
   (tests/section11e-broker.test.ts) so the real queueing path — not a
   re-implementation — is exercised against a fresh temp DB. Exporting
   changes no runtime behaviour: queueBrokerOrder is still only called
   from the council / solo / manual entry paths. */
export async function queueBrokerOrder(ctx: Ctx, args: {
  paperPositionId: number; agentName: string; pair: string; direction: "buy" | "sell";
  paperLotSize: number; stopLossPips: number; takeProfitPips: number;
  stopLossPrice: number | null; takeProfitPrice: number | null;
}) {
  try {
    // §24: queueBrokerOrder stages an order for the external MT5 EA, so
    // it must refuse while frozen even when called directly (not only
    // transitively via a refused entry). The broker-order insert now
    // lands inside one MutationService transaction with the freeze
    // decision and the audit row (inventoryId "broker_order_queue"),
    // replacing the §23 standalone freeze check. The broker path is
    // Forex-only; freezeScope "forex" covers global + forex. The
    // service audit row (action "broker_order_queued") is new — this
    // write was previously unaudited except for the log line.
    const b = await ensureBroker(ctx);
    if (!b || !b.server || !b.login) return;
    const db = ctx.db<typeof schema>();
    const lot = brokerSafeLot(b, args.stopLossPips);
    // T-12: a broker order may be queued as PENDING only when EVERY
    // execution precondition holds (verified, add-on, fresh heartbeat,
    // live equity, guards clear, live mode). Any failure queues it as
    // BLOCKED — never pending — and the failure reasons are recorded.
    // In read-only mode it is a shadow order, never sent.
    const submission = canSubmitBrokerOrder(b);
    const live = b.executionEnabled === 1 && b.mode === "live" && !!b.verifiedAt;
    const status = !live ? "shadow" as const : submission.ok ? "pending" as const : "blocked" as const;
    const note = status === "shadow"
      ? "Read-only mode — recorded only, NOT sent to MT5. Sized with the FundedNext-safe profile, not the paper settings."
      : status === "blocked"
        ? `Live execution blocked — preconditions failed: ${submission.failed.map((f) => `${f.label}: ${f.detail}`).join(" · ")}`
        : "Live — waiting for the MT5 EA to pick this order up.";
    const result = await executeMutation(rawMutationClient(db), {
      actor: auditActor(ctx).actor,
      // §26 R25-2: the queue carries the invoking handler's caller
      // proof (owner for manual entries, schedule for the tick).
      // The service refuses an absent caller for broker_order_queue.
      caller: callerProof(ctx, { binding: { inventoryId: "broker_order_queue", client: rawMutationClient(db) } }),
      action: "broker_order_queued",
      entity: "broker_orders",
      entityId: null,
      beforeJson: JSON.stringify(null),
      afterJson: JSON.stringify({ paperPositionId: args.paperPositionId, agentName: args.agentName, pair: args.pair, direction: args.direction, lotSize: lot, paperLotSize: args.paperLotSize, stopLossPips: args.stopLossPips, takeProfitPips: args.takeProfitPips, status, note }),
      mutationClass: "risk_increasing",
      freezeScope: "forex",
      inventoryId: "broker_order_queue",
      mutate: async () => {
        await db.insert(schema.brokerOrders).values({
          paperPositionId: args.paperPositionId, agentName: args.agentName, pair: args.pair, direction: args.direction,
          lotSize: lot, paperLotSize: args.paperLotSize, stopLossPips: Math.round(args.stopLossPips), takeProfitPips: Math.round(args.takeProfitPips),
          stopLossPrice: args.stopLossPrice, takeProfitPrice: args.takeProfitPrice, status, note,
        });
      },
    });
    if (!result.ok) throw new Error(result.reason ?? "broker order refused by the MutationService");
    if (status !== "shadow") {
      await addLog(ctx, "BROKER", status === "blocked" ? "error" : "trade", `FundedNext MT5 ${status.toUpperCase()} — ${args.direction.toUpperCase()} ${args.pair} ${lot.toFixed(2)} lots (safe size; paper opened ${args.paperLotSize.toFixed(2)})${status === "blocked" ? ` · ${submission.failed.map((f) => f.label).join(", ")}` : ""}`);
    }
  } catch (e) {
    // §23: a freeze refusal is NOT swallowed silently — the order was
    // deliberately not staged. Every other failure keeps the old
    // contract (the broker mirror must never break the paper engine).
    if (e instanceof Error && /freeze_active/.test(e.message)) {
      try { await addLog(ctx, "BROKER", "warn", `FundedNext MT5 order NOT queued — ${e.message} (paper position ${args.paperPositionId} opened, no broker order staged).`); } catch { /* observability must not break the engine */ }
    }
  }
}

const MT5_EA_CODE = `//+------------------------------------------------------------------+
//| JarvisBridge.mq5 - Jarvis Trading Platform <-> FundedNext MT5    |
//| Install: MT5 > File > Open Data Folder > MQL5/Experts, paste     |
//| this file, compile in MetaEditor (F7), attach to any chart.      |
//| MT5 > Tools > Options > Expert Advisors: tick \"Allow WebRequest\" |
//| and add ONLY the BASE ORIGIN of the Bridge URL to the list -     |
//| scheme + host, NO path (e.g. https://<host>.metaaivm.com,        |
//| NOT .../spaces/v2/trading-platform/actions). Adding the full     |
//| Bridge URL with its path to the allow-list often fails. The      |
//| FULL Bridge URL belongs ONLY in the EA Inputs (BridgeUrl).       |
//|                                                                  |
//| HTTP 1001 means MetaTrader could not connect / the request       |
//| timed out - it NEVER reached the platform (0 bytes back is       |
//| expected). See the 1001 hint this EA logs for the fix.           |
//|                                                                  |
//| DIAGNOSTICS (v1.13): this EA logs EVERYTHING it does to the      |
//| Experts tab with lines starting [JarvisBridge] - an init banner  |
//| (BridgeUrl / BridgeKey SET or EMPTY, AllowLiveTrading, account   |
//| login + server), one line per sync attempt with the WebRequest   |
//| result / error code, and a live status panel at the top-left of  |
//| the chart itself. If the Experts tab shows ONLY the MT5 system   |
//| line \"automated trading is enabled\" and no [JarvisBridge] line   |
//| at all, this EA is NOT running on that chart.                    |
//|                                                                  |
//| SECURITY (v1.13, protocol v2.1): requests AND responses are     |
//| Bridge Key is now an HMAC-SHA256 signing key and is NEVER sent   |
//| in a request body again. Each request carries a signed envelope  |
//| (requestId, deviceId = this account login, a persistent nonce,   |
//| the nonce epoch, issuedAt, and the HMAC over the canonical       |
//| payload). The server rejects unsigned requests, replays, reused  |
//| or out-of-order nonces, and expired requests — v1.11 stops       |
//| working entirely. The nonce is kept in a terminal GlobalVariable |
//| (survives EA restarts and terminal restarts). If the key is      |
//| rotated in the Broker tab, paste the NEW key AND the new         |
//| NonceEpoch input below — the epoch bump restarts the counter.    |
//| If the EA ever loses its counter (terminal data folder wiped),   |
//| rotate the key in the Broker tab to start a fresh epoch.         |
//|                                                                  |
//| The EA reads THIS terminal's account (already logged in to your  |
//| FundedNext server) and posts balance / equity / positions to the |
//| platform every SyncSeconds. It only places orders when the       |
//| platform has live execution ON and AllowLiveTrading is true.     |
//+------------------------------------------------------------------+
//| v1.13 CHANGES (Section 20 Task I, isolated copy only)              |
//| S-1 DIRECTION PARSE (HIGH, live path): v1.12 read the direction   |
//| with a fixed 4-char window, which returns buy\" (closing quote     |
//| included) for a BUY order, so dir == \"buy\" was never true and     |
//| every polled order executed as SELL. v1.13 extracts the value up  |
//| to its closing quote and accepts ONLY \"buy\" / \"sell\"; anything    |
//| else rejects the order - it is skipped, never executed.           |
//| S-2 SIGNED RESPONSES (protocol v2.1): the server now signs the    |
//| poll/sync/report result; the EA verifies the signature, the       |
//| request binding (requestId + nonce), freshness (+-5 min) and      |
//| replay before parsing or executing anything. An unsigned,         |
//| tampered, replayed or mis-bound response executes NOTHING. A      |
//| v1.13 EA therefore refuses to poll against a v2.0 server.         |
//| S-4: MathRand is seeded in OnInit. S-5: blocked pickups are       |
//| honoured and the pair must be a 7-char AAA/BBB value.             |
//+------------------------------------------------------------------+
#property strict
#property version   \"1.13\"
#property description \"JarvisBridge - syncs this MT5 account to the Jarvis Trading Platform.\"
#property description \"Logs every step to Experts as [JarvisBridge] and shows live status on the chart.\"
#property description \"v1.13 signs every request (HMAC-SHA256 + persistent nonce). v1.11 is rejected by the server.\"
#include <Trade\\Trade.mqh>
CTrade trade;

input string BridgeUrl        = \"\";     // Bridge URL - the platform actions endpoint (from the Broker tab)
input string BridgeKey        = \"\";     // Bridge Key - from the Broker tab (HMAC signing key; NEVER sent in a request)
input int    NonceEpoch       = 1;      // Nonce epoch - bump ONLY when the bridge key is rotated in the Broker tab
input bool   AllowLiveTrading = false;  // Keep false for the read-only test phase
input int    SyncSeconds      = 5;      // Sync interval in seconds

//--- Diagnostic state, shown on the chart panel and in the Experts log
int    g_attempts  = 0;        // sync attempts since the EA started
int    g_ok        = 0;        // syncs the platform accepted (HTTP 2xx)
int    g_failed    = 0;        // syncs that never reached / were rejected
int    g_lastHttp  = 0;        // last WebRequest HTTP status (0 = no response)
int    g_lastErr   = 0;        // last WebRequest error code (0 = none)
int    g_consecFail = 0;       // consecutive failed syncs (connect failures keep retrying)
string g_state     = \"STARTING\";
string g_detail    = \"\";
string g_lastSync  = \"never\";
bool   g_firstTick = false;

string Sym(string pair) { string s = pair; StringReplace(s, \"/\", \"\"); return s; }

string JsonEsc(string s) { StringReplace(s, \"\\\\\", \"\\\\\\\\\"); StringReplace(s, \"\\\"\", \"\\\\\\\"\"); return s; }

string YesNo(bool b) { return b ? \"YES\" : \"NO\"; }

// BridgeKey is never printed in full - only that it is set, its length
// and a masked hint, so the Experts log can be shared safely.
string MaskKey() {
   int n = StringLen(BridgeKey);
   if(n == 0) return \"EMPTY\";
   if(n <= 6) return \"SET (length \" + IntegerToString(n) + \")\";
   return \"SET (\" + StringSubstr(BridgeKey, 0, 3) + \"...\" + StringSubstr(BridgeKey, n - 2) + \", length \" + IntegerToString(n) + \")\";
}

string UrlState() {
   if(BridgeUrl == \"\") return \"EMPTY  <-- NOT SET\";
   return \"SET (\" + BridgeUrl + \")\";
}

string KeyState() {
   if(BridgeKey == \"\") return \"EMPTY  <-- NOT SET\";
   return MaskKey();
}

//+------------------------------------------------------------------+
//| v1.12 SIGNED REQUESTS (protocol v2)                              |
//|                                                                  |
//| The server verifies every request. The signing string is:        |
//|   action + "\\n" + requestId + "\\n" + deviceId + "\\n"          |
//|   + nonce + "\\n" + epoch + "\\n" + issuedAt + "\\n"             |
//|   + SHA256(canonical payload)                                    |
//| and the signature is HMAC-SHA256(BridgeKey, signing string).     |
//| Canonical payload = object keys sorted, numbers via CanonNum,    |
//| no spaces, null for missing SL/TP. ANY deviation (unsorted keys, |
//| %.2f floats, a bare-number login) fails the signature — the      |
//| server re-canonicalises the parsed payload and compares.         |
//|                                                                  |
//| HMAC test vector (RFC 4231 case 1) — verify after any edit:      |
//|   key = 20 bytes of 0x0b, data = "Hi There"                      |
//|   HMAC-SHA256 = b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e  |
//|                 9376c2e32cff7                                    |
//| (The server's own implementation is checked against this vector |
//| in tests/section17-a-bridge.ts.)                                |
//+------------------------------------------------------------------+

// Canonical number: integers as integers, otherwise 6 decimal places
// with trailing zeros (and a trailing dot) stripped — exactly the
// server's canonicalJson rule. MUST match, or the signature fails.
string CanonNum(double v)
{
   if(v == 0) return "0";
   string s = DoubleToString(v, 6);
   while(StringLen(s) > 0 && StringSubstr(s, StringLen(s) - 1, 1) == "0")
      s = StringSubstr(s, 0, StringLen(s) - 1);
   if(StringLen(s) > 0 && StringSubstr(s, StringLen(s) - 1, 1) == ".")
      s = StringSubstr(s, 0, StringLen(s) - 1);
   return s;
}

string HexEncode(const uchar &data[])
{
   string hex = "0123456789abcdef";
   string out = "";
   for(int i = 0; i < ArraySize(data); i++)
   {
      int b = data[i];
      out += StringSubstr(hex, (b >> 4) & 0xF, 1) + StringSubstr(hex, b & 0xF, 1);
   }
   return out;
}

string Sha256Hex(string s)
{
   uchar data[];
   StringToCharArray(s, data, 0, StringLen(s), CP_UTF8);
   uchar key[];
   uchar hash[];
   if(!CryptEncode(CRYPT_HASH_SHA256, data, key, hash)) return "";
   return HexEncode(hash);
}

// HMAC-SHA256 (RFC 2104) built on CryptEncode(CRYPT_HASH_SHA256).
// MQL5 has no HMAC built-in, so ipad/opad are applied by hand. The
// key is the BridgeKey STRING bytes (the 48 hex chars as UTF-8) —
// exactly the server's HMAC key, never the decoded bytes.
string HmacSha256Hex(string key, string data)
{
   uchar k[];
   StringToCharArray(key, k, 0, StringLen(key), CP_UTF8);
   if(ArraySize(k) > 64)
   {
      uchar empty[];
      uchar hashed[];
      if(!CryptEncode(CRYPT_HASH_SHA256, k, empty, hashed)) return "";
      ArrayResize(k, ArraySize(hashed));
      ArrayCopy(k, hashed, 0, 0, WHOLE_ARRAY);
   }
   uchar block[64];
   ArrayInitialize(block, 0);
   ArrayCopy(block, k, 0, 0, MathMin(ArraySize(k), 64));
   uchar ipad[], opad[];
   ArrayResize(ipad, 64);
   ArrayResize(opad, 64);
   for(int i = 0; i < 64; i++)
   {
      ipad[i] = (uchar)(block[i] ^ 0x36);
      opad[i] = (uchar)(block[i] ^ 0x5c);
   }
   uchar dataBytes[];
   StringToCharArray(data, dataBytes, 0, StringLen(data), CP_UTF8);
   uchar innerInput[];
   ArrayResize(innerInput, 64 + ArraySize(dataBytes));
   ArrayCopy(innerInput, ipad, 0, 0, 64);
   ArrayCopy(innerInput, dataBytes, 64, 0, WHOLE_ARRAY);
   uchar empty[];
   uchar innerHash[];
   if(!CryptEncode(CRYPT_HASH_SHA256, innerInput, empty, innerHash)) return "";
   uchar outerInput[];
   ArrayResize(outerInput, 64 + ArraySize(innerHash));
   ArrayCopy(outerInput, opad, 0, 0, 64);
   ArrayCopy(outerInput, innerHash, 64, 0, WHOLE_ARRAY);
   uchar outerHash[];
   if(!CryptEncode(CRYPT_HASH_SHA256, outerInput, empty, outerHash)) return "";
   return HexEncode(outerHash);
}

// Persistent nonce, kept in a terminal GlobalVariable so it survives
// EA restarts, re-attaches and terminal restarts. A key rotation bumps
// NonceEpoch (EA input) and the counter restarts from 0 in the new
// epoch. If the counter is ever lost (terminal data folder wiped),
// rotate the bridge key in the Broker tab to start a fresh epoch.
string NonceVarName()  { return "JarvisBridge_Nonce_" + IntegerToString(AccountInfoInteger(ACCOUNT_LOGIN)); }
string EpochVarName()  { return "JarvisBridge_Epoch_" + IntegerToString(AccountInfoInteger(ACCOUNT_LOGIN)); }

long LoadNonce()
{
   int storedEpoch = GlobalVariableCheck(EpochVarName()) ? (int)GlobalVariableGet(EpochVarName()) : -1;
   if(storedEpoch != NonceEpoch)
   {
      GlobalVariableSet(EpochVarName(), NonceEpoch);
      GlobalVariableSet(NonceVarName(), 0);
      return 0;
   }
   if(!GlobalVariableCheck(NonceVarName())) return 0;
   return (long)GlobalVariableGet(NonceVarName());
}

long NextNonce()
{
   long n = LoadNonce() + 1;
   GlobalVariableSet(NonceVarName(), (double)n);
   return n;
}

string NewRequestId()
{
   return IntegerToString(TimeGMT()) + "-" + IntegerToString(GetTickCount()) + "-" + IntegerToString(MathRand());
}

// Build the signed envelope for one request. payloadJson MUST be the
// canonical payload string (sorted keys, CanonNum, no spaces). The
// requestId is returned via requestIdOut for the caller's logging.
string BuildAuthJson(string action, string payloadJson, long nonce, string &requestIdOut)
{
   string deviceId = IntegerToString(AccountInfoInteger(ACCOUNT_LOGIN));
   string requestId = NewRequestId();
   requestIdOut = requestId;
   long issuedAt = (long)TimeGMT() * 1000;
   string payloadHash = Sha256Hex(payloadJson);
   string signing = action + "\n" + requestId + "\n" + deviceId + "\n"
      + IntegerToString(nonce) + "\n" + IntegerToString(NonceEpoch) + "\n"
      + IntegerToString(issuedAt) + "\n" + payloadHash;
   string signature = HmacSha256Hex(BridgeKey, signing);
   return StringFormat("{\"requestId\":\"%s\",\"deviceId\":\"%s\",\"nonce\":%s,\"epoch\":%s,\"issuedAt\":%s,\"signature\":\"%s\"}",
      requestId, deviceId, IntegerToString(nonce), IntegerToString(NonceEpoch), IntegerToString(issuedAt), signature);
}

// The WebRequest allow-list entry: scheme + host (+ port) ONLY, no path.
// MT5 matches the allow-list by origin - adding the full BridgeUrl with
// its /spaces/v2/trading-platform/actions path often fails to match.
string BaseOrigin() {
   int schemeEnd = StringFind(BridgeUrl, \"://\");
   if(schemeEnd < 0) return BridgeUrl;
   int pathStart = StringFind(BridgeUrl, \"/\", schemeEnd + 3);
   if(pathStart < 0) return BridgeUrl;
   return StringSubstr(BridgeUrl, 0, pathStart);
}

string WebHint(int err) {
   if(err == 4014)
      return \"Hint: error 4014 usually means the URL is not allowed - in MT5 open Tools > Options > Expert Advisors, tick 'Allow WebRequest for listed URLs' and add ONLY the base origin '\" + BaseOrigin() + \"' (scheme + host, NO path - do NOT add the full BridgeUrl there; the full URL belongs only in the EA Inputs). Then restart the MT5 terminal or remove and re-attach this EA.\";
   return \"Hint: check Tools > Options > Expert Advisors ('Allow WebRequest' ticked and ONLY the base origin '\" + BaseOrigin() + \"' in the list - no path), that BridgeUrl/BridgeKey in the EA Inputs are filled in, and that this PC is online.\";
}

// HTTP 1001 from WebRequest = MetaTrader could not connect / the request
// timed out. It is NOT an answer from the platform: the request never
// reached it, which is why 0 bytes come back and the response is (null).
string Hint1001() {
   return \"Hint for HTTP 1001 (could not connect / timed out - the request NEVER reached the platform): \"
      + \"1) Allow-list: in MT5 open Tools > Options > Expert Advisors, tick 'Allow WebRequest for listed URLs' and add ONLY the base origin '\" + BaseOrigin() + \"' - scheme + host ONLY, NO path. Do NOT add the full BridgeUrl ending in /spaces/v2/trading-platform/actions there; that full URL belongs ONLY in the EA Inputs. \"
      + \"2) After adding it, restart the MT5 terminal (or remove this EA from the chart and re-attach it) - allow-list changes often do not take effect until then. \"
      + \"3) Check this PC is online and MT5 is a current build (Help > About) - a very old build or no internet makes every WebRequest return 1001. \"
      + \"4) Test WebRequest itself: allow 'https://www.google.com' in the same list and see if a request to a known site works - if that also returns 1001, the problem is this terminal / PC / firewall, not the platform, the Bridge URL or the Bridge Key.\";
}

string DeinitReason(const int r) {
   switch(r) {
      case REASON_PROGRAM:    return \"EA terminated\";
      case REASON_REMOVE:     return \"EA removed from chart\";
      case REASON_RECOMPILE:  return \"EA recompiled\";
      case REASON_CHARTCHANGE: return \"chart symbol/period changed\";
      case REASON_CHARTCLOSE: return \"chart closed\";
      case REASON_PARAMETERS: return \"EA inputs changed\";
      case REASON_ACCOUNT:    return \"account changed\";
      case REASON_TEMPLATE:   return \"chart template changed\";
      case REASON_INITFAILED: return \"OnInit failed\";
      case REASON_CLOSE:      return \"terminal closing\";
   }
   return \"unknown\";
}

// Live status panel drawn at the top-left of the chart (Comment).
// If this panel is not visible, JarvisBridge is not running here.
void UpdateChartStatus(string state, string detail) {
   g_state  = state;
   g_detail = detail;
   string text = \"=== JarvisBridge v1.13 - LIVE STATUS ===\\n\";
   text += \"Status : \" + state + \"\\n\";
   text += \"Detail : \" + detail + \"\\n\";
   text += \"Account: \" + IntegerToString(AccountInfoInteger(ACCOUNT_LOGIN)) + \" @ \" + AccountInfoString(ACCOUNT_SERVER) + \"\\n\";
   text += \"Balance: \" + DoubleToString(AccountInfoDouble(ACCOUNT_BALANCE), 2)
         + \"   Equity: \" + DoubleToString(AccountInfoDouble(ACCOUNT_EQUITY), 2)
         + \"   Positions: \" + IntegerToString(PositionsTotal()) + \"\\n\";
   text += \"BridgeUrl : \" + UrlState() + \"\\n\";
   text += \"Allow-list: \" + BaseOrigin() + \"  <-- ONLY this in Tools > Options (no path)\\n\";
   text += \"BridgeKey : \" + KeyState() + \"\\n\";
   text += \"NonceEpoch: \" + IntegerToString(NonceEpoch) + \"   Next nonce: \" + IntegerToString((int)(LoadNonce() + 1)) + \"\\n\";
   text += \"AllowLiveTrading: \" + (AllowLiveTrading ? \"true\" : \"false\")
         + \"   Sync every: \" + IntegerToString(MathMax(2, SyncSeconds)) + \"s\\n\";
   text += \"Syncs: \" + IntegerToString(g_attempts) + \" attempts, \"
         + IntegerToString(g_ok) + \" OK, \" + IntegerToString(g_failed) + \" failed\\n\";
   text += \"Last sync: \" + g_lastSync
         + \"   Last result: HTTP \" + IntegerToString(g_lastHttp)
         + \" / GetLastError \" + IntegerToString(g_lastErr)
         + \"   Consecutive failures: \" + IntegerToString(g_consecFail) + \"\\n\";
   if(g_lastHttp == 1001)
      text += \"HTTP 1001 = MT5 could not connect / timed out - never reached the platform. See Experts.\\n\";
   text += \"Full log: Toolbox > Experts tab, lines starting [JarvisBridge].\";
   Comment(text);
}

string Post(string body, string tag) {
   char data[]; StringToCharArray(body, data, 0, StringLen(body), CP_UTF8);
   string hdrs = \"Content-Type: application/json\\r\\n\";
   // Retry connect failures (WebRequest -1 and HTTP 1001) up to 3 attempts
   // per call, logging EVERY attempt - a failure is never silent, and the
   // timer keeps calling this every SyncSeconds after that.
   int maxAttempts = 3;
   for(int attempt = 1; attempt <= maxAttempts; attempt++) {
      char result[]; string headers;
      ResetLastError();
      PrintFormat(\"[JarvisBridge] %s: POST %s (%d bytes) - attempt %d of %d\", tag, BridgeUrl, StringLen(body), attempt, maxAttempts);
      int res = WebRequest(\"POST\", BridgeUrl, hdrs, 8000, data, result, headers);
      int err = GetLastError();
      if(res == -1) {
         g_lastErr  = err;
         g_lastHttp = 0;
         PrintFormat(\"[JarvisBridge] %s: WebRequest FAILED - error %d (GetLastError). %s\", tag, err, WebHint(err));
         if(attempt < maxAttempts) {
            PrintFormat(\"[JarvisBridge] %s: retrying - attempt %d of %d in 1 second. The EA keeps retrying and keeps logging; it does not fail silently.\", tag, attempt + 1, maxAttempts);
            Sleep(1000);
            continue;
         }
         PrintFormat(\"[JarvisBridge] %s: still failing after %d attempts. The EA will try again on the next sync in %d seconds and keep logging every attempt.\", tag, maxAttempts, (int)MathMax(2, SyncSeconds));
         return \"\";
      }
      if(res == 1001) {
         // 1001 is NOT a platform answer: MT5 could not connect / timed out,
         // so 0 bytes come back and the response prints as (null). Log the
         // GetLastError code ALONGSIDE the 1001 so the cause is visible.
         g_lastHttp = 1001;
         g_lastErr  = err;
         PrintFormat(\"[JarvisBridge] %s: WebRequest FAILED - HTTP 1001, GetLastError %d, %d bytes back. Response starts: (null) - MetaTrader could not connect / the request timed out; it never reached the platform.\", tag, err, ArraySize(result));
         PrintFormat(\"[JarvisBridge] %s: %s\", tag, Hint1001());
         PrintFormat(\"[JarvisBridge] %s: Allow-list entry (Tools > Options > Expert Advisors) must be ONLY: %s (base origin, no path). The full BridgeUrl stays ONLY in the EA Inputs: %s\", tag, BaseOrigin(), BridgeUrl);
         if(attempt < maxAttempts) {
            PrintFormat(\"[JarvisBridge] %s: retrying - attempt %d of %d in 1 second. The EA keeps retrying and keeps logging; it does not fail silently.\", tag, attempt + 1, maxAttempts);
            Sleep(1000);
            continue;
         }
         PrintFormat(\"[JarvisBridge] %s: still HTTP 1001 after %d attempts. The EA will try again on the next sync in %d seconds and keep logging every attempt - fix the base-origin allow-list above, then restart MT5 / re-attach the EA.\", tag, maxAttempts, (int)MathMax(2, SyncSeconds));
         return \"\";
      }
      g_lastHttp = res;
      g_lastErr  = err;
      string resp = CharArrayToString(result, 0, ArraySize(result), CP_UTF8);
      string snippet = resp;
      if(ArraySize(result) == 0 || StringLen(snippet) == 0) snippet = \"(empty - 0 bytes)\";
      else {
         StringReplace(snippet, \"\\r\", \" \");
         StringReplace(snippet, \"\\n\", \" \");
         if(StringLen(snippet) > 180) snippet = StringSubstr(snippet, 0, 180) + \"...\";
      }
      PrintFormat(\"[JarvisBridge] %s: WebRequest answered - HTTP %d, GetLastError %d, %d bytes back. Response starts: %s\", tag, res, err, ArraySize(result), snippet);
      return resp;
   }
   return \"\";
}

void SyncAccount() {
   g_attempts++;
   if(BridgeUrl == \"\" || BridgeKey == \"\") {
      g_failed++;
      g_lastSync = TimeToString(TimeLocal(), TIME_DATE|TIME_SECONDS);
      PrintFormat(\"[JarvisBridge] Sync #%d SKIPPED - cannot send: BridgeUrl is %s, BridgeKey is %s. Right-click the chart > Expert Advisors > Properties > Inputs, and paste BOTH values from the Broker tab.\", g_attempts, BridgeUrl == \"\" ? \"EMPTY\" : \"SET\", BridgeKey == \"\" ? \"EMPTY\" : \"SET\");
      UpdateChartStatus(\"NOT CONFIGURED - INPUTS MISSING\", \"Paste BridgeUrl and BridgeKey into the EA inputs (see Experts)\");
      return;
   }
   PrintFormat(\"[JarvisBridge] Sync #%d: sending account - login %I64d @ %s, balance %.2f, equity %.2f, positions %d\",
      g_attempts, AccountInfoInteger(ACCOUNT_LOGIN), AccountInfoString(ACCOUNT_SERVER),
      AccountInfoDouble(ACCOUNT_BALANCE), AccountInfoDouble(ACCOUNT_EQUITY), PositionsTotal());
   UpdateChartStatus(\"SYNCING\", \"Sending the account read to the platform...\");
   string pos = \"\";
   bool firstPos = true;
   for(int i = 0; i < PositionsTotal(); i++) {
      ulong ticket = PositionGetTicket(i);
      if(ticket == 0) continue;
      string sym = PositionGetString(POSITION_SYMBOL);
      string pair = sym;
      if(StringLen(sym) == 6) pair = StringSubstr(sym, 0, 3) + \"/\" + StringSubstr(sym, 3, 3);
      if(!firstPos) pos += \",\";
      firstPos = false;
      // Canonical position object: keys sorted, numbers via CanonNum,
      // SL/TP null when unset (0) — must match the server's
      // canonicalJson exactly, or the signature fails.
      double sl = PositionGetDouble(POSITION_SL);
      double tp = PositionGetDouble(POSITION_TP);
      string slJson = (sl == 0) ? \"null\" : CanonNum(sl);
      string tpJson = (tp == 0) ? \"null\" : CanonNum(tp);
      pos += StringFormat(\"{\\\"currentPrice\\\":%s,\\\"direction\\\":\\\"%s\\\",\\\"entryPrice\\\":%s,\\\"lotSize\\\":%s,\\\"openedAt\\\":\\\"%s\\\",\\\"pair\\\":\\\"%s\\\",\\\"pnl\\\":%s,\\\"stopLoss\\\":%s,\\\"takeProfit\\\":%s,\\\"ticket\\\":\\\"%s\\\"}\",
         CanonNum(PositionGetDouble(POSITION_PRICE_CURRENT)),
         PositionGetInteger(POSITION_TYPE) == POSITION_TYPE_BUY ? \"buy\" : \"sell\",
         CanonNum(PositionGetDouble(POSITION_PRICE_OPEN)),
         CanonNum(PositionGetDouble(POSITION_VOLUME)),
         TimeToString((datetime)PositionGetInteger(POSITION_TIME), TIME_DATE|TIME_SECONDS),
         pair, CanonNum(PositionGetDouble(POSITION_PROFIT)), slJson, tpJson,
         IntegerToString(ticket));
   }
   // Canonical sync payload: keys sorted (balance, equity, freeMargin,
   // leverage, login, margin, positions, server), login as a STRING
   // (v1.11 sent it as a bare number, which the server's shape would
   // have rejected). The bridge key is NEVER in the payload — it only
   // signs it (see BuildAuthJson).
   string payloadInner = StringFormat(\"\\\"balance\\\":%s,\\\"equity\\\":%s,\\\"freeMargin\\\":%s,\\\"leverage\\\":%s,\\\"login\\\":\\\"%s\\\",\\\"margin\\\":%s,\\\"positions\\\":[%s],\\\"server\\\":\\\"%s\\\"\",
      CanonNum(AccountInfoDouble(ACCOUNT_BALANCE)), CanonNum(AccountInfoDouble(ACCOUNT_EQUITY)),
      CanonNum(AccountInfoDouble(ACCOUNT_MARGIN_FREE)), IntegerToString(AccountInfoInteger(ACCOUNT_LEVERAGE)),
      IntegerToString(AccountInfoInteger(ACCOUNT_LOGIN)),
      CanonNum(AccountInfoDouble(ACCOUNT_MARGIN)), pos, JsonEsc(AccountInfoString(ACCOUNT_SERVER)));
   string payloadJson = \"{\" + payloadInner + \"}\";
   string requestId = \"\";
   long nonce = NextNonce();
   string authJson = BuildAuthJson(\"bridgeSync\", payloadJson, nonce, requestId);
   string body = \"{\\\"action\\\":\\\"bridgeSync\\\",\\\"args\\\":{\\\"auth\\\":\" + authJson + \",\" + payloadInner + \"}}\";
   string resp = Post(body, \"sync\");
   g_lastSync = TimeToString(TimeLocal(), TIME_DATE|TIME_SECONDS);
   if(resp == \"\") {
      g_failed++;
      g_consecFail++;
      if(g_lastHttp == 1001) {
         PrintFormat(\"[JarvisBridge] Sync #%d FAILED - HTTP 1001, GetLastError %d (consecutive failed syncs: %d). Not giving up: the EA will retry on the next sync in %d seconds and keep logging. Fix the base-origin allow-list (hint above), then restart MT5 / re-attach the EA.\", g_attempts, g_lastErr, g_consecFail, (int)MathMax(2, SyncSeconds));
         UpdateChartStatus(\"CONNECTION FAILED - HTTP 1001\", \"MT5 could not connect / timed out - add ONLY the base origin to the WebRequest allow-list (see Experts)\");
      } else {
         PrintFormat(\"[JarvisBridge] Sync #%d FAILED (consecutive failed syncs: %d). Not giving up: the EA will retry on the next sync in %d seconds and keep logging.\", g_attempts, g_consecFail, (int)MathMax(2, SyncSeconds));
         UpdateChartStatus(\"SYNC FAILED - SEE EXPERTS TAB\", \"WebRequest did not reach the platform (error above)\");
      }
   } else if(g_lastHttp >= 200 && g_lastHttp < 300 && !VerifySignedResponse(resp, \"bridgeSync\", requestId, nonce)) {
      g_failed++;
      g_consecFail++;
      PrintFormat(\"[JarvisBridge] Sync #%d REJECTED - signed response verification failed (see above). The sync is not counted as OK.\", g_attempts);
      UpdateChartStatus(\"SYNC FAILED - RESPONSE REJECTED\", \"The platform answered but its response signature did not verify (see Experts)\");
   } else if(g_lastHttp >= 200 && g_lastHttp < 300) {
      g_ok++;
      g_consecFail = 0;
      UpdateChartStatus(\"RUNNING - SYNCED\", \"The platform received the account read\");
   } else {
      g_failed++;
      g_consecFail = 0;
      PrintFormat(\"[JarvisBridge] Sync #%d: the platform answered HTTP %d - not a success. If it stays like this, the BridgeKey may not match the one in the Broker tab.\", g_attempts, g_lastHttp);
      UpdateChartStatus(\"PLATFORM ERROR - HTTP \" + IntegerToString(g_lastHttp), \"The platform answered but rejected the sync (see Experts)\");
   }
}

//+------------------------------------------------------------------+
//| v1.13 HELPERS (Section 20 Task I)                                  |
//| S-1/S-5: quote-delimited field extraction + strict direction       |
//| validation. S-2: protocol v2.1 signed-response verification.       |
//+------------------------------------------------------------------+

string g_lastVerifiedResponseId = \"\"; // requestId of the last response whose signature verified (replay guard)

// Extract the string value of \"key\":\"...\" starting the search at
// fromPos. The scan skips \\-escaped characters, so a \\\" inside the
// value does not end it early. Returns \"\" when the key or its closing
// quote is not found; endPosOut receives the index just past the
// closing quote (or -1).
string ExtractStringField(string s, string key, int fromPos, int &endPosOut)
{
   endPosOut = -1;
   string pat = \"\\\"\" + key + \"\\\":\\\"\";
   int p = StringFind(s, pat, fromPos);
   if(p < 0) return \"\";
   int vStart = p + StringLen(pat);
   int i = vStart;
   while(i < StringLen(s))
   {
      ushort ch = StringGetCharacter(s, i);
      if(ch == '\\\\') { i += 2; continue; }
      if(ch == '\"') { endPosOut = i + 1; return StringSubstr(s, vStart, i - vStart); }
      i++;
   }
   return \"\";
}

// Extract the integer value of \"key\":123 starting at fromPos.
// Returns -1 when the key is absent or has no integer value.
long ExtractLongField(string s, string key, int fromPos)
{
   string pat = \"\\\"\" + key + \"\\\":\";
   int p = StringFind(s, pat, fromPos);
   if(p < 0) return -1;
   int vStart = p + StringLen(pat);
   int vEnd = vStart;
   while(vEnd < StringLen(s))
   {
      ushort ch = StringGetCharacter(s, vEnd);
      if((ch >= '0' && ch <= '9') || ch == '-') vEnd++;
      else break;
   }
   if(vEnd == vStart) return -1;
   return StringToInteger(StringSubstr(s, vStart, vEnd - vStart));
}

// Single-pass JSON string unescape of a \"...\" value's contents (no
// surrounding quotes): \\\" \\\\ \\/ \\n \\r \\t and \\uXXXX. A wrong unescape
// can only make verification fail (the hash is computed over the
// unescaped result), never falsely accept.
string JsonUnescape(string s)
{
   string out = \"\";
   int n = StringLen(s);
   for(int i = 0; i < n; i++)
   {
      ushort ch = StringGetCharacter(s, i);
      if(ch != '\\\\' || i + 1 >= n) { out += StringSubstr(s, i, 1); continue; }
      ushort nx = StringGetCharacter(s, i + 1);
      if(nx == '\"') { out += \"\\\"\"; i++; continue; }
      if(nx == '\\\\') { out += \"\\\\\"; i++; continue; }
      if(nx == '/') { out += \"/\"; i++; continue; }
      if(nx == 'n') { out += \"\\n\"; i++; continue; }
      if(nx == 'r') { out += \"\\r\"; i++; continue; }
      if(nx == 't') { out += \"\\t\"; i++; continue; }
      if(nx == 'b') { out += ShortToString((ushort)8); i++; continue; }
      if(nx == 'f') { out += ShortToString((ushort)12); i++; continue; }
      if(nx == 'u' && i + 5 < n)
      {
         int code = 0; bool ok = true;
         for(int k = 0; k < 4; k++)
         {
            ushort h = StringGetCharacter(s, i + 2 + k);
            code *= 16;
            if(h >= '0' && h <= '9') code += h - '0';
            else if(h >= 'a' && h <= 'f') code += h - 'a' + 10;
            else if(h >= 'A' && h <= 'F') code += h - 'A' + 10;
            else { ok = false; break; }
         }
         if(ok) { out += ShortToString((ushort)code); i += 5; continue; }
      }
      out += StringSubstr(s, i, 1);
   }
   return out;
}

// S-1 fix: normalise a polled direction and accept ONLY buy/sell.
// Returns \"buy\", \"sell\", or \"\" (reject). Never defaults to sell.
string ParseDirection(string raw)
{
   string d = raw;
   StringToLower(d);
   StringTrimLeft(d);
   StringTrimRight(d);
   if(d == \"buy\") return \"buy\";
   if(d == \"sell\") return \"sell\";
   return \"\";
}

// Verify a protocol v2.1 signed response envelope against the request
// that produced it. Returns true only when ALL of these hold:
//  (a) signature present, 64 lowercase hex chars;
//  (b) response requestId == the requestId just sent, and response
//      nonce == the nonce just sent (request binding);
//  (c) this response requestId was not already verified (replay);
//  (d) |TimeGMT*1000 - issuedAt| <= 300000 (5 minutes, freshness);
//  (e) HMAC-SHA256(BridgeKey, \"response\\n\"+action+\"\\n\"+requestId+
//      \"\\n\"+deviceId+\"\\n\"+nonce+\"\\n\"+issuedAt+\"\\n\"+SHA256(payload))
//      equals the presented signature, where payload is the exact
//      \"payload\" string value of the envelope, JSON-unescaped to the
//      canonical JSON the server signed.
// On success the response requestId is recorded (replay guard). On ANY
// failure the reason is logged and false is returned; the caller must
// not parse or execute anything from the response.
bool VerifySignedResponse(string resp, string action, string requestId, long nonce)
{
   string deviceId = IntegerToString(AccountInfoInteger(ACCOUNT_LOGIN));
   int endPos = -1;
   string signature = ExtractStringField(resp, \"signature\", 0, endPos);
   if(StringLen(signature) != 64)
   {
      PrintFormat(\"[JarvisBridge] RESPONSE REJECTED (%s): missing or malformed signature (no signed envelope - the server must run protocol v2.1). Nothing was executed.\", action);
      return false;
   }
   for(int i = 0; i < 64; i++)
   {
      ushort ch = StringGetCharacter(signature, i);
      bool hex = (ch >= '0' && ch <= '9') || (ch >= 'a' && ch <= 'f');
      if(!hex)
      {
         PrintFormat(\"[JarvisBridge] RESPONSE REJECTED (%s): signature is not 64 lowercase hex chars. Nothing was executed.\", action);
         return false;
      }
   }
   string respRequestId = ExtractStringField(resp, \"requestId\", 0, endPos);
   long respNonce = ExtractLongField(resp, \"nonce\", 0);
   long respIssuedAt = ExtractLongField(resp, \"issuedAt\", 0);
   if(respRequestId == \"\" || respNonce < 0 || respIssuedAt < 0)
   {
      PrintFormat(\"[JarvisBridge] RESPONSE REJECTED (%s): envelope is missing requestId/nonce/issuedAt. Nothing was executed.\", action);
      return false;
   }
   if(respRequestId != requestId)
   {
      PrintFormat(\"[JarvisBridge] RESPONSE REJECTED (%s): response requestId does not match the request just sent (binding failure). Nothing was executed.\", action);
      return false;
   }
   if(respNonce != nonce)
   {
      PrintFormat(\"[JarvisBridge] RESPONSE REJECTED (%s): response nonce does not match the request just sent (binding failure). Nothing was executed.\", action);
      return false;
   }
   if(respRequestId == g_lastVerifiedResponseId)
   {
      PrintFormat(\"[JarvisBridge] RESPONSE REJECTED (%s): this response was already verified once (replay). Nothing was executed.\", action);
      return false;
   }
   long nowMs = (long)TimeGMT() * 1000;
   long skew = nowMs - respIssuedAt; if(skew < 0) skew = -skew;
   if(skew > 300000)
   {
      PrintFormat(\"[JarvisBridge] RESPONSE REJECTED (%s): response issuedAt is more than 5 minutes from the terminal clock (skew %d ms). Check the PC clock. Nothing was executed.\", action, (int)skew);
      return false;
   }
   string payloadEscaped = ExtractStringField(resp, \"payload\", 0, endPos);
   if(payloadEscaped == \"\")
   {
      PrintFormat(\"[JarvisBridge] RESPONSE REJECTED (%s): envelope has no payload. Nothing was executed.\", action);
      return false;
   }
   string payloadJson = JsonUnescape(payloadEscaped);
   string payloadHash = Sha256Hex(payloadJson);
   string signing = \"response\\n\" + action + \"\\n\" + requestId + \"\\n\" + deviceId + \"\\n\"
      + IntegerToString(nonce) + \"\\n\" + IntegerToString(respIssuedAt) + \"\\n\" + payloadHash;
   string expected = HmacSha256Hex(BridgeKey, signing);
   if(expected != signature)
   {
      PrintFormat(\"[JarvisBridge] RESPONSE REJECTED (%s): signature verification failed (expected HMAC does not match). Nothing was executed.\", action);
      return false;
   }
   g_lastVerifiedResponseId = requestId;
   return true;
}

void PollOrders() {
   if(!AllowLiveTrading) return; // read-only phase: init already logged that polling is off; do not spam every tick
   if(BridgeUrl == \"\" || BridgeKey == \"\") {
      Print(\"[JarvisBridge] Poll skipped - BridgeUrl/BridgeKey missing (see the sync lines above).\");
      return;
   }
   // v1.13: signed poll. The payload is just the login (as a string);
   // the bridge key never leaves the terminal — it only signs.
   string pollInner = StringFormat(\"\\\"login\\\":\\\"%s\\\"\", IntegerToString(AccountInfoInteger(ACCOUNT_LOGIN)));
   string pollJson = \"{\" + pollInner + \"}\";
   string pollRequestId = \"\";
   long pollNonce = NextNonce();
   string pollAuth = BuildAuthJson(\"bridgePollOrders\", pollJson, pollNonce, pollRequestId);
   string body = \"{\\\"action\\\":\\\"bridgePollOrders\\\",\\\"args\\\":{\\\"auth\\\":\" + pollAuth + \",\" + pollInner + \"}}\";
   string resp = Post(body, \"poll\");
   if(resp == \"\") return;
   if(g_lastHttp < 200 || g_lastHttp >= 300)
   {
      PrintFormat(\"[JarvisBridge] Poll: the platform answered HTTP %d - not a success. No orders were parsed or executed.\", g_lastHttp);
      return;
   }
   // v2.1: verify the signed response BEFORE parsing or executing
   // anything. An unsigned, tampered, replayed or mis-bound response
   // executes NOTHING (fail-closed).
   if(!VerifySignedResponse(resp, \"bridgePollOrders\", pollRequestId, pollNonce)) return;
   int payloadEnd = -1;
   string payloadJson = JsonUnescape(ExtractStringField(resp, \"payload\", 0, payloadEnd));
   // v1.13 (S-5): honour the server's blocked flag - a blocked pickup
   // must never execute, even if orders are present in the payload.
   if(StringFind(payloadJson, \"\\\"blocked\\\":true\") >= 0)
   {
      Print(\"[JarvisBridge] Poll: server reports pickup BLOCKED - no orders will execute.\");
      return;
   }
   // Field extraction from the VERIFIED payload (never from the raw
   // response): id, pair, direction, lotSize, stopLossPrice,
   // takeProfitPrice. Direction and pair are extracted up to their
   // closing quote and validated (S-1/S-5) - an invalid value rejects
   // that order, it is never executed.
   int cursor = 0;
   bool found = false;
   while(true) {
      int idPos = StringFind(payloadJson, \"\\\"id\\\":\", cursor); if(idPos < 0) break;
      int id = (int)StringToInteger(StringSubstr(payloadJson, idPos + 5, 12));
      int pairEnd = -1;
      string pair = ExtractStringField(payloadJson, \"pair\", cursor, pairEnd); if(pairEnd < 0) break;
      int dirEnd = -1;
      string dirRaw = ExtractStringField(payloadJson, \"direction\", cursor, dirEnd); if(dirEnd < 0) break;
      string dir = ParseDirection(dirRaw);
      int lotPos = StringFind(payloadJson, \"\\\"lotSize\\\":\", cursor); if(lotPos < 0) break;
      double lot = StringToDouble(StringSubstr(payloadJson, lotPos + 10, 8));
      int slPos = StringFind(payloadJson, \"\\\"stopLossPrice\\\":\", cursor);
      double sl = slPos >= 0 ? StringToDouble(StringSubstr(payloadJson, slPos + 16, 12)) : 0;
      int tpPos = StringFind(payloadJson, \"\\\"takeProfitPrice\\\":\", cursor);
      double tp = tpPos >= 0 ? StringToDouble(StringSubstr(payloadJson, tpPos + 18, 12)) : 0;
      cursor = tpPos >= 0 ? tpPos + 18 : dirEnd;
      if(id <= 0 || lot <= 0) continue;
      if(dir == \"\")
      {
         PrintFormat(\"[JarvisBridge] Poll: order #%d REJECTED - direction '%s' is not buy/sell. Skipped, never executed.\", id, dirRaw);
         continue;
      }
      if(StringLen(pair) != 7 || StringFind(pair, \"/\") != 3)
      {
         PrintFormat(\"[JarvisBridge] Poll: order #%d REJECTED - pair '%s' is not a 7-char 'AAA/BBB' pair. Skipped, never executed.\", id, pair);
         continue;
      }
      found = true;
      string sym = Sym(pair);
      PrintFormat(\"[JarvisBridge] Executing polled order #%d: %s %s %.2f lots (SL %.5f, TP %.5f)\", id, dir, pair, lot, sl, tp);
      bool ok = dir == \"buy\" ? trade.Buy(lot, sym, 0, sl, tp, \"Jarvis council\")
                             : trade.Sell(lot, sym, 0, sl, tp, \"Jarvis council\");
      PrintFormat(\"[JarvisBridge] Order #%d result: %s - %s\", id, ok ? \"filled\" : \"failed\", trade.ResultRetcodeDescription());
      // v1.13: signed report. Payload keys sorted (message, orderId,
      // price, status, ticket); the bridge key only signs, never sent.
      string reportInner = StringFormat(\"\\\"message\\\":\\\"%s\\\",\\\"orderId\\\":%s,\\\"price\\\":%s,\\\"status\\\":\\\"%s\\\",\\\"ticket\\\":\\\"%s\\\"\",
         JsonEsc(trade.ResultRetcodeDescription()), IntegerToString(id), CanonNum(trade.ResultPrice()),
         ok ? \"filled\" : \"failed\", IntegerToString(trade.ResultOrder()));
      string reportJson = \"{\" + reportInner + \"}\";
      string reportRequestId = \"\";
      long reportNonce = NextNonce();
      string reportAuth = BuildAuthJson(\"bridgeReportExecution\", reportJson, reportNonce, reportRequestId);
      string report = \"{\\\"action\\\":\\\"bridgeReportExecution\\\",\\\"args\\\":{\\\"auth\\\":\" + reportAuth + \",\" + reportInner + \"}}\";
      Post(report, \"report\");
   }
   if(!found) Print(\"[JarvisBridge] Poll: no pending live orders.\");
}


int OnInit() {
   MathSrand((uint)TimeGMT()); // S-4: seed MathRand so requestIds do not repeat a fixed sequence on each start.
   Print(\"======================================================================\");
   Print(\"[JarvisBridge] EA LOADED - JarvisBridge v1.13 is starting. If you can read this line, the EA IS running.\");
   PrintFormat(\"[JarvisBridge] Chart           : %s, %s\", Symbol(), EnumToString(Period()));
   PrintFormat(\"[JarvisBridge] Data folder     : %s\", TerminalInfoString(TERMINAL_DATA_PATH));
   PrintFormat(\"[JarvisBridge] BridgeUrl       : %s\", UrlState());
   PrintFormat(\"[JarvisBridge] Allow-list entry: %s  <-- add ONLY this (base origin, NO path) in Tools > Options > Expert Advisors; the full BridgeUrl above belongs ONLY in the EA Inputs\", BaseOrigin());
   PrintFormat(\"[JarvisBridge] BridgeKey       : %s\", KeyState());
   PrintFormat(\"[JarvisBridge] NonceEpoch      : %d (bump ONLY when the bridge key is rotated; next nonce %d)\", NonceEpoch, (int)(LoadNonce() + 1));
   PrintFormat(\"[JarvisBridge] AllowLiveTrading: %s\", AllowLiveTrading ? \"true\" : \"false\");
   PrintFormat(\"[JarvisBridge] SyncSeconds     : %d\", SyncSeconds);
   PrintFormat(\"[JarvisBridge] Account login   : %I64d\", AccountInfoInteger(ACCOUNT_LOGIN));
   PrintFormat(\"[JarvisBridge] Account server  : %s\", AccountInfoString(ACCOUNT_SERVER));
   PrintFormat(\"[JarvisBridge] Account name    : %s\", AccountInfoString(ACCOUNT_NAME));
   PrintFormat(\"[JarvisBridge] Balance %.2f - Equity %.2f - Leverage 1:%d - Open positions %d\",
      AccountInfoDouble(ACCOUNT_BALANCE), AccountInfoDouble(ACCOUNT_EQUITY),
      (int)AccountInfoInteger(ACCOUNT_LEVERAGE), PositionsTotal());
   PrintFormat(\"[JarvisBridge] Terminal connected: %s - Algo Trading allowed: %s - EA trading allowed: %s\",
      YesNo(TerminalInfoInteger(TERMINAL_CONNECTED) != 0),
      YesNo(TerminalInfoInteger(TERMINAL_TRADE_ALLOWED) != 0),
      YesNo(MQLInfoInteger(MQL_TRADE_ALLOWED) != 0));
   if(BridgeUrl == \"\")
      Print(\"[JarvisBridge] WARNING: BridgeUrl is EMPTY - nothing can sync. Paste the FULL Bridge URL from the Broker tab into the EA Inputs (right-click chart > Expert Advisors > Properties > Inputs), and add ONLY its base origin (scheme + host, no path) under Tools > Options > Expert Advisors.\");
   if(BridgeKey == \"\")
      Print(\"[JarvisBridge] WARNING: BridgeKey is EMPTY - nothing can sync. Paste the Bridge Key from the Broker tab into the EA Inputs.\");
   if(AccountInfoInteger(ACCOUNT_LOGIN) == 0)
      Print(\"[JarvisBridge] WARNING: MT5 is not logged in to any account (login 0) - log in to your FundedNext account first.\");
   if(TerminalInfoInteger(TERMINAL_TRADE_ALLOWED) == 0)
      Print(\"[JarvisBridge] WARNING: Algo Trading appears OFF - click the 'Algo Trading' button on the MT5 toolbar so it is ON/green, or this EA cannot run.\");
   if(!AllowLiveTrading)
      Print(\"[JarvisBridge] Read-only mode: order polling is DISABLED (AllowLiveTrading=false). The EA will only sync the account - that is expected for the test phase.\");
   int secs = (int)MathMax(2, SyncSeconds);
   bool timerOk = EventSetTimer(secs);
   PrintFormat(\"[JarvisBridge] Timer: %s (sync every %d seconds)\", timerOk ? \"started\" : \"FAILED to start\", secs);
   UpdateChartStatus(\"LOADED\", \"First sync running now - watch the Experts tab\");
   Print(\"[JarvisBridge] Running the first sync now...\");
   SyncAccount();
   Print(\"[JarvisBridge] Init done. Live status is shown at the top-left of this chart; the full log is here in Experts.\");
   Print(\"======================================================================\");
   return(INIT_SUCCEEDED);
}

void OnDeinit(const int reason) {
   PrintFormat(\"[JarvisBridge] EA STOPPED - reason %d (%s). Syncs this run: %d attempts, %d OK, %d failed.\", reason, DeinitReason(reason), g_attempts, g_ok, g_failed);
   EventKillTimer();
   Comment(\"\");
}

void OnTimer() { SyncAccount(); PollOrders(); }

void OnTick() {
   if(g_firstTick) return;
   g_firstTick = true;
   PrintFormat(\"[JarvisBridge] First tick received on %s - the EA is live on this chart.\", Symbol());
   UpdateChartStatus(g_state, g_detail);
}
//+------------------------------------------------------------------+
`;

const brokerShape = z.object({
  configured: z.boolean(),
  status: z.enum(["not_configured", "saved", "waiting_for_ea", "verified_readonly", "live"]),
  broker: z.string(), platform: z.string(),
  plan: z.string(), planLabel: z.string(),
  planDailyLossPct: z.number(), planMaxDrawdownPct: z.number(),
  accountSize: z.number(),
  server: z.string(), login: z.string(),
  hasPassword: z.boolean(), passwordMasked: z.string(),
  eaAddonConfirmed: z.boolean(),
  mode: z.string(), executionEnabled: z.boolean(),
  // §17 Task A (F-16F-04): the full bridge key is NEVER returned by a
  // polling endpoint. getBroker carries only whether a key is set and
  // a masked hint; the full key is disclosed exactly once per explicit
  // owner reveal (revealBridgeKey / rotateBridgeKey).
  bridgeKeySet: z.boolean(),
  bridgeKeyHint: z.string(),
  bridgeFresh: z.boolean(),
  lastHeartbeatAt: z.string().nullable(),
  verifiedAt: z.string().nullable(),
  safe: z.object({
    riskPct: z.number(), dailyGuardPct: z.number(), maxDrawdownGuardPct: z.number(), maxLotPerTrade: z.number(),
    exampleLot: z.number(), exampleRiskUsd: z.number(),
  }),
  live: z.object({
    balance: z.number().nullable(), equity: z.number().nullable(), margin: z.number().nullable(),
    freeMargin: z.number().nullable(), leverage: z.number().nullable(),
    floatingPnl: z.number().nullable(),
    dailyLossPct: z.number(), drawdownPct: z.number(), dailyLossUsd: z.number(), drawdownUsd: z.number(),
    guardBlocked: z.boolean(), guardReason: z.string(),
    positions: z.array(z.object({
      ticket: z.string(), pair: z.string(), direction: z.string(), lotSize: z.number(),
      entryPrice: z.number(), currentPrice: z.number(), stopLoss: z.number().nullable(),
      takeProfit: z.number().nullable(), pnl: z.number(), openedAt: z.string(),
    })),
  }),
  orders: z.array(z.object({
    id: z.number(), agentName: z.string(), pair: z.string(), direction: z.string(),
    lotSize: z.number(), paperLotSize: z.number(), status: z.string(), note: z.string(),
    mt5Ticket: z.string(), fillPrice: z.number().nullable(), createdAt: z.string(),
  })),
  eaCode: z.string(),
});

function toBrokerView(b: BrokerRow | null): z.infer<typeof brokerShape> {
  const emptyLive = {
    balance: null, equity: null, margin: null, freeMargin: null, leverage: null, floatingPnl: null,
    dailyLossPct: 0, drawdownPct: 0, dailyLossUsd: 0, drawdownUsd: 0, guardBlocked: false, guardReason: "",
    positions: [] as BrokerLivePosition[],
  };
  if (!b) {
    return {
      configured: false, status: "not_configured", broker: "FundedNext", platform: "MT5",
      plan: "stellar_2step", planLabel: FN_PLAN_LIMITS["stellar_2step"]!.label, planDailyLossPct: 5, planMaxDrawdownPct: 10,
      accountSize: 15000, server: "", login: "", hasPassword: false, passwordMasked: "",
      eaAddonConfirmed: false, mode: "read_only", executionEnabled: false, bridgeKeySet: false,
      bridgeKeyHint: "",
      bridgeFresh: false, lastHeartbeatAt: null, verifiedAt: null,
      safe: { riskPct: 1, dailyGuardPct: 4, maxDrawdownGuardPct: 8, maxLotPerTrade: 0.5, exampleLot: 0.5, exampleRiskUsd: 150 },
      live: emptyLive, orders: [], eaCode: MT5_EA_CODE,
    };
  }
  const limits = FN_PLAN_LIMITS[b.plan] ?? FN_PLAN_LIMITS["other"]!;
  const guard = brokerGuardStatus(b);
  let positions: BrokerLivePosition[] = [];
  try { positions = JSON.parse(b.livePositionsJson) as BrokerLivePosition[]; } catch { positions = []; }
  const exampleLot = brokerSafeLot(b, 30);
  return {
    configured: !!(b.server && b.login),
    status: brokerStatusOf(b),
    broker: b.broker, platform: b.platform,
    plan: b.plan, planLabel: limits.label, planDailyLossPct: limits.dailyLossPct, planMaxDrawdownPct: limits.maxDrawdownPct,
    accountSize: b.accountSize, server: b.server, login: b.login,
    hasPassword: b.password.length > 0, passwordMasked: b.password ? "••••••••" : "",
    eaAddonConfirmed: b.eaAddonConfirmed === 1,
    mode: b.mode, executionEnabled: b.executionEnabled === 1,
    bridgeKeySet: b.bridgeKey.length > 0,
    bridgeKeyHint: maskBridgeKey(b.bridgeKey),
    bridgeFresh: b.lastHeartbeatAt != null && Date.now() - b.lastHeartbeatAt.getTime() < BRIDGE_FRESH_MS,
    lastHeartbeatAt: b.lastHeartbeatAt ? b.lastHeartbeatAt.toISOString() : null,
    verifiedAt: b.verifiedAt ? b.verifiedAt.toISOString() : null,
    safe: {
      riskPct: b.safeRiskPct, dailyGuardPct: b.dailyGuardPct, maxDrawdownGuardPct: b.maxDrawdownGuardPct, maxLotPerTrade: b.maxLotPerTrade,
      exampleLot, exampleRiskUsd: round2(exampleLot * 30 * 10),
    },
    live: {
      balance: b.liveBalance, equity: b.liveEquity, margin: b.liveMargin, freeMargin: b.liveFreeMargin, leverage: b.liveLeverage,
      floatingPnl: b.liveBalance != null && b.liveEquity != null ? round2(b.liveEquity - b.liveBalance) : null,
      dailyLossPct: guard.dailyLossPct, drawdownPct: guard.drawdownPct, dailyLossUsd: guard.dailyLossUsd, drawdownUsd: guard.drawdownUsd,
      guardBlocked: guard.blocked, guardReason: guard.blockReason,
      positions,
    },
    orders: [], eaCode: MT5_EA_CODE,
  };
}

/* Bridge authentication is protocol v2 now (server/src/bridgeAuth.ts):
   a signed, single-use, expiring envelope verified by
   authenticateBridgeRequest. The v1 key-only check is deleted, not
   kept as a fallback: a bare bridge key authenticates nothing. */

/* §17 Task A — bridge protocol v2 envelope (see bridgeAuth.ts). Every
   bridge action carries `auth` (requestId, deviceId, nonce, epoch,
   issuedAt, HMAC signature) and NEVER carries the bridge key: the key
   is the HMAC signing key only and is never transmitted again after
   provisioning. The v1.11 EA's bare-key requests are rejected. */
const bridgeAuthShape = z.object({
  requestId: z.string().min(8).max(128).regex(/^[A-Za-z0-9-]+$/),
  deviceId: z.string().min(1).max(64),
  nonce: z.number().int().min(1),
  epoch: z.number().int().min(1).default(1),
  issuedAt: z.number().int().min(0),
  signature: z.string().regex(/^[0-9a-f]{64}$/),
});

/* §20 Task I — protocol v2.1 signed responses (see bridgeAuth.ts).
   Every bridge handler returns its business result PLUS the v2.1
   envelope fields (payload/requestId/nonce/issuedAt/signature), so a
   v1.13 EA can verify the answer before parsing or executing anything
   and existing consumers/tests that read result.orders /
   result.receivedAt / result.ok keep working. The signed payload is
   canonicalJson(result); the stored claim outcome is the signed
   (flat-merged) result, so an idempotent replay re-serves a signed
   envelope. */
const bridgeResponseShape = {
  payload: z.string(),
  requestId: z.string(),
  nonce: z.number(),
  issuedAt: z.number(),
  signature: z.string().regex(/^[0-9a-f]{64}$/),
};
function signBridgeResult<T extends object>(
  key: string,
  action: "bridgeSync" | "bridgePollOrders" | "bridgeReportExecution",
  envelope: { requestId: string; deviceId: string; nonce: number },
  result: T,
): T & BridgeResponseEnvelope {
  return { ...result, ...signBridgeResponse(key, action, envelope, result) };
}

/* §17 Task A — sync chain-event policy. Every sync gets a durable
   claim row (intent + outcome, in bridge_requests); the hash-chained
   audit log records a sync only when it is MATERIAL — first sync,
   recovery from a stale heartbeat, a change in the open-position ticket
   set, or a liveness receipt at most once an hour. Balance/equity drift
   alone is not material (it is in the claim row and the live snapshot).
   A chain event per 5-second sync would grow the chain ~17k rows/day
   and make every assertAuditWritable verification O(chain). The
   receipt throttle is in-process state (a restart resets it, so the
   first post-restart sync writes a receipt — itself a material
   transition worth recording); losing a receipt loses nothing, the
   claim rows remain the authoritative per-request record. */
let lastBridgeSyncReceiptMs = 0;
const BRIDGE_SYNC_RECEIPT_MS = 60 * 60_000;
function bridgeSyncIsMaterial(b: BrokerRow, nextPositions: BrokerLivePosition[]): boolean {
  if (b.lastHeartbeatAt == null) return true; // first sync
  if (Date.now() - b.lastHeartbeatAt.getTime() >= BRIDGE_FRESH_MS) return true; // recovery from stale
  let prevPositions: BrokerLivePosition[] = [];
  try { prevPositions = JSON.parse(b.livePositionsJson) as BrokerLivePosition[]; } catch { prevPositions = []; }
  const prevTickets = prevPositions.map((p) => p.ticket).sort().join(",");
  const nextTickets = nextPositions.map((p) => p.ticket).sort().join(",");
  if (prevTickets !== nextTickets) return true; // position set changed
  if (Date.now() - lastBridgeSyncReceiptMs >= BRIDGE_SYNC_RECEIPT_MS) return true; // hourly liveness receipt
  return false;
}

/* ---------------- Fleet group chat + voice meeting ----------------
   The Chat tab is a group thread with the whole fleet. Two kinds of
   agent messages live in it, and both are grounded in real records —
   never invented trades or prices:

   1. Materialised chatter: real recorded council votes (ai_decisions)
      and council decisions (team_decisions) turned into messages, each
      carrying a sourceKey ("ai:<id>" / "team:<id>") so a vote is only
      ever posted once. This is the agents "talking to each other" —
      it is literally what they voted and decided, in chat form.
   2. Replies to the user: generated per message from a live context
      snapshot (account, open positions at live prices, the 9 pairs'
      live quotes, risk usage, the latest council decision and votes,
      the paper trial). The model (ctx.inference) writes in character
      when it answers; if it doesn't, a deterministic grounded reply
      built from the same snapshot is used instead. Either way the
      numbers in a reply are the snapshot's numbers.

   The voice meeting is a spoken version of the same grounding: a
   briefing whose every line is built from the live snapshot, spoken
   by the client with a different voice pitch per agent, with the
   transcript kept in the thread as meeting messages. Chat and meeting
   actions never trade, never change configs and never touch risk. */

const chatMessageShape = z.object({
  id: z.number(), senderType: z.string(), senderName: z.string(), role: z.string(),
  text: z.string(), kind: z.string(), createdAt: z.string(),
});
type ChatMessageOut = z.infer<typeof chatMessageShape>;

const chatSnapshotShape = z.object({
  equity: z.number(), balance: z.number(), floatingPnl: z.number(), totalPnl: z.number(),
  openCount: z.number(), winRate: z.number(), totalTrades: z.number(),
  feedLive: z.boolean(), feedAsOf: z.string().nullable(), killSwitch: z.boolean(),
  dailyLossUsedPct: z.number(), drawdownUsedPct: z.number(),
});

type ChatCtx = {
  agents: AgentRow[];
  market: MarketData;
  acct: Awaited<ReturnType<typeof ensureAccount>>;
  riskStatus: RiskStatus;
  open: ReturnType<typeof toPosition>[];
  closedCount: number;
  wins: number;
  aiRows: (typeof schema.aiDecisions.$inferSelect)[];
  decRows: (typeof schema.teamDecisions.$inferSelect)[];
  trialLabel: string | null;
};

async function buildChatCtx(ctx: Ctx): Promise<ChatCtx> {
  const db = ctx.db<typeof schema>();
  const market = await loadMarket(ctx);
  const acct = await ensureAccount(ctx);
  const { status } = await computeRiskStatus(ctx, market);
  const agents = await db.select().from(schema.agents).orderBy(asc(schema.agents.id));
  const openRows = await db.select().from(schema.positions).where(eq(schema.positions.status, "open")).orderBy(desc(schema.positions.id));
  const closedRows = await db.select({ pnl: schema.positions.pnl }).from(schema.positions).where(eq(schema.positions.status, "closed"));
  const aiRows = await db.select().from(schema.aiDecisions).orderBy(desc(schema.aiDecisions.id)).limit(12);
  const decRows = await db.select().from(schema.teamDecisions).orderBy(desc(schema.teamDecisions.id)).limit(8);
  const trial = await activeTrial(ctx);
  return {
    agents, market, acct, riskStatus: status,
    open: openRows.map((p) => toPosition(p, market)),
    closedCount: closedRows.length,
    wins: closedRows.filter((p) => p.pnl > 0).length,
    aiRows, decRows,
    trialLabel: trial?.label ?? null,
  };
}

function chatSnapshot(cx: ChatCtx): z.infer<typeof chatSnapshotShape> {
  const floating = cx.open.reduce((a, p) => a + p.pnl, 0);
  return {
    equity: cx.riskStatus.equity, balance: cx.acct.balance,
    floatingPnl: Math.round(floating * 100) / 100,
    totalPnl: Math.round((cx.acct.balance - cx.acct.startingBalance) * 100) / 100,
    openCount: cx.open.length,
    winRate: cx.closedCount ? Math.round((cx.wins / cx.closedCount) * 1000) / 10 : 0,
    totalTrades: cx.closedCount,
    feedLive: isFeedLive(cx.market.fetchedAt), // 11D: T-05 120s, was a looser 5 min
    feedAsOf: cx.market.fetchedAt > 0 ? new Date(cx.market.fetchedAt).toISOString() : null,
    killSwitch: cx.acct.killSwitch === 1,
    dailyLossUsedPct: cx.riskStatus.dailyLossUsedPct,
    drawdownUsedPct: cx.riskStatus.drawdownUsedPct,
  };
}

const usd = (n: number) => `${n < 0 ? "-" : ""}$${Math.abs(n).toLocaleString("en-US", { minimumFractionDigits: 2, maximumFractionDigits: 2 })}`;
const usdSigned = (n: number) => `${n >= 0 ? "+" : "-"}$${Math.abs(n).toFixed(2)}`;

/* Turn the newest real votes + council decisions into chat messages,
   once each. Runs inside getChat — the same read-path materialisation
   pattern getPerformance uses for snapshots. */
/** §28: chat retention on EVERY write path (send/meeting previously
 * grew unbounded; only materialisation pruned). Keep newest 500. */
async function pruneChat(ctx: Ctx, meme: boolean): Promise<void> {
  const db = ctx.db<typeof schema>();
  const table = meme ? schema.memeChatMessages : schema.chatMessages;
  const ids = await db.select({ id: table.id }).from(table).orderBy(desc(table.id)).limit(501);
  if (ids.length > 500) {
    const cutoff = ids[500]?.id;
    if (cutoff != null) await db.delete(table).where(lte(table.id, cutoff));
  }
}

async function materializeChatter(ctx: Ctx, cx: ChatCtx) {
  const db = ctx.db<typeof schema>();
  const existing = await db.select({ sourceKey: schema.chatMessages.sourceKey }).from(schema.chatMessages);
  const seen = new Set(existing.map((r) => r.sourceKey).filter((k) => k.length > 0));
  const chief = cx.agents.find((a) => a.name.toLowerCase().includes("jarvis")) ?? cx.agents[0];
  type Pending = { senderName: string; agentId: number | null; role: string; text: string; kind: "vote" | "council"; sourceKey: string; createdAt: Date };
  const pending: Pending[] = [];
  for (const row of cx.aiRows.slice(0, 18)) {
    const key = `ai:${row.id}`;
    if (seen.has(key)) continue;
    const voteTxt = row.vote === "hold" ? "I'm holding here" : `I'm voting ${row.vote.toUpperCase()}`;
    pending.push({
      senderName: row.agentName,
      agentId: row.agentId ?? cx.agents.find((a) => a.name === row.agentName)?.id ?? null,
      role: row.role,
      text: `${row.pair} — ${voteTxt} · ${row.confidence}% confidence${row.source === "fallback" ? " · rule signal (AI endpoint didn't answer)" : ""}. ${row.reasoning}`.slice(0, 640),
      kind: "vote", sourceKey: key, createdAt: row.createdAt,
    });
  }
  for (const row of cx.decRows.slice(0, 8)) {
    const key = `team:${row.id}`;
    if (seen.has(key)) continue;
    pending.push({
      senderName: chief?.name ?? "Jarvis",
      agentId: chief?.id ?? null,
      role: chief ? roleFor(chief).role : "Chief Trader",
      text: row.reason.slice(0, 640),
      kind: "council", sourceKey: key, createdAt: row.createdAt,
    });
  }
  pending.sort((a, b) => a.createdAt.getTime() - b.createdAt.getTime());
  for (const p of pending) {
    await db.insert(schema.chatMessages).values({
      senderType: "agent", senderName: p.senderName, agentId: p.agentId, role: p.role,
      text: p.text, kind: p.kind, sourceKey: p.sourceKey, createdAt: p.createdAt,
    });
  }
  if (pending.length) {
    // Retention: keep the newest 500 messages.
    const ids = await db.select({ id: schema.chatMessages.id }).from(schema.chatMessages).orderBy(desc(schema.chatMessages.id)).limit(501);
    if (ids.length > 500) {
      const cutoff = ids[ids.length - 1]?.id;
      if (cutoff != null) await db.delete(schema.chatMessages).where(lt(schema.chatMessages.id, cutoff));
    }
  }
}

function pairMentionedIn(text: string): string | null {
  const up = text.toUpperCase();
  for (const cfg of PAIRS) {
    if (up.includes(cfg.pair) || up.includes(cfg.pair.replace("/", ""))) return cfg.pair;
  }
  if (up.includes("GOLD") || up.includes("XAU")) return "XAU/USD";
  if (up.includes("EURO") && up.includes("POUND")) return "EUR/GBP";
  if (up.includes("EURO")) return "EUR/USD";
  if (up.includes("POUND") || up.includes("STERLING")) return "GBP/USD";
  if (up.includes("YEN")) return "USD/JPY";
  return null;
}

function pairFacts(cx: ChatCtx, pair: string): { price: number; changePct: number; decimals: number; fast: number; slow: number; atr: number } | null {
  const st = cx.market.pairs[pair];
  if (!st) return null;
  const cfg = cfgOf(pair);
  return {
    price: st.price,
    changePct: st.open ? ((st.price - st.open) / st.open) * 100 : 0,
    decimals: cfg.decimals,
    fast: sma(st.history, 5), slow: sma(st.history, 20),
    atr: atrPips(pair, st.history),
  };
}

function topMovers(cx: ChatCtx): { pair: string; changePct: number; price: number; decimals: number }[] {
  return PAIRS.flatMap((cfg) => {
    const st = cx.market.pairs[cfg.pair];
    if (!st) return [];
    return [{ pair: cfg.pair, changePct: st.open ? ((st.price - st.open) / st.open) * 100 : 0, price: st.price, decimals: cfg.decimals }];
  }).sort((a, b) => Math.abs(b.changePct) - Math.abs(a.changePct));
}

function agentByRole(cx: ChatCtx, rolePart: string): AgentRow | undefined {
  return cx.agents.find((a) => roleFor(a).role.toLowerCase().includes(rolePart)) ?? cx.agents.find((a) => a.name.toLowerCase().includes(rolePart));
}

/* Deterministic grounded replies — used whenever the model doesn't
   answer, and built from exactly the same snapshot. Every number in
   these lines comes from the live account / feed / records. */
function groundedReplies(userText: string, cx: ChatCtx): { agentName: string; text: string }[] {
  const lower = userText.toLowerCase();
  const snap = chatSnapshot(cx);
  const pair = pairMentionedIn(userText);
  const jarvis = cx.agents.find((a) => a.name.toLowerCase().includes("jarvis")) ?? cx.agents[0];
  const analyst = agentByRole(cx, "analyst");
  const scanner = agentByRole(cx, "scanner");
  const strategist = agentByRole(cx, "strategist");
  const guardian = agentByRole(cx, "guardian");
  const out: { agentName: string; text: string }[] = [];
  const push = (a: AgentRow | undefined, text: string) => { if (a && text) out.push({ agentName: a.name, text }); };

  const openList = cx.open.length
    ? cx.open.map((p) => `${p.direction.toUpperCase()} ${p.pair} ${p.lotSize.toFixed(2)} lots (${usdSigned(p.pnl)})`).join(", ")
    : "no open positions — we're flat";
  const jarvisSummary = `Book right now: equity ${usd(snap.equity)}, cash ${usd(snap.balance)}, floating ${usdSigned(snap.floatingPnl)} with ${openList}. ${cx.closedCount} closed trades all-time, ${snap.winRate.toFixed(0)}% win rate.`;
  const guardianLine = `Risk check: daily loss is at ${snap.dailyLossUsedPct.toFixed(0)}% of its cap and drawdown at ${snap.drawdownUsedPct.toFixed(0)}% of the limit, with ${cx.riskStatus.totalLots.toFixed(2)} lots open across ${snap.openCount} position${snap.openCount === 1 ? "" : "s"}.${cx.riskStatus.breached ? ` Limits are breached — ${cx.riskStatus.breachReasons[0] ?? "new trades are blocked"}.` : " Nothing is near a limit, so my veto stays holstered."}${snap.killSwitch ? " The kill switch is ON, so nothing new can open." : ""}`;
  const analystLine = (p: string) => {
    const f = pairFacts(cx, p);
    if (!f) return "";
    const structure = f.fast > f.slow ? "fast average above the slow one — uptrend structure" : f.fast < f.slow ? "fast average below the slow one — downtrend structure" : "averages flat — no clean trend";
    return `${p} is at ${f.price.toFixed(f.decimals)}, ${f.changePct >= 0 ? "+" : ""}${f.changePct.toFixed(2)}% today. Structure: ${structure}, ATR about ${f.atr} pips.`;
  };
  const scannerLine = (p?: string) => {
    if (p) {
      const f = pairFacts(cx, p);
      if (!f) return "";
      const st = cx.market.pairs[p]!;
      const hi = Math.max(...st.history); const lo = Math.min(...st.history);
      const where = f.price >= hi ? "sitting at today's high — a break higher is a live breakout" : f.price <= lo ? "sitting at today's low — pressure is on the downside" : `mid-range between ${lo.toFixed(f.decimals)} and ${hi.toFixed(f.decimals)}`;
      return `Scanning ${p}: price is ${where}. I'm watching for a decisive break before I call it a setup.`;
    }
    const movers = topMovers(cx);
    const m0 = movers[0]; const m1 = movers[1];
    if (!m0) return "The feed hasn't given me prices to scan yet.";
    return `Biggest mover on my board: ${m0.pair} at ${m0.price.toFixed(m0.decimals)} (${m0.changePct >= 0 ? "+" : ""}${m0.changePct.toFixed(2)}% today)${m1 ? `, then ${m1.pair} (${m1.changePct >= 0 ? "+" : ""}${m1.changePct.toFixed(2)}%)` : ""}. That's where I'm spending my attention.`;
  };
  const strategistLine = cx.open.length
    ? `Plan for the book: we're holding ${openList}. Each position already has its stop and target set — the plan is to let those levels do the work, not to fiddle mid-trade.${cx.trialLabel ? ` And the "${cx.trialLabel}" trial is locked, so no config changes from me.` : ""}`
    : `We're flat, so my plan is patience: the council only trades when 2+ of us align and Jarvis approves — no forcing entries just to be busy.${cx.trialLabel ? ` The "${cx.trialLabel}" trial is running locked meanwhile.` : ""}`;
  const latestDec = cx.decRows[0];
  const councilLine = latestDec
    ? `Latest council on record: ${latestDec.pair}${latestDec.direction ? ` ${latestDec.direction.toUpperCase()}` : ""} — ${latestDec.outcome === "executed" ? "executed" : latestDec.outcome === "vetoed" ? "vetoed by the Guardian" : "no consensus"}. ${latestDec.reason}`.slice(0, 420)
    : "No council decision is recorded yet — the council convenes when a strategy fires while I'm running and the book has room.";

  const mentioned = cx.agents.find((a) => lower.includes(a.name.toLowerCase()))
    ?? (lower.includes("guardian") ? guardian : lower.includes("scanner") ? scanner : lower.includes("strategist") ? strategist : lower.includes("analyst") ? analyst : undefined);
  const asksRisk = /risk|safe|drawdown|loss|veto|exposure|kill switch|danger/.test(lower);
  const asksAccount = /position|open|trade|p&l|pnl|balance|equity|money|profit|how are we|how's it|status|update|doing/.test(lower);
  const asksWhy = /why|reason|decide|decision|council|vote/.test(lower);
  const greeting = /^(hi|hey|hello|yo|good (morning|afternoon|evening))\b/.test(lower.trim()) && userText.length < 40;

  if (greeting) {
    push(jarvis, `Hey — good to see you in the group chat. ${jarvisSummary}`);
    push(scanner, scannerLine());
    return out.slice(0, 3);
  }
  if (mentioned && mentioned.id !== jarvis?.id) {
    const role = roleFor(mentioned).role;
    if (role === "Risk Guardian") push(mentioned, guardianLine);
    else if (role === "Market Scanner") push(mentioned, scannerLine(pair ?? undefined));
    else if (role === "Analyst") push(mentioned, pair ? analystLine(pair) : analystLine(topMovers(cx)[0]?.pair ?? "EUR/USD"));
    else if (role === "Strategist") push(mentioned, strategistLine);
    else push(mentioned, `Here's my view from the ${role} desk: ${pair ? analystLine(pair) : jarvisSummary}`);
    if (asksAccount || asksWhy || /trade|buy|sell/.test(lower)) push(jarvis, asksWhy ? councilLine : `From my chair: ${jarvisSummary}`);
    return out.slice(0, 3);
  }
  if (asksRisk) {
    push(guardian, guardianLine);
    push(jarvis, cx.riskStatus.breached ? `Guardian's right to be loud here — ${cx.riskStatus.breachReasons.join(" · ")}. No new trades until that clears.` : "Guardian has the book covered. Risk is inside limits, so the council can keep working its setups.");
    return out.slice(0, 3);
  }
  if (pair) {
    push(analyst, analystLine(pair));
    push(scanner, scannerLine(pair));
    if (/buy|sell|trade|enter|long|short|should/.test(lower)) push(jarvis, `On whether we trade it: ${councilLine}`);
    return out.slice(0, 3);
  }
  if (asksWhy) {
    push(jarvis, councilLine);
    const lastVote = cx.aiRows[0];
    if (lastVote) {
      const voter = cx.agents.find((a) => a.name === lastVote.agentName);
      push(voter, `My last recorded vote: ${lastVote.pair} ${lastVote.vote.toUpperCase()} at ${lastVote.confidence}% — ${lastVote.reasoning}`.slice(0, 420));
    }
    return out.slice(0, 3);
  }
  if (asksAccount) {
    push(jarvis, jarvisSummary);
    push(cx.open.length ? strategist : guardian, cx.open.length ? strategistLine : guardianLine);
    return out.slice(0, 3);
  }
  // General question: Jarvis answers from the book, one specialist adds colour.
  push(jarvis, `${jarvisSummary} Ask me about a pair, the risk, or why the council did something — I'll pull the real numbers.`);
  const hash = [...lower].reduce((a, c) => a + c.charCodeAt(0), 0);
  const second = [analyst, scanner, strategist, guardian].filter(Boolean)[hash % 4];
  if (second) {
    const role = roleFor(second).role;
    push(second, role === "Risk Guardian" ? guardianLine : role === "Market Scanner" ? scannerLine() : role === "Strategist" ? strategistLine : analystLine(topMovers(cx)[0]?.pair ?? "EUR/USD"));
  }
  return out.slice(0, 3);
}

const chatRepliesSchema = z.object({
  replies: z.array(z.object({ agentName: z.string(), text: z.string() })).min(1).max(3),
});

/* The model writes the replies in character when it answers. The prompt
   carries ONLY the live snapshot — the instruction is explicit that no
   trade, price or figure may be invented. Any reply naming an agent
   that isn't in the fleet is discarded; if nothing usable comes back,
   the caller falls back to groundedReplies. */
async function inferChatReplies(ctx: Ctx, userText: string, cx: ChatCtx): Promise<{ agentName: string; text: string }[] | null> {
  try {
    const snap = chatSnapshot(cx);
    const roster = cx.agents.map((a) => `${a.name} — ${roleFor(a).role} (${roleFor(a).duty}); status ${a.status}`).join("\n");
    const marketLines = PAIRS.flatMap((cfg) => {
      const f = pairFacts(cx, cfg.pair);
      return f ? `${cfg.pair}: ${f.price.toFixed(f.decimals)} (${f.changePct >= 0 ? "+" : ""}${f.changePct.toFixed(2)}% today, SMA5 ${f.fast.toFixed(f.decimals)} vs SMA20 ${f.slow.toFixed(f.decimals)}, ATR ${f.atr} pips)` : [];
    }).join("\n");
    const openLines = cx.open.length
      ? cx.open.map((p) => `${p.direction.toUpperCase()} ${p.pair} ${p.lotSize.toFixed(2)} lots, entry ${p.entryPrice}, now ${p.currentPrice ?? p.entryPrice}, floating P&L ${usdSigned(p.pnl)}, opened by ${p.agentName}`).join("\n")
      : "No open positions — the fleet is flat.";
    const lastDec = cx.decRows[0];
    const lastVotes = cx.aiRows.slice(0, 5).map((v) => `${v.agentName}: ${v.pair} ${v.vote.toUpperCase()} ${v.confidence}% (${v.source === "nvidia" ? "live AI" : "rule fallback"}) — ${v.reasoning}`).join("\n");
    const prompt = [
      `You are writing replies in a group chat between a trader (the user) and their five AI trading agents. Write 1 to 3 short chat messages from the agents, replying to the user's message. Each message is 1–2 sentences, casual but professional, like a messaging app — no bullet lists, no headings.`,
      ``,
      `THE FLEET (agentName must be exactly one of these names):`,
      roster,
      ``,
      `LIVE ACCOUNT SNAPSHOT (the only facts you may use):`,
      `Equity ${usd(snap.equity)} · cash balance ${usd(snap.balance)} · floating P&L ${usdSigned(snap.floatingPnl)} · all-time P&L ${usdSigned(snap.totalPnl)} · ${snap.totalTrades} closed trades, win rate ${snap.winRate.toFixed(0)}% · kill switch ${snap.killSwitch ? "ON" : "off"} · price feed ${snap.feedLive ? "live" : "stale"}${cx.trialLabel ? ` · paper trial running: "${cx.trialLabel}" (locked, no tweaks)` : ""}`,
      `Risk: daily loss ${snap.dailyLossUsedPct.toFixed(0)}% of cap used · drawdown ${snap.drawdownUsedPct.toFixed(0)}% of limit used · ${cx.riskStatus.totalLots.toFixed(2)} lots open${cx.riskStatus.breached ? ` · BREACHED: ${cx.riskStatus.breachReasons.join("; ")}` : ""}`,
      ``,
      `OPEN POSITIONS:`,
      openLines,
      ``,
      `LIVE PRICES:`,
      marketLines,
      ``,
      `LATEST COUNCIL DECISION: ${lastDec ? `${lastDec.pair} ${lastDec.direction.toUpperCase()} — ${lastDec.outcome}: ${lastDec.reason}` : "none recorded yet"}`,
      `LATEST RECORDED VOTES:`,
      lastVotes || "none recorded yet",
      ``,
      `RULES: Use ONLY the numbers and facts above. Never invent a trade, price, position or result that is not listed. If the fleet is flat, say so. Stay in character for each agent's role: Jarvis leads and decides, Analyst reads structure, Scanner watches breakouts and movers, Strategist thinks in plans, Guardian thinks only about risk. Agents may react to each other briefly. Do not place trades or promise profits.`,
      ``,
      `USER MESSAGE: "${userText}"`,
    ].join("\n");
    const result = await ctx.inference.complete(prompt, { schema: chatRepliesSchema, timeout_secs: 45 });
    const valid = result.replies
      .map((r) => {
        const agent = cx.agents.find((a) => a.name.toLowerCase() === r.agentName.trim().toLowerCase())
          ?? cx.agents.find((a) => roleFor(a).role.toLowerCase() === r.agentName.trim().toLowerCase());
        const text = r.text.trim().slice(0, 500);
        return agent && text ? { agentName: agent.name, text } : null;
      })
      .filter((r): r is { agentName: string; text: string } => r != null);
    return valid.length ? valid.slice(0, 3) : null;
  } catch {
    return null;
  }
}

/* The spoken meeting briefing — one line per agent, every line built
   from the live snapshot, in speaking order. */
function meetingLines(cx: ChatCtx): { agentName: string; role: string; text: string }[] {
  const snap = chatSnapshot(cx);
  const jarvis = cx.agents.find((a) => a.name.toLowerCase().includes("jarvis")) ?? cx.agents[0];
  const analyst = agentByRole(cx, "analyst");
  const scanner = agentByRole(cx, "scanner");
  const strategist = agentByRole(cx, "strategist");
  const guardian = agentByRole(cx, "guardian");
  const lines: { agentName: string; role: string; text: string }[] = [];
  const push = (a: AgentRow | undefined, text: string) => { if (a) lines.push({ agentName: a.name, role: roleFor(a).role, text }); };
  push(jarvis, `Meeting started — thanks for joining, everyone. Quick headline: equity is ${usd(snap.equity)}, cash balance ${usd(snap.balance)}, floating P&L ${usdSigned(snap.floatingPnl)} across ${snap.openCount} open position${snap.openCount === 1 ? "" : "s"}. Prices are ${snap.feedLive ? "live" : "stale"} right now.${snap.killSwitch ? " Note: the kill switch is on, so nothing new can open." : ""}`);
  const movers = topMovers(cx);
  const m0 = movers[0];
  push(scanner, m0 ? `Scanner here. Biggest mover on the board is ${m0.pair} at ${m0.price.toFixed(m0.decimals)}, ${m0.changePct >= 0 ? "up" : "down"} ${Math.abs(m0.changePct).toFixed(2)} percent today${movers[1] ? `, with ${movers[1].pair} next at ${movers[1].changePct >= 0 ? "+" : ""}${movers[1].changePct.toFixed(2)} percent` : ""}. That's where the action is.` : "Scanner here. The feed hasn't given me live prices to scan yet.");
  if (m0) {
    const f = pairFacts(cx, m0.pair);
    if (f) push(analyst, `Analyst on ${m0.pair}: the fast average is ${f.fast > f.slow ? "above" : f.fast < f.slow ? "below" : "level with"} the slow average, so structure reads ${f.fast > f.slow ? "bullish" : f.fast < f.slow ? "bearish" : "sideways"}. Volatility is about ${f.atr} pips of ATR, which is what our stop sizing works from.`);
  }
  push(strategist, cx.open.length
    ? `Strategist here. The book holds ${cx.open.map((p) => `${p.direction} ${p.pair}, ${p.lotSize.toFixed(2)} lots, currently ${usdSigned(p.pnl)}`).join("; ")}. The plan is unchanged: stops and targets are set, we let them work.${cx.trialLabel ? ` The ${cx.trialLabel} trial stays locked — no tweaks.` : ""}`
    : `Strategist here. We're flat — no open positions. The plan is patience: the council needs two or more aligned votes plus Jarvis's approval before anything opens.${cx.trialLabel ? ` The ${cx.trialLabel} trial stays locked — no tweaks.` : ""}`);
  push(guardian, `Guardian, risk report. Daily loss usage is ${snap.dailyLossUsedPct.toFixed(0)} percent of the cap, drawdown ${snap.drawdownUsedPct.toFixed(0)} percent of the limit, total exposure ${cx.riskStatus.totalLots.toFixed(2)} lots.${cx.riskStatus.breached ? ` Limits are breached — ${cx.riskStatus.breachReasons[0] ?? "new trades are blocked"}. I am vetoing anything new until that clears.` : " Everything is inside limits. My veto stays holstered unless that changes."}`);
  const lastDec = cx.decRows[0];
  push(jarvis, lastDec
    ? `Last word from me: the latest council decision was ${lastDec.pair}${lastDec.direction ? ` ${lastDec.direction.toUpperCase()}` : ""} — ${lastDec.outcome === "executed" ? "we executed it" : lastDec.outcome === "vetoed" ? "the Guardian vetoed it" : "we stood aside, no consensus"}. Full reasoning is in the group chat and the Company tab. Ask us anything — type it in the chat and we'll answer from the live book.`
    : "Last word from me: no council decision is recorded yet — the council convenes when a strategy fires while the fleet is running. Ask us anything in the chat and we'll answer from the live book.");
  return lines;
}

/* ================= MEME SERVER — fully separate from Forex =================
   Everything below runs ONLY on the meme_* tables: its own paper account
   ($1,000 start), its own dedicated agent team with meme-native strategies,
   its own positions, risk controls and proof trial. The Forex account, its
   $500 trial, its agents and its risk settings are never read or written
   here. Prices are real: Yahoo Finance crypto tickers (same declared host
   as the Forex feed) for the established coins, and DexScreener's live
   PumpFun pair data for new launches. Nothing is simulated. */

type MemeCoinCfg = { symbol: string; name: string; yahoo: string; decimals: number; color: string; glyph: string };
const MEME_COINS: MemeCoinCfg[] = [
  { symbol: "DOGE", name: "Dogecoin", yahoo: "DOGE-USD", decimals: 5, color: "#C2A633", glyph: "Ð" },
  { symbol: "SHIB", name: "Shiba Inu", yahoo: "SHIB-USD", decimals: 8, color: "#FFA409", glyph: "S" },
  { symbol: "PEPE", name: "Pepe", yahoo: "PEPE24478-USD", decimals: 8, color: "#3D8130", glyph: "P" },
  { symbol: "BONK", name: "Bonk", yahoo: "BONK-USD", decimals: 8, color: "#F19C4B", glyph: "B" },
  { symbol: "WIF", name: "dogwifhat", yahoo: "WIF-USD", decimals: 4, color: "#A259D9", glyph: "W" },
  { symbol: "FLOKI", name: "Floki", yahoo: "FLOKI-USD", decimals: 7, color: "#B98A2F", glyph: "F" },
];
const memeCfgOf = (symbol: string): MemeCoinCfg => MEME_COINS.find((c) => c.symbol === symbol) ?? MEME_COINS[0]!;

/** §28 fix2b (RT-E04): meme bootstrap seed is ZERO, like forex —
 *  a deleted meme_account row reseeded by a peer read must not
 *  resurrect a tradable balance. Funding is the owner's explicit
 *  resetMemePortfolio act. */
const MEME_START_BALANCE = 0;

const MEME_TEAM_SEED: { name: string; role: string; description: string; strategy: "momentum_surge" | "breakout_chase" | "dip_sniper" | "volatility_guard" | "virality_scout" }[] = [
  { name: "Moonshot", role: "Meme Chief", description: "Chairs the meme council and executes its trades. Fresh PumpFun pairs are the council's first priority; the established coins are the secondary list.", strategy: "momentum_surge" },
  { name: "Degen Scout", role: "Breakout Scanner", description: "Scans brand-new PumpFun launches first for breakouts and volume surges, then the established meme coins.", strategy: "breakout_chase" },
  { name: "Dip Sniper", role: "Dip Buyer", description: "Buys sharp dips on fresh launches and established memes alike, and fades exhausted rips.", strategy: "dip_sniper" },
  { name: "Vol Shield", role: "Volatility Guardian", description: "The meme desk's risk guardian — vetoes trades when volatility spikes or meme risk caps run hot, with an extra-hard veto on violent launch tapes.", strategy: "volatility_guard" },
  { name: "Hype Scout", role: "Virality Researcher", description: "Researches X and the web for tokens going viral right now and votes that research in the meme council. It only votes when stored research — with real sources — flags a token; otherwise it holds.", strategy: "virality_scout" },
];

async function ensureMemeAccount(ctx: Ctx) {
  const db = ctx.db<typeof schema>();
  const rows = await db.select().from(schema.memeAccount).limit(1);
  if (!rows[0]) {
    // §28: safe-state bootstrap, kill switch ON, zero balance
    // (see ensureAccount).
    await db.insert(schema.memeAccount).values({ id: 1, balance: MEME_START_BALANCE, startingBalance: MEME_START_BALANCE, killSwitch: 1, peakEquity: MEME_START_BALANCE, dayStartEquity: MEME_START_BALANCE, dayAnchor: "" }).onConflictDoNothing();
    const seeded = (await db.select().from(schema.memeAccount).limit(1))[0];
    if (seeded) return seeded;
    return { id: 1, balance: MEME_START_BALANCE, startingBalance: MEME_START_BALANCE, killSwitch: 1, peakEquity: MEME_START_BALANCE, dayStartEquity: MEME_START_BALANCE, dayAnchor: "", updatedAt: new Date() };
  }
  return rows[0];
}

const MEME_DEFAULT_RISK = {
  id: 1, riskPctPerTrade: 0.5, dailyLossCapPct: 3, maxDrawdownPct: 8,
  maxPositionUsd: 50, maxOpenPositions: 3, stopLossPct: 8, takeProfitPct: 20, autoKill: 1,
};

async function ensureMemeRisk(ctx: Ctx) {
  const db = ctx.db<typeof schema>();
  const rows = await db.select().from(schema.memeRiskSettings).limit(1);
  if (!rows[0]) {
    await db.insert(schema.memeRiskSettings).values({ ...MEME_DEFAULT_RISK });
    return { ...MEME_DEFAULT_RISK, updatedAt: new Date() };
  }
  return rows[0];
}

async function ensureMemeAgents(ctx: Ctx) {
  const db = ctx.db<typeof schema>();
  // §27 FIX-2 (R67-3 bootstrap): a missing agent row must not
  // reappear RUNNING under freeze — seed paused while the meme
  // book is frozen (or freeze state is unreadable).
  let rows = await db.select().from(schema.memeAgents).orderBy(asc(schema.memeAgents.id));
  const seedStatus = rows.length === 0 || !rows.some((a) => a.strategy === "virality_scout")
    ? ((await frozenLearningServers(ctx)).has("meme") ? "paused" : "running")
    : "running";
  if (rows.length === 0) {
    for (const seed of MEME_TEAM_SEED) {
      await db.insert(schema.memeAgents).values({ ...seed, coins: MEME_COINS.map((c) => c.symbol).join(","), status: seedStatus });
    }
    rows = await db.select().from(schema.memeAgents).orderBy(asc(schema.memeAgents.id));
  }
  // Hype Scout joined the team after the original four were seeded —
  // add it exactly once to an existing team that predates it.
  if (!rows.some((a) => a.strategy === "virality_scout")) {
    const seed = MEME_TEAM_SEED.find((s) => s.strategy === "virality_scout")!;
    await db.insert(schema.memeAgents).values({ ...seed, coins: MEME_COINS.map((c) => c.symbol).join(","), status: seedStatus });
    rows = await db.select().from(schema.memeAgents).orderBy(asc(schema.memeAgents.id));
  }
  return rows;
}

type MemeMarketData = { coins: Record<string, PairState>; fetchedAt: number; attemptedAt: number };

async function loadMemeMarket(ctx: Ctx): Promise<MemeMarketData> {
  const db = ctx.db<typeof schema>();
  const rows = await db.select().from(schema.memeMarketState).where(eq(schema.memeMarketState.id, 1)).limit(1);
  let current: MemeMarketData | null = null;
  if (rows[0]) {
    try {
      const parsed = JSON.parse(rows[0].data) as MemeMarketData;
      if (parsed && typeof parsed === "object" && parsed.coins) current = parsed;
    } catch { current = null; }
  }
  if (current && Object.keys(current.coins).length > 0 && Date.now() - current.attemptedAt < FEED_STALE_MS) return current;
  const now = Date.now();
  const coins: Record<string, PairState> = { ...(current?.coins ?? {}) };
  let got = 0;
  await Promise.all(MEME_COINS.map(async (c) => {
    const st = await fetchYahooPair({ pair: c.symbol, symbol: c.yahoo, pipSize: 1, decimals: c.decimals, spreadPips: 0 });
    if (st) { coins[c.symbol] = st; got++; }
  }));
  if (Object.keys(coins).length === 0) throw new Error("Live meme price feed is unavailable right now — please retry in a moment.");
  const fresh: MemeMarketData = { coins, fetchedAt: got > 0 ? now : (current?.fetchedAt ?? 0), attemptedAt: now };
  if (rows[0]) await db.update(schema.memeMarketState).set({ data: JSON.stringify(fresh), updatedAt: new Date() }).where(eq(schema.memeMarketState.id, 1));
  else await db.insert(schema.memeMarketState).values({ id: 1, data: JSON.stringify(fresh) });
  return fresh;
}

/* ---------------- PumpFun new launches (via DexScreener) ----------------
   PumpFun's own frontend API is not publicly reachable from here, so new
   launches come from DexScreener's public API: its latest token profiles
   filtered to Solana mints ending in "pump" (the PumpFun mint suffix),
   priced from DexScreener's live pair data for those mints. A launch with
   no trading pair yet is returned with a null price and labelled as such
   in the UI — never given an invented price. */

type PumpLaunch = {
  address: string; symbol: string; name: string; description: string;
  priceUsd: number | null; liquidityUsd: number | null; volume24h: number | null;
  priceChangeH1: number | null; priceChangeH6: number | null;
  buysH1: number | null; sellsH1: number | null;
  pairCreatedAt: string | null; dexUrl: string; source: string;
};
type PumpCache = { launches: PumpLaunch[]; fetchedAt: number };

async function loadPumpLaunches(ctx: Ctx): Promise<PumpCache> {
  const db = ctx.db<typeof schema>();
  const rows = await db.select().from(schema.memeMarketState).where(eq(schema.memeMarketState.id, 2)).limit(1);
  let cached: PumpCache | null = null;
  if (rows[0]) {
    try {
      const parsed = JSON.parse(rows[0].data) as PumpCache;
      if (parsed && Array.isArray(parsed.launches)) cached = parsed;
    } catch { cached = null; }
  }
  if (cached && Date.now() - cached.fetchedAt < 120_000) return cached;
  try {
    const profRes = await fetch("https://api.dexscreener.com/token-profiles/latest/v1", { signal: AbortSignal.timeout(9000) });
    if (!profRes.ok) throw new Error(`DexScreener profiles ${profRes.status}`);
    const profiles = (await profRes.json()) as Array<{ url?: string; chainId?: string; tokenAddress?: string; description?: string }>;
    const pump = profiles.filter((p) => p.chainId === "solana" && typeof p.tokenAddress === "string" && p.tokenAddress.endsWith("pump")).slice(0, 24);
    if (pump.length === 0) return cached ?? { launches: [], fetchedAt: Date.now() };
    const addrs = pump.map((p) => p.tokenAddress!).join(",");
    const pairRes = await fetch(`https://api.dexscreener.com/latest/dex/tokens/${addrs}`, { signal: AbortSignal.timeout(9000) });
    type DexPair = {
      baseToken?: { address?: string; name?: string; symbol?: string }; priceUsd?: string;
      liquidity?: { usd?: number }; volume?: { h24?: number }; pairCreatedAt?: number; dexId?: string;
      priceChange?: { h1?: number; h6?: number }; txns?: { h1?: { buys?: number; sells?: number } };
    };
    const pairJson = pairRes.ok ? ((await pairRes.json()) as { pairs?: DexPair[] | null }) : { pairs: [] };
    const best = new Map<string, DexPair>();
    for (const pair of pairJson.pairs ?? []) {
      const addr = pair.baseToken?.address;
      if (!addr) continue;
      const prev = best.get(addr);
      if (!prev || (pair.liquidity?.usd ?? 0) > (prev.liquidity?.usd ?? 0)) best.set(addr, pair);
    }
    const launches: PumpLaunch[] = pump.map((p) => {
      const pair = best.get(p.tokenAddress!);
      const price = pair?.priceUsd ? Number(pair.priceUsd) : null;
      return {
        address: p.tokenAddress!,
        symbol: pair?.baseToken?.symbol ?? "",
        name: pair?.baseToken?.name ?? "",
        description: (p.description ?? "").slice(0, 160),
        priceUsd: price != null && price > 0 ? price : null,
        liquidityUsd: pair?.liquidity?.usd ?? null,
        volume24h: pair?.volume?.h24 ?? null,
        priceChangeH1: typeof pair?.priceChange?.h1 === "number" ? pair.priceChange.h1 : null,
        priceChangeH6: typeof pair?.priceChange?.h6 === "number" ? pair.priceChange.h6 : null,
        buysH1: typeof pair?.txns?.h1?.buys === "number" ? pair.txns.h1.buys : null,
        sellsH1: typeof pair?.txns?.h1?.sells === "number" ? pair.txns.h1.sells : null,
        pairCreatedAt: pair?.pairCreatedAt ? new Date(pair.pairCreatedAt).toISOString() : null,
        dexUrl: p.url ?? "",
        source: "DexScreener · PumpFun",
      };
    }).sort((a, b) => (b.pairCreatedAt ?? "").localeCompare(a.pairCreatedAt ?? "")).slice(0, 16);
    const fresh: PumpCache = { launches, fetchedAt: Date.now() };
    if (rows[0]) await db.update(schema.memeMarketState).set({ data: JSON.stringify(fresh), updatedAt: new Date() }).where(eq(schema.memeMarketState.id, 2));
    else await db.insert(schema.memeMarketState).values({ id: 2, data: JSON.stringify(fresh) });
    return fresh;
  } catch {
    return cached ?? { launches: [], fetchedAt: 0 };
  }
}

/* ---------------- New-pair focus — the meme team's first priority ----------------
   The meme council's PRIMARY hunting ground is fresh PumpFun pairs, not
   the six established coins (those are the secondary list). A launch is
   in the council's range only when DexScreener reports a real live
   price, real liquidity and volume, and the pair is genuinely new.
   New-pair trades run a stricter risk profile than established coins:
   half the risk fraction, a hard $50 notional cap, and wider percentage
   stop/target bands suited to launch volatility. All figures below come
   from the live DexScreener pair data — nothing is simulated. */

const LAUNCH_MAX_AGE_MS = 24 * 60 * 60_000; // "new pair" = created within the last 24h
const LAUNCH_MIN_LIQUIDITY_USD = 3000;
const LAUNCH_MIN_VOLUME24H_USD = 1000;
const LAUNCH_RISK_FRACTION = 0.5; // half the meme risk % per trade
const LAUNCH_STOP_PCT = 15; // wider stop for fresh-pair volatility
const LAUNCH_TARGET_PCT = 40; // wider target to match
const LAUNCH_MAX_NOTIONAL_USD = 50; // hard cap per new-pair position

function launchAgeMs(l: PumpLaunch, now = Date.now()): number | null {
  if (!l.pairCreatedAt) return null;
  const t = new Date(l.pairCreatedAt).getTime();
  return Number.isFinite(t) ? now - t : null;
}

/** In the meme council's range right now: real price, real liquidity and
 *  volume above the floors, and the pair is at most a day old. */
function launchTradeable(l: PumpLaunch, now = Date.now()): boolean {
  const age = launchAgeMs(l, now);
  return l.priceUsd != null && l.priceUsd > 0
    && (l.liquidityUsd ?? 0) >= LAUNCH_MIN_LIQUIDITY_USD
    && (l.volume24h ?? 0) >= LAUNCH_MIN_VOLUME24H_USD
    && age != null && age >= 0 && age <= LAUNCH_MAX_AGE_MS;
}

/* Launch signals — built ONLY from DexScreener's real reported pair
   metrics (1h / 6h price change and the last hour's buy/sell counts).
   There is no bar history for a minutes-old pair, so the established
   coins' SMA logic does not apply here; each meme strategy reads the
   launch tape in its own way instead. */
function launchSignalFor(strategy: string, l: PumpLaunch): "buy" | "sell" | null {
  const h1 = l.priceChangeH1;
  const h6 = l.priceChangeH6;
  const buys = l.buysH1 ?? 0;
  const sells = l.sellsH1 ?? 0;
  switch (strategy) {
    case "momentum_surge": {
      if (h1 != null && h1 > 10 && buys > sells) return "buy";
      if (h1 != null && h1 < -15) return "sell";
      return null;
    }
    case "breakout_chase": {
      if ((h6 != null && h6 > 25) || (h1 != null && h1 > 20)) return "buy";
      if (h6 != null && h6 < -25) return "sell";
      return null;
    }
    case "dip_sniper": {
      if (h1 != null && h1 < -20) return "buy"; // sharp fresh dip
      if (h1 != null && h1 > 60) return "sell"; // exhausted rip — fade it
      return null;
    }
    case "volatility_guard": {
      if (h1 != null && Math.abs(h1) > 80) return null; // launch tape too violent — stand aside
      if (h6 != null && h6 > 5) return "buy";
      if (h6 != null && h6 < -5) return "sell";
      return null;
    }
    default:
      return null;
  }
}

/** A launch tape too violent to enter: the last hour moved more than 80%
 *  either way — Vol Shield's hard veto for new pairs. */
function launchTooViolent(l: PumpLaunch): boolean {
  return l.priceChangeH1 != null && Math.abs(l.priceChangeH1) > 80;
}

/** Live prices by Solana mint for tokens NOT in the latest-profiles feed
 *  (e.g. a launch position still open after its pair aged out of the
 *  "latest" list) — straight from DexScreener's token endpoint. Mints
 *  with no pair or no price are simply absent from the map. */
async function loadLaunchPricesByMint(mints: string[]): Promise<Map<string, number>> {
  const out = new Map<string, number>();
  const wanted = [...new Set(mints.filter((m) => m.length > 0))].slice(0, 30);
  if (wanted.length === 0) return out;
  try {
    const res = await fetch(`https://api.dexscreener.com/latest/dex/tokens/${wanted.join(",")}`, { signal: AbortSignal.timeout(9000) });
    if (!res.ok) return out;
    const json = (await res.json()) as { pairs?: Array<{ baseToken?: { address?: string }; priceUsd?: string; liquidity?: { usd?: number } }> | null };
    const best = new Map<string, { price: number; liq: number }>();
    for (const pair of json.pairs ?? []) {
      const addr = pair.baseToken?.address;
      const price = pair.priceUsd ? Number(pair.priceUsd) : NaN;
      if (!addr || !Number.isFinite(price) || price <= 0) continue;
      const liq = pair.liquidity?.usd ?? 0;
      const prev = best.get(addr);
      if (!prev || liq > prev.liq) best.set(addr, { price, liq });
    }
    for (const [addr, v] of best) out.set(addr, v.price);
  } catch { /* feed hiccup — callers fall back to the last known price */ }
  return out;
}

/* ---------------- Meme math, risk, council ---------------- */

function memePnlFor(direction: "buy" | "sell", entry: number, current: number, quantity: number): number {
  return Math.round((current - entry) * quantity * (direction === "buy" ? 1 : -1) * 100) / 100;
}

type MemeRiskStatus = {
  equity: number; balance: number; floatingPnl: number;
  dailyLoss: number; dailyLossPct: number; dailyLossCapUsd: number; dailyLossUsedPct: number;
  drawdown: number; drawdownPct: number; maxDrawdownCapUsd: number; drawdownUsedPct: number;
  peakEquity: number; openCount: number; totalNotional: number;
  breached: boolean; breachReasons: string[]; nearLimit: boolean;
};

async function computeMemeRiskStatus(ctx: Ctx, market: MemeMarketData | null, launchPrices?: Map<string, number>): Promise<{ status: MemeRiskStatus; risk: Awaited<ReturnType<typeof ensureMemeRisk>>; acct: Awaited<ReturnType<typeof ensureMemeAccount>> }> {
  const db = ctx.db<typeof schema>();
  const acct = await ensureMemeAccount(ctx);
  const risk = await ensureMemeRisk(ctx);
  const openRows = await db.select().from(schema.memePositions).where(eq(schema.memePositions.status, "open"));
  let floating = 0;
  let totalNotional = 0;
  for (const p of openRows) {
    totalNotional += p.notionalUsd;
    const price = market?.coins[p.coin]?.price ?? (p.tokenAddress ? launchPrices?.get(p.tokenAddress) : undefined);
    if (price != null) floating += memePnlFor(p.direction, p.entryPrice, price, p.quantity);
  }
  const equity = acct.balance + floating;
  const today = todayKey();
  let dayStart = acct.dayStartEquity;
  if (acct.dayAnchor !== today) {
    dayStart = equity;
    await db.update(schema.memeAccount).set({ dayStartEquity: equity, dayAnchor: today, peakEquity: Math.max(acct.peakEquity, equity), updatedAt: new Date() }).where(eq(schema.memeAccount.id, 1));
  }
  const peak = Math.max(acct.peakEquity, equity);
  if (peak > acct.peakEquity) await db.update(schema.memeAccount).set({ peakEquity: peak, updatedAt: new Date() }).where(eq(schema.memeAccount.id, 1));
  const dailyLoss = Math.max(0, dayStart - equity);
  const dailyLossPct = dayStart > 0 ? (dailyLoss / dayStart) * 100 : 0;
  const dailyCapUsd = (risk.dailyLossCapPct / 100) * acct.startingBalance;
  const drawdown = Math.max(0, peak - equity);
  const drawdownPct = peak > 0 ? (drawdown / peak) * 100 : 0;
  const ddCapUsd = (risk.maxDrawdownPct / 100) * acct.startingBalance;
  const reasons: string[] = [];
  if (dailyLoss >= dailyCapUsd && dailyCapUsd > 0) reasons.push(`Meme daily loss cap hit — down $${dailyLoss.toFixed(2)} today (cap $${dailyCapUsd.toFixed(2)})`);
  if (drawdown >= ddCapUsd && ddCapUsd > 0) reasons.push(`Meme max drawdown limit hit — ${drawdownPct.toFixed(2)}% from peak (cap ${risk.maxDrawdownPct}%)`);
  if (openRows.length >= risk.maxOpenPositions) reasons.push(`Meme max open positions reached (${risk.maxOpenPositions})`);
  const dailyUsed = dailyCapUsd > 0 ? (dailyLoss / dailyCapUsd) * 100 : 0;
  const ddUsed = ddCapUsd > 0 ? (drawdown / ddCapUsd) * 100 : 0;
  return {
    risk, acct,
    status: {
      equity: round2(equity), balance: acct.balance, floatingPnl: round2(floating),
      dailyLoss: round2(dailyLoss), dailyLossPct: round2(dailyLossPct), dailyLossCapUsd: round2(dailyCapUsd), dailyLossUsedPct: round2(Math.min(999, dailyUsed)),
      drawdown: round2(drawdown), drawdownPct: round2(drawdownPct), maxDrawdownCapUsd: round2(ddCapUsd), drawdownUsedPct: round2(Math.min(999, ddUsed)),
      peakEquity: round2(peak), openCount: openRows.length, totalNotional: round2(totalNotional),
      breached: reasons.length > 0, breachReasons: reasons, nearLimit: dailyUsed >= 75 || ddUsed >= 75,
    },
  };
}

async function settleMemeClose(ctx: Ctx, pos: { id: number; coin: string; direction: "buy" | "sell"; entryPrice: number; quantity: number; stopLossPrice?: number | null; takeProfitPrice?: number | null; tokenAddress?: string | null }, price: number, reason: string): Promise<number | null> {
  // T-04: the ONLY production settlement path — shared settlePosition()
  // (C-8.2 conditional settlement, exactly-once, replay-safe).
  // T-07: stop/target closes carry their trigger price; launches carry
  // the launch asset class so a violent launch move trips the breaker.
  const isStopClose = /stop loss|take profit/i.test(reason);
  const triggerPrice = isStopClose
    ? (reason.toLowerCase().includes("stop") ? pos.stopLossPrice ?? null : pos.takeProfitPrice ?? null)
    : null;
  const result = await settlePosition(ctx, "meme", pos.id, price, reason, undefined, { triggerPrice, isLaunch: !!pos.tokenAddress, assetClass: pos.tokenAddress ? "launch" : "meme" });
  if (!result.ok) return null;
  // §17 Task B: surface a deferred/lost settlement audit event loudly
  // (see settlePositionClose above).
  if (result.auditOutboxed) {
    await addLog(ctx, "SYSTEM", "warn", `Meme settlement of position ${pos.id} closed, but its audit event is queued in the emergency outbox (${result.auditEventId ?? "unknown"}) — audit authority unavailable; it will be reconciled when audit returns.`, undefined);
  }
  if (result.auditError) {
    await addLog(ctx, "SYSTEM", "error", `Meme settlement of position ${pos.id} closed, but its audit event was LOST: ${result.auditError}`, undefined);
  }
  // T-10 (C-8.5): lessons via the settlement outbox consumer (see
  // settlePositionClose). Failures leave the event pending.
  try {
    const summary = await processSettlementOutbox(ctx.db<typeof schema>(), { deferServers: await frozenLearningServers(ctx) });
    if (summary.quarantined.length || summary.errors.length) {
      await addLog(ctx, "SYSTEM", "warn", `Meme learning outbox: ${summary.quarantined.length} quarantined, ${summary.errors.length} error(s) after settling position ${pos.id} — events left pending for redelivery.`, undefined);
    }
  } catch (err) {
    await addLog(ctx, "SYSTEM", "warn", `Meme learning outbox failed for settled position ${pos.id}: ${err instanceof Error ? err.message : String(err)} — event left pending for redelivery.`, undefined);
  }
  return result.pnl;
}

/* Meme-native signals — built for meme volatility, nothing like the Forex
   strategy set: wide percentage bands, surge/breakout/dip logic, and a
   volatility guard that stands aside when bars get violent. */
function memeSignalFor(strategy: string, history: number[], price: number): "buy" | "sell" | null {
  if (history.length < 22) return null;
  const fast = sma(history, 5);
  const slow = sma(history, 20);
  switch (strategy) {
    case "momentum_surge": {
      const mom = (price - (history[history.length - 10] ?? price)) / price;
      if (fast > slow && mom > 0.004) return "buy";
      if (fast < slow && mom < -0.004) return "sell";
      return null;
    }
    case "breakout_chase": {
      const window = history.slice(-21, -1);
      if (price > Math.max(...window) * 1.001) return "buy";
      if (price < Math.min(...window) * 0.999) return "sell";
      return null;
    }
    case "dip_sniper": {
      const dev = (price - slow) / slow;
      if (dev < -0.025) return "buy";
      if (dev > 0.04) return "sell";
      return null;
    }
    case "volatility_guard": {
      const steps: number[] = [];
      for (let i = Math.max(1, history.length - 20); i < history.length; i++) steps.push(Math.abs(history[i]! - history[i - 1]!) / history[i - 1]!);
      const avgStep = steps.length ? steps.reduce((a, b) => a + b, 0) / steps.length : 0;
      if (avgStep > 0.012) return null; // too violent — the guard stands aside
      if (fast > slow) return "buy";
      if (fast < slow) return "sell";
      return null;
    }
    default:
      return null;
  }
}

function memeVolSpike(history: number[]): boolean {
  if (history.length < 22) return false;
  const steps: number[] = [];
  for (let i = Math.max(1, history.length - 20); i < history.length; i++) steps.push(Math.abs(history[i]! - history[i - 1]!));
  if (!steps.length) return false;
  const avg = steps.reduce((a, b) => a + b, 0) / steps.length;
  const last = Math.abs(history[history.length - 1]! - history[history.length - 2]!);
  return avg > 0 && last > 3 * avg;
}

/* ---------------- Meme analytics scorecards + virality ----------------
   The meme council passes the SAME kind of confluence gate as Forex,
   with meme-native factors. Established coins: trend, momentum,
   extension versus the mean (chasing a coin already +10% above its
   SMA20 rejects), volatility (average bar step), virality (Hype
   Scout's stored X/web research, fresh only) and the fixed meme
   risk-reward (20% target / 8% stop). Fresh PumpFun launches have no
   bar history, so their scorecard reads the launch tape instead:
   pair age, liquidity, 24h volume, 1h/6h momentum, last-hour buy/sell
   flow and virality. Same pass bar: zero hard rejects, score ≥ 4,
   at least 3 agreeing factors. Scorecards persist on meme_decisions. */

type ViralityHit = { symbol: string; name: string; tokenAddress: string; score: number; summary: string; sources: { title: string; url: string }[]; createdAt: Date };

const VIRALITY_FRESH_MS = 6 * 3_600_000;

async function loadVirality(ctx: Ctx): Promise<{ signals: ViralityHit[]; latestAt: Date | null }> {
  const db = ctx.db<typeof schema>();
  const rows = await db.select().from(schema.memeViralitySignals).orderBy(desc(schema.memeViralitySignals.id)).limit(24);
  const signals: ViralityHit[] = rows.map((r) => {
    let sources: { title: string; url: string }[] = [];
    try { sources = JSON.parse(r.sourcesJson) as { title: string; url: string }[]; } catch { sources = []; }
    return { symbol: r.symbol, name: r.name, tokenAddress: r.tokenAddress, score: r.score, summary: r.summary, sources, createdAt: r.createdAt };
  });
  return { signals, latestAt: rows[0]?.createdAt ?? null };
}

/* Hype Scout's research loop: a background agent task reads X and the
   web for tokens going viral RIGHT NOW and writes back only what it
   actually found — with source URLs — through saveViralitySignals.
   Spawned at most every ~30 minutes (and only when the stored research
   is stale), or on demand from the Meme Virality panel. If the research
   finds nothing genuinely viral it saves an empty list; the council
   then simply has no virality factor, which is the honest state. */
const VIRALITY_TASK_MESSAGE = [
  "You are Hype Scout, the virality researcher for a meme-coin paper-trading desk (Meme Server only — this has nothing to do with Forex).",
  "Research which meme coins / tokens are going viral RIGHT NOW on X (Twitter) and across the web: trending meme coins, viral token launches, tokens dominating crypto social attention in the last few hours. Use web search and open the pages you cite — X posts, DexScreener / CoinGecko trending pages, crypto news and community sources all count when you actually read them.",
  "For each genuinely viral token (at most 8, fewest is fine — quality over count) report: symbol, name, tokenAddress (the Solana mint address if it is a Solana / PumpFun token and you can verify it from a source, otherwise an empty string), score (0-100 virality: breadth + freshness + velocity of attention, not price), summary (1-2 sentences grounded in what the sources actually say), and sources (the real pages you read, with their exact URLs).",
  "Hard rules: never invent a token, a trend, a number or a source. If a claim has no source you opened, leave the token out. If nothing is genuinely viral right now, save an empty signals list. Price pumps alone are not virality — you are measuring social attention.",
  "Save your findings by calling the saveViralitySignals action with { signals: [...] } exactly as specified.",
].join("\n");

let lastViralitySpawnAt = 0;

async function maybeSpawnViralityResearch(ctx: Ctx, force = false): Promise<boolean> {
  const now = Date.now();
  if (!force && now - lastViralitySpawnAt < 30 * 60_000) return false;
  if (!force) {
    const { latestAt } = await loadVirality(ctx).catch(() => ({ latestAt: null as Date | null }));
    if (latestAt && now - latestAt.getTime() < 45 * 60_000) return false;
  }
  // §25 R24-5 / §27 R25-5: no research spawn while the meme server
  // (or the platform) is frozen. The spawn mints the binding
  // saveViralitySignals checks, and a spawn made while frozen would
  // mint a live binding under a frozen council and (once the 2h
  // window is consumed post-release) could steer the next trade
  // with research gathered under the freeze. The local freeze read
  // below is a fast path; the binding enforcement is the
  // executeMutation leg (virality_spawn_record), which refuses a
  // frozen spawn in-transaction. Fail closed on a freeze-read
  // error: no spawn, no binding.
  try {
    const db = ctx.db<typeof schema>();
    const freeze = await readFreezeStateStandalone(rawMutationClient(db));
    if (effectiveFrozen(freeze, "meme")) return false;
  } catch {
    return false;
  }
  lastViralitySpawnAt = now;
  try {
    const res = await ctx.agent.spawnTask(VIRALITY_TASK_MESSAGE, { expectsAction: "saveViralitySignals", dedupeKey: "meme-virality-research" });
    if (!res.ok) return false;
    // §12 P2 (B-07): record the spawn server-side. This row IS the
    // binding saveViralitySignals checks: a virality write is accepted
    // only while an unconsumed spawn younger than 2h exists. The
    // dedupeKey is spawn metadata the SDK does not pass into the
    // action's args, so a caller-supplied dedupeKey is never trusted
    // as authority — the server-recorded spawn is.
    // §27 R25-5: the spawn-row insert is routed through
    // executeMutation (virality_spawn_record, administrative,
    // callerProof(ctx)) so the freeze/authority leg runs before a
    // binding is minted. The local readFreezeStateStandalone check
    // above stays as a fast path; the service leg is the binding
    // enforcement — a frozen spawn is refused in-transaction and no
    // binding is minted. Spawn accepted but unrecorded: fail closed,
    // do not let the write through on a missing binding.
    try {
      const db = ctx.db<typeof schema>();
      const spawn = await executeMutation(rawMutationClient(db), {
        actor: auditActor(ctx).actor,
        caller: callerProof(ctx, { binding: { inventoryId: "virality_spawn_record", client: rawMutationClient(db) } }),
        action: "virality_spawn_recorded",
        entity: "virality_research_spawns",
        entityId: null,
        beforeJson: JSON.stringify(null),
        afterJson: JSON.stringify({ dedupeKey: "meme-virality-research" }),
        mutationClass: "administrative",
        freezeScope: "meme",
        inventoryId: "virality_spawn_record",
        mutate: async (tx) => {
          await tx.execute({
            sql: "INSERT INTO virality_research_spawns (dedupe_key, spawned_at, created_at) VALUES (?,?,?)",
            args: ["meme-virality-research", Date.now(), Date.now()],
          });
        },
      });
      if (!spawn.ok) return false;
    } catch {
      return false;
    }
    return true;
  } catch {
    return false;
  }
}

function viralityFor(signals: ViralityHit[], symbol: string, tokenAddress: string): ViralityHit | null {
  const now = Date.now();
  const fresh = signals.filter((s) => now - s.createdAt.getTime() < VIRALITY_FRESH_MS);
  if (tokenAddress) {
    const byAddr = fresh.find((s) => s.tokenAddress && s.tokenAddress === tokenAddress);
    if (byAddr) return byAddr;
  }
  return fresh.find((s) => s.symbol.toUpperCase() === symbol.toUpperCase()) ?? null;
}

function viralityFactor(viral: ViralityHit | null, direction: "buy" | "sell"): SetupFactor {
  if (!viral) return { key: "virality", label: "Virality (X / web)", score: 0, detail: "No fresh virality research flags this token — Hype Scout's latest X/web scan doesn't name it", status: "neutral" };
  const raw = viral.score >= 70 ? 2 : viral.score >= 50 ? 1 : 0;
  const ageH = Math.max(0, (Date.now() - viral.createdAt.getTime()) / 3_600_000);
  return {
    key: "virality", label: "Virality (X / web)", score: raw * (direction === "buy" ? 1 : -1),
    detail: `Hype Scout research (${ageH < 1 ? `${Math.max(1, Math.round(ageH * 60))}m` : `${ageH.toFixed(1)}h`} old) scores ${viral.symbol} ${viral.score.toFixed(0)}/100 viral — ${viral.summary.slice(0, 160)}`,
    status: raw > 0 ? (direction === "buy" ? "pass" : "fail") : "neutral",
  };
}

function analyzeMemeCoin(symbol: string, st: PairState, direction: "buy" | "sell", viral: ViralityHit | null, stopPct: number, targetPct: number): SetupCard {
  const h = st.history;
  const price = st.price;
  const dir = direction === "buy" ? 1 : -1;
  const fast = sma(h, 5);
  const slow = sma(h, 20);
  const slowPrev = h.length > 30 ? sma(h.slice(0, -10), 20) : slow;
  const factors: SetupFactor[] = [];
  const rejects: string[] = [];

  let trendRaw = 0;
  if (fast > slow && slow >= slowPrev) trendRaw = fast > slow * 1.005 ? 2 : 1;
  else if (fast < slow && slow <= slowPrev) trendRaw = fast < slow * 0.995 ? -2 : -1;
  else if (fast > slow) trendRaw = 1;
  else if (fast < slow) trendRaw = -1;
  factors.push({
    key: "trend", label: "Trend", score: trendRaw * dir,
    detail: `SMA5 ${fast.toPrecision(4)} vs SMA20 ${slow.toPrecision(4)} — ${trendRaw > 0 ? "uptrend" : trendRaw < 0 ? "downtrend" : "flat"}`,
    status: trendRaw * dir > 0 ? "pass" : trendRaw * dir < 0 ? "fail" : "neutral",
  });

  const steps: number[] = [];
  for (let i = Math.max(1, h.length - 20); i < h.length; i++) steps.push(Math.abs(h[i]! - h[i - 1]!) / h[i - 1]!);
  const avgStepPct = steps.length ? (steps.reduce((a, b) => a + b, 0) / steps.length) * 100 : 0;
  const momPct = (h[h.length - 10] ?? price) > 0 ? ((price - (h[h.length - 10] ?? price)) / (h[h.length - 10] ?? price)) * 100 : 0;
  const momRaw = avgStepPct > 0 ? Math.max(-2, Math.min(2, Math.round(momPct / (avgStepPct * 3)))) : 0;
  factors.push({
    key: "momentum", label: "Momentum", score: momRaw * dir,
    detail: `10-bar momentum ${momPct >= 0 ? "+" : ""}${momPct.toFixed(2)}% against an average bar step of ${avgStepPct.toFixed(2)}%`,
    status: momRaw * dir > 0 ? "pass" : momRaw * dir < 0 ? "fail" : "neutral",
  });

  const devPct = slow > 0 ? ((price - slow) / slow) * 100 : 0;
  if (direction === "buy" && devPct > 10) rejects.push(`chasing — price is already ${devPct.toFixed(1)}% above its SMA20 mean`);
  if (direction === "sell" && devPct < -10) rejects.push(`shorting the hole — price is already ${Math.abs(devPct).toFixed(1)}% below its SMA20 mean`);
  const extAligned = direction === "buy" ? (devPct <= 6 ? (devPct > -2 ? 1 : 0) : -1) : (devPct >= -6 ? (devPct < 2 ? 1 : 0) : -1);
  factors.push({
    key: "extension", label: "Extension vs mean", score: extAligned,
    detail: `Price is ${devPct >= 0 ? "+" : ""}${devPct.toFixed(1)}% versus SMA20 — ${Math.abs(devPct) > 10 ? "stretched hard" : Math.abs(devPct) > 6 ? "extended" : "inside the normal band"}`,
    status: extAligned > 0 ? "pass" : extAligned < 0 ? "fail" : "neutral",
  });

  if (avgStepPct > 3.5) rejects.push(`bars too violent to enter — average step ${avgStepPct.toFixed(2)}% makes the ${stopPct}% stop meaningless`);
  factors.push({
    key: "volatility", label: "Volatility", score: 0,
    detail: `Average recent bar step ${avgStepPct.toFixed(2)}% vs the ${stopPct}% meme stop`,
    status: avgStepPct > 3.5 ? "fail" : "pass",
  });

  factors.push(viralityFactor(viral, direction));

  const rr = stopPct > 0 ? targetPct / stopPct : 0;
  factors.push({
    key: "risk_reward", label: "Risk-reward", score: rr >= 2 ? 1 : 0,
    detail: `Target ${targetPct}% ÷ stop ${stopPct}% = ${rr.toFixed(2)}:1`,
    status: rr >= 2 ? "pass" : "neutral",
  });

  return finishSetup(symbol, direction, factors, rejects, 8, 3);
}

function analyzeLaunch(l: PumpLaunch, direction: "buy" | "sell", viral: ViralityHit | null): SetupCard {
  const dir = direction === "buy" ? 1 : -1;
  const factors: SetupFactor[] = [];
  const rejects: string[] = [];
  const ageMs = launchAgeMs(l);
  const ageH = ageMs != null ? ageMs / 3_600_000 : null;
  const ageScore = ageH != null && ageH <= 2 ? 1 : 0;
  factors.push({
    key: "age", label: "Pair age", score: ageScore,
    detail: ageH == null ? "Pair age unknown" : ageH < 1 ? `Pair is ${Math.max(1, Math.round((ageMs ?? 0) / 60_000))} minutes old — peak launch window` : `Pair is ${ageH.toFixed(1)} hours old${ageH <= 24 ? " — still inside the 24h new-pair window" : ""}`,
    status: ageScore > 0 ? "pass" : "neutral",
  });

  const liq = l.liquidityUsd ?? 0;
  const liqScore = liq >= 100_000 ? 2 : liq >= 25_000 ? 1 : 0;
  factors.push({
    key: "liquidity", label: "Liquidity", score: liqScore,
    detail: `Liquidity $${Math.round(liq).toLocaleString("en-US")} on DexScreener${liq < 25_000 ? " — thin; the stricter new-pair caps apply" : ""}`,
    status: liqScore > 0 ? "pass" : "neutral",
  });

  const vol = l.volume24h ?? 0;
  const volScore = vol >= 100_000 ? 1 : 0;
  factors.push({
    key: "volume", label: "Volume 24h", score: volScore,
    detail: `24h volume $${Math.round(vol).toLocaleString("en-US")}`,
    status: volScore > 0 ? "pass" : "neutral",
  });

  const h1 = l.priceChangeH1;
  const h6 = l.priceChangeH6;
  let momRaw = 0;
  if (h1 != null) {
    if (h1 >= 8 && h1 <= 45) momRaw = 2;
    else if (h1 > 45 && h1 <= 80) momRaw = 1;
    else if (h1 < -10) momRaw = -2;
    else if (h1 < -3) momRaw = -1;
    else if (h1 > 3) momRaw = 1;
  }
  if (h1 != null && h6 != null && Math.sign(h6) === Math.sign(h1) && momRaw !== 0) momRaw = Math.max(-2, Math.min(2, momRaw + Math.sign(momRaw)));
  factors.push({
    key: "momentum", label: "Launch momentum", score: momRaw * dir,
    detail: `1h ${h1 != null ? `${h1 >= 0 ? "+" : ""}${h1.toFixed(1)}%` : "n/a"} · 6h ${h6 != null ? `${h6 >= 0 ? "+" : ""}${h6.toFixed(1)}%` : "n/a"} (DexScreener tape)`,
    status: momRaw * dir > 0 ? "pass" : momRaw * dir < 0 ? "fail" : "neutral",
  });

  const buys = l.buysH1 ?? 0;
  const sells = l.sellsH1 ?? 0;
  const flowRatio = sells > 0 ? buys / sells : buys > 0 ? 99 : 1;
  if (direction === "buy" && sells >= 2 * Math.max(1, buys)) rejects.push(`sell pressure is dominating the launch tape — ${sells} sells vs ${buys} buys in the last hour`);
  if (direction === "sell" && buys >= 2 * Math.max(1, sells)) rejects.push(`buy pressure is dominating the launch tape — ${buys} buys vs ${sells} sells in the last hour`);
  const flowScore = flowRatio >= 1.3 ? 1 : flowRatio <= 0.77 ? -1 : 0;
  factors.push({
    key: "flow", label: "Buy / sell flow (1h)", score: flowScore * dir,
    detail: `${buys} buys vs ${sells} sells in the last hour on DexScreener`,
    status: flowScore * dir > 0 ? "pass" : flowScore * dir < 0 ? "fail" : "neutral",
  });

  factors.push(viralityFactor(viral, direction));

  const rr = LAUNCH_STOP_PCT > 0 ? LAUNCH_TARGET_PCT / LAUNCH_STOP_PCT : 0;
  factors.push({
    key: "risk_reward", label: "Risk-reward (new-pair)", score: rr >= 2 ? 1 : 0,
    detail: `Target ${LAUNCH_TARGET_PCT}% ÷ stop ${LAUNCH_STOP_PCT}% = ${rr.toFixed(2)}:1, half risk fraction, $${LAUNCH_MAX_NOTIONAL_USD} hard cap`,
    status: rr >= 2 ? "pass" : "neutral",
  });

  return finishSetup(l.symbol || "NEW PAIR", direction, factors, rejects, 10, 3);
}

/* Analytics exit for an established-coin meme position: the trend
   flipped against the trade with momentum confirming. Launch positions
   keep their wider % stop/target plus the launch-collapse exit in
   tickMeme. SL/TP always still apply. */
function memeExitReason(pos: { coin: string; direction: "buy" | "sell" }, st: PairState): string | null {
  const h = st.history;
  if (h.length < 22) return null;
  const fast = sma(h, 5);
  const slow = sma(h, 20);
  const momPct = (h[h.length - 10] ?? st.price) > 0 ? ((st.price - (h[h.length - 10] ?? st.price)) / (h[h.length - 10] ?? st.price)) * 100 : 0;
  if (pos.direction === "buy" && fast < slow && momPct < 0) return "Analytics exit — meme trend flipped against the long (SMA5 under SMA20, momentum negative)";
  if (pos.direction === "sell" && fast > slow && momPct > 0) return "Analytics exit — meme trend flipped against the short (SMA5 over SMA20, momentum positive)";
  return null;
}

/* ---------------- Meme AI brains — OWN endpoint + credential reference ----------------
   T-11: each Meme agent reasons through ITS OWN endpoint and credential
   reference (meme_agents.endpoint_url / credential_ref, resolved through
   the vault). The v1.18 sharing of the Forex NVIDIA key is deleted — Meme
   never reads the Forex agents table for credentials. Each meme agent gets
   its own role/strategy brief and the coin's real context. Every call — or
   rule fallback — is recorded in meme_ai_decisions (meme-server only). If
   no Meme endpoint/ref is saved, or the endpoint fails, the vote falls back
   to the meme rule signal and is labelled RULE FALLBACK, never dressed up
   as AI. */

type MemeAgentRow = typeof schema.memeAgents.$inferSelect;

const MEME_ROLE_BRIEFS: Record<string, string> = {
  "Moonshot": "You are Moonshot, the Meme Chief. You chair the meme council and make the final call. Judge meme momentum honestly: is this surge real and tradeable with the stated percentage stop and target, or is it exhausted hype? Commit to the direction you would actually execute, or hold.",
  "Degen Scout": "You are Degen Scout, the Breakout Scanner for meme coins. Judge only whether this coin is breaking out of its recent range right now or setting up a fresh surge. Favour decisive range breaks with follow-through; otherwise hold. Do not chase a move that already ripped far beyond the range.",
  "Dip Sniper": "You are Dip Sniper, the Dip Buyer for meme coins. Judge only the stretch versus the mean: buy genuine oversold dips that are stabilising, fade exhausted rips far above the mean, otherwise hold and stay patient. Never catch a falling knife that is still accelerating down.",
  "Vol Shield": "You are Vol Shield, the Volatility Guardian for meme coins. Judge ONLY the risk: current meme daily-loss and drawdown usage, recent bar volatility versus the percentage stop, and open meme exposure. Be calibrated, not paranoid: low risk usage (under ~25% of caps) with a sane stop is NORMAL meme trading — approve those by voting with the proposed direction. Reserve opposition for genuinely dangerous setups: risk usage above half a cap, volatility that makes the stop meaningless, or exposure already at its limits. Your veto is a real weapon; spending it on everything makes it worthless.",
  "Hype Scout": "You are Hype Scout, the Virality Researcher for meme coins. You judge only social momentum: whether this token is genuinely going viral on X and the web right now, per the research context given to you. Manufactured hype, a single loud account, or stale trends are not virality — hold unless the research shows broad, fresh, multi-source attention.",
};

const memeAiCache = new Map<string, { at: number; v: AiVote }>();

async function callMemeAiBrain(
  ctx: Ctx,
  agent: MemeAgentRow,
  coin: string,
  st: PairState,
  status: MemeRiskStatus,
  risk: Awaited<ReturnType<typeof ensureMemeRisk>>,
  candidate: "buy" | "sell" | null,
  staggerMs = 0,
  learningContext = "",
  setupContext = "",
): Promise<AiVote> {
  const ruleVote = memeSignalFor(agent.strategy, st.history, st.price) ?? "hold";
  // T-11: Meme resolves ONLY its own endpoint + credential reference.
  // The v1.18 sharing of the Forex NVIDIA key (getForexBrainCredentials)
  // is deleted — a Meme agent with no endpoint/ref has no brain
  // credentials and votes fallback until the owner configures it.
  let creds: { endpointUrl: string; apiKey: string } | null;
  try {
    creds = await resolveMemeBrainCredentials(agent);
  } catch (err) {
    return { vote: ruleVote, confidence: 50, reasoning: `Credential vault unavailable (${err instanceof Error ? err.message : "resolution failed"}) — meme rule signal used.`, source: "fallback", model: "" };
  }
  if (!creds) {
    return { vote: ruleVote, confidence: 50, reasoning: "No Meme endpoint/credential reference saved for this agent — meme rule signal used.", source: "fallback", model: "" };
  }
  const cacheKey = `meme:${agent.id}:${coin}`;
  const cached = memeAiCache.get(cacheKey);
  if (cached && Date.now() - cached.at < (cached.v.source === "nvidia" ? AI_CACHE_MS : AI_FALLBACK_CACHE_MS)) return cached.v;
  if (staggerMs > 0) await sleep(staggerMs);
  const cfg = memeCfgOf(coin);
  const price = st.price;
  const changePct = st.open ? ((price - st.open) / st.open) * 100 : 0;
  const fast = sma(st.history, 5);
  const slow = sma(st.history, 20);
  const steps: number[] = [];
  for (let i = Math.max(1, st.history.length - 20); i < st.history.length; i++) steps.push(Math.abs(st.history[i]! - st.history[i - 1]!) / st.history[i - 1]!);
  const avgStepPct = steps.length ? (steps.reduce((a, b) => a + b, 0) / steps.length) * 100 : 0;
  const recent = st.history.slice(-12).map((v) => v.toPrecision(4)).join(", ");
  const model = FLEET_MODEL;
  const brief = MEME_ROLE_BRIEFS[agent.name] ?? `You are ${agent.name}, ${agent.role} on a meme-coin trading council (${agent.description}). Judge the setup on its merits and vote the direction you would trade, or hold.`;
  const prompt = [
    `${brief}`,
    ``,
    `Coin: ${coin} (${cfg.name}) · live price $${price.toPrecision(4)} · day change ${changePct >= 0 ? "+" : ""}${changePct.toFixed(2)}%`,
    `SMA5 ${fast.toPrecision(4)} vs SMA20 ${slow.toPrecision(4)} (${fast > slow ? "fast above slow — uptrend structure" : fast < slow ? "fast below slow — downtrend structure" : "averages flat"}) · deviation from SMA20 ${slow ? (((price - slow) / slow) * 100).toFixed(2) : "0.00"}%`,
    `Volatility: average recent bar move ≈ ${avgStepPct.toFixed(2)}% · meme stop ${risk.stopLossPct}% · meme target ${risk.takeProfitPct}%`,
    ...(setupContext ? [`ANALYTICS SCORECARD — the meme desk's measured confluence for the candidate direction (trend, momentum, extension, volatility, virality research, risk-reward). Entries need a passing scorecard; vote hold when the analytics disagree with the trade.`, setupContext] : []),
    `Recent closes (oldest→newest): ${recent}`,
    `Meme account risk: daily loss ${status.dailyLossUsedPct.toFixed(0)}% of cap used · drawdown ${status.drawdownUsedPct.toFixed(0)}% of limit used · ${status.openCount} meme positions open · meme equity $${status.equity.toFixed(0)} (separate $1,000 meme paper account — this is NOT Forex)`,
    ...(learningContext ? [`LEARNING MEMORY — your own real track record on the MEME server only, from closed meme trades only. Patterns that kept losing should make you more selective or hold; patterns that kept winning are the ones you have actually earned confidence in.`, learningContext] : []),
    `The meme rule engine's ${(STRATEGY_LABELS_SERVER[agent.strategy] ?? agent.strategy)} signal says: ${ruleVote.toUpperCase()}${candidate ? ` · the meme council is considering a ${candidate.toUpperCase()}` : ""}.`,
    ``,
    `Reply with ONLY a JSON object: {"vote":"buy"|"sell"|"hold","confidence":0-100,"reasoning":"one or two sentences, specific to the numbers above"}`,
  ].join("\n");
  const base = creds.endpointUrl.replace(/\/+$/, "");
  const requestBody = JSON.stringify({
    model,
    messages: [
      { role: "system", content: "You are a disciplined meme-coin trading analyst on a team council. You answer only with the requested JSON object — no markdown, no extra text." },
      { role: "user", content: prompt },
    ],
    temperature: 0.2,
    max_tokens: 400,
    ...(model.includes("nemotron") ? { chat_template_kwargs: { enable_thinking: false } } : {}),
  });
  let result: AiVote | null = null;
  let lastError: unknown = null;
  let attemptsMade = 0;
  for (let attempt = 0; attempt < AI_ATTEMPT_TIMEOUTS_MS.length; attempt++) {
    if (attempt > 0) await sleep(attempt * 1500 + aiJitterMs(`meme:${agent.id}:${coin}:${attempt}`, 1200));
    attemptsMade++;
    try {
      const res = await fetch(`${base}/chat/completions`, {
        method: "POST",
        headers: { "Content-Type": "application/json", Authorization: `Bearer ${creds.apiKey}` },
        body: requestBody,
        signal: AbortSignal.timeout(AI_ATTEMPT_TIMEOUTS_MS[attempt] ?? 30_000),
      });
      if (!res.ok) {
        const err = new Error(`endpoint ${res.status}`) as Error & { retryable?: boolean };
        err.retryable = res.status === 429 || res.status >= 500;
        throw err;
      }
      const json = (await res.json()) as { choices?: Array<{ message?: { content?: string } }> };
      const content = json.choices?.[0]?.message?.content ?? "";
      const match = content.match(/\{[\s\S]*\}/);
      if (!match) throw new Error("no JSON in reply");
      const parsed = JSON.parse(match[0]) as { vote?: string; confidence?: unknown; reasoning?: string };
      const vote = parsed.vote === "buy" || parsed.vote === "sell" ? parsed.vote : "hold";
      const confidence = typeof parsed.confidence === "number" ? Math.min(100, Math.max(0, Math.round(parsed.confidence))) : 50;
      const reasoning = (parsed.reasoning ?? "").toString().slice(0, 400) || "No reasoning returned.";
      result = { vote, confidence, reasoning, source: "nvidia", model };
      break;
    } catch (e) {
      lastError = e;
      if ((e as { retryable?: boolean }).retryable === false) break;
    }
  }
  if (!result) {
    result = { vote: ruleVote, confidence: 40, reasoning: `AI endpoint unreachable after ${attemptsMade} attempt${attemptsMade === 1 ? "" : "s"} (${lastError instanceof Error ? lastError.message : "error"}) — meme rule signal used instead.`, source: "fallback", model };
  }
  memeAiCache.set(cacheKey, { at: Date.now(), v: result });
  const db = ctx.db<typeof schema>();
  await db.insert(schema.memeAiDecisions).values({
    agentId: agent.id, agentName: agent.name.slice(0, 128), role: agent.role.slice(0, 128), coin: coin.slice(0, 64), vote: result.vote, confidence: Math.min(100, Math.max(0, result.confidence)),
    reasoning: result.reasoning.slice(0, 500), modelName: result.model.slice(0, 128), source: result.source === "research" ? "fallback" : result.source,
  });
  const countRows = await db.select({ id: schema.memeAiDecisions.id }).from(schema.memeAiDecisions).orderBy(desc(schema.memeAiDecisions.id)).limit(301);
  if (countRows.length > 300) {
    const cutoff = countRows[countRows.length - 1]?.id;
    if (cutoff != null) {
      const old = await db.select({ id: schema.memeAiDecisions.id }).from(schema.memeAiDecisions);
      for (const r of old) if (r.id < cutoff) await db.delete(schema.memeAiDecisions).where(eq(schema.memeAiDecisions.id, r.id));
    }
  }
  return result;
}

/* The meme brains on a FRESH PAIR: same NVIDIA endpoint/key/model as
   everywhere else, same per-agent role briefs, but the context is the
   launch tape DexScreener actually reports — pair age, live price,
   liquidity, 24h volume, 1h/6h price change and the last hour's buy/sell
   counts — plus the stricter new-pair risk profile. There is no bar
   history for a minutes-old pair and none is invented. Votes record in
   meme_ai_decisions under the launch's symbol, exactly like established
   coins. Falls back to the launch rule signal, labelled as such. */
async function callMemeLaunchAiBrain(
  ctx: Ctx,
  agent: MemeAgentRow,
  launch: PumpLaunch,
  status: MemeRiskStatus,
  risk: Awaited<ReturnType<typeof ensureMemeRisk>>,
  candidate: "buy" | "sell" | null,
  staggerMs = 0,
  learningContext = "",
  setupContext = "",
): Promise<AiVote> {
  const ruleVote = launchSignalFor(agent.strategy, launch) ?? "hold";
  // T-11: Meme launch votes use the agent's OWN endpoint + credential
  // reference, never the Forex key.
  let creds: { endpointUrl: string; apiKey: string } | null;
  try {
    creds = await resolveMemeBrainCredentials(agent);
  } catch (err) {
    return { vote: ruleVote, confidence: 50, reasoning: `Credential vault unavailable (${err instanceof Error ? err.message : "resolution failed"}) — meme launch rule signal used.`, source: "fallback", model: "" };
  }
  if (!creds) {
    return { vote: ruleVote, confidence: 50, reasoning: "No Meme endpoint/credential reference saved for this agent — meme launch rule signal used.", source: "fallback", model: "" };
  }
  const cacheKey = `meme-launch:${agent.id}:${launch.address}`;
  const cached = memeAiCache.get(cacheKey);
  if (cached && Date.now() - cached.at < (cached.v.source === "nvidia" ? AI_CACHE_MS : AI_FALLBACK_CACHE_MS)) return cached.v;
  if (staggerMs > 0) await sleep(staggerMs);
  const ageMs = launchAgeMs(launch);
  const ageText = ageMs == null ? "age unknown" : ageMs < 3_600_000 ? `${Math.max(1, Math.round(ageMs / 60_000))} minutes old` : `${(ageMs / 3_600_000).toFixed(1)} hours old`;
  const price = launch.priceUsd ?? 0;
  const model = FLEET_MODEL;
  const brief = MEME_ROLE_BRIEFS[agent.name] ?? `You are ${agent.name}, ${agent.role} on a meme-coin trading council (${agent.description}). Judge the setup on its merits and vote the direction you would trade, or hold.`;
  const prompt = [
    `${brief}`,
    ``,
    `This is a BRAND-NEW PumpFun pair — the meme team's first priority, ahead of the established coins. Judge it as a fresh launch: most new pairs die fast, so only back real momentum with real liquidity behind it.`,
    `Token: ${launch.symbol || "?"} (${launch.name || "unnamed"}) · Solana mint ${launch.address.slice(0, 6)}…${launch.address.slice(-4)} (PumpFun) · pair ${ageText}`,
    `Live price $${price.toPrecision(4)} · liquidity $${Math.round(launch.liquidityUsd ?? 0).toLocaleString("en-US")} · 24h volume $${Math.round(launch.volume24h ?? 0).toLocaleString("en-US")}`,
    `Momentum (DexScreener): 1h change ${launch.priceChangeH1 != null ? `${launch.priceChangeH1 >= 0 ? "+" : ""}${launch.priceChangeH1.toFixed(1)}%` : "n/a"} · 6h change ${launch.priceChangeH6 != null ? `${launch.priceChangeH6 >= 0 ? "+" : ""}${launch.priceChangeH6.toFixed(1)}%` : "n/a"} · last-hour trades: ${launch.buysH1 ?? "?"} buys vs ${launch.sellsH1 ?? "?"} sells`,
    `New-pair risk profile (stricter than established coins): half the normal meme risk fraction (${(risk.riskPctPerTrade * LAUNCH_RISK_FRACTION).toFixed(2)}% of equity), hard $${LAUNCH_MAX_NOTIONAL_USD} notional cap, ${LAUNCH_STOP_PCT}% stop / ${LAUNCH_TARGET_PCT}% target.`,
    ...(setupContext ? [`ANALYTICS SCORECARD — the meme desk's measured confluence for this launch (age, liquidity, volume, momentum, buy/sell flow, virality research, risk-reward). Entries need a passing scorecard; vote hold when the analytics disagree.`, setupContext] : []),
    `Meme account risk: daily loss ${status.dailyLossUsedPct.toFixed(0)}% of cap used · drawdown ${status.drawdownUsedPct.toFixed(0)}% of limit used · ${status.openCount} meme positions open · meme equity $${status.equity.toFixed(0)} (separate $1,000 meme paper account — this is NOT Forex)`,
    ...(learningContext ? [`LEARNING MEMORY — your own real track record on brand-new PumpFun pairs, from closed meme launch trades only. Launches that kept losing should make you more selective or hold; launch patterns that kept winning are the ones you have earned confidence in.`, learningContext] : []),
    `The meme launch rule engine's ${(STRATEGY_LABELS_SERVER[agent.strategy] ?? agent.strategy)} signal says: ${ruleVote.toUpperCase()}${candidate ? ` · the meme council is considering a ${candidate.toUpperCase()}` : ""}.`,
    ``,
    `Reply with ONLY a JSON object: {"vote":"buy"|"sell"|"hold","confidence":0-100,"reasoning":"one or two sentences, specific to the numbers above"}`,
  ].join("\n");
  const base = creds.endpointUrl.replace(/\/+$/, "");
  const requestBody = JSON.stringify({
    model,
    messages: [
      { role: "system", content: "You are a disciplined meme-coin trading analyst on a team council, specialising in brand-new token launches. You answer only with the requested JSON object — no markdown, no extra text." },
      { role: "user", content: prompt },
    ],
    temperature: 0.2,
    max_tokens: 400,
    ...(model.includes("nemotron") ? { chat_template_kwargs: { enable_thinking: false } } : {}),
  });
  let result: AiVote | null = null;
  let lastError: unknown = null;
  let attemptsMade = 0;
  for (let attempt = 0; attempt < AI_ATTEMPT_TIMEOUTS_MS.length; attempt++) {
    if (attempt > 0) await sleep(attempt * 1500 + aiJitterMs(`meme-launch:${agent.id}:${launch.address}:${attempt}`, 1200));
    attemptsMade++;
    try {
      const res = await fetch(`${base}/chat/completions`, {
        method: "POST",
        headers: { "Content-Type": "application/json", Authorization: `Bearer ${creds.apiKey}` },
        body: requestBody,
        signal: AbortSignal.timeout(AI_ATTEMPT_TIMEOUTS_MS[attempt] ?? 30_000),
      });
      if (!res.ok) {
        const err = new Error(`endpoint ${res.status}`) as Error & { retryable?: boolean };
        err.retryable = res.status === 429 || res.status >= 500;
        throw err;
      }
      const json = (await res.json()) as { choices?: Array<{ message?: { content?: string } }> };
      const content = json.choices?.[0]?.message?.content ?? "";
      const match = content.match(/\{[\s\S]*\}/);
      if (!match) throw new Error("no JSON in reply");
      const parsed = JSON.parse(match[0]) as { vote?: string; confidence?: unknown; reasoning?: string };
      const vote = parsed.vote === "buy" || parsed.vote === "sell" ? parsed.vote : "hold";
      const confidence = typeof parsed.confidence === "number" ? Math.min(100, Math.max(0, Math.round(parsed.confidence))) : 50;
      const reasoning = (parsed.reasoning ?? "").toString().slice(0, 400) || "No reasoning returned.";
      result = { vote, confidence, reasoning, source: "nvidia", model };
      break;
    } catch (e) {
      lastError = e;
      if ((e as { retryable?: boolean }).retryable === false) break;
    }
  }
  if (!result) {
    result = { vote: ruleVote, confidence: 40, reasoning: `AI endpoint unreachable after ${attemptsMade} attempt${attemptsMade === 1 ? "" : "s"} (${lastError instanceof Error ? lastError.message : "error"}) — meme launch rule signal used instead.`, source: "fallback", model };
  }
  memeAiCache.set(cacheKey, { at: Date.now(), v: result });
  const db = ctx.db<typeof schema>();
  await db.insert(schema.memeAiDecisions).values({
    agentId: agent.id, agentName: agent.name.slice(0, 128), role: agent.role.slice(0, 128), coin: (launch.symbol || launch.address.slice(0, 8)).slice(0, 64), vote: result.vote, confidence: Math.min(100, Math.max(0, result.confidence)),
    reasoning: result.reasoning.slice(0, 500), modelName: result.model.slice(0, 128), source: result.source === "research" ? "fallback" : result.source,
  });
  return result;
}

async function activeMemeTrial(ctx: Ctx) {
  const db = ctx.db<typeof schema>();
  const rows = await db.select().from(schema.memeTrials).where(eq(schema.memeTrials.status, "active")).orderBy(desc(schema.memeTrials.id)).limit(1);
  return rows[0] ?? null;
}

async function assertNoMemeTrialLock(ctx: Ctx, what: string) {
  const trial = await activeMemeTrial(ctx);
  if (trial) throw new Error(`Meme proof trial "${trial.label}" is running until ${trial.endsAt.toISOString().slice(0, 10)} — ${what} is locked so the meme forward test stays honest. End the meme trial first (that fails it).`);
}

/* ---------------- Learning / memory — Meme (separate from Forex) ----------------
   The same honest loop as Forex, run ENTIRELY on meme tables: a lesson
   is written per meme agent per closed MEME trade, from that trade's
   real meme council votes (meme_decisions) and real entry → close move.
   Patterns are per meme agent + strategy + coin + direction; fresh
   PumpFun launches share one NEW_PAIR pattern bucket per strategy +
   direction (each launch's symbol is unique, so per-symbol stats could
   never accumulate — the learnable pattern is how the agent plays new
   pairs). Only endorsed trades (the agent voted the way the trade went)
   count toward a pattern's win rate. Weights, prompt memory and HOLD
   downgrades work exactly like Forex. Forex lessons are never read here
   and meme lessons are never read by the Forex council. */

const memePatternSymbol = (coin: string, tokenAddress: string) => (tokenAddress ? "NEW_PAIR" : coin);
const memePatternKey = (strategy: string, symbol: string, direction: string) => `${strategy}|${symbol}|${direction}`;
const memePatternLabel = (strategy: string, symbol: string, direction: string) => `${strategy ? strategy.replace(/_/g, " ") : "meme council"} · ${symbol === "NEW_PAIR" ? "New pairs (PumpFun)" : symbol} · ${direction.toUpperCase()}`;

async function backfillMemeLessons(ctx: Ctx): Promise<void> {
  if (!(await frozenLearningServers(ctx)).has("meme")) await backfillLessons(ctx.db<typeof schema>(), "meme");
}

type MemeAgentLearning = { byDirection: Record<"buy" | "sell", PatternStat>; contextFor: (dir: "buy" | "sell") => string };

async function memeLearningFor(ctx: Ctx, agent: MemeAgentRow, symbol: string): Promise<MemeAgentLearning> {
  const db = ctx.db<typeof schema>();
  const rows = await db.select().from(schema.memeAgentLessons).where(eq(schema.memeAgentLessons.agentId, agent.id)).orderBy(desc(schema.memeAgentLessons.id)).limit(300);
  const endorsed = rows.filter((r) => r.agentVote === r.direction);
  const mk = (dir: "buy" | "sell") => patternStatFromLessons(
    memePatternKey(agent.strategy, symbol, dir), memePatternLabel(agent.strategy, symbol, dir), symbol, dir, agent.strategy,
    endorsed.filter((r) => r.patternKey === memePatternKey(agent.strategy, symbol, dir)),
  );
  const byDirection = { buy: mk("buy"), sell: mk("sell") };
  return {
    byDirection,
    contextFor: (dir) => {
      const s = byDirection[dir];
      if (s.trades === 0) return `On ${s.patternLabel} you have no closed endorsed meme trades yet — no track record to lean on either way.`;
      const latestForSymbol = rows.find((r) => memePatternSymbol(r.coin, r.tokenAddress) === symbol);
      return `On ${s.patternLabel} your endorsed record is ${s.wins}W–${s.losses}L (${s.winRate.toFixed(0)}% win, net ${s.totalPnl >= 0 ? "+" : ""}$${s.totalPnl.toFixed(2)} across ${s.trades} closed meme trades). Recorded status: ${s.status.replace("_", " ")} (recorded weight ${s.weight}× — frozen at 1.0 for voting, Gate A9).${latestForSymbol ? ` Your latest lesson here: ${latestForSymbol.lesson}` : ""}`;
    },
  };
}

/* Exported for the Section 11C end-to-end agent verification tests
   (tests/section11c-e2e.test.ts) — same seam rationale as runCouncil
   above. Exporting changes no runtime behaviour: runMemeCouncil is
   still only called from tickMeme. */
export async function runMemeCouncil(ctx: Ctx, market: MemeMarketData, status: MemeRiskStatus, pump: PumpCache): Promise<number> {
  const db = ctx.db<typeof schema>();
  // Learning first (meme tables only): every settled meme trade becomes
  // memory before this council votes.
  try { await backfillMemeLessons(ctx); } catch { /* learning must never block the meme council */ }
  const acct = await ensureMemeAccount(ctx);
  if (acct.killSwitch === 1) return 0;
  const risk = await ensureMemeRisk(ctx);
  if (status.breached) return 0;
  const team = (await ensureMemeAgents(ctx)).filter((a) => a.status === "running");
  if (team.length < 2) return 0;
  const chief = team.find((a) => a.role.toLowerCase().includes("chief")) ?? team[0]!;
  const guard = team.find((a) => a.strategy === "volatility_guard");
  const openRows = await db.select().from(schema.memePositions).where(eq(schema.memePositions.status, "open"));
  // Hype Scout's stored X/web virality research (fresh hits only are
  // matched per candidate) — the council's virality confluence factor.
  const virality = await loadVirality(ctx).catch(() => ({ signals: [] as ViralityHit[], latestAt: null }));
  let opened = 0;

  /* One deliberation, shared by fresh launches and established coins:
     every voter gets a real NVIDIA call (same endpoint/key/model as
     Forex, its own meme role brief), staggered, raced against the 60s
     council deadline; a late call counts as a rule fallback for this
     vote and its reply is still recorded when it lands. Consensus,
     Vol Shield vetoes and chief approval work identically for both
     lists — only the signals, the tape-veto test and the risk profile
     differ, and those arrive as candidate parameters. */
  type Candidate = {
    coin: string; // symbol recorded in meme_decisions / meme_positions
    tokenAddress: string; // "" for established coins, the Solana mint for launches
    display: string; // subject used in decision reason text
    voters: MemeAgentRow[];
    ruleSignals: ("buy" | "sell" | null)[];
    aiVote: (agent: MemeAgentRow, i: number, candidate: "buy" | "sell", learningContext: string, setupContext: string) => Promise<AiVote>;
    viral: ViralityHit | null; // fresh Hype Scout research matching this candidate
    setupFor: (direction: "buy" | "sell") => SetupCard;
    violentReason: string | null; // precomputed tape-violence veto text
    price: number;
    priceQuote: QuoteProvenance; // T-05: the quote this price came from
    stopPct: number; targetPct: number;
    riskFraction: number; // 1 established · LAUNCH_RISK_FRACTION for new pairs
    notionalCap: number;
  };

  const deliberate = async (cand: Candidate): Promise<boolean> => {
    const { voters, ruleSignals } = cand;
    const ruleBuys = ruleSignals.filter((v) => v === "buy").length;
    const ruleSells = ruleSignals.filter((v) => v === "sell").length;
    const candidate: "buy" | "sell" = ruleBuys >= ruleSells ? "buy" : "sell";
    // The meme analytics scorecard for the candidate direction — every
    // AI voter sees the measured confluence before it votes.
    const candidateSetup = cand.setupFor(candidate);
    const setupContext = [
      `Scorecard for ${candidate.toUpperCase()} ${cand.display}: ${candidateSetup.score}/${candidateSetup.maxScore} — ${candidateSetup.verdict.toUpperCase()}${candidateSetup.rejects.length ? ` · hard rejects: ${candidateSetup.rejects.join("; ")}` : ""}`,
      ...candidateSetup.factors.map((f) => `- ${f.label}: ${f.score > 0 ? "+" : ""}${f.score} — ${f.detail}`),
    ].join("\n");
    // Learning memory for this candidate (meme lessons only): launches
    // learn on the shared NEW_PAIR bucket, established coins per coin.
    const patternSymbol = memePatternSymbol(cand.coin, cand.tokenAddress);
    const learnings: MemeAgentLearning[] = [];
    for (const a of voters) {
      try { learnings.push(await memeLearningFor(ctx, a, patternSymbol)); }
      catch { learnings.push({ byDirection: { buy: patternStatFromLessons(memePatternKey(a.strategy, patternSymbol, "buy"), memePatternLabel(a.strategy, patternSymbol, "buy"), patternSymbol, "buy", a.strategy, []), sell: patternStatFromLessons(memePatternKey(a.strategy, patternSymbol, "sell"), memePatternLabel(a.strategy, patternSymbol, "sell"), patternSymbol, "sell", a.strategy, []) }, contextFor: () => "" }); }
    }
    const rawVotes = await Promise.all(voters.map((a, i) => {
      // Hype Scout never makes an AI call: its vote IS the stored X/web
      // virality research. It backs a token only when fresh research
      // scores it ≥ 60/100 viral; otherwise it holds. No research, no
      // vote — nothing is invented.
      if (a.strategy === "virality_scout") {
        const v = cand.viral;
        return Promise.resolve<AiVote>(v && v.score >= 60
          ? { vote: "buy", confidence: Math.round(v.score), reasoning: `Virality research (X / web): ${v.summary} Sources are listed in the Meme Virality panel.`, source: "research", model: "" }
          : { vote: "hold", confidence: v ? Math.round(v.score) : 30, reasoning: v ? `Virality research scores this token only ${v.score.toFixed(0)}/100 — not viral enough to back.` : "No fresh virality research flags this token — holding.", source: "research", model: "" });
      }
      const pending = cand.aiVote(a, i, candidate, learnings[i]?.contextFor(candidate) ?? "", setupContext);
      void pending.catch(() => undefined);
      let timer: ReturnType<typeof setTimeout> | undefined;
      const deadline = new Promise<AiVote>((resolve) => {
        timer = setTimeout(() => resolve({
          vote: ruleSignals[i] ?? "hold",
          confidence: 40,
          reasoning: "AI call ran past the meme council deadline — meme rule signal used for this vote; the late reply is recorded when it lands.",
          source: "fallback",
          model: FLEET_MODEL,
        }), COUNCIL_VOTE_DEADLINE_MS);
      });
      return Promise.race([pending, deadline]).finally(() => { if (timer) clearTimeout(timer); });
    }));
    // Apply learning exactly like Forex: re-weight / downgrade each cast
    // vote by that meme agent's real record on the pattern it voted for.
    const learningNotes: string[] = [];
    const voteWeights: number[] = [];
    const aiVotes: AiVote[] = rawVotes.map((v, i) => {
      if (v.vote !== "buy" && v.vote !== "sell") { voteWeights.push(1); return v; }
      const stat = learnings[i]!.byDirection[v.vote];
      const adj = applyLearningToVote(v, stat);
      voteWeights.push(adj.weight);
      if (adj.note) learningNotes.push(`${voters[i]!.name}: ${adj.note}`);
      return adj.vote;
    });
    const learningNote = learningNotes.length ? ` Learning adjusted this vote — ${learningNotes.join(" · ")}.` : "";
    const votes: { agent: string; role: string; strategy: string; vote: string; confidence?: number; reasoning?: string; source?: string; weight?: number }[] =
      voters.map((a, i) => ({ agent: a.name, role: a.role, strategy: a.strategy, vote: aiVotes[i]!.vote, confidence: aiVotes[i]!.confidence, reasoning: aiVotes[i]!.reasoning, source: aiVotes[i]!.source, weight: voteWeights[i] }));
    const liveVotes = aiVotes.filter((v) => v.source === "nvidia").length;
    const brainMode: "ai" | "mixed" | "rules" = liveVotes === 0 ? "rules" : liveVotes === aiVotes.length ? "ai" : "mixed";
    const brainTag = brainMode === "ai" ? "AI" : brainMode === "mixed" ? `MIXED ${liveVotes}/${aiVotes.length} AI` : "RULE FALLBACK";
    const deliberationNote = brainMode === "ai" ? "after AI deliberation" : brainMode === "mixed" ? `after mixed deliberation (${liveVotes}/${aiVotes.length} votes were live AI, the rest rule fallback)` : "on meme rule signals only — the AI endpoint returned no live votes";
    const provenance = brainMode === "ai" ? "AI-backed — every meme vote came from the live NVIDIA endpoint" : brainMode === "mixed" ? `mixed provenance — ${liveVotes}/${aiVotes.length} meme votes were live AI, the rest rule fallback` : "RULE FALLBACK — no live AI votes landed, the meme rule engine decided";
    const buys = votes.filter((v) => v.vote === "buy").length;
    const sells = votes.filter((v) => v.vote === "sell").length;
    // T-08/AT-08: learning-weighted direction from NON-GUARD votes only
    // (Vol Shield excluded), HOLD abstains, no confidence weighting.
    // A weighted tie or a leading side below the approved minimum of
    // directional votes is direction NONE and the veto is not evaluated.
    // Minimum directional votes: PROPOSED 2 — PENDING OWNER APPROVAL.
    const dirOutcome = computeDirectionWeighted(votes.map(toVoteLike), guard?.name ?? "", voteWeights);
    const direction: "buy" | "sell" | null = dirOutcome.direction === "none" ? null : dirOutcome.direction;
    const record = async (outcome: "executed" | "vetoed" | "no_consensus", reason: string, positionId: number | null, setup?: SetupCard | null): Promise<number | null> => {
      if (outcome === "no_consensus") {
        const last = await db.select().from(schema.memeDecisions).where(eq(schema.memeDecisions.coin, cand.coin)).orderBy(desc(schema.memeDecisions.id)).limit(1);
        if (last[0] && last[0].outcome === "no_consensus" && Date.now() - last[0].createdAt.getTime() < 5 * 60_000) return null;
      }
      const bounded = boundedDecisionRecord(votes, reason, setup);
      const inserted = await db.insert(schema.memeDecisions).values({ coin: cand.coin.slice(0, 64), direction: (direction ?? "").slice(0, 16), outcome, reason: bounded.reason, votesJson: bounded.votesJson, setupJson: bounded.setupJson, positionId }).returning({ id: schema.memeDecisions.id });
      // §28: meme decisions previously had NO retention (unbounded
      // growth). Trim to newest 500, protecting decisions linked to
      // open meme positions or pending meme settlement events.
      const allDec = await db.select({ id: schema.memeDecisions.id }).from(schema.memeDecisions).orderBy(desc(schema.memeDecisions.id)).limit(500);
      if (allDec.length >= 500) {
        const cutoff = allDec[allDec.length - 1]?.id;
        if (cutoff != null) {
          const openPos = await db.select({ decisionId: schema.memePositions.decisionId }).from(schema.memePositions).where(eq(schema.memePositions.status, "open"));
          const pending = await db.select({ positionId: schema.settlementOutbox.positionId }).from(schema.settlementOutbox).where(and(eq(schema.settlementOutbox.status, "pending"), eq(schema.settlementOutbox.server, "meme")));
          const pendingPosIds = new Set(pending.map((r) => r.positionId));
          const protectedIds = new Set<number>(openPos.map((r) => r.decisionId).filter((x): x is number => x != null));
          if (pendingPosIds.size) {
            const linked = await db.select({ id: schema.memeDecisions.id, positionId: schema.memeDecisions.positionId }).from(schema.memeDecisions);
            for (const r of linked) if (r.positionId != null && pendingPosIds.has(r.positionId)) protectedIds.add(r.id);
          }
          const old = await db.select({ id: schema.memeDecisions.id }).from(schema.memeDecisions);
          for (const r of old) if (r.id < cutoff && !protectedIds.has(r.id)) await db.delete(schema.memeDecisions).where(eq(schema.memeDecisions.id, r.id));
        }
      }
      return inserted[0]?.id ?? null;
    };
    if (!direction) {
      await record("no_consensus", `Meme council split on ${cand.display} ${deliberationNote} — ${buys} buy / ${sells} sell · ${brainTag}. No trade.${learningNote}`, null, candidateSetup);
      return false;
    }
    // Volatility Guardian veto: violent tape, a high-confidence AI veto,
    // or guard against the trade while meme risk usage is past half a cap.
    const guardEntry = votes.find((v) => v.agent === guard?.name);
    const riskHot = Math.max(status.dailyLossUsedPct, status.drawdownUsedPct) >= 50;
    if (cand.violentReason) {
      await record("vetoed", `${cand.violentReason} · ${brainTag}.${learningNote}`, null, direction === candidate ? candidateSetup : cand.setupFor(direction));
      return false;
    }
    // T-08 (VP-1..VP-8): fallback-sourced guard votes NEVER veto;
    // research-sourced votes never veto. The tape-violence veto above
    // (cand.violentReason) is the VP-8 branch, kept as-is.
    const memeVeto = guard ? evaluateGuardVeto({
      direction, guardName: guard.name, riskHot, volSpike: false,
      guardVote: guardEntry ? toVoteLike(guardEntry) : null,
    }) : null;
    const memeRiskVeto = guard && !memeVeto?.veto ? evaluateRiskVeto({
      direction, riskHot,
      hasOpposingNonGuardVote: votes.some((v) => v.agent !== guard.name && v.vote !== "hold" && v.vote !== direction),
      guardName: guard.name,
      riskDetail: `meme risk usage ${Math.max(status.dailyLossUsedPct, status.drawdownUsedPct).toFixed(0)}% of a cap (threshold 50%)`,
    }) : null;
    const memeVetoed = memeVeto?.veto ? memeVeto : memeRiskVeto?.veto ? memeRiskVeto : null;
    if (memeVetoed && guard && guardEntry) {
      await record("vetoed", `${memeVetoed.reason} · ${brainTag}.${learningNote}`, null);
      return false;
    }
    const chiefVote = votes.find((v) => v.agent === chief.name)?.vote;
    const aligned = votes.filter((v) => v.vote === direction).length;
    if (chiefVote !== direction && aligned < votes.length - 1) {
      await record("no_consensus", `${chief.name} (Meme Chief) did not back ${direction.toUpperCase()} ${cand.display} ${deliberationNote} and the council was not near-unanimous · ${brainTag}. No trade.${learningNote}`, null, direction === candidate ? candidateSetup : cand.setupFor(direction));
      return false;
    }
    // ---- Analytics gate (meme): the setup must pass its scorecard —
    // trend / momentum / extension / volatility / virality / risk-reward
    // for established coins, age / liquidity / volume / momentum / flow /
    // virality / risk-reward for launches — or there is no trade.
    const setup = direction === candidate ? candidateSetup : cand.setupFor(direction);
    if (setup.verdict !== "pass") {
      await record("no_consensus", `Analytics gate rejected ${direction.toUpperCase()} ${cand.display} — ${setup.rejects.join(" · ")} · scorecard ${setup.score}/${setup.maxScore} (${setup.factors.map((f) => `${f.label} ${f.score > 0 ? "+" : ""}${f.score}`).join(", ")}). The council leaned ${aligned}–${votes.length - aligned} ${deliberationNote} but the setup did not earn the entry.${learningNote}`, null, setup);
      return false;
    }
    // T-06: meme sizing through the one sizing function. A notional
    // whose requested risk cannot be met within the approved caps is
    // REJECTED, not silently shrunk (AT-06 Case D disabled by default).
    const price = cand.price;
    const memeSizing = sizeMemeForRisk({
      equity: status.equity, riskPct: risk.riskPctPerTrade * cand.riskFraction,
      stopPct: cand.stopPct, maxNotionalUsd: cand.notionalCap, entryPrice: price,
    });
    if (!memeSizing.ok) {
      await record("no_consensus", `Meme council backed ${direction.toUpperCase()} ${cand.display} ${deliberationNote} but sizing was rejected: ${memeSizing.reason} · ${brainTag}. No trade.${learningNote}`, null);
      return false;
    }
    // Minimum notional ($10) and balance are explicit post-sizing checks,
    // not hidden inside the sizing function.
    if (memeSizing.notionalUsd < 10) {
      await record("no_consensus", `Meme council backed ${direction.toUpperCase()} ${cand.display} ${deliberationNote} but the sized position ($${memeSizing.notionalUsd.toFixed(2)}) is below the $10 minimum · ${brainTag}. No trade.${learningNote}`, null);
      return false;
    }
    if (memeSizing.notionalUsd > status.balance) {
      await record("no_consensus", `Meme council backed ${direction.toUpperCase()} ${cand.display} ${deliberationNote} but the sized position ($${memeSizing.notionalUsd.toFixed(2)}) exceeds the meme balance $${status.balance.toFixed(2)} · ${brainTag}. No trade.${learningNote}`, null);
      return false;
    }
    const notional = memeSizing.notionalUsd;
    const sl = direction === "buy" ? price * (1 - cand.stopPct / 100) : price * (1 + cand.stopPct / 100);
    const tp = direction === "buy" ? price * (1 + cand.targetPct / 100) : price * (1 - cand.targetPct / 100);
    // T-03: the ONLY production insertion path — shared executeEntry().
    // The stale-snapshot defect lived here: deliberate() used the
    // tick-start openRows and inserted without re-reading. executeEntry
    // enforces idempotency + DB-level exposure (CHECK + E1 unique index).
    const memeIdemKey = randomUUID();
    const memeEntry = await executeEntry(ctx, {
      server: "meme", decisionId: null, idempotencyKey: memeIdemKey, origin: cand.tokenAddress ? "launch" : "council",
      asset: cand.coin, direction, agentId: chief.id, agentName: chief.name,
      tokenAddress: cand.tokenAddress, entryPrice: price,
      notionalUsd: notional, quantity: notional / price,
      stopLossPrice: sl, takeProfitPrice: tp, maxOpenPositions: risk.maxOpenPositions,
      price: cand.priceQuote,
      provenance: classifyProvenance(votes.map(toVoteLike)),
      requestedRiskUsd: memeSizing.requestedRiskUsd, effectiveRiskUsd: memeSizing.effectiveRiskUsd,
      requestedRiskPct: memeSizing.requestedRiskPct, effectiveRiskPct: memeSizing.effectiveRiskPct,
      monetaryRiskUsd: memeSizing.effectiveRiskUsd,
    });
    if (!memeEntry.ok) {
      await record("no_consensus", `Meme council backed ${direction.toUpperCase()} ${cand.display} ${deliberationNote} but execution was rejected: ${memeEntry.reason} · ${brainTag}. No trade.${learningNote}`, null);
      return false;
    }
    const posId = memeEntry.positionId;
    const chiefAi = votes.find((v) => v.agent === chief.name);
    const memeDecisionId = await record("executed", `Meme council ${aligned}–${votes.length - aligned} ${direction.toUpperCase()} ${cand.display} — ${chief.name} executed $${notional.toFixed(2)} notional at ${price} · ${provenance}${chiefAi?.source === "nvidia" ? ` · ${chief.name}: "${chiefAi.reasoning}"` : ""} · analytics scorecard ${setup.score}/${setup.maxScore} PASSED (${setup.factors.filter((f) => f.score > 0).map((f) => f.label).join(", ")})${learningNote}`, posId, setup);
    if (memeDecisionId != null) {
      await db.update(schema.memePositions).set({ decisionId: memeDecisionId }).where(eq(schema.memePositions.id, posId));
      await db.update(schema.executionRequests).set({ decisionId: memeDecisionId }).where(eq(schema.executionRequests.idempotencyKey, memeIdemKey));
    }
    return true;
  };

  /* ---- Phase 1: fresh PumpFun pairs — the council's FIRST priority.
     Up to two launch deliberations per tick, ahead of everything else,
     under the stricter new-pair risk profile. The whole running team
     votes on launches (new pairs are every meme agent's brief now). ---- */
  let launchDeliberated = 0;
  for (const l of pump.launches) {
    if (opened >= 1 || launchDeliberated >= 2) break;
    if (!l.symbol || !launchTradeable(l)) continue;
    if (openRows.some((p) => p.tokenAddress === l.address)) continue;
    const voters = team;
    const viral = viralityFor(virality.signals, l.symbol, l.address);
    const ruleSignals = voters.map((a) => a.strategy === "virality_scout" ? (viral && viral.score >= 60 ? "buy" as const : null) : launchSignalFor(a.strategy, l));
    const anySignal = voters.some((a, i) => a.strategy !== "volatility_guard" && ruleSignals[i] != null);
    if (!anySignal) continue;
    launchDeliberated++;
    const ageMs = launchAgeMs(l);
    const ageText = ageMs == null ? "age unknown" : ageMs < 3_600_000 ? `${Math.max(1, Math.round(ageMs / 60_000))}m old` : `${(ageMs / 3_600_000).toFixed(1)}h old`;
    const didOpen = await deliberate({
      coin: l.symbol,
      tokenAddress: l.address,
      display: `${l.symbol} (NEW PAIR · PumpFun launch, ${ageText}, liq $${Math.round(l.liquidityUsd ?? 0).toLocaleString("en-US")})`,
      voters,
      ruleSignals,
      viral,
      setupFor: (d) => analyzeLaunch(l, d, viral),
      aiVote: (a, i, candidate, learningContext, setupContext) => callMemeLaunchAiBrain(ctx, a, l, status, risk, candidate, i * AI_COUNCIL_STAGGER_MS, learningContext, setupContext),
      violentReason: launchTooViolent(l)
        ? `Vol Shield vetoed ${l.symbol} (NEW PAIR) — the last hour moved ${l.priceChangeH1 != null ? `${l.priceChangeH1 >= 0 ? "+" : ""}${l.priceChangeH1.toFixed(0)}%` : "violently"}. Launch tape too violent to enter`
        : null,
      price: l.priceUsd ?? 0,
      priceQuote: { instrument: l.symbol, instrumentClass: "launch", price: l.priceUsd ?? 0, priceAtMs: pump.fetchedAt, fetchedAtMs: pump.fetchedAt, source: "dexscreener" },
      stopPct: LAUNCH_STOP_PCT, targetPct: LAUNCH_TARGET_PCT,
      riskFraction: LAUNCH_RISK_FRACTION,
      notionalCap: Math.min(risk.maxPositionUsd, LAUNCH_MAX_NOTIONAL_USD),
    });
    if (didOpen) opened++;
  }

  /* ---- Phase 2: the established coins — the secondary list. They get
     whatever deliberation budget the fresh pairs left. ---- */
  let deliberated = 0;
  for (const cfg of MEME_COINS) {
    if (deliberated >= 2 || opened >= 1) break;
    const st = market.coins[cfg.symbol];
    if (!st || st.history.length < 22) continue;
    if (openRows.some((p) => p.coin === cfg.symbol && !p.tokenAddress)) continue;
    const voters = team.filter((a) => a.coins.split(",").map((s) => s.trim()).includes(cfg.symbol));
    const viral = viralityFor(virality.signals, cfg.symbol, "");
    const ruleSignals = voters.map((a) => a.strategy === "virality_scout" ? (viral && viral.score >= 60 ? "buy" as const : null) : memeSignalFor(a.strategy, st.history, st.price));
    const anySignal = voters.some((a, i) => a.strategy !== "volatility_guard" && ruleSignals[i] != null);
    if (!anySignal) continue;
    deliberated++;
    const didOpen = await deliberate({
      coin: cfg.symbol,
      tokenAddress: "",
      display: cfg.symbol,
      voters,
      ruleSignals,
      viral,
      setupFor: (d) => analyzeMemeCoin(cfg.symbol, st, d, viral, risk.stopLossPct, risk.takeProfitPct),
      aiVote: (a, i, candidate, learningContext, setupContext) => callMemeAiBrain(ctx, a, cfg.symbol, st, status, risk, candidate, i * AI_COUNCIL_STAGGER_MS, learningContext, setupContext),
      violentReason: memeVolSpike(st.history)
        ? `Vol Shield vetoed ${cfg.symbol} — last bar moved more than 3× the average bar. Meme volatility too violent to enter`
        : null,
      price: st.price,
      priceQuote: { instrument: cfg.symbol, instrumentClass: "meme", price: st.price, priceAtMs: st.priceAtMs ?? st.fetchedAtMs ?? Date.now(), fetchedAtMs: st.fetchedAtMs ?? Date.now(), source: st.source ?? "cache" },
      stopPct: risk.stopLossPct, targetPct: risk.takeProfitPct,
      riskFraction: 1,
      notionalCap: risk.maxPositionUsd,
    });
    if (didOpen) opened++;
  }
  return opened;
}
async function memeTrialVerdict(ctx: Ctx, trial: typeof schema.memeTrials.$inferSelect) {
  const db = ctx.db<typeof schema>();
  const risk = await ensureMemeRisk(ctx);
  const closed = (await db.select().from(schema.memePositions).where(eq(schema.memePositions.status, "closed")))
    .filter((p) => p.closedAt && p.closedAt.getTime() >= trial.startedAt.getTime())
    .sort((a, b) => (a.closedAt?.getTime() ?? 0) - (b.closedAt?.getTime() ?? 0));
  const metrics = metricsFromPnls(closed.map((p) => p.pnl), trial.startEquity > 0 ? trial.startEquity : MEME_START_BALANCE);
  // T-09 (AT-15): verdict criteria use the normative metrics with
  // nulls — an undefined PF/Sharpe can never satisfy its criterion.
  // Sharpe is per-trade, not annualised (see trialVerdict note).
  const vm: ValidatedMetrics = computeMetrics(closed.map((p) => p.pnl), trial.startEquity > 0 ? trial.startEquity : MEME_START_BALANCE);
  const daysTotal = Math.max(1, Math.round((trial.endsAt.getTime() - trial.startedAt.getTime()) / 86_400_000));
  const daysElapsed = Math.min(daysTotal, Math.max(0, Math.floor((Date.now() - trial.startedAt.getTime()) / 86_400_000)));
  const complete = Date.now() >= trial.endsAt.getTime();
  const criteria = [
    { label: "Duration complete", ok: complete, detail: `${daysElapsed} of ${daysTotal} days run with no tweaks` },
    { label: "Enough trades to judge", ok: metrics.totalTrades >= 20, detail: `${metrics.totalTrades} closed meme trades since trial start (need 20+)` },
    { label: "Profit factor ≥ 1.20", ok: vm.profitFactor !== null && vm.profitFactor >= 1.2, detail: `PF ${vm.profitFactor === null ? "n/a (undefined — no losses)" : vm.profitFactor.toFixed(2)} since trial start` },
    { label: "Sharpe > 0.5", ok: vm.sharpe !== null && vm.sharpe > 0.5, detail: `Sharpe ${vm.sharpe === null ? "n/a (undefined)" : vm.sharpe.toFixed(2)} since trial start (per-trade, not annualised — AT-15)` },
    { label: `Drawdown within the meme ${risk.maxDrawdownPct}% cap`, ok: metrics.maxDrawdownPct <= risk.maxDrawdownPct, detail: `Max DD ${metrics.maxDrawdownPct.toFixed(2)}% since trial start` },
    { label: "Net P&L positive", ok: (vm.netPnl ?? 0) > 0, detail: `Net ${metrics.netPnl >= 0 ? "+" : ""}$${metrics.netPnl.toFixed(2)} since trial start` },
  ];
  const status = trial.status !== "active" ? trial.status : complete ? (criteria.every((c) => c.ok) ? "passed" : "failed") : "active";
  return { status, criteria, metrics, daysElapsed, daysTotal, complete };
}

const memePositionShape = z.object({
  id: z.number(), agentId: z.number().nullable(), agentName: z.string(), coin: z.string(),
  tokenAddress: z.string(),
  direction: z.string(), notionalUsd: z.number(), quantity: z.number(), entryPrice: z.number(),
  closePrice: z.number().nullable(), currentPrice: z.number().nullable(),
  stopLossPrice: z.number().nullable(), takeProfitPrice: z.number().nullable(),
  pnl: z.number(), status: z.string(), closeReason: z.string().nullable(),
  openedAt: z.string(), closedAt: z.string().nullable(),
});

function toMemePosition(row: typeof schema.memePositions.$inferSelect, market: MemeMarketData | null, launchPrices?: Map<string, number>) {
  let currentPrice: number | null = null;
  let pnl = row.pnl;
  if (row.status === "open" && market) {
    // Established coins price from the Yahoo market; launch positions
    // price from DexScreener by mint. With no live price at all, the
    // entry price stands (P&L 0) — never an invented quote.
    currentPrice = market.coins[row.coin]?.price ?? (row.tokenAddress ? launchPrices?.get(row.tokenAddress) : undefined) ?? row.entryPrice;
    pnl = memePnlFor(row.direction, row.entryPrice, currentPrice, row.quantity);
  }
  return {
    id: row.id, agentId: row.agentId, agentName: row.agentName, coin: row.coin,
    tokenAddress: row.tokenAddress,
    direction: row.direction, notionalUsd: row.notionalUsd, quantity: row.quantity,
    entryPrice: row.entryPrice, closePrice: row.closePrice, currentPrice,
    stopLossPrice: row.stopLossPrice, takeProfitPrice: row.takeProfitPrice,
    pnl, status: row.status, closeReason: row.closeReason,
    openedAt: row.openedAt.toISOString(), closedAt: row.closedAt ? row.closedAt.toISOString() : null,
  };
}

/* ---------------- Meme group chat — fully separate from Forex chat ----------------
   Own table (meme_chat_messages), own members (the meme team only), own
   snapshot (meme account / positions / risk only) and own materialised
   chatter (from meme_decisions only). The Forex chat tables and records
   are never read or written here, and vice versa. */

type MemeChatCtx = {
  agents: (typeof schema.memeAgents.$inferSelect)[];
  market: MemeMarketData | null;
  acct: Awaited<ReturnType<typeof ensureMemeAccount>>;
  riskStatus: MemeRiskStatus;
  open: ReturnType<typeof toMemePosition>[];
  closedCount: number;
  wins: number;
  decRows: (typeof schema.memeDecisions.$inferSelect)[];
  trialLabel: string | null;
};

async function buildMemeChatCtx(ctx: Ctx): Promise<MemeChatCtx> {
  const db = ctx.db<typeof schema>();
  let market: MemeMarketData | null = null;
  try { market = await loadMemeMarket(ctx); } catch { market = null; }
  const acct = await ensureMemeAccount(ctx);
  const { status } = await computeMemeRiskStatus(ctx, market);
  const agents = await ensureMemeAgents(ctx);
  const openRows = await db.select().from(schema.memePositions).where(eq(schema.memePositions.status, "open")).orderBy(desc(schema.memePositions.id));
  const closedRows = await db.select({ pnl: schema.memePositions.pnl }).from(schema.memePositions).where(eq(schema.memePositions.status, "closed"));
  const decRows = await db.select().from(schema.memeDecisions).orderBy(desc(schema.memeDecisions.id)).limit(10);
  const trial = await activeMemeTrial(ctx);
  return {
    agents, market, acct, riskStatus: status,
    open: openRows.map((p) => toMemePosition(p, market)),
    closedCount: closedRows.length,
    wins: closedRows.filter((p) => p.pnl > 0).length,
    decRows,
    trialLabel: trial?.label ?? null,
  };
}

function memeChatSnapshot(cx: MemeChatCtx): z.infer<typeof chatSnapshotShape> {
  const floating = cx.open.reduce((a, p) => a + p.pnl, 0);
  return {
    equity: cx.riskStatus.equity, balance: cx.acct.balance,
    floatingPnl: Math.round(floating * 100) / 100,
    totalPnl: Math.round((cx.acct.balance - cx.acct.startingBalance) * 100) / 100,
    openCount: cx.open.length,
    winRate: cx.closedCount ? Math.round((cx.wins / cx.closedCount) * 1000) / 10 : 0,
    totalTrades: cx.closedCount,
    feedLive: !!cx.market && isFeedLive(cx.market.fetchedAt, Date.now(), "meme"), // 11D: T-05 120s, was 5 min
    feedAsOf: cx.market && cx.market.fetchedAt > 0 ? new Date(cx.market.fetchedAt).toISOString() : null,
    killSwitch: cx.acct.killSwitch === 1,
    dailyLossUsedPct: cx.riskStatus.dailyLossUsedPct,
    drawdownUsedPct: cx.riskStatus.drawdownUsedPct,
  };
}

async function materializeMemeChatter(ctx: Ctx, cx: MemeChatCtx) {
  const db = ctx.db<typeof schema>();
  const existing = await db.select({ sourceKey: schema.memeChatMessages.sourceKey }).from(schema.memeChatMessages);
  const seen = new Set(existing.map((r) => r.sourceKey).filter((k) => k.length > 0));
  const chief = cx.agents.find((a) => a.role.toLowerCase().includes("chief")) ?? cx.agents[0];
  type Pending = { senderName: string; agentId: number | null; role: string; text: string; kind: "vote" | "council"; sourceKey: string; createdAt: Date };
  const pending: Pending[] = [];
  for (const row of cx.decRows.slice(0, 10)) {
    const key = `meme-dec:${row.id}`;
    if (seen.has(key)) continue;
    let votes: { agent: string; role: string; strategy: string; vote: string; confidence?: number; reasoning?: string; source?: string }[] = [];
    try { votes = JSON.parse(row.votesJson) as typeof votes; } catch { votes = []; }
    // One council message from the chief carrying the real decision…
    pending.push({
      senderName: chief?.name ?? "Moonshot",
      agentId: chief?.id ?? null,
      role: chief?.role ?? "Meme Chief",
      text: row.reason.slice(0, 640),
      kind: "council", sourceKey: key, createdAt: row.createdAt,
    });
    // …plus a vote line per voter, so the meme team is seen talking.
    for (const v of votes.slice(0, 4)) {
      const vKey = `meme-dec:${row.id}:vote:${v.agent}`;
      if (seen.has(vKey)) continue;
      const voter = cx.agents.find((a) => a.name === v.agent);
      const srcLabel = v.source === "nvidia" ? `NVIDIA AI${v.confidence != null ? ` ${v.confidence}%` : ""}` : v.source === "fallback" ? "RULE FALLBACK" : (STRATEGY_LABELS_SERVER[v.strategy] ?? v.strategy);
      pending.push({
        senderName: v.agent,
        agentId: voter?.id ?? null,
        role: v.role,
        text: `${row.coin} — I'm voting ${v.vote.toUpperCase()} (${srcLabel}).${v.source === "nvidia" && v.reasoning ? ` ${v.reasoning}` : ""} Council outcome: ${row.outcome.replace("_", " ")}.`.slice(0, 640),
        kind: "vote", sourceKey: vKey, createdAt: row.createdAt,
      });
    }
  }
  pending.sort((a, b) => a.createdAt.getTime() - b.createdAt.getTime());
  for (const p of pending) {
    await db.insert(schema.memeChatMessages).values({
      senderType: "agent", senderName: p.senderName, agentId: p.agentId, role: p.role,
      text: p.text, kind: p.kind, sourceKey: p.sourceKey, createdAt: p.createdAt,
    });
  }
  if (pending.length) {
    const ids = await db.select({ id: schema.memeChatMessages.id }).from(schema.memeChatMessages).orderBy(desc(schema.memeChatMessages.id)).limit(501);
    if (ids.length > 500) {
      const cutoff = ids[ids.length - 1]?.id;
      if (cutoff != null) await db.delete(schema.memeChatMessages).where(lt(schema.memeChatMessages.id, cutoff));
    }
  }
}

const STRATEGY_LABELS_SERVER: Record<string, string> = {
  momentum_surge: "Momentum Surge", breakout_chase: "Breakout Chase", dip_sniper: "Dip Sniper", volatility_guard: "Volatility Guard", virality_scout: "Virality Scout",
};

function coinMentionedIn(text: string): string | null {
  const up = text.toUpperCase();
  for (const c of MEME_COINS) if (up.includes(c.symbol)) return c.symbol;
  if (up.includes("DOGECOIN")) return "DOGE";
  if (up.includes("SHIBA")) return "SHIB";
  if (up.includes("PEPE")) return "PEPE";
  return null;
}

function groundedMemeReplies(userText: string, cx: MemeChatCtx): { agentName: string; text: string }[] {
  const lower = userText.toLowerCase();
  const snap = memeChatSnapshot(cx);
  const coin = coinMentionedIn(userText);
  const chief = cx.agents.find((a) => a.role.toLowerCase().includes("chief")) ?? cx.agents[0];
  const scout = cx.agents.find((a) => a.strategy === "breakout_chase");
  const sniper = cx.agents.find((a) => a.strategy === "dip_sniper");
  const shield = cx.agents.find((a) => a.strategy === "volatility_guard");
  const out: { agentName: string; text: string }[] = [];
  const push = (a: (typeof cx.agents)[number] | undefined, text: string) => { if (a && text) out.push({ agentName: a.name, text }); };
  const openList = cx.open.length
    ? cx.open.map((p) => `${p.direction.toUpperCase()} ${p.coin} ${usd(p.notionalUsd)} notional (${usdSigned(p.pnl)})`).join(", ")
    : "no open meme positions — we're flat";
  const chiefSummary = `Meme book right now: equity ${usd(snap.equity)}, cash ${usd(snap.balance)}, floating ${usdSigned(snap.floatingPnl)} with ${openList}. ${cx.closedCount} closed meme trades all-time, ${snap.winRate.toFixed(0)}% win rate. This is the meme server only — Forex is a different book.`;
  const shieldLine = `Meme risk check: daily loss is at ${snap.dailyLossUsedPct.toFixed(0)}% of its cap and drawdown at ${snap.drawdownUsedPct.toFixed(0)}% of the limit, with ${cx.open.length} meme position${cx.open.length === 1 ? "" : "s"} open.${cx.riskStatus.breached ? ` Meme limits are breached — ${cx.riskStatus.breachReasons[0] ?? "new meme trades are blocked"}.` : " Meme risk is inside its tighter limits, so my veto stays holstered."}${snap.killSwitch ? " The meme kill switch is ON, so nothing new can open here." : ""}`;
  const coinLine = (sym: string) => {
    const st = cx.market?.coins[sym];
    if (!st) return "";
    const chg = st.open ? ((st.price - st.open) / st.open) * 100 : 0;
    return `${sym} is at $${st.price >= 1 ? st.price.toFixed(4) : st.price.toPrecision(3)}, ${chg >= 0 ? "+" : ""}${chg.toFixed(2)}% today on the live meme feed.`;
  };
  const scoutLine = (sym?: string) => {
    if (sym) { const l = coinLine(sym); return l ? `Scouting ${sym}: ${l} I'm watching for a range breakout before I call it a chase.` : ""; }
    const movers = MEME_COINS.flatMap((c) => {
      const st = cx.market?.coins[c.symbol];
      return st ? [{ sym: c.symbol, chg: st.open ? ((st.price - st.open) / st.open) * 100 : 0, price: st.price }] : [];
    }).sort((a, b) => Math.abs(b.chg) - Math.abs(a.chg));
    const m0 = movers[0];
    if (!m0) return "The meme feed hasn't given me prices to scout yet.";
    return `Biggest meme mover on my board: ${m0.sym} (${m0.chg >= 0 ? "+" : ""}${m0.chg.toFixed(2)}% today)${movers[1] ? `, then ${movers[1].sym} (${movers[1].chg >= 0 ? "+" : ""}${movers[1].chg.toFixed(2)}%)` : ""}. That's where the meme action is.`;
  };
  const sniperLine = coin
    ? (() => { const st = cx.market?.coins[coin]; if (!st || st.history.length < 20) return coinLine(coin); const slow = sma(st.history, 20); const dev = slow ? ((st.price - slow) / slow) * 100 : 0; return `${coin} is ${dev <= 0 ? `${Math.abs(dev).toFixed(1)}% below` : `${dev.toFixed(1)}% above`} its 20-period mean — ${dev < -2.5 ? "that's dip territory for me" : dev > 4 ? "that's stretched, I'd fade a rip here" : "no clean dip or rip yet, I'm patient"}.`; })()
    : `I'm the dip buyer — I only strike when a meme coin stretches well below its mean. Right now: ${openList}.`;
  const latestDec = cx.decRows[0];
  const councilLine = latestDec
    ? `Latest meme council on record: ${latestDec.coin}${latestDec.direction ? ` ${latestDec.direction.toUpperCase()}` : ""} — ${latestDec.outcome === "executed" ? "executed" : latestDec.outcome === "vetoed" ? "vetoed by Vol Shield" : "no consensus"}. ${latestDec.reason}`.slice(0, 420)
    : "No meme council decision is recorded yet — the meme council convenes when a meme strategy fires while the team is running and the meme book has room.";
  const mentioned = cx.agents.find((a) => lower.includes(a.name.toLowerCase()))
    ?? (lower.includes("shield") || lower.includes("vol") ? shield : lower.includes("scout") || lower.includes("degen") ? scout : lower.includes("sniper") || lower.includes("dip") ? sniper : lower.includes("moonshot") ? chief : undefined);
  const asksRisk = /risk|safe|drawdown|loss|veto|exposure|kill switch|danger/.test(lower);
  const asksAccount = /position|open|trade|p&l|pnl|balance|equity|money|profit|how are we|how's it|status|update|doing|book/.test(lower);
  const asksWhy = /why|reason|decide|decision|council|vote/.test(lower);
  const greeting = /^(hi|hey|hello|yo|good (morning|afternoon|evening))\b/.test(lower.trim()) && userText.length < 40;
  if (greeting) { push(chief, `Hey — welcome to the meme server group chat. ${chiefSummary}`); push(scout, scoutLine()); return out.slice(0, 3); }
  if (mentioned && mentioned.id !== chief?.id) {
    if (mentioned.strategy === "volatility_guard") push(mentioned, shieldLine);
    else if (mentioned.strategy === "breakout_chase") push(mentioned, scoutLine(coin ?? undefined));
    else if (mentioned.strategy === "dip_sniper") push(mentioned, sniperLine);
    else push(mentioned, chiefSummary);
    if (asksAccount || asksWhy) push(chief, asksWhy ? councilLine : `From my chair: ${chiefSummary}`);
    return out.slice(0, 3);
  }
  if (asksRisk) { push(shield, shieldLine); push(chief, cx.riskStatus.breached ? `Vol Shield is right to be loud — ${cx.riskStatus.breachReasons.join(" · ")}. No new meme trades until that clears.` : "Vol Shield has the meme book covered. Meme risk is inside its tighter limits."); return out.slice(0, 3); }
  if (coin) { push(scout, scoutLine(coin)); push(sniper, sniperLine); if (/buy|sell|trade|enter|long|short|should/.test(lower)) push(chief, `On whether we trade it: ${councilLine}`); return out.slice(0, 3); }
  if (asksWhy) { push(chief, councilLine); return out.slice(0, 3); }
  if (asksAccount) { push(chief, chiefSummary); push(cx.open.length ? scout : shield, cx.open.length ? scoutLine() : shieldLine); return out.slice(0, 3); }
  push(chief, `${chiefSummary} Ask me about a coin, meme risk, or why the meme council did something — I'll pull the real meme numbers.`);
  const hash = [...lower].reduce((a, c) => a + c.charCodeAt(0), 0);
  const second = [scout, sniper, shield].filter(Boolean)[hash % 3];
  if (second) push(second, second.strategy === "volatility_guard" ? shieldLine : second.strategy === "breakout_chase" ? scoutLine() : sniperLine);
  return out.slice(0, 3);
}

async function inferMemeChatReplies(ctx: Ctx, userText: string, cx: MemeChatCtx): Promise<{ agentName: string; text: string }[] | null> {
  try {
    const snap = memeChatSnapshot(cx);
    const roster = cx.agents.map((a) => `${a.name} — ${a.role} (${a.description}); strategy ${STRATEGY_LABELS_SERVER[a.strategy] ?? a.strategy}; status ${a.status}`).join("\n");
    const marketLines = MEME_COINS.flatMap((c) => {
      const st = cx.market?.coins[c.symbol];
      if (!st) return [];
      const chg = st.open ? ((st.price - st.open) / st.open) * 100 : 0;
      return [`${c.symbol} (${c.name}): $${st.price} (${chg >= 0 ? "+" : ""}${chg.toFixed(2)}% today)`];
    }).join("\n");
    const openLines = cx.open.length
      ? cx.open.map((p) => `${p.direction.toUpperCase()} ${p.coin} ${usd(p.notionalUsd)} notional, entry ${p.entryPrice}, floating P&L ${usdSigned(p.pnl)}, opened by ${p.agentName}`).join("\n")
      : "No open meme positions — the meme team is flat.";
    const lastDec = cx.decRows[0];
    const prompt = [
      `You are writing replies in a group chat between a trader (the user) and their four meme-coin AI agents on the MEME SERVER. Write 1 to 3 short chat messages from the agents, replying to the user's message. Each message is 1–2 sentences, casual but professional, like a messaging app — no bullet lists, no headings.`,
      ``,
      `THE MEME TEAM (agentName must be exactly one of these names):`,
      roster,
      ``,
      `LIVE MEME SNAPSHOT (the only facts you may use — this is the meme server only, never mention Forex pairs, Forex agents or the Forex account):`,
      `Meme equity ${usd(snap.equity)} · meme cash ${usd(snap.balance)} · floating P&L ${usdSigned(snap.floatingPnl)} · all-time meme P&L ${usdSigned(snap.totalPnl)} · ${snap.totalTrades} closed meme trades, win rate ${snap.winRate.toFixed(0)}% · meme kill switch ${snap.killSwitch ? "ON" : "off"} · meme feed ${snap.feedLive ? "live" : "stale"}${cx.trialLabel ? ` · meme trial running: "${cx.trialLabel}" (locked)` : ""}`,
      `Meme risk: daily loss ${snap.dailyLossUsedPct.toFixed(0)}% of cap used · drawdown ${snap.drawdownUsedPct.toFixed(0)}% of limit used${cx.riskStatus.breached ? ` · BREACHED: ${cx.riskStatus.breachReasons.join("; ")}` : ""}`,
      ``,
      `OPEN MEME POSITIONS:`,
      openLines,
      ``,
      `LIVE MEME PRICES:`,
      marketLines || "no live meme prices right now",
      ``,
      `LATEST MEME COUNCIL DECISION: ${lastDec ? `${lastDec.coin} ${lastDec.direction.toUpperCase()} — ${lastDec.outcome}: ${lastDec.reason}` : "none recorded yet"}`,
      ``,
      `RULES: Use ONLY the numbers and facts above. Never invent a trade, price, position or result that is not listed. Never mention Forex, currency pairs, Jarvis or the Forex fleet — this chat is meme-server only. Stay in character: Moonshot leads and decides, Degen Scout chases breakouts, Dip Sniper buys dips, Vol Shield thinks only about volatility and risk. Do not place trades or promise profits.`,
      ``,
      `USER MESSAGE: "${userText}"`,
    ].join("\n");
    const result = await ctx.inference.complete(prompt, { schema: chatRepliesSchema, timeout_secs: 45 });
    const valid = result.replies
      .map((r) => {
        const agent = cx.agents.find((a) => a.name.toLowerCase() === r.agentName.trim().toLowerCase());
        const text = r.text.trim().slice(0, 500);
        return agent && text ? { agentName: agent.name, text } : null;
      })
      .filter((r): r is { agentName: string; text: string } => r != null);
    return valid.length ? valid.slice(0, 3) : null;
  } catch {
    return null;
  }
}

function memeMeetingLines(cx: MemeChatCtx): { agentName: string; role: string; text: string }[] {
  const snap = memeChatSnapshot(cx);
  const chief = cx.agents.find((a) => a.role.toLowerCase().includes("chief")) ?? cx.agents[0];
  const scout = cx.agents.find((a) => a.strategy === "breakout_chase");
  const sniper = cx.agents.find((a) => a.strategy === "dip_sniper");
  const shield = cx.agents.find((a) => a.strategy === "volatility_guard");
  const lines: { agentName: string; role: string; text: string }[] = [];
  const push = (a: (typeof cx.agents)[number] | undefined, text: string) => { if (a) lines.push({ agentName: a.name, role: a.role, text }); };
  push(chief, `Meme meeting started — thanks for joining, everyone. Headline: meme equity is ${usd(snap.equity)}, meme cash ${usd(snap.balance)}, floating P&L ${usdSigned(snap.floatingPnl)} across ${snap.openCount} open meme position${snap.openCount === 1 ? "" : "s"}. Meme prices are ${snap.feedLive ? "live" : "stale"} right now.${snap.killSwitch ? " Note: the meme kill switch is on, so nothing new can open here." : ""}`);
  const movers = MEME_COINS.flatMap((c) => {
    const st = cx.market?.coins[c.symbol];
    return st ? [{ sym: c.symbol, chg: st.open ? ((st.price - st.open) / st.open) * 100 : 0, price: st.price }] : [];
  }).sort((a, b) => Math.abs(b.chg) - Math.abs(a.chg));
  const m0 = movers[0];
  push(scout, m0 ? `Degen Scout here. Biggest meme mover is ${m0.sym}, ${m0.chg >= 0 ? "up" : "down"} ${Math.abs(m0.chg).toFixed(2)} percent today${movers[1] ? `, with ${movers[1].sym} next at ${movers[1].chg >= 0 ? "+" : ""}${movers[1].chg.toFixed(2)} percent` : ""}. That's where I'm hunting breakouts.` : "Degen Scout here. The meme feed hasn't given me live prices to scout yet.");
  push(sniper, cx.open.length
    ? `Dip Sniper here. We're holding ${cx.open.map((p) => `${p.direction} ${p.coin}, ${usd(p.notionalUsd)} notional, currently ${usdSigned(p.pnl)}`).join("; ")}. Stops and targets are set — I let them work and only strike on real dips.`
    : `Dip Sniper here. We're flat on the meme book — no open meme positions. I'm patient: I only buy when a coin stretches well below its mean.`);
  push(shield, `Vol Shield, meme risk report. Daily loss usage is ${snap.dailyLossUsedPct.toFixed(0)} percent of the meme cap, drawdown ${snap.drawdownUsedPct.toFixed(0)} percent of the meme limit.${cx.riskStatus.breached ? ` Meme limits are breached — ${cx.riskStatus.breachReasons[0] ?? "new meme trades are blocked"}. I am vetoing anything new until that clears.` : " Everything is inside the meme server's tighter limits. My veto stays holstered unless volatility spikes."}`);
  const lastDec = cx.decRows[0];
  push(chief, lastDec
    ? `Last word from me: the latest meme council decision was ${lastDec.coin}${lastDec.direction ? ` ${lastDec.direction.toUpperCase()}` : ""} — ${lastDec.outcome === "executed" ? "we executed it" : lastDec.outcome === "vetoed" ? "Vol Shield vetoed it" : "we stood aside, no consensus"}. Full reasoning is in this meme group chat. Ask us anything — type it in the chat and we'll answer from the live meme book.`
    : "Last word from me: no meme council decision is recorded yet — the meme council convenes when a meme strategy fires while the team is running. Ask us anything in the chat and we'll answer from the live meme book.");
  return lines;
}

/* ---------------- Actions ---------------- */

/* Widget placement responses, hoisted so the handlers' return types
   keep the literal `ok: true` and the server enum exact. */
const widgetPlacementResponse = z.object({
  ok: z.literal(true),
  server: z.enum(["forex", "meme"]).nullable(),
});
const widgetPlacementListResponse = z.object({
  placements: z.array(z.object({
    instanceId: z.string(),
    addedAs: z.string(),
    size: z.string(),
    server: z.enum(["forex", "meme"]).nullable(),
    lastSeenAt: z.number(),
  })),
});

const applyRiskRaiseResponse = z.object({
  ok: z.literal(true),
  forexTrialEnded: z.boolean(),
  forexTrialLabel: z.string(),
  agentsRaised: z.number(),
  memeTrialEnded: z.boolean(),
  alreadyApplied: z.boolean(),
});

/* T-12 pre-registered trial protocol (Rev 2.2 §9 Gate B). A trial started
   WITH a protocol freezes it (protocol_json + SHA-256 protocol_hash) and
   is evaluated against Gate B at the end; a trial started WITHOUT one is
   screening-only (protocol_hash NULL) and can never be presented as Gate B
   proof. Gate B numeric parameters are PROPOSED, pending owner approval —
   a frozen protocol records them verbatim and gateBReport flags
   parametersApproved:false until the owner approves them. */
const trialProtocolInputShape = z.object({
  strategy: z.string().trim().min(1).max(80),
  strategyIdentity: z.string().trim().min(1).max(300),
  costModelVersion: z.string().trim().min(1).max(40),
  executionModelVersion: z.string().trim().min(1).max(40),
  minUniqueTrades: z.number().int().min(1).max(100000),
  minMonths: z.number().min(0.25).max(60),
  pfThreshold: z.number().min(0.01).max(100),
  regimeMinTrades: z.number().int().min(1).max(10000),
  regimeMinDays: z.number().int().min(1).max(3650),
  holdoutRequired: z.boolean().default(true),
  historicalCombinationsTested: z.number().int().min(0).max(1000000),
  combinationsTested: z.number().int().min(1).max(1000000),
});
function freezeTrialProtocol(server: "forex" | "meme", label: string, input: z.infer<typeof trialProtocolInputShape>) {
  return freezeProtocol({ server, label, ...input });
}

/* Section 19 (Hybrid D): the raw libsql client behind a drizzle db.
 * The MutationService needs raw BEGIN IMMEDIATE transactions (the SDK
 * exposes no transaction()); drizzle's LibSQLDatabase carries the client
 * as $client. Fail closed when it is absent — never silently fall back
 * to the old audit-first-but-not-atomic path. */
function rawMutationClient(db: unknown): RawClient {
  const raw = (db as { $client?: RawClient }).$client;
  if (!raw || typeof raw.execute !== "function") {
    throw new Error("MutationService unavailable: no raw libsql client on this database connection");
  }
  return raw;
}

export const Actions = {
  getMemeDashboard: defineAction({
    description: "Returns the SEPARATE meme-coin paper portfolio: its own account, live meme coin prices, PumpFun new launches, its own agent team, positions, closed trades, council decisions, risk status and proof trial. Never touches Forex data.",
    request: z.object({}),
    response: z.object({
      account: z.object({
        balance: z.number(), equity: z.number(), startingBalance: z.number(), floatingPnl: z.number(),
        totalPnl: z.number(), totalTrades: z.number(), wins: z.number(), winRate: z.number(),
        killSwitch: z.boolean(), openCount: z.number(),
      }),
      feed: z.object({ live: z.boolean(), source: z.string(), asOf: z.string().nullable() }),
      risk: z.object({
        dailyLoss: z.number(), dailyLossPct: z.number(), dailyLossCapUsd: z.number(), dailyLossUsedPct: z.number(),
        drawdown: z.number(), drawdownPct: z.number(), maxDrawdownPct: z.number(), drawdownUsedPct: z.number(),
        peakEquity: z.number(), openCount: z.number(), totalNotional: z.number(),
        breached: z.boolean(), breachReasons: z.array(z.string()), nearLimit: z.boolean(),
      }),
      riskSettings: z.object({
        riskPctPerTrade: z.number(), dailyLossCapPct: z.number(), maxDrawdownPct: z.number(),
        maxPositionUsd: z.number(), maxOpenPositions: z.number(), stopLossPct: z.number(), takeProfitPct: z.number(), autoKill: z.boolean(),
      }),
      performance: z.object({
        profitFactor: z.number().nullable(), sharpe: z.number().nullable(), sortino: z.number().nullable(), maxDrawdownPct: z.number(),
        expectancy: z.number(), avgWin: z.number(), avgLoss: z.number(), netPnl: z.number(),
      }),
      market: z.array(z.object({
        symbol: z.string(), name: z.string(), price: z.number(), changePct: z.number(),
        decimals: z.number(), color: z.string(), glyph: z.string(), history: z.array(z.number()),
      })),
      launches: z.array(z.object({
        address: z.string(), symbol: z.string(), name: z.string(), description: z.string(),
        priceUsd: z.number().nullable(), liquidityUsd: z.number().nullable(), volume24h: z.number().nullable(),
        priceChangeH1: z.number().nullable(), priceChangeH6: z.number().nullable(),
        buysH1: z.number().nullable(), sellsH1: z.number().nullable(),
        pairCreatedAt: z.string().nullable(), dexUrl: z.string(), source: z.string(),
        tradeable: z.boolean(),
      })),
      launchesAsOf: z.string().nullable(),
      agents: z.array(z.object({
        id: z.number(), name: z.string(), role: z.string(), description: z.string(), strategy: z.string(),
        coins: z.array(z.string()), status: z.string(), trades: z.number(), wins: z.number(), pnl: z.number(), openPositions: z.number(),
        modelUsed: z.string(), hasAiBrain: z.boolean(),
      })),
      brain: z.object({
        status: z.enum(["live", "mixed", "offline", "idle"]), model: z.string(),
        endpointUrl: z.string(), apiKeyMasked: z.string(), configured: z.boolean(),
        recentLive: z.number(), recentTotal: z.number(),
        lastVoteAt: z.string().nullable(), lastLiveAt: z.string().nullable(), lastFallbackAt: z.string().nullable(),
        stale: z.boolean(),
      }),
      aiDecisions: z.array(z.object({
        id: z.number(), agentName: z.string(), role: z.string(), coin: z.string(), vote: z.string(),
        confidence: z.number(), reasoning: z.string(), model: z.string(), source: z.string(), createdAt: z.string(),
      })),
      openPositions: z.array(memePositionShape),
      closedTrades: z.array(memePositionShape),
      decisions: z.array(z.object({
        id: z.number(), coin: z.string(), direction: z.string(), outcome: z.string(), reason: z.string(),
        votes: z.array(z.object({ agent: z.string(), role: z.string(), strategy: z.string(), vote: z.string(), confidence: z.number().optional(), reasoning: z.string().optional(), source: z.string().optional(), weight: z.number().optional() })),
        setup: setupShape.nullable(),
        createdAt: z.string(),
      })),
      virality: z.object({
        updatedAt: z.string().nullable(),
        signals: z.array(z.object({
          symbol: z.string(), name: z.string(), tokenAddress: z.string(), score: z.number(), summary: z.string(),
          sources: z.array(z.object({ title: z.string(), url: z.string() })), createdAt: z.string(),
        })),
      }),
      trial: z.object({
        active: z.boolean(), label: z.string(), status: z.string(), daysElapsed: z.number(), daysTotal: z.number(),
        endsAt: z.string().nullable(),
        criteria: z.array(z.object({ label: z.string(), ok: z.boolean(), detail: z.string() })),
      }),
    }),
    async handler(ctx) {
      requireAuthenticated(ctx); // §12 P2: caller authorisation — first statement, before any DB access.
      const db = ctx.db<typeof schema>();
      const acct = await ensureMemeAccount(ctx);
      await ensureMemeRisk(ctx);
      const team = await ensureMemeAgents(ctx);
      let market: MemeMarketData | null = null;
      try { market = await loadMemeMarket(ctx); } catch { market = null; }
      const pump = await loadPumpLaunches(ctx);
      const posRows = await db.select().from(schema.memePositions).orderBy(desc(schema.memePositions.id));
      // Price open launch positions by mint (fresh feed, then direct
      // by-mint lookup for pairs that aged out of the latest list).
      const launchPrices = new Map<string, number>();
      for (const l of pump.launches) if (l.priceUsd != null) launchPrices.set(l.address, l.priceUsd);
      const openLaunchMints = posRows.filter((p) => p.status === "open" && p.tokenAddress && !launchPrices.has(p.tokenAddress)).map((p) => p.tokenAddress);
      if (openLaunchMints.length > 0) {
        const extra = await loadLaunchPricesByMint(openLaunchMints);
        for (const [mint, price] of extra) launchPrices.set(mint, price);
      }
      const open = posRows.filter((p) => p.status === "open").map((p) => toMemePosition(p, market, launchPrices));
      const closedRows = posRows.filter((p) => p.status === "closed");
      const closed = closedRows.slice(0, 50).map((p) => toMemePosition(p, null));
      const floating = open.reduce((a, p) => a + p.pnl, 0);
      const wins = closedRows.filter((p) => p.pnl > 0).length;
      const { status: riskStatus, risk } = await computeMemeRiskStatus(ctx, market, launchPrices);
      const perf = metricsFromPnls([...closedRows].reverse().map((p) => p.pnl), acct.startingBalance);
      const statsMap = new Map<number, { trades: number; wins: number; pnl: number; open: number }>();
      for (const p of posRows) {
        if (p.agentId == null) continue;
        const s = statsMap.get(p.agentId) ?? { trades: 0, wins: 0, pnl: 0, open: 0 };
        if (p.status === "open") s.open++;
        else { s.trades++; s.pnl += p.pnl; if (p.pnl > 0) s.wins++; }
        statsMap.set(p.agentId, s);
      }
      const decisionRows = await db.select().from(schema.memeDecisions).orderBy(desc(schema.memeDecisions.id)).limit(30);
      // §12 P2 (B-11): a dashboard poll must NEVER finalise a trial. The
      // verdict is computed for display only; the stored row is finalised
      // only by the explicit owner-only finalizeTrial action or by the
      // tick path (tickMeme, owner-or-schedule) via finalizeExpiredTrials.
      const trialRow = await activeMemeTrial(ctx);
      const latestTrial = trialRow ?? (await db.select().from(schema.memeTrials).orderBy(desc(schema.memeTrials.id)).limit(1))[0] ?? null;
      const latestVerdict = latestTrial ? await memeTrialVerdict(ctx, latestTrial) : null;
      // Meme brain status — from the meme team's OWN recorded votes
      // (meme_ai_decisions only) and its OWN endpoint/credential
      // references. T-11: Meme never borrows the Forex key.
      const memeAgentRows = await db.select().from(schema.memeAgents);
      const memeConfigured = memeAgentRows.filter((r) => r.endpointUrl.trim().length > 0 && r.credentialRef != null && r.credentialRef.trim().length > 0);
      const creds = memeConfigured[0] ? { endpointUrl: memeConfigured[0].endpointUrl, masked: maskRef(memeConfigured[0].credentialRef!) } : null;
      const memeAiRows = await db.select().from(schema.memeAiDecisions).orderBy(desc(schema.memeAiDecisions.id)).limit(40);
      const recent10 = memeAiRows.slice(0, 10);
      const recentLive = recent10.filter((r) => r.source === "nvidia").length;
      const brainStatus: "live" | "mixed" | "offline" | "idle" = recent10.length === 0 ? "idle" : recentLive === recent10.length ? "live" : recentLive === 0 ? "offline" : "mixed";
      const lastVoteAt = memeAiRows[0]?.createdAt ?? null;
      const lastLiveAt = memeAiRows.find((r) => r.source === "nvidia")?.createdAt ?? null;
      const lastFallbackAt = memeAiRows.find((r) => r.source === "fallback")?.createdAt ?? null;
      return {
        account: {
          balance: acct.balance, equity: round2(acct.balance + floating), startingBalance: acct.startingBalance,
          floatingPnl: round2(floating), totalPnl: round2(acct.balance - acct.startingBalance),
          totalTrades: closedRows.length, wins, winRate: closedRows.length ? round2((wins / closedRows.length) * 100) : 0,
          killSwitch: acct.killSwitch === 1, openCount: open.length,
        },
        feed: {
          live: !!market && isFeedLive(market.fetchedAt, Date.now(), "meme"), // 11D: T-05 120s, was 5 min
          source: "Yahoo Finance · crypto",
          asOf: market && market.fetchedAt > 0 ? new Date(market.fetchedAt).toISOString() : null,
        },
        risk: {
          dailyLoss: riskStatus.dailyLoss, dailyLossPct: riskStatus.dailyLossPct, dailyLossCapUsd: riskStatus.dailyLossCapUsd,
          dailyLossUsedPct: riskStatus.dailyLossUsedPct, drawdown: riskStatus.drawdown, drawdownPct: riskStatus.drawdownPct,
          maxDrawdownPct: risk.maxDrawdownPct, drawdownUsedPct: riskStatus.drawdownUsedPct,
          peakEquity: riskStatus.peakEquity, openCount: riskStatus.openCount, totalNotional: riskStatus.totalNotional,
          breached: riskStatus.breached, breachReasons: riskStatus.breachReasons, nearLimit: riskStatus.nearLimit,
        },
        riskSettings: {
          riskPctPerTrade: risk.riskPctPerTrade, dailyLossCapPct: risk.dailyLossCapPct, maxDrawdownPct: risk.maxDrawdownPct,
          maxPositionUsd: risk.maxPositionUsd, maxOpenPositions: risk.maxOpenPositions,
          stopLossPct: risk.stopLossPct, takeProfitPct: risk.takeProfitPct, autoKill: risk.autoKill === 1,
        },
        performance: {
          profitFactor: perf.profitFactor, sharpe: perf.sharpe, sortino: perf.sortino, maxDrawdownPct: perf.maxDrawdownPct,
          expectancy: perf.expectancy, avgWin: perf.avgWin, avgLoss: perf.avgLoss, netPnl: perf.netPnl,
        },
        market: MEME_COINS.flatMap((c) => {
          const st = market?.coins[c.symbol];
          if (!st) return [];
          return [{
            symbol: c.symbol, name: c.name, price: st.price,
            changePct: Math.round(((st.price - st.open) / st.open) * 100000) / 1000,
            decimals: c.decimals, color: c.color, glyph: c.glyph, history: st.history,
          }];
        }),
        launches: pump.launches.map((l) => ({ ...l, tradeable: launchTradeable(l) })),
        launchesAsOf: pump.fetchedAt > 0 ? new Date(pump.fetchedAt).toISOString() : null,
        agents: team.map((a) => {
          const s = statsMap.get(a.id);
          return {
            id: a.id, name: a.name, role: a.role, description: a.description, strategy: a.strategy,
            coins: a.coins.split(",").map((x) => x.trim()).filter(Boolean), status: a.status,
            trades: s?.trades ?? 0, wins: s?.wins ?? 0, pnl: round2(s?.pnl ?? 0), openPositions: s?.open ?? 0,
            modelUsed: FLEET_MODEL, hasAiBrain: !!creds,
          };
        }),
        brain: {
          status: brainStatus, model: FLEET_MODEL,
          endpointUrl: creds?.endpointUrl ?? "", apiKeyMasked: creds?.masked ?? "", configured: !!creds,
          recentLive, recentTotal: recent10.length,
          lastVoteAt: lastVoteAt ? lastVoteAt.toISOString() : null,
          lastLiveAt: lastLiveAt ? lastLiveAt.toISOString() : null,
          lastFallbackAt: lastFallbackAt ? lastFallbackAt.toISOString() : null,
          stale: lastVoteAt != null && Date.now() - lastVoteAt.getTime() > BRAIN_STALE_MS,
        },
        aiDecisions: memeAiRows.slice(0, 12).map((r) => ({
          id: r.id, agentName: r.agentName, role: r.role, coin: r.coin, vote: r.vote,
          confidence: r.confidence, reasoning: r.reasoning, model: r.modelName, source: r.source, createdAt: r.createdAt.toISOString(),
        })),
        openPositions: open,
        closedTrades: closed,
        decisions: decisionRows.map((dRow) => {
          let votes: { agent: string; role: string; strategy: string; vote: string; confidence?: number; reasoning?: string; source?: string; weight?: number }[] = [];
          try { votes = JSON.parse(dRow.votesJson) as typeof votes; } catch { votes = []; }
          let setup: z.infer<typeof setupShape> | null = null;
          if (dRow.setupJson) { try { setup = JSON.parse(dRow.setupJson) as z.infer<typeof setupShape>; } catch { setup = null; } }
          return { id: dRow.id, coin: dRow.coin, direction: dRow.direction, outcome: dRow.outcome, reason: dRow.reason, votes, setup, createdAt: dRow.createdAt.toISOString() };
        }),
        virality: await (async () => {
          const v = await loadVirality(ctx).catch(() => ({ signals: [] as ViralityHit[], latestAt: null }));
          return {
            updatedAt: v.latestAt ? v.latestAt.toISOString() : null,
            signals: v.signals.map((s) => ({ symbol: s.symbol, name: s.name, tokenAddress: s.tokenAddress, score: s.score, summary: s.summary, sources: s.sources, createdAt: s.createdAt.toISOString() })),
          };
        })(),
        trial: {
          active: !!latestTrial && latestTrial.status === "active",
          label: latestTrial?.label ?? "",
          status: latestTrial?.status ?? "none",
          daysElapsed: latestVerdict?.daysElapsed ?? 0,
          daysTotal: latestVerdict?.daysTotal ?? 0,
          endsAt: latestTrial ? latestTrial.endsAt.toISOString() : null,
          criteria: latestVerdict?.criteria ?? [],
        },
      };
    },
  }),

  tickMeme: defineAction({
    description: "Ticks ONLY the meme server: refreshes live meme prices, settles meme stop-loss/take-profit, enforces meme risk guards and lets the meme council trade. Never touches Forex.",
    request: z.object({}),
    response: z.object({ ok: z.literal(true), opened: z.number(), closed: z.number() }),
    async handler(ctx): Promise<{ ok: true; opened: number; closed: number }> {
      requireOwnerOrSchedule(ctx); // §12 P2: caller authorisation — first statement, before any DB access.
      const db = ctx.db<typeof schema>();
      // Section 17 Task B — protective-only mode. The old startup
      // check (assertStartupAnchorVerified) THREW on an audit outage,
      // so the tick could not start at all: no settlement, no
      // auto-kill, no protective work of any kind (F-16F-01). The tick
      // now CATCHES the failure and runs protective-only instead:
      // settlements + risk enforcement run (Class 1, outbox-backed);
      // startup recovery is DEFERRED (its latch stays unset, so the
      // next healthy tick retries it — pending requests stay pending
      // and entries are blocked anyway); trial finalisation and
      // virality spawns are skipped; the council never runs. A tick
      // that ran protective-only returns ok:true with opened:0 — the
      // protective work DID happen; only new risk was refused.
      let protectiveOnly = false;
      try {
        await assertTickStartupAudit(db as never);
      } catch (e) {
        protectiveOnly = true;
        try {
          await addLog(ctx, "SYSTEM", "warn", `Audit authority unavailable at tick startup — protective-only mode: settlements and kill-switch enforcement continue; no new entries until audit is restored. (${e instanceof Error ? e.message : String(e)})`);
        } catch { /* observability must not kill protective work */ }
      }
      // §23 freeze: read the authoritative freeze state from disk
      // (never cached, never derived from client/scheduler/agent state).
      // A frozen tick still settles positions and auto-kills; the
      // council never runs, startup recovery is deferred (§9.3 — a
      // pending execution_requests row stays pending while frozen, it
      // is neither linked nor abandoned), and trial finalisation is
      // deferred. An UNREADABLE freeze state degrades the tick to
      // protective-only (D-1–D-6: never read as "not frozen"). The
      // freeze does not stop the tick itself — settlements still need
      // ticks, and the binding refusal happens in executeEntry.
      let frozenMeme = false;
      try {
        const freezeSnap = await readFreezeStateStandalone(rawMutationClient(db));
        frozenMeme = freezeSnap.effective.meme;
      } catch (e) {
        protectiveOnly = true;
        frozenMeme = true;
        try {
          await addLog(ctx, "SYSTEM", "warn", `Freeze state unreadable at meme tick startup — protective-only mode: settlements continue; no new entries until freeze state can be verified. (${e instanceof Error ? e.message : String(e)})`);
        } catch { /* observability must not kill protective work */ }
      }
      // §15 T3 (R-4): startup recovery — reconcile pending execution
      // requests exactly once per process, on the first tick after the
      // anchor latch. A recovery failure (audit outage) propagates and
      // the tick fails closed rather than trading on an unreconciled
      // book. Later ticks skip it (runStartupRecoveryOnce latches).
      // §17 Task B: in protective-only mode recovery is DEFERRED, not
      // attempted — it requires the audit authority, and its pending
      // requests are harmless while entries are blocked.
      // §17 Task B (degrade, don't abort): a recovery failure OUTSIDE
      // protective-only mode — the audit service dying mid-tick, after
      // startup passed — also degrades the tick to protective-only
      // instead of aborting it. Trading on an unreconciled book stays
      // impossible (entries are blocked by the executeEntry gate AND
      // by the protectiveOnly flag), but settlements and auto-kill
      // still run. The failure is logged loudly and the recovery
      // latch stays unset, so the next tick retries.
      // §23: recovery is ALSO deferred while frozen (frozenMeme) —
      // pending requests stay pending; they are never re-driven while
      // frozen (§9.3).
      if (!protectiveOnly && !frozenMeme) {
        try {
          const recovery = await runStartupRecoveryOnce(ctx);
          if (recovery.ran && recovery.linked + recovery.abandoned + recovery.blocked > 0) {
            await addLog(ctx, "SYSTEM", "warn", `Startup recovery: ${recovery.linked} pending execution(s) linked to committed positions, ${recovery.abandoned} abandoned (never executed), ${recovery.blocked} blocked as ambiguous — see audit events execution_recovered_linked / execution_recovered_abandoned / recovery_blocked_unresolved.`);
          }
        } catch (e) {
          protectiveOnly = true;
          try {
            await addLog(ctx, "SYSTEM", "warn", `Startup recovery failed — degrading to protective-only mode: settlements and kill-switch enforcement continue; no new entries until audit is restored and recovery succeeds. (${e instanceof Error ? e.message : String(e)})`);
          } catch { /* observability must not kill protective work */ }
        }
      } else {
        try {
          await addLog(ctx, "SYSTEM", "warn", frozenMeme ? "Startup recovery deferred — freeze active; pending executions stay pending and no new entries will open." : "Startup recovery deferred — audit unavailable; pending executions stay pending and no new entries will open.");
        } catch { /* observability must not kill protective work */ }
      }
      await ensureMemeAccount(ctx);
      const market = await loadMemeMarket(ctx);
      // §12 P2 (B-11): trial finalisation lives on the tick path (and in
      // the owner-only finalizeTrial action) — never in a read action.
      // §17 Task B: skipped in protective-only mode (deferred; safe
      // because entries are blocked during the outage anyway). A
      // finalisation failure also degrades to protective-only rather
      // than aborting the tick (same reasoning as recovery above).
      // §23: also skipped while frozen (R-13 — finalisation unlocks
      // risk changes, so it waits for release).
      if (!protectiveOnly && !frozenMeme) {
        try {
          await finalizeExpiredTrials(ctx, "meme");
        } catch (e) {
          protectiveOnly = true;
          try {
            await addLog(ctx, "SYSTEM", "warn", `Trial finalisation failed — degrading to protective-only mode. (${e instanceof Error ? e.message : String(e)})`);
          } catch { /* observability must not kill protective work */ }
        }
      }
      const pump = await loadPumpLaunches(ctx);
      let closed = 0;
      const openRows = await db.select().from(schema.memePositions).where(eq(schema.memePositions.status, "open"));
      // Launch positions price from DexScreener: the fresh feed first,
      // then a direct by-mint lookup for pairs that aged out of it.
      const launchPrices = new Map<string, number>();
      for (const l of pump.launches) if (l.priceUsd != null) launchPrices.set(l.address, l.priceUsd);
      const missingMints = openRows.filter((p) => p.tokenAddress && !launchPrices.has(p.tokenAddress)).map((p) => p.tokenAddress);
      if (missingMints.length > 0) {
        const extra = await loadLaunchPricesByMint(missingMints);
        for (const [mint, price] of extra) launchPrices.set(mint, price);
      }
      for (const pos of openRows) {
        const price = market.coins[pos.coin]?.price ?? (pos.tokenAddress ? launchPrices.get(pos.tokenAddress) : undefined);
        if (price == null) continue;
        let reason: string | null = null;
        if (pos.stopLossPrice != null && ((pos.direction === "buy" && price <= pos.stopLossPrice) || (pos.direction === "sell" && price >= pos.stopLossPrice))) reason = "Stop loss";
        if (pos.takeProfitPrice != null && ((pos.direction === "buy" && price >= pos.takeProfitPrice) || (pos.direction === "sell" && price <= pos.takeProfitPrice))) reason = "Take profit";
        if (!reason && !pos.tokenAddress) {
          // Analytics exit (established coins): trend flipped against
          // the trade with momentum confirming — no random exits.
          const st = market.coins[pos.coin];
          if (st) reason = memeExitReason(pos, st);
        }
        if (!reason && pos.tokenAddress && pos.direction === "buy") {
          // Launch collapse exit: the launch tape has turned violently
          // against a long before its wide stop is reached.
          const l = pump.launches.find((x) => x.address === pos.tokenAddress);
          if (l && l.priceChangeH1 != null && l.priceChangeH1 <= -30 && price < pos.entryPrice * 0.93) {
            reason = `Analytics exit — launch momentum collapsed (1h ${l.priceChangeH1.toFixed(0)}% on the DexScreener tape)`;
          }
        }
        if (reason) {
          const pnl = await settleMemeClose(ctx, pos, price, reason);
          if (pnl != null) closed++;
        }
      }
      const { status, risk } = await computeMemeRiskStatus(ctx, market, launchPrices);
      // Hard meme breach + auto-kill: meme agents pause, meme kill switch
      // engages — the Forex fleet is not involved in any way.
      const hardBreach = status.breachReasons.some((r) => r.startsWith("Meme daily") || r.startsWith("Meme max drawdown"));
      const acctNow = await ensureMemeAccount(ctx);
      if (hardBreach && risk.autoKill === 1 && acctNow.killSwitch !== 1) {
        // §17 Task B (F-16F-01 fix, meme side): same protective path
        // as Forex — flip first, audit best-effort + outbox, never
        // throw for audit reasons. A failed flip is logged loudly;
        // the breach is still standing.
        const engaged = await engageProtectiveShutdown(db as never, "meme", "system", `MEME RISK LIMIT BREACHED — auto kill switch engaged. ${status.breachReasons.join(" · ")}`);
        if (!engaged.ok) {
          await addLog(ctx, "SYSTEM", "error", `MEME RISK LIMIT BREACHED but the auto kill switch FAILED to engage: ${engaged.error ?? "unknown error"} — verify the meme kill switch manually. ${status.breachReasons.join(" · ")}`);
        } else if (!engaged.event.audited) {
          await addLog(ctx, "SYSTEM", "warn", engaged.event.outboxed
            ? `Meme auto kill switch engaged; engagement queued in the emergency outbox (${engaged.event.eventId}) for reconciliation — audit authority unavailable.`
            : `Meme auto kill switch engaged but its audit record was LOST: ${engaged.event.outboxError ?? "unknown audit failure"}`);
        }
      }
      const opened = (protectiveOnly || hardBreach || frozenMeme) ? 0 : await runMemeCouncil(ctx, market, status, pump);
      // Keep Hype Scout's virality research fresh (throttled inside).
      // §17 Task B: skipped in protective-only mode — research spawns
      // are not protective work and must not write during an outage.
      if (!protectiveOnly) await maybeSpawnViralityResearch(ctx).catch(() => false);
      if (opened > 0 || closed > 0) ctx.invalidateQueries();
      return { ok: true, opened, closed };
    },
  }),

  refreshVirality: defineAction({
    description: "Asks Hype Scout to re-run its X / web virality research for the meme council. The research runs as a background task and saves its findings (with sources) through saveViralitySignals; this returns as soon as the task is accepted.",
    request: z.object({}),
    response: z.object({ ok: z.literal(true), spawned: z.boolean() }),
    async handler(ctx): Promise<{ ok: true; spawned: boolean }> {
      requireOwner(ctx); // §12 P2: caller authorisation — first statement, before any DB access.
      const spawned = await maybeSpawnViralityResearch(ctx, true);
      return { ok: true, spawned };
    },
  }),

  saveViralitySignals: defineAction({
    description: "Saves Hype Scout's virality research (called by the research task): replaces the stored meme virality signals with the tokens it found going viral on X / the web, each with a score, a summary and the source links it actually read. Signals without sources are dropped — no evidence, no signal. Owner only, and only while a live Hype Scout research binding exists: refreshVirality (or the tick's throttled spawn) must have recorded a research spawn within the last 2 hours, which this call consumes. Without that binding the write is refused (fail-closed, B-07) — a caller-supplied dedupeKey is never trusted on its own.",
    request: z.object({
      dedupeKey: z.string().max(64).optional(),
      signals: z.array(z.object({
        symbol: z.string().trim().min(1).max(24),
        name: z.string().trim().max(80).default(""),
        tokenAddress: z.string().trim().max(64).default(""),
        score: z.number().min(0).max(100),
        summary: z.string().trim().min(1).max(500),
        sources: z.array(z.object({ title: z.string().trim().max(200), url: z.string().url().max(500) })).min(1).max(6),
      })).max(12),
    }),
    response: z.object({ ok: z.literal(true), saved: z.number() }),
    async handler(ctx, args): Promise<{ ok: true; saved: number }> {
      requireOwner(ctx); // §12 P2: caller authorisation — first statement, before any DB access.
      // §24: virality-signal replacement is refused while frozen — a
      // fabricated signal could steer the meme council's next
      // (post-release) trade. The write now lands inside one
      // MutationService transaction (inventoryId
      // "save_virality_signals") with the freeze decision, the spawn
      // consumption, the table replacement and the audit row; the
      // spawn-binding check is re-run inside the transaction
      // (revalidate) so a second concurrent save cannot spend the
      // same spawn.
      // §12 P2 (B-07): a caller-supplied dedupeKey, if present, must be
      // the research key — but it is NOT the binding. The binding is the
      // server-recorded spawn row (see maybeSpawnViralityResearch): the
      // write is refused unless an unconsumed spawn younger than 2h
      // exists, and the write consumes it, so one spawn authorises
      // exactly one save. No spawn row exists yet in any DB that has
      // never run refreshVirality — those writes fail closed by design.
      if (args.dedupeKey !== undefined && args.dedupeKey !== "meme-virality-research") {
        throw new Error("dedupeKey must be \"meme-virality-research\" for Hype Scout research writes.");
      }
      const db = ctx.db<typeof schema>();
      const spawnRows = await db.select().from(schema.viralityResearchSpawns)
        .where(and(eq(schema.viralityResearchSpawns.dedupeKey, "meme-virality-research"), sql`consumed_at IS NULL`))
        .orderBy(asc(schema.viralityResearchSpawns.id)).limit(1);
      const spawn = spawnRows[0];
      if (!spawn || Date.now() - spawn.spawnedAt.getTime() > 2 * 60 * 60_000) {
        throw new Error("No live Hype Scout research binding — run refreshVirality first (owner) so a research spawn is recorded; virality writes are refused without one (fail-closed, B-07).");
      }
      // §15 T3 (R-1): gate before the spawn is consumed and the table
      // is replaced — the virality_signals_saved audit event must not
      // fail after the evidence was wiped. The gate stays at this
      // layer (the service does not enforce it, L-S19-1).
      await assertAuditWritable(db);
      const clean = args.signals.filter((s) => s.sources.length > 0);
      const result = await executeMutation(rawMutationClient(db), {
        actor: auditActor(ctx).actor,
        caller: callerProof(ctx, { binding: { inventoryId: "save_virality_signals", client: rawMutationClient(db) } }),
        action: "virality_signals_saved",
        entity: "meme_virality_signals",
        entityId: null,
        beforeJson: JSON.stringify(null),
        afterJson: JSON.stringify({ saved: clean.length, symbols: clean.map((s) => s.symbol.toUpperCase()), spawnId: spawn.id, dedupeKey: "meme-virality-research" }),
        mutationClass: "risk_increasing",
        freezeScope: "meme",
        inventoryId: "save_virality_signals",
        revalidate: async (tx) => {
          const rows = await tx.execute({ sql: "SELECT id, spawned_at FROM virality_research_spawns WHERE id = ? AND consumed_at IS NULL", args: [spawn.id] });
          const row = rows.rows[0] as { spawned_at: number } | undefined;
          if (!row) throw new Error("MUTATION_REFUSED: virality research binding already consumed — run refreshVirality first");
          if (Date.now() - row.spawned_at > 2 * 60 * 60_000) throw new Error("MUTATION_REFUSED: virality research binding expired — run refreshVirality first");
        },
        mutate: async () => {
          await db.update(schema.viralityResearchSpawns).set({ consumedAt: new Date() }).where(eq(schema.viralityResearchSpawns.id, spawn.id));
          await db.delete(schema.memeViralitySignals);
          for (const s of clean) {
            await db.insert(schema.memeViralitySignals).values({
              symbol: s.symbol.toUpperCase(), name: s.name, tokenAddress: s.tokenAddress,
              score: Math.round(s.score * 10) / 10, summary: s.summary, sourcesJson: JSON.stringify(s.sources),
            });
          }
        },
      });
      if (!result.ok) throw new Error(result.reason ?? "virality signals refused by the MutationService");
      ctx.invalidateQueries();
      return { ok: true, saved: clean.length };
    },
  }),

  openMemePosition: defineAction({
    description: "Opens a manual paper position in the meme portfolio only, at the live price, sized in USD notional and guarded by the meme risk limits.",
    request: z.object({
      coin: z.enum(["DOGE", "SHIB", "PEPE", "BONK", "WIF", "FLOKI"]),
      direction: z.enum(["buy", "sell"]),
      notionalUsd: z.number().min(10).max(1000),
    }),
    response: z.object({ ok: z.literal(true), id: z.number() }),
    async handler(ctx, args): Promise<{ ok: true; id: number }> {
      requireOwner(ctx); // §12 P2: caller authorisation — first statement, before any DB access.
      const acct = await ensureMemeAccount(ctx);
      if (acct.killSwitch === 1) throw new Error("The meme kill switch is on — release it before opening meme trades.");
      const market = await loadMemeMarket(ctx);
      const { status, risk } = await computeMemeRiskStatus(ctx, market);
      if (status.breached) throw new Error(`Meme risk limit reached: ${status.breachReasons.join(" · ")}`);
      if (args.notionalUsd > risk.maxPositionUsd) throw new Error(`Meme max position is $${risk.maxPositionUsd.toFixed(2)} — meme trades stay small by design.`);
      if (args.notionalUsd > status.balance) throw new Error("Not enough meme paper balance for that position size.");
      const st = market.coins[args.coin];
      if (!st) throw new Error(`No live price for ${args.coin} right now.`);
      const price = st.price;
      const sl = args.direction === "buy" ? price * (1 - risk.stopLossPct / 100) : price * (1 + risk.stopLossPct / 100);
      const tp = args.direction === "buy" ? price * (1 + risk.takeProfitPct / 100) : price * (1 - risk.takeProfitPct / 100);
      // T-03: the ONLY production insertion path — shared executeEntry().
      // Manual origin: decisionId stays NULL (never fabricated).
      const memeManualEntry = await executeEntry(ctx, {
        server: "meme", decisionId: null, idempotencyKey: randomUUID(), origin: "manual",
        asset: args.coin, direction: args.direction, agentId: null, agentName: "Manual",
        entryPrice: price, notionalUsd: args.notionalUsd, quantity: args.notionalUsd / price,
        stopLossPrice: sl, takeProfitPrice: tp, maxOpenPositions: risk.maxOpenPositions,
        price: { instrument: args.coin, instrumentClass: "meme", price, priceAtMs: st.priceAtMs ?? st.fetchedAtMs ?? Date.now(), fetchedAtMs: st.fetchedAtMs ?? Date.now(), source: st.source ?? "cache" },
        // Manual entry is user-directed (no council provenance). The risk
        // record is the user's chosen notional over the configured stop.
        requestedRiskUsd: (args.notionalUsd * risk.stopLossPct) / 100,
        effectiveRiskUsd: (args.notionalUsd * risk.stopLossPct) / 100,
        requestedRiskPct: status.equity > 0 ? ((args.notionalUsd * risk.stopLossPct) / 100 / status.equity) * 100 : null,
        effectiveRiskPct: status.equity > 0 ? ((args.notionalUsd * risk.stopLossPct) / 100 / status.equity) * 100 : null,
        monetaryRiskUsd: (args.notionalUsd * risk.stopLossPct) / 100,
      });
      if (!memeManualEntry.ok) throw new Error(`Could not open meme position: ${memeManualEntry.reason}`);
      ctx.invalidateQueries();
      return { ok: true, id: memeManualEntry.positionId };
    },
  }),

  closeMemePosition: defineAction({
    description: "Closes one open meme position at the live price and settles its P&L into the meme account only.",
    request: z.object({ id: z.number().int().positive() }),
    response: z.object({ ok: z.literal(true), pnl: z.number() }),
    async handler(ctx, args): Promise<{ ok: true; pnl: number }> {
      requireOwner(ctx); // §12 P2: caller authorisation — first statement, before any DB access.
      const db = ctx.db<typeof schema>();
      const row = (await db.select().from(schema.memePositions).where(eq(schema.memePositions.id, args.id)))[0];
      if (!row || row.status !== "open") throw new Error("That meme position is not open.");
      const market = await loadMemeMarket(ctx);
      let price = market.coins[row.coin]?.price;
      if (price == null && row.tokenAddress) {
        const byMint = await loadLaunchPricesByMint([row.tokenAddress]);
        price = byMint.get(row.tokenAddress);
      }
      if (price == null) throw new Error(`No live price for ${row.coin} right now.`);
      const pnl = await settleMemeClose(ctx, row, price, "Manual close");
      if (pnl == null) throw new Error("That meme position was already settled.");
      ctx.invalidateQueries();
      return { ok: true, pnl };
    },
  }),

  setMemeAgentStatus: defineAction({
    description: "Starts, pauses or stops one meme-team agent. Affects only the meme server.",
    request: z.object({ id: z.number().int().positive(), status: z.enum(["running", "paused", "stopped"]) }),
    response: z.object({ ok: z.literal(true) }),
    async handler(ctx, args): Promise<{ ok: true }> {
      requireOwner(ctx); // §12 P2: caller authorisation — first statement, before any DB access.
      const db = ctx.db<typeof schema>();
      const row = (await db.select().from(schema.memeAgents).where(eq(schema.memeAgents.id, args.id)))[0];
      if (args.status === "running") {
        // §24: START/RESUME is Class 2 RISK-INCREASING — starting a
        // meme agent re-enables future entries, so it is refused while
        // frozen. The status flip now lands inside one MutationService
        // transaction with the freeze decision and the audit row
        // (inventoryId "agent_start_resume"), replacing the §23
        // handler-level gate. The fail-closed Class 2 gate
        // (assertRiskIncreasingAllowed) stays at this layer (L-S19-1).
        await assertRiskIncreasingAllowed(db as never, "agent_start_resume", "meme");
        const result = await executeMutation(rawMutationClient(db), {
          actor: auditActor(ctx).actor,
          caller: callerProof(ctx, { binding: { inventoryId: "agent_start_resume", client: rawMutationClient(db) } }),
          action: "meme_agent_status_changed",
          entity: "meme_agents",
          entityId: args.id,
          beforeJson: JSON.stringify({ status: row?.status ?? null }),
          afterJson: JSON.stringify({ status: args.status }),
          mutationClass: "risk_increasing",
          freezeScope: "meme",
          inventoryId: "agent_start_resume",
          mutate: async () => {
            await db.update(schema.memeAgents).set({ status: args.status }).where(eq(schema.memeAgents.id, args.id));
          },
        });
        if (!result.ok) throw new Error(result.reason ?? "meme agent start refused by the MutationService");
      } else {
        // PAUSE/STOP is Class 1 PROTECTIVE (§17 Task B): mutation
        // first, audit best-effort + outbox — must succeed during an
        // audit outage.
        await db.update(schema.memeAgents).set({ status: args.status }).where(eq(schema.memeAgents.id, args.id));
        if (row) {
          const ev = await recordProtectiveEvent(db as never, auditActor(ctx).actor, "meme_agent_status_changed", "meme_agents", args.id, { status: row.status }, { status: args.status });
          if (!ev.audited && !ev.outboxed) {
            await addLog(ctx, "SYSTEM", "error", `Meme agent ${row.name} ${args.status} but its audit record was LOST: ${ev.outboxError ?? "unknown audit failure"}`);
          } else if (ev.outboxed) {
            await addLog(ctx, "SYSTEM", "warn", `Meme agent ${row.name} ${args.status}; status change queued in the emergency outbox (${ev.eventId}) — audit authority unavailable.`);
          }
        }
      }
      ctx.invalidateQueries();
      return { ok: true };
    },
  }),

  setMemeKillSwitch: defineAction({
    description: "Engages or releases the meme portfolio's own kill switch. The Forex kill switch is a different switch and is not touched. §25: every transition requires an explicit confirmation (confirmed=true, expectedCurrent = the state the confirmation dialog showed, reason ≥ 10 chars) and a stable operationId, exactly as the Forex kill switch (§24 Task 8); the server refuses unconfirmed, stale, duplicate and conflicting submissions, and the response carries the verified post-call state.",
    request: z.object({
      on: z.boolean(),
      // §25 — explicit confirmation (required by the handler, not just
      // the dialog): confirmed must be literally true, expectedCurrent
      // is the kill-switch state the dialog showed the owner, reason
      // is recorded in the audit trail. A bare toggle tap is refused.
      confirmed: z.boolean(),
      expectedCurrent: z.boolean(),
      reason: z.string().min(10).max(500),
      // §20 Hybrid D + §25: stable operation id for exactly-once
      // effect on BOTH directions (client-generated UUID per
      // transition; server-generated when absent). Bound to the
      // per-server action ("meme_kill_switch_engaged" /
      // "meme_kill_switch_released") — reuse for another action, or
      // for the Forex switch, is refused (F-R2-1).
      operationId: z.string().min(1).max(128).optional(),
    }),
    response: z.object({
      ok: z.literal(true),
      replayed: z.boolean().optional(),
      alreadyInState: z.boolean().optional(),
      /** Kill-switch state re-read from the meme account row after the transition. */
      verifiedState: z.boolean().optional(),
    }),
    async handler(ctx, args): Promise<{ ok: true; replayed?: boolean; alreadyInState?: boolean; verifiedState?: boolean }> {
      requireOwner(ctx); // §12 P2: caller authorisation — first statement, before any DB access.
      // §25: confirmation + stale-UI validation before any DB write (a
      // refused request changes nothing and writes nothing). Same
      // contract as the Forex kill switch (server/src/killSwitch.ts).
      const { intended, expectedCurrent, reason } = assertKillSwitchConfirmation({ enabled: args.on, confirmed: args.confirmed, expectedCurrent: args.expectedCurrent, reason: args.reason });
      const operationId = args.operationId ?? randomUUID();
      const db = ctx.db<typeof schema>();
      const raw = rawMutationClient(db);
      const actor = auditActor(ctx).actor;
      const verifyState = async (): Promise<boolean> => {
        const row = (await raw.execute("SELECT kill_switch FROM meme_account WHERE id = 1")).rows[0] as { kill_switch: number } | undefined;
        return row?.kill_switch === 1;
      };
      if (args.on) {
        // §17 Task B — ENGAGE is Class 1 PROTECTIVE (see setKillSwitch
        // above). Supersedes the §15 A-05 refusal for the engage
        // direction; RELEASE below still refuses (Class 2).
        // §25: duplicate operationIds replay the stored result; a
        // conflicting reuse (same id, different action — including
        // the Forex switch's actions) is refused; the Dec-10
        // already-engaged shape is a no-op.
        const prior = await findKillSwitchIntent(raw, operationId);
        const reuse = checkKillSwitchIntentReuse(prior, operationId, "meme_kill_switch_engaged");
        if (reuse) {
          const verified = await verifyState();
          return { ok: true as const, replayed: true, verifiedState: verified };
        }
        const acct = await ensureMemeAccount(ctx);
        const currentOn = acct.killSwitch === 1;
        const decision = decideKillSwitchTransition(currentOn, intended, expectedCurrent);
        if (decision === "already") {
          // Already engaged: the Dec-10 accidental-reversal shape.
          // No flip, no new audit event (§17-B no-op behaviour).
          const verified = await verifyState();
          return { ok: true as const, alreadyInState: true, verifiedState: verified };
        }
        const engaged = await engageProtectiveShutdown(db as never, "meme", actor, `Owner engaged the meme kill switch: ${reason}`);
        if (!engaged.ok) throw new Error(`Meme kill switch FAILED to engage: ${engaged.error ?? "unknown error"} — verify the meme account row and retry.`);
        // Dedup sugar: record the intent AFTER the flip (see
        // killSwitch.ts header — the audit/outbox event is the
        // evidence, this row is the replay key). The intent action is
        // the Meme-specific "meme_kill_switch_engaged" so a Forex
        // operationId can never replay as a Meme engage.
        await recordKillSwitchEngageIntent(raw, { operationId, actor, beforeOn: currentOn, afterOn: true, reason, alreadyEngaged: engaged.alreadyEngaged, action: "meme_kill_switch_engaged" });
        const auditNote = engaged.event.audited
          ? "Engagement audited."
          : engaged.event.outboxed
            ? `Engagement queued in the emergency outbox (${engaged.event.eventId}) for reconciliation — audit authority unavailable.`
            : `Engagement audit record LOST: ${engaged.event.outboxError ?? "unknown audit failure"} — the switch IS engaged; the loss is visible to health as a Critical discrepancy.`;
        await addLog(ctx, "SYSTEM", "error", `MEME KILL SWITCH ENGAGED — no new meme trades will open. ${engaged.agentsPaused} meme agent(s) paused. Reason: ${reason}. Operation ${operationId}. ${auditNote}${engaged.error ? ` WARNING: ${engaged.error}` : ""}`);
        const verified = await verifyState();
        if (!verified) throw new Error("Meme kill switch engage could not be verified — the meme account row does not show the switch ON after the transition. Treat the state as UNVERIFIED and re-read before acting.");
        ctx.invalidateQueries();
        return { ok: true as const, verifiedState: verified };
      }
      // RELEASE is Class 2 RISK-INCREASING: fail-closed while the
      // audit authority or the integrity checks are unavailable.
      // §20 Hybrid D: intent + conditional flip + audit row in ONE
      // transaction via the MutationService (replaces the §17-B
      // audit-first-then-update sequence, which could strand an
      // audit row for a release that never landed, and vice versa
      // on crash). The fail-closed anchor/integrity gate stays at
      // the action layer, as in §19 (L-S19-1 gate half — the anchor
      // half is closed in §24: the service now advances the anchor
      // post-commit). A replay of the same operationId
      // returns the stored result without a second flip or audit
      // row. The flip is conditional (WHERE killSwitch = 1): a
      // release requested when the switch is already off is still
      // recorded (before {on:false}), preserving the pre-§20
      // behaviour of auditing the release request; distinct-id
      // double releases still double-audit (residual L-S20-2).
      // §25: stale-UI check before the mutation — a release whose
      // dialog showed ON while the server is already OFF is the
      // alreadyInState no-op (recorded by the service, as before); a
      // release whose dialog showed OFF while the server is ON is
      // stale and refused. The service action is the Meme-specific
      // "meme_kill_switch_released" (intent + audit event), so a
      // Forex release operationId can never replay as a Meme release.
      await assertRiskIncreasingAllowed(db as never, "kill_switch_release", "meme");
      const acct = await ensureMemeAccount(ctx);
      const currentOn = acct.killSwitch === 1;
      const prior = await findKillSwitchIntent(raw, operationId);
      const reuse = checkKillSwitchIntentReuse(prior, operationId, "meme_kill_switch_released");
      if (reuse) {
        const verified = await verifyState();
        return { ok: true as const, replayed: true, verifiedState: verified };
      }
      const decision = decideKillSwitchTransition(currentOn, intended, expectedCurrent);
      if (decision === "already") {
        // Already released: still recorded by the service below
        // (pre-§20 behaviour — a release request is audited even
        // when it changes nothing), with before {on:false}.
      }
      const release = await executeMutation(raw, {
        operationId,
        actor,
        // §25 merge (authority leg): the service boundary (R24-4)
        // refuses kill_switch_release without an owner-classified
        // caller and an explicit confirmation — the handlers branch
        // predates that boundary check, so pass both through here.
        caller: callerProof(ctx, { binding: { inventoryId: "kill_switch_release", client: raw } }),
        confirmation: { confirmed: true, expectedCurrent, reason },
        action: "meme_kill_switch_released",
        entity: "meme_account",
        entityId: 1,
        beforeJson: JSON.stringify({ on: currentOn, reason }),
        afterJson: JSON.stringify({ on: false, reason }),
        mutationClass: "risk_increasing",
        // §23: kill-switch release is freeze-gated in-transaction —
        // releasing while frozen is refused (freeze_active:meme).
        freezeScope: "meme",
        inventoryId: "kill_switch_release",
        revalidate: async (tx) => {
          // The account row must exist inside the transaction: a
          // flip against a missing row would affect zero rows while
          // the audit row claimed a release (§14 GB-22 shape).
          const row = (await tx.execute("SELECT id FROM meme_account WHERE id = 1")).rows[0];
          if (!row) throw new Error("MUTATION_REFUSED: meme account row missing — cannot verify kill-switch state; refusing to claim a release");
        },
        mutate: async (tx) => {
          await tx.execute({
            sql: "UPDATE meme_account SET kill_switch = 0, updated_at = ? WHERE id = 1 AND kill_switch = 1",
            args: [Date.now()],
          });
        },
        effectCheck: async (tx) => {
          const row = (await tx.execute("SELECT kill_switch FROM meme_account WHERE id = 1")).rows[0] as { kill_switch: number } | undefined;
          return row?.kill_switch === 0;
        },
      });
      if (!release.ok) throw new Error(release.reason ?? "Meme kill switch release refused by the MutationService");
      await addLog(ctx, "SYSTEM", "success", `Meme kill switch released — meme agents can be started again. Reason: ${reason}. Operation ${operationId}.${release.replayed ? " (replay, no second change)" : ""}`);
      const verified = await verifyState();
      if (verified) throw new Error("Meme kill switch release could not be verified — the meme account row still shows the switch ON after the transition. Treat the state as UNVERIFIED and re-read before acting.");
      ctx.invalidateQueries();
      return { ok: true as const, replayed: release.replayed, alreadyInState: decision === "already", verifiedState: verified };
    },
  }),

  // ---- Section 23: central freeze authority ----
  // setFreeze is the ONLY way to change freeze state. Human owner only
  // (requireOwnerHuman — the owner's agent delegate, the scheduled
  // worker, peers and unauthenticated callers are all refused before
  // any DB access). Release is refused on Cloudflare (D-23-01 default:
  // human/agent indistinguishable there). Engage pauses running agents
  // for the affected scope(s); release re-enables nothing by itself —
  // kill switches stay as they are and agents stay paused until the
  // owner explicitly resumes them. D-23-01–D-23-16 are all unanswered;
  // the fail-closed defaults in the design are implemented here, and no
  // answer is invented.
  setFreeze: defineAction({
    description: "Engages or releases the central trading freeze (Section 23). While active, no risk-increasing operation may run on the affected scope. Engage pauses running agents. Release re-enables nothing by itself — kill switches stay as they are and agents stay paused until explicitly resumed. Human owner only; release is refused on Cloudflare.",
    request: z.object({
      scope: z.enum(["global", "forex", "meme"]).default("global"),
      on: z.boolean(),
      reason: z.string().min(10).max(500),
      operationId: z.string().min(1).max(128).optional(),
    }),
    response: z.object({
      ok: z.literal(true), scope: z.string(), active: z.boolean(),
      operationId: z.string(), replayed: z.boolean(),
      alreadyActive: z.boolean().optional(), alreadyInactive: z.boolean().optional(),
    }),
    async handler(ctx, args): Promise<{ ok: true; scope: string; active: boolean; operationId: string; replayed: boolean; alreadyActive?: boolean; alreadyInactive?: boolean }> {
      requireOwnerHuman(ctx); // FIRST statement, before any DB access — a refused caller learns nothing about freeze state.
      rejectCallerSuppliedIdentity(args);
      // §24 Task 4 (R6-4 fix): the freeze module verifies the caller
      // itself. Mint a single-use token from the platform caller
      // context here; the token (not a caller-supplied label) is what
      // engageFreeze / releaseFreeze trust. authorizeFreezeTransition
      // throws for owner_agent/schedule/peer/unauthenticated callers
      // and for a Cloudflare release (D-23-01/D-23-02).
      const token = authorizeFreezeTransition(ctx, args.on ? "engage" : "release", args.scope);
      const db = ctx.db<typeof schema>();
      const raw = rawMutationClient(db);
      // §25 R24-2: (re-)arm the strict verifier from persistent
      // config before reading it, so a process that started without
      // the env set (or whose startup probe ran before the config
      // landed) still submits transitions when env-configured. Never
      // throws; a malformed config leaves the verifier unarmed and
      // the transition proceeds local-only (§23 behaviour).
      // NOTE (§27): this engage/release path does NOT route through
      // MutationService.executeMutation, so the §27 unconfigured
      // refusal in assertFreezeForMutation does not apply to it.
      // Freeze transitions carry their own token verification and
      // ledger replay (freeze.ts); risk-increasing mutations behind
      // them still refuse when unconfigured.
      await ensureFreezeAuthorityInitialized();
      // §24-AB: when an authority verifier is registered, transitions
      // are submitted for KMS-signed receipts (engage submits after
      // the flip; release verifies the current state BEFORE the flip
      // and refuses on any verification problem). No verifier → the
      // calls behave exactly as in §23 (local-only, unverified).
      const verifier = getFreezeAuthorityVerifier();
      const authority = verifier ? makeFreezeAuthorityHooks(verifier) : undefined;
      if (args.on) {
        const res = await engageFreeze(raw, {
          scope: args.scope, caller: token,
          reason: args.reason, operationId: args.operationId, via: "owner_action", authority,
        });
        if (!res.ok) throw new Error(`Freeze FAILED to engage: ${res.reason ?? "unknown error"} — verify the freeze state and retry. The freeze is NOT claimed on.`);
        await addLog(ctx, "SYSTEM", "error", `TRADING FREEZE ENGAGED (${args.scope}) — no new risk-increasing operations will run. ${res.agentsPaused ?? 0} agent(s) paused.${res.outboxed ? ` Engagement queued in the emergency outbox (${res.outboxEventId}) — audit authority unavailable.` : ""}`);
        ctx.invalidateQueries();
        return { ok: true as const, scope: args.scope, active: true, operationId: res.operationId, replayed: res.replayed, alreadyActive: res.alreadyActive ?? false };
      }
      // Release: Class 2 — flip + transition + intent + audit row in ONE
      // transaction (releaseFreeze). Then the R-1 anchor advance: if the
      // anchor cannot advance past the release, re-engage immediately
      // (compensating action) so a release is never left committed but
      // unanchored.
      const res = await releaseFreeze(raw, {
        scope: args.scope, caller: token,
        reason: args.reason, operationId: args.operationId, via: "owner_action", authority,
      });
      if (!res.ok) throw new Error(`Freeze release refused: ${res.reason ?? "unknown error"}`);
      if (!res.alreadyInactive) {
        try {
          await advanceAuditAnchor(db as never, res.auditSeq);
        } catch (anchorErr) {
          // §24: the compensating re-engage uses a purpose-bound token
          // (engage-only, bound to this release) — it cannot release,
          // and no caller-supplied label is involved.
          const comp = await engageFreeze(raw, {
            scope: args.scope, caller: authorizeCompensatingReengage(res.operationId, args.scope),
            reason: `anchor advance failed after release — compensating re-engage (release ${res.operationId})`,
            operationId: `${res.operationId}-compensate`, via: "automatic", trigger: "anchor-advance-failed", authority,
          });
          await addLog(ctx, "SYSTEM", "error", `Freeze release COMPENSATED — the audit anchor could not advance after the release, so the freeze was re-engaged (${comp.ok ? "re-engage ok" : `re-engage FAILED: ${comp.reason ?? "unknown"}`} — operator intervention required).`);
          throw new Error(`Freeze release rolled back by compensating re-engage: the audit anchor could not advance (${anchorErr instanceof Error ? anchorErr.message : String(anchorErr)}) — the freeze is active again.`);
        }
      }
      await addLog(ctx, "SYSTEM", "success", `Trading freeze released (${args.scope}) — kill switches and agent pauses are UNCHANGED; resume agents explicitly before trading resumes.`);
      ctx.invalidateQueries();
      return { ok: true as const, scope: args.scope, active: false, operationId: res.operationId, replayed: res.replayed, alreadyInactive: res.alreadyInactive ?? false };
    },
  }),

  getFreezeStatus: defineAction({
    description: "Returns the authoritative server freeze state (global/forex/meme scopes + effective per-server booleans). Read-only; never throws for an unreadable state — it reports freeze unknown (fail-closed display: unknown is never rendered as 'not frozen').",
    request: z.object({}),
    response: z.object({
      status: z.enum(["active", "inactive", "unknown"]),
      global: z.object({ active: z.boolean(), version: z.number(), reason: z.string(), activatedAt: z.string().nullable(), activatedBy: z.string().nullable() }).nullable(),
      forex: z.object({ active: z.boolean(), version: z.number(), reason: z.string(), activatedAt: z.string().nullable(), activatedBy: z.string().nullable() }).nullable(),
      meme: z.object({ active: z.boolean(), version: z.number(), reason: z.string(), activatedAt: z.string().nullable(), activatedBy: z.string().nullable() }).nullable(),
      effective: z.object({ forex: z.boolean(), meme: z.boolean() }),
      freezeOk: z.boolean(),
      freezeDetail: z.string().nullable(),
      // §25 R24-2: authority enforcement status for the freeze
      // display — enforced means strict mode is armed and the
      // in-transaction authority leg runs on every protected
      // mutation; null mode means no authority is configured
      // (local-only, §23 behaviour).
      authority: z.object({
        enforced: z.boolean(),
        mode: z.enum(["strict", "audit-only"]).nullable(),
        detail: z.string().nullable(),
      }).optional(),
    }),
    async handler(ctx) {
      requireAuthenticated(ctx);
      const db = ctx.db<typeof schema>();
      // §25 R24-2: (re-)arm the strict verifier from persistent
      // config, then report its status alongside the freeze state.
      // Best-effort — a failure here never hides the freeze state.
      let authority: { enforced: boolean; mode: "strict" | "audit-only" | null; detail: string | null } | undefined;
      try {
        const init = await ensureFreezeAuthorityInitialized();
        authority = { enforced: init.armed && init.mode === "strict", mode: init.mode, detail: init.detail ?? null };
      } catch {
        const st = getFreezeAuthorityInitStatus();
        authority = { enforced: st.armed && st.mode === "strict", mode: st.mode, detail: st.detail ?? null };
      }
      try {
        const snap = await readFreezeStateStandalone(rawMutationClient(db));
        const shape = (s: { active: boolean; version: number; reason: string; activatedAt: number | null; activatedBy: string | null }) => ({
          active: s.active, version: s.version, reason: s.reason,
          activatedAt: s.activatedAt != null ? new Date(s.activatedAt).toISOString() : null,
          activatedBy: s.activatedBy,
        });
        const active = snap.effective.forex || snap.effective.meme;
        return {
          status: (active ? "active" : "inactive") as "active" | "inactive",
          global: shape(snap.global), forex: shape(snap.forex), meme: shape(snap.meme),
          effective: snap.effective, freezeOk: true, freezeDetail: null as string | null,
          authority,
        };
      } catch (e) {
        // Unknown, never "inactive": the client treats unknown as frozen
        // for mutation purposes (§23-D §3.3). (§24 R6-1 / R4-2: the
        // unknown branch previously reported effective {false,false},
        // which any consumer reading `effective` alone would take as
        // "unfrozen" on an unverified state — it now reports {true,true},
        // matching verifyFreezeAtStartup and the getHealth catch branch.)
        return {
          status: "unknown" as const,
          global: null, forex: null, meme: null,
          // §24 (R4-2 fix): unknown is fail-closed — the client treats
          // it as frozen, so effective must say frozen too. Reporting
          // false here while the client blocks mutations would be a
          // contradictory display (and a reader that trusted effective
          // alone would think trading was open).
          effective: { forex: true, meme: true },
          freezeOk: false,
          freezeDetail: `FREEZE STATE UNKNOWN — trading status unverified: ${e instanceof Error ? e.message : String(e)}`,
          authority,
        };
      }
    },
  }),

  // T-07/AT-12: owner-only circuit-breaker reset. Validates the request
  // (owner actor, reason, defect-not-confirmed acknowledgement, platform
  // evidence review) and records it; the trip ledger is never cleared.
  resetCircuitBreaker: defineAction({
    description: "Resets a circuit-breaker block (asset, class, or platform scope). Owner only; the trip ledger is never cleared and the reset is audited.",
    request: z.object({
      scope: z.enum(["asset", "class", "platform"]),
      server: z.enum(["forex", "meme"]).optional(),
      asset: z.string().optional(),
      assetClass: z.string().optional(),
      reason: z.string().min(10),
      defectNotConfirmedAcknowledged: z.literal(true),
      evidenceReviewed: z.boolean().optional(),
      evidenceSummary: z.string().optional(),
    }),
    response: z.object({ ok: z.boolean(), reason: z.string().optional() }),
    async handler(ctx, args) {
      requireOwner(ctx); // §12 P2: caller authorisation — first statement, before any DB access.
      const db = ctx.db<typeof schema>();
      // §24: lifting a protective block is refused while frozen.
      // Platform scope (or no server) enforces on the global freeze; a
      // server-scoped reset enforces on that server's freeze (which
      // also covers the global row). The freeze decision is now
      // in-transaction inside recordBreakerReset's MutationService call
      // (inventoryId "breaker_reset"), replacing the §23 handler gate.
      const result = await recordBreakerReset(db, {
        scope: args.scope, server: args.server ?? null, asset: args.asset ?? null, assetClass: args.assetClass ?? null,
        actor: auditActor(ctx).actor, reason: args.reason,
        caller: callerProof(ctx, { binding: { inventoryId: "breaker_reset", client: rawMutationClient(db) } }),
        defectNotConfirmedAcknowledged: args.defectNotConfirmedAcknowledged,
        evidenceReviewed: args.evidenceReviewed ?? false, evidenceSummary: args.evidenceSummary ?? "",
      });
      if (!result.ok) return { ok: false as const, reason: result.reason };
      ctx.invalidateQueries();
      return { ok: true as const };
    },
  }),

  updateMemeRiskSettings: defineAction({
    description: "Updates the meme portfolio's own risk controls (locked while a meme proof trial runs). Forex risk settings are separate and untouched.",
    request: z.object({
      riskPctPerTrade: z.number().min(0.1).max(2),
      dailyLossCapPct: z.number().min(0.5).max(10),
      maxDrawdownPct: z.number().min(1).max(25),
      maxPositionUsd: z.number().min(10).max(500),
      maxOpenPositions: z.number().int().min(1).max(10),
      stopLossPct: z.number().min(2).max(30),
      takeProfitPct: z.number().min(5).max(100),
      autoKill: z.boolean(),
      // §19 Hybrid D: stable operation id for exactly-once effect
      // (client-generated UUID per save; server-generated when absent).
      operationId: z.string().min(1).max(128).optional(),
      // §19 REM-14: required when the write exceeds the owner-intent
      // baseline (risk_intent_baseline); recorded in the intent + audit.
      overrideReason: z.string().min(10).max(500).optional(),
    }),
    response: z.object({ ok: z.literal(true) }),
    async handler(ctx, args): Promise<{ ok: true }> {
      requireOwner(ctx); // §12 P2: caller authorisation — first statement, before any DB access.
      await assertNoMemeTrialLock(ctx, "changing meme risk settings");
      const db = ctx.db<typeof schema>();
      // §19: the fail-closed audit-anchor gate stays at the action layer
      // (as before §19) — the MutationService is transport, not policy.
      // Without this call a corrupt anchor would no longer refuse the
      // change (regression caught by S15-A-03).
      await assertAuditWritable(db);
      const before = await ensureMemeRisk(ctx);
      const after = {
        riskPctPerTrade: args.riskPctPerTrade, dailyLossCapPct: args.dailyLossCapPct, maxDrawdownPct: args.maxDrawdownPct,
        maxPositionUsd: args.maxPositionUsd, maxOpenPositions: args.maxOpenPositions,
        stopLossPct: args.stopLossPct, takeProfitPct: args.takeProfitPct, autoKill: args.autoKill ? 1 : 0,
      };
      const beforeJson = {
        riskPctPerTrade: before.riskPctPerTrade, dailyLossCapPct: before.dailyLossCapPct, maxDrawdownPct: before.maxDrawdownPct,
        maxPositionUsd: before.maxPositionUsd, maxOpenPositions: before.maxOpenPositions,
        stopLossPct: before.stopLossPct, takeProfitPct: before.takeProfitPct, autoKill: before.autoKill,
      };
      // §19 Hybrid D (Class 2): intent + conditional mutation + audit row
      // in ONE transaction; intent-baseline policy enforced; a replay of
      // the same operationId returns the stored result without a second
      // mutation or audit row. Replaces the §12 audit-first-then-update
      // sequence, which could strand an audit row for a change that never
      // landed (and vice versa on crash).
      const result = await executeRiskChange(rawMutationClient(db), {
        operationId: args.operationId,
        actor: auditActor(ctx).actor,
        caller: callerProof(ctx, { binding: { inventoryId: "risk_settings_update", client: rawMutationClient(db) } }),
        server: "meme",
        action: "meme_risk_settings_updated",
        entity: "meme_risk_settings",
        entityId: 1,
        before: beforeJson,
        after,
        overrideReason: args.overrideReason,
        apply: async (tx) => {
          await tx.execute({
            sql: "UPDATE meme_risk_settings SET risk_pct_per_trade = ?, daily_loss_cap_pct = ?, max_drawdown_pct = ?, max_position_usd = ?, max_open_positions = ?, stop_loss_pct = ?, take_profit_pct = ?, auto_kill = ?, updated_at = ? WHERE id = 1",
            args: [after.riskPctPerTrade, after.dailyLossCapPct, after.maxDrawdownPct, after.maxPositionUsd, after.maxOpenPositions, after.stopLossPct, after.takeProfitPct, after.autoKill, Date.now()],
          });
        },
        effectCheck: async (tx) => {
          const row = (await tx.execute("SELECT risk_pct_per_trade, daily_loss_cap_pct, max_drawdown_pct, max_position_usd, max_open_positions, stop_loss_pct, take_profit_pct, auto_kill FROM meme_risk_settings WHERE id = 1")).rows[0] as Record<string, number> | undefined;
          return !!row
            && row.risk_pct_per_trade === after.riskPctPerTrade && row.daily_loss_cap_pct === after.dailyLossCapPct
            && row.max_drawdown_pct === after.maxDrawdownPct && row.max_position_usd === after.maxPositionUsd
            && row.max_open_positions === after.maxOpenPositions && row.stop_loss_pct === after.stopLossPct
            && row.take_profit_pct === after.takeProfitPct && row.auto_kill === after.autoKill;
        },
        revalidate: async (tx) => {
          // Trial lock re-checked INSIDE the transaction: a trial started
          // between the pre-check above and the mutation refuses here.
          const active = (await tx.execute("SELECT id FROM meme_trials WHERE status = 'active' LIMIT 1")).rows[0];
          if (active) throw new Error("MUTATION_REFUSED: a meme proof trial is running — risk changes are locked");
        },
      });
      if (!result.ok) throw new Error(result.reason ?? "Meme risk change refused by the MutationService");
      // §19 REM-14: the pre-§19 handler wrote NO log row for this change
      // (production-era handler: update + updatedAt only), which is why
      // the 2026-12-09 00:05:57 EET rewrite left no trace. Every change
      // now also writes a terminal log row with before → after.
      await addLog(ctx, "SYSTEM", "warn", `Meme risk controls updated (op ${result.operationId}${result.replayed ? " — replay, no second change" : ""}${result.intentOverride ? " — INTENT OVERRIDE" : ""}) — risk ${before.riskPctPerTrade}% → ${after.riskPctPerTrade}%/trade, daily cap ${before.dailyLossCapPct}% → ${after.dailyLossCapPct}%, max drawdown ${before.maxDrawdownPct}% → ${after.maxDrawdownPct}%, max position $${before.maxPositionUsd} → $${after.maxPositionUsd}`);
      ctx.invalidateQueries();
      return { ok: true };
    },
  }),

  // §19 Task A: read-only drift check — live risk values vs the
  // owner-intent baseline. Detection only, never silent repair.
  getRiskDrift: defineAction({
    description: "Compares live Forex and Meme risk settings against the owner-intent baseline (risk_intent_baseline) and reports drift. Read-only; repairs nothing.",
    request: z.object({}),
    response: z.object({
      checkedAt: z.string(),
      drifted: z.boolean(),
      entries: z.array(z.object({ server: z.string(), field: z.string(), live: z.number(), intended: z.number(), drifted: z.boolean() })),
      baselines: z.array(z.object({ server: z.string(), status: z.string() })),
    }),
    async handler(ctx) {
      requireOwner(ctx);
      const db = ctx.db<typeof schema>();
      const drift = await checkRiskDrift(rawMutationClient(db));
      return {
        checkedAt: drift.checkedAt,
        drifted: drift.drifted,
        entries: drift.entries.map((e) => ({ server: e.server, field: e.field, live: e.live, intended: e.intended, drifted: e.drifted })),
        baselines: drift.baselines,
      };
    },
  }),


  startMemeTrial: defineAction({
    description: "Starts the meme portfolio's own locked proof trial, judged only on meme trades closed after the start. The Forex trial is separate and untouched.",
    request: z.object({ weeks: z.number().int().min(1).max(12).default(4), label: z.string().trim().max(80).default(""), protocol: trialProtocolInputShape.optional() }),
    response: z.object({ ok: z.literal(true), id: z.number(), protocolHash: z.string().nullable() }),
    async handler(ctx, args): Promise<{ ok: true; id: number; protocolHash: string | null }> {
      requireOwner(ctx); // §12 P2: caller authorisation — first statement, before any DB access.
      // §24: starting a locked meme trial is refused while frozen. The
      // insert now lands inside one MutationService transaction with
      // the freeze decision and the audit row (inventoryId
      // "trial_start"), replacing the §23 handler gate.
      const existing = await activeMemeTrial(ctx);
      if (existing) throw new Error(`Meme proof trial "${existing.label}" is already running until ${existing.endsAt.toISOString().slice(0, 10)}.`);
      const db = ctx.db<typeof schema>();
      // §15 T3 (R-1): gate before the insert — a failing audit store
      // refuses the trial start outright. The gate stays at this layer
      // (the service does not enforce it, L-S19-1); the audit row
      // itself is now the service row, written in-transaction with the
      // insert (entityId null — L-S24-2 — the trial id is in afterJson
      // via the label/weeks and is returned to the caller).
      await assertAuditWritable(db);
      const acct = await ensureMemeAccount(ctx);
      let market: MemeMarketData | null = null;
      try { market = await loadMemeMarket(ctx); } catch { market = null; }
      const { status } = await computeMemeRiskStatus(ctx, market);
      const closedCount = (await db.select({ id: schema.memePositions.id }).from(schema.memePositions).where(eq(schema.memePositions.status, "closed"))).length;
      const now = new Date();
      const ends = new Date(now.getTime() + args.weeks * 7 * 86_400_000);
      const label = args.label || `Meme proof run · ${args.weeks} weeks`;
      const frozen = args.protocol ? freezeTrialProtocol("meme", label, args.protocol) : null;
      let trialId = 0;
      const result = await executeMutation(rawMutationClient(db), {
        actor: auditActor(ctx).actor,
        caller: callerProof(ctx, { binding: { inventoryId: "trial_start", client: rawMutationClient(db) } }),
        action: "trial_started",
        entity: "meme_trials",
        entityId: null,
        beforeJson: JSON.stringify(null),
        afterJson: JSON.stringify({ label, weeks: args.weeks, protocolHash: frozen?.protocolHash ?? null }),
        mutationClass: "risk_increasing",
        freezeScope: "meme",
        inventoryId: "trial_start",
        // §24: the audit row's entityId is the new trial id (resolved
        // after mutate). (The old audit-first row had entityId null;
        // the service row is strictly more informative.)
        resolveEntityId: () => trialId,
        revalidate: async (tx) => {
          const rows = await tx.execute("SELECT id FROM meme_trials WHERE status = 'active' LIMIT 1");
          if (rows.rows.length > 0) throw new Error("MUTATION_REFUSED: a meme proof trial is already running — end it first");
        },
        mutate: async () => {
          const inserted = await db.insert(schema.memeTrials).values({
            label, status: "active", weeks: args.weeks, startedAt: now, endsAt: ends,
            startBalance: acct.balance, startEquity: status.equity, startClosedTrades: closedCount,
            protocolHash: frozen?.protocolHash ?? null, protocolJson: frozen?.protocolJson ?? null,
            minTrades: frozen?.protocol.minUniqueTrades ?? null, minMonths: frozen?.protocol.minMonths ?? null,
            gateBStatus: "not_evaluated",
          }).returning({ id: schema.memeTrials.id });
          trialId = inserted[0]?.id ?? 0;
        },
      });
      if (!result.ok) throw new Error(result.reason ?? "meme trial start refused by the MutationService");
      const inserted = [{ id: trialId }];
      await addLog(ctx, "SYSTEM", "success", frozen
        ? `MEME PROOF TRIAL STARTED — "${label}": protocol FROZEN · hash ${frozen.protocolHash.slice(0, 16)}… · min ${frozen.protocol.minUniqueTrades} unique trades / ${frozen.protocol.minMonths} months · PF >= ${frozen.protocol.pfThreshold} · Gate B parameters PROPOSED, pending owner approval.`
        : `MEME PROOF TRIAL STARTED — "${label}": SCREENING-ONLY (no pre-registered protocol) — result can never be presented as Gate B proof.`);
      ctx.invalidateQueries();
      return { ok: true, id: inserted[0]?.id ?? 0, protocolHash: frozen?.protocolHash ?? null };
    },
  }),

  endMemeTrial: defineAction({
    description: "Ends the active meme proof trial early, which marks it FAILED. Only affects the meme server.",
    request: z.object({}),
    response: z.object({ ok: z.literal(true) }),
    async handler(ctx): Promise<{ ok: true }> {
      requireOwner(ctx); // §12 P2: caller authorisation — first statement, before any DB access.
      // §24: ending a meme trial is refused while frozen. The
      // conditional update now lands inside one MutationService
      // transaction with the freeze decision and the audit row
      // (inventoryId "trial_end"), replacing the §23 handler gate.
      const trial = await activeMemeTrial(ctx);
      if (!trial) throw new Error("No meme proof trial is running.");
      const db = ctx.db<typeof schema>();
      // §12 P2: conditional update — two concurrent end calls race here;
      // exactly one wins the active→failed transition, the loser sees
      // zero rows and is refused instead of writing a second audit row.
      // The loser's refusal is recorded durably as a rejected intent
      // (operation_intents, state rejected) — that replaces the old
      // compensating trial_end_aborted audit event. §15 T3 (R-1): the
      // audit gate stays at this layer (L-S19-1).
      await assertAuditWritable(db);
      const result = await executeMutation(rawMutationClient(db), {
        actor: auditActor(ctx).actor,
        caller: callerProof(ctx, { binding: { inventoryId: "trial_end", client: rawMutationClient(db) } }),
        action: "trial_ended_early",
        entity: "meme_trials",
        entityId: trial.id,
        beforeJson: JSON.stringify({ status: "active", label: trial.label }),
        afterJson: JSON.stringify({ status: "failed", verdict: "FAILED — ended early by the user before the duration completed." }),
        mutationClass: "risk_increasing",
        freezeScope: "meme",
        inventoryId: "trial_end",
        mutate: async () => {
          const updated = await db.update(schema.memeTrials).set({ status: "failed", verdict: "FAILED — ended early by the user before the duration completed.", endedAt: new Date() }).where(and(eq(schema.memeTrials.id, trial.id), eq(schema.memeTrials.status, "active"))).returning({ id: schema.memeTrials.id });
          if (updated.length === 0) throw new Error("MUTATION_REFUSED: no active meme proof trial to end — the trial was already ended by a concurrent call");
        },
        effectCheck: async (tx) => {
          const rows = await tx.execute({ sql: "SELECT status FROM meme_trials WHERE id = ?", args: [trial.id] });
          return (rows.rows[0] as { status: string } | undefined)?.status === "failed";
        },
      });
      if (!result.ok) throw new Error("No meme proof trial is running.");
      ctx.invalidateQueries();
      return { ok: true };
    },
  }),

  resetMemePortfolio: defineAction({
    description: "Resets ONLY the meme paper portfolio to a fresh balance, clearing meme positions and council decisions. The Forex account, positions and trial are never touched.",
    request: z.object({ startingBalance: z.number().min(100).max(100000).default(1000) }),
    response: z.object({ ok: z.literal(true) }),
    async handler(ctx, args): Promise<{ ok: true }> {
      // D-02 (owner decision 2026-12-13): delegation disallowed
      // entirely; reset_meme_portfolio is owner-only and this
      // handler writes the archive audit row BEFORE the service
      // gate, so the delegate must be refused here, before any
      // write — a refused delegate reset leaves no archive row.
      requireOwnerHuman(ctx); // first statement, before any DB access.
      const db = ctx.db<typeof schema>();
      // §24: a meme portfolio reset is refused while frozen (destroys
      // the book and clears the kill switch as a side effect). The
      // deletes + account rewrite now land inside one MutationService
      // transaction with the freeze decision and the audit row
      // (inventoryId "reset_meme_portfolio"), replacing the §23 handler
      // gate. The trial lock is checked before the call AND re-checked
      // inside the transaction (revalidate).
      await assertNoMemeTrialLock(ctx, "resetting the meme portfolio");
      // §15 T3 (R-1): the archive write IS the audit-first gate — verify
      // writability before it, so a failing audit store aborts the
      // reset before any delete (RS-03 behaviour, now explicit).
      await assertAuditWritable(db);
      const acct = await ensureMemeAccount(ctx);
      // §12 P2 (B-05): archive BEFORE deleting (see resetAccount).
      const posRows = await db.select().from(schema.memePositions);
      const decRows = await db.select().from(schema.memeDecisions);
      const aiRows = await db.select().from(schema.memeAiDecisions);
      const lessonRows = await db.select().from(schema.memeAgentLessons);
      await writeResetArchive(db, auditActor(ctx).actor, "meme_portfolio_reset_archived", "meme_account",
        { memePositions: posRows.length, openPositions: posRows.filter((p) => p.status === "open").length, memeDecisions: decRows.length, memeAiDecisions: aiRows.length, memeAgentLessons: lessonRows.length },
        { balanceBefore: acct.balance, startingBalanceBefore: acct.startingBalance, startingBalanceAfter: args.startingBalance });
      // The archive above is the audit-first gate (RS-03); the
      // deletes + account rewrite below are the service mutation. The
      // service audit row uses action "meme_portfolio_reset" — the
      // completion proof (writeResetCompleted, action
      // "meme_portfolio_reset_completed") is written after commit and
      // stays the authoritative completion record, so the two rows do
      // not double-count.
      let delPos: { id: number }[] = [];
      let delDec: { id: number }[] = [];
      let delAi: { id: number }[] = [];
      let delLessons: { id: number }[] = [];
      const result = await executeMutation(rawMutationClient(db), {
        actor: auditActor(ctx).actor,
        caller: callerProof(ctx, { binding: { inventoryId: "reset_meme_portfolio", client: rawMutationClient(db) } }),
        action: "meme_portfolio_reset",
        entity: "meme_account",
        entityId: 1,
        beforeJson: JSON.stringify({ balanceBefore: acct.balance, startingBalanceBefore: acct.startingBalance }),
        afterJson: JSON.stringify({ balanceAfter: args.startingBalance, startingBalanceAfter: args.startingBalance }),
        mutationClass: "risk_increasing",
        freezeScope: "meme",
        inventoryId: "reset_meme_portfolio",
        revalidate: async (tx) => {
          const rows = await tx.execute("SELECT id FROM meme_trials WHERE status = 'active' LIMIT 1");
          if (rows.rows.length > 0) throw new Error("MUTATION_REFUSED: a meme proof trial is running — end it before resetting the portfolio");
        },
        mutate: async () => {
          delPos = await db.delete(schema.memePositions).returning({ id: schema.memePositions.id });
          delDec = await db.delete(schema.memeDecisions).returning({ id: schema.memeDecisions.id });
          delAi = await db.delete(schema.memeAiDecisions).returning({ id: schema.memeAiDecisions.id });
          delLessons = await db.delete(schema.memeAgentLessons).returning({ id: schema.memeAgentLessons.id });
          await db.update(schema.memeAccount).set({
            balance: args.startingBalance, startingBalance: args.startingBalance, killSwitch: 0,
            peakEquity: args.startingBalance, dayStartEquity: args.startingBalance, dayAnchor: todayKey(), updatedAt: new Date(),
          }).where(eq(schema.memeAccount.id, 1));
        },
      });
      if (!result.ok) throw new Error(result.reason ?? "meme portfolio reset refused by the MutationService");
      // §15 Task 4 — completion proof (see writeResetCompleted): only
      // this event proves the reset ran; without it the archive above
      // is a Critical phantom reset. (Merged §15: T3's plain
      // writeAuditEvent completion and T4's writeResetCompleted wrote
      // the same action — keep only the latter, which carries the
      // actually-deleted counts.)
      await writeResetCompleted(db, auditActor(ctx).actor, "meme_portfolio_reset_completed", "meme_account",
        { memePositions: delPos.length, memeDecisions: delDec.length, memeAiDecisions: delAi.length, memeAgentLessons: delLessons.length },
        { balanceAfter: args.startingBalance, startingBalanceAfter: args.startingBalance });
      ctx.invalidateQueries();
      return { ok: true };
    },
  }),

  getMemeChat: defineAction({
    description: "Returns the MEME server group chat only: the meme team members (Moonshot, Degen Scout, Dip Sniper, Vol Shield), a live meme account snapshot, and the meme message thread. Real meme council decisions are materialised into the thread once each. Never reads Forex agents, Forex chat or Forex account data.",
    request: z.object({}),
    response: z.object({
      members: z.array(z.object({
        id: z.number(), name: z.string(), role: z.string(), duty: z.string(), status: z.string(),
        strategy: z.string(), isChief: z.boolean(), openPositions: z.number(), pnl: z.number(),
      })),
      messages: z.array(chatMessageShape),
      snapshot: chatSnapshotShape,
    }),
    async handler(ctx) {
      requireAuthenticated(ctx); // §12 P2: caller authorisation — first statement, before any DB access.
      const db = ctx.db<typeof schema>();
      const cx = await buildMemeChatCtx(ctx);
      // §17 Task C (C-1): materialising chatter inserts chat rows and
      // prunes the thread to 500 — a persistent, retention-affecting
      // write. It runs only for owner-class callers; peers read the
      // existing thread. The source vote/decision rows are never deleted.
      if (isOwnerClass(classifyCaller(ctx))) await materializeMemeChatter(ctx, cx);
      const posRows = await db.select().from(schema.memePositions);
      const stats = new Map<number, { open: number; pnl: number }>();
      for (const p of posRows) {
        if (p.agentId == null) continue;
        const s = stats.get(p.agentId) ?? { open: 0, pnl: 0 };
        if (p.status === "open") s.open++;
        else s.pnl += p.pnl;
        stats.set(p.agentId, s);
      }
      const chief = cx.agents.find((a) => a.role.toLowerCase().includes("chief"));
      const rows = await db.select().from(schema.memeChatMessages).orderBy(desc(schema.memeChatMessages.id)).limit(120);
      const messages: ChatMessageOut[] = rows.reverse().map((r) => ({
        id: r.id, senderType: r.senderType, senderName: r.senderName, role: r.role,
        text: r.text, kind: r.kind, createdAt: r.createdAt.toISOString(),
      }));
      return {
        members: cx.agents.map((a) => {
          const s = stats.get(a.id);
          return {
            id: a.id, name: a.name, role: a.role, duty: a.description, status: a.status,
            strategy: a.strategy, isChief: chief?.id === a.id, openPositions: s?.open ?? 0,
            pnl: Math.round((s?.pnl ?? 0) * 100) / 100,
          };
        }),
        messages,
        snapshot: memeChatSnapshot(cx),
      };
    },
  }),

  sendMemeChatMessage: defineAction({
    description: "Posts the user's message to the MEME server group chat and returns the meme agents' replies, written from a live meme snapshot only. Never trades, never touches Forex chat or the Forex account.",
    request: z.object({ text: z.string().trim().min(1).max(1000) }),
    response: z.object({
      userMessage: chatMessageShape,
      replies: z.array(chatMessageShape),
    }),
    async handler(ctx, args) {
      requireOwner(ctx); // §12 P2: caller authorisation — first statement, before any DB access.
      const db = ctx.db<typeof schema>();
      // §17 Task C (C-2): chat rows are owner-only persistent state —
      // refuse when the audit store is unwritable. No per-message audit
      // event: the chat row itself is the durable record.
      await assertAuditWritable(db);
      // §28 fix2b (R89-F2): handler-layer text bound (see forex).
      const userText = String(args.text ?? "").slice(0, 1000);
      const inserted = await db.insert(schema.memeChatMessages).values({
        senderType: "user", senderName: "You", role: "", text: userText, kind: "chat", sourceKey: "",
      }).returning({ id: schema.memeChatMessages.id, createdAt: schema.memeChatMessages.createdAt });
      const userRow = inserted[0];
      if (!userRow) throw new Error("Could not post your message — please try again.");
      const cx = await buildMemeChatCtx(ctx);
      const drafted = ((await inferMemeChatReplies(ctx, userText, cx)) ?? groundedMemeReplies(userText, cx)).slice(0, 12);
      const replies: ChatMessageOut[] = [];
      for (const r of drafted) {
        const agent = cx.agents.find((a) => a.name === r.agentName);
        const row = await db.insert(schema.memeChatMessages).values({
          senderType: "agent", senderName: r.agentName, agentId: agent?.id ?? null,
          role: agent?.role ?? "", text: r.text.slice(0, 1000), kind: "chat", sourceKey: "",
        }).returning({ id: schema.memeChatMessages.id, createdAt: schema.memeChatMessages.createdAt });
        if (row[0]) replies.push({
          id: row[0].id, senderType: "agent", senderName: r.agentName,
          role: agent?.role ?? "", text: r.text, kind: "chat",
          createdAt: row[0].createdAt.toISOString(),
        });
      }
      await pruneChat(ctx, true);
      ctx.invalidateQueries();
      return {
        userMessage: {
          id: userRow.id, senderType: "user", senderName: "You", role: "", text: userText,
          kind: "chat", createdAt: userRow.createdAt.toISOString(),
        },
        replies,
      };
    },
  }),

  getMemeMeetingBriefing: defineAction({
    description: "Starts a voice meeting with the meme team only: returns one spoken briefing line per meme agent, every line built from the live meme snapshot, and writes the briefing into the meme group chat. Never touches Forex.",
    request: z.object({}),
    response: z.object({
      lines: z.array(z.object({ agentName: z.string(), role: z.string(), text: z.string() })),
      snapshot: chatSnapshotShape,
      startedAt: z.string(),
    }),
    async handler(ctx) {
      requireOwner(ctx); // §12 P2: caller authorisation — first statement, before any DB access.
      const db = ctx.db<typeof schema>();
      // §17 Task C (C-2): briefing rows are owner-only persistent state —
      // refuse when the audit store is unwritable (gate before the first
      // insert; the chat rows themselves are the durable record).
      await assertAuditWritable(db);
      const cx = await buildMemeChatCtx(ctx);
      const lines = memeMeetingLines(cx).slice(0, 12);
      const startedAt = new Date();
      await db.insert(schema.memeChatMessages).values({
        senderType: "system", senderName: "Meeting", role: "", kind: "meeting",
        text: `Voice meeting started — ${new Set(lines.map((l) => l.agentName)).size} meme agents joined the call.`, sourceKey: "", createdAt: startedAt,
      });
      for (const l of lines) {
        const agent = cx.agents.find((a) => a.name === l.agentName);
        await db.insert(schema.memeChatMessages).values({
          senderType: "agent", senderName: l.agentName.slice(0, 128), agentId: agent?.id ?? null, role: l.role.slice(0, 128),
          text: l.text.slice(0, 1000), kind: "meeting", sourceKey: "",
        });
      }
      await pruneChat(ctx, true);
      ctx.invalidateQueries();
      return { lines, snapshot: memeChatSnapshot(cx), startedAt: startedAt.toISOString() };
    },
  }),

  logMemeMeetingEnd: defineAction({
    description: "Records the end of a meme voice meeting in the meme group chat with its real duration and the live meme snapshot at wrap-up.",
    request: z.object({ durationSeconds: z.number().int().min(0).max(14400) }),
    response: z.object({ ok: z.literal(true) }),
    async handler(ctx, args): Promise<{ ok: true }> {
      requireOwner(ctx); // §12 P2: caller authorisation — first statement, before any DB access.
      const db = ctx.db<typeof schema>();
      // §17 Task C (C-2): the meeting-end row is owner-only persistent
      // state — refuse when the audit store is unwritable (gate before
      // the first insert; the chat row itself is the durable record).
      await assertAuditWritable(db);
      const cx = await buildMemeChatCtx(ctx);
      const snap = memeChatSnapshot(cx);
      const mins = Math.floor(args.durationSeconds / 60);
      const secs = args.durationSeconds % 60;
      const dur = mins > 0 ? `${mins}m ${secs.toString().padStart(2, "0")}s` : `${secs}s`;
      await db.insert(schema.memeChatMessages).values({
        senderType: "system", senderName: "Meeting", role: "", kind: "meeting",
        text: `Voice meeting ended · ${dur} · at wrap-up: meme equity ${usd(snap.equity)}, ${snap.openCount} open meme position${snap.openCount === 1 ? "" : "s"}, floating ${usdSigned(snap.floatingPnl)}.`,
        sourceKey: "",
      });
      await pruneChat(ctx, true);
      ctx.invalidateQueries();
      return { ok: true };
    },
  }),

  getDashboard: defineAction({
    description: "Returns the paper account, live market prices, open positions, recent closed trades, agents summary and terminal logs.",
    request: z.object({}),
    response: z.object({
      account: z.object({
        balance: z.number(), equity: z.number(), startingBalance: z.number(),
        floatingPnl: z.number(), totalPnl: z.number(), totalTrades: z.number(),
        wins: z.number(), winRate: z.number(), killSwitch: z.boolean(), openCount: z.number(),
      }),
      feed: z.object({
        live: z.boolean(), source: z.string(), asOf: z.string().nullable(),
      }),
      risk: z.object({
        dailyLoss: z.number(), dailyLossPct: z.number(), dailyLossCapUsd: z.number(), dailyLossUsedPct: z.number(),
        drawdown: z.number(), drawdownPct: z.number(), maxDrawdownPct: z.number(), drawdownUsedPct: z.number(),
        peakEquity: z.number(), totalLots: z.number(), tradesToday: z.number(),
        breached: z.boolean(), breachReasons: z.array(z.string()), nearLimit: z.boolean(),
      }),
      performance: z.object({
        profitFactor: z.number().nullable(), sharpe: z.number().nullable(), sortino: z.number().nullable(), maxDrawdownPct: z.number(),
        expectancy: z.number(), avgWin: z.number(), avgLoss: z.number(), grossProfit: z.number(), grossLoss: z.number(),
      }),
      market: z.array(z.object({
        pair: z.string(), bid: z.number(), ask: z.number(), spread: z.number(),
        changePct: z.number(), decimals: z.number(), history: z.array(z.number()),
      })),
      agents: z.array(agentShape),
      openPositions: z.array(positionShape),
      closedTrades: z.array(positionShape),
      logs: z.array(z.object({
        id: z.number(), agentName: z.string(), level: z.string(), message: z.string(), createdAt: z.string(),
      })),
    }),
    async handler(ctx) {
      requireAuthenticated(ctx); // §12 P2: caller authorisation — first statement, before any DB access.
      const db = ctx.db<typeof schema>();
      const acct = await ensureAccount(ctx);
      const market = await loadMarket(ctx);
      const agentRows = await db.select().from(schema.agents).orderBy(asc(schema.agents.id));
      const stats = await agentStats(ctx);
      const posRows = await db.select().from(schema.positions).orderBy(desc(schema.positions.id));
      const open = posRows.filter((p) => p.status === "open").map((p) => toPosition(p, market));
      const closed = posRows.filter((p) => p.status === "closed").slice(0, 50).map((p) => toPosition(p, null));
      const floating = open.reduce((a, p) => a + p.pnl, 0);
      const totalPnl = acct.balance - acct.startingBalance;
      const allClosed = posRows.filter((p) => p.status === "closed");
      const wins = allClosed.filter((p) => p.pnl > 0).length;
      const { status: riskStatus } = await computeRiskStatus(ctx, market);
      const perf = metricsFromPnls([...allClosed].reverse().map((p) => p.pnl), acct.startingBalance);
      const logRows = await db.select().from(schema.logs).orderBy(desc(schema.logs.id)).limit(200);
      return {
        account: {
          balance: acct.balance,
          equity: Math.round((acct.balance + floating) * 100) / 100,
          startingBalance: acct.startingBalance,
          floatingPnl: Math.round(floating * 100) / 100,
          totalPnl: Math.round(totalPnl * 100) / 100,
          totalTrades: allClosed.length,
          wins,
          winRate: allClosed.length ? Math.round((wins / allClosed.length) * 1000) / 10 : 0,
          killSwitch: acct.killSwitch === 1,
          openCount: open.length,
        },
        feed: {
          live: isFeedLive(market.fetchedAt), // 11D: T-05 120s, was a looser 5 min
          source: FEED_SOURCE,
          asOf: market.fetchedAt > 0 ? new Date(market.fetchedAt).toISOString() : null,
        },
        risk: {
          dailyLoss: riskStatus.dailyLoss, dailyLossPct: riskStatus.dailyLossPct, dailyLossCapUsd: riskStatus.dailyLossCapUsd,
          dailyLossUsedPct: riskStatus.dailyLossUsedPct, drawdown: riskStatus.drawdown, drawdownPct: riskStatus.drawdownPct,
          maxDrawdownPct: riskStatus.maxDrawdownCapPct, drawdownUsedPct: riskStatus.drawdownUsedPct,
          peakEquity: riskStatus.peakEquity, totalLots: riskStatus.totalLots, tradesToday: riskStatus.tradesToday,
          breached: riskStatus.breached, breachReasons: riskStatus.breachReasons, nearLimit: riskStatus.nearLimit,
        },
        performance: {
          profitFactor: perf.profitFactor, sharpe: perf.sharpe, sortino: perf.sortino, maxDrawdownPct: perf.maxDrawdownPct,
          expectancy: perf.expectancy, avgWin: perf.avgWin, avgLoss: perf.avgLoss, grossProfit: perf.grossProfit, grossLoss: perf.grossLoss,
        },
        market: PAIRS.flatMap((cfg) => {
          const st = market.pairs[cfg.pair];
          if (!st) return [];
          const spread = cfg.spreadPips * cfg.pipSize;
          return [{
            pair: cfg.pair,
            bid: st.price,
            ask: Math.round((st.price + spread) * 100000) / 100000,
            spread: cfg.spreadPips,
            changePct: Math.round(((st.price - st.open) / st.open) * 100000) / 1000,
            decimals: cfg.decimals,
            history: st.history,
          }];
        }),
        agents: agentRows.map((r) => toAgent(r, stats.get(r.id))),
        openPositions: open,
        closedTrades: closed,
        logs: logRows.map((l) => ({ id: l.id, agentName: l.agentName, level: l.level, message: l.message, createdAt: l.createdAt.toISOString() })).reverse(),
      };
    },
  }),

  tickEngine: defineAction({
    description: "Refreshes live Forex prices when the cached feed is stale, revalues positions, checks stop-loss/take-profit, and lets running agents trade.",
    request: z.object({}),
    response: z.object({ ok: z.literal(true), opened: z.number(), closed: z.number() }),
    async handler(ctx): Promise<{ ok: true; opened: number; closed: number }> {
      requireOwnerOrSchedule(ctx); // §12 P2: caller authorisation — first statement, before any DB access.
      const db = ctx.db<typeof schema>();
      // Section 17 Task B — protective-only mode (see tickMeme above):
      // an audit outage no longer prevents the tick from starting. It
      // runs settlements + risk enforcement (Class 1, outbox-backed),
      // defers startup recovery and trial finalisation, and never
      // runs the council or solo entries. Returns ok:true with
      // opened:0 — the protective work DID happen.
      let protectiveOnly = false;
      try {
        await assertTickStartupAudit(db as never);
      } catch (e) {
        protectiveOnly = true;
        try {
          await addLog(ctx, "SYSTEM", "warn", `Audit authority unavailable at tick startup — protective-only mode: settlements and kill-switch enforcement continue; no new entries until audit is restored. (${e instanceof Error ? e.message : String(e)})`);
        } catch { /* observability must not kill protective work */ }
      }
      // §23 freeze: read the authoritative freeze state from disk
      // (never cached). A frozen tick still settles positions and
      // auto-kills; the council/solo entries never run, startup
      // recovery is deferred (§9.3), and trial finalisation is
      // deferred. An UNREADABLE freeze state degrades the tick to
      // protective-only (never read as "not frozen"). The binding
      // refusal happens in executeEntry.
      let frozenForex = false;
      try {
        const freezeSnap = await readFreezeStateStandalone(rawMutationClient(db));
        frozenForex = freezeSnap.effective.forex;
      } catch (e) {
        protectiveOnly = true;
        frozenForex = true;
        try {
          await addLog(ctx, "SYSTEM", "warn", `Freeze state unreadable at tick startup — protective-only mode: settlements continue; no new entries until freeze state can be verified. (${e instanceof Error ? e.message : String(e)})`);
        } catch { /* observability must not kill protective work */ }
      }
      // §15 T3 (R-4): startup recovery — see tickMeme above.
      // §17 Task B: deferred, not attempted, in protective-only mode.
      // §17 Task B (degrade, don't abort): a recovery failure OUTSIDE
      // protective-only mode — the audit service dying mid-tick, after
      // startup passed — also degrades the tick to protective-only
      // instead of aborting it (see tickMeme for the reasoning). The
      // recovery latch stays unset, so the next tick retries.
      // §23: recovery is ALSO deferred while frozen (frozenForex).
      if (!protectiveOnly && !frozenForex) {
        try {
          const recovery = await runStartupRecoveryOnce(ctx);
          if (recovery.ran && recovery.linked + recovery.abandoned + recovery.blocked > 0) {
            await addLog(ctx, "SYSTEM", "warn", `Startup recovery: ${recovery.linked} pending execution(s) linked to committed positions, ${recovery.abandoned} abandoned (never executed), ${recovery.blocked} blocked as ambiguous — see audit events execution_recovered_linked / execution_recovered_abandoned / recovery_blocked_unresolved.`);
          }
        } catch (e) {
          protectiveOnly = true;
          try {
            await addLog(ctx, "SYSTEM", "warn", `Startup recovery failed — degrading to protective-only mode: settlements and kill-switch enforcement continue; no new entries until audit is restored and recovery succeeds. (${e instanceof Error ? e.message : String(e)})`);
          } catch { /* observability must not kill protective work */ }
        }
      } else {
        try {
          await addLog(ctx, "SYSTEM", "warn", frozenForex ? "Startup recovery deferred — freeze active; pending executions stay pending and no new entries will open." : "Startup recovery deferred — audit unavailable; pending executions stay pending and no new entries will open.");
        } catch { /* observability must not kill protective work */ }
      }
      await ensureAccount(ctx);
      // 1. Prices: loadMarket refetches from the live feed when stale (45s).
      const market = await loadMarket(ctx);
      // §12 P2 (B-11): trial finalisation lives on the tick path (and in
      // the owner-only finalizeTrial action) — never in a read action.
      // §17 Task B: skipped in protective-only mode (deferred; safe
      // because entries are blocked during the outage anyway). A
      // finalisation failure also degrades to protective-only rather
      // than aborting the tick.
      // §23: also skipped while frozen (R-13).
      if (!protectiveOnly && !frozenForex) {
        try {
          await finalizeExpiredTrials(ctx, "forex");
        } catch (e) {
          protectiveOnly = true;
          try {
            await addLog(ctx, "SYSTEM", "warn", `Trial finalisation failed — degrading to protective-only mode. (${e instanceof Error ? e.message : String(e)})`);
          } catch { /* observability must not kill protective work */ }
        }
      }

      let closed = 0;
      let opened = 0;

      // 2. Check SL / TP on open positions
      const openRows = await db.select().from(schema.positions).where(eq(schema.positions.status, "open"));
      for (const pos of openRows) {
        const price = market.pairs[pos.pair]?.price;
        if (price == null) continue;
        let reason: string | null = null;
        if (pos.stopLoss != null && ((pos.direction === "buy" && price <= pos.stopLoss) || (pos.direction === "sell" && price >= pos.stopLoss))) reason = "Stop loss";
        if (pos.takeProfit != null && ((pos.direction === "buy" && price >= pos.takeProfit) || (pos.direction === "sell" && price <= pos.takeProfit))) reason = "Take profit";
        if (reason) {
          const pnl = await settlePositionClose(ctx, pos, price, reason);
          if (pnl != null) {
            await addLog(ctx, pos.agentName, pnl >= 0 ? "success" : "warn", `${reason} hit — closed ${pos.direction.toUpperCase()} ${pos.pair} @ ${price.toFixed(cfgOf(pos.pair).decimals)} · P&L ${pnl >= 0 ? "+" : ""}$${pnl.toFixed(2)}`, pos.agentId ?? undefined);
            closed++;
          }
        }
      }

      // 3. Risk guard — daily loss / drawdown breaches engage the auto kill
      // switch (when enabled) and block every new open below.
      const riskStatus = await enforceRiskBreach(ctx, market);
      const riskCfg = await ensureRisk(ctx);
      const freshAcct = await ensureAccount(ctx);
      await recordSnapshot(ctx, market);

      // 4. Agents trade — as ONE coordinated team when Jarvis is running:
      // the council votes per pair, Guardian can veto, Jarvis decides.
      // §17 Task B: never in protective-only mode — entries are Class 2
      // and fail closed while the audit authority is unavailable.
      // §23: never while frozen either (advisory early exit — the
      // binding refusal is in executeEntry; skipping here saves the
      // wasted AI deliberation, nothing more).
      if (!protectiveOnly && !frozenForex && freshAcct.killSwitch !== 1 && !riskStatus.breached) {
        const running = await db.select().from(schema.agents).where(eq(schema.agents.status, "running"));
        const currentOpen = await db.select().from(schema.positions).where(eq(schema.positions.status, "open"));
        const jarvisAgent = running.find((a) => a.name.toLowerCase().includes("jarvis"));
        if (jarvisAgent) {
          opened += await runCouncil(ctx, jarvisAgent, running.filter((a) => a.id !== jarvisAgent.id), market, riskCfg, riskStatus, currentOpen);
          // Council review: Jarvis exits a position when the ANALYTICS
          // turn against it (trend flip with momentum confirming, or a
          // stale trade going nowhere) — never at random.
          for (const pos of currentOpen.filter((p) => p.agentId === jarvisAgent.id)) {
            const price = market.pairs[pos.pair]?.price;
            const pst = market.pairs[pos.pair];
            if (price == null || !pst) continue;
            const exitWhy = forexExitReason(pos, pst);
            if (exitWhy) {
              const pnl = await settlePositionClose(ctx, pos, price, exitWhy);
              if (pnl != null) {
                await addLog(ctx, jarvisAgent.name, "trade", `ANALYTICS EXIT — Jarvis closed ${pos.direction.toUpperCase()} ${pos.pair} @ ${price.toFixed(cfgOf(pos.pair).decimals)} · P&L ${pnl >= 0 ? "+" : ""}$${pnl.toFixed(2)} · ${exitWhy}`, jarvisAgent.id);
                closed++;
              }
            }
          }
        } else for (const agent of running) {
          const myOpen = currentOpen.filter((p) => p.agentId === agent.id);
          if (myOpen.length >= agent.maxPositions) continue;
          const pairs = agent.pairs.split(",").map((s) => s.trim()).filter(Boolean);
          for (const pair of pairs) {
            if (myOpen.length + opened >= agent.maxPositions) break;
            if (currentOpen.length >= riskCfg.maxOpenPositions) break;
            const st = market.pairs[pair];
            if (!st) continue;
            const sig = signalFor(agent.strategy, st.history, st.price);
            if (!sig) continue;
            if (myOpen.some((p) => p.pair === pair)) continue;
            // Learning gate (solo path): a pattern this agent has proven
            // it loses on — 4+ endorsed closes, ≤30% wins, net negative —
            // is not re-traded. The skip is logged at most once per
            // agent+pair per 10 minutes so the terminal stays readable.
            try {
              const soloLearn = await forexLearningFor(ctx, agent, pair);
              const soloStat = soloLearn.byDirection[sig];
              if (soloStat.status === "avoided" && soloStat.trades >= 4) {
                const key = `solo:${agent.id}:${pair}:${sig}`;
                if (Date.now() - (soloLearnThrottle.get(key) ?? 0) > 10 * 60_000) {
                  soloLearnThrottle.set(key, Date.now());
                  await addLog(ctx, agent.name, "warn", `LEARNING — skipping ${sig.toUpperCase()} ${pair}: my ${soloStat.patternLabel} record is ${soloStat.wins}W–${soloStat.losses}L (${soloStat.winRate.toFixed(0)}%), net $${soloStat.totalPnl.toFixed(2)} on real closed trades. Not repeating a proven loser.`, agent.id);
                }
                continue;
              }
            } catch { /* learning must never block solo trading */ }
            // Analytics gate (solo path): the agent's own signal must
            // also pass the shared scorecard — trend, momentum, ATR
            // regime, support/resistance, activity, session and
            // risk-reward — or there is no trade. (This replaces the
            // old random "decision cadence" skip.)
            const soloSetup = analyzeForex(pair, st, sig, agent.stopLossPips, agent.takeProfitPips, riskCfg.volSizing === 1);
            if (soloSetup.verdict !== "pass") {
              const key = `gate:${agent.id}:${pair}:${sig}`;
              if (Date.now() - (soloLearnThrottle.get(key) ?? 0) > 10 * 60_000) {
                soloLearnThrottle.set(key, Date.now());
                await addLog(ctx, agent.name, "warn", `ANALYTICS GATE — skipping ${sig.toUpperCase()} ${pair}: ${soloSetup.rejects[0] ?? "confluence too weak"} (score ${soloSetup.score}/${soloSetup.maxScore})`, agent.id);
              }
              continue;
            }
            const cfg = cfgOf(pair);
            const entry = st.price;
            // Position sizing: volatility-aware risk-% sizing (effective
            // stop = max(configured SL, 2× ATR)) or the agent's fixed lot,
            // capped at the agent's own configured lot size, and against a
            // fresh DB read of total exposure (concurrent ticks must not
            // push the book over the max-total-lots cap).
            const atrSolo = atrPips(pair, st.history);
            const freshOpenSolo = await db.select().from(schema.positions).where(eq(schema.positions.status, "open"));
            if (freshOpenSolo.length >= riskCfg.maxOpenPositions) break;
            if (freshOpenSolo.filter((p) => p.agentId === agent.id).length >= agent.maxPositions) break;
            if (freshOpenSolo.some((p) => p.agentId === agent.id && p.pair === pair)) continue;
            const totalLotsNow = freshOpenSolo.reduce((a, p) => a + p.lotSize, 0);
            // T-06/T-08: same instrument-correct sizing as the council.
            // Solo entries are rule-signal-only, so provenance is "fallback"
            // and AT-13 applies: they execute ONLY while the owner has
            // authorised rules-only execution. Until then executeEntry
            // rejects them — flagged in the implementation register.
            const gbpUsdSolo = pair === "EUR/GBP" ? market.pairs["GBP/USD"]?.price ?? null : null;
            const gbpUsdSoloAt = pair === "EUR/GBP" ? market.pairs["GBP/USD"]?.priceAtMs ?? null : null;
            const effStopSolo = riskCfg.volSizing === 1 && atrSolo > 0 ? Math.max(agent.stopLossPips, Math.round(2 * atrSolo)) : agent.stopLossPips;
            const instrumentSolo = instrumentFor(pair);
            if (!instrumentSolo) continue;
            const sizingSolo = sizeForRisk(instrumentSolo, {
              equity: riskStatus.equity, riskPct: riskCfg.sizingRiskPct, stopDistancePips: effStopSolo,
              price: entry, conversionRate: gbpUsdSolo,
              maxLot: Math.min(riskCfg.maxLotPerTrade, Math.max(0, riskCfg.maxTotalLots - totalLotsNow)),
              agentMaxLot: agent.lotSize,
            });
            if (!sizingSolo.ok) continue;
            const lot = sizingSolo.lot;
            const sl = sig === "buy" ? entry - effStopSolo * cfg.pipSize : entry + effStopSolo * cfg.pipSize;
            const tp = sig === "buy" ? entry + agent.takeProfitPips * cfg.pipSize : entry - agent.takeProfitPips * cfg.pipSize;
            // T-03: the ONLY production insertion path — shared executeEntry().
            const soloIdemKey = randomUUID();
            const soloEntry = await executeEntry(ctx, {
              server: "forex", decisionId: null, idempotencyKey: soloIdemKey, origin: "solo",
              asset: pair, direction: sig, agentId: agent.id, agentName: agent.name,
              lotSize: lot, entryPrice: entry,
              stopLoss: Math.round(sl * 100000) / 100000, takeProfit: Math.round(tp * 100000) / 100000,
              maxOpenPositions: riskCfg.maxOpenPositions,
              price: { instrument: pair, instrumentClass: "forex", price: entry, priceAtMs: st.priceAtMs ?? st.fetchedAtMs ?? Date.now(), fetchedAtMs: st.fetchedAtMs ?? Date.now(), source: st.source ?? "cache" },
              provenance: "fallback",
              requestedRiskUsd: sizingSolo.requestedRiskUsd, effectiveRiskUsd: sizingSolo.effectiveRiskUsd,
              requestedRiskPct: sizingSolo.requestedRiskPct, effectiveRiskPct: sizingSolo.effectiveRiskPct,
              monetaryRiskUsd: sizingSolo.effectiveRiskUsd, conversionRate: gbpUsdSolo, conversionAt: gbpUsdSoloAt,
            });
            if (!soloEntry.ok) continue;
            const soloPositionId = soloEntry.positionId;
            if (true) {
              currentOpen.push({ id: soloPositionId, agentId: agent.id, agentName: agent.name, pair, direction: sig, lotSize: lot, entryPrice: entry, closePrice: null, stopLoss: sl, takeProfit: tp, pnl: 0, status: "open", closeReason: null, openedAt: new Date(), closedAt: null, decisionId: null, idempotencyKey: soloIdemKey, settlementId: null, origin: "solo", requestedRiskUsd: sizingSolo.requestedRiskUsd, effectiveRiskUsd: sizingSolo.effectiveRiskUsd, requestedRiskPct: sizingSolo.requestedRiskPct, effectiveRiskPct: sizingSolo.effectiveRiskPct, monetaryRiskUsd: sizingSolo.effectiveRiskUsd, conversionRate: gbpUsdSolo, conversionAt: gbpUsdSoloAt ? new Date(gbpUsdSoloAt) : null, priceSource: st.source ?? "cache", priceAt: st.priceAtMs ? new Date(st.priceAtMs) : null, triggerPrice: null, fillPrice: null, slippage: null });
              await addLog(ctx, agent.name, "trade", `OPEN ${sig.toUpperCase()} ${pair} ${lot.toFixed(2)} lots @ ${entry.toFixed(cfg.decimals)} · SL ${sl.toFixed(cfg.decimals)} · TP ${tp.toFixed(cfg.decimals)} · ${agent.strategy.replace("_", " ")} signal on ${agent.timeframe}`, agent.id);
              await queueBrokerOrder(ctx, { paperPositionId: soloPositionId, agentName: agent.name, pair, direction: sig, paperLotSize: lot, stopLossPips: effStopSolo, takeProfitPips: agent.takeProfitPips, stopLossPrice: Math.round(sl * 100000) / 100000, takeProfitPrice: Math.round(tp * 100000) / 100000 });
              opened++;
            }
          }
          // Analytics exit: close when the trend flips against the
          // position (or it goes stale) — the same rule Jarvis uses,
          // never a random discretionary close.
          for (const pos of myOpen) {
            const price = market.pairs[pos.pair]?.price;
            const pst = market.pairs[pos.pair];
            if (price == null || !pst) continue;
            const exitWhy = forexExitReason(pos, pst);
            if (exitWhy) {
              const pnl = await settlePositionClose(ctx, pos, price, exitWhy);
              if (pnl != null) {
                await addLog(ctx, agent.name, "trade", `ANALYTICS EXIT — closed ${pos.direction.toUpperCase()} ${pos.pair} @ ${price.toFixed(cfgOf(pos.pair).decimals)} · P&L ${pnl >= 0 ? "+" : ""}$${pnl.toFixed(2)} · ${exitWhy}`, agent.id);
                closed++;
              }
            }
          }
        }
      }

      if (opened > 0 || closed > 0) ctx.invalidateQueries();
      return { ok: true, opened, closed };
    },
  }),

  createAgent: defineAction({
    description: "Creates a new paper-trading agent with its own endpoint, API key, strategy and risk settings.",
    request: agentInput,
    response: z.object({ id: z.number() }),
    async handler(ctx, args) {
      requireOwner(ctx); // §12 P2: caller authorisation — first statement, before any DB access.
      // §24: creating an agent is refused while frozen — a new agent
      // is a future voter with its own stored key/endpoint. The insert
      // now lands inside one MutationService transaction with the
      // freeze decision and the audit row (inventoryId "agent_create"),
      // replacing the §23 handler gate.
      assertEndpointUrl(args.endpointUrl);
      if (args.credentialRef && !isVaultRef(args.credentialRef)) throw new Error("credentialRef must be a vault reference like vault://forex/nvidia-main");
      const db = ctx.db<typeof schema>();
      // §15 T3 (R-1): gate before the insert — a created agent must
      // never land with no audit row. The gate stays at this layer
      // (L-S19-1); the audit row is now the service row, written
      // in-transaction with the insert (entityId null — L-S24-2 — the
      // new id is returned to the caller, not the log).
      await assertAuditWritable(db);
      let agentId = 0;
      const result = await executeMutation(rawMutationClient(db), {
        actor: auditActor(ctx).actor,
        caller: callerProof(ctx, { binding: { inventoryId: "agent_create", client: rawMutationClient(db) } }),
        action: "agent_created",
        entity: "agents",
        entityId: null,
        beforeJson: JSON.stringify(null),
        afterJson: JSON.stringify({ name: args.name, strategy: args.strategy, endpointUrl: args.endpointUrl, credentialRef: args.credentialRef ? maskRef(args.credentialRef) : null }),
        mutationClass: "risk_increasing",
        freezeScope: "forex",
        inventoryId: "agent_create",
        // §24: the audit row's entityId is the new agent id (resolved
        // after mutate), as the old post-insert writeAuditEvent did.
        resolveEntityId: () => agentId,
        mutate: async () => {
          const res = await db.insert(schema.agents).values({
            name: args.name, description: args.description, endpointUrl: args.endpointUrl, apiKey: args.apiKey,
            credentialRef: args.credentialRef || null,
            modelName: args.modelName, strategy: args.strategy, pairs: args.pairs.join(","), timeframe: args.timeframe,
            riskPercent: args.riskPercent, lotSize: args.lotSize, maxPositions: args.maxPositions,
            stopLossPips: args.stopLossPips, takeProfitPips: args.takeProfitPips, status: "paused",
          }).returning({ id: schema.agents.id });
          if (!res[0]) throw new Error("Could not create agent");
          agentId = res[0].id;
        },
      });
      if (!result.ok) throw new Error(result.reason ?? "agent creation refused by the MutationService");
      // §12 P2 (B-08): a credential reference set at creation is audited
      // (masked only, never a value). Credential resolution itself reads
      // the registered vault on every brain call — there is no cached
      // credential to invalidate; a changed ref takes effect on the
      // next brain call.
      if (args.credentialRef) {
        await writeAuditEvent(db, auditActor(ctx).actor, "agent_credential_ref_set", "agents", agentId, { credentialRef: null }, { credentialRef: maskRef(args.credentialRef) });
      }
      await addLog(ctx, "SYSTEM", "info", `Agent "${args.name}" created · strategy ${args.strategy.replace("_", " ")} · pairs ${args.pairs.join(", ")}${args.endpointUrl ? ` · endpoint ${args.endpointUrl}` : " · built-in engine (no endpoint)"}`, agentId);
      ctx.invalidateQueries();
      return { id: agentId };
    },
  }),

  updateAgent: defineAction({
    description: "Updates an existing agent's configuration. An empty apiKey keeps the stored key.",
    request: agentInput.extend({ id: z.number().int().positive(), keepApiKey: z.boolean().default(true) }),
    response: z.object({ ok: z.literal(true) }),
    async handler(ctx, args): Promise<{ ok: true }> {
      requireOwner(ctx); // §12 P2: caller authorisation — first statement, before any DB access.
      // §24: rewriting an agent's config is refused while frozen — it
      // can re-point the agent at a new endpoint/key or change its
      // strategy/SL/TP/lots. The update now lands inside one
      // MutationService transaction with the freeze decision and the
      // audit row (inventoryId "agent_update"), replacing the §23
      // handler gate. The trial lock is checked before the call AND
      // re-checked inside the transaction (revalidate).
      await assertNoTrialLock(ctx, "Changing agent configuration");
      assertEndpointUrl(args.endpointUrl);
      if (args.credentialRef && !isVaultRef(args.credentialRef)) throw new Error("credentialRef must be a vault reference like vault://forex/nvidia-main");
      const db = ctx.db<typeof schema>();
      const existing = (await db.select().from(schema.agents).where(eq(schema.agents.id, args.id)))[0];
      if (!existing) throw new Error("Agent not found");
      // §15 T3 (R-1): gate before the update. The full before/after
      // config is known up front (the API key VALUE is never written to
      // the log — only whether it changed, and masked refs). The gate
      // stays at this layer (L-S19-1); the audit row is now the service
      // row, written in-transaction with the update — so the old
      // audit-first + compensating-event pair (which could strand a
      // claim of an update that never landed) is gone: the row and the
      // update commit or roll back together.
      await assertAuditWritable(db);
      const afterCfg = { name: args.name, description: args.description, endpointUrl: args.endpointUrl, credentialRef: args.credentialRef ? maskRef(args.credentialRef) : (existing.credentialRef ? maskRef(existing.credentialRef) : null), apiKeyChanged: !args.keepApiKey, modelName: args.modelName, strategy: args.strategy, pairs: args.pairs.join(","), timeframe: args.timeframe, riskPercent: args.riskPercent, lotSize: args.lotSize, maxPositions: args.maxPositions, stopLossPips: args.stopLossPips, takeProfitPips: args.takeProfitPips };
      const beforeCfg = { name: existing.name, description: existing.description, endpointUrl: existing.endpointUrl, credentialRef: existing.credentialRef ? maskRef(existing.credentialRef) : null, apiKeyChanged: false, modelName: existing.modelName, strategy: existing.strategy, pairs: existing.pairs, timeframe: existing.timeframe, riskPercent: existing.riskPercent, lotSize: existing.lotSize, maxPositions: existing.maxPositions, stopLossPips: existing.stopLossPips, takeProfitPips: existing.takeProfitPips };
      const result = await executeMutation(rawMutationClient(db), {
        actor: auditActor(ctx).actor,
        caller: callerProof(ctx, { binding: { inventoryId: "agent_update", client: rawMutationClient(db) } }),
        action: "agent_updated",
        entity: "agents",
        entityId: args.id,
        beforeJson: JSON.stringify(beforeCfg),
        afterJson: JSON.stringify(afterCfg),
        mutationClass: "risk_increasing",
        freezeScope: "forex",
        inventoryId: "agent_update",
        revalidate: async (tx) => {
          const rows = await tx.execute("SELECT id FROM paper_trials WHERE status = 'active' LIMIT 1");
          if (rows.rows.length > 0) throw new Error("MUTATION_REFUSED: a paper proof trial is running — changing agent configuration is locked");
        },
        mutate: async () => {
          await db.update(schema.agents).set({
            name: args.name, description: args.description, endpointUrl: args.endpointUrl,
            ...(args.credentialRef ? { credentialRef: args.credentialRef } : {}),
            apiKey: args.apiKey ? args.apiKey : existing.apiKey,
            modelName: args.modelName, strategy: args.strategy, pairs: args.pairs.join(","), timeframe: args.timeframe,
            riskPercent: args.riskPercent, lotSize: args.lotSize, maxPositions: args.maxPositions,
            stopLossPips: args.stopLossPips, takeProfitPips: args.takeProfitPips,
          }).where(eq(schema.agents.id, args.id));
        },
      });
      if (!result.ok) throw new Error(result.reason ?? "agent update refused by the MutationService");

      // §12 P2 (B-08): a credential-ref change is audited (masked refs
      // only, never values); resolution reads the vault per call, so no
      // cached credential needs invalidating — the new ref wins on the
      // next brain call.
      if (args.credentialRef && args.credentialRef !== existing.credentialRef) {
        await writeAuditEvent(db, auditActor(ctx).actor, "agent_credential_ref_set", "agents", args.id, { credentialRef: existing.credentialRef ? maskRef(existing.credentialRef) : null }, { credentialRef: maskRef(args.credentialRef) });
      }
      await addLog(ctx, "SYSTEM", "info", `Agent "${args.name}" configuration updated`, args.id);
      ctx.invalidateQueries();
      return { ok: true };
    },
  }),

  /* ---------------- T-11 credential vault references (REM-18) ----------------
     Secrets are stored as vault references (vault://<server>/<name>),
     never as raw values. These actions record a reference ONLY — they
     never accept, return or log a secret value. Setting a reference on a
     Forex agent leaves its legacy api_key column in place until the owner
     rotates the key (Gate A11); setting one on the broker clears the
     stored MT5 password immediately. Meme agents have no legacy key
     column: a reference (+ endpoint) is the only way they get a brain. */
  setAgentCredentialRef: defineAction({
    description: "Stores a vault reference for a Forex agent's API key (e.g. vault://forex/nvidia-main). Never accepts or returns the secret itself. The referenced secret must already exist in the vault; a set reference always wins over the legacy plaintext key, and a missing vault fails the next brain call closed (fallback vote).",
    request: z.object({ id: z.number().int().positive(), credentialRef: z.string().trim().min(3).max(120) }),
    response: z.object({ ok: z.literal(true), maskedRef: z.string() }),
    async handler(ctx, args): Promise<{ ok: true; maskedRef: string }> {
      requireOwner(ctx); // §12 P2: caller authorisation — first statement, before any DB access.
      // §24: changing a Forex agent's credential ref is refused while
      // frozen (credential rotation waits for release, D-23-12). The
      // update now lands inside one MutationService transaction with
      // the freeze decision and the audit row (inventoryId
      // "agent_credential_ref"), replacing the §23 handler gate.
      if (!isVaultRef(args.credentialRef)) throw new Error("credentialRef must be a vault reference like vault://forex/nvidia-main");
      const db = ctx.db<typeof schema>();
      const existing = (await db.select().from(schema.agents).where(eq(schema.agents.id, args.id)))[0];
      if (!existing) throw new Error("Agent not found");
      // §15 T3 (R-1): gate before the update (masked refs only, never
      // values) — a failing audit write must not clear/rotate the ref
      // silently. The gate stays at this layer (L-S19-1); the audit row
      // is now the service row, written in-transaction with the update.
      await assertAuditWritable(db);
      const result = await executeMutation(rawMutationClient(db), {
        actor: auditActor(ctx).actor,
        caller: callerProof(ctx, { binding: { inventoryId: "agent_credential_ref", client: rawMutationClient(db) } }),
        action: "agent_credential_ref_set",
        entity: "agents",
        entityId: args.id,
        beforeJson: JSON.stringify({ credentialRef: existing.credentialRef ? maskRef(existing.credentialRef) : null }),
        afterJson: JSON.stringify({ credentialRef: maskRef(args.credentialRef) }),
        mutationClass: "risk_increasing",
        freezeScope: "forex",
        inventoryId: "agent_credential_ref",
        mutate: async () => {
          await db.update(schema.agents).set({ credentialRef: args.credentialRef }).where(eq(schema.agents.id, args.id));
        },
      });
      if (!result.ok) throw new Error(result.reason ?? "agent credential ref refused by the MutationService");
      // §12 P2 (B-08): audit old masked ref → new masked ref, never values.
      // No credential is cached anywhere (vault resolved per brain call),
      // so the new ref takes effect on the next brain call.
      await addLog(ctx, "SYSTEM", "info", `Agent "${existing.name}" credential moved to vault reference ${maskRef(args.credentialRef)} (legacy key retained until owner rotation)`, args.id);
      ctx.invalidateQueries();
      return { ok: true, maskedRef: maskRef(args.credentialRef) };
    },
  }),

  setMemeAgentCredentialRef: defineAction({
    description: "Stores a Meme agent's own endpoint URL and vault reference for its brain credential (e.g. vault://meme/nvidia-meme). Meme never borrows the Forex key. Never accepts or returns the secret itself.",
    request: z.object({ id: z.number().int().positive(), endpointUrl: z.string().trim().max(300), credentialRef: z.string().trim().min(3).max(120) }),
    response: z.object({ ok: z.literal(true), maskedRef: z.string() }),
    async handler(ctx, args): Promise<{ ok: true; maskedRef: string }> {
      requireOwner(ctx); // §12 P2: caller authorisation — first statement, before any DB access.
      assertEndpointUrl(args.endpointUrl);
      // §24: changing a meme agent's endpoint/credential ref is refused
      // while frozen. The update now lands inside one MutationService
      // transaction with the freeze decision and the audit row
      // (inventoryId "agent_credential_ref", shared with the Forex
      // handler — one inventory entry, two handlers), replacing the
      // §23 handler gate.
      if (!isVaultRef(args.credentialRef)) throw new Error("credentialRef must be a vault reference like vault://meme/nvidia-meme");
      const db = ctx.db<typeof schema>();
      const existing = (await db.select().from(schema.memeAgents).where(eq(schema.memeAgents.id, args.id)))[0];
      if (!existing) throw new Error("Meme agent not found");
      // §15 T3 (R-1): gate before the update (masked refs only). The
      // gate stays at this layer (L-S19-1); the audit row is now the
      // service row, written in-transaction with the update.
      await assertAuditWritable(db);
      const result = await executeMutation(rawMutationClient(db), {
        actor: auditActor(ctx).actor,
        caller: callerProof(ctx, { binding: { inventoryId: "agent_credential_ref", client: rawMutationClient(db) } }),
        action: "meme_agent_credential_ref_set",
        entity: "meme_agents",
        entityId: args.id,
        beforeJson: JSON.stringify({ endpointUrl: existing.endpointUrl, credentialRef: existing.credentialRef ? maskRef(existing.credentialRef) : null }),
        afterJson: JSON.stringify({ endpointUrl: args.endpointUrl, credentialRef: maskRef(args.credentialRef) }),
        mutationClass: "risk_increasing",
        freezeScope: "meme",
        inventoryId: "agent_credential_ref",
        mutate: async () => {
          await db.update(schema.memeAgents).set({ endpointUrl: args.endpointUrl, credentialRef: args.credentialRef }).where(eq(schema.memeAgents.id, args.id));
        },
      });
      if (!result.ok) throw new Error(result.reason ?? "meme agent credential ref refused by the MutationService");
      await addLog(ctx, "SYSTEM", "info", `Meme agent "${existing.name}" brain configured at ${args.endpointUrl} via vault reference ${maskRef(args.credentialRef)}`);
      ctx.invalidateQueries();
      return { ok: true, maskedRef: maskRef(args.credentialRef) };
    },
  }),

  setBrokerCredentialRef: defineAction({
    description: "Stores a vault reference for the FundedNext MT5 password (e.g. vault://broker/mt5-main) and clears the stored plaintext password immediately. Never accepts or returns the secret itself. The bridge key is unchanged (T-12 broker work).",
    request: z.object({ credentialRef: z.string().trim().min(3).max(120) }),
    response: z.object({ ok: z.literal(true), maskedRef: z.string() }),
    async handler(ctx, args): Promise<{ ok: true; maskedRef: string }> {
      requireOwner(ctx); // §12 P2: caller authorisation — first statement, before any DB access.
      // §24: changing the broker credential ref is refused while frozen.
      // The update now lands inside one MutationService transaction
      // with the freeze decision and the audit row (inventoryId
      // "broker_credential_ref"), replacing the §23 handler gate.
      // freezeScope "global" (as the old gate): the broker connection
      // is shared by both servers.
      if (!isVaultRef(args.credentialRef)) throw new Error("credentialRef must be a vault reference like vault://broker/mt5-main");
      const db = ctx.db<typeof schema>();
      const existing = await ensureBroker(ctx);
      if (!existing) throw new Error("No broker connection saved yet — save the FundedNext connection first");
      // §15 T3 (R-1): gate before the update — this update CLEARS the
      // stored plaintext password, so a failing audit write must
      // refuse the change rather than clear the password silently.
      // The gate stays at this layer (L-S19-1); the audit row is now
      // the service row, written in-transaction with the update.
      await assertAuditWritable(db);
      const result = await executeMutation(rawMutationClient(db), {
        actor: auditActor(ctx).actor,
        caller: callerProof(ctx, { binding: { inventoryId: "broker_credential_ref", client: rawMutationClient(db) } }),
        action: "broker_credential_ref_set",
        entity: "broker_connections",
        entityId: 1,
        beforeJson: JSON.stringify({ credentialRef: existing.credentialRef ? maskRef(existing.credentialRef) : null, hadPlaintextPassword: existing.password.length > 0 }),
        afterJson: JSON.stringify({ credentialRef: maskRef(args.credentialRef), hadPlaintextPassword: false }),
        mutationClass: "risk_increasing",
        freezeScope: "global",
        inventoryId: "broker_credential_ref",
        mutate: async () => {
          await db.update(schema.brokerConnections).set({ credentialRef: args.credentialRef, password: "", updatedAt: new Date() }).where(eq(schema.brokerConnections.id, 1));
        },
      });
      if (!result.ok) throw new Error(result.reason ?? "broker credential ref refused by the MutationService");
      await addLog(ctx, "BROKER", "info", `MT5 password moved to vault reference ${maskRef(args.credentialRef)}; plaintext password cleared`);
      ctx.invalidateQueries();
      return { ok: true, maskedRef: maskRef(args.credentialRef) };
    },
  }),

  inspectCredentialStorage: defineAction({
    description: "Reports, as counts only, how credentials are stored per server: vault references vs legacy plaintext values. Never returns a secret or a full reference — only masked references and counts. Use it to verify the T-11 migration before Gate A11.",
    request: z.object({}),
    response: z.object({
      forex: z.object({ agents: z.number(), withVaultRef: z.number(), withLegacyKey: z.number(), withNeither: z.number(), maskedRefs: z.array(z.string()) }),
      meme: z.object({ agents: z.number(), withEndpoint: z.number(), withVaultRef: z.number(), withNeither: z.number(), maskedRefs: z.array(z.string()) }),
      broker: z.object({ configured: z.boolean(), withVaultRef: z.boolean(), withLegacyPassword: z.boolean(), maskedRef: z.string().nullable() }),
      vaultRegistered: z.boolean(),
    }),
    async handler(ctx) {
      requireOwner(ctx); // §12 P2: caller authorisation — first statement, before any DB access.
      const db = ctx.db<typeof schema>();
      const forexRows = await db.select().from(schema.agents);
      const memeRows = await db.select().from(schema.memeAgents);
      const b = await ensureBroker(ctx);
      return {
        forex: {
          agents: forexRows.length,
          withVaultRef: forexRows.filter((r) => r.credentialRef && isVaultRef(r.credentialRef)).length,
          withLegacyKey: forexRows.filter((r) => r.apiKey.trim().length > 0).length,
          withNeither: forexRows.filter((r) => !(r.credentialRef && isVaultRef(r.credentialRef)) && r.apiKey.trim().length === 0).length,
          maskedRefs: forexRows.filter((r) => r.credentialRef).map((r) => maskRef(r.credentialRef!)),
        },
        meme: {
          agents: memeRows.length,
          withEndpoint: memeRows.filter((r) => r.endpointUrl.trim().length > 0).length,
          withVaultRef: memeRows.filter((r) => r.credentialRef && isVaultRef(r.credentialRef)).length,
          withNeither: memeRows.filter((r) => !(r.credentialRef && isVaultRef(r.credentialRef))).length,
          maskedRefs: memeRows.filter((r) => r.credentialRef).map((r) => maskRef(r.credentialRef!)),
        },
        broker: {
          configured: !!b,
          withVaultRef: !!(b?.credentialRef && isVaultRef(b.credentialRef)),
          withLegacyPassword: !!(b && b.password.length > 0),
          maskedRef: b?.credentialRef ? maskRef(b.credentialRef) : null,
        },
        vaultRegistered: getCredentialVault() !== null,
      };
    },
  }),

  deleteAgent: defineAction({
    description: "Deletes an agent. Its trade history is kept, labelled with the agent's name.",
    request: z.object({ id: z.number().int().positive() }),
    response: z.object({ ok: z.literal(true) }),
    async handler(ctx, args): Promise<{ ok: true }> {
      requireOwner(ctx); // §12 P2: caller authorisation — first statement, before any DB access.
      // §24: deleting an agent is refused while frozen (it can remove
      // a guard agent; config changes wait for release). The delete
      // now lands inside one MutationService transaction with the
      // freeze decision and the audit row (inventoryId "agent_delete"),
      // replacing the §23 handler gate. The trial lock is checked
      // before the call AND re-checked inside the transaction.
      await assertNoTrialLock(ctx, "Deleting an agent");
      const db = ctx.db<typeof schema>();
      const row = (await db.select().from(schema.agents).where(eq(schema.agents.id, args.id)))[0];
      // §15 T3 (R-1): gate before the delete. The gate stays at this
      // layer (L-S19-1); the audit row is now the service row, written
      // in-transaction with the delete — the old audit-first +
      // compensating agent_delete_failed pair (which could claim a
      // delete that never landed) is gone: a failed delete rolls back
      // and is recorded as a durable rejection.
      await assertAuditWritable(db);
      const result = await executeMutation(rawMutationClient(db), {
        actor: auditActor(ctx).actor,
        caller: callerProof(ctx, { binding: { inventoryId: "agent_delete", client: rawMutationClient(db) } }),
        action: "agent_deleted",
        entity: "agents",
        entityId: args.id,
        beforeJson: JSON.stringify(row ? { name: row.name, strategy: row.strategy } : null),
        afterJson: JSON.stringify(null),
        mutationClass: "risk_increasing",
        freezeScope: "forex",
        inventoryId: "agent_delete",
        revalidate: async (tx) => {
          const rows = await tx.execute("SELECT id FROM paper_trials WHERE status = 'active' LIMIT 1");
          if (rows.rows.length > 0) throw new Error("MUTATION_REFUSED: a paper proof trial is running — deleting an agent is locked");
        },
        mutate: async () => {
          await db.delete(schema.agents).where(eq(schema.agents.id, args.id));
        },
      });
      if (!result.ok) throw new Error(result.reason ?? "agent delete refused by the MutationService");
      if (row) {
        await addLog(ctx, "SYSTEM", "warn", `Agent "${row.name}" deleted`);
      }
      ctx.invalidateQueries();
      return { ok: true };
    },
  }),

  setAgentStatus: defineAction({
    description: "Starts, pauses or stops an agent.",
    request: z.object({ id: z.number().int().positive(), status: z.enum(["running", "paused", "stopped"]) }),
    response: z.object({ ok: z.literal(true) }),
    async handler(ctx, args): Promise<{ ok: true }> {
      requireOwner(ctx); // §12 P2: caller authorisation — first statement, before any DB access.
      const db = ctx.db<typeof schema>();
      const acct = await ensureAccount(ctx);
      if (args.status === "running" && acct.killSwitch === 1) throw new Error("Kill switch is on — turn it off before starting agents");
      const row = (await db.select().from(schema.agents).where(eq(schema.agents.id, args.id)))[0];
      if (args.status === "running") {
        // §24: START/RESUME is Class 2 RISK-INCREASING — starting an
        // agent re-enables future entries, so it is refused while
        // frozen. The status flip now lands inside one MutationService
        // transaction with the freeze decision and the audit row
        // (inventoryId "agent_start_resume"), replacing the §23
        // handler-level gate. The fail-closed Class 2 gate
        // (assertRiskIncreasingAllowed) stays at this layer (L-S19-1).
        await assertRiskIncreasingAllowed(db as never, "agent_start_resume", "forex");
        const result = await executeMutation(rawMutationClient(db), {
          actor: auditActor(ctx).actor,
          caller: callerProof(ctx, { binding: { inventoryId: "agent_start_resume", client: rawMutationClient(db) } }),
          action: "agent_status_changed",
          entity: "agents",
          entityId: args.id,
          beforeJson: JSON.stringify({ status: row?.status ?? null }),
          afterJson: JSON.stringify({ status: args.status }),
          mutationClass: "risk_increasing",
          freezeScope: "forex",
          inventoryId: "agent_start_resume",
          mutate: async () => {
            await db.update(schema.agents).set({ status: args.status }).where(eq(schema.agents.id, args.id));
          },
        });
        if (!result.ok) throw new Error(result.reason ?? "agent start refused by the MutationService");
      } else {
        // PAUSE/STOP is Class 1 PROTECTIVE (§17 Task B): the mutation
        // lands FIRST and the audit event follows best-effort (normal
        // write, or durable emergency-outbox enqueue when the audit
        // service is down). Supersedes the §15 A-23 refusal for the
        // pause direction.
        await db.update(schema.agents).set({ status: args.status }).where(eq(schema.agents.id, args.id));
        if (row) {
          const ev = await recordProtectiveEvent(db as never, auditActor(ctx).actor, "agent_status_changed", "agents", args.id, { status: row.status }, { status: args.status });
          if (!ev.audited && !ev.outboxed) {
            await addLog(ctx, "SYSTEM", "error", `Agent ${row.name} ${args.status} but its audit record was LOST: ${ev.outboxError ?? "unknown audit failure"}`);
          } else if (ev.outboxed) {
            await addLog(ctx, "SYSTEM", "warn", `Agent ${row.name} ${args.status}; status change queued in the emergency outbox (${ev.eventId}) — audit authority unavailable.`);
          }
        }
      }
      if (row) await addLog(ctx, row.name, args.status === "running" ? "success" : "info", `Agent ${args.status === "running" ? "started — trading paper account 24/7" : args.status}`, args.id);
      ctx.invalidateQueries();
      return { ok: true };
    },
  }),

  startAllAgents: defineAction({
    description: "Starts every agent at once.",
    request: z.object({}),
    response: z.object({ ok: z.literal(true), count: z.number() }),
    async handler(ctx): Promise<{ ok: true; count: number }> {
      requireOwner(ctx); // §12 P2: caller authorisation — first statement, before any DB access.
      const db = ctx.db<typeof schema>();
      const acct = await ensureAccount(ctx);
      if (acct.killSwitch === 1) throw new Error("Kill switch is on — turn it off first");
      const rows = await db.select().from(schema.agents);
      // §24: starting the fleet is refused while frozen. The fleet
      // update now lands inside one MutationService transaction with
      // the freeze decision and the audit row (inventoryId
      // "agent_start_resume", shared with the single-agent start),
      // replacing the §23 handler gate. §17 Task B: starting the fleet
      // is Class 2 RISK-INCREASING (resumes disabled strategies) —
      // the Class 2 gate stays at this layer (L-S19-1).
      await assertRiskIncreasingAllowed(db as never, "agent_start_resume", "forex");
      const result = await executeMutation(rawMutationClient(db), {
        actor: auditActor(ctx).actor,
        caller: callerProof(ctx, { binding: { inventoryId: "agent_start_resume", client: rawMutationClient(db) } }),
        action: "fleet_started",
        entity: "agents",
        entityId: null,
        beforeJson: JSON.stringify(null),
        afterJson: JSON.stringify({ count: rows.length }),
        mutationClass: "risk_increasing",
        freezeScope: "forex",
        inventoryId: "agent_start_resume",
        mutate: async () => {
          for (const r of rows) await db.update(schema.agents).set({ status: "running" }).where(eq(schema.agents.id, r.id));
        },
      });
      if (!result.ok) throw new Error(result.reason ?? "fleet start refused by the MutationService");
      await addLog(ctx, "SYSTEM", "success", `Fleet started — ${rows.length} agent${rows.length === 1 ? "" : "s"} now running`);
      ctx.invalidateQueries();
      return { ok: true, count: rows.length };
    },
  }),

  openManualPosition: defineAction({
    description: "Opens a manual paper position on a pair at the current live price.",
    request: z.object({
      pair: z.string().min(3).max(12),
      direction: z.enum(["buy", "sell"]),
      lotSize: z.number().min(0.01).max(10).default(0.1),
      stopLossPips: z.number().int().min(0).max(500).default(30),
      takeProfitPips: z.number().int().min(0).max(1000).default(60),
    }),
    response: z.object({ id: z.number() }),
    async handler(ctx, args) {
      requireOwner(ctx); // §12 P2: caller authorisation — first statement, before any DB access.
      const acct0 = await ensureAccount(ctx);
      if (acct0.killSwitch === 1) throw new Error("Kill switch is on — release it before opening trades");
      const market = await loadMarket(ctx);
      const st = market.pairs[args.pair];
      if (!st) throw new Error("Unknown pair");
      const riskStatus = await enforceRiskBreach(ctx, market);
      if (riskStatus.breached) throw new Error(`Risk limit active: ${riskStatus.breachReasons[0] ?? "limits reached"} — new trades are blocked`);
      const riskCfg = await ensureRisk(ctx);
      const cfg = cfgOf(args.pair);
      const entry = st.price;
      // T-06: manual entries size through the same instrument-correct
      // function. The user's requested lot is the cap; a sizing rejection
      // is an explicit error, never a silently shrunk lot (AT-06).
      const gbpUsdManual = args.pair === "EUR/GBP" ? market.pairs["GBP/USD"]?.price ?? null : null;
      const gbpUsdManualAt = args.pair === "EUR/GBP" ? market.pairs["GBP/USD"]?.priceAtMs ?? null : null;
      const instrumentManual = instrumentFor(args.pair);
      if (!instrumentManual) throw new Error("Unknown pair");
      const sizingManual = sizeForRisk(instrumentManual, {
        equity: riskStatus.equity, riskPct: riskCfg.sizingRiskPct, stopDistancePips: args.stopLossPips || 30,
        price: entry, conversionRate: gbpUsdManual,
        maxLot: Math.min(riskCfg.maxLotPerTrade, Math.max(0, riskCfg.maxTotalLots - riskStatus.totalLots)),
        agentMaxLot: args.lotSize,
      });
      if (!sizingManual.ok) throw new Error(`Risk controls: ${sizingManual.reason}`);
      const lot = sizingManual.lot;
      const sl = args.stopLossPips > 0 ? (args.direction === "buy" ? entry - args.stopLossPips * cfg.pipSize : entry + args.stopLossPips * cfg.pipSize) : null;
      const tp = args.takeProfitPips > 0 ? (args.direction === "buy" ? entry + args.takeProfitPips * cfg.pipSize : entry - args.takeProfitPips * cfg.pipSize) : null;
      // T-03: the ONLY production insertion path — shared executeEntry().
      // Manual origin: decisionId stays NULL (never fabricated).
      const manualEntry = await executeEntry(ctx, {
        server: "forex", decisionId: null, idempotencyKey: randomUUID(), origin: "manual",
        asset: args.pair, direction: args.direction, agentId: null, agentName: "Manual",
        lotSize: lot, entryPrice: entry,
        stopLoss: sl != null ? Math.round(sl * 100000) / 100000 : null,
        takeProfit: tp != null ? Math.round(tp * 100000) / 100000 : null,
        maxOpenPositions: riskCfg.maxOpenPositions,
        price: { instrument: args.pair, instrumentClass: "forex", price: entry, priceAtMs: st.priceAtMs ?? st.fetchedAtMs ?? Date.now(), fetchedAtMs: st.fetchedAtMs ?? Date.now(), source: st.source ?? "cache" },
        // No council provenance: a manual entry is user-directed, not a
        // council vote — the rules-only gate does not apply to it.
        requestedRiskUsd: sizingManual.requestedRiskUsd, effectiveRiskUsd: sizingManual.effectiveRiskUsd,
        requestedRiskPct: sizingManual.requestedRiskPct, effectiveRiskPct: sizingManual.effectiveRiskPct,
        monetaryRiskUsd: sizingManual.effectiveRiskUsd, conversionRate: gbpUsdManual, conversionAt: gbpUsdManualAt,
      });
      if (!manualEntry.ok) throw new Error(`Could not open position: ${manualEntry.reason}`);
      const manualPositionId = manualEntry.positionId;
      await addLog(ctx, "Manual", "trade", `OPEN ${args.direction.toUpperCase()} ${args.pair} ${lot.toFixed(2)} lots @ ${entry.toFixed(cfg.decimals)} (manual${lot !== args.lotSize ? ` · sized by risk controls from ${args.lotSize.toFixed(2)}` : ""})`);
      await queueBrokerOrder(ctx, { paperPositionId: manualPositionId, agentName: "Manual", pair: args.pair, direction: args.direction, paperLotSize: lot, stopLossPips: args.stopLossPips > 0 ? args.stopLossPips : 30, takeProfitPips: args.takeProfitPips > 0 ? args.takeProfitPips : 60, stopLossPrice: sl, takeProfitPrice: tp });
      ctx.invalidateQueries();
      return { id: manualPositionId };
    },
  }),

  closePosition: defineAction({
    description: "Closes an open paper position at the current live price and settles its P&L into the balance.",
    request: z.object({ id: z.number().int().positive() }),
    response: z.object({ ok: z.literal(true), pnl: z.number() }),
    async handler(ctx, args) {
      requireOwner(ctx); // §12 P2: caller authorisation — first statement, before any DB access.
      const db = ctx.db<typeof schema>();
      const pos = (await db.select().from(schema.positions).where(eq(schema.positions.id, args.id)))[0];
      if (!pos || pos.status !== "open") throw new Error("Position is not open");
      const market = await loadMarket(ctx);
      // T-05: the entry-price fallback is DELETED. A close with no live
      // price is refused rather than settling at the entry price (which
      // would fabricate a $0 P&L). The last admissible quote is served by
      // loadMarket with its original timestamp; a total outage throws.
      const st = market.pairs[pos.pair];
      if (!st) throw new Error("No live price for this pair — close refused rather than settling at the entry price");
      const price = st.price;
      const pnl = await settlePositionClose(ctx, pos, price, "Manual close");
      if (pnl == null) throw new Error("Position is not open");
      await addLog(ctx, pos.agentName, "trade", `CLOSE ${pos.direction.toUpperCase()} ${pos.pair} @ ${price.toFixed(cfgOf(pos.pair).decimals)} · P&L ${pnl >= 0 ? "+" : ""}$${pnl.toFixed(2)} · manual close`, pos.agentId ?? undefined);
      ctx.invalidateQueries();
      return { ok: true as const, pnl };
    },
  }),

  setKillSwitch: defineAction({
    description: "Engages or releases the global kill switch. Engaging pauses every agent immediately. §24 Task 8: every transition requires an explicit confirmation (confirmed=true, expectedCurrent = the state the confirmation dialog showed, reason ≥ 10 chars) and a stable operationId; the server refuses unconfirmed, stale, duplicate and conflicting submissions. The response carries the verified post-call state — the client must still re-read the dashboard before claiming success.",
    request: z.object({
      enabled: z.boolean(),
      // §24 Task 8 — explicit confirmation (required by the handler,
      // not just the dialog): confirmed must be literally true,
      // expectedCurrent is the kill-switch state the dialog showed
      // the owner, reason is recorded in the audit trail. A bare
      // toggle tap is refused.
      confirmed: z.boolean(),
      expectedCurrent: z.boolean(),
      reason: z.string().min(10).max(500),
      // §20 Hybrid D + §24 Task 8: stable operation id for
      // exactly-once effect on BOTH directions (client-generated
      // UUID per transition; server-generated when absent).
      operationId: z.string().min(1).max(128).optional(),
    }),
    response: z.object({
      ok: z.literal(true),
      replayed: z.boolean().optional(),
      alreadyInState: z.boolean().optional(),
      /** Kill-switch state re-read from the account row after the transition. */
      verifiedState: z.boolean().optional(),
    }),
    async handler(ctx, args): Promise<{ ok: true; replayed?: boolean; alreadyInState?: boolean; verifiedState?: boolean }> {
      requireOwner(ctx); // §12 P2: caller authorisation — first statement, before any DB access.
      // §24 Task 8: confirmation + stale-UI validation before any DB
      // write (a refused request changes nothing and writes nothing).
      const { intended, expectedCurrent, reason } = assertKillSwitchConfirmation(args);
      const operationId = args.operationId ?? randomUUID();
      const db = ctx.db<typeof schema>();
      const raw = rawMutationClient(db);
      const actor = auditActor(ctx).actor;
      const verifyState = async (): Promise<boolean> => {
        const row = (await raw.execute("SELECT kill_switch FROM account WHERE id = 1")).rows[0] as { kill_switch: number } | undefined;
        return row?.kill_switch === 1;
      };
      if (args.enabled) {
        // §17 Task B — ENGAGE is Class 1 PROTECTIVE: it must succeed
        // while the audit service is down. engageProtectiveShutdown
        // flips first, pauses agents, and records the event via the
        // normal audit write or the durable emergency outbox. This
        // supersedes the §15 A-01 refusal behaviour for the ENGAGE
        // direction (the §14 T2 B-02 proof case — a flip landing with
        // no audit row — is closed the other way: the flip lands WITH
        // a durable outbox record instead of being refused).
        // §20 Hybrid D: ENGAGE is deliberately NOT routed through
        // the MutationService — engageProtectiveShutdown already
        // implements the Class 1 shape (conditional flip, idempotent
        // no-op, outbox fallback) with STRONGER audit handling than
        // the service's protective path: it advances the anchor and
        // dedupes the O-1 commit→anchor tail, both of which the
        // service bypasses (L-S19-1). Routing it through the service
        // would regress anchor handling; see §20-F §5.
        // §24 Task 8: duplicate operationIds replay the stored
        // result; a conflicting reuse (same id, different action) is
        // refused; the Dec-10 already-engaged shape is a no-op.
        const prior = await findKillSwitchIntent(raw, operationId);
        const reuse = checkKillSwitchIntentReuse(prior, operationId, "kill_switch_engaged");
        if (reuse) {
          const verified = await verifyState();
          return { ok: true as const, replayed: true, verifiedState: verified };
        }
        const acct = await ensureAccount(ctx);
        const currentOn = acct.killSwitch === 1;
        const decision = decideKillSwitchTransition(currentOn, intended, expectedCurrent);
        if (decision === "already") {
          // Already engaged: the Dec-10 accidental-reversal shape.
          // No flip, no new audit event (§17-B no-op behaviour).
          const verified = await verifyState();
          return { ok: true as const, alreadyInState: true, verifiedState: verified };
        }
        const engaged = await engageProtectiveShutdown(db as never, "forex", actor, `Owner engaged the kill switch: ${reason}`);
        if (!engaged.ok) throw new Error(`Kill switch FAILED to engage: ${engaged.error ?? "unknown error"} — verify the account row and retry.`);
        // Dedup sugar: record the intent AFTER the flip (see
        // killSwitch.ts header — the audit/outbox event is the
        // evidence, this row is the replay key). A lost insert
        // degrades to "retry proceeds as a fresh attempt and lands
        // on the alreadyInState no-op", never to a second flip.
        await recordKillSwitchEngageIntent(raw, { operationId, actor, beforeOn: currentOn, afterOn: true, reason, alreadyEngaged: engaged.alreadyEngaged });
        const auditNote = engaged.event.audited
          ? "Engagement audited."
          : engaged.event.outboxed
            ? `Engagement queued in the emergency outbox (${engaged.event.eventId}) for reconciliation — audit authority unavailable.`
            : `Engagement audit record LOST: ${engaged.event.outboxError ?? "unknown audit failure"} — the switch IS engaged; the loss is visible to health as a Critical discrepancy.`;
        await addLog(ctx, "SYSTEM", "error", `KILL SWITCH ENGAGED — ${engaged.agentsPaused} running agent${engaged.agentsPaused === 1 ? "" : "s"} paused. No new trades will open. Reason: ${reason}. Operation ${operationId}. ${auditNote}${engaged.error ? ` WARNING: ${engaged.error}` : ""}`);
        const verified = await verifyState();
        if (!verified) throw new Error("Kill switch engage could not be verified — the account row does not show the switch ON after the transition. Treat the state as UNVERIFIED and re-read before acting.");
        ctx.invalidateQueries();
        return { ok: true as const, verifiedState: verified };
      }
      // RELEASE is Class 2 RISK-INCREASING (re-enables entries):
      // fail-closed while the audit authority or the integrity
      // checks are unavailable.
      // §20 Hybrid D: intent + conditional flip + audit row in ONE
      // transaction via the MutationService (replaces the §17-B
      // audit-first-then-update sequence — see the meme release
      // branch for the full rationale; same guarantees and same
      // residuals L-S19-1 / L-S20-2 apply here).
      // §24 Task 8: stale-UI check before the mutation — a release
      // whose dialog showed ON while the server is already OFF is
      // the alreadyInState no-op (recorded by the service, as
      // before); a release whose dialog showed OFF while the server
      // is ON is stale and refused.
      await assertRiskIncreasingAllowed(db as never, "kill_switch_release", "forex");
      const acct = await ensureAccount(ctx);
      const currentOn = acct.killSwitch === 1;
      // §24 Task 8 / §25 F-R2-1: duplicate/conflicting operationIds.
      // The MutationService binds an operationId to its action/target
      // in-transaction (F-R2-1) and replays only the same operation;
      // the handler-level check below is a pre-flight for a clear
      // error before the service runs (the service is the authority).
      const prior = await findKillSwitchIntent(raw, operationId);
      const reuse = checkKillSwitchIntentReuse(prior, operationId, "kill_switch_released");
      if (reuse) {
        const verified = await verifyState();
        // §25: a replayed release is still logged (one log row, no
        // second flip, no second audit row) — the operator sees the
        // replay was acknowledged instead of a silent no-op. (The
        // §24 early return skipped the log; S20-F-09j pins the log.)
        await addLog(ctx, "SYSTEM", "success", `Kill switch released — agents can be started again. Reason: ${reason}. Operation ${operationId}. (replay, no second change)`);
        return { ok: true as const, replayed: true, verifiedState: verified };
      }
      const decision = decideKillSwitchTransition(currentOn, intended, expectedCurrent);
      if (decision === "already") {
        // Already released: still recorded by the service below
        // (pre-§20 behaviour — a release request is audited even
        // when it changes nothing), with before {enabled:false}.
      }
      const release = await executeMutation(raw, {
        operationId,
        actor,
        caller: callerProof(ctx, { binding: { inventoryId: "kill_switch_release", client: raw } }),
        // §25 R24-4: the service enforces the confirmation inside the
        // boundary — a release without it is refused there.
        confirmation: { confirmed: true, expectedCurrent, reason },
        action: "kill_switch_released",
        entity: "account",
        entityId: 1,
        beforeJson: JSON.stringify({ enabled: currentOn, reason }),
        afterJson: JSON.stringify({ enabled: false, reason }),
        mutationClass: "risk_increasing",
        // §23: kill-switch release is freeze-gated in-transaction —
        // releasing while frozen is refused (freeze_active:forex).
        freezeScope: "forex",
        inventoryId: "kill_switch_release",
        revalidate: async (tx) => {
          const row = (await tx.execute("SELECT id FROM account WHERE id = 1")).rows[0];
          if (!row) throw new Error("MUTATION_REFUSED: account row missing — cannot verify kill-switch state; refusing to claim a release");
        },
        mutate: async (tx) => {
          await tx.execute({
            sql: "UPDATE account SET kill_switch = 0, updated_at = ? WHERE id = 1 AND kill_switch = 1",
            args: [Date.now()],
          });
        },
        effectCheck: async (tx) => {
          const row = (await tx.execute("SELECT kill_switch FROM account WHERE id = 1")).rows[0] as { kill_switch: number } | undefined;
          return row?.kill_switch === 0;
        },
      });
      if (!release.ok) throw new Error(release.reason ?? "Kill switch release refused by the MutationService");
      await addLog(ctx, "SYSTEM", "success", `Kill switch released — agents can be started again. Reason: ${reason}. Operation ${operationId}.${release.replayed ? " (replay, no second change)" : ""}`);
      const verified = await verifyState();
      if (verified) throw new Error("Kill switch release could not be verified — the account row still shows the switch ON after the transition. Treat the state as UNVERIFIED and re-read before acting.");
      ctx.invalidateQueries();
      return { ok: true as const, replayed: release.replayed, alreadyInState: decision === "already", verifiedState: verified };
    },
  }),

  resetAccount: defineAction({
    description: "Resets the paper account to a new starting balance, closes all open positions without settling, and clears trade history and logs.",
    request: z.object({ startingBalance: z.number().min(100).max(10000000).default(100000) }),
    response: z.object({ ok: z.literal(true) }),
    async handler(ctx, args): Promise<{ ok: true }> {
      // D-02 (owner decision 2026-12-13): delegation disallowed
      // entirely; reset_account is owner-only and this handler
      // writes the archive audit row BEFORE the service gate, so
      // the delegate must be refused here, before any write — a
      // refused delegate reset leaves no archive row.
      requireOwnerHuman(ctx); // first statement, before any DB access.
      const db = ctx.db<typeof schema>();
      // §24: an account reset is refused while frozen — it destroys the
      // book and the audit trail and disarms the freeze (killSwitch: 0)
      // as a side effect. Positions are closed via settlement/close
      // paths while frozen, never by reset. The deletes + account
      // rewrite now land inside one MutationService transaction with
      // the freeze decision and the audit row (inventoryId
      // "reset_account"), replacing the §23 handler gate. The trial
      // lock is checked before the call AND re-checked inside the
      // transaction (revalidate).
      await assertNoTrialLock(ctx, "Resetting the account");
      // §15 T3 (R-1): gate before the archive write (see
      // resetMemePortfolio — the archive IS the audit-first record).
      await assertAuditWritable(db);
      const acct = await ensureAccount(ctx);
      // §12 P2 (B-05): archive BEFORE deleting — counts + fingerprint of
      // what is being deleted, as an audit row. audit_events rows are
      // NEVER deleted by this reset. The deletes themselves stay
      // sequential (no SDK transaction); archive-first means a partial
      // failure still leaves a complete record of what was intended.
      const posRows = await db.select().from(schema.positions);
      const logRows = await db.select().from(schema.logs);
      const snapRows = await db.select().from(schema.equitySnapshots);
      const lessonRows = await db.select().from(schema.agentLessons);
      await writeResetArchive(db, auditActor(ctx).actor, "account_reset_archived", "account",
        { positions: posRows.length, openPositions: posRows.filter((p) => p.status === "open").length, logs: logRows.length, equitySnapshots: snapRows.length, agentLessons: lessonRows.length },
        { balanceBefore: acct.balance, startingBalanceBefore: acct.startingBalance, startingBalanceAfter: args.startingBalance });
      // The archive above is the audit-first gate (B-05); the
      // deletes + account rewrite below are the service mutation. The
      // service audit row uses action "account_reset" — the completion
      // proof (writeResetCompleted, action "account_reset_completed")
      // is written after commit and stays the authoritative completion
      // record, so the two rows do not double-count.
      let delPos: { id: number }[] = [];
      let delLogs: { id: number }[] = [];
      let delSnaps: { id: number }[] = [];
      let delLessons: { id: number }[] = [];
      const result = await executeMutation(rawMutationClient(db), {
        actor: auditActor(ctx).actor,
        caller: callerProof(ctx, { binding: { inventoryId: "reset_account", client: rawMutationClient(db) } }),
        action: "account_reset",
        entity: "account",
        entityId: 1,
        beforeJson: JSON.stringify({ balanceBefore: acct.balance, startingBalanceBefore: acct.startingBalance }),
        afterJson: JSON.stringify({ balanceAfter: args.startingBalance, startingBalanceAfter: args.startingBalance }),
        mutationClass: "risk_increasing",
        freezeScope: "forex",
        inventoryId: "reset_account",
        revalidate: async (tx) => {
          const rows = await tx.execute("SELECT id FROM paper_trials WHERE status = 'active' LIMIT 1");
          if (rows.rows.length > 0) throw new Error("MUTATION_REFUSED: a paper proof trial is running — resetting the account is locked");
        },
        mutate: async () => {
          delPos = await db.delete(schema.positions).returning({ id: schema.positions.id });
          delLogs = await db.delete(schema.logs).returning({ id: schema.logs.id });
          delSnaps = await db.delete(schema.equitySnapshots).returning({ id: schema.equitySnapshots.id });
          delLessons = await db.delete(schema.agentLessons).returning({ id: schema.agentLessons.id });
          await db.update(schema.account).set({ balance: args.startingBalance, startingBalance: args.startingBalance, killSwitch: 0, peakEquity: args.startingBalance, dayStartEquity: args.startingBalance, dayAnchor: todayKey(), updatedAt: new Date() }).where(eq(schema.account.id, 1));
          const rows = await db.select().from(schema.agents);
          for (const r of rows) if (r.status === "running") await db.update(schema.agents).set({ status: "paused" }).where(eq(schema.agents.id, r.id));
        },
      });
      if (!result.ok) throw new Error(result.reason ?? "account reset refused by the MutationService");
      // §15 Task 4 — completion proof (see writeResetCompleted): only
      // this event proves the reset ran; without it the archive above
      // is a Critical phantom reset. (Merged §15: T3's plain
      // writeAuditEvent completion and T4's writeResetCompleted wrote
      // the same action — keep only the latter, which carries the
      // actually-deleted counts.)
      await writeResetCompleted(db, auditActor(ctx).actor, "account_reset_completed", "account",
        { positions: delPos.length, logs: delLogs.length, equitySnapshots: delSnaps.length, agentLessons: delLessons.length },
        { balanceAfter: args.startingBalance, startingBalanceAfter: args.startingBalance });
      await addLog(ctx, "SYSTEM", "warn", `Paper account reset to $${args.startingBalance.toLocaleString("en-US")} — all agents paused, history cleared (pre-reset archive in the audit chain)`);
      ctx.invalidateQueries();
      return { ok: true };
    },
  }),

  clearLogs: defineAction({
    description: "Clears the terminal log.",
    request: z.object({}),
    response: z.object({ ok: z.literal(true) }),
    async handler(ctx): Promise<{ ok: true }> {
      requireOwner(ctx); // §12 P2: caller authorisation — first statement, before any DB access.
      const db = ctx.db<typeof schema>();
      // §24: clearing the terminal log is refused while frozen — it
      // destroys evidence during exactly the period when evidence
      // matters most. The delete now lands inside one MutationService
      // transaction with the freeze decision and the audit row
      // (inventoryId "clear_logs"), replacing the §23 handler gate.
      // §15 T3 (R-1): the logs_archived event below IS audit-first;
      // verify writability before it, so a failing audit store aborts
      // the clear before any log row is deleted.
      await assertAuditWritable(db);
      // §12 P2 (B-04): clearLogs is RETAINED (the client Terminal has a
      // CLEAR button) but is no longer silent destruction: the rows are
      // fingerprinted and an audit row records what was archived (count
      // + SHA-256 of the log contents + id range) BEFORE the delete.
      // The audit row itself is never deleted by this action.
      const rows = await db.select().from(schema.logs).orderBy(asc(schema.logs.id));
      const archiveHash = sha256Hex(JSON.stringify(rows.map((r) => ({ id: r.id, agentName: r.agentName, level: r.level, message: r.message, createdAt: r.createdAt.toISOString() }))));
      await writeAuditEvent(db, auditActor(ctx).actor, "logs_archived", "logs", null, null, { archivedCount: rows.length, archiveHash, firstId: rows[0]?.id ?? null, lastId: rows[rows.length - 1]?.id ?? null });
      // The archive event above stays outside the service transaction
      // (it has its own BEGIN IMMEDIATE and must precede the delete);
      // the delete itself is the service mutation, audited in-txn as
      // "logs_cleared" (distinct from the archive event).
      const result = await executeMutation(rawMutationClient(db), {
        actor: auditActor(ctx).actor,
        caller: callerProof(ctx, { binding: { inventoryId: "clear_logs", client: rawMutationClient(db) } }),
        action: "logs_cleared",
        entity: "logs",
        entityId: null,
        beforeJson: JSON.stringify({ archivedCount: rows.length, archiveHash }),
        afterJson: JSON.stringify({ cleared: rows.length }),
        mutationClass: "risk_increasing",
        freezeScope: "forex",
        inventoryId: "clear_logs",
        mutate: async () => {
          await db.delete(schema.logs);
        },
      });
      if (!result.ok) throw new Error(result.reason ?? "clear logs refused by the MutationService");
      await addLog(ctx, "SYSTEM", "info", `Terminal cleared — ${rows.length} row${rows.length === 1 ? "" : "s"} archived to the audit chain (hash ${archiveHash.slice(0, 16)}…)`);
      ctx.invalidateQueries();
      return { ok: true };
    },
  }),

  getPerformance: defineAction({
    description: "Returns honest forward paper-trading performance: full metrics (win rate, profit factor, max drawdown, Sharpe, Sortino, expectancy), equity and drawdown curves, daily results, per-agent and per-pair breakdowns, equity snapshots and current risk status.",
    request: z.object({}),
    response: z.object({
      metrics: metricsShape,
      equityCurve: z.array(z.object({ t: z.string(), equity: z.number() })),
      drawdownCurve: z.array(z.object({ t: z.string(), ddPct: z.number() })),
      snapshots: z.array(z.object({
        date: z.string(), equity: z.number(), balance: z.number(), totalPnl: z.number(), dailyPnl: z.number(),
        drawdownPct: z.number(), closedTrades: z.number(), winRate: z.number(),
      })),
      daily: z.array(z.object({ date: z.string(), pnl: z.number(), trades: z.number(), wins: z.number() })),
      perAgent: z.array(z.object({ name: z.string(), metrics: metricsShape })),
      perPair: z.array(z.object({ pair: z.string(), metrics: metricsShape })),
      forward: z.object({ daysTracked: z.number(), firstTradeAt: z.string().nullable(), snapshots: z.number() }),
      realizedPnl: z.number(), unrealizedPnl: z.number(), combinedPnl: z.number(),
      equityNow: z.number(), balanceNow: z.number(),
      periods: z.array(periodShape), weekly: z.array(bucketShape), monthly: z.array(bucketShape),
      frequency: frequencyShape, classification: classificationShape,
      riskStatus: riskStatusShape,
      riskSettings: riskSettingsWithKillShape,
      trial: z.object({
        active: z.boolean(), id: z.number().nullable(), label: z.string(), status: z.string(),
        weeks: z.number(), startedAt: z.string().nullable(), endsAt: z.string().nullable(),
        daysElapsed: z.number(), daysTotal: z.number(), complete: z.boolean(),
        metrics: metricsShape.nullable(),
        criteria: z.array(z.object({ label: z.string(), ok: z.boolean(), detail: z.string() })),
        history: z.array(z.object({ id: z.number(), label: z.string(), status: z.string(), weeks: z.number(), startedAt: z.string(), verdict: z.string() })),
      }),
    }),
    async handler(ctx) {
      requireAuthenticated(ctx); // §12 P2: caller authorisation — first statement, before any DB access.
      const db = ctx.db<typeof schema>();
      const acct = await ensureAccount(ctx);
      const market = await loadMarket(ctx);
      // §17 Task C (C-1): the daily equity snapshot is forward-
      // performance evidence — only owner-class callers record it.
      // Peers (and the schedule caller) read the existing snapshots;
      // the ticks record snapshots on their own path regardless.
      if (isOwnerClass(classifyCaller(ctx))) await recordSnapshot(ctx, market);
      const { status, risk } = await computeRiskStatus(ctx, market);
      const closedAsc = (await db.select().from(schema.positions).where(eq(schema.positions.status, "closed"))).sort((a, b) => (a.closedAt?.getTime() ?? 0) - (b.closedAt?.getTime() ?? 0));
      const metrics = metricsFromPnls(closedAsc.map((p) => p.pnl), acct.startingBalance);
      // Equity + drawdown curves from real closed trades
      let equity = acct.startingBalance;
      let peak = acct.startingBalance;
      const equityCurve: { t: string; equity: number }[] = [{ t: closedAsc[0]?.closedAt?.toISOString() ?? new Date().toISOString(), equity: acct.startingBalance }];
      const drawdownCurve: { t: string; ddPct: number }[] = [];
      for (const p of closedAsc) {
        equity += p.pnl;
        if (equity > peak) peak = equity;
        const t = p.closedAt?.toISOString() ?? new Date().toISOString();
        equityCurve.push({ t, equity: round2(equity) });
        drawdownCurve.push({ t, ddPct: peak > 0 ? round2(((peak - equity) / peak) * 100) : 0 });
      }
      // Daily P&L from real closes
      const byDay = new Map<string, { pnl: number; trades: number; wins: number }>();
      for (const p of closedAsc) {
        const day = (p.closedAt ?? p.openedAt).toISOString().slice(0, 10);
        const d = byDay.get(day) ?? { pnl: 0, trades: 0, wins: 0 };
        d.pnl += p.pnl; d.trades++; if (p.pnl > 0) d.wins++;
        byDay.set(day, d);
      }
      const daily = [...byDay.entries()].sort((a, b) => a[0].localeCompare(b[0])).slice(-30).map(([date, d]) => ({ date, pnl: round2(d.pnl), trades: d.trades, wins: d.wins }));
      // Per-agent and per-pair
      const agentNames = new Map<string, typeof closedAsc>();
      for (const p of closedAsc) {
        const arr = agentNames.get(p.agentName) ?? [];
        arr.push(p); agentNames.set(p.agentName, arr);
      }
      const perAgent = [...agentNames.entries()].map(([name, rows]) => ({ name, metrics: metricsFromPnls(rows.map((r) => r.pnl), acct.startingBalance) }))
        .sort((a, b) => b.metrics.netPnl - a.metrics.netPnl);
      const perPair = PAIRS.map((c) => c.pair).flatMap((pair) => {
        const rows = closedAsc.filter((p) => p.pair === pair);
        return rows.length ? [{ pair, metrics: metricsFromPnls(rows.map((r) => r.pnl), acct.startingBalance) }] : [];
      }).sort((a, b) => b.metrics.netPnl - a.metrics.netPnl);
      // Paper proof trial — live verdict from the trial's start snapshot
      const trialRows = await db.select().from(schema.paperTrials).orderBy(desc(schema.paperTrials.id)).limit(10);
      const currentTrial = trialRows.find((t) => t.status === "active") ?? trialRows[0] ?? null;
      let trialBlock: {
        active: boolean; id: number | null; label: string; status: string; weeks: number;
        startedAt: string | null; endsAt: string | null; daysElapsed: number; daysTotal: number; complete: boolean;
        metrics: Metrics | null; criteria: { label: string; ok: boolean; detail: string }[];
        history: { id: number; label: string; status: string; weeks: number; startedAt: string; verdict: string }[];
      } = { active: false, id: null, label: "", status: "none", weeks: 0, startedAt: null, endsAt: null, daysElapsed: 0, daysTotal: 0, complete: false, metrics: null, criteria: [], history: [] };
      if (currentTrial) {
        const v = await trialVerdict(ctx, currentTrial);
        // §12 P2 (B-11): a performance poll must NEVER finalise a trial.
        // The verdict is computed for display only (trialBlock.status
        // below already reflects it); the stored row is finalised only
        // by the explicit owner-only finalizeTrial action or by the tick
        // path (tickEngine, owner-or-schedule) via finalizeExpiredTrials.
        trialBlock = {
          active: currentTrial.status === "active" && !v.complete, id: currentTrial.id, label: currentTrial.label,
          status: v.status, weeks: currentTrial.weeks,
          startedAt: currentTrial.startedAt.toISOString(), endsAt: currentTrial.endsAt.toISOString(),
          daysElapsed: v.daysElapsed, daysTotal: v.daysTotal, complete: v.complete,
          metrics: v.metrics, criteria: v.criteria,
          history: trialRows.map((t) => ({ id: t.id, label: t.label, status: t.id === currentTrial.id ? v.status : t.status, weeks: t.weeks, startedAt: t.startedAt.toISOString(), verdict: t.verdict })),
        };
      }
      const snapRows = await db.select().from(schema.equitySnapshots).orderBy(asc(schema.equitySnapshots.snapshotDate));
      const firstTradeAt = closedAsc[0]?.openedAt ?? null;
      const daysTracked = firstTradeAt ? Math.max(1, Math.ceil((Date.now() - firstTradeAt.getTime()) / 86_400_000)) : 0;
      const fin = buildFinancialBreakdown(closedAsc, acct.startingBalance);
      const brokerRows = await db.select().from(schema.brokerConnections).limit(1);
      const broker = brokerRows[0] ?? null;
      const isLiveTrading = !!broker && broker.executionEnabled === 1 && broker.mode === "live";
      const classification = {
        accountType: "paper" as const, isPaper: true, isLiveTrading,
        liveDetail: isLiveTrading
          ? "FundedNext live execution is enabled on the Broker tab — those orders are separate from this paper book and are not counted in these figures."
          : "No live trading is counted here. The FundedNext bridge is read-only / execution off, so every figure on this page is the paper book only.",
        forwardType: "Verified forward paper — every figure is computed from closed paper positions stored in this platform's database, in the order they closed, plus daily equity snapshots the engine recorded as it ran.",
        backtestType: "Simulated historical — backtests and the Edge Finder (Backtest tab) replay strategies over past Yahoo Finance bars. They are simulations, never mixed into the forward figures on this page.",
        priceFeed: `${FEED_SOURCE} live prices · paper execution (fills and P&L are simulated at those live prices)`,
        hasVerifiedForward: closedAsc.length > 0,
        verifiedDetail: closedAsc.length > 0
          ? `${closedAsc.length} closed paper trade${closedAsc.length === 1 ? "" : "s"} on record${snapRows.length ? ` · ${snapRows.length} daily snapshot${snapRows.length === 1 ? "" : "s"}` : " · no daily snapshots yet"}.`
          : "No closed paper trades on record yet — there is no verified forward performance to show.",
      };
      return {
        metrics,
        equityCurve, drawdownCurve,
        snapshots: snapRows.map((s) => ({ date: s.snapshotDate, equity: s.equity, balance: s.balance, totalPnl: s.totalPnl, dailyPnl: s.dailyPnl, drawdownPct: s.drawdownPct, closedTrades: s.closedTrades, winRate: s.winRate })),
        daily, perAgent, perPair,
        realizedPnl: metrics.netPnl, unrealizedPnl: status.floatingPnl,
        combinedPnl: round2(status.equity - acct.startingBalance),
        equityNow: status.equity, balanceNow: status.balance,
        periods: fin.periods, weekly: fin.weekly, monthly: fin.monthly, frequency: fin.frequency,
        classification,
        forward: { daysTracked, firstTradeAt: firstTradeAt ? firstTradeAt.toISOString() : null, snapshots: snapRows.length },
        riskStatus: status,
        riskSettings: {
          dailyLossCapPct: risk.dailyLossCapPct, dailyLossCapUsd: risk.dailyLossCapUsd,
          maxDrawdownPct: risk.maxDrawdownPct, maxDrawdownUsd: risk.maxDrawdownUsd,
          maxLotPerTrade: risk.maxLotPerTrade, maxTotalLots: risk.maxTotalLots,
          maxOpenPositions: risk.maxOpenPositions, maxTradesPerDay: risk.maxTradesPerDay,
          sizingMode: risk.sizingMode, sizingRiskPct: risk.sizingRiskPct, volSizing: risk.volSizing === 1, guardianVetoPct: risk.guardianVetoPct, autoKill: risk.autoKill === 1,
        },
        trial: trialBlock,
      };
    },
  }),

  getMemePerformance: defineAction({
    description: "Returns honest forward MEME paper performance only: full metrics, equity and drawdown curves, daily / weekly / monthly breakdowns, period performance (today / week / month / last 30 / all time), trading frequency, realized vs unrealized P&L, per-agent and per-coin breakdowns, and a paper / live / simulated / verified classification. Derived only from real closed meme positions. Never reads Forex data.",
    request: z.object({}),
    response: z.object({
      metrics: metricsShape,
      equityCurve: z.array(z.object({ t: z.string(), equity: z.number() })),
      drawdownCurve: z.array(z.object({ t: z.string(), ddPct: z.number() })),
      daily: z.array(z.object({ date: z.string(), pnl: z.number(), trades: z.number(), wins: z.number() })),
      perAgent: z.array(z.object({ name: z.string(), metrics: metricsShape })),
      perCoin: z.array(z.object({ coin: z.string(), metrics: metricsShape })),
      forward: z.object({ daysTracked: z.number(), firstTradeAt: z.string().nullable(), snapshots: z.number(), snapshotsAvailable: z.boolean() }),
      realizedPnl: z.number(), unrealizedPnl: z.number(), combinedPnl: z.number(),
      equityNow: z.number(), balanceNow: z.number(), openCount: z.number(),
      periods: z.array(periodShape), weekly: z.array(bucketShape), monthly: z.array(bucketShape),
      frequency: frequencyShape, classification: classificationShape,
    }),
    async handler(ctx) {
      requireAuthenticated(ctx); // §12 P2: caller authorisation — first statement, before any DB access.
      const db = ctx.db<typeof schema>();
      const acct = await ensureMemeAccount(ctx);
      let market: MemeMarketData | null = null;
      try { market = await loadMemeMarket(ctx); } catch { market = null; }
      const launchPrices = new Map<string, number>();
      try {
        const pump = await loadPumpLaunches(ctx);
        for (const l of pump.launches) if (l.priceUsd != null) launchPrices.set(l.address, l.priceUsd);
      } catch { /* launches are optional for pricing */ }
      const { status } = await computeMemeRiskStatus(ctx, market, launchPrices);
      const closedAsc = (await db.select().from(schema.memePositions).where(eq(schema.memePositions.status, "closed"))).sort((a, b) => (a.closedAt?.getTime() ?? 0) - (b.closedAt?.getTime() ?? 0));
      const metrics = metricsFromPnls(closedAsc.map((p) => p.pnl), acct.startingBalance);
      let equity = acct.startingBalance;
      let peak = acct.startingBalance;
      const equityCurve: { t: string; equity: number }[] = [{ t: closedAsc[0]?.closedAt?.toISOString() ?? new Date().toISOString(), equity: acct.startingBalance }];
      const drawdownCurve: { t: string; ddPct: number }[] = [];
      for (const p of closedAsc) {
        equity += p.pnl;
        if (equity > peak) peak = equity;
        const t = p.closedAt?.toISOString() ?? new Date().toISOString();
        equityCurve.push({ t, equity: round2(equity) });
        drawdownCurve.push({ t, ddPct: peak > 0 ? round2(((peak - equity) / peak) * 100) : 0 });
      }
      const byDay = new Map<string, { pnl: number; trades: number; wins: number }>();
      for (const p of closedAsc) {
        const day = (p.closedAt ?? p.openedAt).toISOString().slice(0, 10);
        const d = byDay.get(day) ?? { pnl: 0, trades: 0, wins: 0 };
        d.pnl += p.pnl; d.trades++; if (p.pnl > 0) d.wins++;
        byDay.set(day, d);
      }
      const daily = [...byDay.entries()].sort((a, b) => a[0].localeCompare(b[0])).slice(-30).map(([date, d]) => ({ date, pnl: round2(d.pnl), trades: d.trades, wins: d.wins }));
      const agentNames = new Map<string, typeof closedAsc>();
      for (const p of closedAsc) { const arr = agentNames.get(p.agentName) ?? []; arr.push(p); agentNames.set(p.agentName, arr); }
      const perAgent = [...agentNames.entries()].map(([name, rows]) => ({ name, metrics: metricsFromPnls(rows.map((r) => r.pnl), acct.startingBalance) })).sort((a, b) => b.metrics.netPnl - a.metrics.netPnl);
      const coinNames = new Map<string, typeof closedAsc>();
      for (const p of closedAsc) { const arr = coinNames.get(p.coin) ?? []; arr.push(p); coinNames.set(p.coin, arr); }
      const perCoin = [...coinNames.entries()].map(([coin, rows]) => ({ coin, metrics: metricsFromPnls(rows.map((r) => r.pnl), acct.startingBalance) })).sort((a, b) => b.metrics.netPnl - a.metrics.netPnl);
      const fin = buildFinancialBreakdown(closedAsc, acct.startingBalance);
      const firstTradeAt = closedAsc[0]?.openedAt ?? null;
      const daysTracked = firstTradeAt ? Math.max(1, Math.ceil((Date.now() - firstTradeAt.getTime()) / 86_400_000)) : 0;
      return {
        metrics, equityCurve, drawdownCurve, daily, perAgent, perCoin,
        forward: { daysTracked, firstTradeAt: firstTradeAt ? firstTradeAt.toISOString() : null, snapshots: 0, snapshotsAvailable: false },
        realizedPnl: metrics.netPnl, unrealizedPnl: status.floatingPnl,
        combinedPnl: round2(status.equity - acct.startingBalance),
        equityNow: status.equity, balanceNow: status.balance, openCount: status.openCount,
        periods: fin.periods, weekly: fin.weekly, monthly: fin.monthly, frequency: fin.frequency,
        classification: {
          accountType: "paper" as const, isPaper: true, isLiveTrading: false,
          liveDetail: "The Meme Server has no live-money execution. Every figure here is the separate meme paper book only — it never includes Forex or any broker account.",
          forwardType: "Verified forward paper — every figure is computed from closed meme paper positions stored in this platform's database, in the order they closed.",
          backtestType: "Simulated historical — no backtest result is counted in these forward figures. Any historical replay is a simulation and stays labelled as such.",
          priceFeed: "Yahoo Finance live crypto prices · paper execution (fills and P&L are simulated at those live prices); PumpFun launches via DexScreener",
          hasVerifiedForward: closedAsc.length > 0,
          verifiedDetail: closedAsc.length > 0 ? `${closedAsc.length} closed meme paper trade${closedAsc.length === 1 ? "" : "s"} on record. Daily equity snapshots are not recorded for the meme book, so no snapshot count is claimed.` : "No closed meme trades on record yet — there is no verified forward performance to show.",
        },
      };
    },
  }),

  getLearning: defineAction({
    description: "Returns the FOREX fleet's learning / memory: per-agent lessons derived only from real closed Forex trades, win rate by pattern (strategy × pair × direction, endorsed trades only), current vote weights, and the recent lessons feed. Backfills lessons from any closed trade not yet learned from. Never reads meme data.",
    request: z.object({}),
    response: learningResponseShape,
    async handler(ctx) {
      requireAuthenticated(ctx); // §12 P2: caller authorisation — first statement, before any DB access.
      const db = ctx.db<typeof schema>();
      // §17 Task C (C-1): backfilled lessons feed pattern stats and
      // future vote context — only owner-class callers trigger the
      // backfill. Peers read the lessons already on record; the council
      // backfills on its own path regardless.
      if (isOwnerClass(classifyCaller(ctx))) {
        try { await backfillForexLessons(ctx); } catch { /* show whatever lessons exist */ }
      }
      const agentRows = await db.select().from(schema.agents).orderBy(asc(schema.agents.id));
      const rows = await db.select().from(schema.agentLessons).orderBy(desc(schema.agentLessons.id)).limit(1000);
      const toLesson = (r: typeof schema.agentLessons.$inferSelect): z.infer<typeof lessonShape> => ({
        id: r.id, agentName: r.agentName, role: r.role, strategy: r.strategy, symbol: r.pair,
        direction: r.direction, agentVote: r.agentVote, confidence: r.confidence, reasoning: r.reasoning, source: r.source,
        patternLabel: r.patternLabel, entryPrice: r.entryPrice, closePrice: r.closePrice, marketMove: r.marketMovePips,
        pnl: r.pnl, outcome: r.outcome, closeReason: r.closeReason, lesson: r.lesson,
        aligned: r.agentVote === r.direction, isLaunch: false, createdAt: r.createdAt.toISOString(),
      });
      const agentsOut: z.infer<typeof learningAgentShape>[] = agentRows.map((a) => {
        const mine = rows.filter((r) => r.agentId === a.id);
        const endorsed = mine.filter((r) => r.agentVote === r.direction);
        const byPattern = new Map<string, typeof endorsed>();
        for (const l of endorsed) { const arr = byPattern.get(l.patternKey) ?? []; arr.push(l); byPattern.set(l.patternKey, arr); }
        const patterns = [...byPattern.values()].map((arr) => {
          const first = arr[0]!;
          return patternStatFromLessons(first.patternKey, first.patternLabel, first.pair, first.direction, first.strategy, arr);
        }).sort((x, y) => y.trades - x.trades);
        const wins = endorsed.filter((l) => l.pnl > 0).length;
        return {
          agentId: a.id, agentName: a.name, role: roleFor(a).role, strategy: a.strategy,
          endorsements: endorsed.length, wins, losses: endorsed.filter((l) => l.pnl < 0).length,
          winRate: endorsed.length ? Math.round((wins / endorsed.length) * 1000) / 10 : 0,
          totalPnl: Math.round(endorsed.reduce((s, l) => s + l.pnl, 0) * 100) / 100,
          lessonsCount: mine.length, patterns, recentLessons: mine.slice(0, 8).map(toLesson),
        };
      });
      const allPatterns = agentsOut.flatMap((a) => a.patterns);
      const endorsedAll = rows.filter((r) => r.agentVote === r.direction);
      const winsAll = endorsedAll.filter((l) => l.pnl > 0).length;
      return {
        server: "forex",
        summary: {
          totalLessons: rows.length,
          endorsedTrades: endorsedAll.length,
          overallWinRate: endorsedAll.length ? Math.round((winsAll / endorsedAll.length) * 1000) / 10 : 0,
          patternsTracked: allPatterns.length,
          reinforced: allPatterns.filter((p) => p.status === "reinforced").length,
          downWeighted: allPatterns.filter((p) => p.status === "down_weighted").length,
          avoided: allPatterns.filter((p) => p.status === "avoided").length,
          closedTradesCovered: new Set(rows.map((r) => r.positionId)).size,
        },
        agents: agentsOut,
        recentLessons: rows.slice(0, 30).map(toLesson),
      };
    },
  }),

  getMemeLearning: defineAction({
    description: "Returns the MEME team's learning / memory: per-agent lessons derived only from real closed meme trades, win rate by pattern (strategy × coin × direction, endorsed trades only; PumpFun launches share a NEW_PAIR pattern), current vote weights, and the recent lessons feed. Backfills from closed meme trades not yet learned from. Never reads Forex data.",
    request: z.object({}),
    response: learningResponseShape,
    async handler(ctx) {
      requireAuthenticated(ctx); // §12 P2: caller authorisation — first statement, before any DB access.
      const db = ctx.db<typeof schema>();
      // §17 Task C (C-1): as getLearning — backfilled meme lessons are
      // written only for owner-class callers; peers read what exists.
      if (isOwnerClass(classifyCaller(ctx))) {
        try { await backfillMemeLessons(ctx); } catch { /* show whatever lessons exist */ }
      }
      const agentRows = await db.select().from(schema.memeAgents).orderBy(asc(schema.memeAgents.id));
      const rows = await db.select().from(schema.memeAgentLessons).orderBy(desc(schema.memeAgentLessons.id)).limit(1000);
      const toLesson = (r: typeof schema.memeAgentLessons.$inferSelect): z.infer<typeof lessonShape> => ({
        id: r.id, agentName: r.agentName, role: r.role, strategy: r.strategy, symbol: r.coin,
        direction: r.direction, agentVote: r.agentVote, confidence: r.confidence, reasoning: r.reasoning, source: r.source,
        patternLabel: r.patternLabel, entryPrice: r.entryPrice, closePrice: r.closePrice, marketMove: r.marketMovePct,
        pnl: r.pnl, outcome: r.outcome, closeReason: r.closeReason, lesson: r.lesson,
        aligned: r.agentVote === r.direction, isLaunch: r.tokenAddress.length > 0, createdAt: r.createdAt.toISOString(),
      });
      const agentsOut: z.infer<typeof learningAgentShape>[] = agentRows.map((a) => {
        const mine = rows.filter((r) => r.agentId === a.id);
        const endorsed = mine.filter((r) => r.agentVote === r.direction);
        const byPattern = new Map<string, typeof endorsed>();
        for (const l of endorsed) { const arr = byPattern.get(l.patternKey) ?? []; arr.push(l); byPattern.set(l.patternKey, arr); }
        const patterns = [...byPattern.values()].map((arr) => {
          const first = arr[0]!;
          return patternStatFromLessons(first.patternKey, first.patternLabel, memePatternSymbol(first.coin, first.tokenAddress), first.direction, first.strategy, arr);
        }).sort((x, y) => y.trades - x.trades);
        const wins = endorsed.filter((l) => l.pnl > 0).length;
        return {
          agentId: a.id, agentName: a.name, role: a.role, strategy: a.strategy,
          endorsements: endorsed.length, wins, losses: endorsed.filter((l) => l.pnl < 0).length,
          winRate: endorsed.length ? Math.round((wins / endorsed.length) * 1000) / 10 : 0,
          totalPnl: Math.round(endorsed.reduce((s, l) => s + l.pnl, 0) * 100) / 100,
          lessonsCount: mine.length, patterns, recentLessons: mine.slice(0, 8).map(toLesson),
        };
      });
      const allPatterns = agentsOut.flatMap((a) => a.patterns);
      const endorsedAll = rows.filter((r) => r.agentVote === r.direction);
      const winsAll = endorsedAll.filter((l) => l.pnl > 0).length;
      return {
        server: "meme",
        summary: {
          totalLessons: rows.length,
          endorsedTrades: endorsedAll.length,
          overallWinRate: endorsedAll.length ? Math.round((winsAll / endorsedAll.length) * 1000) / 10 : 0,
          patternsTracked: allPatterns.length,
          reinforced: allPatterns.filter((p) => p.status === "reinforced").length,
          downWeighted: allPatterns.filter((p) => p.status === "down_weighted").length,
          avoided: allPatterns.filter((p) => p.status === "avoided").length,
          closedTradesCovered: new Set(rows.map((r) => r.positionId)).size,
        },
        agents: agentsOut,
        recentLessons: rows.slice(0, 30).map(toLesson),
      };
    },
  }),

  updateRiskSettings: defineAction({
    description: "Updates the global risk controls: daily loss caps, max drawdown limits, position sizing mode and caps, exposure limits and the auto kill switch.",
    request: riskSettingsShape.extend({
      autoKill: z.boolean(),
      // §19 Hybrid D: stable operation id for exactly-once effect.
      operationId: z.string().min(1).max(128).optional(),
      // §19 REM-14: required when the write exceeds the owner-intent baseline.
      overrideReason: z.string().min(10).max(500).optional(),
    }),
    response: z.object({ ok: z.literal(true) }),
    async handler(ctx, args): Promise<{ ok: true }> {
      requireOwner(ctx); // §12 P2: caller authorisation — first statement, before any DB access.
      await assertNoTrialLock(ctx, "Changing risk settings");
      const db = ctx.db<typeof schema>();
      // §19: fail-closed audit-anchor gate stays at the action layer —
      // see the Meme handler note (regression caught by S15-A-03).
      await assertAuditWritable(db);
      const before = await ensureRisk(ctx);
      const after = {
        dailyLossCapPct: args.dailyLossCapPct, dailyLossCapUsd: args.dailyLossCapUsd,
        maxDrawdownPct: args.maxDrawdownPct, maxDrawdownUsd: args.maxDrawdownUsd,
        maxLotPerTrade: args.maxLotPerTrade, maxTotalLots: args.maxTotalLots,
        maxOpenPositions: args.maxOpenPositions, maxTradesPerDay: args.maxTradesPerDay,
        sizingMode: args.sizingMode, sizingRiskPct: args.sizingRiskPct,
        volSizing: args.volSizing ? 1 : 0, guardianVetoPct: args.guardianVetoPct,
        autoKill: args.autoKill ? 1 : 0,
      };
      const beforeJson = {
        dailyLossCapPct: before.dailyLossCapPct, dailyLossCapUsd: before.dailyLossCapUsd,
        maxDrawdownPct: before.maxDrawdownPct, maxDrawdownUsd: before.maxDrawdownUsd,
        maxLotPerTrade: before.maxLotPerTrade, maxTotalLots: before.maxTotalLots,
        maxOpenPositions: before.maxOpenPositions, maxTradesPerDay: before.maxTradesPerDay,
        sizingMode: before.sizingMode, sizingRiskPct: before.sizingRiskPct,
        volSizing: before.volSizing, guardianVetoPct: before.guardianVetoPct, autoKill: before.autoKill,
      };
      // §19 Hybrid D (Class 2): intent + conditional mutation + audit row
      // in ONE transaction; intent-baseline policy enforced. Replaces the
      // §12 audit-first-then-update sequence (same strand-and-gap hazard
      // as the Meme handler — see updateMemeRiskSettings).
      const result = await executeRiskChange(rawMutationClient(db), {
        operationId: args.operationId,
        actor: auditActor(ctx).actor,
        caller: callerProof(ctx, { binding: { inventoryId: "risk_settings_update", client: rawMutationClient(db) } }),
        server: "forex",
        action: "risk_settings_updated",
        entity: "risk_settings",
        entityId: 1,
        before: beforeJson,
        after,
        overrideReason: args.overrideReason,
        apply: async (tx) => {
          await tx.execute({
            sql: "UPDATE risk_settings SET daily_loss_cap_pct = ?, daily_loss_cap_usd = ?, max_drawdown_pct = ?, max_drawdown_usd = ?, max_lot_per_trade = ?, max_total_lots = ?, max_open_positions = ?, max_trades_per_day = ?, sizing_mode = ?, sizing_risk_pct = ?, vol_sizing = ?, guardian_veto_pct = ?, auto_kill = ?, updated_at = ? WHERE id = 1",
            args: [after.dailyLossCapPct, after.dailyLossCapUsd, after.maxDrawdownPct, after.maxDrawdownUsd, after.maxLotPerTrade, after.maxTotalLots, after.maxOpenPositions, after.maxTradesPerDay, after.sizingMode, after.sizingRiskPct, after.volSizing, after.guardianVetoPct, after.autoKill, Date.now()],
          });
        },
        effectCheck: async (tx) => {
          const row = (await tx.execute("SELECT daily_loss_cap_pct, daily_loss_cap_usd, max_drawdown_pct, max_drawdown_usd, max_lot_per_trade, max_total_lots, max_open_positions, max_trades_per_day, sizing_mode, sizing_risk_pct, vol_sizing, guardian_veto_pct, auto_kill FROM risk_settings WHERE id = 1")).rows[0] as Record<string, number | string> | undefined;
          return !!row
            && row.daily_loss_cap_pct === after.dailyLossCapPct && row.daily_loss_cap_usd === after.dailyLossCapUsd
            && row.max_drawdown_pct === after.maxDrawdownPct && row.max_drawdown_usd === after.maxDrawdownUsd
            && row.max_lot_per_trade === after.maxLotPerTrade && row.max_total_lots === after.maxTotalLots
            && row.max_open_positions === after.maxOpenPositions && row.max_trades_per_day === after.maxTradesPerDay
            && row.sizing_mode === after.sizingMode && row.sizing_risk_pct === after.sizingRiskPct
            && row.vol_sizing === after.volSizing && row.guardian_veto_pct === after.guardianVetoPct
            && row.auto_kill === after.autoKill;
        },
        revalidate: async (tx) => {
          const active = (await tx.execute("SELECT id FROM paper_trials WHERE status = 'active' LIMIT 1")).rows[0];
          if (active) throw new Error("MUTATION_REFUSED: a Forex proof trial is running — risk changes are locked");
        },
      });
      if (!result.ok) throw new Error(result.reason ?? "Risk change refused by the MutationService");
      await addLog(ctx, "SYSTEM", "warn", `Risk controls updated (op ${result.operationId}${result.replayed ? " — replay, no second change" : ""}${result.intentOverride ? " — INTENT OVERRIDE" : ""}) — daily loss cap ${args.dailyLossCapPct}% / $${args.dailyLossCapUsd}, max drawdown ${args.maxDrawdownPct}% / $${args.maxDrawdownUsd}, sizing ${args.sizingMode === "risk_percent" ? `${args.sizingRiskPct}% risk per trade` : "fixed lots"}${args.volSizing ? " · volatility-sized (stop = max(SL, 2×ATR))" : ""}, Guardian veto at ${args.guardianVetoPct}% risk usage, max ${args.maxLotPerTrade} lots/trade, ${args.maxTotalLots} lots total, auto-kill ${args.autoKill ? "ON" : "OFF"}`);
      ctx.invalidateQueries();
      return { ok: true };
    },
  }),

  processLearningOutbox: defineAction({
    description: "Runs the settlement-outbox learning consumer on demand (T-10/C-8.5): consumes pending settlement events, writes one lesson per voting agent keyed UNIQUE(decision_id, agent_id), skips manual positions, quarantines decision-missing positions, and marks each event processed only after its lessons commit. Safe to run repeatedly — redelivery is a no-op.",
    request: z.object({}),
    response: z.object({
      eventsSeen: z.number(), eventsProcessed: z.number(), lessonsWritten: z.number(),
      manualSkipped: z.number(), alreadyDone: z.number(),
      quarantined: z.array(z.object({ settlementId: z.string(), positionId: z.number(), reason: z.string() })),
      errors: z.array(z.object({ settlementId: z.string(), positionId: z.number(), error: z.string() })),
    }),
    async handler(ctx) {
      requireOwner(ctx); // §12 P2: caller authorisation — first statement, before any DB access.
      const db = ctx.db<typeof schema>();
      // §17 Task C (C-3): lessons feed future vote context — gate the
      // consumer, then record one audit event with the run's counts
      // (audit-after; the counts are only known once it has run).
      await assertAuditWritable(db);
      const summary = await processSettlementOutbox(db, { deferServers: await frozenLearningServers(ctx) });
      await writeAuditEvent(db, auditActor(ctx).actor, "learning_outbox_processed", "settlement_outbox", null, null, { eventsSeen: summary.eventsSeen, eventsProcessed: summary.eventsProcessed, lessonsWritten: summary.lessonsWritten, manualSkipped: summary.manualSkipped, alreadyDone: summary.alreadyDone, quarantined: summary.quarantined.length, errors: summary.errors.length });
      if (summary.quarantined.length || summary.errors.length) {
        await addLog(ctx, "SYSTEM", "warn", `Learning outbox run: ${summary.eventsProcessed}/${summary.eventsSeen} events processed, ${summary.lessonsWritten} lessons written, ${summary.quarantined.length} quarantined, ${summary.errors.length} error(s).`);
      }
      ctx.invalidateQueries();
      return summary;
    },
  }),

  // Section 17 Task B — owner-only emergency-outbox reconciliation.
  // Replays pending protective audit events (queued while the audit
  // authority was unavailable) into the audit log, in creation order,
  // stopping at the first failure. Local-only: no independent audit
  // authority is deployed yet (D-7), so reconciled events carry a
  // local anchor receipt, not an independent one — see
  // reconcileEmergencyOutbox in execution.ts. Safe to run repeatedly:
  // already-reconciled events are detected by their embedded
  // emergency_event_id and never inserted twice.
  reconcileEmergencyOutbox: defineAction({
    description: "Reconciles the emergency audit outbox (Section 17 Task B): replays pending protective audit events — queued while the audit authority was unavailable — into the audit log in creation order, stopping at the first failure. Safe to run repeatedly; never deletes, reorders or rewrites history.",
    request: z.object({}),
    response: z.object({
      examined: z.number(), reconciled: z.number(), alreadyReconciled: z.number(), failed: z.number(),
      stoppedAtEventId: z.string().nullable(),
      failures: z.array(z.object({ eventId: z.string(), error: z.string() })),
    }),
    async handler(ctx) {
      requireOwner(ctx); // §12 P2: caller authorisation — first statement, before any DB access.
      const db = ctx.db<typeof schema>();
      const result = await reconcileEmergencyOutbox(db as never);
      if (result.failed > 0) {
        await addLog(ctx, "SYSTEM", "warn", `Emergency-outbox reconciliation stopped at ${result.stoppedAtEventId ?? "unknown event"}: ${result.failures[0]?.error ?? "unknown error"} — ${result.reconciled} reconciled, ${result.examined - result.reconciled - result.alreadyReconciled} still pending.`);
      } else if (result.reconciled > 0 || result.alreadyReconciled > 0) {
        await addLog(ctx, "SYSTEM", "success", `Emergency-outbox reconciliation: ${result.reconciled} event(s) reconciled into the audit log, ${result.alreadyReconciled} already reconciled.`);
      }
      ctx.invalidateQueries();
      return result;
    },
  }),

  runBacktest: defineAction({
    description: "Runs a historical backtest on real Yahoo Finance bars. Scope: one agent (its own strategy, pairs, SL/TP and lot), the whole fleet (one run per agent), or a custom strategy configuration. Stores each run with win rate, profit factor, max drawdown, Sharpe, equity curve and trades.",
    request: z.object({
      scope: z.enum(["agent", "fleet", "custom"]),
      agentId: z.number().int().positive().nullable().default(null),
      strategy: z.enum(["trend", "mean_reversion", "breakout", "scalping", "grid", "momentum"]).default("trend"),
      pairs: z.array(z.string().max(12)).min(1).max(9).default(["EUR/USD"]),
      range: z.enum(["1mo", "3mo", "6mo", "1y", "2y"]).default("6mo"),
      startingBalance: z.number().min(100).max(10000000).default(100000),
      lotSize: z.number().min(0.01).max(10).default(0.1),
      stopLossPips: z.number().int().min(5).max(500).default(30),
      takeProfitPips: z.number().int().min(5).max(1000).default(60),
    }),
    response: z.object({ runs: z.array(backtestSummaryShape) }),
    async handler(ctx, args) {
      requireOwner(ctx); // §12 P2: caller authorisation — first statement, before any DB access.
      const db = ctx.db<typeof schema>();
      // §28: research-evidence writes refuse while frozen (service
      // gate below is authoritative; this avoids wasted feed fetches).
      if ((await frozenLearningServers(ctx)).has("forex")) throw new Error("Backtests are refused while the Forex freeze is active — research evidence is not written during a freeze.");
      const risk = await ensureRisk(ctx);
      type CfgRow = { label: string; agentId: number | null; agentName: string; bt: BtConfig; pairs: string[] };
      const configs: CfgRow[] = [];
      if (args.scope === "agent") {
        const agent = args.agentId ? (await db.select().from(schema.agents).where(eq(schema.agents.id, args.agentId)))[0] : (await db.select().from(schema.agents).orderBy(asc(schema.agents.id)))[0];
        if (!agent) throw new Error("No agent found to backtest — create one first, or use a custom backtest");
        configs.push({
          label: `${agent.name} · ${args.range}`, agentId: agent.id, agentName: agent.name,
          bt: { strategy: agent.strategy, lotSize: agent.lotSize, stopLossPips: agent.stopLossPips, takeProfitPips: agent.takeProfitPips, sizingMode: risk.sizingMode, sizingRiskPct: risk.sizingRiskPct, startingBalance: args.startingBalance },
          pairs: agent.pairs.split(",").map((s) => s.trim()).filter(Boolean),
        });
      } else if (args.scope === "fleet") {
        const agents = (await db.select().from(schema.agents).orderBy(asc(schema.agents.id))).slice(0, 32);
        if (!agents.length) throw new Error("No agents in the fleet yet — create agents first, or run a custom backtest");
        for (const agent of agents) {
          configs.push({
            label: `${agent.name} · ${args.range}`, agentId: agent.id, agentName: agent.name,
            bt: { strategy: agent.strategy, lotSize: agent.lotSize, stopLossPips: agent.stopLossPips, takeProfitPips: agent.takeProfitPips, sizingMode: risk.sizingMode, sizingRiskPct: risk.sizingRiskPct, startingBalance: args.startingBalance },
            pairs: agent.pairs.split(",").map((s) => s.trim()).filter(Boolean),
          });
        }
      } else {
        configs.push({
          label: `Custom ${args.strategy.replace("_", " ")} · ${args.range}`, agentId: null, agentName: "Custom",
          bt: { strategy: args.strategy, lotSize: args.lotSize, stopLossPips: args.stopLossPips, takeProfitPips: args.takeProfitPips, sizingMode: risk.sizingMode, sizingRiskPct: risk.sizingRiskPct, startingBalance: args.startingBalance },
          pairs: args.pairs,
        });
      }
      // Fetch each needed pair's history once
      const wanted = [...new Set(configs.flatMap((c) => c.pairs))];
      const histories = new Map<string, Bar[]>();
      for (const pair of wanted) {
        try {
          const bars = await fetchHistory(cfgOf(pair), args.range);
          if (bars.length >= 30) histories.set(pair, bars);
        } catch { /* pair skipped — reported below */ }
      }
      if (histories.size === 0) throw new Error("Historical price feed is unavailable right now — please retry in a moment.");
      const rc = RANGE_CFG[args.range] ?? RANGE_CFG["6mo"]!;
      const summaries: z.infer<typeof backtestSummaryShape>[] = [];
      // §17 Task C (C-3): backtest runs are evidence rows — gate before
      // the first insert; one audit event per stored run (audit-after,
      // the run id is needed — same pattern as createAgent).
      await assertAuditWritable(db);
      for (const cfgRow of configs) {
        let equity = args.startingBalance;
        const allTrades: BtTrade[] = [];
        let barsUsed = 0;
        for (const pair of cfgRow.pairs) {
          if (equity <= 0) break;
          const bars = histories.get(pair);
          if (!bars) continue;
          barsUsed += bars.length;
          const { trades, equityAfter } = runBacktestOnBars(cfgOf(pair), bars, cfgRow.bt, equity, pair === "EUR/GBP" ? histories.get("GBP/USD") : undefined);
          equity = equityAfter;
          allTrades.push(...trades);
        }
        allTrades.sort((a, b) => a.exitTs - b.exitTs);
        const m = metricsFromPnls(allTrades.map((t) => t.pnl), args.startingBalance);
        // T-09 (AT-15): Sharpe/Sortino are per-trade, never annualised
        // and never rescaled by bar frequency. The old sqrt() rescale
        // is deleted. The authoritative record is the ValidatedMetrics
        // JSON (nulls preserved); the legacy numeric columns below are
        // display fallbacks. datasetHash/manifest are NULL: this run
        // fetched live Yahoo bars with no frozen manifest, so it is a
        // PRE-REBUILD run for reporting purposes, not AT-14 evidence.
        const vm: ValidatedMetrics = computeMetrics(allTrades.map((t) => t.pnl), args.startingBalance);
        // 11D: legacy backtest_runs columns are NOT NULL numerics, so they
        // keep the 0 fallback; the authoritative metricsJson (vm) below
        // preserves the nulls, and toBacktestSummary reads from it.
        const sharpe = m.sharpe ?? 0;
        const sortino = m.sortino ?? 0;
        // Equity curve (downsampled to <= 240 points)
        let eq = args.startingBalance;
        const curve: { t: string; equity: number }[] = [{ t: allTrades[0] ? new Date(allTrades[0].entryTs).toISOString() : new Date().toISOString(), equity: args.startingBalance }];
        for (const t of allTrades) { eq += t.pnl; curve.push({ t: new Date(t.exitTs).toISOString(), equity: round2(eq) }); }
        const step = Math.max(1, Math.floor(curve.length / 240));
        const sampledCurve = curve.filter((_, i) => i % step === 0 || i === curve.length - 1);
        // §28: the evidence insert + audit row land in one
        // MutationService transaction (backtest_run, owner-only,
        // forex freeze scope, bounded profile, manifest NULL).
        let row: typeof schema.backtestRuns.$inferSelect | undefined;
        const result = await executeMutation(rawMutationClient(db), {
          actor: auditActor(ctx).actor, caller: callerProof(ctx, { binding: { inventoryId: "backtest_run", client: rawMutationClient(db) } }),
          action: "backtest_run_recorded", entity: "backtest_runs", entityId: null,
          resolveEntityId: () => row?.id ?? null,
          beforeJson: JSON.stringify(null),
          afterJson: JSON.stringify({ label: cfgRow.label, scope: args.scope, agentId: cfgRow.agentId, range: args.range, totalTrades: m.totalTrades, netPnl: m.netPnl, profitFactor: m.profitFactor }),
          mutationClass: "risk_increasing", freezeScope: "forex", inventoryId: "backtest_run",
          mutate: async () => {
            const res = await db.insert(schema.backtestRuns).values({
              label: cfgRow.label.slice(0, 256), scope: args.scope, agentId: cfgRow.agentId, agentName: cfgRow.agentName.slice(0, 128),
              strategy: cfgRow.bt.strategy.slice(0, 64), pairs: cfgRow.pairs.join(",").slice(0, 256), range: args.range, interval: rc.interval,
              startingBalance: args.startingBalance, endingBalance: round2(equity), netPnl: m.netPnl,
              totalTrades: m.totalTrades, wins: m.wins, losses: m.losses, winRate: m.winRate,
              profitFactor: m.profitFactor ?? 0, maxDrawdown: m.maxDrawdown, maxDrawdownPct: m.maxDrawdownPct,
              sharpe, sortino, avgWin: m.avgWin, avgLoss: m.avgLoss, largestWin: m.largestWin, largestLoss: m.largestLoss,
              expectancy: m.expectancy, equityCurve: JSON.stringify(sampledCurve),
              tradesJson: JSON.stringify(allTrades.slice(-200)), barsUsed,
              datasetManifestJson: null, datasetHash: null, codeHash: null,
              costModelVersion: COST_MODEL_VERSION, executionModelVersion: EXECUTION_MODEL_VERSION,
              partitionJson: null, metricsJson: JSON.stringify(vm),
            }).returning();
            row = res[0];
            if (!row) throw new Error("Could not store the backtest run");
          },
        });
        if (!result.ok) throw new Error(result.reason ?? "backtest run refused by the MutationService");
        if (row) {
          summaries.push(toBacktestSummary(row));
          await addLog(ctx, "SYSTEM", "info", `Backtest done — ${cfgRow.label}: ${m.totalTrades} trades · net ${m.netPnl >= 0 ? "+" : ""}$${m.netPnl.toFixed(2)} · win rate ${m.winRate}% · profit factor ${m.profitFactor ?? "n/a"} · max DD ${m.maxDrawdownPct}% · Sharpe ${sharpe}`, cfgRow.agentId ?? undefined);
        }
      }
      ctx.invalidateQueries();
      return { runs: summaries };
    },
  }),

  listBacktests: defineAction({
    description: "Lists saved backtest runs, newest first, with headline metrics.",
    request: z.object({}),
    response: z.object({ runs: z.array(backtestSummaryShape) }),
    async handler(ctx) {
      requireAuthenticated(ctx); // §12 P2: caller authorisation — first statement, before any DB access.
      const db = ctx.db<typeof schema>();
      const rows = await db.select().from(schema.backtestRuns).orderBy(desc(schema.backtestRuns.id)).limit(50);
      return { runs: rows.map(toBacktestSummary) };
    },
  }),

  getBacktest: defineAction({
    description: "Returns one backtest run with its equity curve and trade list.",
    request: z.object({ id: z.number().int().positive() }),
    response: z.object({
      run: backtestSummaryShape,
      equityCurve: z.array(z.object({ t: z.string(), equity: z.number() })),
      trades: z.array(z.object({
        pair: z.string(), direction: z.string(), entry: z.number(), exit: z.number(),
        entryTs: z.number(), exitTs: z.number(), lotSize: z.number(), pnl: z.number(), reason: z.string(),
      })),
    }),
    async handler(ctx, args) {
      requireAuthenticated(ctx); // §12 P2: caller authorisation — first statement, before any DB access.
      const db = ctx.db<typeof schema>();
      const row = (await db.select().from(schema.backtestRuns).where(eq(schema.backtestRuns.id, args.id)))[0];
      if (!row) throw new Error("Backtest run not found");
      let equityCurve: { t: string; equity: number }[] = [];
      let trades: BtTrade[] = [];
      try { equityCurve = JSON.parse(row.equityCurve) as { t: string; equity: number }[]; } catch { equityCurve = []; }
      try { trades = JSON.parse(row.tradesJson) as BtTrade[]; } catch { trades = []; }
      return { run: toBacktestSummary(row), equityCurve, trades };
    },
  }),

  deleteBacktest: defineAction({
    description: "Deletes a saved backtest run.",
    request: z.object({ id: z.number().int().positive() }),
    response: z.object({ ok: z.literal(true) }),
    async handler(ctx, args): Promise<{ ok: true }> {
      requireOwner(ctx); // §12 P2: caller authorisation — first statement, before any DB access.
      const db = ctx.db<typeof schema>();
      // §12 P2: deleting backtest evidence is owner-only and audited.
      // §15 T3 (R-1): the backtest_deleted event below is already
      // audit-first; verify writability before it.
      await assertAuditWritable(db);
      const row = (await db.select().from(schema.backtestRuns).where(eq(schema.backtestRuns.id, args.id)))[0];
      // §28: evidence deletion in one service transaction
      // (backtest_delete, owner-only, refused while frozen, <=1 row);
      // the audit beforeJson preserves what was deleted.
      const result = await executeMutation(rawMutationClient(db), {
        actor: auditActor(ctx).actor, caller: callerProof(ctx, { binding: { inventoryId: "backtest_delete", client: rawMutationClient(db) } }),
        action: "backtest_deleted", entity: "backtest_runs", entityId: args.id,
        beforeJson: JSON.stringify(row ? { label: row.label, totalTrades: row.totalTrades, netPnl: row.netPnl } : null),
        afterJson: JSON.stringify(null),
        mutationClass: "risk_increasing", freezeScope: "forex", inventoryId: "backtest_delete",
        mutate: async () => { await db.delete(schema.backtestRuns).where(eq(schema.backtestRuns.id, args.id)); },
      });
      if (!result.ok) throw new Error(result.reason ?? "backtest delete refused by the MutationService");
      ctx.invalidateQueries();
      return { ok: true };
    },
  }),

  getTeam: defineAction({
    description: "Returns the company view: every agent as an employee with role, duty and live stats, plus the council decision feed showing how the team votes and what Jarvis decided.",
    request: z.object({}),
    response: z.object({
      members: z.array(z.object({
        id: z.number(), name: z.string(), role: z.string(), duty: z.string(), status: z.string(),
        strategy: z.string(), pairs: z.array(z.string()), timeframe: z.string(),
        trades: z.number(), wins: z.number(), pnl: z.number(), openPositions: z.number(), isChief: z.boolean(),
      })),
      decisions: z.array(z.object({
        id: z.number(), pair: z.string(), direction: z.string(), outcome: z.string(), reason: z.string(),
        votes: z.array(z.object({ agent: z.string(), role: z.string(), vote: z.string(), confidence: z.number().optional(), reasoning: z.string().optional(), source: z.string().optional(), weight: z.number().optional() })),
        setup: setupShape.nullable(),
        createdAt: z.string(),
      })),
      councilActive: z.boolean(),
      brain: z.object({
        configured: z.number(), total: z.number(), model: z.string(), liveCalls: z.number(), fallbacks: z.number(),
        status: z.enum(["live", "mixed", "offline", "idle"]), recentLive: z.number(), recentTotal: z.number(),
        lastVoteAt: z.string().nullable(), lastLiveAt: z.string().nullable(), lastFallbackAt: z.string().nullable(),
        stale: z.boolean(),
      }),
      aiDecisions: z.array(z.object({
        id: z.number(), agentName: z.string(), role: z.string(), pair: z.string(), vote: z.string(),
        confidence: z.number(), reasoning: z.string(), modelName: z.string(), source: z.string(), createdAt: z.string(),
      })),
    }),
    async handler(ctx) {
      requireAuthenticated(ctx); // §12 P2: caller authorisation — first statement, before any DB access.
      const db = ctx.db<typeof schema>();
      const agentRows = await db.select().from(schema.agents).orderBy(asc(schema.agents.id));
      const stats = await agentStats(ctx);
      const chief = agentRows.find((a) => a.name.toLowerCase().includes("jarvis"));
      const decRows = await db.select().from(schema.teamDecisions).orderBy(desc(schema.teamDecisions.id)).limit(30);
      const aiRows = await db.select().from(schema.aiDecisions).orderBy(desc(schema.aiDecisions.id)).limit(40);
      const configuredAgents = agentRows.filter((a) => a.endpointUrl && a.apiKey);
      // Brain health from the 10 most recent recorded votes: the header/UI
      // may only say the AI is live when the recent feed actually is.
      const recent = aiRows.slice(0, 10);
      const recentLive = recent.filter((r) => r.source === "nvidia").length;
      const brainStatus: "live" | "mixed" | "offline" | "idle" =
        recent.length === 0 ? "idle" : recentLive === 0 ? "offline" : recentLive === recent.length ? "live" : "mixed";
      // Freshness of that verdict: when the newest recorded vote is old,
      // the status describes the last council that ran — not right now.
      const lastVoteAt = aiRows[0]?.createdAt ?? null;
      const lastLiveAt = aiRows.find((r) => r.source === "nvidia")?.createdAt ?? null;
      const lastFallbackAt = aiRows.find((r) => r.source === "fallback")?.createdAt ?? null;
      return {
        members: agentRows.map((r) => {
          const role = roleFor(r);
          const s = stats.get(r.id);
          return {
            id: r.id, name: r.name, role: role.role, duty: role.duty, status: r.status,
            strategy: r.strategy, pairs: r.pairs.split(",").map((x) => x.trim()).filter(Boolean), timeframe: r.timeframe,
            trades: s?.trades ?? 0, wins: s?.wins ?? 0, pnl: Math.round((s?.pnl ?? 0) * 100) / 100,
            openPositions: s?.open ?? 0, isChief: chief?.id === r.id,
          };
        }),
        decisions: decRows.map((row) => {
          let votes: { agent: string; role: string; vote: string; confidence?: number; reasoning?: string; source?: string; weight?: number }[] = [];
          try { votes = JSON.parse(row.votesJson) as { agent: string; role: string; vote: string }[]; } catch { votes = []; }
          let setup: z.infer<typeof setupShape> | null = null;
          if (row.setupJson) { try { setup = JSON.parse(row.setupJson) as z.infer<typeof setupShape>; } catch { setup = null; } }
          return { id: row.id, pair: row.pair, direction: row.direction, outcome: row.outcome, reason: row.reason, votes, setup, createdAt: row.createdAt.toISOString() };
        }),
        councilActive: !!chief && chief.status === "running",
        brain: {
          configured: configuredAgents.length,
          total: agentRows.length,
          model: configuredAgents.length ? FLEET_MODEL : "",
          liveCalls: aiRows.filter((r) => r.source === "nvidia").length,
          fallbacks: aiRows.filter((r) => r.source === "fallback").length,
          status: brainStatus,
          recentLive,
          recentTotal: recent.length,
          lastVoteAt: lastVoteAt ? lastVoteAt.toISOString() : null,
          lastLiveAt: lastLiveAt ? lastLiveAt.toISOString() : null,
          lastFallbackAt: lastFallbackAt ? lastFallbackAt.toISOString() : null,
          stale: lastVoteAt != null && Date.now() - lastVoteAt.getTime() > BRAIN_STALE_MS,
        },
        aiDecisions: aiRows.slice(0, 12).map((r) => ({
          id: r.id, agentName: r.agentName, role: r.role, pair: r.pair, vote: r.vote,
          confidence: r.confidence, reasoning: r.reasoning, modelName: r.modelName, source: r.source,
          createdAt: r.createdAt.toISOString(),
        })),
      };
    },
  }),

  getChat: defineAction({
    description: "Returns the fleet group chat: the members (every agent with role and live status), a live account snapshot, and the message thread. Real recorded council votes and decisions are materialised into the thread once each, so the user sees the agents talking to each other about what they actually voted and did.",
    request: z.object({}),
    response: z.object({
      members: z.array(z.object({
        id: z.number(), name: z.string(), role: z.string(), duty: z.string(), status: z.string(),
        strategy: z.string(), isChief: z.boolean(), openPositions: z.number(), pnl: z.number(),
      })),
      messages: z.array(chatMessageShape),
      snapshot: chatSnapshotShape,
    }),
    async handler(ctx) {
      requireAuthenticated(ctx); // §12 P2: caller authorisation — first statement, before any DB access.
      const db = ctx.db<typeof schema>();
      const cx = await buildChatCtx(ctx);
      // §17 Task C (C-1): materialising chatter inserts chat rows and
      // prunes the thread to 500 — a persistent, retention-affecting
      // write. It runs only for owner-class callers; peers read the
      // existing thread. The source vote/decision rows are never deleted.
      if (isOwnerClass(classifyCaller(ctx))) await materializeChatter(ctx, cx);
      const stats = await agentStats(ctx);
      const chief = cx.agents.find((a) => a.name.toLowerCase().includes("jarvis"));
      const rows = await db.select().from(schema.chatMessages).orderBy(desc(schema.chatMessages.id)).limit(120);
      const messages: ChatMessageOut[] = rows.reverse().map((r) => ({
        id: r.id, senderType: r.senderType, senderName: r.senderName, role: r.role,
        text: r.text, kind: r.kind, createdAt: r.createdAt.toISOString(),
      }));
      return {
        members: cx.agents.map((a) => {
          const role = roleFor(a);
          const s = stats.get(a.id);
          return {
            id: a.id, name: a.name, role: role.role, duty: role.duty, status: a.status,
            strategy: a.strategy, isChief: chief?.id === a.id, openPositions: s?.open ?? 0,
            pnl: Math.round((s?.pnl ?? 0) * 100) / 100,
          };
        }),
        messages,
        snapshot: chatSnapshot(cx),
      };
    },
  }),

  sendChatMessage: defineAction({
    description: "Posts the user's message to the fleet group chat and returns the agents' replies. Replies are written in character from a live snapshot of the real account, open positions, live prices, risk usage and the latest council records — the model writes them when it answers, otherwise a deterministic grounded reply from the same snapshot is used. Never trades or changes any setting.",
    request: z.object({ text: z.string().trim().min(1).max(1000) }),
    response: z.object({
      userMessage: chatMessageShape,
      replies: z.array(chatMessageShape),
    }),
    async handler(ctx, args) {
      requireOwner(ctx); // §12 P2: caller authorisation — first statement, before any DB access.
      const db = ctx.db<typeof schema>();
      // §17 Task C (C-2): chat rows are owner-only persistent state —
      // refuse when the audit store is unwritable. No per-message audit
      // event: the chat row itself is the durable record.
      await assertAuditWritable(db);
      // §28 fix2b (R89-F2): the 1000-char user-text bound is
      // enforced at the handler layer, not only by the zod request
      // schema — a handler-direct call stores bounded text.
      const userText = String(args.text ?? "").slice(0, 1000);
      const inserted = await db.insert(schema.chatMessages).values({
        senderType: "user", senderName: "You", role: "", text: userText, kind: "chat", sourceKey: "",
      }).returning({ id: schema.chatMessages.id, createdAt: schema.chatMessages.createdAt });
      const userRow = inserted[0];
      if (!userRow) throw new Error("Could not post your message — please try again.");
      const cx = await buildChatCtx(ctx);
      const drafted = ((await inferChatReplies(ctx, userText, cx)) ?? groundedReplies(userText, cx)).slice(0, 12);
      const replies: ChatMessageOut[] = [];
      for (const r of drafted) {
        const agent = cx.agents.find((a) => a.name === r.agentName);
        const row = await db.insert(schema.chatMessages).values({
          senderType: "agent", senderName: r.agentName, agentId: agent?.id ?? null,
          role: agent ? roleFor(agent).role : "", text: r.text.slice(0, 1000), kind: "chat", sourceKey: "",
        }).returning({ id: schema.chatMessages.id, createdAt: schema.chatMessages.createdAt });
        if (row[0]) replies.push({
          id: row[0].id, senderType: "agent", senderName: r.agentName,
          role: agent ? roleFor(agent).role : "", text: r.text, kind: "chat",
          createdAt: row[0].createdAt.toISOString(),
        });
      }
      await pruneChat(ctx, false);
      ctx.invalidateQueries();
      return {
        userMessage: {
          id: userRow.id, senderType: "user", senderName: "You", role: "", text: userText,
          kind: "chat", createdAt: userRow.createdAt.toISOString(),
        },
        replies,
      };
    },
  }),

  getMeetingBriefing: defineAction({
    description: "Starts a voice meeting with the whole fleet: returns one spoken briefing line per agent, every line built from the live account, positions, prices and risk snapshot, plus the snapshot itself. The briefing is also written into the group chat as meeting messages so the transcript is kept. Never trades or changes any setting.",
    request: z.object({}),
    response: z.object({
      lines: z.array(z.object({ agentName: z.string(), role: z.string(), text: z.string() })),
      snapshot: chatSnapshotShape,
      startedAt: z.string(),
    }),
    async handler(ctx) {
      requireOwner(ctx); // §12 P2: caller authorisation — first statement, before any DB access.
      const db = ctx.db<typeof schema>();
      // §17 Task C (C-2): briefing rows are owner-only persistent state —
      // refuse when the audit store is unwritable (gate before the first
      // insert; the chat rows themselves are the durable record).
      await assertAuditWritable(db);
      const cx = await buildChatCtx(ctx);
      const lines = meetingLines(cx).slice(0, 12);
      const startedAt = new Date();
      await db.insert(schema.chatMessages).values({
        senderType: "system", senderName: "Meeting", role: "", kind: "meeting",
        text: `Voice meeting started — ${new Set(lines.map((l) => l.agentName)).size} agents joined the call.`, sourceKey: "", createdAt: startedAt,
      });
      for (const l of lines) {
        const agent = cx.agents.find((a) => a.name === l.agentName);
        await db.insert(schema.chatMessages).values({
          senderType: "agent", senderName: l.agentName.slice(0, 128), agentId: agent?.id ?? null, role: l.role.slice(0, 128),
          text: l.text.slice(0, 1000), kind: "meeting", sourceKey: "",
        });
      }
      await pruneChat(ctx, false);
      ctx.invalidateQueries();
      return { lines, snapshot: chatSnapshot(cx), startedAt: startedAt.toISOString() };
    },
  }),

  logMeetingEnd: defineAction({
    description: "Records the end of a voice meeting in the group chat with its real duration and the live account snapshot at wrap-up (equity, open positions, floating P&L).",
    request: z.object({ durationSeconds: z.number().int().min(0).max(14400) }),
    response: z.object({ ok: z.literal(true) }),
    async handler(ctx, args): Promise<{ ok: true }> {
      requireOwner(ctx); // §12 P2: caller authorisation — first statement, before any DB access.
      const db = ctx.db<typeof schema>();
      // §17 Task C (C-2): the meeting-end row is owner-only persistent
      // state — refuse when the audit store is unwritable (gate before
      // the first insert; the chat row itself is the durable record).
      await assertAuditWritable(db);
      const cx = await buildChatCtx(ctx);
      const snap = chatSnapshot(cx);
      const mins = Math.floor(args.durationSeconds / 60);
      const secs = args.durationSeconds % 60;
      const dur = mins > 0 ? `${mins}m ${secs.toString().padStart(2, "0")}s` : `${secs}s`;
      await db.insert(schema.chatMessages).values({
        senderType: "system", senderName: "Meeting", role: "", kind: "meeting",
        text: `Voice meeting ended · ${dur} · at wrap-up: equity ${usd(snap.equity)}, ${snap.openCount} open position${snap.openCount === 1 ? "" : "s"}, floating ${usdSigned(snap.floatingPnl)}.`,
        sourceKey: "",
      });
      await pruneChat(ctx, false);
      ctx.invalidateQueries();
      return { ok: true };
    },
  }),

  runOptimizer: defineAction({
    description: "True walk-forward edge finder: tests every strategy × stop/target × risk-% combination on real historical bars, split into chronological folds. Parameters for each test fold are selected on the folds strictly before it and tested once on it; the pooled in-sample leaderboard is reported separately and never selects a survivor. The holdout is never read here. Stores the run with survivors, walk-forward selections and the in-sample leaderboard.",
    request: z.object({
      pairs: z.array(z.string().max(12)).min(1).max(9).default(["EUR/USD", "GBP/USD", "USD/JPY"]),
      range: z.enum(["1y", "2y"]).default("1y"),
      startingBalance: z.number().min(100).max(10000000).default(100000),
    }),
    response: z.object({
      run: z.object({
        id: z.number(), label: z.string(), range: z.string(), pairs: z.array(z.string()),
        combosTested: z.number(), folds: z.number(), discarded: z.number(), createdAt: z.string(),
      }),
      survivors: z.array(z.object({
        strategy: z.string(), stopLossPips: z.number(), takeProfitPips: z.number(), riskPct: z.number(),
        profitFactor: z.number().nullable(), netPnl: z.number(), totalTrades: z.number(), winRate: z.number(),
        maxDrawdownPct: z.number(), sharpe: z.number().nullable(), foldsPassed: z.number(),
        foldPfs: z.array(z.number().nullable()), score: z.number(),
      })),
      walkForward: z.array(z.object({
        foldIndex: z.number(), selectedComboId: z.string().nullable(), selectionBasis: z.string(),
        foldTrades: z.number(), passed: z.boolean(),
      })),
      holdout: z.object({ evaluated: z.literal(false), note: z.string() }),
    }),
    async handler(ctx, args) {
      requireOwner(ctx); // §12 P2: caller authorisation — first statement, before any DB access.
      const db = ctx.db<typeof schema>();
      if ((await frozenLearningServers(ctx)).has("forex")) throw new Error("The optimizer is refused while the Forex freeze is active — research evidence is not written during a freeze.");
      const histories = new Map<string, Bar[]>();
      for (const pair of args.pairs) {
        try {
          const bars = await fetchHistory(cfgOf(pair), args.range);
          if (bars.length >= 120) histories.set(pair, bars);
        } catch { /* pair skipped */ }
      }
      if (histories.size === 0) throw new Error("Historical price feed is unavailable right now — please retry in a moment.");
      const pairsUsed = [...histories.keys()];
      const FOLDS = 3;
      const strategies = ["trend", "mean_reversion", "breakout", "scalping", "grid", "momentum"];
      const slTp: [number, number][] = [[20, 40], [30, 60], [40, 60], [30, 90], [50, 100]];
      const riskPcts = [0.25, 0.5, 1];
      type ComboSpec = { id: string; strategy: string; stopLossPips: number; takeProfitPips: number; riskPct: number; bt: BtConfig };
      const combos: ComboSpec[] = [];
      for (const strategy of strategies) {
        for (const [sl, tp] of slTp) {
          for (const riskPct of riskPcts) {
            combos.push({
              id: `${strategy}|SL${sl}/TP${tp}|${riskPct}%`, strategy, stopLossPips: sl, takeProfitPips: tp, riskPct,
              bt: { strategy, lotSize: 0.1, stopLossPips: sl, takeProfitPips: tp, sizingMode: "risk_percent", sizingRiskPct: riskPct, startingBalance: args.startingBalance },
            });
          }
        }
      }
      // Chronological folds: fold f of a pair is bars [f*n/3, (f+1)*n/3).
      // A fold's data is the same-index slice of every pair — pooled
      // P&L per fold, so selection on folds [0,k) never sees fold k.
      type FoldSlice = { pair: string; bars: Bar[]; conversionBars?: Bar[] };
      const folds: FoldSlice[][] = [];
      for (let f = 0; f < FOLDS; f++) {
        const slice: FoldSlice[] = [];
        for (const pair of pairsUsed) {
          const bars = histories.get(pair)!;
          const start = Math.floor((bars.length * f) / FOLDS);
          const end = Math.floor((bars.length * (f + 1)) / FOLDS);
          const part = bars.slice(start, end);
          if (part.length < 40) continue;
          slice.push({ pair, bars: part, conversionBars: pair === "EUR/GBP" ? histories.get("GBP/USD") : undefined });
        }
        folds.push(slice);
      }
      const evaluate = (combo: { id: string; params: Record<string, number | string> }, foldData: FoldSlice[]): number[] => {
        const spec = combos.find((c) => c.id === combo.id)!;
        const pnls: number[] = [];
        for (const s of foldData) {
          const { trades } = runBacktestOnBars(cfgOf(s.pair), s.bars, spec.bt, args.startingBalance, s.conversionBars);
          for (const t of trades) pnls.push(t.pnl);
        }
        return pnls;
      };
      const wf = runWalkForward({
        folds,
        combos: combos.map((c) => ({ id: c.id, params: { strategy: c.strategy, stopLossPips: c.stopLossPips, takeProfitPips: c.takeProfitPips, riskPct: c.riskPct } })),
        evaluate,
      });
      type ComboResult = {
        strategy: string; stopLossPips: number; takeProfitPips: number; riskPct: number;
        profitFactor: number | null; netPnl: number; totalTrades: number; winRate: number;
        maxDrawdownPct: number; sharpe: number | null; foldsPassed: number; foldPfs: (number | null)[]; score: number;
      };
      // In-sample leaderboard (pooled over all folds) — reported only,
      // labelled in-sample, never a survivor criterion.
      const inSampleById = new Map(wf.inSampleLeaderboard.map((r) => [r.comboId, r.metrics]));
      const results: ComboResult[] = combos.map((c) => {
        const m = inSampleById.get(c.id)!;
        const foldPfs = wf.selections.filter((s) => s.selectedComboId === c.id).map((s) => s.foldMetrics?.profitFactor ?? null);
        const foldsPassed = wf.selections.filter((s) => s.selectedComboId === c.id && s.passed).length;
        const score = round4(foldsPassed * 100 + Math.min(60, Math.max(-60, ((m.profitFactor ?? 1) - 1) * 40)) + Math.min(30, Math.max(-30, (m.sharpe ?? 0) * 6)) + Math.min(20, m.totalTrades / 10));
        return {
          strategy: c.strategy, stopLossPips: c.stopLossPips, takeProfitPips: c.takeProfitPips, riskPct: c.riskPct,
          profitFactor: m.profitFactor, netPnl: m.netPnl ?? 0, totalTrades: m.totalTrades, winRate: m.winRate ?? 0,
          maxDrawdownPct: m.maxDrawdownPct ?? 0, sharpe: m.sharpe, foldsPassed, foldPfs, score, // 11D: PF/Sharpe nulls preserved
        };
      });
      results.sort((a, b) => b.score - a.score);
      // Survivors (new protocol): selected on prior folds AND passed
      // every test fold faced, with aggregate in-sample PF >= 1.2,
      // net positive, >= 30 trades and max DD <= 12%.
      const survivorIds = new Set(wf.survivors.map((s) => s.comboId));
      const survivors = results.filter((r) => {
        const id = `${r.strategy}|SL${r.stopLossPips}/TP${r.takeProfitPips}|${r.riskPct}%`;
        return survivorIds.has(id) && r.profitFactor !== null && r.profitFactor >= 1.2 && r.netPnl > 0 && r.totalTrades >= 30 && r.maxDrawdownPct <= 12;
      });
      const discarded = combos.length - survivors.length;
      const label = `Walk-forward · ${pairsUsed.join(", ")} · ${args.range}`;
      // §17 Task C (C-3): optimizer runs are evidence rows (survivors
      // feed applySurvivor) — gate before the insert, one audit event
      // after it (audit-after; the run id is needed — same pattern as
      // createAgent).
      await assertAuditWritable(db);
      // §28: optimizer evidence insert + audit in one service
      // transaction (optimizer_run, owner-only, freeze-refused).
      let row: typeof schema.optimizerRuns.$inferSelect | undefined;
      const result = await executeMutation(rawMutationClient(db), {
        actor: auditActor(ctx).actor, caller: callerProof(ctx, { binding: { inventoryId: "optimizer_run", client: rawMutationClient(db) } }),
        action: "optimizer_run_recorded", entity: "optimizer_runs", entityId: null,
        resolveEntityId: () => row?.id ?? null,
        beforeJson: JSON.stringify(null),
        afterJson: JSON.stringify({ label, range: args.range, pairs: pairsUsed, combosTested: combos.length, survivors: survivors.length, discarded }),
        mutationClass: "risk_increasing", freezeScope: "forex", inventoryId: "optimizer_run",
        mutate: async () => {
          const res = await db.insert(schema.optimizerRuns).values({
            label: label.slice(0, 256), range: args.range, pairs: pairsUsed.join(",").slice(0, 256), combosTested: combos.length, folds: FOLDS,
            survivorsJson: JSON.stringify(survivors), resultsJson: JSON.stringify(results.slice(0, 60)), discarded,
            datasetManifestJson: null, datasetHash: null, codeHash: null,
            costModelVersion: COST_MODEL_VERSION, executionModelVersion: EXECUTION_MODEL_VERSION,
            partitionJson: null, metricsJson: JSON.stringify({ walkForwardSelections: wf.selections }),
          }).returning();
          row = res[0];
          if (!row) throw new Error("Could not store the optimizer run");
        },
      });
      if (!result.ok || !row) throw new Error(result.reason ?? "optimizer run refused by the MutationService");
      await addLog(ctx, "SYSTEM", survivors.length ? "success" : "warn",
        `Walk-forward optimizer done — ${combos.length} combos × ${FOLDS} folds on ${pairsUsed.join(", ")} (${args.range}): ${survivors.length} survivor${survivors.length === 1 ? "" : "s"} (selected on prior folds only, passed every test fold faced), ${discarded} discarded as luck/fragile. In-sample leaderboard and walk-forward figures are reported separately; the holdout was NOT evaluated (AT-14: untouched until its single locked-variant evaluation).${survivors[0] ? ` Best survivor: ${survivors[0].strategy.replace("_", " ")} SL ${survivors[0].stopLossPips}/TP ${survivors[0].takeProfitPips} @ ${survivors[0].riskPct}% risk · PF ${survivors[0].profitFactor} · passed ${survivors[0].foldsPassed} test fold(s).` : " No combo survived — the honest answer is there is no proven edge in this grid yet."}`);
      ctx.invalidateQueries();
      return {
        run: { id: row.id, label, range: args.range, pairs: pairsUsed, combosTested: combos.length, folds: FOLDS, discarded, createdAt: row.createdAt.toISOString() },
        survivors,
        walkForward: wf.selections.map((s) => ({ foldIndex: s.foldIndex, selectedComboId: s.selectedComboId, selectionBasis: s.selectionBasis, foldTrades: s.foldTrades, passed: s.passed })),
        holdout: { evaluated: false as const, note: "Holdout untouched — AT-14 evaluates it once, for one locked variant only, after selection is frozen." },
      };
    },
  }),

  listOptimizers: defineAction({
    description: "Lists saved walk-forward optimizer runs with their surviving strategy combinations and the top of the leaderboard.",
    request: z.object({}),
    response: z.object({
      runs: z.array(z.object({
        id: z.number(), label: z.string(), range: z.string(), pairs: z.array(z.string()),
        combosTested: z.number(), folds: z.number(), discarded: z.number(), createdAt: z.string(),
        survivors: z.array(z.object({
          strategy: z.string(), stopLossPips: z.number(), takeProfitPips: z.number(), riskPct: z.number(),
          profitFactor: z.number().nullable(), netPnl: z.number(), totalTrades: z.number(), winRate: z.number(),
          maxDrawdownPct: z.number(), sharpe: z.number().nullable(), foldsPassed: z.number(),
          foldPfs: z.array(z.number().nullable()), score: z.number(), // 11D: fold PFs can be null (undefined fold)
        })),
        top: z.array(z.object({
          strategy: z.string(), stopLossPips: z.number(), takeProfitPips: z.number(), riskPct: z.number(),
          profitFactor: z.number().nullable(), netPnl: z.number(), totalTrades: z.number(), foldsPassed: z.number(), score: z.number(),
        })),
      })),
    }),
    async handler(ctx) {
      requireAuthenticated(ctx); // §12 P2: caller authorisation — first statement, before any DB access.
      const db = ctx.db<typeof schema>();
      const rows = await db.select().from(schema.optimizerRuns).orderBy(desc(schema.optimizerRuns.id)).limit(10);
      type SurvivorRow = {
        strategy: string; stopLossPips: number; takeProfitPips: number; riskPct: number;
        profitFactor: number | null; netPnl: number; totalTrades: number; winRate: number;
        maxDrawdownPct: number; sharpe: number | null; foldsPassed: number; foldPfs: (number | null)[]; score: number;
      };
      return {
        runs: rows.map((r) => {
          let survivors: SurvivorRow[] = [];
          let leaderboard: SurvivorRow[] = [];
          try { survivors = JSON.parse(r.survivorsJson) as SurvivorRow[]; } catch { survivors = []; }
          try { leaderboard = JSON.parse(r.resultsJson) as SurvivorRow[]; } catch { leaderboard = []; }
          return {
            id: r.id, label: r.label, range: r.range, pairs: r.pairs.split(",").map((s) => s.trim()).filter(Boolean),
            combosTested: r.combosTested, folds: r.folds, discarded: r.discarded, createdAt: r.createdAt.toISOString(),
            survivors,
            top: leaderboard.slice(0, 8).map((t) => ({
              strategy: t.strategy, stopLossPips: t.stopLossPips, takeProfitPips: t.takeProfitPips, riskPct: t.riskPct,
              profitFactor: t.profitFactor, netPnl: t.netPnl, totalTrades: t.totalTrades, foldsPassed: t.foldsPassed, score: t.score,
            })),
          };
        }),
      };
    },
  }),

  /* ---------------- §12 P2 (B-03) + 0024 (12A-35): the SOLE writer of execution_permissions ----
     Before this action there was NO writer action at all: the only way to
     flip rules_only / apply_survivor was direct SQL, which is exactly
     the B-03 bypass. This owner-only action is now the single permitted
     writer; every change is audited (actor, key, before → after, reason).
     Migration 0024 closes the DB-file level too (12A-35): perm_g_ins /
     perm_g_upd reject any write without the permission permit AND a
     matching execution_permission_set audit event, perm_g_del rejects
     deletes, and CHECKs bound the key vocabulary — grep verifies no
     other db.insert/update/delete touches executionPermissions, and the
     DB guards verify it at runtime. The remaining residual is a
     DB-file-level actor who drops the triggers or forges a hash-correct
     audit event (see the 0024 migration header) — detected by
     verifyPermissionState in getHealth integrity, not prevented. */
  setExecutionPermission: defineAction({
    description: "Sets one execution permission (rules_only authorisation for fallback-provenance entries, or apply_survivor enablement for optimizer-driven configuration). Owner only; the sole writer of execution_permissions — every change is audited with the true actor and a reason. Enabling apply_survivor alone never applies a survivor: applySurvivor still requires a passed, unexpired AT-14 evaluation (an 'evaluated' dataset manifest).",
    request: z.object({
      key: z.enum(["rules_only", "apply_survivor"]),
      enabled: z.boolean(),
      reason: z.string().trim().min(1).max(500),
      // §25: stable operation id for exactly-once effect (client-generated
      // UUID per change; server-generated when absent). Bound to the
      // "execution_permission_set" action — reuse for another action is
      // refused (F-R2-1, executeMutation half).
      operationId: z.string().min(1).max(128).optional(),
    }),
    response: z.object({ ok: z.literal(true), key: z.string(), enabled: z.boolean(), replayed: z.boolean().optional() }),
    async handler(ctx, args): Promise<{ ok: true; key: string; enabled: boolean; replayed?: boolean }> {
      requireOwner(ctx); // §12 P2: caller authorisation — first statement, before any DB access.
      const db = ctx.db<typeof schema>();
      const raw = rawMutationClient(db);
      const actor = auditActor(ctx).actor;
      const operationId = args.operationId ?? randomUUID();
      const intended = args.enabled ? 1 : 0;
      // §25: same-action replay before any write. A committed intent for
      // this operationId returns the stored outcome (verified against
      // the live row below); a different-action reuse is refused.
      const prior = await findOperationIntent(raw, operationId);
      const reuse = checkOperationIntentReuse(prior, operationId, "execution_permission_set");
      // `reuse` is only truthy when `prior` exists (checkOperationIntentReuse
      // returns null for a missing intent); the `&& prior` is the type
      // narrowing — without it tsc reports prior as possibly null.
      if (reuse && prior) {
        // Target binding (beyond the service's action binding): the
        // intent payload records which key/value this operationId
        // authorised. A replay for a different key/value is a
        // conflict, not a replay — the service binds the action, this
        // binds the target within the action.
        try {
          const payload = prior.payloadJson ? (JSON.parse(prior.payloadJson) as { after?: unknown }) : {};
          const recordedAfter = (typeof payload.after === "string" ? JSON.parse(payload.after) : payload.after) as { key?: unknown; enabled?: unknown } | undefined;
          if (recordedAfter && (recordedAfter.key !== args.key || Number(recordedAfter.enabled) !== intended)) {
            throw new Error(`conflicting_operation: operationId ${operationId} was already used for a different permission change (${String(recordedAfter.key)} → ${String(recordedAfter.enabled)}); an operationId identifies exactly one change. Generate a fresh operationId and confirm again.`);
          }
        } catch (e) {
          if (e instanceof Error && e.message.startsWith("conflicting_operation")) throw e;
          /* unparsable payload: fall through to the live-row verification below */
        }
        const live = (await raw.execute({ sql: "SELECT enabled FROM execution_permissions WHERE key = ?", args: [args.key] })).rows[0] as { enabled: number } | undefined;
        if (Number(live?.enabled) !== intended) throw new Error("Execution permission change could not be verified — the stored replay claims success but the live row does not show the intended value. Treat the state as UNVERIFIED and re-read before acting.");
        return { ok: true as const, key: args.key, enabled: args.enabled, replayed: true };
      }
      const existing = (await db.select().from(schema.executionPermissions).where(eq(schema.executionPermissions.key, args.key)).limit(1))[0];
      const before = existing ? { enabled: existing.enabled, actor: existing.actor, reason: existing.reason } : null;
      const after = { key: args.key, enabled: intended, actor, reason: args.reason };
      // §25 (L-S23-2 CLOSED): the whole change now lands inside one
      // MutationService transaction with the freeze decision and the
      // audit row (inventoryId "execution_permission_enable"),
      // replacing the §23 handler gate + audit-first pair:
      //   * the freeze decision is `assertFreezeForMutation` inside
      //     the transaction — a freeze engaging mid-change is refused
      //     there, and a concurrent engage blocks on the write lock
      //     until this transaction commits or rolls back;
      //   * the audit row is written BEFORE the permission row
      //     (`auditBeforeMutate`) because the 0024 `perm_g_*` triggers
      //     verify the permission write against the LATEST
      //     `execution_permission_set` event — the service audit row
      //     IS that event. A rollback removes both rows together, so
      //     the old compensating-event pair is gone;
      //   * the permit refcount (+1 / write / −1) runs as raw SQL in
      //     the same transaction: a concurrent change can no longer
      //     nest inside the permit window, and a crash mid-change
      //     rolls the permit back to its pre-call value instead of
      //     stranding it at +1 (the stuck-permit heal remains for
      //     pre-§25 stranded flags and for cross-process crashes);
      //     the permit is a REFCOUNT, not a mutex — an owner change
      //     works OVER a stuck flag (S14-P-02c: flag 1 → 2 → 1, the
      //     stuck 1 is NOT healed by the change). A stuck flag is
      //     therefore NOT a precondition failure here; it is cleared
      //     only by the owner-only resetPermissionPermit heal. The
      //     in-flight protection is the transaction itself plus the
      //     heal's 60-second event-age guard, not a permit-at-rest
      //     gate on the change;
      //   * the revalidate re-checks, inside the transaction, the
      //     audit chain, the perm-guard trigger bodies, and that the
      //     permission row has not changed since this request was
      //     prepared.
      // Classification: enabling is risk_increasing (it authorises
      // fallback-provenance entries / optimizer applies); disabling
      // is risk-reducing in effect but shares this gate and class
      // (fail-closed; a disabling-only split is future work, D-23-11).
      // §15 T3 (R-1): the audit-writability gate stays at this layer
      // as fail-fast (L-S19-1); the binding check is in-transaction.
      await assertAuditWritable(db);
      // The permit flag before the change: the refcount must return
      // to exactly this value after the transaction (0 normally, or
      // the stuck value when the change runs over a stuck flag —
      // S14-P-02c). The post-commit verification below checks this.
      const flagBefore = Number(((await raw.execute("SELECT flag FROM permission_permit")).rows[0] as { flag: number } | undefined)?.flag ?? 0);
      const result = await executeMutation(raw, {
        operationId,
        actor,
        // §25 merge (authority leg R24-4): the service boundary
        // refuses owner-only inventoryIds without caller proof.
        caller: callerProof(ctx, { binding: { inventoryId: "execution_permission_enable", client: raw } }),
        action: "execution_permission_set",
        entity: "execution_permissions",
        entityId: null,
        beforeJson: JSON.stringify({ key: args.key, ...before }),
        afterJson: JSON.stringify(after),
        mutationClass: "risk_increasing",
        freezeScope: "global",
        inventoryId: "execution_permission_enable",
        auditBeforeMutate: true,
        revalidate: async (tx) => {
          const state = await verifyPermissionStateRaw(tx);
          if (state.chainBrokenSeq !== null) throw new Error(`MUTATION_REFUSED: audit hash chain broken at seq ${state.chainBrokenSeq} — refusing the permission change (fail-closed: the change would land with no auditable record)`);
          const triggers = await checkPermTriggersRaw(tx);
          if (!triggers.ok) throw new Error(`MUTATION_REFUSED: permission guard inventory failed — missing: ${triggers.missing.join(", ") || "none"}; tampered: ${triggers.tampered.join(", ") || "none"} — refusing the permission change (fail-closed: the protection this write relies on is gone or replaced)`);
          const live = (await tx.execute({ sql: "SELECT enabled, actor, reason FROM execution_permissions WHERE key = ?", args: [args.key] })).rows[0] as { enabled: number; actor: string; reason: string } | undefined;
          const liveBefore = live ? { enabled: Number(live.enabled), actor: live.actor, reason: live.reason } : null;
          if (JSON.stringify(liveBefore) !== JSON.stringify(before)) throw new Error("MUTATION_REFUSED: the permission row changed since this request was prepared — re-read the current state and retry");
        },
        mutate: async (tx) => {
          await tx.execute("UPDATE permission_permit SET flag = flag + 1");
          const res = await tx.execute({
            sql: "INSERT INTO execution_permissions (key, enabled, actor, reason, updated_at) VALUES (?,?,?,?,?) ON CONFLICT(key) DO UPDATE SET enabled = excluded.enabled, actor = excluded.actor, reason = excluded.reason, updated_at = excluded.updated_at",
            args: [args.key, intended, actor, args.reason, Date.now()],
          });
          if (res.rowsAffected !== 1) throw new Error("MUTATION_REFUSED: permission row write affected no row — refusing to claim the change");
          await tx.execute("UPDATE permission_permit SET flag = flag - 1");
        },
        effectCheck: async (tx) => {
          const row = (await tx.execute({ sql: "SELECT enabled FROM execution_permissions WHERE key = ?", args: [args.key] })).rows[0] as { enabled: number } | undefined;
          return Number(row?.enabled) === intended;
        },
      });
      if (!result.ok) throw new Error(result.reason ?? "Execution permission change refused by the MutationService");
      // Post-commit verification: the live row shows the intended
      // value and the permit refcount returned to its pre-call value
      // (0 normally; the stuck value when the change ran over a stuck
      // flag — S14-P-02c).
      const verified = (await raw.execute({ sql: "SELECT enabled FROM execution_permissions WHERE key = ?", args: [args.key] })).rows[0] as { enabled: number } | undefined;
      const permit = (await raw.execute("SELECT flag FROM permission_permit")).rows[0] as { flag: number } | undefined;
      if (Number(verified?.enabled) !== intended || Number(permit?.flag) !== flagBefore) throw new Error("Execution permission change could not be verified — the live row or the permit does not show the intended state after the transition. Treat the state as UNVERIFIED and re-read before acting.");
      await addLog(ctx, "SYSTEM", "warn", `Execution permission "${args.key}" ${args.enabled ? "ENABLED" : "DISABLED"} by ${actor} — ${args.reason}${result.replayed ? " (replay, no second change)" : ""}`);
      ctx.invalidateQueries();
      return { ok: true, key: args.key, enabled: args.enabled, replayed: result.replayed };
    },
  }),

  /* ---------------- §15 T3 (R-14-06): stuck permission-permit recovery ----
     Owner-only. The permit is a refcount that must be 0 at rest; a
     crash between the +1 and the finally −1 in setExecutionPermission
     leaves it stuck at 1 forever (flagged on every health read, never
     cleared). This action heals it — ONLY when the audit replay agrees
     with the live permission rows, the chain is intact, and no
     permission change is in flight (see healStuckPermissionPermit).
     It is never automatic and never runs at startup: an automatic heal
     could race a legitimate in-flight permission change. A stuck permit
     plus a replay mismatch is refused here — that is evidence of
     tampering, and healing it would bless a forged state. */
  resetPermissionPermit: defineAction({
    description: "Recovers a stuck permission permit (flag left at 1 by an interrupted setExecutionPermission). Owner only; refuses unless the audit replay agrees with the live permission rows, the chain is intact, and no permission change is in flight. The heal itself is audited (permission_permit_reset).",
    request: z.object({
      reason: z.string().trim().min(1).max(500),
      // §25: stable operation id for exactly-once effect (bound to the
      // "permission_permit_reset" action; reuse for another action is
      // refused — F-R2-1, executeMutation half).
      operationId: z.string().min(1).max(128).optional(),
    }),
    response: z.object({ ok: z.boolean(), reason: z.string().optional(), flagBefore: z.number().optional(), replayed: z.boolean().optional() }),
    async handler(ctx, args) {
      requireOwner(ctx); // §12 P2: caller authorisation — first statement, before any DB access.
      const db = ctx.db<typeof schema>();
      const raw = rawMutationClient(db);
      const actor = auditActor(ctx).actor;
      const operationId = args.operationId ?? randomUUID();
      // §25: same-action replay before any write. A committed intent
      // for this operationId means the heal already landed — the flag
      // is 0 now; return the replayed outcome without a second heal.
      const prior = await findOperationIntent(raw, operationId);
      const reuse = checkOperationIntentReuse(prior, operationId, "permission_permit_reset");
      if (reuse) {
        const live = (await raw.execute("SELECT flag FROM permission_permit")).rows[0] as { flag: number } | undefined;
        if (Number(live?.flag) !== 0) throw new Error("Permission permit heal could not be verified — the stored replay claims success but the flag is not 0. Treat the state as UNVERIFIED and re-read before acting.");
        return { ok: true as const, replayed: true };
      }
      // Pre-flight read for the audit before-state (advisory — the
      // in-transaction revalidate re-reads the flag and the audit row
      // carries that value via resolveAfterJson).
      const preFlag = (await raw.execute("SELECT flag FROM permission_permit")).rows[0] as { flag: number } | undefined;
      // §25 (L-S23-2 CLOSED): the heal now lands inside one
      // MutationService transaction with the freeze decision and the
      // audit row (inventoryId "permission_permit_reset"), replacing
      // the §23 handler gate + `healStuckPermissionPermit`'s
      // audit-first pair. Every precondition the old heal checked
      // outside the transaction — replay agrees, chain intact, permit
      // actually stuck, no permission change in flight (latest
      // `execution_permission_set` event at least 60 s old) — is
      // re-checked INSIDE the transaction over the same transaction's
      // reads, so a freeze engaging, a permission change landing, or
      // a chain break between the check and the flag reset is refused
      // there. The flag reset is a conditional UPDATE (WHERE flag
      // <> 0); the service audit row IS the `permission_permit_reset`
      // event, written in the same transaction — a rollback removes
      // both, so the old compensating-event pair is gone.
      // Classification: risk_increasing in effect — healing re-enables
      // the permission-change path (the flag gates permission writes);
      // it changes no permission value itself. Administrative in form,
      // enabling in effect — gated as risk_increasing, and refused
      // while frozen (it waits for release, D-23-11 default).
      // §15 T3 (R-1): the audit-writability gate stays at this layer
      // as fail-fast (L-S19-1); the binding check is in-transaction.
      await assertAuditWritable(db);
      let flagBefore = -1;
      const result = await executeMutation(raw, {
        operationId,
        actor,
        // §25 merge (authority leg R24-4): the service boundary
        // refuses owner-only inventoryIds without caller proof.
        caller: callerProof(ctx, { binding: { inventoryId: "permission_permit_reset", client: raw } }),
        action: "permission_permit_reset",
        entity: "permission_permit",
        entityId: null,
        beforeJson: JSON.stringify({ flag: preFlag != null ? Number(preFlag.flag) : -1 }),
        afterJson: JSON.stringify({ flag: 0, reason: args.reason }),
        mutationClass: "risk_increasing",
        freezeScope: "global",
        inventoryId: "permission_permit_reset",
        resolveAfterJson: () => JSON.stringify({ flag: 0, reason: args.reason, flagBefore }),
        revalidate: async (tx) => {
          const state = await verifyPermissionStateRaw(tx);
          if (state.permitRows !== 1) throw new Error(`MUTATION_REFUSED: refusing to heal: permission_permit has ${state.permitRows} rows (expected exactly 1) — repair the table by hand, do not guess which row is authoritative`);
          if (state.permitAtRest) throw new Error("MUTATION_REFUSED: permission permit is already at rest (flag 0) — nothing to heal");
          const nonPermitMismatches = state.mismatches.filter((m) => m.key !== "permission_permit");
          if (nonPermitMismatches.length > 0) throw new Error(`MUTATION_REFUSED: refusing to heal a stuck permit while the audit replay disagrees with the live permission rows (${nonPermitMismatches.map((m) => `${m.key}.${m.field} stored=${m.stored} expected=${m.expected}`).join("; ")}) — investigate the mismatch first; healing would bless a possibly forged state`);
          if (state.chainBrokenSeq !== null) throw new Error(`MUTATION_REFUSED: refusing to heal a stuck permit while the audit hash chain is broken at seq ${state.chainBrokenSeq}`);
          const ageMs = await latestPermissionEventAgeMs(tx, Date.now());
          if (ageMs !== null && ageMs < 60_000) throw new Error(`MUTATION_REFUSED: refusing to heal a stuck permit: the latest execution_permission_set event is only ${Math.max(0, Math.round(ageMs / 1000))}s old — a permission change may still be in flight; retry after 60s`);
          flagBefore = state.permitFlag;
        },
        mutate: async (tx) => {
          const res = await tx.execute("UPDATE permission_permit SET flag = 0 WHERE flag <> 0");
          if (res.rowsAffected !== 1) throw new Error("MUTATION_REFUSED: permission permit flag reset affected no row — refusing to claim the heal");
        },
        effectCheck: async (tx) => {
          const row = (await tx.execute("SELECT flag FROM permission_permit")).rows[0] as { flag: number } | undefined;
          return Number(row?.flag) === 0;
        },
      });
      if (!result.ok) return { ok: false as const, reason: result.reason };
      const verified = (await raw.execute("SELECT flag FROM permission_permit")).rows[0] as { flag: number } | undefined;
      if (Number(verified?.flag) !== 0) throw new Error("Permission permit heal could not be verified — the flag is not 0 after the transition. Treat the state as UNVERIFIED and re-read before acting.");
      await addLog(ctx, "SYSTEM", "warn", `Permission permit recovered from stuck flag ${flagBefore} to 0 by ${actor} — ${args.reason}${result.replayed ? " (replay, no second change)" : ""}`);
      ctx.invalidateQueries();
      return { ok: true as const, flagBefore, replayed: result.replayed };
    },
  }),

  applySurvivor: defineAction({
    description: "Applies a walk-forward survivor's configuration (strategy, stop-loss, take-profit, and global risk-% sizing) to a chosen agent. DISABLED until AT-14 passes in full and a separate owner enablement decision is recorded (execution_permissions key 'apply_survivor'); the historical Dec 8 2026 6-survivor set may never be applied. Also blocked while a paper proof trial is locked.",
    request: z.object({
      agentId: z.number().int().positive(),
      strategy: z.enum(["trend", "mean_reversion", "breakout", "scalping", "grid", "momentum"]),
      stopLossPips: z.number().int().min(5).max(500),
      takeProfitPips: z.number().int().min(5).max(1000),
      riskPct: z.number().min(0.05).max(10),
    }),
    response: z.object({ ok: z.literal(true) }),
    async handler(ctx, args): Promise<{ ok: true }> {
      requireOwner(ctx); // §12 P2: caller authorisation — first statement, before any DB access.
      // §24: applying an optimizer survivor to live strategy parameters
      // is refused while frozen. The two updates now land inside one
      // MutationService transaction with the freeze decision and the
      // audit row (inventoryId "apply_survivor"), replacing the §23
      // handler gate. The AT-14 + enablement + trial-lock checks run
      // before the call AND are re-checked inside the transaction.
      // T-09 (C-3/A13): optimizer-driven configuration stays disabled
      // until AT-14 passes AND a separate enablement decision is
      // recorded. No row / disabled row = fail-closed refusal.
      const db = ctx.db<typeof schema>();
      // §12 P2 (B-03): the missing AT-14 check. T-09 records a passed
      // AT-14 evaluation as a dataset_manifests row with status
      // "evaluated" (the single locked-variant holdout evaluation).
      // No such row exists yet — AT-14 is NOT EXECUTED — so this check
      // FAILS CLOSED: refuse with "AT-14 not executed". No pass is
      // invented, and no survivor can be applied until the evaluation
      // exists. Checked BEFORE the permission row, so an enablement
      // decision alone can never substitute for AT-14.
      const at14 = (await db.select().from(schema.datasetManifests).where(eq(schema.datasetManifests.status, "evaluated")).limit(1))[0];
      if (!at14) {
        await addLog(ctx, "SYSTEM", "error", `applySurvivor REFUSED for agent ${args.agentId} — AT-14 not executed: no evaluated dataset manifest exists (dataset_manifests has no 'evaluated' row). The single locked-variant holdout evaluation must be recorded first; no pass is assumed.`, args.agentId);
        throw new Error("AT-14 not executed — no evaluated dataset manifest exists. applySurvivor is refused until the single locked-variant holdout evaluation has been recorded.");
      }
      const perm = (await db.select().from(schema.executionPermissions).where(eq(schema.executionPermissions.key, "apply_survivor")).limit(1))[0];
      if (!perm || perm.enabled !== 1) {
        await addLog(ctx, "SYSTEM", "error", `applySurvivor REFUSED for agent ${args.agentId} — optimizer-driven configuration is disabled until AT-14 passes in full and a separate owner enablement decision is recorded (C-3/A13). The historical Dec 8 2026 survivors may never be applied.`, args.agentId);
        throw new Error("Optimizer-driven configuration is disabled until AT-14 passes in full and a separate owner enablement decision is recorded (C-3/A13).");
      }
      await assertNoTrialLock(ctx, "Applying an optimizer survivor");
      const agent = (await db.select().from(schema.agents).where(eq(schema.agents.id, args.agentId)))[0];
      if (!agent) throw new Error("Agent not found");
      const riskBefore = await ensureRisk(ctx);
      // §15 T3 (R-1): gate before the updates (before/after + the
      // AT-14 manifest relied on are known up front). The gate stays
      // at this layer (L-S19-1); the audit row is now the service row,
      // written in-transaction with the two updates — the old
      // audit-first + compensating pair is gone.
      await assertAuditWritable(db);
      const result = await executeMutation(rawMutationClient(db), {
        actor: auditActor(ctx).actor,
        caller: callerProof(ctx, { binding: { inventoryId: "apply_survivor", client: rawMutationClient(db) } }),
        action: "survivor_applied",
        entity: "agents",
        entityId: args.agentId,
        beforeJson: JSON.stringify({ strategy: agent.strategy, stopLossPips: agent.stopLossPips, takeProfitPips: agent.takeProfitPips, sizingRiskPct: riskBefore.sizingRiskPct }),
        afterJson: JSON.stringify({ strategy: args.strategy, stopLossPips: args.stopLossPips, takeProfitPips: args.takeProfitPips, sizingRiskPct: args.riskPct, at14ManifestHash: at14.manifestHash }),
        mutationClass: "risk_increasing",
        freezeScope: "forex",
        inventoryId: "apply_survivor",
        revalidate: async (tx) => {
          const trials = await tx.execute("SELECT id FROM paper_trials WHERE status = 'active' LIMIT 1");
          if (trials.rows.length > 0) throw new Error("MUTATION_REFUSED: a paper proof trial is running — applying a survivor is locked");
          const manifests = await tx.execute("SELECT manifest_hash FROM dataset_manifests WHERE status = 'evaluated' LIMIT 1");
          if (manifests.rows.length === 0) throw new Error("MUTATION_REFUSED: AT-14 not executed — no evaluated dataset manifest exists");
          const perms = await tx.execute({ sql: "SELECT enabled FROM execution_permissions WHERE key = ?", args: ["apply_survivor"] });
          if ((perms.rows[0] as { enabled: number } | undefined)?.enabled !== 1) throw new Error("MUTATION_REFUSED: optimizer-driven configuration is disabled (apply_survivor permission not enabled)");
        },
        mutate: async () => {
          await db.update(schema.agents).set({ strategy: args.strategy, stopLossPips: args.stopLossPips, takeProfitPips: args.takeProfitPips }).where(eq(schema.agents.id, args.agentId));
          await ensureRisk(ctx);
          await db.update(schema.riskSettings).set({ sizingMode: "risk_percent", sizingRiskPct: args.riskPct, updatedAt: new Date() }).where(eq(schema.riskSettings.id, 1));
        },
      });
      if (!result.ok) throw new Error(result.reason ?? "survivor apply refused by the MutationService");
      await addLog(ctx, "SYSTEM", "success", `Walk-forward survivor applied to ${agent.name}: ${args.strategy.replace("_", " ")} · SL ${args.stopLossPips} / TP ${args.takeProfitPips} pips · sizing ${args.riskPct}% risk/trade (volatility-aware). This combo was selected on prior folds only and passed every test fold it faced — now it must prove itself forward in the paper trial.`, args.agentId);
      ctx.invalidateQueries();
      return { ok: true };
    },
  }),

  startPaperTrial: defineAction({
    description: "Starts a locked paper proof trial: snapshots balance/equity/trade count, then runs for the chosen number of weeks with agent configs, risk settings, resets and optimizer applies locked. Verdict is computed from trades closed after the start: profit factor, Sharpe, drawdown and duration.",
    request: z.object({ weeks: z.number().int().min(1).max(26).default(4), label: z.string().trim().max(80).default(""), protocol: trialProtocolInputShape.optional() }),
    response: z.object({ id: z.number(), endsAt: z.string(), protocolHash: z.string().nullable() }),
    async handler(ctx, args) {
      requireOwner(ctx); // §12 P2: caller authorisation — first statement, before any DB access.
      const db = ctx.db<typeof schema>();
      // §24: starting a locked trial is refused while frozen. The
      // insert now lands inside one MutationService transaction with
      // the freeze decision and the audit row (inventoryId
      // "trial_start"), replacing the §23 handler gate.
      const existing = await activeTrial(ctx);
      if (existing) throw new Error(`A paper trial ("${existing.label}") is already running until ${existing.endsAt.toISOString().slice(0, 10)}`);
      const market = await loadMarket(ctx);
      const { status } = await computeRiskStatus(ctx, market);
      const acct = await ensureAccount(ctx);
      const closedCount = (await db.select({ id: schema.positions.id }).from(schema.positions).where(eq(schema.positions.status, "closed"))).length;
      const startedAt = new Date();
      const endsAt = new Date(startedAt.getTime() + args.weeks * 7 * 86_400_000);
      const label = args.label || `Proof run · ${args.weeks} weeks`;
      const frozen = args.protocol ? freezeTrialProtocol("forex", label, args.protocol) : null;
      // §15 T3 (R-1): gate before the insert — the trial_started
      // content is known before the insert (entityId is null in the
      // service row — L-S24-2). A failing audit store refuses the
      // trial start outright. The gate stays at this layer (L-S19-1);
      // the audit row is now the service row, written in-transaction
      // with the insert.
      await assertAuditWritable(db);
      let trialId = 0;
      const result = await executeMutation(rawMutationClient(db), {
        actor: auditActor(ctx).actor,
        caller: callerProof(ctx, { binding: { inventoryId: "trial_start", client: rawMutationClient(db) } }),
        action: "trial_started",
        entity: "paper_trials",
        entityId: null,
        beforeJson: JSON.stringify(null),
        afterJson: JSON.stringify({ label, weeks: args.weeks, protocolHash: frozen?.protocolHash ?? null }),
        mutationClass: "risk_increasing",
        freezeScope: "forex",
        inventoryId: "trial_start",
        // §24: the audit row's entityId is the new trial id (resolved
        // after mutate). (The old audit-first row had entityId null;
        // the service row is strictly more informative.)
        resolveEntityId: () => trialId,
        revalidate: async (tx) => {
          const rows = await tx.execute("SELECT id FROM paper_trials WHERE status = 'active' LIMIT 1");
          if (rows.rows.length > 0) throw new Error("MUTATION_REFUSED: a paper trial is already running — end it first");
        },
        mutate: async () => {
          const res = await db.insert(schema.paperTrials).values({
            label, status: "active", weeks: args.weeks, startedAt, endsAt,
            startBalance: acct.balance, startEquity: status.equity, startClosedTrades: closedCount, verdict: "",
            protocolHash: frozen?.protocolHash ?? null, protocolJson: frozen?.protocolJson ?? null,
            minTrades: frozen?.protocol.minUniqueTrades ?? null, minMonths: frozen?.protocol.minMonths ?? null,
            gateBStatus: "not_evaluated",
          }).returning({ id: schema.paperTrials.id });
          if (!res[0]) throw new Error("Could not start the trial");
          trialId = res[0].id;
        },
      });
      if (!result.ok) throw new Error(result.reason ?? "trial start refused by the MutationService");
      await addLog(ctx, "SYSTEM", "success", `PAPER PROOF TRIAL STARTED — "${label}": ${args.weeks} weeks locked from ${startedAt.toISOString().slice(0, 10)} to ${endsAt.toISOString().slice(0, 10)}. Starting equity $${status.equity.toFixed(2)}. Config, risk settings and resets are now locked — no tweaks until the verdict. Pass = PF ≥ 1.20, Sharpe > 0.5, drawdown within cap, 30+ trades.${frozen ? ` Protocol FROZEN · hash ${frozen.protocolHash.slice(0, 16)}… · min ${frozen.protocol.minUniqueTrades} unique trades / ${frozen.protocol.minMonths} months · Gate B parameters PROPOSED, pending owner approval.` : " SCREENING-ONLY (no pre-registered protocol) — result can never be presented as Gate B proof."}`);
      ctx.invalidateQueries();
      return { id: trialId, endsAt: endsAt.toISOString(), protocolHash: frozen?.protocolHash ?? null };
    },
  }),

  endPaperTrial: defineAction({
    description: "Ends the active paper proof trial early. Ending early marks the trial failed — the no-tweaks proof is broken by definition.",
    request: z.object({}),
    response: z.object({ ok: z.literal(true) }),
    async handler(ctx): Promise<{ ok: true }> {
      requireOwner(ctx); // §12 P2: caller authorisation — first statement, before any DB access.
      const db = ctx.db<typeof schema>();
      // §24: ending a trial is refused while frozen — ending unlocks
      // the trial-locked risk actions. The conditional update now lands
      // inside one MutationService transaction with the freeze decision
      // and the audit row (inventoryId "trial_end"), replacing the §23
      // handler gate.
      const trial = await activeTrial(ctx);
      if (!trial) throw new Error("No paper trial is running");
      const v = await trialVerdict(ctx, trial);
      const verdictText = `ENDED EARLY on day ${v.daysElapsed} of ${v.daysTotal} — marked FAILED. At the stop: PF ${v.metrics.profitFactor ?? "n/a"}, Sharpe ${v.metrics.sharpe ?? "n/a"}, max DD ${v.metrics.maxDrawdownPct}%, ${v.metrics.totalTrades} trades.`;
      // §12 P2: conditional update — two concurrent end calls race here;
      // exactly one wins the active→failed transition, the loser sees
      // zero rows and is refused instead of writing a second audit row.
      // The loser's refusal is recorded durably as a rejected intent —
      // that replaces the old compensating trial_end_aborted audit
      // event. §15 T3 (R-1): the audit gate stays at this layer.
      await assertAuditWritable(db);
      const result = await executeMutation(rawMutationClient(db), {
        actor: auditActor(ctx).actor,
        caller: callerProof(ctx, { binding: { inventoryId: "trial_end", client: rawMutationClient(db) } }),
        action: "trial_ended_early",
        entity: "paper_trials",
        entityId: trial.id,
        beforeJson: JSON.stringify({ status: "active", label: trial.label }),
        afterJson: JSON.stringify({ status: "failed", verdict: verdictText }),
        mutationClass: "risk_increasing",
        freezeScope: "forex",
        inventoryId: "trial_end",
        mutate: async () => {
          const updated = await db.update(schema.paperTrials).set({ status: "failed", verdict: verdictText, endedAt: new Date() }).where(and(eq(schema.paperTrials.id, trial.id), eq(schema.paperTrials.status, "active"))).returning({ id: schema.paperTrials.id });
          if (updated.length === 0) throw new Error("MUTATION_REFUSED: no active paper trial to end — the trial was already ended by a concurrent call");
        },
        effectCheck: async (tx) => {
          const rows = await tx.execute({ sql: "SELECT status FROM paper_trials WHERE id = ?", args: [trial.id] });
          return (rows.rows[0] as { status: string } | undefined)?.status === "failed";
        },
      });
      if (!result.ok) throw new Error("No paper trial is running");
      await addLog(ctx, "SYSTEM", "error", `Paper proof trial "${trial.label}" ended early — ${verdictText} Configuration is unlocked again.`);
      ctx.invalidateQueries();
      return { ok: true };
    },
  }),

  /* ---------------- §12 P2 (B-11): explicit trial finalisation ----------------
     The ONLY action that finalises a trial on demand. Owner only. A
     completed active trial is finalised (pass/fail + lock lift, audited
     with the true actor); an active-but-incomplete trial is reported,
     not finalised; with no active trial the call is refused. The tick
     path calls the same shared helper (finalizeExpiredTrials) so the
     lock still lifts honestly when a trial expires between polls. */
  finalizeTrial: defineAction({
    description: "Finalises a completed active proof trial on demand (Forex or Meme): computes the verdict from trades closed after the trial start, records pass/fail with the verdict text, ends the trial and lifts the lock, audited with the true actor. Refuses when no trial is active; reports without finalising when the trial has not completed yet. Owner only — dashboard and performance reads never finalise.",
    request: z.object({ server: z.enum(["forex", "meme"]) }),
    response: z.object({ ok: z.literal(true), finalized: z.boolean(), status: z.string(), label: z.string() }),
    async handler(ctx, args): Promise<{ ok: true; finalized: boolean; status: string; label: string }> {
      requireOwner(ctx); // §12 P2: caller authorisation — first statement, before any DB access.
      // §24: finalising a trial is refused while frozen — it lifts the
      // trial lock. The conditional update now lands inside one
      // MutationService transaction inside finalizeExpiredTrials
      // (inventoryId "trial_finalize"), replacing the §23 handler
      // gate. This also closes the tick-path bypass: the tick used to
      // call the helper with NO freeze gate at all, so a frozen tick
      // could lift the lock; now the tick finalises only while
      // unfrozen, exactly like the handler.
      const result = await finalizeExpiredTrials(ctx, args.server);
      if (result.status === "none") throw new Error(`No ${args.server === "forex" ? "paper" : "meme"} proof trial is running.`);
      ctx.invalidateQueries();
      return { ok: true, finalized: result.finalized, status: result.status, label: result.label };
    },
  }),

  /* ---------------- T-12 Gate A / Gate B reporting ----------------
     gateReport is a REPORT, not a pass. It assembles the Gate A
     checklist from the remediation register's own statuses (local
     libsql evidence only — D1 remains UNVERIFIED) and evaluates Gate B
     for the latest protocol-locked trial on each server from its UNIQUE
     closed trades. No criterion is ever marked passed on evidence that
     does not exist: without a frozen protocol the trial is screening-
     only; without owner-approved Gate B parameters the result carries
     parametersApproved:false and can never count as an approved Gate B
     pass; regimes are UNCLASSIFIED unless regime labels were recorded
     for the trades (none are stored yet, so B5 fails honestly). */
  gateReport: defineAction({
    description: "Reports Gate A implementation status and Gate B evaluation for the latest paper trials (Forex + Meme). Honest by construction: D1 is unverified, AT-14 is not executed, Gate B parameters are proposed/pending owner approval, and a trial without a frozen protocol is screening-only.",
    request: z.object({}),
    response: z.object({
      gateA: z.object({
        passed: z.boolean(),
        note: z.string(),
        items: z.array(z.object({ id: z.string(), label: z.string(), status: z.string(), detail: z.string() })),
      }),
      gateB: z.object({
        forex: z.object({ trialId: z.number().nullable(), label: z.string(), protocolHash: z.string().nullable(), passed: z.boolean(), criteria: z.array(z.object({ id: z.string(), label: z.string(), ok: z.boolean(), detail: z.string() })) }),
        meme: z.object({ trialId: z.number().nullable(), label: z.string(), protocolHash: z.string().nullable(), passed: z.boolean(), criteria: z.array(z.object({ id: z.string(), label: z.string(), ok: z.boolean(), detail: z.string() })) }),
        bootstrapSeed: z.number(),
        parametersApproved: z.boolean(),
      }),
    }),
    async handler(ctx) {
      requireOwner(ctx); // §12 P2: caller authorisation — first statement, before any DB access.
      const db = ctx.db<typeof schema>();
      const gateAItems: { id: string; label: string; status: string; detail: string }[] = [
        { id: "T-01", label: "Forensic preservation", status: "implemented_local", detail: "Original production DB + forensic copy preserved; balances reconciled" },
        { id: "F-01", label: "Exposure accounting (A2 ledger permit)", status: "implemented_local", detail: "ledger_permit + guard triggers + CHECK; direct ledger writes rejected" },
        { id: "T-02", label: "Append-only audit hash chain", status: "implemented_local", detail: "audit_events with hash chain + tamper detection" },
        { id: "T-03", label: "Shared executeEntry, all insertion paths", status: "implemented_local", detail: "5 paths wired; decision idempotency; E1 partial unique index" },
        { id: "T-04", label: "Conditional settlement, exactly-once", status: "implemented_local", detail: "settlePosition with unique settlement_id + outbox" },
        { id: "T-05", label: "Market-data freshness / provenance", status: "implemented_local", detail: "assertFreshQuote fail-closed gate; 120s forex/meme, 300s launch" },
        { id: "T-06", label: "Single sizing function", status: "implemented_local", detail: "sizeForRisk/sizeMemeForRisk; requested vs effective risk recorded" },
        { id: "T-07", label: "Fill modelling + circuit breakers", status: "implemented_local", detail: "Thresholds PROPOSED (0.25/5%/1.00/24h), pending owner approval" },
        { id: "T-08", label: "Provenance + rules-only permission", status: "implemented_local", detail: "rules_only seeded DISABLED; direction from non-guard votes" },
        { id: "T-09", label: "Validation rebuild (AT-15, manifests, walk-forward, holdout seal)", status: "implemented_local", detail: "AT-14 NOT EXECUTED — no dataset frozen" },
        { id: "T-10", label: "Decision-keyed learning via outbox consumer", status: "implemented_local", detail: "UNIQUE(decision_id, agent_id); learning influence frozen at weight 1" },
        { id: "T-11", label: "Credential vault references", status: "mechanism_only", detail: "Vault refs + fail-closed resolution built; no vault registered and the chat-pasted NVIDIA key is NOT rotated — legacy plaintext still in use" },
        { id: "T-12", label: "Supervised trial protocol + broker fail-closed gate", status: "implemented_local", detail: "Protocol freeze + Gate B evaluator + broker preconditions at queue and pickup" },
        { id: "D1", label: "D1 isolated test deployment + D1 matrix", status: "not_started", detail: "All test results are local libsql; never presented as D1 proof" },
        { id: "AT-14", label: "Dataset freeze + reproducibility (M1–M4)", status: "not_started", detail: "No dataset frozen; boundaries/hashes/universes UNKNOWN until pre-registration" },
      ];
      const gateAPassed = false; // D1 unverified + owner decisions pending: Gate A cannot pass yet.
      const bootstrapSeed = 20261209; // fixed, recorded seed for Gate B block bootstrap
      const parametersApproved = false; // Gate B numeric parameters are PROPOSED, pending owner approval.
      const holdoutRows = await db.select().from(schema.datasetManifests).where(eq(schema.datasetManifests.status, "evaluated"));
      const holdout = { evaluated: holdoutRows.length > 0, passed: false };
      async function gateBFor(server: "forex" | "meme") {
        const trial = server === "forex"
          ? (await db.select().from(schema.paperTrials).orderBy(desc(schema.paperTrials.id)).limit(1))[0] ?? null
          : (await db.select().from(schema.memeTrials).orderBy(desc(schema.memeTrials.id)).limit(1))[0] ?? null;
        if (!trial) return { trialId: null, label: "", protocolHash: null, passed: false, criteria: [{ id: "B0", label: "Trial exists", ok: false, detail: `No ${server} trial recorded` }] };
        if (!trial.protocolHash || !trial.protocolJson) {
          return { trialId: trial.id, label: trial.label, protocolHash: null, passed: false, criteria: [{ id: "B0", label: "Pre-registered protocol frozen", ok: false, detail: "Screening-only trial — no protocol was frozen at start, so Gate B cannot be evaluated" }] };
        }
        const protocol = JSON.parse(trial.protocolJson) as Parameters<typeof evaluateGateB>[0]["protocol"];
        const startEquity = trial.startEquity > 0 ? trial.startEquity : trial.startBalance;
        const monthsElapsed = Math.max(0, (Date.now() - trial.startedAt.getTime()) / (30.44 * 86_400_000));
        const trades = server === "forex"
          ? (await db.select().from(schema.positions).where(eq(schema.positions.status, "closed")))
              .filter((pos) => pos.closedAt && pos.closedAt.getTime() >= trial.startedAt.getTime())
              .map((pos) => ({ pnl: pos.pnl, closeDate: (pos.closedAt as Date).toISOString().slice(0, 10), regime: "UNCLASSIFIED" }))
          : (await db.select().from(schema.memePositions).where(eq(schema.memePositions.status, "closed")))
              .filter((pos) => pos.closedAt && pos.closedAt.getTime() >= trial.startedAt.getTime())
              .map((pos) => ({ pnl: pos.pnl, closeDate: (pos.closedAt as Date).toISOString().slice(0, 10), regime: "UNCLASSIFIED" }));
        const result = evaluateGateB({ protocol, trades, startingBalance: startEquity, monthsElapsed, bootstrapSeed, holdout, parametersApproved });
        return { trialId: trial.id, label: trial.label, protocolHash: trial.protocolHash, passed: result.passed, criteria: result.criteria };
      }
      return {
        gateA: { passed: gateAPassed, note: "Gate A requires every Critical and High acceptance test to pass with retained hashed evidence, including D1 verification. D1 is unverified and owner decisions are pending, so Gate A is NOT passed.", items: gateAItems },
        gateB: { forex: await gateBFor("forex"), meme: await gateBFor("meme"), bootstrapSeed, parametersApproved },
      };
    },
  }),

  /* The owner-ordered risk raise, applied in ONE step to BOTH servers
     (explicit instruction, 2026-12-08): the moderate Forex profile from
     Settings plus the equivalent Meme notch-up. A proof trial locks
     every risk change by design, so applying the raise ends any active
     trial early and marks it FAILED — the owner instructed exactly
     that consequence. Positions are never closed here, neither account
     is reset, the FundedNext broker mode is never touched, and live /
     real-money trading is never enabled. Idempotent: once the targets
     are in place and no trial is active, re-applying changes nothing
     and reports alreadyApplied. */
  applyRiskRaise: defineAction({
    description: "Applies the owner's instructed moderate risk raise to BOTH servers at once: ends any active proof trial early (marked FAILED, as instructed, because trials lock risk changes), sets the Forex risk controls to the moderate profile (risk 10% → 12.5% per trade, daily cap 20% / $100 → 25% / $125, max drawdown 50% / $250 → 55% / $275, max lot 0.2 → 0.3, total lots 0.6 → 0.9) and every Forex agent's own risk to 12.5%, and applies the equivalent notch-up to Meme risk (0.5% → 0.625% per trade, daily cap 3% → 3.75%, max drawdown 8% → 8.8%, max position $100 → $150). Never closes positions, never resets an account, never enables live trading.",
    request: z.object({}),
    response: applyRiskRaiseResponse,
    async handler(ctx): Promise<z.infer<typeof applyRiskRaiseResponse>> {
      requireOwner(ctx); // §12 P2: caller authorisation — first statement, before any DB access.
      const db = ctx.db<typeof schema>();
      // §24: the risk raise touches BOTH servers and ends trials — it
      // is refused while either server (or global) is frozen. The whole
      // raise (both trial ends, both risk tables, every agent's risk)
      // now lands inside ONE MutationService transaction with the
      // freeze decision and the audit row (inventoryId
      // "risk_settings_update", freezeScope "global"), replacing the
      // §23 handler gate. This is the path the §23 red team slipped
      // 10/10 rounds on — the gate and the raise were separate
      // statements. The no-op re-apply still writes no audit row.
      const FX = { sizingRiskPct: 12.5, dailyLossCapPct: 25, dailyLossCapUsd: 125, maxDrawdownPct: 55, maxDrawdownUsd: 275, maxLotPerTrade: 0.3, maxTotalLots: 0.9 };
      const AGENT_RISK = 12.5;
      const MEME = { riskPctPerTrade: 0.625, dailyLossCapPct: 3.75, maxDrawdownPct: 8.8, maxPositionUsd: 150 };

      const riskBefore = await ensureRisk(ctx);
      const memeBefore = await ensureMemeRisk(ctx);
      const agentsBefore = await db.select({ id: schema.agents.id, riskPercent: schema.agents.riskPercent }).from(schema.agents);
      const fxTrial = await activeTrial(ctx);
      const memeTrialRow = await activeMemeTrial(ctx);
      const alreadyApplied = !fxTrial && !memeTrialRow
        && riskBefore.sizingRiskPct === FX.sizingRiskPct && riskBefore.dailyLossCapPct === FX.dailyLossCapPct
        && riskBefore.dailyLossCapUsd === FX.dailyLossCapUsd && riskBefore.maxDrawdownPct === FX.maxDrawdownPct
        && riskBefore.maxDrawdownUsd === FX.maxDrawdownUsd && riskBefore.maxLotPerTrade === FX.maxLotPerTrade
        && riskBefore.maxTotalLots === FX.maxTotalLots
        && agentsBefore.every((a) => a.riskPercent === AGENT_RISK)
        && memeBefore.riskPctPerTrade === MEME.riskPctPerTrade && memeBefore.dailyLossCapPct === MEME.dailyLossCapPct
        && memeBefore.maxDrawdownPct === MEME.maxDrawdownPct && memeBefore.maxPositionUsd === MEME.maxPositionUsd;

      // §15 T3 (R-1): gate before the raise. The gate stays at this
      // layer (L-S19-1); the audit row is now the service row, written
      // in-transaction with the raise — the old audit-first +
      // compensating risk_raise_failed pair is gone: a raise that fails
      // part-way rolls back in full and is recorded as a durable
      // rejection, never as an applied raise with a compensating note.
      // A no-op re-apply writes no audit row (existing behaviour).
      await assertAuditWritable(db);
      let forexTrialEnded = false;
      let forexTrialLabel = "";
      let forexTrialVerdict = "";
      let memeTrialEnded = false;
      let agentsRaised = 0;
      if (!alreadyApplied) {
        const result = await executeMutation(rawMutationClient(db), {
          actor: auditActor(ctx).actor,
          caller: callerProof(ctx, { binding: { inventoryId: "risk_settings_update", client: rawMutationClient(db) } }),
          action: "risk_raise_applied",
          entity: "risk_settings",
          entityId: 1,
          beforeJson: JSON.stringify({ forex: { sizingRiskPct: riskBefore.sizingRiskPct, dailyLossCapPct: riskBefore.dailyLossCapPct, dailyLossCapUsd: riskBefore.dailyLossCapUsd, maxDrawdownPct: riskBefore.maxDrawdownPct, maxDrawdownUsd: riskBefore.maxDrawdownUsd, maxLotPerTrade: riskBefore.maxLotPerTrade, maxTotalLots: riskBefore.maxTotalLots, agentRiskPct: agentsBefore.map((a) => a.riskPercent) }, meme: { riskPctPerTrade: memeBefore.riskPctPerTrade, dailyLossCapPct: memeBefore.dailyLossCapPct, maxDrawdownPct: memeBefore.maxDrawdownPct, maxPositionUsd: memeBefore.maxPositionUsd }, forexTrialEnded: !!fxTrial, memeTrialEnded: !!memeTrialRow }),
          afterJson: JSON.stringify({ forex: FX, agentRiskPct: AGENT_RISK, meme: MEME, forexTrialEnded: !!fxTrial, memeTrialEnded: !!memeTrialRow }),
          mutationClass: "risk_increasing",
          freezeScope: "global",
          inventoryId: "risk_settings_update",
          revalidate: async (tx) => {
            // A concurrent raise that already applied makes this call
            // a no-op re-apply (no second audit row): refuse with a
            // recognisable reason the handler maps to alreadyApplied.
            const fxTrials = await tx.execute("SELECT id FROM paper_trials WHERE status = 'active' LIMIT 1");
            const memeTrials = await tx.execute("SELECT id FROM meme_trials WHERE status = 'active' LIMIT 1");
            if (fxTrials.rows.length > 0 || memeTrials.rows.length > 0) return;
            const fx = (await tx.execute("SELECT sizing_risk_pct, daily_loss_cap_pct, daily_loss_cap_usd, max_drawdown_pct, max_drawdown_usd, max_lot_per_trade, max_total_lots FROM risk_settings WHERE id = 1")).rows[0] as { sizing_risk_pct: number; daily_loss_cap_pct: number; daily_loss_cap_usd: number; max_drawdown_pct: number; max_drawdown_usd: number; max_lot_per_trade: number; max_total_lots: number } | undefined;
            const meme = (await tx.execute("SELECT risk_pct_per_trade, daily_loss_cap_pct, max_drawdown_pct, max_position_usd FROM meme_risk_settings WHERE id = 1")).rows[0] as { risk_pct_per_trade: number; daily_loss_cap_pct: number; max_drawdown_pct: number; max_position_usd: number } | undefined;
            const agents = await tx.execute("SELECT COUNT(*) AS n FROM agents WHERE risk_percent != 12.5");
            const agentsPending = (agents.rows[0] as { n: number } | undefined)?.n ?? 0;
            if (fx && meme && agentsPending === 0
              && fx.sizing_risk_pct === 12.5 && fx.daily_loss_cap_pct === 25 && fx.daily_loss_cap_usd === 125
              && fx.max_drawdown_pct === 55 && fx.max_drawdown_usd === 275 && fx.max_lot_per_trade === 0.3 && fx.max_total_lots === 0.9
              && meme.risk_pct_per_trade === 0.625 && meme.daily_loss_cap_pct === 3.75 && meme.max_drawdown_pct === 8.8 && meme.max_position_usd === 150) {
              throw new Error("MUTATION_REFUSED: risk raise already applied — no-op re-apply");
            }
          },
          mutate: async () => {
          // 1) End the active Forex proof trial early — marked FAILED. The
          //    verdict is computed BEFORE the risk settings change, so its
          //    drawdown criterion still uses the trial-era cap.
          if (fxTrial) {
            const v = await trialVerdict(ctx, fxTrial);
            const verdictText = `ENDED EARLY on day ${v.daysElapsed} of ${v.daysTotal} — marked FAILED. The owner explicitly instructed applying the moderate risk raise now, and a proof trial locks all risk changes, so the trial ends here by instruction, not by performance. At the stop: PF ${v.metrics.profitFactor ?? "n/a"}, Sharpe ${v.metrics.sharpe ?? "n/a"}, max DD ${v.metrics.maxDrawdownPct}%, ${v.metrics.totalTrades} trades.`;
            await db.update(schema.paperTrials).set({ status: "failed", verdict: verdictText, endedAt: new Date() }).where(eq(schema.paperTrials.id, fxTrial.id));
            forexTrialEnded = true;
            forexTrialLabel = fxTrial.label;
            forexTrialVerdict = verdictText;
          }

          // 2) End an active meme proof trial the same way — the meme lock
          //    is the same rule (no meme trial is currently running).
          if (memeTrialRow) {
            await db.update(schema.memeTrials).set({ status: "failed", verdict: "FAILED — ended early at the owner's instruction so the Meme Server risk raise could be applied (risk changes are locked during a proof trial).", endedAt: new Date() }).where(eq(schema.memeTrials.id, memeTrialRow.id));
            memeTrialEnded = true;
          }

          // 3) Forex risk controls → the moderate profile. Everything the
          //    profile does not name (sizing mode, volatility sizing,
          //    Guardian veto %, max open positions, trades/day, auto-kill)
          //    is left exactly as it is.
          await db.update(schema.riskSettings).set({ ...FX, updatedAt: new Date() }).where(eq(schema.riskSettings.id, 1));

          // 4) Every Forex agent's own risk % → 12.5.
          for (const a of agentsBefore) {
            if (a.riskPercent !== AGENT_RISK) {
              await db.update(schema.agents).set({ riskPercent: AGENT_RISK }).where(eq(schema.agents.id, a.id));
              agentsRaised++;
            }
          }

          // 5) Meme risk → the equivalent moderate notch-up (same relative
          //    steps as Forex: risk +25%, daily cap +25%, drawdown +10%,
          //    position size +50%). Max open positions, stop / target %
          //    and auto-kill are left exactly as they are.
          await db.update(schema.memeRiskSettings).set({ ...MEME, updatedAt: new Date() }).where(eq(schema.memeRiskSettings.id, 1));
          },
        });
        if (!result.ok) {
          // A concurrent raise already applied: this call is a no-op
          // re-apply (no second audit row), exactly as if the
          // advisory alreadyApplied check above had caught it.
          if (result.reason?.includes("already applied")) {
            return { ok: true, forexTrialEnded: false, forexTrialLabel: "", agentsRaised: 0, memeTrialEnded: false, alreadyApplied: true };
          }
          throw new Error(result.reason ?? "risk raise refused by the MutationService");
        }
      }

      if (!alreadyApplied) {
        // §12 P2 (B-09/REM-14): the idempotence guard cannot re-apply
        // after a denial: a denied (non-owner) call throws before any
        // write, so it changes neither the settings nor the
        // alreadyApplied state; an owner re-apply after a completed
        // raise is a no-op that writes no second audit row and ends no
        // trial (none is active).
        if (forexTrialEnded) {
          await addLog(ctx, "SYSTEM", "error", `Paper proof trial "${forexTrialLabel}" ended early at the owner's instruction — ${forexTrialVerdict} Configuration is unlocked again.`);
        }
        await addLog(ctx, "SYSTEM", "warn", `RISK RAISE APPLIED at the owner's instruction — Forex: risk per trade ${riskBefore.sizingRiskPct}% → 12.5% (global sizing and every agent), daily loss cap ${riskBefore.dailyLossCapPct}% / $${riskBefore.dailyLossCapUsd} → 25% / $125, max drawdown ${riskBefore.maxDrawdownPct}% / $${riskBefore.maxDrawdownUsd} → 55% / $275, max lot ${riskBefore.maxLotPerTrade} → 0.3, total lots ${riskBefore.maxTotalLots} → 0.9. Meme Server: risk per trade ${memeBefore.riskPctPerTrade}% → 0.625%, daily loss cap ${memeBefore.dailyLossCapPct}% → 3.75%, max drawdown ${memeBefore.maxDrawdownPct}% → 8.8%, max position $${memeBefore.maxPositionUsd} → $150. No positions closed, neither account reset, live trading untouched.`);
      }
      ctx.invalidateQueries();
      return { ok: true, forexTrialEnded, forexTrialLabel, agentsRaised, memeTrialEnded, alreadyApplied };
    },
  }),

  getHealth: defineAction({
    description: "Read-only system health for observability: app version, live-feed freshness, AI brain status from recent recorded votes, fleet and kill-switch state, the active paper trial, and database row counts. Never fetches the feed or trades.",
    request: z.object({}),
    response: z.object({
      version: z.string(),
      serverTime: z.string(),
      feed: z.object({ live: z.boolean(), source: z.string(), asOf: z.string().nullable(), ageSeconds: z.number().nullable(), pairsLoaded: z.number() }),
      fleet: z.object({ agents: z.number(), running: z.number(), paused: z.number(), stopped: z.number(), killSwitch: z.boolean() }),
      brain: z.object({ status: z.enum(["live", "mixed", "offline", "idle"]), model: z.string(), configuredAgents: z.number(), recentLive: z.number(), recentTotal: z.number(), lastVoteAt: z.string().nullable(), lastLiveAt: z.string().nullable(), lastFallbackAt: z.string().nullable(), stale: z.boolean() }),
      trial: z.object({ active: z.boolean(), label: z.string(), endsAt: z.string().nullable() }),
      data: z.object({ openPositions: z.number(), closedTrades: z.number(), logs: z.number(), aiDecisions: z.number(), teamDecisions: z.number(), backtestRuns: z.number(), snapshots: z.number() }),
      // §12 P4 / Task 2: runtime integrity self-check (additive — readers
      // ignore it if absent). Ledgers are recomputed independently of the
      // triggers, the trigger inventory is checked, the full audit hash
      // chain is verified, and the audit head is verified against the
      // anchor taken on the first health read (see the security config
      // pinned at module load for its limits; in production security
      // mode health never auto-anchors — see the no-anchor branch
      // below). `unanchoredEvents` is the number of audit rows
      // written since the anchor at verification time; `anchorStore` is
      // which store answered ("file" = persistent, "memory" = in-memory
      // reference only). §12 0024 (12A-35): the permission state is
      // replayed from the audit trail (verifyPermissionState) so a direct
      // flip of execution_permissions that evaded the triggers is flagged
      // here.
      integrity: z.object({
        ledgersOk: z.boolean(), triggersOk: z.boolean(), missingTriggers: z.array(z.string()), tamperedTriggers: z.array(z.string()),
        ledgerMismatches: z.number(),
        auditAnchor: z.enum(["ok", "anchored", "failed", "error", "empty"]),
        auditDetail: z.string().nullable(),
        permissionsOk: z.boolean(), permissionMismatches: z.number(), permissionDetail: z.string().nullable(),
        unanchoredEvents: z.number(),
        anchorStore: z.enum(["file", "memory"]),
        // Section 17 Task B: emergency-outbox visibility. Pending
        // protective events must never be invisible: a pending count
        // > 0 means protective shutdowns happened while the audit
        // authority was down and their events are still waiting to be
        // reconciled into the audit log. -1 means the count itself
        // could not be read (the outbox table is unreadable — itself
        // a Critical problem, reported by the integrity check).
        emergencyOutboxPending: z.number(),
        emergencyOutboxReconciled: z.number(),
        // Section 23: authoritative freeze state. `status` is "unknown"
        // when the state cannot be read — never rendered as "inactive".
        // `freezeOk` is false on any freeze (FZ-1–FZ-3) discrepancy.
        freeze: z.object({
          status: z.enum(["active", "inactive", "unknown"]),
          effective: z.object({ forex: z.boolean(), meme: z.boolean() }),
          freezeOk: z.boolean(),
          freezeDetail: z.string().nullable(),
        }),
        // Section 14 Task 2: effective production-security configuration.
        // `productionReady` means protected operations are currently
        // allowed to proceed under the effective configuration: in off
        // mode that is true (no anchor required — the unsafe default,
        // reported honestly, not hidden); in production mode it requires
        // a persistent store, an established verifying anchor, an
        // appendable store and an intact chain.
        security: z.object({
          mode: z.enum(["production", "off", "invalid"]),
          anchorStore: z.enum(["file", "memory"]),
          anchorPathConfigured: z.boolean(),
          productionReady: z.boolean(),
          productionBlockReason: z.string().nullable(),
          startupVerified: z.boolean(),
        }),
        // §13C Task 3: full independent reconciliation (positions vs
        // their audit/execution-request source records, currency +
        // aggregate ledgers, balances vs settlement history, audit
        // chain + anchor). `entriesBlocked` is the executeEntry gate
        // decision: true while any Critical discrepancy stands.
        reconciliation: z.object({
          ok: z.boolean(), entriesBlocked: z.boolean(),
          criticalCount: z.number(), warningCount: z.number(),
          ledgerMismatches: z.number(), currencyMismatches: z.number(), aggregateMismatches: z.number(),
          positionDiscrepancies: z.number(), settlementDiscrepancies: z.number(), balanceDiscrepancies: z.number(),
          resetDiscrepancies: z.number(),
          auditChainOk: z.boolean(), brokenAtSeq: z.number().nullable(),
          balances: z.object({
            forex: z.object({ checked: z.boolean(), stored: z.number().nullable(), expected: z.number().nullable() }),
            meme: z.object({ checked: z.boolean(), stored: z.number().nullable(), expected: z.number().nullable() }),
          }),
          discrepancies: z.array(z.object({
            severity: z.enum(["critical", "warning"]), code: z.string(), server: z.string(),
            entity: z.string(), entityId: z.union([z.number(), z.string()]).nullable(), detail: z.string(),
          })),
        }),
      }),
    }),
    async handler(ctx) {
      requireAuthenticated(ctx); // §12 P2: caller authorisation — first statement, before any DB access.
      const db = ctx.db<typeof schema>();
      // Section 14 Task 2: live security config (pinned at module load
      // from the environment; tests re-pin per scenario). The store
      // below is the ONE instance shared with the execution gate.
      const secCfg = getSecurityConfig();
      const healthAnchorStore = secCfg.anchor.store;
      const securityOf = (productionReady: boolean, productionBlockReason: string | null) => ({
        mode: secCfg.mode,
        anchorStore: secCfg.anchor.kind,
        anchorPathConfigured: secCfg.anchor.path !== null,
        productionReady,
        productionBlockReason,
        startupVerified: isStartupAnchorVerified(),
      });
      const acct = await ensureAccount(ctx);
      // Feed freshness from the cached market_state row — deliberately no
      // refetch here: health must stay cheap and side-effect free.
      let fetchedAt = 0;
      let pairsLoaded = 0;
      const msRows = await db.select().from(schema.marketState).limit(1);
      if (msRows[0]) {
        try {
          const parsed = JSON.parse(msRows[0].data) as Partial<MarketData>;
          fetchedAt = parsed.fetchedAt ?? 0;
          pairsLoaded = parsed.pairs ? Object.keys(parsed.pairs).length : 0;
        } catch { /* unreadable cache — reported as no pairs loaded */ }
      }
      const agentRows = await db.select({ status: schema.agents.status, endpointUrl: schema.agents.endpointUrl, apiKey: schema.agents.apiKey }).from(schema.agents);
      const aiRows = await db.select({ source: schema.aiDecisions.source, createdAt: schema.aiDecisions.createdAt }).from(schema.aiDecisions).orderBy(desc(schema.aiDecisions.id)).limit(40);
      const aiRecent = aiRows.slice(0, 10);
      const recentLive = aiRecent.filter((r) => r.source === "nvidia").length;
      const brainStatus: "live" | "mixed" | "offline" | "idle" =
        aiRecent.length === 0 ? "idle" : recentLive === 0 ? "offline" : recentLive === aiRecent.length ? "live" : "mixed";
      const lastVoteAt = aiRows[0]?.createdAt ?? null;
      const lastLiveAt = aiRows.find((r) => r.source === "nvidia")?.createdAt ?? null;
      const lastFallbackAt = aiRows.find((r) => r.source === "fallback")?.createdAt ?? null;
      const configuredAgents = agentRows.filter((a) => a.endpointUrl && a.apiKey).length;
      const trial = await activeTrial(ctx);
      const countIds = async (q: Promise<{ id: number }[]>) => (await q).length;
      const posCounts = await db.select({ status: schema.positions.status }).from(schema.positions);
      // §12 P4 / Task 2 + §13C Task 3: integrity self-check. Never
      // fails the health call: any error inside verification is reported
      // as failed integrity, not as a failed health read — a broken
      // self-check must be visible, and a throwing self-check must not
      // take down observability.
      // The legacy fields keep Task 2 semantics (verify-then-advance:
      // (1) the full hash chain, (2) the anchor, (3) advance the anchor
      // to the current head ONLY when both pass; a persistent store is
      // NEVER silently re-anchored). The `reconciliation` object is
      // Task 3's verifyFullIntegrity report, computed once from the
      // same DB state; its audit-anchor verdict is the warning-level
      // "unestablished" for a missing anchor, while the legacy
      // `auditAnchor` field keeps Task 2's stricter "failed" for a
      // persistent store with no anchor on a populated log.
      type IntegrityOut = {
        ledgersOk: boolean; triggersOk: boolean; missingTriggers: string[]; tamperedTriggers: string[];
        ledgerMismatches: number; auditAnchor: "ok" | "anchored" | "failed" | "error" | "empty"; auditDetail: string | null;
        permissionsOk: boolean; permissionMismatches: number; permissionDetail: string | null;
        unanchoredEvents: number; anchorStore: "file" | "memory";
        // §17 Task B: emergency-outbox counts (pending = protective
        // events still waiting to be reconciled; -1 = unreadable).
        emergencyOutboxPending: number; emergencyOutboxReconciled: number;
        // §23: authoritative freeze state (unknown, never "inactive",
        // when the state cannot be read; freezeOk false on any FZ
        // discrepancy in the reconciliation below).
        freeze: {
          status: "active" | "inactive" | "unknown";
          effective: { forex: boolean; meme: boolean };
          freezeOk: boolean; freezeDetail: string | null;
        };
        security: {
          mode: "production" | "off" | "invalid"; anchorStore: "file" | "memory";
          anchorPathConfigured: boolean; productionReady: boolean;
          productionBlockReason: string | null; startupVerified: boolean;
        };
        reconciliation: {
          ok: boolean; entriesBlocked: boolean;
          criticalCount: number; warningCount: number;
          ledgerMismatches: number; currencyMismatches: number; aggregateMismatches: number;
          positionDiscrepancies: number; settlementDiscrepancies: number; balanceDiscrepancies: number;
          resetDiscrepancies: number;
          auditChainOk: boolean; brokenAtSeq: number | null;
          balances: { forex: { checked: boolean; stored: number | null; expected: number | null }; meme: { checked: boolean; stored: number | null; expected: number | null } };
          discrepancies: { severity: "critical" | "warning"; code: string; server: string; entity: string; entityId: number | string | null; detail: string }[];
        };
      };
      const toReconciliation = (r: IntegrityReport): IntegrityOut["reconciliation"] => ({
        ok: r.ok, entriesBlocked: r.entriesBlocked,
        criticalCount: r.criticalCount, warningCount: r.warningCount,
        ledgerMismatches: r.ledgerMismatches, currencyMismatches: r.currencyMismatches, aggregateMismatches: r.aggregateMismatches,
        positionDiscrepancies: r.positionDiscrepancies, settlementDiscrepancies: r.settlementDiscrepancies, balanceDiscrepancies: r.balanceDiscrepancies,
        resetDiscrepancies: r.resetDiscrepancies,
        auditChainOk: r.auditChainOk, brokenAtSeq: r.brokenAtSeq,
        balances: r.balances,
        discrepancies: r.discrepancies,
      });
      let integrity: IntegrityOut;
      try {
        // verifyFullIntegrity verifies everything read-only (ledgers,
        // triggers, positions, balances, settlements, audit chain +
        // anchor); the anchor advance below happens only after the
        // Task 2 anchor-status verification passes, so advancing cannot
        // bless a truncation that happened since the last read. On
        // verification failure the anchor is NOT advanced (advancing
        // would destroy the evidence).
        const report = await verifyFullIntegrity(db as never, { anchorStore: healthAnchorStore });
        const recon = toReconciliation(report);
        const perms = await verifyPermissionState(db as never);
        const permDetail = perms.ok
          ? `permission state matches audit replay (rules_only=${perms.actual.rules_only}, apply_survivor=${perms.actual.apply_survivor}); permit at rest; audit chain intact`
          : perms.chainBrokenSeq !== null
            ? `audit hash chain broken at seq ${perms.chainBrokenSeq} — permission replay untrusted`
            : `permission mismatches: ${perms.mismatches.map((m) => `${m.key}.${m.field} stored=${m.stored} expected=${m.expected}`).join("; ")}`;
        const chainBrokenAt = await verifyAuditChain(db as never);
        const anchorStatus = await verifyAnchorStatus(db as never, healthAnchorStore);
        // §17 Task B: emergency-outbox counts. Best-effort and
        // read-only: -1 when the table cannot be read (a missing
        // table on a pre-0026 database reads as 0/0 only if the table
        // exists — a throw means something is wrong with the outbox
        // itself, and -1 says so instead of hiding it as 0).
        let outboxCounts = { pending: -1, reconciled: -1 };
        try {
          const outboxRows = await db.select({ status: schema.emergencyOutbox.status }).from(schema.emergencyOutbox);
          outboxCounts = {
            pending: outboxRows.filter((r) => r.status === "pending").length,
            reconciled: outboxRows.filter((r) => r.status === "reconciled").length,
          };
        } catch {
          outboxCounts = { pending: -1, reconciled: -1 };
        }
        // Section 14 Task 2: production readiness under the effective
        // configuration. Off mode is "ready" (nothing is required —
        // that is the unsafe default, reported honestly, not hidden).
        // Production mode requires a verifying anchor, an intact chain
        // and an appendable store.
        let securityOut = securityOf(
          true,
          secCfg.mode === "off"
            ? "production security mode is off — protected operations run without a persistent anchor (not production)"
            : null,
        );
        if (secCfg.mode === "invalid") {
          securityOut = securityOf(false, secCfg.invalidReason);
        } else if (secCfg.mode === "production") {
          if (anchorStatus.status !== "ok") {
            securityOut = securityOf(false, `audit anchor not verified (status ${anchorStatus.status}) — protected operations are blocked`);
          } else if (chainBrokenAt !== null) {
            securityOut = securityOf(false, `audit hash chain broken at seq ${chainBrokenAt} — protected operations are blocked`);
          } else {
            try {
              healthAnchorStore.probeWritable?.();
            } catch (e) {
              securityOut = securityOf(false, `audit anchor store is not writable: ${e instanceof Error ? e.message : String(e)} — protected operations are blocked`);
            }
          }
        }
        // §23: freeze state for health (never throws; unknown on
        // failure). freezeOk also folds in the FZ-1–FZ-3 discrepancies
        // from verifyFullIntegrity above, so a corrupt freeze table
        // reports freezeOk:false with the failing check named.
        let freezeOut: IntegrityOut["freeze"];
        try {
          const frz = await verifyFreezeAtStartup(rawMutationClient(db));
          const freezeDiscrepancies = report.discrepancies.filter((d) => d.code.startsWith("freeze-"));
          const freezeDetail = freezeDiscrepancies.length > 0
            ? freezeDiscrepancies.map((d) => `${d.code} — ${d.detail}`).join("; ")
            : frz.ok
              ? frz.status === "active"
                ? `freeze active — forex ${frz.effective.forex ? "frozen" : "live"}, meme ${frz.effective.meme ? "frozen" : "live"}`
                : null
              : frz.detail;
          freezeOut = {
            status: frz.status,
            effective: frz.effective,
            freezeOk: frz.ok && freezeDiscrepancies.length === 0,
            freezeDetail,
          };
        } catch (e) {
          freezeOut = { status: "unknown", effective: { forex: true, meme: true }, freezeOk: false, freezeDetail: `FREEZE STATE UNKNOWN — ${e instanceof Error ? e.message : String(e)}` };
        }
        const base = {
          ledgersOk: report.ledgersOk, triggersOk: report.triggersOk, missingTriggers: report.missingTriggers, tamperedTriggers: report.tamperedTriggers,
          ledgerMismatches: report.ledgerMismatches, anchorStore: secCfg.anchor.kind,
          permissionsOk: perms.ok, permissionMismatches: perms.mismatches.length, permissionDetail: permDetail,
          security: securityOut,
          // §17 Task B: emergency-outbox counts (best-effort; -1 when
          // unreadable). Computed here so every integrity branch below
          // inherits them via ...base.
          emergencyOutboxPending: outboxCounts.pending,
          emergencyOutboxReconciled: outboxCounts.reconciled,
          // §23: freeze state (computed above; inherited by every branch).
          freeze: freezeOut,
        };
        const unanchoredOf = (s: typeof anchorStatus): number =>
          s.status === "ok" ? s.unanchoredCount
          : s.status === "no-anchor" ? s.unanchoredCount
          : s.status === "failed" && s.anchoredSeq !== undefined && s.currentSeq !== undefined
            ? Math.max(0, s.currentSeq - s.anchoredSeq)
            : -1;
        if (anchorStatus.status === "store-unavailable") {
          // Anchor service outage: clearly reported, anchor not advanced.
          integrity = { ...base, auditAnchor: "error", unanchoredEvents: -1, auditDetail: `audit anchor store unavailable: ${anchorStatus.detail} — anchor not advanced`, reconciliation: recon };
        } else if (chainBrokenAt !== null) {
          integrity = { ...base, auditAnchor: "failed", unanchoredEvents: unanchoredOf(anchorStatus), auditDetail: `audit hash chain broken at seq ${chainBrokenAt} — anchor not advanced`, reconciliation: recon };
        } else if (anchorStatus.status === "failed") {
          integrity = { ...base, auditAnchor: "failed", unanchoredEvents: unanchoredOf(anchorStatus), auditDetail: anchorStatus.detail, reconciliation: recon };
        } else if (anchorStatus.status === "no-anchor") {
          if (secCfg.mode === "production") {
            // Section 14 Task 2: the bootstrap window is CLOSED in
            // production mode — a read action never establishes an
            // anchor, not even on a genesis-only log. The owner must
            // run reanchorAudit explicitly; until then protected
            // operations are blocked and health reports it.
            integrity = {
              ...base,
              auditAnchor: "failed",
              unanchoredEvents: anchorStatus.currentSeq,
              auditDetail: `no audit anchor established under production security mode — protected operations are blocked until the owner runs reanchorAudit; anchor not advanced`,
              reconciliation: recon,
            };
          } else if (secCfg.mode === "invalid") {
            // §15 T3 (R-9): an invalid TRADING_SECURITY_MODE must not
            // auto-anchor anything either — the configuration is
            // fail-closed until corrected, and a health read silently
            // establishing an anchor would hide that. Report failed
            // and advance nothing.
            integrity = {
              ...base,
              auditAnchor: "failed",
              unanchoredEvents: anchorStatus.currentSeq,
              auditDetail: `invalid TRADING_SECURITY_MODE (${secCfg.invalidReason ?? "unsupported value"}) — protected operations are blocked and no anchor is established until the mode is corrected; anchor not advanced`,
              reconciliation: recon,
            };
          } else if (anchorStatus.currentSeq === 0) {
            integrity = { ...base, auditAnchor: "empty", unanchoredEvents: 0, auditDetail: "audit log is empty — nothing to anchor yet", reconciliation: recon };
          } else if (anchorStatus.currentSeq <= 1 || !healthAnchorStore.persistent) {
            // Bootstrap: genesis-only log (or the in-memory reference
            // store) — establishing the first anchor is safe.
            const head = await anchorAuditHead(db as never, healthAnchorStore);
            integrity = {
              ...base,
              auditAnchor: head ? "anchored" : "empty",
              unanchoredEvents: 0,
              auditDetail: head ? `audit head anchored at seq ${head.seq}` : "audit log is empty — nothing to anchor yet",
              reconciliation: recon,
            };
          } else {
            // Persistent store, log already has entries, no anchor: the
            // anchor may have been deleted. Do NOT silently re-anchor.
            integrity = {
              ...base,
              auditAnchor: "failed",
              unanchoredEvents: anchorStatus.currentSeq,
              auditDetail: `no audit anchor recorded but the log already has ${anchorStatus.currentSeq} entries — the anchor may have been deleted; explicit owner re-anchor required, anchor not advanced`,
              reconciliation: recon,
            };
          }
        } else {
          // Anchor verifies: advance it to the current head — UNLESS
          // more than one event sits above the anchored head (§15 T4
          // audit-anchor-gap). Advancing over such a gap would bless
          // events that arrived outside the guarded write path
          // (direct-SQL writes or appended forgeries); the anchor is
          // NOT advanced and health reports the gap as failed, so the
          // evidence stays in place for the owner to investigate. A
          // gap of exactly 1 is the accepted O-1 crash window and is
          // still advanced over.
          const prevSeq = anchorStatus.anchoredSeq;
          const unanchored = anchorStatus.unanchoredCount;
          if (unanchored > 1) {
            integrity = {
              ...base,
              auditAnchor: "failed",
              unanchoredEvents: unanchored,
              auditDetail: `${unanchored} audit event(s) sit above the anchored head (anchor seq ${prevSeq}, log seq ${anchorStatus.currentSeq}) without an anchor advance — at most 1 is explicable by a crash in the commit→anchor window; refusing to advance the anchor over events that arrived outside the guarded write path — anchor not advanced`,
              reconciliation: recon,
            };
          } else {
            const head = await anchorAuditHead(db as never, healthAnchorStore);
            integrity = {
              ...base,
              auditAnchor: "ok",
              unanchoredEvents: unanchored,
              auditDetail: head
                ? `audit head seq ${head.seq} verifies against anchor seq ${prevSeq}; ${unanchored} unanchored event(s) at verification; anchor advanced to seq ${head.seq}`
                : `audit head verifies against anchor seq ${prevSeq} (log empty on re-anchor — unexpected)`,
              reconciliation: recon,
            };
          }
        }
      } catch (e) {
        const detail = `integrity self-check threw: ${e instanceof Error ? e.message : String(e)}`;
        integrity = {
          ledgersOk: false, triggersOk: false, missingTriggers: [], tamperedTriggers: [],
          ledgerMismatches: -1, auditAnchor: "error", unanchoredEvents: -1, anchorStore: secCfg.anchor.kind,
          auditDetail: detail,
          permissionsOk: false, permissionMismatches: -1, permissionDetail: `permission self-check threw: ${detail}`,
          emergencyOutboxPending: -1, emergencyOutboxReconciled: -1,
          // §23: the self-check itself failed, so the freeze state is
          // unknown — reported as unknown, never as inactive.
          freeze: { status: "unknown" as const, effective: { forex: true, meme: true }, freezeOk: false, freezeDetail: `FREEZE STATE UNKNOWN — ${detail}` },
          security: securityOf(false, detail),
          reconciliation: {
            ok: false, entriesBlocked: true, criticalCount: 1, warningCount: 0,
            ledgerMismatches: -1, currencyMismatches: -1, aggregateMismatches: -1,
            positionDiscrepancies: -1, settlementDiscrepancies: -1, balanceDiscrepancies: -1,
            resetDiscrepancies: -1,
            auditChainOk: false, brokenAtSeq: null,
            balances: {
              forex: { checked: false, stored: null, expected: null },
              meme: { checked: false, stored: null, expected: null },
            },
            discrepancies: [{ severity: "critical" as const, code: "integrity-check-error", server: "shared", entity: "integrity", entityId: null, detail }],
          },
        };
      }
      return {
        version: APP_VERSION,
        serverTime: new Date().toISOString(),
        feed: {
          live: isFeedLive(fetchedAt), // 11D: T-05 120s, was a looser 5 min
          source: FEED_SOURCE,
          asOf: fetchedAt > 0 ? new Date(fetchedAt).toISOString() : null,
          ageSeconds: fetchedAt > 0 ? Math.max(0, Math.round((Date.now() - fetchedAt) / 1000)) : null,
          pairsLoaded,
        },
        fleet: {
          agents: agentRows.length,
          running: agentRows.filter((a) => a.status === "running").length,
          paused: agentRows.filter((a) => a.status === "paused").length,
          stopped: agentRows.filter((a) => a.status === "stopped").length,
          killSwitch: acct.killSwitch === 1,
        },
        brain: {
          status: brainStatus,
          model: configuredAgents ? FLEET_MODEL : "",
          configuredAgents,
          recentLive,
          recentTotal: aiRecent.length,
          lastVoteAt: lastVoteAt ? lastVoteAt.toISOString() : null,
          lastLiveAt: lastLiveAt ? lastLiveAt.toISOString() : null,
          lastFallbackAt: lastFallbackAt ? lastFallbackAt.toISOString() : null,
          stale: lastVoteAt != null && Date.now() - lastVoteAt.getTime() > BRAIN_STALE_MS,
        },
        trial: { active: !!trial, label: trial?.label ?? "", endsAt: trial ? trial.endsAt.toISOString() : null },
        data: {
          openPositions: posCounts.filter((p) => p.status === "open").length,
          closedTrades: posCounts.filter((p) => p.status === "closed").length,
          logs: await countIds(db.select({ id: schema.logs.id }).from(schema.logs)),
          aiDecisions: await countIds(db.select({ id: schema.aiDecisions.id }).from(schema.aiDecisions)),
          teamDecisions: await countIds(db.select({ id: schema.teamDecisions.id }).from(schema.teamDecisions)),
          backtestRuns: await countIds(db.select({ id: schema.backtestRuns.id }).from(schema.backtestRuns)),
          snapshots: await countIds(db.select({ id: schema.equitySnapshots.id }).from(schema.equitySnapshots)),
        },
        integrity,
      };
    },
  }),

  // Task 2 (D-7): explicit owner-only re-anchor. This is the ONLY path
  // that may establish an anchor on a log that already has entries past
  // genesis — the recovery after the anchor file was lost/deleted, or
  // the first anchor on a deployment that traded before any health read.
  // It refuses when the hash chain is broken (a broken chain cannot be
  // blessed), when the anchor store is unavailable, and when an existing
  // anchor fails verification (re-anchoring over a failed anchor would
  // bless a tampered/truncated log — restore the log from backup
  // instead). A successful re-anchor on a log with entries and no prior
  // anchor carries a warning in `detail`: the anchor cannot prove no
  // truncation happened before it was taken, so the owner must confirm
  // the log is intact from another source (e.g. a backup) before
  // trusting it.
  reanchorAudit: defineAction({
    description: "Owner-only: (re-)establish the audit anchor at the current audit head. Refuses when the audit hash chain is broken, the anchor store is unavailable, or an existing anchor fails verification.",
    request: z.object({
      // §25: stable operation id for exactly-once effect (bound to the
      // "audit_reanchored" action; reuse for another action is refused
      // — F-R2-1, executeMutation half).
      operationId: z.string().min(1).max(128).optional(),
    }),
    response: z.object({
      anchoredSeq: z.number(), hash: z.string(), previousAnchorSeq: z.number().nullable(), detail: z.string(),
      replayed: z.boolean().optional(),
    }),
    async handler(ctx, args) {
      requireOwner(ctx); // §12 P2: caller authorisation — first statement, before any DB access.
      const db = ctx.db<typeof schema>();
      const raw = rawMutationClient(db);
      const actor = auditActor(ctx).actor;
      const operationId = args.operationId ?? randomUUID();
      // §25: same-action replay before any write. A committed intent
      // for this operationId means the anchor was already established
      // — re-read the store head and return it (verified), without
      // writing a second anchor record or audit event.
      const prior = await findOperationIntent(raw, operationId);
      const reuse = checkOperationIntentReuse(prior, operationId, "audit_reanchored");
      if (reuse) {
        // The anchored head is read from the recorded audit event's
        // after-payload (the head that was anchored), not from the
        // store head — the store may have advanced one step further
        // to the audit_reanchored event itself (see below).
        const storeHead = await getSecurityConfig().anchor.store.getHead();
        const auditRow = (await raw.execute({ sql: "SELECT seq, after_json FROM audit_events WHERE event_id = ? AND action = 'audit_reanchored'", args: [operationId] })).rows[0] as { seq: number; after_json: string } | undefined;
        if (!storeHead || !auditRow) throw new Error("Audit re-anchor could not be verified — the stored replay claims success but the anchor store head or the re-anchor audit event is missing. Treat the state as UNVERIFIED and re-read before acting.");
        const recorded = JSON.parse(auditRow.after_json) as { anchoredSeq: number; hash: string };
        return { anchoredSeq: recorded.anchoredSeq, hash: recorded.hash, previousAnchorSeq: null, detail: "replay of an already-recorded re-anchor — anchor store head re-read and returned, no second write", replayed: true };
      }
      // Section 14 Task 2: live security config — reanchor is the
      // production bootstrap path, so it must use the same store the
      // execution gate checks, not the load-time instance.
      const store = getSecurityConfig().anchor.store;
      // §25 (L-S23-2 CLOSED): the re-anchor now lands inside one
      // MutationService transaction with the freeze decision and the
      // audit row (inventoryId "reanchor_audit"), replacing the §23
      // handler gate. The freeze decision, the chain re-verification
      // and the anchor-status re-verification all run INSIDE the
      // transaction over the same transaction's reads; the anchor
      // FILE write (`store.putHead`) runs inside `mutate`, between
      // the freeze check and COMMIT, so a concurrent freeze engage
      // blocks on the write lock until this transaction commits or
      // rolls back — it cannot land between the decision and the
      // file write.
      // What this does NOT claim: a file write is not atomic with a
      // DB transaction. The bounded crash residual is: the file write
      // lands but the transaction rolls back (or the process dies
      // before COMMIT). The anchor file then still verifies against
      // the (unchanged) DB head — the head it records already exists
      // — but the `audit_reanchored` audit event is missing. That is
      // why the handler re-verifies BOTH the store head AND the audit
      // event after commit and refuses to report success when either
      // is missing; a re-run is safe (idempotent — re-anchoring the
      // same head changes nothing) and records the event.
      // Classification: administrative in form (establishes the
      // anchor) with a trust consequence (it blesses the log since
      // the previous anchor); gated as risk_increasing, owner-only,
      // refused while frozen — a wrong re-anchor could legitimise a
      // forged log, so it runs after the freeze is released and the
      // incident is understood (D-23-13).
      // §23 (R-20): re-anchoring the audit chain is refused while
      // frozen. For the empty-log case there is no effect at all
      // (read-only): the standalone gate below covers it, and the
      // handler returns the empty-log response as before.
      const preHead = await readAuditHeadRaw(raw);
      if (!preHead) {
        await assertFreezeClearStandalone(raw, "global", "reanchor_audit");
        return { anchoredSeq: 0, hash: "", previousAnchorSeq: null, detail: "audit log is empty — nothing to anchor" };
      }
      // Pre-flight read for the audit before-state (advisory — the
      // in-transaction mutate re-reads the store head).
      const prePrev = (await store.getHead().catch(() => null))?.seq ?? null;
      let head = preHead;
      let prev: number | null = null;
      const result = await executeMutation(raw, {
        operationId,
        actor,
        // §25 merge (authority leg R24-4): the service boundary
        // refuses owner-only inventoryIds without caller proof.
        caller: callerProof(ctx, { binding: { inventoryId: "reanchor_audit", client: raw } }),
        action: "audit_reanchored",
        entity: "audit_anchor",
        entityId: null,
        beforeJson: JSON.stringify({ anchoredSeq: prePrev }),
        afterJson: JSON.stringify({ anchoredSeq: preHead.seq, hash: preHead.hash }),
        mutationClass: "risk_increasing",
        freezeScope: "global",
        inventoryId: "reanchor_audit",
        resolveAfterJson: () => JSON.stringify({ anchoredSeq: head.seq, hash: head.hash, previousAnchorSeq: prev, gapSincePrev: prev !== null ? head.seq - prev : head.seq - 1 }),
        revalidate: async (tx) => {
          const brokenAt = await verifyAuditChainRaw(tx);
          if (brokenAt !== null) throw new Error(`MUTATION_REFUSED: re-anchor refused: audit hash chain broken at seq ${brokenAt} — restore the log from backup; the anchor is preserved as evidence`);
          const liveHead = await readAuditHeadRaw(tx);
          if (!liveHead) throw new Error("MUTATION_REFUSED: re-anchor refused: audit log is empty — nothing to anchor");
          head = liveHead;
        },
        mutate: async (tx) => {
          // Anchor-status verification INSIDE the transaction: the
          // store head is read here (file I/O under the write lock),
          // and the DB side is read through the transaction.
          let anchored: { seq: number; hash: string } | null;
          try {
            anchored = await store.getHead();
          } catch (e) {
            let hint = "";
            if (store instanceof FileAuditAnchorStore) {
              try {
                const marker = store.readProvisioningMarker();
                if (marker) hint = ` The anchor was provisioned to seq ${marker.seq} (hash ${marker.hash}) and then lost — verify the log against a backup or another out-of-band head record, then use the owner-only recoverTruncatedAnchor action (confirm=true), which records the loss as evidence.`;
              } catch {
                /* marker unreadable: the outage detail already says so */
              }
            }
            throw new Error(`MUTATION_REFUSED: re-anchor refused: audit anchor store unavailable: ${e instanceof Error ? e.message : String(e)}${hint}`);
          }
          if (anchored) {
            const anchoredRow = (await tx.execute({ sql: "SELECT hash FROM audit_events WHERE seq = ?", args: [anchored.seq] })).rows[0] as { hash: string } | undefined;
            if (!anchoredRow) throw new Error(`MUTATION_REFUSED: re-anchor refused: anchor verification failed (anchored row seq ${anchored.seq} is gone) — re-anchoring would bless a tampered/truncated log; restore the log from backup instead`);
            if (anchoredRow.hash !== anchored.hash) throw new Error(`MUTATION_REFUSED: re-anchor refused: anchor verification failed (row seq ${anchored.seq} hash does not match anchored hash) — re-anchoring would bless a tampered/truncated log; restore the log from backup instead`);
            if (head.seq < anchored.seq) throw new Error(`MUTATION_REFUSED: re-anchor refused: anchor verification failed (anchored head seq ${anchored.seq} is ahead of the log head seq ${head.seq}) — the log was truncated; restore the log from backup instead`);
            prev = anchored.seq;
          }
          await store.putHead({ seq: head.seq, hash: head.hash });
        },
        effectCheck: async () => {
          const storeHead = await store.getHead();
          return storeHead?.seq === head.seq && storeHead?.hash === head.hash;
        },
      });
      if (!result.ok) throw new Error(result.reason ?? "Re-anchor refused by the MutationService");
      // Post-commit verification: the store head AND the audit event
      // must both show the re-anchor. The service's post-commit
      // anchor advance may have moved the store head one step further
      // (to the `audit_reanchored` event itself) when a persistent
      // gate store is armed — either head verifies. The RESPONSE
      // reports the head that was anchored (the pre-event head),
      // matching the pre-§25 contract (13B-A11, 14T-6b, S16-C-07b
      // pin it); the advance is an internal detail, not a second
      // anchoring.
      const verifiedHead = await store.getHead();
      const auditRow = (await raw.execute({ sql: "SELECT seq, hash FROM audit_events WHERE event_id = ? AND action = 'audit_reanchored'", args: [operationId] })).rows[0] as { seq: number; hash: string } | undefined;
      if (!verifiedHead || !auditRow) throw new Error("Audit re-anchor could not be verified — the anchor store head or the re-anchor audit event is missing after the transition. Treat the state as UNVERIFIED and re-read before acting.");
      const headOk =
        (verifiedHead.seq === head.seq && verifiedHead.hash === head.hash) ||
        (verifiedHead.seq === auditRow.seq && verifiedHead.hash === auditRow.hash && auditRow.seq === head.seq + 1);
      if (!headOk) throw new Error("Audit re-anchor could not be verified — the anchor store head matches neither the anchored head nor the re-anchor audit event. Treat the state as UNVERIFIED and re-read before acting.");
      const gapSincePrev = prev !== null ? head.seq - prev : head.seq - 1;
      const gapWarning =
        gapSincePrev > 1
          ? ` WARNING: this re-anchor blesses ${gapSincePrev} event(s) written since anchor seq ${prev ?? 1} without an anchor advance (at most 1 is explicable by a crash in the commit→anchor window) — confirm the log against a backup before trusting it.`
          : "";
      const firstOnPopulatedLog = prev === null && head.seq > 1;
      return {
        anchoredSeq: head.seq,
        hash: head.hash,
        previousAnchorSeq: prev,
        detail: firstOnPopulatedLog
          ? `audit head anchored at seq ${head.seq} (first anchor on a log with ${head.seq} entries — the anchor cannot prove no truncation happened before it was taken; confirm the log against a backup before trusting it)${gapWarning}`
          : `audit head anchored at seq ${head.seq}${prev !== null ? ` (previous anchor seq ${prev})` : " (first anchor)"}${gapWarning}`,
        replayed: result.replayed,
      };
    },
  }),

  // Section 16 Task B (S15-T4-R1) — explicit owner recovery from a
  // provisioning loss. This is the ONLY path that re-establishes an
  // anchor after the anchor file was deleted, emptied, or corrupted
  // once provisioned (the provisioning marker proves the loss; the
  // live check reports it as a store outage and every other path —
  // writes, getHealth advance, reanchorAudit — refuses while it
  // stands). The handler delegates to `recoverTruncatedAnchor`
  // (execution.ts), which refuses unless the audit chain verifies,
  // the log head is at or past the marker seq, and the row at the
  // marker seq still carries the marker hash; it then restarts the
  // anchor file at the current head (preserving a corrupt file by
  // renaming it) and writes an `anchor_truncation_recovered` audit
  // event carrying the evidence of the original failure. `confirm`
  // is the owner asserting the log was verified against a backup or
  // another out-of-band head record BEFORE invoking this — recovery
  // blesses every event written since the lost anchor head, and that
  // blessing must be a deliberate owner decision. Owner-only; a
  // non-owner caller is refused before any state is read for recovery.
  recoverTruncatedAnchor: defineAction({
    description: "Owner-only: recover the audit anchor after a provisioning loss (anchor file deleted, emptied, or corrupt once provisioned). Refuses unless the audit chain verifies, the log head is at or past the provisioned head, and the row at the provisioned seq still carries the marker hash. Pass confirm=true only after verifying the log against a backup or another out-of-band head record — recovery blesses every event written since the lost anchor head.",
    request: z.object({
      confirm: z.boolean(),
      // §25: stable operation id for exactly-once effect (bound to the
      // "anchor_truncation_recovered" action; reuse for another action
      // is refused — F-R2-1, executeMutation half).
      operationId: z.string().min(1).max(128).optional(),
    }),
    response: z.object({
      anchoredSeq: z.number(), hash: z.string(), recoveryEventSeq: z.number(),
      lostSeq: z.number(), lostHash: z.string(),
      fileState: z.enum(["deleted", "empty", "corrupt"]),
      preservedPath: z.string().nullable(), detail: z.string(),
      replayed: z.boolean().optional(),
    }),
    async handler(ctx, args) {
      requireOwner(ctx); // §12 P2: caller authorisation — first statement, before any DB access.
      const db = ctx.db<typeof schema>();
      const raw = rawMutationClient(db);
      const actor = auditActor(ctx).actor;
      if (args.confirm !== true) {
        throw new Error("anchor recovery refused: the owner must pass confirm=true, asserting the audit log was verified against a backup or another out-of-band head record before recovery — recovery blesses every event written since the lost anchor head, and that blessing must be a deliberate owner decision, never a default");
      }
      const operationId = args.operationId ?? randomUUID();
      // §25: same-action replay before any write. A committed intent
      // for this operationId means the recovery already landed — the
      // store head and the recovery audit event are re-read and
      // returned (verified), without touching the anchor file again
      // (a second `recoverAnchorFile` would refuse: the file is
      // intact now, not a loss).
      const prior = await findOperationIntent(raw, operationId);
      const reuse = checkOperationIntentReuse(prior, operationId, "anchor_truncation_recovered");
      if (reuse) {
        const store = getSecurityConfig().anchor.store;
        const storeHead = await store.getHead();
        const auditRow = (await raw.execute({ sql: "SELECT seq, after_json FROM audit_events WHERE event_id = ? AND action = 'anchor_truncation_recovered'", args: [operationId] })).rows[0] as { seq: number; after_json: string } | undefined;
        if (!storeHead || !auditRow) throw new Error("Anchor recovery could not be verified — the stored replay claims success but the anchor store head or the recovery audit event is missing. Treat the state as UNVERIFIED and re-read before acting.");
        const after = JSON.parse(auditRow.after_json) as { anchoredSeq: number; hash: string; lostSeq: number; lostHash: string; fileState: "deleted" | "empty" | "corrupt"; preservedPath: string | null; detail: string };
        // The anchored head is read from the recorded audit event's
        // after-payload (the head that was restarted), not from the
        // store head — the store may have advanced one step further
        // to the recovery event itself (see below).
        return { anchoredSeq: after.anchoredSeq, hash: after.hash, recoveryEventSeq: auditRow.seq, lostSeq: after.lostSeq, lostHash: after.lostHash, fileState: after.fileState, preservedPath: after.preservedPath, detail: after.detail, replayed: true };
      }
      // §25 (L-S23-2 CLOSED): the recovery now lands inside one
      // MutationService transaction with the freeze decision and the
      // audit row (inventoryId "recover_truncated_anchor"), replacing
      // the §23 handler gate + the drizzle `recoverTruncatedAnchor`
      // library path (kept in execution.ts for compatibility; the
      // action no longer calls it). Every precondition — chain
      // verifies, marker exists, log head at or past the marker seq,
      // marker row still carries the marker hash — is re-checked
      // INSIDE the transaction over the same transaction's reads, and
      // the anchor FILE restart (`store.recoverAnchorFile`, which
      // preserves a corrupt file by renaming it) runs inside `mutate`,
      // between the freeze check and COMMIT, so a concurrent freeze
      // engage blocks on the write lock until this transaction commits
      // or rolls back — it cannot land between the decision and the
      // file write. The service audit row IS the
      // `anchor_truncation_recovered` event, carrying the full
      // evidence of the original failure.
      // Same bounded crash residual as reanchorAudit (see there): a
      // crash after the file write but before COMMIT leaves an anchor
      // file that still verifies against the (unchanged) DB head with
      // the recovery event missing; the handler re-verifies BOTH the
      // store head AND the audit event after commit and refuses to
      // report success when either is missing. Note the asymmetry a
      // rollback creates here: the file has already been restarted,
      // so a re-run of the recovery would refuse ("file is intact,
      // not a loss") — the owner then re-anchors explicitly, and the
      // missing recovery event stays visible as a gap in the audit
      // trail rather than a silent success.
      // Classification: administrative recovery that blesses every
      // event since the lost head; gated as risk_increasing,
      // owner-only, refused while frozen (D-23-13 default).
      const store = getSecurityConfig().anchor.store;
      let head = { seq: 0, hash: "" };
      let recovered = { fileState: "deleted" as "deleted" | "empty" | "corrupt", lostSeq: 0, lostHash: "", preservedPath: null as string | null };
      let detail = "";
      const result = await executeMutation(raw, {
        operationId,
        actor,
        // §25 merge (authority leg R24-4): the service boundary
        // refuses owner-only inventoryIds without caller proof.
        caller: callerProof(ctx, { binding: { inventoryId: "recover_truncated_anchor", client: raw } }),
        action: "anchor_truncation_recovered",
        entity: "audit_anchor",
        entityId: null,
        beforeJson: JSON.stringify({ lostSeq: null, lostHash: null }),
        afterJson: JSON.stringify({ anchoredSeq: 0, hash: "" }),
        mutationClass: "risk_increasing",
        freezeScope: "global",
        inventoryId: "recover_truncated_anchor",
        resolveAfterJson: () => JSON.stringify({ anchoredSeq: head.seq, hash: head.hash, lostSeq: recovered.lostSeq, lostHash: recovered.lostHash, fileState: recovered.fileState, preservedPath: recovered.preservedPath, gapSinceMarker: head.seq - recovered.lostSeq, detail }),
        revalidate: async (tx) => {
          if (!store || !store.persistent || !(store instanceof FileAuditAnchorStore)) throw new Error("MUTATION_REFUSED: anchor recovery refused: no persistent file anchor store is configured — provisioning-loss recovery only applies to a file anchor store with a provisioning marker");
          const brokenAt = await verifyAuditChainRaw(tx);
          if (brokenAt !== null) throw new Error(`MUTATION_REFUSED: anchor recovery refused: audit hash chain broken at seq ${brokenAt} — restore the log from backup; the anchor is preserved as evidence`);
          const marker = store.readProvisioningMarker();
          if (!marker) throw new Error("MUTATION_REFUSED: anchor recovery refused: no provisioning marker exists — the store was never provisioned; use the explicit owner reanchorAudit action instead");
          const liveHead = await readAuditHeadRaw(tx);
          if (!liveHead) throw new Error("MUTATION_REFUSED: anchor recovery refused: audit log is empty — nothing to anchor");
          if (liveHead.seq < marker.seq) throw new Error(`MUTATION_REFUSED: anchor recovery refused: the audit log head (seq ${liveHead.seq}) sits BELOW the provisioned anchor head (seq ${marker.seq}, hash ${marker.hash}) — the log itself was rolled back; restore the log from backup, do not re-anchor over it`);
          const markerRow = (await tx.execute({ sql: "SELECT hash FROM audit_events WHERE seq = ?", args: [marker.seq] })).rows[0] as { hash: string } | undefined;
          if (!markerRow || markerRow.hash !== marker.hash) throw new Error(`MUTATION_REFUSED: anchor recovery refused: the audit row at the provisioned seq ${marker.seq} does not carry the marker hash ${marker.hash} (row ${markerRow ? `hash ${markerRow.hash}` : "is gone"}) — the log was tampered at the anchored row; restore the log from backup, do not re-anchor over it`);
          head = liveHead;
          recovered = { fileState: "deleted", lostSeq: marker.seq, lostHash: marker.hash, preservedPath: null };
        },
        mutate: async () => {
          const rec = await (store as FileAuditAnchorStore).recoverAnchorFile(head);
          recovered = rec;
          const gapSinceMarker = head.seq - rec.lostSeq;
          detail =
            `audit anchor recovered after a provisioning loss: anchor file was ${rec.fileState} after provisioning to seq ${rec.lostSeq} (hash ${rec.lostHash}); anchor restarted at the current head seq ${head.seq}` +
            (rec.preservedPath ? `; the corrupt anchor file was preserved as ${rec.preservedPath}` : "") +
            (gapSinceMarker > 1
              ? `; WARNING: this recovery blesses ${gapSinceMarker} event(s) written since the lost anchor head (at most 1 is explicable by a crash in the commit→anchor window) — the log was verified against a backup by the owner before recovery`
              : gapSinceMarker === 1
                ? `; 1 event was written since the lost anchor head (the O-1 crash window)`
                : `; no events were written since the lost anchor head`);
        },
        effectCheck: async () => {
          const storeHead = await store.getHead();
          return storeHead?.seq === head.seq && storeHead?.hash === head.hash;
        },
      });
      if (!result.ok) throw new Error(result.reason ?? "Anchor recovery refused by the MutationService");
      // Post-commit verification: the store head AND the recovery
      // audit event must both exist. The service's post-commit anchor
      // advance may have moved the store head one step further (to
      // the recovery event itself) when a persistent gate store is
      // armed — either head verifies. The RESPONSE reports the head
      // that was restarted (the pre-event head), matching the pre-§25
      // contract (14T-6, S16-B-14 pin it); the advance is an internal
      // detail, not a second recovery.
      const verifiedHead = await store.getHead();
      const auditRow = (await raw.execute({ sql: "SELECT seq, hash FROM audit_events WHERE event_id = ? AND action = 'anchor_truncation_recovered'", args: [operationId] })).rows[0] as { seq: number; hash: string } | undefined;
      if (!verifiedHead || !auditRow) throw new Error("Anchor recovery could not be verified — the anchor store head or the recovery audit event is missing after the transition. Treat the state as UNVERIFIED and re-read before acting.");
      const headOk =
        (verifiedHead.seq === head.seq && verifiedHead.hash === head.hash) ||
        (verifiedHead.seq === auditRow.seq && verifiedHead.hash === auditRow.hash && auditRow.seq === head.seq + 1);
      if (!headOk) throw new Error("Anchor recovery could not be verified — the anchor store head matches neither the restarted head nor the recovery audit event. Treat the state as UNVERIFIED and re-read before acting.");
      return {
        anchoredSeq: head.seq,
        hash: head.hash,
        recoveryEventSeq: auditRow.seq,
        lostSeq: recovered.lostSeq,
        lostHash: recovered.lostHash,
        fileState: recovered.fileState,
        preservedPath: recovered.preservedPath,
        detail,
        replayed: result.replayed,
      };
    },
  }),

  // Section 15 Task 4 — owner-invokable out-of-band manifest check.
  // `verifyRestoredPair` (auditBackup.ts) already compared a live
  // DB+anchor pair against a stored manifest, but it was library-only:
  // the owner could run it only through the backup runbook script.
  // This action makes the same comparison invocable from the platform:
  // the owner pastes the manifest captured at backup time (the copy
  // kept OUT-OF-BAND — never the copy restored from the same backup,
  // which would bless a both-components-rolled-back-together restore)
  // and gets one check per question (chain intact, live anchor
  // verifies, DB head matches, anchor head matches, anchor file bytes
  // match). `ok === false` means the live pair does NOT match the
  // backup point: do NOT resume trading on it. The action is
  // read-only — it never repairs, rewrites or re-anchors anything.
  // What it cannot do (documented, not hidden): if the manifest
  // supplied IS the one from the same older backup point the pair was
  // rolled back to, every check passes — both-rolled-back-together is
  // detectable only against a NEWER out-of-band manifest.
  verifyBackupManifest: defineAction({
    description: "Owner-only: verify the live database + audit anchor pair against a backup manifest captured at backup time (the out-of-band copy). Returns one check per question; ok=false means the live pair does not match the backup point — do not resume trading on it.",
    request: z.object({
      manifest: z.object({
        v: z.literal(1),
        kind: z.literal("trading-platform-audit-backup"),
        capturedAtUtc: z.string(),
        dbHead: z.object({ seq: z.number(), hash: z.string() }).nullable(),
        anchorHead: z.object({ seq: z.number(), hash: z.string() }).nullable(),
        anchorRecordCount: z.number().nullable(),
        anchorFileSha256: z.string().nullable(),
        anchorMarkerSha256: z.string().nullable().optional(),
      }),
    }),
    response: z.object({
      ok: z.boolean(),
      verdict: z.string(),
      checks: z.array(z.object({ id: z.string(), name: z.string(), pass: z.boolean(), skipped: z.boolean(), detail: z.string() })),
      liveDbHead: z.object({ seq: z.number(), hash: z.string() }).nullable(),
      liveAnchorHead: z.object({ seq: z.number(), hash: z.string() }).nullable(),
      manifestDbHead: z.object({ seq: z.number(), hash: z.string() }).nullable(),
      manifestAnchorHead: z.object({ seq: z.number(), hash: z.string() }).nullable(),
    }),
    async handler(ctx, args) {
      requireOwner(ctx); // §12 P2: caller authorisation — first statement, before any DB access.
      const db = ctx.db<typeof schema>();
      const manifest: BackupManifest = parseBackupManifest(args.manifest);
      const store = getSecurityConfig().anchor.store;
      const v = await verifyRestoredPair(db as never, store, manifest);
      return {
        ok: v.ok,
        verdict: v.verdict,
        checks: v.checks,
        liveDbHead: v.liveDbHead,
        liveAnchorHead: v.liveAnchorHead,
        manifestDbHead: v.manifestDbHead,
        manifestAnchorHead: v.manifestAnchorHead,
      };
    },
  }),

  getBroker: defineAction({
    description: "Returns the FundedNext / MT5 broker connection: saved setup (MT5 password never returned, only whether one is stored), the FundedNext-safe sizing profile, the last account snapshot synced by the MT5 EA bridge (balance, equity, open positions — empty until the EA first reports), recent broker orders (shadow in read-only mode, pending/filled in live mode), and the MQL5 EA bridge source.",
    request: z.object({}),
    response: brokerShape.extend({ orders: z.array(z.object({
      id: z.number(), agentName: z.string(), pair: z.string(), direction: z.string(),
      lotSize: z.number(), paperLotSize: z.number(), status: z.string(), note: z.string(),
      mt5Ticket: z.string(), fillPrice: z.number().nullable(), createdAt: z.string(),
    })) }),
    async handler(ctx) {
      requireOwner(ctx); // §12 P2: caller authorisation — first statement, before any DB access.
      const db = ctx.db<typeof schema>();
      const b = await ensureBroker(ctx);
      const view = toBrokerView(b);
      const orderRows = await db.select().from(schema.brokerOrders).orderBy(desc(schema.brokerOrders.id)).limit(20);
      view.orders = orderRows.map((o) => ({
        id: o.id, agentName: o.agentName, pair: o.pair, direction: o.direction, lotSize: o.lotSize,
        paperLotSize: o.paperLotSize, status: o.status, note: o.note, mt5Ticket: o.mt5Ticket,
        fillPrice: o.fillPrice, createdAt: o.createdAt.toISOString(),
      }));
      return view;
    },
  }),

  saveBrokerConnection: defineAction({
    description: "Saves the FundedNext MT5 connection setup (server, login, plan, account size, EA add-on confirmation and the FundedNext-safe sizing profile). The MT5 password is stored server-side only and never returned; leaving it blank on an update keeps the stored password. The bridge key is likewise never returned here (§17 Task A) — reveal it explicitly with revealBridgeKey after saving. Saving always lands in read-only mode with live execution OFF — enabling execution is a separate explicit step after the test read verifies.",
    request: z.object({
      plan: z.enum(["stellar_2step", "stellar_1step", "stellar_lite", "other"]).default("stellar_2step"),
      accountSize: z.number().min(1000).max(500000).default(15000),
      server: z.string().trim().min(3).max(120),
      login: z.string().trim().min(3).max(30),
      password: z.string().max(200).default(""),
      credentialRef: z.string().trim().max(120).optional(),
      eaAddonConfirmed: z.boolean().default(false),
      safeRiskPct: z.number().min(0.1).max(1).default(1),
      dailyGuardPct: z.number().min(0.5).max(5).default(4),
      maxDrawdownGuardPct: z.number().min(1).max(10).default(8),
      maxLotPerTrade: z.number().min(0.01).max(2).default(0.5),
    }),
    response: z.object({ ok: z.literal(true), bridgeKeySet: z.boolean(), bridgeKeyHint: z.string() }),
    async handler(ctx, args): Promise<{ ok: true; bridgeKeySet: boolean; bridgeKeyHint: string }> {
      requireOwner(ctx); // §12 P2: caller authorisation — first statement, before any DB access.
      // §24: saving broker connection setup is refused while frozen —
      // it can re-arm the live-execution path (and the response carries
      // the bridge key hint). The insert/update now lands inside one
      // MutationService transaction with the freeze decision and the
      // audit row (inventoryId "broker_connection_save", freezeScope
      // "global"), replacing the §23 handler gate.
      // (The password line below is the stored MT5 password — server-
      // side only, never returned.)
      if (args.credentialRef && !isVaultRef(args.credentialRef)) throw new Error("credentialRef must be a vault reference like vault://broker/mt5-main");
      const limits = FN_PLAN_LIMITS[args.plan] ?? FN_PLAN_LIMITS["other"]!;
      if (args.dailyGuardPct >= limits.dailyLossPct) throw new Error(`Daily guard must sit BELOW the ${limits.label} daily loss limit of ${limits.dailyLossPct}% — set it to ${Math.max(0.5, limits.dailyLossPct - 1)}% or lower so the fleet stops before the account breaches.`);
      if (args.maxDrawdownGuardPct >= limits.maxDrawdownPct) throw new Error(`Drawdown guard must sit BELOW the ${limits.label} max drawdown limit of ${limits.maxDrawdownPct}% — set it to ${Math.max(1, limits.maxDrawdownPct - 2)}% or lower.`);
      const db = ctx.db<typeof schema>();
      const existing = await ensureBroker(ctx);
      const bridgeKey = existing?.bridgeKey ? existing.bridgeKey : newBridgeKey();
      const values = {
        broker: "FundedNext", platform: "MT5", plan: args.plan, accountSize: args.accountSize,
        server: args.server, login: args.login,
        ...(args.credentialRef ? { credentialRef: args.credentialRef } : {}),
        password: args.credentialRef ? "" : (args.password ? args.password : (existing?.password ?? "")),
        eaAddonConfirmed: args.eaAddonConfirmed ? 1 : 0,
        // Saving (re)arms the safe state: read-only, execution off, and any
        // previous verification is cleared if the identity changed.
        mode: "read_only" as const, executionEnabled: 0,
        bridgeKey,
        safeRiskPct: args.safeRiskPct, dailyGuardPct: args.dailyGuardPct,
        maxDrawdownGuardPct: args.maxDrawdownGuardPct, maxLotPerTrade: args.maxLotPerTrade,
        verifiedAt: existing && existing.server === args.server && existing.login === args.login ? existing.verifiedAt : null,
        updatedAt: new Date(),
      };
      // §17 Task A (F-16F-04): saving NO LONGER returns the bridge key.
      // The key is generated (first save) or kept (re-save) server-side
      // and is disclosed only through the explicit, audited
      // revealBridgeKey / rotateBridgeKey operations. The save itself
      // was audit-first (broker_connection_saved — server/login/plan
      // only, never the key value); §24 makes the audit row the service
      // row, written in-transaction with the save. A failing audit
      // store refuses the save instead of storing the connection
      // silently (gate stays at this layer, L-S19-1).
      await assertAuditWritable(db);
      const result = await executeMutation(rawMutationClient(db), {
        actor: auditActor(ctx).actor,
        caller: callerProof(ctx, { binding: { inventoryId: "broker_connection_save", client: rawMutationClient(db) } }),
        action: "broker_connection_saved",
        entity: "broker_connections",
        entityId: 1,
        beforeJson: JSON.stringify(null),
        afterJson: JSON.stringify({ server: args.server, login: args.login, plan: args.plan, keyGenerated: !existing?.bridgeKey }),
        mutationClass: "risk_increasing",
        freezeScope: "global",
        inventoryId: "broker_connection_save",
        mutate: async () => {
          if (existing) await db.update(schema.brokerConnections).set(values).where(eq(schema.brokerConnections.id, 1));
          else await db.insert(schema.brokerConnections).values({ id: 1, ...values });
        },
      });
      if (!result.ok) throw new Error(result.reason ?? "broker connection save refused by the MutationService");
      await addLog(ctx, "BROKER", "info", `FundedNext MT5 connection saved — ${limits.label} · $${args.accountSize.toLocaleString("en-US")} · server ${args.server} · login ${args.login} · READ-ONLY test mode (live execution off) · safe sizing ${args.safeRiskPct}% risk/trade, daily guard ${args.dailyGuardPct}%, drawdown guard ${args.maxDrawdownGuardPct}%`);
      ctx.invalidateQueries();
      return { ok: true, bridgeKeySet: true, bridgeKeyHint: maskBridgeKey(bridgeKey) };
    },
  }),

  revealBridgeKey: defineAction({
    description: "Explicit owner-only bridge-key disclosure (Section 17 Task A): returns the full bridge key ONCE so the owner can paste it into the JarvisBridge EA inputs. Human owner only — the owner's agent delegate cannot disclose a credential — and audit-first: a broker_key_revealed event (who, which connection, never the key value) is written before the key is returned, and a failing audit write refuses the reveal. Routine polling (getBroker) never returns the key; this is the only read path that does, plus rotateBridgeKey.",
    request: z.object({}),
    response: z.object({ ok: z.literal(true), bridgeKey: z.string() }),
    async handler(ctx): Promise<{ ok: true; bridgeKey: string }> {
      // Human-only, interim fail-closed choice: disclosing the bridge
      // credential to a delegate (the owner's agent) would let it
      // travel into agent context. Whether owner-agent may reveal is
      // the pending owner decision "owner-agent vs owner-human
      // authority" — until it lands, only the human owner reveals.
      // (On Cloudflare the platform cannot distinguish human from
      // agent, so the restriction is enforceable only on the local
      // runtime — documented residual, see the §17 Task A evidence.)
      requireOwnerHuman(ctx); // first statement, before any DB access.
      const db = ctx.db<typeof schema>();
      // §24: disclosing the bridge key is refused while frozen — the key
      // is the credential for the outside world. The disclosure is now
      // a MutationService call (inventoryId "bridge_key_reveal",
      // freezeScope "global") with a no-op mutate: the freeze decision
      // and the audit row land in one transaction, and the key itself
      // is read INSIDE the transaction (revalidate) so the read and
      // the freeze decision cannot straddle a freeze engage. The key
      // value is returned only after the transaction commits, and is
      // never written to the audit row (only keyReturned: true).
      const b = await ensureBroker(ctx);
      if (!b || !b.bridgeKey) throw new Error("No bridge key saved — save the FundedNext connection first.");
      await assertAuditWritable(db);
      let revealedKey: string | null = null;
      const result = await executeMutation(rawMutationClient(db), {
        actor: auditActor(ctx).actor,
        caller: callerProof(ctx, { binding: { inventoryId: "bridge_key_reveal", client: rawMutationClient(db) } }),
        action: "broker_key_revealed",
        entity: "broker_connections",
        entityId: 1,
        beforeJson: JSON.stringify(null),
        afterJson: JSON.stringify({ server: b.server, login: b.login, keyReturned: true, via: "explicit_reveal" }),
        mutationClass: "risk_increasing",
        freezeScope: "global",
        inventoryId: "bridge_key_reveal",
        revalidate: async (tx) => {
          const rows = await tx.execute("SELECT bridge_key FROM broker_connections WHERE id = 1");
          const key = (rows.rows[0] as { bridge_key: string } | undefined)?.bridge_key;
          if (!key) throw new Error("MUTATION_REFUSED: no bridge key saved — save the FundedNext connection first");
          revealedKey = key;
        },
        mutate: async () => { /* disclosure only: no row changes */ },
      });
      if (!result.ok) throw new Error(result.reason ?? "bridge key reveal refused by the MutationService");
      if (!revealedKey) throw new Error("Bridge key reveal committed but no key was read");
      return { ok: true, bridgeKey: revealedKey };
    },
  }),

  rotateBridgeKey: defineAction({
    description: "Rotates the bridge key (Section 17 Task A): generates a new key, invalidates the old one immediately, bumps the nonce epoch (the EA's nonce counter restarts) and clears verification — the EA must be updated with the new key and epoch before it can sync again. Human owner only (same interim rule as revealBridgeKey) and audit-first (broker_key_rotated, never the key value). Returns the new key ONCE so the owner can paste it into the EA; after this call the only read path is revealBridgeKey.",
    request: z.object({}),
    response: z.object({ ok: z.literal(true), bridgeKey: z.string(), nonceEpoch: z.number() }),
    async handler(ctx): Promise<{ ok: true; bridgeKey: string; nonceEpoch: number }> {
      requireOwnerHuman(ctx); // first statement, before any DB access.
      const db = ctx.db<typeof schema>();
      const b = await ensureBroker(ctx);
      if (!b || !b.server || !b.login) throw new Error("No FundedNext connection saved — complete the setup first.");
      // §24: rotating the bridge key is refused while frozen. The
      // rotation now lands inside one MutationService transaction with
      // the freeze decision and the audit row (inventoryId
      // "bridge_key_rotate", freezeScope "global"), replacing the §23
      // handler gate. The audit row never carries the key value.
      const newKey = newBridgeKey();
      const newEpoch = (b.bridgeNonceEpoch ?? 1) + 1;
      await assertAuditWritable(db);
      const result = await executeMutation(rawMutationClient(db), {
        actor: auditActor(ctx).actor,
        caller: callerProof(ctx, { binding: { inventoryId: "bridge_key_rotate", client: rawMutationClient(db) } }),
        action: "broker_key_rotated",
        entity: "broker_connections",
        entityId: 1,
        beforeJson: JSON.stringify({ server: b.server, login: b.login, nonceEpoch: b.bridgeNonceEpoch ?? 1, keyRotated: false }),
        afterJson: JSON.stringify({ server: b.server, login: b.login, nonceEpoch: newEpoch, keyRotated: true }),
        mutationClass: "risk_increasing",
        freezeScope: "global",
        inventoryId: "bridge_key_rotate",
        mutate: async () => {
          await db.update(schema.brokerConnections).set({ bridgeKey: newKey, bridgeNonceEpoch: newEpoch, bridgeLastNonce: 0, verifiedAt: null, updatedAt: new Date() }).where(eq(schema.brokerConnections.id, 1));
        },
      });
      if (!result.ok) throw new Error(result.reason ?? "bridge key rotation refused by the MutationService");
      await addLog(ctx, "BROKER", "warn", `FundedNext bridge key ROTATED — the old key is invalid immediately; update the JarvisBridge EA inputs with the new key and nonce epoch ${newEpoch}, then re-run the read-only test to verify.`);
      ctx.invalidateQueries();
      return { ok: true, bridgeKey: newKey, nonceEpoch: newEpoch };
    },
  }),

  testBrokerConnection: defineAction({
    description: "Runs the read-only verification checklist for the FundedNext MT5 connection: credentials saved, password stored, EA add-on confirmed, EA bridge heartbeat freshness, login match, and whether the synced balance matches the expected $15k account. Marks the connection verified only when a fresh EA sync actually reported the saved account — it never invents a successful read.",
    request: z.object({}),
    response: z.object({
      ok: z.boolean(), status: z.string(),
      checks: z.array(z.object({ label: z.string(), ok: z.boolean(), detail: z.string() })),
    }),
    async handler(ctx) {
      requireOwner(ctx); // §12 P2: caller authorisation — first statement, before any DB access.
      const db = ctx.db<typeof schema>();
      // §24 (R-14 / F-T-15): this action WRITES (it sets verifiedAt
      // when the checklist passes), and verification unlocks live
      // execution — so the WRITE is refused while frozen, not the
      // whole action. The checklist itself is read-only information
      // and still returns while frozen; only the verifiedAt flag is
      // service-enforced (inventoryId "broker_connection_verify",
      // freezeScope "global"). A frozen verification attempt throws
      // the refusal instead of silently reporting verified.
      const b = await ensureBroker(ctx);
      const checks: { label: string; ok: boolean; detail: string }[] = [];
      if (!b || !b.server || !b.login) {
        return { ok: false, status: "not_configured", checks: [{ label: "Connection saved", ok: false, detail: "No server / login saved yet — fill in the setup form first." }] };
      }
      checks.push({ label: "Server + login saved", ok: true, detail: `${b.server} · login ${b.login} · ${FN_PLAN_LIMITS[b.plan]?.label ?? b.plan} · $${b.accountSize.toLocaleString("en-US")}` });
      checks.push({ label: "MT5 password stored securely", ok: b.password.length > 0 || !!b.credentialRef, detail: b.credentialRef ? `Stored as vault reference ${maskRef(b.credentialRef)} - secret held outside the database.` : b.password ? "Stored server-side only — never shown back, never needed by the EA (MT5 stays logged in locally). Migrate it to a vault reference (setBrokerCredentialRef) before Gate A11." : "No password stored. The EA bridge does not need it, but save it here if you want the platform to hold the complete connection record." });
      checks.push({ label: "EA add-on confirmed", ok: b.eaAddonConfirmed === 1, detail: b.eaAddonConfirmed === 1 ? "You confirmed the paid FundedNext EA add-on is active for this account." : "Not confirmed — FundedNext only allows EAs on MT4/MT5 accounts under $50,000 with the paid EA add-on. Do not run the EA until it is active." });
      const fresh = b.lastHeartbeatAt != null && Date.now() - b.lastHeartbeatAt.getTime() < BRIDGE_FRESH_MS;
      checks.push({ label: "EA bridge heartbeat", ok: fresh, detail: b.lastHeartbeatAt ? (fresh ? `EA is reporting — last sync ${b.lastHeartbeatAt.toISOString()} (live).` : `Last EA sync was ${b.lastHeartbeatAt.toISOString()} — stale. Is MT5 open with JarvisBridge attached?`) : "No sync received yet. Install JarvisBridge in MT5 (steps in the Broker tab), attach it to a chart, and wait ~5 seconds." });
      const sizeOk = b.liveBalance != null && Math.abs(b.liveBalance - b.accountSize) <= Math.max(500, b.accountSize * 0.2);
      checks.push({ label: "Account read matches the $15k account", ok: !!(fresh && b.liveBalance != null), detail: b.liveBalance != null ? `EA read balance $${b.liveBalance.toFixed(2)} / equity $${(b.liveEquity ?? 0).toFixed(2)}${sizeOk ? " — in line with the expected account size." : ` — differs from the configured $${b.accountSize.toLocaleString("en-US")} size; check you attached the EA to the right account.`}` : "Nothing read yet — the balance appears here only when the EA syncs it from MT5." });
      const verified = checks.every((c) => c.ok || c.label === "MT5 password stored securely");
      if (verified && fresh && b.liveBalance != null && !b.verifiedAt) {
        // §15 T3 (R-1): gate before the verifiedAt flag is set — the
        // flag is what setBrokerExecution requires, so it must never
        // land with no audit row when the audit write throws. The gate
        // stays at this layer (L-S19-1); the flag + audit row are now
        // one MutationService transaction.
        await assertAuditWritable(db);
        const verifiedAt = new Date();
        const result = await executeMutation(rawMutationClient(db), {
          actor: auditActor(ctx).actor,
          caller: callerProof(ctx, { binding: { inventoryId: "broker_connection_verify", client: rawMutationClient(db) } }),
          action: "broker_connection_verified",
          entity: "broker_connections",
          entityId: 1,
          beforeJson: JSON.stringify({ verifiedAt: null }),
          afterJson: JSON.stringify({ verifiedAt: verifiedAt.toISOString(), login: b.login, server: b.server }),
          mutationClass: "risk_increasing",
          freezeScope: "global",
          inventoryId: "broker_connection_verify",
          mutate: async () => {
            await db.update(schema.brokerConnections).set({ verifiedAt, updatedAt: new Date() }).where(eq(schema.brokerConnections.id, 1));
          },
        });
        if (!result.ok) throw new Error(result.reason ?? "broker verification refused by the MutationService");
        await addLog(ctx, "BROKER", "success", `FundedNext MT5 connection VERIFIED in read-only mode — EA read login ${b.login} on ${b.server}: balance $${b.liveBalance.toFixed(2)}, equity $${(b.liveEquity ?? 0).toFixed(2)}. No live trades are enabled.`);
      }
      ctx.invalidateQueries();
      return { ok: verified, status: brokerStatusOf({ ...b, verifiedAt: verified ? (b.verifiedAt ?? new Date()) : b.verifiedAt }), checks };
    },
  }),

  disconnectBroker: defineAction({
    description: "Disconnects the FundedNext MT5 connection: clears the saved server, login, password and bridge key, turns live execution off, and clears the synced snapshot and broker order mirror. The paper account, its $500 trial and its risk settings are untouched.",
    request: z.object({}),
    response: z.object({ ok: z.literal(true) }),
    async handler(ctx): Promise<{ ok: true }> {
      requireOwner(ctx); // §12 P2: caller authorisation — first statement, before any DB access.
      const db = ctx.db<typeof schema>();
      // §15 T3 (R-1): gate before the deletes — the broker_disconnected
      // event below is already audit-first, and the gate verifies
      // writability before it runs.
      await assertAuditWritable(db);
      // §12 P2 (B-05 pattern): disconnect deletes the connection and the
      // whole broker-order mirror — audited first (server/login only,
      // never password or bridge key), so the deletion is on record.
      const existing = await ensureBroker(ctx);
      const orderCount = (await db.select({ id: schema.brokerOrders.id }).from(schema.brokerOrders)).length;
      // §27 FIX-2 (R67-3/F10): disconnect routes through
      // MutationService (broker_disconnect, global scope,
      // owner-only) — the deletes and the audit row land in one
      // transaction with the freeze decision. §27 FIX-3
      // (coordinator decision D): protective class — disconnect
      // removes the live broker path, so an authorised owner may
      // disconnect while frozen (§17 protective shutdown); the
      // service still refuses schedule/unauthorised callers.
      const result = await executeMutation(rawMutationClient(db), {
        actor: auditActor(ctx).actor,
        caller: callerProof(ctx, { binding: { inventoryId: "broker_disconnect", client: rawMutationClient(db) } }),
        action: "broker_disconnected",
        entity: "broker_connections",
        entityId: 1,
        beforeJson: JSON.stringify(existing ? { server: existing.server, login: existing.login, brokerOrders: orderCount } : { server: null, login: null, brokerOrders: orderCount }),
        afterJson: JSON.stringify({ server: null, login: null, brokerOrders: 0 }),
        mutationClass: "protective",
        freezeScope: "global",
        inventoryId: "broker_disconnect",
        mutate: async () => {
          await db.delete(schema.brokerConnections);
          await db.delete(schema.brokerOrders);
        },
      });
      if (!result.ok) throw new Error(result.reason ?? "broker disconnect refused by the MutationService");
      await addLog(ctx, "BROKER", "warn", "FundedNext MT5 connection disconnected — credentials and bridge key cleared, live execution off. Paper trading continues unchanged.");
      ctx.invalidateQueries();
      return { ok: true };
    },
  }),

  setBrokerExecution: defineAction({
    description: "The explicit go-ahead gate for live FundedNext execution. Enabling requires: a verified read-only connection, the EA add-on confirmed, a fresh EA heartbeat, and confirm=true in the same call. When live, new agent decisions are queued as pending orders at FundedNext-safe sizes for the MT5 EA to execute; the FundedNext daily/drawdown guards can still block individual orders. Disabling returns the connection to read-only shadow mode immediately. Never changes the paper account or its risk settings.",
    request: z.object({ enabled: z.boolean(), confirm: z.boolean().default(false) }),
    response: z.object({ ok: z.literal(true), mode: z.string() }),
    async handler(ctx, args): Promise<{ ok: true; mode: string }> {
      requireOwner(ctx); // §12 P2: caller authorisation — first statement, before any DB access.
      const db = ctx.db<typeof schema>();
      const b = await ensureBroker(ctx);
      if (!b || !b.server || !b.login) throw new Error("No FundedNext connection saved — complete the setup first.");
      if (!args.enabled) {
        // §15 T3 (R-1): this is the live-money gate — enabling AND
        // disabling both get an audit row, written FIRST (the before/
        // after mode is known up front). Previously neither transition
        // was audited at all, only logged.
        await assertAuditWritable(db);
        await writeAuditEvent(db, auditActor(ctx).actor, "broker_execution_disabled", "broker_connections", 1, { mode: b.mode, executionEnabled: b.executionEnabled }, { mode: "read_only", executionEnabled: 0 });
        await db.update(schema.brokerConnections).set({ mode: "read_only", executionEnabled: 0, updatedAt: new Date() }).where(eq(schema.brokerConnections.id, 1));
        await addLog(ctx, "BROKER", "warn", "FundedNext live execution turned OFF — back to read-only. New decisions are shadow-recorded only.");
        ctx.invalidateQueries();
        return { ok: true, mode: "read_only" };
      }
      // §24: ENABLING live execution is refused while frozen.
      // Disabling (above) stays available — it is protective. The
      // enable flip now lands inside one MutationService transaction
      // with the freeze decision and the audit row (inventoryId
      // "broker_execution_enable", freezeScope "global"), replacing
      // the §23 handler gate.
      if (!args.confirm) throw new Error("Live execution needs the explicit confirmation in the same step — tick the go-ahead box in the Broker tab.");
      if (b.eaAddonConfirmed !== 1) throw new Error("EA add-on not confirmed — FundedNext forbids EAs without the paid add-on on this account. Confirm it in the setup before going live.");
      if (!b.verifiedAt) throw new Error("Connection not verified yet — run the read-only test until the EA's account read verifies, then enable live execution.");
      const fresh = b.lastHeartbeatAt != null && Date.now() - b.lastHeartbeatAt.getTime() < BRIDGE_FRESH_MS;
      if (!fresh) throw new Error("The EA bridge is not reporting right now — open MT5 with JarvisBridge attached and wait for a fresh sync before going live.");
      const guard = brokerGuardStatus(b);
      if (guard.blocked) throw new Error(`FundedNext guards are already breached: ${guard.blockReason} — live execution stays off.`);
      await assertAuditWritable(db);
      const result = await executeMutation(rawMutationClient(db), {
        actor: auditActor(ctx).actor,
        caller: callerProof(ctx, { binding: { inventoryId: "broker_execution_enable", client: rawMutationClient(db) } }),
        action: "broker_execution_enabled",
        entity: "broker_connections",
        entityId: 1,
        beforeJson: JSON.stringify({ mode: b.mode, executionEnabled: b.executionEnabled }),
        afterJson: JSON.stringify({ mode: "live", executionEnabled: 1, login: b.login, server: b.server }),
        mutationClass: "risk_increasing",
        freezeScope: "global",
        inventoryId: "broker_execution_enable",
        mutate: async () => {
          await db.update(schema.brokerConnections).set({ mode: "live", executionEnabled: 1, updatedAt: new Date() }).where(eq(schema.brokerConnections.id, 1));
        },
      });
      if (!result.ok) throw new Error(result.reason ?? "live execution enable refused by the MutationService");
      await addLog(ctx, "BROKER", "success", `FundedNext LIVE execution ENABLED by explicit go-ahead — login ${b.login} · safe sizing ${b.safeRiskPct}% risk/trade (max ${b.maxLotPerTrade} lots), daily guard ${b.dailyGuardPct}%, drawdown guard ${b.maxDrawdownGuardPct}%. Paper account and its risk settings unchanged.`);
      ctx.invalidateQueries();
      return { ok: true, mode: "live" };
    },
  }),

  bridgeSync: defineAction({
    description: "MT5 EA bridge sync (protocol v2.1 — signed responses): the JarvisBridge EA running in the user's MT5 posts the FundedNext account's real balance, equity, margin and open positions here every few seconds, authenticated by a signed, single-use, expiring envelope (HMAC over the canonical payload) bound to the registered device — never by the bare bridge key. This is the only writer of the live broker snapshot. Each request is claimed (bridge_requests) and audited on material transitions; replays are served from the stored outcome.",
    request: z.object({
      auth: bridgeAuthShape,
      login: z.string().max(30).default(""),
      server: z.string().max(120).default(""),
      balance: z.number().min(-1000000).max(100000000),
      equity: z.number().min(-1000000).max(100000000),
      margin: z.number().min(0).max(100000000).default(0),
      freeMargin: z.number().min(-1000000).max(100000000).default(0),
      leverage: z.number().int().min(0).max(10000).default(0),
      positions: z.array(z.object({
        ticket: z.string().max(30), pair: z.string().max(12), direction: z.enum(["buy", "sell"]),
        lotSize: z.number().min(0).max(1000), entryPrice: z.number(), currentPrice: z.number(),
        stopLoss: z.number().nullable().default(null), takeProfit: z.number().nullable().default(null),
        pnl: z.number(), openedAt: z.string().max(40).default(""),
      })).max(200).default([]),
    }),
    response: z.object({ ok: z.literal(true), receivedAt: z.string(), ...bridgeResponseShape }),
    async handler(ctx, args): Promise<{ ok: true; receivedAt: string } & BridgeResponseEnvelope> {
      const authed = await authenticateBridgeRequest(ctx, "bridgeSync", args);
      if (authed.status === "replay") return authed.storedResult as { ok: true; receivedAt: string } & BridgeResponseEnvelope;
      const { auth, ...payload } = args;
      const b = authed.connection;
      const actor = authed.actor;
      const db = ctx.db<typeof schema>();
      const result = { ok: true as const, receivedAt: new Date().toISOString() };
      try {
        const today = todayKey();
        const dayStart = b.dayAnchor === today && b.dayStartEquity > 0 ? b.dayStartEquity : payload.equity;
        const peak = Math.max(b.peakEquity, payload.equity, dayStart);
        // §28 valfix (VAL-H18): snapshot values are stored EXACTLY
        // as signed (no round2) so the bridge_sync_snapshot profile
        // can reconstruct the candidate payload from the updated row
        // and hash-bind it to the sealed proof. Rounding here would
        // make the signed payload unrecoverable from the row and
        // force the profile to accept unbound values. Displays and
        // guards already format/tolerate at 2dp.
        const storedPositions: BrokerLivePosition[] = payload.positions.map((p) => ({
          ticket: p.ticket, pair: p.pair, direction: p.direction, lotSize: p.lotSize,
          entryPrice: p.entryPrice, currentPrice: p.currentPrice,
          stopLoss: p.stopLoss && p.stopLoss > 0 ? p.stopLoss : null, takeProfit: p.takeProfit && p.takeProfit > 0 ? p.takeProfit : null,
          pnl: p.pnl, openedAt: p.openedAt,
        }));
        const material = bridgeSyncIsMaterial(b, storedPositions);
        // §27 FIX-2 (R67-3/F11): snapshot write routes through
        // MutationService (bridge_sync_snapshot, forex scope,
        // bridge-device caller) — under freeze the heartbeat and
        // snapshot do not refresh (a fresh heartbeat is an
        // execution precondition input).
        const syncCaller = bridgeDeviceProof(authed, { inventoryId: "bridge_sync_snapshot", client: rawMutationClient(db) });
        if (!verifyBridgeProofPayload(syncCaller, payload, "bridgeSync")) {
          throw new Error("Bridge sync refused: proof payload binding does not match the sync payload");
        }
        const syncResult = await executeMutation(rawMutationClient(db), {
          actor,
          caller: syncCaller,
          action: "bridge_sync_snapshot",
          entity: "broker_connections",
          entityId: 1,
          beforeJson: JSON.stringify({ balance: b.liveBalance, equity: b.liveEquity }),
          afterJson: JSON.stringify({ balance: round2(payload.balance), equity: round2(payload.equity), requestId: authed.envelope.requestId }),
          mutationClass: "administrative",
          freezeScope: "forex",
          inventoryId: "bridge_sync_snapshot",
          mutate: async () => {
            await db.update(schema.brokerConnections).set({
              liveBalance: payload.balance, liveEquity: payload.equity, liveMargin: payload.margin,
              liveFreeMargin: payload.freeMargin, liveLeverage: payload.leverage || null,
              livePositionsJson: JSON.stringify(storedPositions),
              lastHeartbeatAt: new Date(), dayStartEquity: dayStart, peakEquity: peak, dayAnchor: today, updatedAt: new Date(),
            }).where(eq(schema.brokerConnections.id, 1));
          },
        });
        if (!syncResult.ok) throw new Error(syncResult.reason ?? "bridge sync refused by the MutationService");
        if (material) {
          lastBridgeSyncReceiptMs = Date.now();
          await writeAuditEvent(db, actor, "bridge_sync", "broker_connections", 1,
            { balance: b.liveBalance, equity: b.liveEquity, positionsHash: sha256Hex(b.livePositionsJson), lastHeartbeatAt: b.lastHeartbeatAt ? b.lastHeartbeatAt.toISOString() : null },
            { balance: round2(payload.balance), equity: round2(payload.equity), positionsHash: sha256Hex(JSON.stringify(storedPositions)), lastHeartbeatAt: result.receivedAt, requestId: authed.envelope.requestId });
        }
        const signed = signBridgeResult(b.bridgeKey, "bridgeSync", authed.envelope, result);
        await completeBridgeRequest(db, authed.requestId, signed);
        return signed;
      } catch (e) {
        // Post-acceptance failure: the claim stays as the recoverable
        // record, and a bridge_sync_failed chain event says the accepted
        // operation did not land (the live snapshot is unchanged).
        await failBridgeRequest(db, authed.requestId);
        try {
          await writeAuditEvent(db, actor, "bridge_sync_failed", "broker_connections", 1, null, { requestId: authed.envelope.requestId, reason: (e as Error).message.slice(0, 200) });
        } catch { /* never mask the original failure */ }
        throw e;
      }
    },
  }),

  bridgePollOrders: defineAction({
    description: "MT5 EA bridge order poll (protocol v2.1 — signed responses): returns live-mode broker orders still waiting for execution and marks them sent. Returns an empty list in read-only mode — shadow orders are never handed to the EA. T-12: preconditions (fresh heartbeat, live equity, guards clear, verified, add-on) are re-checked at PICKUP time, not just at queue time — if any fails, pending orders are marked BLOCKED (never sent) and the failure reasons are returned, so an order queued while healthy cannot execute after the bridge goes stale or the guards trip. §17 Task A: signed envelope only; handovers and blocks are audited intent-first (an empty poll writes a claim row only — no chain event).",
    request: z.object({ auth: bridgeAuthShape, login: z.string().max(30).default("") }),
    response: z.object({
      orders: z.array(z.object({
        id: z.number(), pair: z.string(), direction: z.string(), lotSize: z.number(),
        stopLossPrice: z.number().nullable(), takeProfitPrice: z.number().nullable(),
      })),
      blocked: z.boolean().default(false),
      blockReason: z.string().default(""),
      ...bridgeResponseShape,
    }),
    async handler(ctx, args) {
      const authed = await authenticateBridgeRequest(ctx, "bridgePollOrders", args);
      if (authed.status === "replay") return authed.storedResult as { orders: { id: number; pair: string; direction: string; lotSize: number; stopLossPrice: number | null; takeProfitPrice: number | null }[]; blocked: boolean; blockReason: string } & BridgeResponseEnvelope;
      const b = authed.connection;
      const actor = authed.actor;
      const db = ctx.db<typeof schema>();
      try {
        if (b.executionEnabled !== 1 || b.mode !== "live") {
          const result = { orders: [], blocked: false, blockReason: "" };
          const signed = signBridgeResult(b.bridgeKey, "bridgePollOrders", authed.envelope, result);
          await completeBridgeRequest(db, authed.requestId, signed);
          return signed;
        }
        // §23 (R-3): while frozen the EA is handed NOTHING — pending
        // rows stay pending (not marked blocked, not sent) and are
        // re-offered after release. An unreadable freeze state also
        // blocks pickup (fail-closed). The order already SENT to the EA
        // before the freeze can still fill externally (L-D-07); the
        // fill is recorded via bridgeReportExecution, which is itself
        // freeze-gated since §27 F-3 — a frozen report is refused and
        // the order stays pending/sent for a re-report after release.
        try {
          await assertFreezeClearStandalone(rawMutationClient(db), "forex", "bridge_poll_orders");
        } catch (e) {
          const reason = e instanceof Error ? e.message : String(e);
          await addLog(ctx, "BROKER", "warn", `FundedNext MT5 pickup BLOCKED by freeze — pending orders stay pending, not sent: ${reason}`);
          const result = { orders: [], blocked: true, blockReason: `Frozen — ${reason}` };
          const signed = signBridgeResult(b.bridgeKey, "bridgePollOrders", authed.envelope, result);
          await completeBridgeRequest(db, authed.requestId, signed);
          return signed;
        }
        const submission = canSubmitBrokerOrder(b);
        if (!submission.ok) {
          const reason = submission.failed.map((f) => `${f.label}: ${f.detail}`).join(" · ");
          const pending = await db.select().from(schema.brokerOrders).where(eq(schema.brokerOrders.status, "pending")).orderBy(asc(schema.brokerOrders.id)).limit(10);
          await writeAuditEvent(db, actor, "bridge_poll_accepted", "broker_connections", 1, null, { requestId: authed.envelope.requestId, pendingOrderIds: pending.map((o) => o.id) });
          for (const o of pending) {
            await db.update(schema.brokerOrders).set({ status: "blocked", note: `Blocked at EA pickup — ${reason}`, updatedAt: new Date() }).where(eq(schema.brokerOrders.id, o.id));
          }
          await addLog(ctx, "BROKER", "error", `FundedNext MT5 pickup BLOCKED — ${pending.length} pending order(s) blocked, not sent: ${reason}`);
          const result = { orders: [], blocked: true, blockReason: reason };
          await writeAuditEvent(db, actor, "bridge_poll_completed", "broker_connections", 1, null, { requestId: authed.envelope.requestId, blocked: true, blockedOrderIds: pending.map((o) => o.id), blockReason: reason });
          const signed = signBridgeResult(b.bridgeKey, "bridgePollOrders", authed.envelope, result);
          await completeBridgeRequest(db, authed.requestId, signed);
          return signed;
        }
        const pending = await db.select().from(schema.brokerOrders).where(eq(schema.brokerOrders.status, "pending")).orderBy(asc(schema.brokerOrders.id)).limit(10);
        if (pending.length === 0) {
          const result = { orders: [], blocked: false, blockReason: "" };
          const signed = signBridgeResult(b.bridgeKey, "bridgePollOrders", authed.envelope, result);
          await completeBridgeRequest(db, authed.requestId, signed);
          return signed;
        }
        await writeAuditEvent(db, actor, "bridge_poll_accepted", "broker_connections", 1, null, { requestId: authed.envelope.requestId, pendingOrderIds: pending.map((o) => o.id) });
        // §24: the handover (pending → sent) is the risk-increasing
        // write — it hands orders to the EA for live execution. It
        // now lands inside one MutationService transaction with the
        // freeze decision and the audit row (inventoryId
        // "bridge_poll_orders", freezeScope "forex"), closing the
        // check-then-act gap between the freeze check at the top of
        // this handler and the update. The freeze-blocked branch above
        // and the submission-failed branch (pending → blocked, risk-
        // reducing) stay direct. The accepted/completed audit events
        // keep their own BEGIN IMMEDIATE transactions (they cannot be
        // inside the service transaction) and stay outside it; the
        // service row (action "bridge_orders_sent") is the in-txn
        // record of the transition itself.
        const pollCaller = bridgeDeviceProof(authed, { inventoryId: "bridge_poll_orders", client: rawMutationClient(db) });
        if (!verifyBridgeProofPayload(pollCaller, { login: args.login }, "bridgePollOrders")) {
          throw new Error("Bridge poll refused: proof payload binding does not match the poll payload");
        }
        const handover = await executeMutation(rawMutationClient(db), {
          actor,
          // §26 R25-2: the handover carries the bridge-device caller
          // proof (attested by bridgeAuth after the signed-envelope
          // check above). The service admits bridge_device ONLY for
          // bridge_poll_orders and refuses an absent caller here.
          caller: pollCaller,
          action: "bridge_orders_sent",
          entity: "broker_orders",
          entityId: null,
          beforeJson: JSON.stringify({ status: "pending", orderIds: pending.map((o) => o.id) }),
          afterJson: JSON.stringify({ status: "sent", orderIds: pending.map((o) => o.id), requestId: authed.envelope.requestId }),
          mutationClass: "risk_increasing",
          freezeScope: "forex",
          inventoryId: "bridge_poll_orders",
          mutate: async () => {
            for (const o of pending) {
              await db.update(schema.brokerOrders).set({ status: "sent", updatedAt: new Date() }).where(eq(schema.brokerOrders.id, o.id));
            }
          },
          effectCheck: async (tx) => {
            const rows = await tx.execute({ sql: `SELECT COUNT(*) AS n FROM broker_orders WHERE id IN (${pending.map(() => "?").join(",")}) AND status != 'sent'`, args: pending.map((o) => o.id) });
            return ((rows.rows[0] as { n: number } | undefined)?.n ?? 1) === 0;
          },
        });
        if (!handover.ok) {
          // The freeze engaged between the top check and the handover
          // — hand the EA nothing, exactly like the frozen branch
          // above, and complete the claim so the EA can retry.
          const reason = handover.reason ?? "bridge handover refused by the MutationService";
          await addLog(ctx, "BROKER", "warn", `FundedNext MT5 pickup BLOCKED by freeze — pending orders stay pending, not sent: ${reason}`);
          const blockedResult = { orders: [], blocked: true, blockReason: `Frozen — ${reason}` };
          const blockedSigned = signBridgeResult(b.bridgeKey, "bridgePollOrders", authed.envelope, blockedResult);
          await completeBridgeRequest(db, authed.requestId, blockedSigned);
          return blockedSigned;
        }
        const result = {
          orders: pending.map((o) => ({
            id: o.id, pair: o.pair, direction: o.direction, lotSize: o.lotSize,
            stopLossPrice: o.stopLossPrice, takeProfitPrice: o.takeProfitPrice,
          })),
          blocked: false,
          blockReason: "",
        };
        await writeAuditEvent(db, actor, "bridge_poll_completed", "broker_connections", 1, null, { requestId: authed.envelope.requestId, handedOrderIds: pending.map((o) => o.id) });
        const signed = signBridgeResult(b.bridgeKey, "bridgePollOrders", authed.envelope, result);
        await completeBridgeRequest(db, authed.requestId, signed);
        return signed;
      } catch (e) {
        await failBridgeRequest(db, authed.requestId);
        try {
          await writeAuditEvent(db, actor, "bridge_poll_failed", "broker_connections", 1, null, { requestId: authed.envelope.requestId, reason: (e as Error).message.slice(0, 200) });
        } catch { /* never mask the original failure */ }
        throw e;
      }
    },
  }),

  bridgeReportExecution: defineAction({
    description: "MT5 EA bridge execution report (protocol v2.1 — signed responses): the EA reports a filled or failed live order with its MT5 ticket and fill price, closing the loop on a queued broker order. Signed envelope only; the report is audited intent-first, and a replay is served from the stored outcome instead of re-applying.",
    request: z.object({
      auth: bridgeAuthShape,
      orderId: z.number().int().positive(),
      status: z.enum(["filled", "failed"]),
      ticket: z.string().max(30).default(""),
      price: z.number().default(0),
      message: z.string().max(300).default(""),
    }),
    response: z.object({ ok: z.literal(true), ...bridgeResponseShape }),
    async handler(ctx, args): Promise<{ ok: true } & BridgeResponseEnvelope> {
      const authed = await authenticateBridgeRequest(ctx, "bridgeReportExecution", args);
      if (authed.status === "replay") return authed.storedResult as { ok: true } & BridgeResponseEnvelope;
      const { auth, ...payload } = args;
      const actor = authed.actor;
      const db = ctx.db<typeof schema>();
      const result = { ok: true as const };
      try {
        await writeAuditEvent(db, actor, "bridge_report_accepted", "broker_orders", payload.orderId, null, { requestId: auth.requestId, status: payload.status, ticket: payload.ticket });
        // §27 F-3: the fill/failed report is a risk-increasing write
        // (it closes the loop on a staged live order) and now lands
        // inside one MutationService transaction with the freeze
        // decision and the audit row (inventoryId
        // "bridge_report_execution", freezeScope "forex", bridge-device
        // caller). The pending/sent revalidation runs in-transaction
        // (revalidate) AND in the guarded UPDATE — a report for a
        // shadow/blocked/terminal order, or a report while frozen, is
        // refused and the order stays pending/sent for a re-report
        // with a fresh requestId. The accepted/completed audit events
        // keep their own BEGIN IMMEDIATE transactions and stay
        // outside the service transaction; the service row (action
        // "bridge_order_reported") is the in-txn record.
        let beforeRow: { status: string; direction: string; pair: string; lotSize: number; note: string | null } | null = null;
        // §28 fix2b (RT-B05): the minted proof is payload-bound;
        // verify it commits to exactly this report payload
        // (orderId/status/ticket/price) before applying it.
        const reportCaller = bridgeDeviceProof(authed, { inventoryId: "bridge_report_execution", client: rawMutationClient(db) });
        if (!verifyBridgeProofPayload(reportCaller, payload, "bridgeReportExecution")) {
          throw new Error("Bridge execution report refused: proof payload binding does not match the report payload");
        }
        const report = await executeMutation(rawMutationClient(db), {
          actor,
          caller: reportCaller,
          action: "bridge_order_reported",
          entity: "broker_orders",
          entityId: payload.orderId,
          beforeJson: JSON.stringify({ status: "pending/sent", orderId: payload.orderId }),
          afterJson: JSON.stringify({ status: payload.status, orderId: payload.orderId, mt5Ticket: payload.ticket, fillPrice: payload.price > 0 ? payload.price : null, requestId: auth.requestId }),
          mutationClass: "risk_increasing",
          freezeScope: "forex",
          inventoryId: "bridge_report_execution",
          operationId: auth.requestId,
          revalidate: async (tx) => {
            const row = (await tx.execute({ sql: "SELECT status, direction, pair, lot_size, note FROM broker_orders WHERE id = ?", args: [payload.orderId] })).rows[0] as { status: string; direction: string; pair: string; lot_size: number; note: string | null } | undefined;
            if (!row) throw new Error("Broker order not found");
            // §12 P2 (B-06): an execution report may only move an order
            // pending → filled/failed or sent → filled/failed. Shadow orders
            // (read-only mirror, never sent to MT5), blocked orders, and
            // already-terminal orders (filled/failed) are never touched — a
            // report for one is refused, not applied.
            if (row.status !== "pending" && row.status !== "sent") {
              throw new Error(`Broker order ${payload.orderId} is ${row.status} — execution reports only apply to pending or sent orders.`);
            }
            beforeRow = { status: row.status, direction: row.direction, pair: row.pair, lotSize: row.lot_size, note: row.note };
          },
          mutate: async (tx) => {
            const changed = await tx.execute({
              sql: "UPDATE broker_orders SET status = ?, mt5_ticket = ?, fill_price = ?, note = ?, updated_at = ? WHERE id = ? AND status IN ('pending','sent')",
              // §28 valfix (VAL-I04): note is NOT NULL — an empty
              // message (the schema default) with an empty prior note
              // must fall back to "", never null, or the honest fill
              // fails and the order stays sent.
              args: [payload.status, payload.ticket, payload.price > 0 ? payload.price : null, payload.message || beforeRow?.note || "", Date.now(), payload.orderId],
            });
            if (changed.rowsAffected !== 1) throw new Error(`Broker order ${payload.orderId} could not be reported — it is no longer pending or sent.`);
          },
          effectCheck: async (tx) => {
            const row = (await tx.execute({ sql: "SELECT status FROM broker_orders WHERE id = ?", args: [payload.orderId] })).rows[0] as { status: string } | undefined;
            return row?.status === payload.status;
          },
        });
        if (!report.ok) throw new Error(report.reason ?? "Bridge execution report refused by the MutationService");
        const row = beforeRow!;
        await addLog(ctx, "BROKER", payload.status === "filled" ? "trade" : "error", `MT5 ${payload.status.toUpperCase()} — ${row.direction.toUpperCase()} ${row.pair} ${row.lotSize.toFixed(2)} lots${payload.ticket ? ` · ticket ${payload.ticket}` : ""}${payload.price > 0 ? ` @ ${payload.price}` : ""}${payload.message ? ` · ${payload.message}` : ""}`);
        await writeAuditEvent(db, actor, "bridge_report_completed", "broker_orders", payload.orderId, { status: row.status }, { status: payload.status, mt5Ticket: payload.ticket, fillPrice: payload.price > 0 ? payload.price : null, requestId: auth.requestId });
        const signed = signBridgeResult(authed.connection.bridgeKey, "bridgeReportExecution", authed.envelope, result);
        await completeBridgeRequest(db, authed.requestId, signed);
        ctx.invalidateQueries();
        return signed;
      } catch (e) {
        await failBridgeRequest(db, authed.requestId);
        try {
          await writeAuditEvent(db, actor, "bridge_report_failed", "broker_orders", payload.orderId, null, { requestId: auth.requestId, reason: (e as Error).message.slice(0, 200) });
        } catch { /* never mask the original failure */ }
        throw e;
      }
    },
  }),

  /* -------- Home-screen widget placements --------
     The phone's widget picker offers ONE widget for this whole
     workspace (the "Trading Platform" / Forex entry); there is no
     separate Meme Server entry to add, so every placed widget arrives
     as the Forex widget. These actions give each PLACEMENT its own
     server choice instead: the widget registers itself by its host
     placement id on every render, the user picks Forex or Meme Server
     per placement in the app, and the widget honours the saved choice
     on its next refresh. Display state only — no trading data. */

  resolveWidgetPlacement: defineAction({
    description: "Called by a placed home-screen widget with its placement id: registers the placement (or refreshes its last-seen time) and returns the user's saved server choice for it, or null when the widget should follow the entry it was added as.",
    request: z.object({
      instanceId: z.string().trim().min(1).max(128),
      widgetId: z.string().trim().max(64).default(""),
      size: z.string().trim().max(16).default(""),
    }),
    response: widgetPlacementResponse,
    async handler(ctx, args): Promise<z.infer<typeof widgetPlacementResponse>> {
      requireAuthenticated(ctx); // §12 P2: caller authorisation — first statement, before any DB access.
      const db = ctx.db<typeof schema>();
      const now = new Date();
      const existing = (await db.select().from(schema.widgetPlacements).where(eq(schema.widgetPlacements.instanceId, args.instanceId)).limit(1))[0];
      if (!existing) {
        // §28 + fix2b (RT-E03): placement registration is
        // peer-admissible, so it is capped at 24 — ATOMICALLY.
        // The cap check and the insert are one statement, so 32
        // concurrent peer registrations cannot race past the cap
        // (the previous count-check → await audit → insert shape
        // registered all 32). §17 Task C (C-4): gate on audit
        // writability first; the audit event follows the atomic
        // insert and a failed audit deletes the just-registered
        // row, so a registration never lands unaudited and cap
        // losers write no audit row. The refresh path below stays
        // ungated: presence updates must keep working while the
        // audit store is down, or widgets go dark.
        await assertAuditWritable(db);
        const raw = rawMutationClient(db);
        const inserted = await raw.execute({
          sql: `INSERT INTO widget_placements (instance_id, added_as, server, size, created_at, last_seen_at)
                SELECT ?, ?, NULL, ?, ?, ?
                WHERE (SELECT COUNT(*) FROM widget_placements) < 24
                  AND NOT EXISTS (SELECT 1 FROM widget_placements WHERE instance_id = ?)`,
          args: [args.instanceId, args.widgetId, args.size, now.getTime(), now.getTime(), args.instanceId],
        });
        if (inserted.rowsAffected !== 1) {
          // Lost the cap race, or a concurrent registration of the
          // same instanceId landed first (then this is a refresh).
          const raced = (await db.select().from(schema.widgetPlacements).where(eq(schema.widgetPlacements.instanceId, args.instanceId)).limit(1))[0];
          if (raced) return { ok: true, server: raced.server ?? null };
          throw new Error("Too many widget placements registered (24 max) — remove an old widget placement before adding another.");
        }
        try {
          await writeAuditEvent(db, auditActor(ctx).actor, "widget_placement_registered", "widget_placements", null, null, { instanceId: args.instanceId, addedAs: args.widgetId, size: args.size });
        } catch (e) {
          await db.delete(schema.widgetPlacements).where(eq(schema.widgetPlacements.instanceId, args.instanceId));
          throw e;
        }
        return { ok: true, server: null };
      }
      // §28: a refresh may only fill BLANK display fields — knowing an
      // instanceId must not let a peer rewrite another placement's
      // addedAs/size (the server choice was already owner-only).
      await db.update(schema.widgetPlacements).set({
        lastSeenAt: now,
        ...(args.widgetId && !existing.addedAs ? { addedAs: args.widgetId } : {}),
        ...(args.size && !existing.size ? { size: args.size } : {}),
      }).where(eq(schema.widgetPlacements.instanceId, args.instanceId));
      return { ok: true, server: existing.server ?? null };
    },
  }),

  listWidgetPlacements: defineAction({
    description: "Lists every home-screen widget placement that has checked in, with the entry it was added as and the user's saved server choice, so the app can offer a per-widget Forex / Meme Server switch.",
    request: z.object({}),
    response: widgetPlacementListResponse,
    async handler(ctx): Promise<z.infer<typeof widgetPlacementListResponse>> {
      requireAuthenticated(ctx); // §12 P2: caller authorisation — first statement, before any DB access.
      const db = ctx.db<typeof schema>();
      const rows = await db.select().from(schema.widgetPlacements).orderBy(desc(schema.widgetPlacements.lastSeenAt)).limit(12);
      return {
        placements: rows.map((r) => ({
          instanceId: r.instanceId,
          addedAs: r.addedAs,
          size: r.size,
          server: r.server ?? null,
          lastSeenAt: r.lastSeenAt.getTime(),
        })),
      };
    },
  }),

  setWidgetPlacementServer: defineAction({
    description: "Saves which server one placed home-screen widget shows (Forex or Meme Server), or clears the choice so the widget follows the entry it was added as. Display only — no account, position or trading state changes.",
    request: z.object({
      instanceId: z.string().trim().min(1).max(128),
      server: z.enum(["forex", "meme"]).nullable(),
    }),
    response: z.object({ ok: z.literal(true) }),
    async handler(ctx, args): Promise<{ ok: true }> {
      requireOwner(ctx); // §12 P2: caller authorisation — first statement, before any DB access.
      const db = ctx.db<typeof schema>();
      const existing = (await db.select().from(schema.widgetPlacements).where(eq(schema.widgetPlacements.instanceId, args.instanceId)).limit(1))[0];
      if (!existing) {
        throw new Error("That widget hasn't checked in yet — leave it on your home screen until it refreshes (about 5 minutes), then try again.");
      }
      // §17 Task C (C-4): the per-placement server choice is persistent
      // preference state — gate + audit-first (before/after known here).
      await assertAuditWritable(db);
      await writeAuditEvent(db, auditActor(ctx).actor, "widget_placement_server_set", "widget_placements", null, { instanceId: existing.instanceId, server: existing.server }, { instanceId: existing.instanceId, server: args.server });
      const updated = await db.update(schema.widgetPlacements)
        .set({ server: args.server })
        .where(eq(schema.widgetPlacements.instanceId, args.instanceId))
        .returning({ instanceId: schema.widgetPlacements.instanceId });
      if (updated.length === 0) {
        throw new Error("That widget hasn't checked in yet — leave it on your home screen until it refreshes (about 5 minutes), then try again.");
      }
      ctx.invalidateQueries();
      return { ok: true };
    },
  }),
} satisfies ActionsModule;
