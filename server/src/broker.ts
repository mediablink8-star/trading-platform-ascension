/**
 * Broker fail-closed gate — Remediation T-12 (REM-17 / Gate B9).
 *
 * FundedNext/MT5 stays READ-ONLY throughout the remediation programme.
 * Live execution is locked behind verification + a fresh EA heartbeat +
 * explicit user go-ahead (setBrokerExecution), and even then every
 * broker order must pass this gate TWICE: once when it is queued
 * (queueBrokerOrder) and again when the EA polls for it
 * (bridgePollOrders). A gate that cannot be evaluated is a BLOCK, never
 * a pass:
 *
 *   - no live equity synced  -> BLOCKED ("guards cannot be verified")
 *   - EA heartbeat stale     -> BLOCKED ("guards cannot be verified")
 *   - daily / drawdown guard -> BLOCKED (as before)
 *
 * The pre-T-12 defect: brokerGuardStatus returned blocked:false when
 * no live equity existed, and bridgePollOrders handed pending orders to
 * the EA with no freshness/guard re-check at pickup time — so an order
 * queued while healthy could still be picked up after the heartbeat
 * went stale or the guards tripped.
 *
 * B9 sizing note: shadow orders are deliberately sized from the
 * FundedNext-safe profile (broker equity x safe risk %, capped by
 * maxLotPerTrade), NOT from the paper position's lots — the shadow
 * shows what WOULD be sent to MT5. The divergence is disclosed on
 * every order (lotSize vs paperLotSize) and in its note; this is
 * explicit acceptance in writing, recorded in the register (decision
 * 28). brokerSafeLot is unchanged from the pre-remediation formula.
 *
 * Heartbeat freshness (2 minutes) is the pre-existing BRIDGE_FRESH_MS
 * engineering parameter, not owner policy. A fresh heartbeat is NOT
 * permission to execute: it is one precondition among several.
 */

export const BRIDGE_FRESH_MS = 2 * 60_000;

export interface BrokerSnapshot {
  liveEquity: number | null;
  liveBalance: number | null;
  dayStartEquity: number;
  peakEquity: number;
  dailyGuardPct: number;
  maxDrawdownGuardPct: number;
  plan: string;
  lastHeartbeatAt: Date | null;
  eaAddonConfirmed: number;
  verifiedAt: Date | null;
  executionEnabled: number;
  mode: string;
  server: string;
  login: string;
}

export interface BrokerGuard {
  dailyLossPct: number;
  drawdownPct: number;
  dailyLossUsd: number;
  drawdownUsd: number;
  blocked: boolean;
  blockReason: string;
}

export function isBridgeFresh(b: Pick<BrokerSnapshot, "lastHeartbeatAt">, nowMs = Date.now()): boolean {
  return b.lastHeartbeatAt != null && nowMs - b.lastHeartbeatAt.getTime() < BRIDGE_FRESH_MS;
}

/** Guard evaluation. FAIL-CLOSED: without a live equity snapshot or
 *  with a stale heartbeat the guards cannot be verified, so the
 *  result is BLOCKED. Callers must treat blocked as "do not queue,
 *  do not hand to the EA, do not enable live execution". */
export function brokerGuardStatus(b: BrokerSnapshot, nowMs = Date.now()): BrokerGuard {
  const eq = b.liveEquity;
  if (eq == null) {
    return { dailyLossPct: 0, drawdownPct: 0, dailyLossUsd: 0, drawdownUsd: 0, blocked: true, blockReason: "No live broker equity synced — FundedNext guards cannot be verified (fail-closed)" };
  }
  if (!isBridgeFresh(b, nowMs)) {
    return { dailyLossPct: 0, drawdownPct: 0, dailyLossUsd: 0, drawdownUsd: 0, blocked: true, blockReason: "EA heartbeat stale — FundedNext guards cannot be verified (fail-closed)" };
  }
  const dailyLossUsd = b.dayStartEquity > 0 ? Math.max(0, b.dayStartEquity - eq) : 0;
  const dailyLossPct = b.dayStartEquity > 0 ? (dailyLossUsd / b.dayStartEquity) * 100 : 0;
  const drawdownUsd = b.peakEquity > 0 ? Math.max(0, b.peakEquity - eq) : 0;
  const drawdownPct = b.peakEquity > 0 ? (drawdownUsd / b.peakEquity) * 100 : 0;
  const reasons: string[] = [];
  if (dailyLossPct >= b.dailyGuardPct) reasons.push(`FundedNext daily guard hit — down ${dailyLossPct.toFixed(2)}% today (guard ${b.dailyGuardPct}%)`);
  if (drawdownPct >= b.maxDrawdownGuardPct) reasons.push(`FundedNext drawdown guard hit — ${drawdownPct.toFixed(2)}% from peak (guard ${b.maxDrawdownGuardPct}%)`);
  const round2 = (n: number) => Math.round(n * 100) / 100;
  return { dailyLossPct: round2(dailyLossPct), drawdownPct: round2(drawdownPct), dailyLossUsd: round2(dailyLossUsd), drawdownUsd: round2(drawdownUsd), blocked: reasons.length > 0, blockReason: reasons.join(" · ") };
}

export interface ExecutionPrecondition {
  label: string;
  ok: boolean;
  detail: string;
}

/** Every precondition that must hold before a broker order may be
 *  submitted (queued as pending) or handed to the EA at poll time.
 *  The list is the single source of truth for setBrokerExecution,
 *  queueBrokerOrder and bridgePollOrders — they must not re-implement
 *  subsets of it. */
export function brokerExecutionPreconditions(b: BrokerSnapshot | null, nowMs = Date.now()): ExecutionPrecondition[] {
  if (!b || !b.server || !b.login) {
    return [{ label: "Connection saved", ok: false, detail: "No FundedNext server / login saved" }];
  }
  const guard = brokerGuardStatus(b, nowMs);
  return [
    { label: "Connection saved", ok: true, detail: `${b.server} · login ${b.login}` },
    { label: "EA add-on confirmed", ok: b.eaAddonConfirmed === 1, detail: b.eaAddonConfirmed === 1 ? "Confirmed" : "Not confirmed — FundedNext forbids EAs without the paid add-on" },
    { label: "Connection verified", ok: !!b.verifiedAt, detail: b.verifiedAt ? `Verified ${b.verifiedAt.toISOString()}` : "Not verified — run the read-only test until the EA's account read verifies" },
    { label: "EA heartbeat fresh", ok: isBridgeFresh(b, nowMs), detail: b.lastHeartbeatAt ? (isBridgeFresh(b, nowMs) ? `Last sync ${b.lastHeartbeatAt.toISOString()} (live)` : `Last sync ${b.lastHeartbeatAt.toISOString()} — stale`) : "No sync received yet" },
    { label: "Live equity present", ok: b.liveEquity != null, detail: b.liveEquity != null ? `Equity $${b.liveEquity.toFixed(2)}` : "No live equity synced — guards cannot be verified" },
    { label: "FundedNext guards clear", ok: !guard.blocked, detail: guard.blocked ? guard.blockReason : `Daily loss ${guard.dailyLossPct}% (guard ${b.dailyGuardPct}%) · drawdown ${guard.drawdownPct}% (guard ${b.maxDrawdownGuardPct}%)` },
    { label: "Live execution enabled", ok: b.executionEnabled === 1 && b.mode === "live", detail: b.executionEnabled === 1 && b.mode === "live" ? "Live mode" : "Read-only mode — orders are shadow-recorded only" },
  ];
}

export function canSubmitBrokerOrder(b: BrokerSnapshot | null, nowMs = Date.now()): { ok: boolean; failed: ExecutionPrecondition[] } {
  const checks = brokerExecutionPreconditions(b, nowMs);
  const failed = checks.filter((c) => !c.ok);
  return { ok: failed.length === 0, failed };
}

/* FundedNext-safe lot: risk % of the BROKER equity (live equity when the
   EA has synced, otherwise the configured account size), divided by the
   stop distance at $10 per pip per 1.0 lot, capped by the broker profile's
   own max lot — never by the paper account's settings. Unchanged formula;
   see the B9 note at the top of this file. */
export function brokerSafeLot(b: Pick<BrokerSnapshot, "liveEquity"> & { accountSize: number; safeRiskPct: number; maxLotPerTrade: number }, stopLossPips: number): number {
  const equity = b.liveEquity != null && b.liveEquity > 0 ? b.liveEquity : b.accountSize;
  const sl = Math.max(5, stopLossPips);
  const lot = (equity * (Math.min(b.safeRiskPct, 1) / 100)) / (sl * 10);
  return Math.min(b.maxLotPerTrade, Math.max(0.01, Math.round(lot * 100) / 100));
}
