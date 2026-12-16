/**
 * Overshoot circuit breaker (T-07, AT-12, C-8).
 *
 * Every stop close records trigger price, fill price and slippage
 * separately (see execution.ts settlePosition). The overshoot ratio is
 *   |fill - trigger| / |entry - trigger|
 * Trip rule is STRICTLY GREATER: ratio > 0.25 trips the asset scope;
 * equality does not trip (boundary-tested at 0.2499 / 0.2500 / 0.2501).
 * Launch tokens additionally trip when the entry price moved >= 5%
 * against the trade (strictly greater; 4.999% / 5.000% / 5.001%).
 *
 * Escalation (derived from the append-only breaker_trips ledger, never
 * from a mutable counter a reset could clear):
 * - 2 trips in one asset class within a rolling 24h window block the
 *   whole class.
 * - ratio > 1.00 trips platform-wide across both servers.
 * - a trip after a reset escalates one scope level.
 * Rolling counts are computed over the trailing window from committed
 * trip rows; a reset changes blocking state only — the trip ledger is
 * never cleared (C-8/AT-12).
 *
 * Reset: manual only, authorised actor only (owner), requiring the six
 * recorded items from AT-12 including the explicit acknowledgement that
 * a reset is not confirmation the defect is repaired; the reset is an
 * audit event. A platform-level reset additionally requires the recorded
 * evidence review.
 *
 * Thresholds (0.25, 5%, 1.00, 24h, cooling) are PENDING OWNER APPROVAL
 * before AT-12 is scored against them (Rev 2.2 §T-07). The constants
 * below are the proposed values from the specification, recorded as
 * proposed — not approved — and must be replaced by the approved values
 * when the owner decides. Blocking logic itself does not depend on the
 * values being approved: with unapproved thresholds the breaker is
 * enforced at the proposed values and AT-12 remains UNSCORED.
 */
type Db = {
  select: (...args: never[]) => unknown;
  insert: (...args: never[]) => unknown;
  update: (...args: never[]) => unknown;
  delete: (...args: never[]) => unknown;
  batch: (...args: never[]) => Promise<unknown>;
  execute: (...args: never[]) => Promise<unknown>;
};

import type { CallerProofInput } from "./callerProof";

export const BREAKER_OVERSHOOT_RATIO = 0.25;
export const BREAKER_LAUNCH_MOVE_PCT = 5;
export const BREAKER_PLATFORM_RATIO = 1.0;
export const BREAKER_CLASS_WINDOW_MS = 24 * 60 * 60_000;
export const BREAKER_CLASS_TRIP_COUNT = 2;

export type BreakerScope = "asset" | "class" | "platform";

/** |fill - trigger| / |entry - trigger|. Returns null when the stop
 *  distance is zero (no meaningful ratio — never trip on a zero stop). */
export function overshootRatio(entry: number, trigger: number, fill: number): number | null {
  const stopDistance = Math.abs(entry - trigger);
  if (stopDistance <= 0) return null;
  return Math.abs(fill - trigger) / stopDistance;
}

/** Launch-token entry-price move against the trade, in percent. */
export function launchMovePct(entry: number, fill: number, direction: "buy" | "sell"): number {
  if (entry <= 0) return 0;
  const signed = ((fill - entry) / entry) * 100 * (direction === "buy" ? 1 : -1);
  return -signed; // positive = moved against the trade
}

export type TripEvaluation = {
  trips: boolean;
  scope: BreakerScope | null;
  ratio: number | null;
  launchMovePct: number | null;
  reason: string;
};

/** Pure evaluation of one close. `isLaunch` selects the additional
 *  5% entry-move rule. */
export function evaluateTrip(
  entry: number,
  trigger: number,
  fill: number,
  direction: "buy" | "sell",
  isLaunch: boolean,
): TripEvaluation {
  const ratio = overshootRatio(entry, trigger, fill);
  const move = isLaunch ? launchMovePct(entry, fill, direction) : null;
  if (ratio != null && ratio > BREAKER_PLATFORM_RATIO) {
    return { trips: true, scope: "platform", ratio, launchMovePct: move, reason: `overshoot ratio ${ratio.toFixed(4)} exceeds platform threshold ${BREAKER_PLATFORM_RATIO}` };
  }
  if (ratio != null && ratio > BREAKER_OVERSHOOT_RATIO) {
    return { trips: true, scope: "asset", ratio, launchMovePct: move, reason: `overshoot ratio ${ratio.toFixed(4)} exceeds ${BREAKER_OVERSHOOT_RATIO}` };
  }
  if (isLaunch && move != null && move > BREAKER_LAUNCH_MOVE_PCT) {
    return { trips: true, scope: "asset", ratio, launchMovePct: move, reason: `launch entry-price move ${move.toFixed(3)}% exceeds ${BREAKER_LAUNCH_MOVE_PCT}%` };
  }
  return { trips: false, scope: null, ratio, launchMovePct: move, reason: "within limits" };
}

export type TripRow = {
  id: number;
  server: string;
  asset: string;
  assetClass: string;
  scope: string;
  overshootRatio: number | null;
  triggerPrice: number | null;
  fillPrice: number | null;
  trippedAt: Date;
};

/**
 * Blocking state derived from committed trip rows + reset events.
 * `trips` and `resets` are the raw rows (read by the caller from
 * breaker_trips / breaker_resets); this pure function makes the
 * derivation independently testable and oracle-reproducible.
 *
 * Rules:
 * - A platform-scope trip blocks everything until a platform reset
 *   whose createdAt is after the trip.
 * - A class-scope block: >= 2 trips in the same asset class within the
 *   trailing 24h window, unless a class reset after the second trip.
 * - An asset-scope trip blocks that asset until an asset reset after it.
 * - A trip after a reset escalates one scope level: an asset trip that
 *   follows an asset reset for the same asset becomes a class trip; a
 *   class trip that follows a class reset becomes a platform trip.
 *   (Escalation is computed here from trip+reset history, not stored.)
 */
export function deriveBlocking(
  trips: TripRow[],
  resets: { scope: string; server: string | null; asset: string | null; assetClass: string | null; createdAt: Date }[],
  nowMs: number,
): {
  platformBlocked: boolean;
  blockedClasses: string[];
  blockedAssets: string[];
  effectiveScopeByAsset: Map<string, BreakerScope>;
} {
  const sorted = [...trips].sort((a, b) => a.trippedAt.getTime() - b.trippedAt.getTime());
  const resetAfter = (scope: string, tripAt: Date, asset?: string | null, assetClass?: string | null): boolean =>
    resets.some(
      (r) =>
        r.scope === scope &&
        r.createdAt.getTime() > tripAt.getTime() &&
        (asset == null || r.asset === asset || r.asset == null) &&
        (assetClass == null || r.assetClass === assetClass || r.assetClass == null),
    );

  // Escalation: a trip whose scope was already reset for the same target
  // escalates one level.
  const effectiveScope = (t: TripRow): BreakerScope => {
    if (t.scope === "asset" && resetAfter("asset", t.trippedAt, t.asset, t.assetClass)) return "class";
    if (t.scope === "class" && resetAfter("class", t.trippedAt, null, t.assetClass)) return "platform";
    return t.scope as BreakerScope;
  };

  let platformBlocked = false;
  const blockedClasses = new Set<string>();
  const blockedAssets = new Set<string>();
  const effectiveScopeByAsset = new Map<string, BreakerScope>();

  for (const t of sorted) {
    const scope = effectiveScope(t);
    if (scope === "platform") {
      if (!resetAfter("platform", t.trippedAt)) platformBlocked = true;
      effectiveScopeByAsset.set(t.asset, "platform");
      continue;
    }
    if (scope === "class") {
      if (!resetAfter("class", t.trippedAt, null, t.assetClass)) blockedClasses.add(t.assetClass);
      effectiveScopeByAsset.set(t.asset, "class");
      continue;
    }
    if (!resetAfter("asset", t.trippedAt, t.asset, t.assetClass)) blockedAssets.add(t.asset);
    effectiveScopeByAsset.set(t.asset, "asset");
  }

  // Class-window rule: >= 2 trips in one asset class within trailing 24h
  // (any scope) block the class, unless a class reset after the 2nd trip.
  const windowStart = nowMs - BREAKER_CLASS_WINDOW_MS;
  const byClass = new Map<string, TripRow[]>();
  for (const t of sorted) {
    if (t.trippedAt.getTime() >= windowStart) {
      const list = byClass.get(t.assetClass) ?? [];
      list.push(t);
      byClass.set(t.assetClass, list);
    }
  }
  for (const [cls, list] of byClass) {
    if (list.length >= BREAKER_CLASS_TRIP_COUNT) {
      const second = [...list].sort((a, b) => a.trippedAt.getTime() - b.trippedAt.getTime())[1]!;
      if (!resetAfter("class", second.trippedAt, null, cls)) blockedClasses.add(cls);
    }
  }

  return { platformBlocked, blockedClasses: [...blockedClasses], blockedAssets: [...blockedAssets], effectiveScopeByAsset };
}

export type ResetRequest = {
  scope: BreakerScope;
  server: string | null;
  asset: string | null;
  assetClass: string | null;
  actor: string;
  reason: string;
  /** §27 (R26-3): caller proof forwarded to the MutationService
   *  (breaker_reset is owner-only there). The signed envelope
   *  minted by `auth.callerProof(ctx)`; a plain viewer object is
   *  refused at the service boundary. */
  caller?: CallerProofInput;
  /** AT-12 item: the actor explicitly acknowledges a reset is not
   *  confirmation the underlying defect is repaired. */
  defectNotConfirmedAcknowledged: boolean;
  /** AT-12 items: evidence reviewed (platform scope requires this). */
  evidenceReviewed: boolean;
  evidenceSummary: string;
};

export function validateResetRequest(req: ResetRequest): { ok: true } | { ok: false; reason: string } {
  // §12 P2 (B-01): the owner actor is "owner" (human) or "owner:agent"
  // (the owner's Muse agent delegate) — the two strings auditActor()
  // produces for owner authority. Anything else (including the old
  // hardcoded literal arriving from anywhere else) is not owner
  // authority. The caller check itself lives in the action handler
  // (requireOwner, first statement); this validates the attributed actor.
  if (req.actor !== "owner" && req.actor !== "owner:agent") return { ok: false, reason: "breaker reset is owner-only" };
  if (!req.reason || req.reason.trim().length < 10) return { ok: false, reason: "reset requires a recorded reason (min 10 chars)" };
  if (!req.defectNotConfirmedAcknowledged) {
    return { ok: false, reason: "reset requires explicit acknowledgement that a reset is not confirmation the defect is repaired" };
  }
  if (req.scope === "platform" && !req.evidenceReviewed) {
    return { ok: false, reason: "platform-level reset requires the recorded evidence review" };
  }
  return { ok: true };
}

export type { Db };
