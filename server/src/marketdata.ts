/**
 * Market-data provenance + freshness gate (T-05).
 *
 * Every price the engine trades or settles on must carry provenance:
 * source, source timestamp, fetch timestamp. A quote without provenance
 * is inadmissible. Stale, missing, fallback-derived (for entries) or
 * timestamp-mismatched data fails CLOSED — the engine rejects the entry
 * or leaves the position open and retries; it never substitutes another
 * price, and it never settles a close at the entry price.
 *
 * Freshness limits are ENGINEERING parameters (Rev 2.2 §T-05: proven by
 * AT-05, not owner policy):
 * - Forex pair:          120_000 ms (2 min) — the feed refetches at 45s,
 *   so a quote older than 120s means at least two refresh cycles failed.
 * - Established Meme:    120_000 ms.
 * - Launch token:        300_000 ms (5 min) — DexScreener launch tape
 *   refreshes at 120s; a launch price older than 300s is dead.
 *
 * Timestamp-mismatch rule: if the source timestamp is in the future
 * beyond 60s, or moves backwards relative to the previously accepted
 * quote for the same instrument, the instrument is treated as stale.
 * A failed refresh leaves the last admissible quote in place with its
 * ORIGINAL timestamp — the freshness gate, not the error, decides
 * admissibility.
 */

export type QuoteSource = "yahoo" | "fallback-rates" | "dexscreener" | "cache";

export type QuoteProvenance = {
  instrument: string;
  instrumentClass: "forex" | "meme" | "launch";
  price: number;
  /** When the source produced this price (ms epoch). */
  priceAtMs: number;
  /** When this process fetched it (ms epoch). */
  fetchedAtMs: number;
  source: QuoteSource;
};

export const FRESHNESS_LIMIT_MS = {
  forex: 120_000,
  meme: 120_000,
  launch: 300_000,
} as const;

/** Maximum tolerated clock skew / future-dated source timestamp. */
export const TIMESTAMP_SKEW_MS = 60_000;

export type FreshnessVerdict =
  | { ok: true }
  | { ok: false; reason: string };

export function freshnessLimitMs(instrumentClass: "forex" | "meme" | "launch"): number {
  return FRESHNESS_LIMIT_MS[instrumentClass];
}

/** Dashboard / health "feed live" verdict for one cached market fetch.
 *  11D: this is the SAME 120s T-05 limit the entry gate uses — the
 *  dashboards previously used a looser 5-minute window, so quotes 2–5
 *  minutes old were labelled LIVE. `fetchedAtMs` is the fetch
 *  completion time, which for Yahoo is also the source timestamp
 *  (see yahooQuote). `nowMs` is injectable for deterministic tests. */
export function isFeedLive(fetchedAtMs: number, nowMs: number = Date.now(), instrumentClass: "forex" | "meme" = "forex"): boolean {
  return fetchedAtMs > 0 && nowMs - fetchedAtMs < freshnessLimitMs(instrumentClass);
}

/**
 * The T-05 gate. `nowMs` is injectable for deterministic tests.
 * `previousPriceAtMs` is the last accepted source timestamp for the
 * same instrument (null on first sight) — used for the mismatch rule.
 */
export function assertFreshQuote(
  quote: QuoteProvenance | null | undefined,
  opts: {
    nowMs?: number;
    previousPriceAtMs?: number | null;
    /** Entries may never use fallback-derived prices. Closes may use
     *  them only when the caller explicitly allows (settlement path
     *  passes allowFallbackForClose=true and audits it). */
    allowFallback?: boolean;
  } = {},
): FreshnessVerdict {
  const now = opts.nowMs ?? Date.now();
  if (!quote) return { ok: false, reason: "price missing: no quote for instrument" };
  if (!Number.isFinite(quote.price) || quote.price <= 0) {
    return { ok: false, reason: `price invalid for ${quote.instrument}: ${quote.price}` };
  }
  if (!Number.isFinite(quote.priceAtMs) || quote.priceAtMs <= 0 || !Number.isFinite(quote.fetchedAtMs) || quote.fetchedAtMs <= 0) {
    return { ok: false, reason: `price provenance missing for ${quote.instrument}: quote without a source timestamp is inadmissible` };
  }
  if (quote.priceAtMs > now + TIMESTAMP_SKEW_MS) {
    return { ok: false, reason: `source timestamp for ${quote.instrument} is ${Math.round((quote.priceAtMs - now) / 1000)}s in the future — treated as stale` };
  }
  if (opts.previousPriceAtMs != null && quote.priceAtMs < opts.previousPriceAtMs) {
    return { ok: false, reason: `source timestamp for ${quote.instrument} moved backwards — treated as stale` };
  }
  const limit = freshnessLimitMs(quote.instrumentClass);
  const age = now - quote.priceAtMs;
  if (age > limit) {
    return { ok: false, reason: `price stale for ${quote.instrument}: ${Math.round(age / 1000)}s old (limit ${limit / 1000}s, source ${quote.source})` };
  }
  if (quote.source === "fallback-rates" && !opts.allowFallback) {
    return { ok: false, reason: `price for ${quote.instrument} is fallback-derived (open.er-api.com rates), not a live quote — inadmissible for entries` };
  }
  return { ok: true };
}

/** Build a provenance record for a freshly fetched Yahoo quote. The
 *  Yahoo chart API returns no per-quote source timestamp for
 *  regularMarketPrice, so the fetch completion time IS the source
 *  timestamp — recorded honestly as such, never backdated. */
export function yahooQuote(
  instrument: string,
  instrumentClass: "forex" | "meme",
  price: number,
  fetchedAtMs: number = Date.now(),
): QuoteProvenance {
  return { instrument, instrumentClass, price, priceAtMs: fetchedAtMs, fetchedAtMs, source: "yahoo" };
}

/** Provenance for a DexScreener launch price. */
export function dexQuote(
  instrument: string,
  price: number,
  fetchedAtMs: number = Date.now(),
): QuoteProvenance {
  return { instrument, instrumentClass: "launch", price, priceAtMs: fetchedAtMs, fetchedAtMs, source: "dexscreener" };
}

/** Provenance for a fallback-rates derived price (open.er-api.com). */
export function fallbackQuote(
  instrument: string,
  price: number,
  fetchedAtMs: number = Date.now(),
): QuoteProvenance {
  return { instrument, instrumentClass: "forex", price, priceAtMs: fetchedAtMs, fetchedAtMs, source: "fallback-rates" };
}
