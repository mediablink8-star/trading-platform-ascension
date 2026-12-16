/**
 * Instrument table + the ONE authoritative sizing function (T-06).
 *
 * This module is the only place that knows what a pip is worth, what a
 * contract is, and how a requested risk % turns into a position size.
 * Every sizing path in the platform — Forex council, Forex solo, Forex
 * manual, Meme council, Meme manual, Meme launches, and the backtest
 * engine — must call `sizeForRisk` / `sizeMemeForRisk` here. The old
 * functions `sizedLot`, `sizedLotVol` (actions.ts) and `lotForSizing`
 * (backtest) are deleted by this task; any remaining call site is a bug.
 *
 * Mathematics (instrument-correct, Rev 2.2 §T-06):
 * - Forex, USD-quoted pairs (EUR/USD, GBP/USD, AUD/USD, USD/CHF,
 *   USD/CAD, NZD/USD): 1 lot = 100,000 base units; 1 pip = 0.0001 quote;
 *   pip value = 0.0001 x 100,000 = $10.00 per pip per 1.0 lot.
 * - USD/JPY, USD/CHF, USD/CAD: the quote currency is not USD, and the
 *   pair price IS quote-per-USD, so pip value in USD =
 *   contractSize x pipSize / price (USD/JPY: 100,000 x 0.01 / price
 *   = 1000 / price USD per pip per 1.0 lot, ≈ $6.21 at 161). The old
 *   code used $10/pip for JPY too (forensic §4.1: USD/JPY -$32.40
 *   recorded vs ~$20.11 real FX math) — that is the defect fixed here.
 * - EUR/GBP: pip value is £10 per pip per 1.0 lot; converted to USD at
 *   the GBP/USD rate supplied by the caller (the T-05 quote record).
 *   Without a conversion rate the computation fails closed (returns
 *   null), never defaults to $10.
 * - XAU/USD: 1 lot = 100 oz; pip size $0.10; pip value = 100 x 0.10 =
 *   $10.00 per pip per 1.0 lot.
 * - Meme coins: risk is in USD directly. Monetary risk = notional x
 *   stopPct; quantity = notional / entryPrice.
 *
 * Planned stop risk is NEVER a guaranteed maximum realised loss (AT-06):
 * fills can overshoot the stop (see breaker.ts / T-07). The recorded
 * `effectiveRiskUsd` is the monetary risk at the stop, nothing more.
 *
 * Owner decisions NOT made here (PENDING OWNER APPROVAL, never defaulted):
 * R-money / R-pct caps, reduced-risk Case D (default: reject when a cap
 * prevents the requested risk), E1/E2 exposure policies, currency
 * exposure basis + caps. `sizeForRisk` takes caps as explicit arguments
 * so the caller — never this module — owns the policy values.
 */

export type InstrumentClass = "forex" | "meme" | "launch";

export type Instrument = {
  symbol: string; // pair ("EUR/USD") or coin ("PEPE")
  instrumentClass: InstrumentClass;
  pipSize: number; // Forex only; 0 for Meme (percent stops)
  contractSize: number; // base units per 1.0 lot (Forex) / 1 for Meme
  quoteCurrency: string; // "USD", "JPY", "GBP", or the coin itself
  /** How the pip value in USD is derived. */
  pipValueRule: "usd_quote" | "jpy_quote" | "quote_per_usd" | "gbp_quote" | "gold" | "percent";
};

const FOREX_INSTRUMENTS: Instrument[] = [
  { symbol: "EUR/USD", instrumentClass: "forex", pipSize: 0.0001, contractSize: 100000, quoteCurrency: "USD", pipValueRule: "usd_quote" },
  { symbol: "GBP/USD", instrumentClass: "forex", pipSize: 0.0001, contractSize: 100000, quoteCurrency: "USD", pipValueRule: "usd_quote" },
  { symbol: "USD/JPY", instrumentClass: "forex", pipSize: 0.01, contractSize: 100000, quoteCurrency: "JPY", pipValueRule: "jpy_quote" },
  { symbol: "AUD/USD", instrumentClass: "forex", pipSize: 0.0001, contractSize: 100000, quoteCurrency: "USD", pipValueRule: "usd_quote" },
  { symbol: "USD/CHF", instrumentClass: "forex", pipSize: 0.0001, contractSize: 100000, quoteCurrency: "CHF", pipValueRule: "quote_per_usd" },
  { symbol: "USD/CAD", instrumentClass: "forex", pipSize: 0.0001, contractSize: 100000, quoteCurrency: "CAD", pipValueRule: "quote_per_usd" },
  { symbol: "NZD/USD", instrumentClass: "forex", pipSize: 0.0001, contractSize: 100000, quoteCurrency: "USD", pipValueRule: "usd_quote" },
  { symbol: "EUR/GBP", instrumentClass: "forex", pipSize: 0.0001, contractSize: 100000, quoteCurrency: "GBP", pipValueRule: "gbp_quote" },
  { symbol: "XAU/USD", instrumentClass: "forex", pipSize: 0.1, contractSize: 100, quoteCurrency: "USD", pipValueRule: "gold" },
];

export const MEME_COINS = ["DOGE", "SHIB", "PEPE", "BONK", "WIF", "FLOKI"] as const;

export function instrumentFor(symbol: string): Instrument | null {
  const fx = FOREX_INSTRUMENTS.find((i) => i.symbol === symbol);
  if (fx) return fx;
  if ((MEME_COINS as readonly string[]).includes(symbol)) {
    return { symbol, instrumentClass: "meme", pipSize: 0, contractSize: 1, quoteCurrency: "USD", pipValueRule: "percent" };
  }
  return null;
}

/**
 * USD value of one pip move for 1.0 lot (Forex) at the given price.
 * `conversionRate` is the rate that converts the quote currency to USD
 * (GBP/USD for EUR/GBP). Returns null when the value cannot be computed
 * — the caller must fail closed, never substitute $10.
 */
export function pipValueUsd(
  instrument: Instrument,
  price: number,
  conversionRate: number | null = null,
): number | null {
  if (!Number.isFinite(price) || price <= 0) return null;
  switch (instrument.pipValueRule) {
    case "usd_quote":
    case "gold":
      return instrument.contractSize * instrument.pipSize;
    case "jpy_quote":
    case "quote_per_usd":
      return (instrument.contractSize * instrument.pipSize) / price;
    case "gbp_quote": {
      if (conversionRate == null || !Number.isFinite(conversionRate) || conversionRate <= 0) return null;
      return instrument.contractSize * instrument.pipSize * conversionRate;
    }
    case "percent":
      return null; // Meme risk is percent-of-notional, not per-pip.
  }
}

/** Instrument-correct P&L in USD for a Forex position (replaces the flat
 *  $10/pip rule). `conversionRate` as in pipValueUsd. Returns null when
 *  the pip value cannot be computed. */
export function pnlForInstrument(
  instrument: Instrument,
  direction: "buy" | "sell",
  entry: number,
  current: number,
  lotSize: number,
  conversionRate: number | null = null,
): number | null {
  const pipValue = pipValueUsd(instrument, entry, conversionRate);
  if (pipValue == null) return null;
  const pips = ((current - entry) / instrument.pipSize) * (direction === "buy" ? 1 : -1);
  return Math.round(pips * pipValue * lotSize * 100) / 100;
}

export type SizingInput = {
  equity: number;
  riskPct: number; // requested risk, % of equity
  stopDistancePips: number; // effective stop distance in pips (>= configured SL, widened by ATR)
  price: number; // entry price (needed for JPY pip value)
  conversionRate?: number | null; // GBP/USD for EUR/GBP
  maxLot: number; // hard cap per trade (from approved risk settings)
  minLot?: number; // instrument minimum, default 0.01
  agentMaxLot?: number | null; // agent's own configured lot size cap, if any
};

export type SizingResult =
  | {
      ok: true;
      lot: number;
      requestedRiskUsd: number;
      effectiveRiskUsd: number;
      requestedRiskPct: number;
      effectiveRiskPct: number;
      pipValueUsd: number;
      capped: boolean;
    }
  | {
      ok: false;
      reason: string;
      requestedRiskUsd: number;
      requestedRiskPct: number;
      /** The lot the requested risk would need (uncapped), when known. */
      uncappedLot: number | null;
    };

/**
 * The ONLY Forex sizing function. AT-06 rule: when a cap (max lot,
 * agent lot cap, instrument minimum) prevents the requested risk, the
 * order is REJECTED (ok: false) — reduced-risk execution (Case D) is
 * disabled unless the caller passes `allowReducedRisk: true` with an
 * explicit owner approval recorded by the caller. This function never
 * silently sizes down.
 */
export function sizeForRisk(
  instrument: Instrument,
  input: SizingInput,
  opts: { allowReducedRisk?: boolean } = {},
): SizingResult {
  const requestedRiskUsd = (input.equity * input.riskPct) / 100;
  if (!Number.isFinite(input.equity) || input.equity <= 0) {
    return { ok: false, reason: "equity unavailable for sizing", requestedRiskUsd, requestedRiskPct: input.riskPct, uncappedLot: null };
  }
  if (input.stopDistancePips <= 0) {
    return { ok: false, reason: "stop distance must be positive", requestedRiskUsd, requestedRiskPct: input.riskPct, uncappedLot: null };
  }
  const pipValue = pipValueUsd(instrument, input.price, input.conversionRate ?? null);
  if (pipValue == null || pipValue <= 0) {
    return { ok: false, reason: `pip value unavailable for ${instrument.symbol} (conversion rate missing)`, requestedRiskUsd, requestedRiskPct: input.riskPct, uncappedLot: null };
  }
  const uncappedLot = requestedRiskUsd / (input.stopDistancePips * pipValue);
  const cap = Math.min(input.maxLot, input.agentMaxLot ?? input.maxLot);
  const minLot = input.minLot ?? 0.01;
  if (uncappedLot > cap) {
    if (!opts.allowReducedRisk) {
      return {
        ok: false,
        reason: `requested risk $${requestedRiskUsd.toFixed(2)} needs ${uncappedLot.toFixed(2)} lots, above the ${cap.toFixed(2)}-lot cap — order rejected (reduced-risk execution not approved)`,
        requestedRiskUsd,
        requestedRiskPct: input.riskPct,
        uncappedLot: Math.round(uncappedLot * 100) / 100,
      };
    }
    // Case D (owner-approved only): size at the cap and record the
    // ACTUAL lower effective risk. The caller must audit this.
    const lot = Math.floor(cap * 100) / 100;
    const effectiveRiskUsd = Math.round(lot * input.stopDistancePips * pipValue * 100) / 100;
    return {
      ok: true,
      lot,
      requestedRiskUsd: Math.round(requestedRiskUsd * 100) / 100,
      effectiveRiskUsd,
      requestedRiskPct: input.riskPct,
      effectiveRiskPct: Math.round((effectiveRiskUsd / input.equity) * 10000) / 100,
      pipValueUsd: pipValue,
      capped: true as const,
    };
  }
  if (uncappedLot < minLot) {
    return { ok: false, reason: `requested risk needs ${uncappedLot.toFixed(4)} lots, below the ${minLot} instrument minimum`, requestedRiskUsd, requestedRiskPct: input.riskPct, uncappedLot: Math.round(uncappedLot * 10000) / 10000 };
  }
  const lot = Math.floor(uncappedLot * 100) / 100;
  if (lot < minLot) {
    return { ok: false, reason: `rounded lot ${lot} below the ${minLot} instrument minimum`, requestedRiskUsd, requestedRiskPct: input.riskPct, uncappedLot: Math.round(uncappedLot * 100) / 100 };
  }
  const effectiveRiskUsd = Math.round(lot * input.stopDistancePips * pipValue * 100) / 100;
  return {
    ok: true,
    lot,
    requestedRiskUsd: Math.round(requestedRiskUsd * 100) / 100,
    effectiveRiskUsd,
    requestedRiskPct: input.riskPct,
    effectiveRiskPct: Math.round((effectiveRiskUsd / input.equity) * 10000) / 100,
    pipValueUsd: pipValue,
    capped: false,
  };
}

export type MemeSizingInput = {
  equity: number;
  riskPct: number; // requested risk, % of equity
  stopPct: number; // stop distance as % of entry (8 established, 15 launch)
  maxNotionalUsd: number; // hard cap per position
  entryPrice: number;
};

export type MemeSizingResult =
  | {
      ok: true;
      notionalUsd: number;
      quantity: number;
      requestedRiskUsd: number;
      effectiveRiskUsd: number;
      requestedRiskPct: number;
      effectiveRiskPct: number;
      capped: boolean;
    }
  | { ok: false; reason: string; requestedRiskUsd: number; requestedRiskPct: number };

/** The ONLY Meme sizing function. Monetary risk = notional x stopPct.
 *  Same AT-06 rule as Forex: a cap that prevents the requested risk
 *  rejects the order unless Case D reduced-risk execution is explicitly
 *  owner-approved (caller passes allowReducedRisk with the approval
 *  recorded). */
export function sizeMemeForRisk(
  input: MemeSizingInput,
  opts: { allowReducedRisk?: boolean } = {},
): MemeSizingResult {
  const requestedRiskUsd = (input.equity * input.riskPct) / 100;
  if (!Number.isFinite(input.equity) || input.equity <= 0) {
    return { ok: false, reason: "equity unavailable for sizing", requestedRiskUsd, requestedRiskPct: input.riskPct };
  }
  if (input.stopPct <= 0 || input.entryPrice <= 0) {
    return { ok: false, reason: "stop percent / entry price invalid", requestedRiskUsd, requestedRiskPct: input.riskPct };
  }
  const uncappedNotional = requestedRiskUsd / (input.stopPct / 100);
  if (uncappedNotional > input.maxNotionalUsd) {
    if (!opts.allowReducedRisk) {
      return {
        ok: false,
        reason: `requested risk $${requestedRiskUsd.toFixed(2)} needs $${uncappedNotional.toFixed(2)} notional, above the $${input.maxNotionalUsd} cap — order rejected (reduced-risk execution not approved)`,
        requestedRiskUsd,
        requestedRiskPct: input.riskPct,
      };
    }
    const notionalUsd = Math.round(input.maxNotionalUsd * 100) / 100;
    const effectiveRiskUsd = Math.round(notionalUsd * (input.stopPct / 100) * 100) / 100;
    return {
      ok: true,
      notionalUsd,
      quantity: notionalUsd / input.entryPrice,
      requestedRiskUsd: Math.round(requestedRiskUsd * 100) / 100,
      effectiveRiskUsd,
      requestedRiskPct: input.riskPct,
      effectiveRiskPct: Math.round((effectiveRiskUsd / input.equity) * 10000) / 100,
      capped: true,
    };
  }
  const notionalUsd = Math.round(uncappedNotional * 100) / 100;
  const effectiveRiskUsd = Math.round(notionalUsd * (input.stopPct / 100) * 100) / 100;
  return {
    ok: true,
    notionalUsd,
    quantity: notionalUsd / input.entryPrice,
    requestedRiskUsd: Math.round(requestedRiskUsd * 100) / 100,
    effectiveRiskUsd,
    requestedRiskPct: input.riskPct,
    effectiveRiskPct: Math.round((effectiveRiskUsd / input.equity) * 10000) / 100,
    capped: false,
  };
}
