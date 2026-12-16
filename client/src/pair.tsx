/* ------------------------------------------------------------------ */
/* Pair identity — every market gets a real mark, the way a wallet     */
/* gives every token a coin icon.                                      */
/*                                                                     */
/* A pair logo is two overlapping coins: the base currency in front,   */
/* the quote currency behind, each in its own brand colour with its    */
/* currency symbol set into the coin. Colours are fixed per currency   */
/* (not derived from the pair string), so EUR is the same blue          */
/* everywhere it appears — EUR/USD, EUR/GBP — and a pair is             */
/* recognisable at a glance in any list, row, card or widget.          */
/* Gold (XAU) gets a metallic gold coin with the Au symbol.            */
/* ------------------------------------------------------------------ */

export type CurrencyInfo = {
  code: string;
  name: string;
  symbol: string;
  from: string;
  to: string;
  ink: string;
};

export const CURRENCIES: Record<string, CurrencyInfo> = {
  EUR: { code: "EUR", name: "Euro", symbol: "€", from: "#5B9BFF", to: "#2B5CE6", ink: "#FFFFFF" },
  GBP: { code: "GBP", name: "Pound Sterling", symbol: "£", from: "#9D8CFF", to: "#6D3DF0", ink: "#FFFFFF" },
  USD: { code: "USD", name: "US Dollar", symbol: "$", from: "#2BD98F", to: "#0E9F6E", ink: "#06281A" },
  JPY: { code: "JPY", name: "Japanese Yen", symbol: "¥", from: "#FF7A93", to: "#E5324F", ink: "#FFFFFF" },
  AUD: { code: "AUD", name: "Australian Dollar", symbol: "A$", from: "#FFC44D", to: "#F08C00", ink: "#3A2400" },
  CHF: { code: "CHF", name: "Swiss Franc", symbol: "Fr", from: "#FF6B5E", to: "#D92D20", ink: "#FFFFFF" },
  CAD: { code: "CAD", name: "Canadian Dollar", symbol: "C$", from: "#FF9E6E", to: "#E8590C", ink: "#FFFFFF" },
  NZD: { code: "NZD", name: "New Zealand Dollar", symbol: "NZ$", from: "#4FE3C1", to: "#0CA678", ink: "#04382B" },
  XAU: { code: "XAU", name: "Gold", symbol: "Au", from: "#FFE08A", to: "#D9A514", ink: "#3A2A00" },
};

const FALLBACK: CurrencyInfo = { code: "???", name: "Currency", symbol: "¤", from: "#B9B4D6", to: "#6E6A8A", ink: "#FFFFFF" };

export function currencyOf(code: string): CurrencyInfo {
  return CURRENCIES[code] ?? { ...FALLBACK, code };
}

export function pairParts(pair: string): { base: CurrencyInfo; quote: CurrencyInfo } {
  const [b = "", q = ""] = pair.split("/");
  return { base: currencyOf(b), quote: currencyOf(q) };
}

/** "Euro · US Dollar" — the pair's full official name. */
export function pairFullName(pair: string): string {
  const { base, quote } = pairParts(pair);
  return `${base.name} · ${quote.name}`;
}

/**
 * The pair's coin mark: base coin in front (with its symbol), quote coin
 * peeking behind. Rendered as one SVG so it stays crisp at any size.
 */
export function PairLogo({ pair, size = 40, className = "" }: { pair: string; size?: number; className?: string }) {
  const { base, quote } = pairParts(pair);
  const gid = `${base.code}-${quote.code}`;
  const baseFont = base.symbol.length > 1 ? 12.5 : 15;
  const quoteFont = quote.symbol.length > 1 ? 9.5 : 11.5;
  return (
    <svg
      width={size}
      height={Math.round(size * 0.84)}
      viewBox="0 0 48 40"
      className={`shrink-0 ${className}`}
      role="img"
      aria-label={`${pair} logo`}
      style={{ filter: "drop-shadow(0 3px 6px rgba(0,0,0,0.4))" }}
    >
      <defs>
        <linearGradient id={`pq-${gid}`} x1="0" y1="0" x2="0.7" y2="1">
          <stop offset="0%" stopColor={quote.from} />
          <stop offset="100%" stopColor={quote.to} />
        </linearGradient>
        <linearGradient id={`pb-${gid}`} x1="0" y1="0" x2="0.7" y2="1">
          <stop offset="0%" stopColor={base.from} />
          <stop offset="100%" stopColor={base.to} />
        </linearGradient>
      </defs>
      {/* Quote coin (behind) */}
      <circle cx="34" cy="20" r="12.5" fill={`url(#pq-${gid})`} stroke="rgba(255,255,255,0.35)" strokeWidth="1" />
      <circle cx="34" cy="20" r="12.5" fill="none" stroke="rgba(0,0,0,0.18)" strokeWidth="3.5" strokeDasharray="0" opacity="0.35" />
      <text x="36.5" y="20" dy="0.36em" textAnchor="middle" fontSize={quoteFont} fontWeight="800" fill={quote.ink} fontFamily="Manrope, system-ui, sans-serif">
        {quote.symbol}
      </text>
      {/* Base coin (front) */}
      <circle cx="16.5" cy="20" r="15" fill={`url(#pb-${gid})`} stroke="rgba(255,255,255,0.45)" strokeWidth="1.1" />
      <ellipse cx="11.5" cy="12.5" rx="7.5" ry="4.6" fill="rgba(255,255,255,0.28)" aria-hidden="true" />
      <circle cx="16.5" cy="20" r="11.6" fill="none" stroke="rgba(255,255,255,0.30)" strokeWidth="0.8" strokeDasharray="2.5 2.2" aria-hidden="true" />
      <text x="16.5" y="20" dy="0.36em" textAnchor="middle" fontSize={baseFont} fontWeight="900" fill={base.ink} fontFamily="Manrope, system-ui, sans-serif">
        {base.symbol}
      </text>
    </svg>
  );
}

/** Compact single-coin mark for tight rows (widget, chips): base coin only.
 *  `bare` drops the symbol glyph — for spots where the coin renders so
 *  small the glyph would be illegible micro-text (home-screen widget
 *  rows); the colour alone carries the identity there, beside the
 *  pair's name in full-size text. */
export function PairCoin({ pair, size = 22, className = "", bare = false }: { pair: string; size?: number; className?: string; bare?: boolean }) {
  const { base } = pairParts(pair);
  const font = base.symbol.length > 1 ? size * 0.34 : size * 0.44;
  return (
    <svg width={size} height={size} viewBox="0 0 32 32" className={`shrink-0 ${className}`} role="img" aria-label={`${pair} logo`}>
      <defs>
        <linearGradient id={`pc-${base.code}`} x1="0" y1="0" x2="0.7" y2="1">
          <stop offset="0%" stopColor={base.from} />
          <stop offset="100%" stopColor={base.to} />
        </linearGradient>
      </defs>
      <circle cx="16" cy="16" r="14.5" fill={`url(#pc-${base.code})`} stroke="rgba(255,255,255,0.4)" strokeWidth="1" />
      <ellipse cx="11" cy="9.5" rx="6" ry="3.6" fill="rgba(255,255,255,0.28)" aria-hidden="true" />
      {!bare && (
        <text x="16" y="16" dy="0.36em" textAnchor="middle" fontSize={font} fontWeight="900" fill={base.ink} fontFamily="Manrope, system-ui, sans-serif">
          {base.symbol}
        </text>
      )}
    </svg>
  );
}
