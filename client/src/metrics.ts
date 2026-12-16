/* Shared metric formatters — Remediation §11D (frontend regression).
 *
 * Profit factor / Sharpe / Sortino are NULL when undefined (AT-15:
 * PF is null when gross loss is 0, Sharpe/Sortino null when undefined)
 * and the server now propagates that null to the client. These helpers
 * are the ONLY place a metric becomes display text:
 *   - null / undefined / NaN / ±Infinity  -> "—" (never 0, never 99,
 *     never "∞" — the old `>= 99 ? "∞"` sentinel is deleted)
 *   - a finite number -> toFixed(2), including a genuine 0.00
 *     (all losses, no wins) which is real data, not "no data"
 * Tone helpers return "" (neutral, no colour) for null so an
 * undefined metric is never coloured green or red as if judged. */

export type NullableMetric = number | null | undefined;

export function formatPf(v: NullableMetric): string {
  return typeof v === "number" && Number.isFinite(v) ? v.toFixed(2) : "—";
}

export function formatSharpe(v: NullableMetric): string {
  return typeof v === "number" && Number.isFinite(v) ? v.toFixed(2) : "—";
}

export function formatSortino(v: NullableMetric): string {
  return typeof v === "number" && Number.isFinite(v) ? v.toFixed(2) : "—";
}

/** Green/red tone for a defined metric, neutral ("") when undefined. */
export function pfTone(v: NullableMetric): string {
  if (typeof v !== "number" || !Number.isFinite(v)) return "";
  return v >= 1 ? "text-[var(--green)]" : "text-[var(--red)]";
}

export function sharpeTone(v: NullableMetric): string {
  if (typeof v !== "number" || !Number.isFinite(v)) return "";
  return v >= 0 ? "text-[var(--green)]" : "text-[var(--red)]";
}

/** Criterion check that can never pass on an undefined metric. */
export function meetsPf(v: NullableMetric, threshold: number): boolean {
  return typeof v === "number" && Number.isFinite(v) && v >= threshold;
}

export function meetsSharpe(v: NullableMetric, threshold: number): boolean {
  return typeof v === "number" && Number.isFinite(v) && v > threshold;
}
