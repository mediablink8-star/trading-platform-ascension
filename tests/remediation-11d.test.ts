/**
 * Remediation §11D frontend-regression tests (T-13 in the register's
 * numbering for this session) — Bun 1.3.10, no DB needed.
 *
 * Covers:
 *  - 11D-01..11D-16: client metric formatters (client/src/metrics.ts) —
 *    null/undefined/NaN/±Infinity render as "—", never 0/99/∞, and a
 *    genuine finite 0.00 stays 0.00; tones and criterion checks are
 *    neutral/false on undefined metrics.
 *  - 11D-20..11D-27: server metricsFromPnls (server/src/actions.ts,
 *    newly exported for testability) propagates computeMetrics nulls
 *    for PF/Sharpe/Sortino instead of the old ?? 0 mapping.
 *  - 11D-30..11D-35: isFeedLive (server/src/marketdata.ts) — the
 *    dashboard "LIVE" verdict uses the T-05 120s limit, not 5 min.
 *  - 11D-40..11D-44: static regression guards — no remaining `>= 99`
 *    PF sentinel and no direct `.profitFactor/.sharpe/.sortino.toFixed`
 *    in the client tree (formatters are the only render path).
 *
 * NOT covered here (see the session report): live-browser rendering,
 * visual/mobile layouts, WebSocket-free polling behaviour under a real
 * feed, and the agent-editor vault-ref mutation (needs a live action
 * context). Typecheck (client + server) covers the nullable contract
 * end to end: the zod shapes are nullable, so Perf/Dash types carry
 * `number | null` into every component.
 */
import * as fs from "node:fs";
import * as path from "node:path";
import { formatPf, formatSharpe, formatSortino, pfTone, sharpeTone, meetsPf, meetsSharpe } from "../client/src/metrics";
import { metricsFromPnls } from "../server/src/actions";
import { isFeedLive, FRESHNESS_LIMIT_MS } from "../server/src/marketdata";

const REPO = path.resolve(import.meta.dir, "..");

let passed = 0, failed = 0;
const failures: string[] = [];
function check(id: string, ok: boolean, detail = "") {
  if (ok) { passed++; console.log(`PASS ${id}${detail ? " — " + detail : ""}`); }
  else { failed++; failures.push(id); console.log(`FAIL ${id}${detail ? " — " + detail : ""}`); }
}

/* ---------- Client formatters ---------- */
check("11D-01 null PF renders —", formatPf(null) === "—");
check("11D-02 undefined PF renders —", formatPf(undefined) === "—");
check("11D-03 NaN PF renders —", formatPf(NaN) === "—");
check("11D-04 Infinity PF renders — (never ∞)", formatPf(Infinity) === "—" && formatPf(-Infinity) === "—");
check("11D-05 legacy sentinel 99 is a plain number, never ∞", formatPf(99) === "99.00" && formatPf(150) === "150.00");
check("11D-06 genuine PF 0.00 stays 0.00 (all losses is real data)", formatPf(0) === "0.00");
check("11D-07 finite PF formats to 2dp", formatPf(1.234) === "1.23" && formatPf(2.5) === "2.50");
check("11D-08 null/undefined Sharpe renders —", formatSharpe(null) === "—" && formatSharpe(undefined) === "—" && formatSharpe(NaN) === "—");
check("11D-09 finite Sharpe formats to 2dp", formatSharpe(0.567) === "0.57" && formatSharpe(-1.2) === "-1.20");
check("11D-10 null/undefined Sortino renders —", formatSortino(null) === "—" && formatSortino(undefined) === "—");
check("11D-11 finite Sortino formats to 2dp", formatSortino(1.005) === "1.00" || formatSortino(1.005) === "1.01"); // rounding edge, either is a real number
check("11D-12 PF tone neutral on null, green >=1, red <1", pfTone(null) === "" && pfTone(undefined) === "" && pfTone(1.5).includes("green") && pfTone(0.5).includes("red"));
check("11D-13 Sharpe tone neutral on null, green >=0, red <0", sharpeTone(null) === "" && sharpeTone(0.1).includes("green") && sharpeTone(-0.1).includes("red"));
check("11D-14 meetsPf false on null/undefined, true only on a real value", meetsPf(null, 1.2) === false && meetsPf(undefined, 1.2) === false && meetsPf(1.2, 1.2) === true && meetsPf(1.19, 1.2) === false);
check("11D-15 meetsSharpe false on null, true only above threshold", meetsSharpe(null, 0.5) === false && meetsSharpe(0.5, 0.5) === false && meetsSharpe(0.51, 0.5) === true);
check("11D-16 no formatter ever emits 99/∞/Infinity text", [formatPf(null), formatPf(99), formatSharpe(null), formatSortino(undefined)].every((t) => !/∞|Infinity|99/.test(t) || t === "99.00"));

/* ---------- Server metricsFromPnls null propagation ---------- */
{
  const empty = metricsFromPnls([], 500);
  check("11D-20 zero trades: PF/Sharpe/Sortino are null, not 0", empty.profitFactor === null && empty.sharpe === null && empty.sortino === null);
  check("11D-21 zero trades: counts stay numeric (0)", empty.totalTrades === 0 && empty.netPnl === 0);
  const allWins = metricsFromPnls([10, 20, 5], 500);
  check("11D-22 all wins (no losses): PF is null, never 99/∞", allWins.profitFactor === null);
  check("11D-23 all wins: net P&L is real (+35)", allWins.netPnl === 35);
  const single = metricsFromPnls([10], 500);
  check("11D-24 single trade (fewer than 2 returns): Sharpe is null", single.sharpe === null && single.sortino === null);
  const allLoss = metricsFromPnls([-5, -10], 500);
  check("11D-25 all losses: PF is a real 0.00, not null", allLoss.profitFactor === 0);
  const mixed = metricsFromPnls([10, -5, 10, -5], 500);
  check("11D-26 mixed trades: PF is finite (20/10 = 2)", mixed.profitFactor === 2);
  check("11D-27 mixed trades: Sharpe is a finite number", typeof mixed.sharpe === "number" && Number.isFinite(mixed.sharpe));
}

/* ---------- Feed liveness: T-05 120s, not 5 min ---------- */
{
  const now = Date.now();
  check("11D-30 freshness limit is 120s for forex and meme", FRESHNESS_LIMIT_MS.forex === 120_000 && FRESHNESS_LIMIT_MS.meme === 120_000);
  check("11D-31 quote 60s old is LIVE", isFeedLive(now - 60_000, now, "forex") === true);
  check("11D-32 quote 119s old is LIVE", isFeedLive(now - 119_000, now, "forex") === true);
  check("11D-33 quote 121s old is STALE (old 5-min window would call it LIVE)", isFeedLive(now - 121_000, now, "forex") === false);
  check("11D-34 quote 4 min old is STALE on meme too", isFeedLive(now - 240_000, now, "meme") === false);
  check("11D-35 no fetch timestamp is never LIVE", isFeedLive(0, now, "forex") === false && isFeedLive(-1, now, "meme") === false);
}

/* ---------- Static regression guards over the client tree ---------- */
function codeLines(file: string): string[] {
  const raw = fs.readFileSync(path.join(REPO, file), "utf8");
  // Strip line comments and block comments so a mention in a comment
  // cannot mask (or fake) a real code occurrence.
  return raw
    .replace(/\/\*[\s\S]*?\*\//g, "")
    .split("\n")
    .map((l) => l.replace(/\/\/.*$/, ""));
}
{
  const clientFiles = ["client/src/App.tsx", "client/src/meme.tsx", "client/src/financial-intelligence.tsx", "client/src/office.tsx", "client/src/meme-office.tsx", "client/src/broker.tsx", "client/src/Widget.tsx", "client/src/learning.tsx", "client/src/desk.tsx"];
  const sentinel = />=\s*99\s*\?/;
  const directFixed = /\.(profitFactor|sharpe|sortino)\.toFixed\(/;
  const badSentinel: string[] = [];
  const badFixed: string[] = [];
  for (const f of clientFiles) {
    for (const l of codeLines(f)) {
      if (sentinel.test(l)) badSentinel.push(`${f}: ${l.trim()}`);
      if (directFixed.test(l)) badFixed.push(`${f}: ${l.trim()}`);
    }
  }
  check("11D-40 no >= 99 PF sentinel remains in client code", badSentinel.length === 0, badSentinel.join(" | "));
  check("11D-41 no direct .profitFactor/.sharpe/.sortino.toFixed in client code", badFixed.length === 0, badFixed.join(" | "));
  const metricsSrc = fs.readFileSync(path.join(REPO, "client/src/metrics.ts"), "utf8");
  check("11D-42 shared formatter module exists and is the single render path", /export function formatPf/.test(metricsSrc) && /export function formatSharpe/.test(metricsSrc) && /"—"/.test(metricsSrc));
  const actionsSrc = fs.readFileSync(path.join(REPO, "server/src/actions.ts"), "utf8");
  // Scope the check to the metricsFromPnls body itself: the two remaining
  // `?? 0` sites are deliberate and documented — the backtest_runs DB
  // columns are NOT NULL numerics (metricsJson keeps the nulls), and the
  // optimizer score needs a numeric input. Neither is the display path.
  const adapterBody = actionsSrc.slice(actionsSrc.indexOf("export function metricsFromPnls"), actionsSrc.indexOf("/* ---------------- Financial intelligence"));
  check("11D-43 metricsFromPnls no longer maps undefined PF/Sharpe/Sortino to 0", !/profitFactor: m\.profitFactor \?\? 0/.test(adapterBody) && !/sharpe: m\.sharpe \?\? 0/.test(adapterBody) && !/sortino: m\.sortino \?\? 0/.test(adapterBody));
  check("11D-44 dashboard feed liveness uses isFeedLive, not a 5-min literal", (actionsSrc.match(/isFeedLive\(/g) ?? []).length >= 5 && !/fetchedAt.*5 \* 60_000/.test(actionsSrc));
}

console.log(`\n${passed} passed, ${failed} failed${failures.length ? " — " + failures.join(", ") : ""}`);
if (failed > 0) process.exit(1);
