import { Activity, CalendarRange, Clock3, Landmark, Scale, ShieldCheck } from "lucide-react";
import type { ApiResponse } from "./api";
import { formatPf } from "./metrics";
import type { api } from "./api";

/* Phase 6 — Financial Intelligence.
   One shared, purely presentational panel used by BOTH servers (Forex
   Performance tab and Meme Performance view). Every number arrives from
   the server, computed there from real closed positions only
   (getPerformance / getMemePerformance). This component invents nothing:
   a period, bucket or statistic with no underlying closed trades renders
   an explicit unavailable state instead of a zero that looks like data. */

type Perf = ApiResponse<typeof api, "getPerformance">;
export type FinClassification = Perf["classification"];
export type FinPeriod = Perf["periods"][number];
export type FinBucket = Perf["weekly"][number];
export type FinFrequency = Perf["frequency"];
export type FinMetrics = Perf["metrics"];

const money = (n: number) => `${n < 0 ? "-" : ""}$${Math.abs(n).toLocaleString("en-US", { minimumFractionDigits: 2, maximumFractionDigits: 2 })}`;
const signed = (n: number) => `${n >= 0 ? "+" : "-"}$${Math.abs(n).toFixed(2)}`;
const pnlCls = (n: number) => (n >= 0 ? "text-[var(--green)]" : "text-[var(--red)]");
/* 11D: PF rendering lives in ./metrics — null/undefined/non-finite render
   as "—", never 99 / ∞ / 0. The old `>= 99 ? "∞"` sentinel is deleted. */
const pfText = formatPf;
const holdText = (h: number | null) => {
  if (h == null) return null;
  if (h < 1) return `${Math.round(h * 60)}m avg hold`;
  if (h < 48) return `${h.toFixed(1)}h avg hold`;
  return `${(h / 24).toFixed(1)}d avg hold`;
};

export type FinancialIntelligenceProps = {
  classification: FinClassification;
  realizedPnl: number;
  unrealizedPnl: number;
  combinedPnl: number;
  equityNow: number;
  balanceNow: number;
  openCount: number;
  periods: FinPeriod[];
  weekly: FinBucket[];
  monthly: FinBucket[];
  frequency: FinFrequency;
  metrics: FinMetrics;
};

function Unavailable({ children }: { children: string }) {
  return <p className="rounded-xl border border-dashed border-[var(--border)] px-3 py-2.5 text-xs leading-relaxed text-[var(--dim)]">{children}</p>;
}

export function FinancialIntelligence(p: FinancialIntelligenceProps) {
  const m = p.metrics;
  const hasTrades = m.totalTrades > 0;
  const hold = holdText(p.frequency.avgHoldHours);
  return (
    <div className="space-y-4">
      {/* Classification — paper vs live vs simulated vs verified */}
      <section className="glass p-4" aria-label="What these figures are">
        <p className="flex items-center gap-1.5 text-[11px] font-bold tracking-[0.18em] text-[var(--dim)]"><Landmark size={13} className="text-[var(--accent)]" /> WHAT THESE FIGURES ARE</p>
        <div className="mt-3 grid gap-2 sm:grid-cols-2">
          <div className="rounded-xl border border-[#AB9FF2]/40 bg-[#AB9FF2]/[0.06] p-3">
            <p className="font-mono text-[10px] font-extrabold tracking-widest text-[var(--accent)]">PAPER TRADING — THIS BOOK</p>
            <p className="mt-1 text-xs leading-relaxed text-[var(--dim)]">{p.classification.priceFeed}</p>
          </div>
          <div className="rounded-xl border border-[var(--border)] bg-white/[0.02] p-3">
            <p className="font-mono text-[10px] font-extrabold tracking-widest text-[var(--dim)]">LIVE TRADING — {p.classification.isLiveTrading ? "ENABLED ELSEWHERE" : "NOT COUNTED HERE"}</p>
            <p className="mt-1 text-xs leading-relaxed text-[var(--dim)]">{p.classification.liveDetail}</p>
          </div>
          <div className="rounded-xl border border-[var(--border)] bg-white/[0.02] p-3">
            <p className="font-mono text-[10px] font-extrabold tracking-widest text-[var(--dim)]">SIMULATED PERFORMANCE — SEPARATE</p>
            <p className="mt-1 text-xs leading-relaxed text-[var(--dim)]">{p.classification.backtestType}</p>
          </div>
          <div className={`rounded-xl border p-3 ${p.classification.hasVerifiedForward ? "border-[var(--green)]/40 bg-[var(--green)]/[0.05]" : "border-[var(--border)] bg-white/[0.02]"}`}>
            <p className="flex items-center gap-1 font-mono text-[10px] font-extrabold tracking-widest text-[var(--dim)]"><ShieldCheck size={11} className="text-[var(--green)]" /> VERIFIED FORWARD — {p.classification.hasVerifiedForward ? "ON RECORD" : "UNAVAILABLE"}</p>
            <p className="mt-1 text-xs leading-relaxed text-[var(--dim)]">{p.classification.forwardType}</p>
            <p className="mt-1 font-mono text-[11px] font-bold text-[var(--text)]">{p.classification.verifiedDetail}</p>
          </div>
        </div>
      </section>

      {/* Realized vs unrealized */}
      <section className="glass p-4" aria-label="Realized and unrealized profit and loss">
        <p className="flex items-center gap-1.5 text-[11px] font-bold tracking-[0.18em] text-[var(--dim)]"><Scale size={13} className="text-[var(--accent)]" /> REALIZED vs UNREALIZED P&amp;L</p>
        {!hasTrades && p.openCount === 0 ? (
          <div className="mt-3"><Unavailable>No closed trades and no open positions on this book yet — realized and unrealized P&amp;L are unavailable until a position exists.</Unavailable></div>
        ) : (
          <div className="mt-3 grid grid-cols-2 gap-3 lg:grid-cols-5">
            {[
              { label: "REALIZED P&L", value: hasTrades ? signed(p.realizedPnl) : "—", cls: hasTrades ? pnlCls(p.realizedPnl) : "", hint: hasTrades ? `settled by ${m.totalTrades} closed trade${m.totalTrades === 1 ? "" : "s"}` : "no closed trades yet" },
              { label: "UNREALIZED P&L", value: signed(p.unrealizedPnl), cls: pnlCls(p.unrealizedPnl), hint: p.openCount > 0 ? `floating on ${p.openCount} open position${p.openCount === 1 ? "" : "s"} at live prices` : "no open positions — nothing floating" },
              { label: "COMBINED vs START", value: signed(p.combinedPnl), cls: pnlCls(p.combinedPnl), hint: "equity minus starting balance" },
              { label: "EQUITY NOW", value: money(p.equityNow), cls: "", hint: "cash + floating P&L" },
              { label: "CASH BALANCE", value: money(p.balanceNow), cls: "", hint: "settled cash only" },
            ].map((c) => (
              <div key={c.label} className="rounded-xl border border-[var(--border)] bg-white/[0.02] p-3">
                <p className="font-mono text-[10px] tracking-widest text-[var(--dim)]">{c.label}</p>
                <p className={`mt-1 font-mono text-lg font-extrabold ${c.cls}`}>{c.value}</p>
                <p className="mt-0.5 text-[11px] leading-snug text-[var(--dim)]">{c.hint}</p>
              </div>
            ))}
          </div>
        )}
      </section>

      {/* Full scoreboard */}
      <section className="glass p-4" aria-label="Full performance scoreboard">
        <p className="flex items-center gap-1.5 text-[11px] font-bold tracking-[0.18em] text-[var(--dim)]"><Activity size={13} className="text-[var(--accent)]" /> FULL SCOREBOARD · ALL CLOSED TRADES</p>
        {!hasTrades ? (
          <div className="mt-3"><Unavailable>No closed trades on record — win rate, profit factor, average win / loss and drawdown cannot be computed yet. They appear here automatically as trades settle.</Unavailable></div>
        ) : (
          <div className="mt-3 grid grid-cols-2 gap-3 lg:grid-cols-4">
            {[
              { label: "WINNING TRADES", value: String(m.wins), hint: "closed above entry value" },
              { label: "LOSING TRADES", value: String(m.losses), hint: m.totalTrades - m.wins - m.losses > 0 ? `${m.totalTrades - m.wins - m.losses} closed flat` : "closed below entry value" },
              { label: "WIN RATE", value: `${m.winRate.toFixed(1)}%`, hint: `${m.wins}W / ${m.losses}L of ${m.totalTrades}` },
              { label: "PROFIT FACTOR", value: pfText(m.profitFactor), hint: m.profitFactor == null ? "undefined — no losses yet, or no trades" : "gross wins ÷ gross losses" },
              { label: "AVG WINNING TRADE", value: m.wins > 0 ? money(m.avgWin) : "—", hint: m.wins > 0 ? `largest win ${money(m.largestWin)}` : "no winning trade yet" },
              { label: "AVG LOSING TRADE", value: m.losses > 0 ? money(m.avgLoss) : "—", hint: m.losses > 0 ? `largest loss ${money(m.largestLoss)}` : "no losing trade yet" },
              { label: "GROSS PROFIT / LOSS", value: `${money(m.grossProfit)} / ${money(m.grossLoss)}`, hint: "sum of all wins / all losses" },
              { label: "MAX DRAWDOWN", value: `${m.maxDrawdownPct.toFixed(2)}%`, hint: `${money(m.maxDrawdown)} peak-to-trough on the closed-trade equity path` },
            ].map((c) => (
              <div key={c.label} className="rounded-xl border border-[var(--border)] bg-white/[0.02] p-3">
                <p className="font-mono text-[10px] tracking-widest text-[var(--dim)]">{c.label}</p>
                <p className="mt-1 truncate font-mono text-base font-extrabold">{c.value}</p>
                <p className="mt-0.5 text-[11px] leading-snug text-[var(--dim)]">{c.hint}</p>
              </div>
            ))}
          </div>
        )}
      </section>

      {/* Period performance */}
      <section className="glass p-4" aria-label="Performance by period">
        <p className="flex items-center gap-1.5 text-[11px] font-bold tracking-[0.18em] text-[var(--dim)]"><CalendarRange size={13} className="text-[var(--accent)]" /> PERFORMANCE BY PERIOD · CLOSED TRADES ONLY</p>
        <ul className="mt-2 divide-y divide-[var(--border)]">
          {p.periods.map((per) => (
            <li key={per.key} className="flex flex-wrap items-center gap-x-4 gap-y-1 py-2.5">
              <span className="min-w-[104px] text-sm font-bold">{per.label}</span>
              {per.hasData ? (
                <>
                  <span className="font-mono text-xs text-[var(--dim)]">{per.metrics.totalTrades} trades · {per.metrics.wins}W / {per.metrics.losses}L · {per.metrics.winRate.toFixed(0)}% win · PF {pfText(per.metrics.profitFactor)} · avg win {money(per.metrics.avgWin)} · avg loss {money(per.metrics.avgLoss)} · max DD {per.metrics.maxDrawdownPct.toFixed(1)}%</span>
                  <span className={`ml-auto font-mono text-sm font-bold ${pnlCls(per.metrics.netPnl)}`}>{signed(per.metrics.netPnl)}</span>
                </>
              ) : (
                <span className="font-mono text-xs text-[var(--dim)]">No closed trades in this period — unavailable</span>
              )}
            </li>
          ))}
        </ul>
      </section>

      <div className="grid gap-4 xl:grid-cols-2">
        {/* Weekly */}
        <section className="glass p-4" aria-label="Weekly performance">
          <p className="text-[11px] font-bold tracking-[0.18em] text-[var(--dim)]">WEEKLY PERFORMANCE</p>
          {p.weekly.length === 0 ? (
            <div className="mt-3"><Unavailable>No week contains a closed trade yet — weekly performance is unavailable.</Unavailable></div>
          ) : (
            <ul className="mt-2 divide-y divide-[var(--border)]">
              {[...p.weekly].reverse().map((b) => (
                <li key={b.key} className="flex flex-wrap items-center gap-x-3 gap-y-1 py-2">
                  <span className="min-w-[132px] font-mono text-xs text-[var(--dim)]">{b.label}</span>
                  <span className="font-mono text-[11px] text-[var(--dim)]">{b.trades} trades · {b.winRate.toFixed(0)}% win · PF {pfText(b.profitFactor)}</span>
                  <span className={`ml-auto font-mono text-sm font-bold ${pnlCls(b.pnl)}`}>{signed(b.pnl)}</span>
                </li>
              ))}
            </ul>
          )}
        </section>
        {/* Monthly */}
        <section className="glass p-4" aria-label="Monthly performance">
          <p className="text-[11px] font-bold tracking-[0.18em] text-[var(--dim)]">MONTHLY PERFORMANCE</p>
          {p.monthly.length === 0 ? (
            <div className="mt-3"><Unavailable>No month contains a closed trade yet — monthly performance is unavailable.</Unavailable></div>
          ) : (
            <ul className="mt-2 divide-y divide-[var(--border)]">
              {[...p.monthly].reverse().map((b) => (
                <li key={b.key} className="flex flex-wrap items-center gap-x-3 gap-y-1 py-2">
                  <span className="min-w-[132px] font-mono text-xs text-[var(--dim)]">{b.label}</span>
                  <span className="font-mono text-[11px] text-[var(--dim)]">{b.trades} trades · {b.winRate.toFixed(0)}% win · PF {pfText(b.profitFactor)}</span>
                  <span className={`ml-auto font-mono text-sm font-bold ${pnlCls(b.pnl)}`}>{signed(b.pnl)}</span>
                </li>
              ))}
            </ul>
          )}
        </section>
      </div>

      {/* Trading frequency */}
      <section className="glass p-4" aria-label="Trading frequency">
        <p className="flex items-center gap-1.5 text-[11px] font-bold tracking-[0.18em] text-[var(--dim)]"><Clock3 size={13} className="text-[var(--accent)]" /> TRADING FREQUENCY</p>
        {!hasTrades ? (
          <div className="mt-3"><Unavailable>No closed trades yet — trading frequency is unavailable.</Unavailable></div>
        ) : (
          <div className="mt-3 grid grid-cols-2 gap-3 lg:grid-cols-4">
            {[
              { label: "TRADES / DAY", value: p.frequency.tradesPerDay.toFixed(2), hint: `over ${p.frequency.calendarDays} calendar day${p.frequency.calendarDays === 1 ? "" : "s"} since the first close` },
              { label: "TRADES / WEEK", value: p.frequency.tradesPerWeek.toFixed(2), hint: `${p.frequency.activeDays} active trading day${p.frequency.activeDays === 1 ? "" : "s"}` },
              { label: "TRADES / MONTH", value: p.frequency.tradesPerMonth.toFixed(2), hint: hold ?? "average hold unavailable" },
              { label: "CLOSED · TODAY / WEEK / MONTH", value: `${p.frequency.tradesToday} / ${p.frequency.tradesThisWeek} / ${p.frequency.tradesThisMonth}`, hint: "real closes in each window" },
            ].map((c) => (
              <div key={c.label} className="rounded-xl border border-[var(--border)] bg-white/[0.02] p-3">
                <p className="font-mono text-[10px] tracking-widest text-[var(--dim)]">{c.label}</p>
                <p className="mt-1 font-mono text-lg font-extrabold">{c.value}</p>
                <p className="mt-0.5 text-[11px] leading-snug text-[var(--dim)]">{c.hint}</p>
              </div>
            ))}
          </div>
        )}
      </section>
    </div>
  );
}
