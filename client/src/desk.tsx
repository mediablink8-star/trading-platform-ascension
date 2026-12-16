import { useEffect, useMemo, useRef, useState } from "react";
import { AgentAvatar } from "./avatar";
import { PairCoin, PairLogo } from "./pair";
import { BookOpen, Brain, Flame, Grid2x2, History, Pause, Play, RotateCcw } from "lucide-react";

/* Structural shapes matching the dashboard / team action responses. */
export type DeskMarketRow = {
  pair: string; bid: number; ask: number; spread: number;
  changePct: number; decimals: number; history: number[];
};
export type DeskTrade = {
  id: number; agentName: string; pair: string; direction: string; lotSize: number;
  entryPrice: number; closePrice: number | null; currentPrice: number | null;
  pnl: number; closeReason: string | null; openedAt: string; closedAt: string | null;
};
export type DeskThought = {
  id: number; agentName: string; role: string; pair: string; vote: string;
  confidence: number; reasoning: string; source: string; createdAt: string;
};

const money = (n: number) => `${n < 0 ? "-" : ""}$${Math.abs(n).toLocaleString("en-US", { minimumFractionDigits: 2, maximumFractionDigits: 2 })}`;
const signed = (n: number) => `${n >= 0 ? "+" : "-"}$${Math.abs(n).toFixed(2)}`;
const fmt = (n: number, d: number) => n.toFixed(d);
const timeStr = (iso: string) => new Date(iso).toLocaleTimeString("en-GB", { hour12: false });
const relTime = (iso: string) => {
  const s = Math.max(0, Math.round((Date.now() - new Date(iso).getTime()) / 1000));
  if (s < 60) return `${s}s ago`;
  const m = Math.floor(s / 60);
  if (m < 60) return `${m}m ago`;
  return `${Math.floor(m / 60)}h ago`;
};
const sma = (arr: number[], n: number) => {
  const s = arr.slice(-n);
  return s.length ? s.reduce((a, b) => a + b, 0) / s.length : 0;
};
/* Deterministic pseudo-random from a seed — stable per price level so the
   depth ladder doesn't flicker between polls. */
const hash01 = (seed: number) => {
  const x = Math.sin(seed * 127.1 + 311.7) * 43758.5453;
  return x - Math.floor(x);
};

/* ------------------------------------------------------------------ */
/* Candles built from the pair's real live closes (same method as the  */
/* main chart: open = previous close, wicks from the average step).    */
/* ------------------------------------------------------------------ */

type Candle = { o: number; h: number; l: number; c: number };

function buildCandles(history: number[], count = 36): Candle[] {
  const closes = history.slice(-count);
  const diffs = closes.slice(1).map((v, i) => Math.abs(v - closes[i]!));
  const avgStep = diffs.length ? diffs.reduce((a, b) => a + b, 0) / diffs.length : 0;
  const wick = Math.max(avgStep * 0.55, (Math.max(...closes) - Math.min(...closes)) * 0.012);
  return closes.map((c, i) => {
    const o = i === 0 ? c : closes[i - 1]!;
    return { o, c, h: Math.max(o, c) + wick * (0.4 + hash01(c * 997 + i) * 0.6), l: Math.min(o, c) - wick * (0.4 + hash01(c * 613 + i) * 0.6) };
  });
}

function PaneChart({ row, height = 132 }: { row: DeskMarketRow; height?: number }) {
  const candles = useMemo(() => buildCandles(row.history), [row.history]);
  if (candles.length < 2) return <div className="flex items-center justify-center font-mono text-[11px] text-[var(--dim)]" style={{ height }}>Waiting for feed bars…</div>;
  const w = 360, h = height, padR = 44;
  const plotW = w - padR;
  const min = Math.min(...candles.map((c) => c.l));
  const max = Math.max(...candles.map((c) => c.h));
  const range = max - min || 1;
  const y = (v: number) => 6 + (1 - (v - min) / range) * (h - 14);
  const step = plotW / candles.length;
  const bw = Math.max(2.5, step * 0.58);
  const closes = candles.map((c) => c.c);
  const maPath = closes.map((v, i) => `${i === 0 ? "M" : "L"}${(i * step + step / 2).toFixed(1)},${y(v).toFixed(1)}`).join(" ");
  const last = candles[candles.length - 1]!;
  return (
    <svg viewBox={`0 0 ${w} ${h}`} className="w-full" style={{ height }} role="img" aria-label={`${row.pair} candlestick chart`}>
      {[0.25, 0.5, 0.75].map((f) => (
        <g key={f}>
          <line x1={0} x2={plotW} y1={y(min + range * f)} y2={y(min + range * f)} stroke="rgba(255,255,255,0.05)" />
          <text x={plotW + 4} y={y(min + range * f) + 3} fill="#6d6d80" fontSize="8.5" fontFamily="monospace">{fmt(min + range * f, row.decimals)}</text>
        </g>
      ))}
      {candles.map((c, i) => {
        const up = c.c >= c.o;
        const col = up ? "#14F195" : "#fb4d6d";
        const cx = i * step + step / 2;
        return (
          <g key={i} className="candle-in" style={{ animationDelay: `${Math.min(i * 12, 420)}ms` }}>
            <line x1={cx} x2={cx} y1={y(c.h)} y2={y(c.l)} stroke={col} strokeWidth="1" opacity="0.8" />
            <rect x={cx - bw / 2} y={y(Math.max(c.o, c.c))} width={bw} height={Math.max(1.4, Math.abs(y(c.o) - y(c.c)))} fill={col} rx="0.6" />
          </g>
        );
      })}
      <path d={maPath} fill="none" stroke="#AB9FF2" strokeWidth="1.2" opacity="0.75" pathLength={100} className="chart-line" />
      <line x1={0} x2={plotW} y1={y(last.c)} y2={y(last.c)} stroke={last.c >= last.o ? "#14F195" : "#fb4d6d"} strokeDasharray="3 3" opacity="0.6" />
    </svg>
  );
}

/* ------------------------------------------------------------------ */
/* Multi-chart trading desk                                            */
/* ------------------------------------------------------------------ */

export function MultiChartDesk({ market, focusPair, onFocus }: { market: DeskMarketRow[]; focusPair: string; onFocus: (pair: string) => void }) {
  const pairNames = useMemo(() => market.map((m) => m.pair), [market]);
  const [panes, setPanes] = useState<string[]>(() => {
    const seed = [focusPair, "GBP/USD", "USD/JPY", "XAU/USD"].filter((p, i, a) => a.indexOf(p) === i);
    return seed.slice(0, 4);
  });
  const [count, setCount] = useState<1 | 2 | 4>(2);
  useEffect(() => { setPanes((p) => [focusPair, ...p.filter((x) => x !== focusPair)].slice(0, 4)); }, [focusPair]);
  const setPane = (i: number, pair: string) => {
    setPanes((p) => p.map((x, j) => (j === i ? pair : x)));
    onFocus(pair);
  };
  const visible = panes.slice(0, count);
  return (
    <section className="glass overflow-hidden" aria-label="Multi-chart trading desk">
      <div className="flex items-center gap-2 border-b border-[var(--border)] px-3.5 py-2.5">
        <span className="flex h-6 w-6 items-center justify-center rounded-lg bg-[#AB9FF2]/20 text-[var(--accent)]"><Grid2x2 size={13} /></span>
        <p className="text-[11px] font-extrabold tracking-[0.16em]">TRADING DESK · MULTI-CHART</p>
        <div className="ml-auto flex items-center gap-1" role="group" aria-label="Chart layout">
          {([1, 2, 4] as const).map((n) => (
            <button key={n} type="button" onClick={() => setCount(n)} aria-pressed={count === n}
              className={`rounded-full px-2.5 py-1 font-mono text-[10px] font-extrabold ${count === n ? "bg-[#AB9FF2] text-[#17122B]" : "border border-[var(--border)] text-[var(--dim)]"}`}>
              {n} {n === 1 ? "CHART" : "CHARTS"}
            </button>
          ))}
        </div>
      </div>
      <div className={`grid gap-px bg-[var(--border)] ${count === 1 ? "grid-cols-1" : "grid-cols-1 sm:grid-cols-2"}`}>
        {visible.map((pair, i) => {
          const row = market.find((m) => m.pair === pair) ?? market[0];
          if (!row) return null;
          const active = row.pair === focusPair;
          return (
            <div key={`${i}-${row.pair}`} className={`bg-[#0D0D14] p-2.5 ${active ? "shadow-[inset_0_0_0_1px_rgba(171,159,242,0.45)]" : ""}`}>
              <div className="flex items-center gap-2 px-0.5 pb-1.5">
                <PairLogo pair={row.pair} size={24} />
                <label className="sr-only" htmlFor={`pane-pair-${i}`}>Chart {i + 1} pair</label>
                <select id={`pane-pair-${i}`} value={row.pair} onChange={(e) => setPane(i, e.target.value)}
                  className="rounded-lg border border-[var(--border)] bg-[#10101A] px-2 py-1 font-mono text-[11px] font-extrabold outline-none">
                  {pairNames.map((p) => <option key={p} value={p}>{p}</option>)}
                </select>
                <button type="button" onClick={() => onFocus(row.pair)} aria-pressed={active}
                  className={`rounded-full px-2 py-0.5 font-mono text-[9px] font-extrabold ${active ? "bg-[#AB9FF2]/25 text-[#CFC8F7]" : "bg-white/[0.05] text-[var(--dim)]"}`}>
                  {active ? "IN FOCUS" : "FOCUS"}
                </button>
                <span className="ml-auto font-mono text-xs font-extrabold">{fmt(row.bid, row.decimals)}</span>
                <span className={`font-mono text-[11px] font-bold ${row.changePct >= 0 ? "text-[var(--green)]" : "text-[var(--red)]"}`}>{row.changePct >= 0 ? "+" : ""}{row.changePct.toFixed(2)}%</span>
              </div>
              <PaneChart row={row} height={count === 1 ? 190 : 128} />
            </div>
          );
        })}
      </div>
    </section>
  );
}

/* ------------------------------------------------------------------ */
/* Depth of market — indicative ladder modelled around the live quote  */
/* ------------------------------------------------------------------ */

export function DepthLadder({ row }: { row: DeskMarketRow }) {
  const levels = 7;
  const pip = row.pair.includes("JPY") ? 0.01 : row.pair === "XAU/USD" ? 0.1 : 0.0001;
  const mk = (side: "bid" | "ask") => {
    let cum = 0;
    return Array.from({ length: levels }, (_, i) => {
      const off = (i + 1) * (row.spread / levels) * pip * (side === "ask" ? 1 : -1);
      const price = row.bid + (side === "ask" ? row.spread * pip : 0) + off;
      const size = 0.4 + hash01(row.bid * 10000 + i * 17 + (side === "ask" ? 500 : 0)) * 2.6 * (1 - i / (levels + 3));
      cum += size;
      return { price, size, cum };
    });
  };
  const asks = mk("ask").reverse();
  const bids = mk("bid");
  const maxCum = Math.max(asks[0]?.cum ?? 1, bids[bids.length - 1]?.cum ?? 1);
  const rowLine = (l: { price: number; size: number; cum: number }, side: "bid" | "ask") => (
    <div key={`${side}-${l.price.toFixed(6)}`} className="relative flex items-center gap-2 px-2 py-[3px] font-mono text-[11px]">
      <span className={`absolute inset-y-0 right-0 ${side === "ask" ? "bg-[#fb4d6d]/10" : "bg-[#14F195]/10"}`} style={{ width: `${(l.cum / maxCum) * 100}%` }} aria-hidden="true" />
      <span className={`relative w-20 font-bold ${side === "ask" ? "text-[#ff8fa5]" : "text-[#5eead4]"}`}>{fmt(l.price, row.decimals)}</span>
      <span className="relative text-white/80">{l.size.toFixed(2)}M</span>
      <span className="relative ml-auto text-[var(--dim)]">Σ {l.cum.toFixed(2)}M</span>
    </div>
  );
  return (
    <section className="glass overflow-hidden" aria-label={`Depth of market for ${row.pair}`}>
      <div className="flex items-center gap-2 border-b border-[var(--border)] px-3.5 py-2.5">
        <span className="flex h-6 w-6 items-center justify-center rounded-lg bg-[#14F195]/15 text-[var(--green)]"><BookOpen size={13} /></span>
        <PairCoin pair={row.pair} size={20} />
        <p className="text-[11px] font-extrabold tracking-[0.16em]">DEPTH OF MARKET · {row.pair}</p>
        <span className="ml-auto font-mono text-[10px] text-[var(--dim)]">SPREAD {row.spread.toFixed(1)} PIPS</span>
      </div>
      <div className="py-1.5">
        {asks.map((l) => rowLine(l, "ask"))}
        <div className="my-1 flex items-center gap-2 border-y border-[var(--border)] bg-white/[0.03] px-2 py-1 font-mono text-[11px]">
          <span className="font-extrabold text-[#5eead4]">{fmt(row.bid, row.decimals)}</span>
          <span className="text-[var(--dim)]">/</span>
          <span className="font-extrabold text-[#ff8fa5]">{fmt(row.ask, row.decimals)}</span>
          <span className="ml-auto text-[10px] text-[var(--dim)]">LIVE QUOTE</span>
        </div>
        {bids.map((l) => rowLine(l, "bid"))}
      </div>
      <p className="border-t border-[var(--border)] px-3.5 py-2 text-[10.5px] leading-relaxed text-[var(--dim)]">
        Indicative ladder modelled around the live quote and today&apos;s range — spot FX has no central order book, so treat depth as a liquidity sketch, not exchange data.
      </p>
    </section>
  );
}

/* ------------------------------------------------------------------ */
/* Heatmap — every pair × live signals, all from the real feed         */
/* ------------------------------------------------------------------ */

function cellBg(v: number, scale: number) {
  const t = Math.min(1, Math.abs(v) / scale);
  if (v > 0) return `rgba(20,241,149,${0.08 + t * 0.38})`;
  if (v < 0) return `rgba(251,77,109,${0.08 + t * 0.38})`;
  return "rgba(255,255,255,0.03)";
}

export function PairHeatmap({ market, onFocus }: { market: DeskMarketRow[]; onFocus: (pair: string) => void }) {
  const rows = market.map((m) => {
    const fast = sma(m.history, 5), slow = sma(m.history, 20);
    const mom = m.history.length && slow ? ((fast - slow) / slow) * 100 : 0;
    const hi = Math.max(...m.history), lo = Math.min(...m.history);
    const vol = m.bid ? ((hi - lo) / m.bid) * 100 : 0;
    const strength = m.changePct * 0.6 + mom * 2.2;
    return { m, mom, vol, strength };
  });
  return (
    <section className="glass overflow-hidden" aria-label="Pair heatmap">
      <div className="flex items-center gap-2 border-b border-[var(--border)] px-3.5 py-2.5">
        <span className="flex h-6 w-6 items-center justify-center rounded-lg bg-[#fb4d6d]/15 text-[#ff8fa5]"><Flame size={13} /></span>
        <p className="text-[11px] font-extrabold tracking-[0.16em]">HEATMAP · ALL PAIRS</p>
        <span className="ml-auto hidden font-mono text-[10px] text-[var(--dim)] sm:block">TAP A ROW TO FOCUS</span>
      </div>
      <div className="overflow-x-auto no-scrollbar">
        <table className="w-full min-w-[430px] border-collapse font-mono text-[11px]">
          <thead>
            <tr className="text-left text-[10px] tracking-wider text-[var(--dim)]">
              <th className="px-3 py-2 font-bold">PAIR</th>
              <th className="px-2 py-2 font-bold">DAY %</th>
              <th className="px-2 py-2 font-bold">MOMENTUM</th>
              <th className="px-2 py-2 font-bold">RANGE %</th>
              <th className="px-2 py-2 font-bold">SIGNAL HEAT</th>
            </tr>
          </thead>
          <tbody>
            {rows.map(({ m, mom, vol, strength }) => (
              <tr key={m.pair} className="cursor-pointer border-t border-[var(--border)]" onClick={() => onFocus(m.pair)}>
                <td className="px-3 py-2 font-extrabold text-[var(--text)]"><span className="flex items-center gap-2"><PairLogo pair={m.pair} size={26} />{m.pair}</span></td>
                <td className="px-2 py-2 font-bold" style={{ background: cellBg(m.changePct, 0.6) }}>{m.changePct >= 0 ? "+" : ""}{m.changePct.toFixed(2)}%</td>
                <td className="px-2 py-2 font-bold" style={{ background: cellBg(mom, 0.08) }}>{mom >= 0 ? "+" : ""}{mom.toFixed(3)}%</td>
                <td className="px-2 py-2 text-white/75" style={{ background: `rgba(171,159,242,${0.04 + Math.min(0.3, vol * 0.12)})` }}>{vol.toFixed(2)}%</td>
                <td className="px-2 py-2">
                  <span className="flex items-center gap-2">
                    <span className="h-2 w-16 overflow-hidden rounded-full bg-white/[0.07]">
                      <span className="block h-full rounded-full" style={{ width: `${Math.min(100, Math.abs(strength) * 160 + 8)}%`, background: strength >= 0 ? "var(--green)" : "var(--red)" }} />
                    </span>
                    <span className={`font-bold ${strength >= 0 ? "text-[var(--green)]" : "text-[var(--red)]"}`}>{strength >= 0 ? "HOT LONG" : "HOT SHORT"}</span>
                  </span>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
      <p className="border-t border-[var(--border)] px-3.5 py-2 text-[10.5px] text-[var(--dim)]">Momentum = SMA5 vs SMA20 on the live intraday history · Range = today&apos;s high–low as % of price.</p>
    </section>
  );
}

/* ------------------------------------------------------------------ */
/* Day replay — step back through closed trades in order              */
/* ------------------------------------------------------------------ */

export function DayReplay({ trades, startingBalance }: { trades: DeskTrade[]; startingBalance: number }) {
  const todayKey = new Date().toDateString();
  const dayTrades = useMemo(() => {
    const closed = trades.filter((t) => t.closedAt);
    const todays = closed.filter((t) => new Date(t.closedAt!).toDateString() === todayKey);
    const pool = todays.length ? todays : closed;
    return [...pool].sort((a, b) => new Date(a.closedAt!).getTime() - new Date(b.closedAt!).getTime());
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [trades]);
  const isToday = dayTrades.length > 0 && new Date(dayTrades[0]!.closedAt!).toDateString() === todayKey;
  const [idx, setIdx] = useState(0);
  const [playing, setPlaying] = useState(false);
  const [speed, setSpeed] = useState(1);
  const timer = useRef<ReturnType<typeof setInterval> | null>(null);

  useEffect(() => { setIdx(0); setPlaying(false); }, [dayTrades.length]);
  useEffect(() => {
    if (!playing) return;
    timer.current = setInterval(() => {
      setIdx((i) => {
        if (i >= dayTrades.length - 1) { setPlaying(false); return i; }
        return i + 1;
      });
    }, 1400 / speed);
    return () => { if (timer.current) clearInterval(timer.current); };
  }, [playing, speed, dayTrades.length]);

  const cum = useMemo(() => {
    let bal = 0;
    return dayTrades.map((t) => (bal += t.pnl));
  }, [dayTrades]);
  const current = dayTrades[Math.min(idx, Math.max(0, dayTrades.length - 1))] ?? null;
  const shownPnl = dayTrades.length ? cum[Math.min(idx, cum.length - 1)]! : 0;

  const chart = useMemo(() => {
    if (!cum.length) return null;
    const pts = [0, ...cum];
    const w = 360, h = 92, pad = 8;
    const min = Math.min(...pts, 0), max = Math.max(...pts, 0);
    const range = max - min || 1;
    const x = (i: number) => pad + (i / Math.max(pts.length - 1, 1)) * (w - pad * 2);
    const y = (v: number) => 6 + (1 - (v - min) / range) * (h - 12);
    const upto = Math.min(idx + 1, pts.length - 1);
    const line = pts.slice(0, upto + 1).map((v, i) => `${i === 0 ? "M" : "L"}${x(i).toFixed(1)},${y(v).toFixed(1)}`).join(" ");
    return { pts, x, y, line, upto, zeroY: y(0), w, h };
  }, [cum, idx]);

  return (
    <section className="glass overflow-hidden" aria-label="Replay mode — watch the day's trades back">
      <div className="flex items-center gap-2 border-b border-[var(--border)] px-3.5 py-2.5">
        <span className="flex h-6 w-6 items-center justify-center rounded-lg bg-[#AB9FF2]/20 text-[var(--accent)]"><History size={13} /></span>
        <p className="text-[11px] font-extrabold tracking-[0.16em]">REPLAY · {isToday ? "TODAY'S TRADES" : "LATEST SESSION"}</p>
        <span className="ml-auto font-mono text-[10px] text-[var(--dim)]">{dayTrades.length} CLOSED</span>
      </div>
      {dayTrades.length === 0 || !chart || !current ? (
        <p className="px-3.5 py-5 text-sm text-[var(--dim)]">No closed trades to replay yet — once the fleet settles a trade, you can watch the day back here, fill by fill.</p>
      ) : (
        <div className="p-3.5">
          <div className="flex items-end justify-between gap-3">
            <div>
              <p className="font-mono text-[10px] tracking-wider text-[var(--dim)]">RUNNING P&amp;L AT THIS POINT</p>
              <p className={`font-mono text-2xl font-extrabold ${shownPnl >= 0 ? "text-[var(--green)]" : "text-[var(--red)]"}`}>{signed(shownPnl)}</p>
            </div>
            <p className="text-right font-mono text-[10px] leading-relaxed text-[var(--dim)]">
              TRADE {Math.min(idx + 1, dayTrades.length)} / {dayTrades.length}<br />
              BOOK {money(startingBalance + shownPnl)}
            </p>
          </div>
          <svg viewBox={`0 0 ${chart.w} ${chart.h}`} className="mt-2 w-full" style={{ height: 92 }} role="img" aria-label="Cumulative P and L as the replay advances">
            <line x1={0} x2={chart.w} y1={chart.zeroY} y2={chart.zeroY} stroke="rgba(255,255,255,0.12)" strokeDasharray="3 3" />
            <path d={chart.line} fill="none" stroke="#AB9FF2" strokeWidth="2" strokeLinejoin="round" />
            {chart.pts.slice(0, chart.upto + 1).map((v, i) => (
              <circle key={i} cx={chart.x(i)} cy={chart.y(v)} r={i === chart.upto ? 4 : 2.2} fill={v >= 0 ? "#14F195" : "#fb4d6d"} stroke="#0D0D14" strokeWidth="1" />
            ))}
          </svg>
          <div className="mt-1 rounded-xl border border-[var(--border)] bg-black/25 p-2.5">
            <p className="flex flex-wrap items-center gap-x-2 gap-y-1 text-xs">
              <span className={`rounded-full px-2 py-0.5 font-mono text-[10px] font-extrabold ${current.direction === "buy" ? "bg-[var(--green)]/15 text-[var(--green)]" : "bg-[var(--red)]/15 text-[var(--red)]"}`}>{current.direction.toUpperCase()}</span>
              <PairCoin pair={current.pair} size={20} />
              <span className="font-extrabold">{current.pair}</span>
              <span className="font-mono text-[11px] text-[var(--dim)]">{current.lotSize.toFixed(2)} lots · {current.agentName}</span>
              <span className={`ml-auto font-mono text-sm font-extrabold ${current.pnl >= 0 ? "text-[var(--green)]" : "text-[var(--red)]"}`}>{signed(current.pnl)}</span>
            </p>
            <p className="mt-1 font-mono text-[10.5px] leading-relaxed text-[var(--dim)]">
              In {current.entryPrice} → out {current.closePrice ?? "—"}{current.closeReason ? ` · ${current.closeReason}` : ""} · opened {timeStr(current.openedAt)} · closed {current.closedAt ? timeStr(current.closedAt) : "—"}
            </p>
          </div>
          <div className="mt-3 flex flex-wrap items-center gap-2">
            <button type="button" onClick={() => { setIdx(0); setPlaying(false); }} aria-label="Restart replay" className="flex h-9 w-9 items-center justify-center rounded-full border border-[var(--border)] text-[var(--dim)]"><RotateCcw size={14} /></button>
            <button type="button" onClick={() => { if (idx >= dayTrades.length - 1) setIdx(0); setPlaying((p) => !p); }} aria-label={playing ? "Pause replay" : "Play replay"}
              className="btn-primary flex h-9 items-center gap-1.5 rounded-full px-4 font-mono text-[11px] font-extrabold">
              {playing ? <Pause size={13} /> : <Play size={13} />} {playing ? "PAUSE" : "PLAY"}
            </button>
            <label className="sr-only" htmlFor="replay-scrub">Scrub replay position</label>
            <input id="replay-scrub" type="range" min={0} max={Math.max(0, dayTrades.length - 1)} value={Math.min(idx, dayTrades.length - 1)}
              onChange={(e) => { setIdx(Number(e.target.value)); setPlaying(false); }} className="min-w-[110px] flex-1 accent-[#AB9FF2]" />
            <label className="sr-only" htmlFor="replay-speed">Replay speed</label>
            <select id="replay-speed" value={speed} onChange={(e) => setSpeed(Number(e.target.value))} className="rounded-lg border border-[var(--border)] bg-[#10101A] px-2 py-1.5 font-mono text-[11px] font-bold outline-none">
              <option value={1}>1×</option><option value={2}>2×</option><option value={4}>4×</option>
            </select>
          </div>
        </div>
      )}
    </section>
  );
}

/* ------------------------------------------------------------------ */
/* Thought bubbles — the fleet reasoning out loud, live                */
/* ------------------------------------------------------------------ */

export function ThoughtBubbles({ thoughts }: { thoughts: DeskThought[] }) {
  const newest = thoughts[0];
  const stale = !!newest && Date.now() - new Date(newest.createdAt).getTime() > 15 * 60_000;
  return (
    <section className="glass overflow-hidden" aria-label="Agent thought bubbles — live reasoning">
      <div className="flex items-center gap-2 border-b border-[var(--border)] px-3.5 py-2.5">
        <span className="flex h-6 w-6 items-center justify-center rounded-lg bg-[#AB9FF2]/20 text-[var(--accent)]"><Brain size={13} /></span>
        <p className="text-[11px] font-extrabold tracking-[0.16em]">THOUGHT BUBBLES · LIVE REASONING</p>
        {stale && newest ? (
          <span className="ml-auto flex items-center gap-1.5 font-mono text-[10px] font-bold text-[var(--amber)]"><span className="h-1.5 w-1.5 rounded-full bg-[var(--amber)]" /> LAST VOTE {relTime(newest.createdAt).toUpperCase()} — NOT LIVE</span>
        ) : (
          <span className="ml-auto flex items-center gap-1.5 font-mono text-[10px] font-bold text-[var(--green)]"><span className="live-dot h-1.5 w-1.5 rounded-full bg-[var(--green)]" /> STREAMING</span>
        )}
      </div>
      {thoughts.length === 0 ? (
        <p className="px-3.5 py-5 text-sm text-[var(--dim)]">Quiet on the floor — no deliberations yet. When a strategy fires, each agent&apos;s reasoning lands here as it happens.</p>
      ) : (
        <ul className="space-y-2.5 p-3.5">
          {thoughts.slice(0, 8).map((t, i) => {
            const old = Date.now() - new Date(t.createdAt).getTime() > 15 * 60_000;
            return (
            <li key={t.id} className={`flex gap-2.5 ${i % 2 === 1 ? "flex-row-reverse" : ""}`}>
              <span className="mt-1 shrink-0"><AgentAvatar name={t.agentName} role={t.role} status="running" size={34} showStatus={false} /></span>
              <div className={`relative max-w-[86%] rounded-2xl border border-[var(--border)] bg-[#15151F] px-3 py-2.5 ${old ? "opacity-70" : ""} ${i % 2 === 1 ? "rounded-tr-md" : "rounded-tl-md"}`}>
                <span className={`absolute top-3 h-2.5 w-2.5 rotate-45 border-[var(--border)] bg-[#15151F] ${i % 2 === 1 ? "-right-[6px] border-r border-t" : "-left-[6px] border-b border-l"}`} aria-hidden="true" />
                <p className="flex flex-wrap items-center gap-1.5 text-[11px]">
                  <span className="font-extrabold">{t.agentName}</span>
                  <span className="font-mono text-[9px] font-bold tracking-wider text-[var(--accent)]">{t.role.toUpperCase()}</span>
                  <PairCoin pair={t.pair} size={16} />
                  <span className="font-bold">{t.pair}</span>
                  <span className={`rounded-full px-1.5 py-px font-mono text-[9px] font-extrabold ${t.vote === "buy" ? "bg-[var(--green)]/15 text-[var(--green)]" : t.vote === "sell" ? "bg-[var(--red)]/15 text-[var(--red)]" : "bg-white/[0.07] text-[var(--dim)]"}`}>{t.vote.toUpperCase()} · {t.confidence}%</span>
                  <span className={`rounded-full px-1.5 py-px font-mono text-[9px] font-extrabold ${t.source === "nvidia" ? "bg-[#AB9FF2]/20 text-[#CFC8F7]" : "bg-[var(--amber)]/15 text-[var(--amber)]"}`}>{t.source === "nvidia" ? "AI" : "RULES"}</span>
                  <span className="ml-auto flex items-center gap-1 font-mono text-[9px] text-[var(--dim)]">{old && <span className="rounded-full bg-[var(--amber)]/15 px-1 py-px font-extrabold text-[var(--amber)]">STALE</span>}{relTime(t.createdAt)}</span>
                </p>
                <span className="mt-1.5 block h-1 overflow-hidden rounded-full bg-white/[0.07]" aria-hidden="true">
                  <span className="block h-full rounded-full bg-gradient-to-r from-[#AB9FF2] to-[#14F195]" style={{ width: `${Math.max(4, Math.min(100, t.confidence))}%` }} />
                </span>
                <p className="mt-1.5 text-xs leading-relaxed text-[#D8D8E4]">{t.reasoning || "—"}</p>
              </div>
            </li>
            );
          })}
        </ul>
      )}
    </section>
  );
}
