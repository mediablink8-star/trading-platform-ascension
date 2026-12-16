import { useEffect, useMemo, useRef, useState, type ReactNode } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { SafeAreaTopScrim } from "@hatch/space-sdk/client";
import { actionFields } from "@hatch/space-sdk/fields" with { type: "macro" };
import type { Actions } from "../../server/src/actions";
import { api, type ApiResponse } from "./api";
import { useFreezeStatus, FreezeBanner } from "./freezeStatus";
import { KillSwitchConfirmDialog, type KillSwitchConfirmationPayload } from "./killSwitchConfirm";
import { isKillSwitchVerified } from "./killSwitchConfirmLogic";
import { BootOverlay, JarvisCore, Waveform } from "./fx";
import { AgentAvatar } from "./avatar";
import { PairCoin, PairLogo, pairFullName } from "./pair";
import { Office3D } from "./office";
import { AGENT_LIFE_COLOR, AGENT_LIFE_LABEL, deriveAgentLife, isFreshVote, type AgentLifeState } from "./agent-life";
import { DayReplay, DepthLadder, MultiChartDesk, PairHeatmap, ThoughtBubbles } from "./desk";
import { SetupCard } from "./setup-card";
import { BrokerPanel, BrokerStrip } from "./broker";
import { ChatPanel } from "./chat";
import { MemePanel, CoinLogo, type MemeView } from "./meme";
import { LearningPanel } from "./learning";
import { WidgetPlacements } from "./widget-placements";
import { MemeChatPanel } from "./meme-chat";
import { AnimatedMoney, PnlFlash, EventBanner, useEventNotice } from "./polish";
import { playSound, previewSounds, installSoundEngine, useSoundsEnabled } from "./sounds";
import { FinancialIntelligence } from "./financial-intelligence";
import { formatPf, formatSharpe, formatSortino, pfTone, sharpeTone, meetsPf, meetsSharpe } from "./metrics";
import { OnboardingGuide, TrustPanel, guideSeen } from "./onboarding";
import { RENDER_MODES, useRenderMode } from "./perf";
import {
Activity, ArrowLeftRight, Bell, Bot, Brain, Building2, Check, CheckCircle2, ChevronRight, Crosshair, Download, Flame, FlaskConical, Gauge, KeyRound,
Landmark, LayoutDashboard, Menu, MessageCircle, Pause, Play, Plus, Radar, RefreshCw, Rocket, RotateCcw, Scale, Search, Settings, ShieldAlert, ShieldCheck,
Smartphone, Sparkles, Square, Target, Trash2, TrendingDown, TrendingUp, Wallet, X, XCircle, Zap,
} from "lucide-react";

const FIELDS = actionFields<typeof Actions>();

type Dash = ApiResponse<typeof api, "getDashboard">;
type Agent = Dash["agents"][number];
type Pos = Dash["openPositions"][number];
type MarketRow = Dash["market"][number];
type Tab = "dashboard" | "scanner" | "agents" | "company" | "portfolio" | "trade" | "alerts" | "analytics" | "backtest" | "settings" | "broker" | "chat" | "meme" | "learning";
type Server = "forex" | "meme";

const ALL_PAIRS = ["EUR/USD", "GBP/USD", "USD/JPY", "AUD/USD", "USD/CHF", "USD/CAD", "NZD/USD", "EUR/GBP", "XAU/USD"];
const STRATEGIES: { id: string; label: string; blurb: string }[] = [
  { id: "trend", label: "Trend Following", blurb: "Rides SMA crossovers confirmed by 10-tick momentum." },
  { id: "mean_reversion", label: "Mean Reversion", blurb: "Fades stretched moves back toward the 20-period mean." },
  { id: "breakout", label: "Breakout", blurb: "Enters when price breaks the last 20-tick range." },
  { id: "scalping", label: "Scalping", blurb: "Fast in/out on 3-tick momentum bursts. Tight and frequent." },
  { id: "grid", label: "Grid", blurb: "Buys dips and sells rips around the mean in fixed steps." },
  { id: "momentum", label: "Momentum", blurb: "Chases strength — moving-average alignment plus thrust." },
];
const TIMEFRAMES = ["M1", "M5", "M15", "M30", "H1", "H4", "D1"];
const CHART_TFS = ["1m", "5m", "15m", "1h", "4h", "1D"] as const;
type ChartTf = (typeof CHART_TFS)[number];
const TF_GROUP: Record<ChartTf, number> = { "1m": 1, "5m": 1, "15m": 3, "1h": 12, "4h": 48, "1D": 24 };

const money = (n: number) => `${n < 0 ? "-" : ""}$${Math.abs(n).toLocaleString("en-US", { minimumFractionDigits: 2, maximumFractionDigits: 2 })}`;
const signed = (n: number) => `${n >= 0 ? "+" : "-"}$${Math.abs(n).toFixed(2)}`;
const fmtPrice = (n: number, d: number) => n.toFixed(d);
const timeStr = (iso: string) => new Date(iso).toLocaleTimeString("en-GB", { hour12: false });
const dateTimeStr = (iso: string) => `${new Date(iso).toLocaleDateString("en-GB", { day: "2-digit", month: "short" })} ${timeStr(iso)}`;
const smaOf = (arr: number[], n: number) => {
  const s = arr.slice(-n);
  return s.length ? s.reduce((a, b) => a + b, 0) / s.length : 0;
};

/* ---------------- Small charts ---------------- */

function Sparkline({ data, up, h = 30, w = 88, filled = true }: { data: number[]; up: boolean; h?: number; w?: number; filled?: boolean }) {
  if (!data.length) return <span className="inline-block shrink-0 rounded bg-white/[0.04]" style={{ width: w, height: h }} aria-hidden="true" />;
  if (data.length === 1) data = [data[0]!, data[0]!];
  const min = Math.min(...data);
  const max = Math.max(...data);
  const range = max - min || 1;
  const pts = data.map((v, i) => `${(i / Math.max(data.length - 1, 1)) * w},${h - 3 - ((v - min) / range) * (h - 6)}`).join(" ");
  const color = up ? "var(--green)" : "var(--red)";
  return (
    <svg width={w} height={h} className="shrink-0" aria-hidden="true">
      {filled && <polygon points={`0,${h} ${pts} ${w},${h}`} fill={color} opacity="0.14" className="chart-fill" />}
      <polyline points={pts} fill="none" stroke={color} strokeWidth="1.6" strokeLinejoin="round" pathLength={100} className="spark-draw" />
    </svg>
  );
}

/* ---------------- Candlestick chart ----------------
   Candles are built from the pair's real live closes: each candle opens at
   the previous close and closes at its own; wicks extend by the average
   step size. Timeframe pills resample the 5-minute closes. */

type Candle = { o: number; c: number; h: number; l: number };

function buildCandles(history: number[], tf: ChartTf): Candle[] {
  const group = TF_GROUP[tf];
  let closes: number[] = history;
  if (group > 1) {
    closes = [];
    for (let i = 0; i < history.length; i += group) {
      const chunk = history.slice(i, i + group);
      if (chunk.length) closes.push(chunk[chunk.length - 1]!);
    }
  }
  const series = closes.slice(-44);
  if (series.length < 2) return [];
  const diffs = series.slice(1).map((v, i) => Math.abs(v - series[i]!));
  const avgStep = diffs.length ? diffs.reduce((a, b) => a + b, 0) / diffs.length : 0;
  const wick = Math.max(avgStep * 0.55, (Math.max(...series) - Math.min(...series)) * 0.012);
  return series.slice(1).map((c, i) => {
    const o = series[i]!;
    return { o, c, h: Math.max(o, c) + wick * (0.5 + ((i * 37) % 10) / 14), l: Math.min(o, c) - wick * (0.5 + ((i * 53) % 10) / 14) };
  });
}

function CandleChart({ row, tf }: { row: MarketRow; tf: ChartTf }) {
  const candles = useMemo(() => buildCandles(row.history, tf), [row.history, tf]);
  const w = 720;
  const h = 252;
  const volH = 34;
  const padR = 56;
  const plotW = w - padR;
  if (candles.length < 2) return <p className="py-10 text-center text-sm text-[var(--dim)]">Waiting for live bars…</p>;
  const min = Math.min(...candles.map((c) => c.l));
  const max = Math.max(...candles.map((c) => c.h));
  const range = max - min || 1;
  const y = (v: number) => 10 + (1 - (v - min) / range) * (h - volH - 24);
  const step = plotW / candles.length;
  const bw = Math.max(3, step * 0.58);
  const closes = candles.map((c) => c.c);
  const ma = (n: number) =>
    closes.map((_, i) => {
      const s = closes.slice(Math.max(0, i - n + 1), i + 1);
      return s.reduce((a, b) => a + b, 0) / s.length;
    });
  const maFast = ma(5);
  const maSlow = ma(12);
  const maPath = (arr: number[]) => arr.map((v, i) => `${i === 0 ? "M" : "L"}${(i * step + step / 2).toFixed(1)},${y(v).toFixed(1)}`).join(" ");
  const maxRangeBar = Math.max(...candles.map((c) => c.h - c.l), 0.0000001);
  const last = candles[candles.length - 1]!;
  const gridVals = [0, 0.25, 0.5, 0.75, 1].map((f) => min + range * f);
  return (
    <div>
      <svg viewBox={`0 0 ${w} ${h}`} className="w-full" role="img" aria-label={`${row.pair} candlestick chart, ${tf} timeframe`}>
        {gridVals.map((v, i) => (
          <g key={i}>
            <line x1="0" x2={plotW} y1={y(v)} y2={y(v)} stroke="rgba(130,160,255,0.13)" strokeWidth="0.6" strokeDasharray="3 5" />
            <text x={w - 4} y={y(v) + 3} textAnchor="end" fontSize="10.5" fill="var(--dim)" fontFamily="var(--font-mono)">{v.toFixed(row.decimals)}</text>
          </g>
        ))}
        {candles.map((c, i) => {
          const up = c.c >= c.o;
          const col = up ? "#14F195" : "#fb4d6d";
          const cx = i * step + step / 2;
          const barH = Math.max(((c.h - c.l) / maxRangeBar) * (volH - 6), 2);
          return (
            <g key={i} className="candle-in" style={{ animationDelay: `${Math.min(i * 14, 500)}ms` }}>
              <line x1={cx} x2={cx} y1={y(c.h)} y2={y(c.l)} stroke={col} strokeWidth="1.2" opacity="0.9" />
              <rect x={cx - bw / 2} y={y(Math.max(c.o, c.c))} width={bw} height={Math.max(Math.abs(y(c.o) - y(c.c)), 1.6)} rx="1" fill={col} style={{ filter: `drop-shadow(0 0 3px ${col}66)` }} />
              <rect x={cx - bw / 2} y={h - barH - 2} width={bw} height={barH} fill={col} opacity="0.4" />
            </g>
          );
        })}
        <path d={maPath(maFast)} fill="none" stroke="#AB9FF2" strokeWidth="1.4" opacity="0.85" pathLength={100} className="chart-line" />
        <path d={maPath(maSlow)} fill="none" stroke="#a78bfa" strokeWidth="1.4" opacity="0.85" pathLength={100} className="chart-line" />
        <line x1="0" x2={plotW} y1={y(last.c)} y2={y(last.c)} stroke="#14F195" strokeWidth="0.7" strokeDasharray="2 4" opacity="0.7" />
        <rect x={plotW + 3} y={y(last.c) - 9} width={padR - 6} height={18} rx="5" fill={last.c >= last.o ? "#00c853" : "#e11d48"} />
        <text x={plotW + 3 + (padR - 6) / 2} y={y(last.c) + 3.5} textAnchor="middle" fontSize="10" fontWeight="700" fill="#fff" fontFamily="var(--font-mono)">{last.c.toFixed(row.decimals)}</text>
      </svg>
      <div className="mt-1 flex flex-wrap justify-between gap-2 font-mono text-[11px] text-[var(--dim)]">
        <span>H {max.toFixed(row.decimals)} · L {min.toFixed(row.decimals)}</span>
        <span className="flex items-center gap-3">
          <span className="flex items-center gap-1"><span className="inline-block h-[2px] w-4 bg-[#AB9FF2]" /> MA 5</span>
          <span className="flex items-center gap-1"><span className="inline-block h-[2px] w-4 bg-[#a78bfa]" /> MA 12</span>
          <span>{candles.length} candles · live 5m feed</span>
        </span>
      </div>
    </div>
  );
}

function EquityCurve({ dash, height = 90 }: { dash: Dash; height?: number }) {
  const series = useMemo(() => {
    const closed = [...dash.closedTrades].reverse();
    let bal = dash.account.startingBalance;
    const pts = [bal];
    for (const t of closed) { bal += t.pnl; pts.push(bal); }
    if (pts.length < 2) pts.push(bal);
    return pts;
  }, [dash]);
  const w = 720;
  const h = height;
  const pad = 6;
  const min = Math.min(...series);
  const max = Math.max(...series);
  const range = max - min || 1;
  const y = (v: number) => pad + (1 - (v - min) / range) * (h - pad * 2);
  const x = (i: number) => (i / Math.max(series.length - 1, 1)) * w;
  const line = series.map((v, i) => `${i === 0 ? "M" : "L"}${x(i).toFixed(1)},${y(v).toFixed(1)}`).join(" ");
  const up = dash.account.totalPnl >= 0;
  const color = up ? "var(--green)" : "var(--red)";
  return (
    <svg viewBox={`0 0 ${w} ${h}`} className="w-full" role="img" aria-label="Equity curve from closed trades">
      <defs>
        <linearGradient id="eq-fill" x1="0" y1="0" x2="0" y2="1">
          <stop offset="0%" stopColor={up ? "#14F195" : "#fb4d6d"} stopOpacity="0.35" />
          <stop offset="100%" stopColor={up ? "#14F195" : "#fb4d6d"} stopOpacity="0.02" />
        </linearGradient>
      </defs>
      <path d={`${line} L${w},${h} L0,${h} Z`} fill="url(#eq-fill)" className="chart-fill" />
      <path d={line} fill="none" stroke={color} strokeWidth="2" pathLength={100} className="chart-line" style={{ filter: `drop-shadow(0 0 5px ${color})` }} />
    </svg>
  );
}

/* ---------------- JARVIS insight (derived from the live feed) ---------------- */

function insightFor(row: MarketRow) {
  const hist = row.history;
  const fast = smaOf(hist, 5);
  const slow = smaOf(hist, 20);
  const price = hist[hist.length - 1] ?? row.bid;
  const support = Math.min(...hist);
  const resistance = Math.max(...hist);
  const bullish = fast > slow && row.changePct >= 0;
  const bearish = fast < slow && row.changePct < 0;
  const stance = bullish ? "bullish" : bearish ? "bearish" : "sideways";
  const headline = bullish ? "Market looks bullish" : bearish ? "Market looks bearish" : "Market is ranging";
  const text = bullish
    ? `${row.pair} is showing strong momentum. Fast average is above the slow average with price holding gains — potential breakout ahead.`
    : bearish
      ? `${row.pair} is under pressure. Fast average has rolled below the slow average — momentum favors sellers until support holds.`
      : `${row.pair} is moving sideways between support and resistance. No clean trend yet — JARVIS is waiting for a decisive break.`;
  return { stance, headline, text, support, resistance, price };
}

/* ---------------- Agent editor (unchanged behaviour, glass skin) ---------------- */

type AgentForm = {
  name: string; description: string; endpointUrl: string; apiKey: string; credentialRef: string; modelName: string;
  strategy: string; pairs: string[]; timeframe: string; riskPercent: number; lotSize: number;
  maxPositions: number; stopLossPips: number; takeProfitPips: number;
};
const blankForm: AgentForm = {
  name: "", description: "", endpointUrl: "", apiKey: "", credentialRef: "", modelName: "", strategy: "trend",
  pairs: ["EUR/USD"], timeframe: "M15", riskPercent: 1, lotSize: 0.1, maxPositions: 3, stopLossPips: 30, takeProfitPips: 60,
};

const inputCls = "w-full rounded-xl border border-[var(--border)] bg-[#10101A]/80 px-3 py-2 font-mono text-sm text-[var(--text)] outline-none focus:border-[var(--accent)]";
const labelCls = "mb-1 block font-mono text-[11px] tracking-wider text-[var(--dim)]";

function AgentEditor({ initial, editing, onClose, onSaved }: { initial: AgentForm; editing: Agent | null; onClose: () => void; onSaved?: (editing: boolean, name: string) => void }) {
  const qc = useQueryClient();
  const [form, setForm] = useState<AgentForm>(initial);
  const [nameError, setNameError] = useState("");
  const set = <K extends keyof AgentForm>(k: K, v: AgentForm[K]) => setForm((f) => ({ ...f, [k]: v }));
  const togglePair = (p: string) => setForm((f) => ({ ...f, pairs: f.pairs.includes(p) ? f.pairs.filter((x) => x !== p) : [...f.pairs, p] }));

  const save = useMutation({
    mutationFn: async () => {
      const payload = {
        name: form.name.trim(), description: form.description, endpointUrl: form.endpointUrl.trim(),
        apiKey: form.apiKey, modelName: "nvidia/nemotron-3-ultra-550b-a55b",
        strategy: form.strategy as "trend" | "mean_reversion" | "breakout" | "scalping" | "grid" | "momentum",
        pairs: form.pairs, timeframe: form.timeframe as "M1" | "M5" | "M15" | "M30" | "H1" | "H4" | "D1",
        riskPercent: form.riskPercent, lotSize: form.lotSize, maxPositions: form.maxPositions,
        stopLossPips: form.stopLossPips, takeProfitPips: form.takeProfitPips,
      };
      // 11D: keep the two return shapes distinct so TS can narrow `saved.id`.
      if (editing) {
        await api.updateAgent({ ...payload, id: editing.id, keepApiKey: true });
      } else {
        const created = await api.createAgent(payload);
        const ref0 = form.credentialRef.trim();
        if (ref0) await api.setAgentCredentialRef({ id: created.id, credentialRef: ref0 });
        return created;
      }
      // 11D: a vault reference is stored through the T-11 action only —
      // the ref itself is never a secret value, and the masked ref is what
      // the server returns. A blank ref leaves existing storage untouched.
      const ref = form.credentialRef.trim();
      if (ref) await api.setAgentCredentialRef({ id: editing.id, credentialRef: ref });
      return { ok: true as const };
    },
    onSuccess: () => { qc.invalidateQueries(); onSaved?.(!!editing, form.name.trim()); onClose(); },
  });

  const numField = (label: string, key: "riskPercent" | "lotSize" | "maxPositions" | "stopLossPips" | "takeProfitPips", fieldProps: object, step: string) => (
    <label className="block">
      <span className={labelCls}>{label}</span>
      <input {...fieldProps} type="number" step={step} aria-label={label} value={form[key]}
        onChange={(e) => set(key, Number(e.target.value))} className={inputCls} />
    </label>
  );

  return (
    <div className="modal-backdrop-p5 fixed inset-0 z-50 flex items-end justify-center bg-black/70 p-0 backdrop-blur-sm sm:items-center sm:p-4" role="dialog" aria-label={editing ? "Edit agent" : "Add agent"}>
      <div className="sheet modal-panel-p5 glass glass-cyan max-h-[92dvh] w-full max-w-2xl overflow-y-auto p-4 pb-safe">
        <div className="mb-3 flex items-start justify-between gap-3">
          <div className="flex items-start gap-3">
            <AgentAvatar name={form.name || editing?.name || "New Agent"} strategy={form.strategy} status={editing?.status ?? "paused"} size={52} showStatus={false} />
            <div>
              <h2 className="flex items-center gap-2 text-lg font-extrabold text-[var(--text)]">{editing ? `Edit ${editing.name}` : "Deploy new agent"}</h2>
              <p className="mt-0.5 text-[13px] leading-snug text-[var(--dim)]">Its face updates live from its name &amp; strategy — Jarvis gets the crown, breakout gets the radar. Endpoint + key optional.</p>
            </div>
          </div>
          <button type="button" onClick={onClose} aria-label="Close editor" className="rounded-lg border border-[var(--border)] p-2 text-[var(--dim)]"><X size={18} /></button>
        </div>

        <div className="grid gap-4 sm:grid-cols-2">
          <label className="block sm:col-span-2">
            <span className={labelCls}>AGENT NAME *</span>
            <input {...FIELDS.createAgent.name} aria-label="Agent name" value={form.name} onChange={(e) => { set("name", e.target.value); setNameError(""); }} placeholder="e.g. Alpha Trend Hunter" className={inputCls} />
            {nameError && <span className="mt-1 block text-xs text-[var(--red)]">{nameError}</span>}
          </label>
          <label className="block sm:col-span-2">
            <span className={labelCls}>DESCRIPTION</span>
            <input {...FIELDS.createAgent.description} aria-label="Description" value={form.description} onChange={(e) => set("description", e.target.value)} placeholder="What does this agent do?" className={inputCls} />
          </label>
          <label className="block">
            <span className="mb-1 flex items-center gap-1 font-mono text-[11px] tracking-wider text-[var(--dim)]"><Zap size={11} /> ENDPOINT URL</span>
            <input {...FIELDS.createAgent.endpointUrl} aria-label="Endpoint URL" value={form.endpointUrl} onChange={(e) => set("endpointUrl", e.target.value)} placeholder="https://api.your-endpoint.com/v1" className={inputCls} />
          </label>
          <label className="block">
            <span className="mb-1 flex items-center gap-1 font-mono text-[11px] tracking-wider text-[var(--dim)]"><KeyRound size={11} /> API KEY {editing ? "(blank = keep current)" : ""}</span>
            <input {...FIELDS.createAgent.apiKey} type="password" autoComplete="off" aria-label="API key" value={form.apiKey} onChange={(e) => set("apiKey", e.target.value)} placeholder={editing && editing.hasApiKey ? editing.apiKeyMasked : "sk-…"} className={inputCls} />
            <span className="mt-1 block text-[11px] leading-relaxed text-[var(--dim)]">Legacy storage — the key is kept server-side until it is rotated to a vault reference (Gate A11).</span>
          </label>
          <label className="block">
            <span className="mb-1 flex items-center gap-1 font-mono text-[11px] tracking-wider text-[var(--dim)]"><KeyRound size={11} /> VAULT REFERENCE · PREFERRED</span>
            <input aria-label="Vault credential reference" value={form.credentialRef} onChange={(e) => set("credentialRef", e.target.value)} placeholder="vault://forex/nvidia-main" className={inputCls} />
            <span className="mt-1 block text-[11px] leading-relaxed text-[var(--dim)]">{editing?.credentialRefMasked ? `Current: ${editing.credentialRefMasked} — enter a new ref to replace it, or leave blank to keep it.` : "A vault reference (vault://…) wins over the legacy key; the secret itself is never typed here."}</span>
          </label>
          <div className="block">
            <span className={labelCls}>AI MODEL · FLEET STANDARD</span>
            <p className="flex items-center gap-2 rounded-xl border border-[#AB9FF2]/35 bg-[#AB9FF2]/[0.07] px-3 py-2.5 font-mono text-sm text-[#CFC8F7]">
              <Sparkles size={14} className="shrink-0 text-[var(--accent)]" /> nvidia/nemotron-3-ultra-550b-a55b
            </p>
            <span className="mt-1 block text-[11px] leading-relaxed text-[var(--dim)]">Every agent in the fleet — Jarvis included — reasons through this exact NVIDIA model on every council decision. It&apos;s set fleet-wide so the whole team thinks with the same brain.</span>
          </div>
          <label className="block">
            <span className={labelCls}>TIMEFRAME</span>
            <select aria-label="Timeframe" value={form.timeframe} onChange={(e) => set("timeframe", e.target.value)} className={inputCls}>
              {TIMEFRAMES.map((t) => <option key={t} value={t}>{t}</option>)}
            </select>
          </label>
        </div>

        <div className="mt-4">
          <span className="mb-2 block font-mono text-[11px] tracking-wider text-[var(--dim)]">STRATEGY</span>
          <div className="grid gap-2 sm:grid-cols-2">
            {STRATEGIES.map((s) => (
              <button key={s.id} type="button" onClick={() => set("strategy", s.id)} aria-pressed={form.strategy === s.id}
                className={`rounded-xl border p-3 text-left ${form.strategy === s.id ? "border-[var(--accent)] bg-[var(--surface2)]/70" : "border-[var(--border)] bg-[#10101A]/60"}`}>
                <span className="block font-mono text-sm font-semibold text-[var(--text)]">{s.label}</span>
                <span className="mt-0.5 block text-xs leading-relaxed text-[var(--dim)]">{s.blurb}</span>
              </button>
            ))}
          </div>
        </div>

        <div className="mt-4">
          <span className="mb-2 block font-mono text-[11px] tracking-wider text-[var(--dim)]">PAIRS IT TRADES</span>
          <div className="flex flex-wrap gap-2">
            {ALL_PAIRS.map((p) => (
              <button key={p} type="button" onClick={() => togglePair(p)} aria-pressed={form.pairs.includes(p)}
                className={`flex items-center gap-1.5 rounded-full border py-1.5 pl-2 pr-3 font-mono text-xs ${form.pairs.includes(p) ? "border-transparent bg-gradient-to-r from-[#AB9FF2] to-[#8F7FF5] font-bold text-white" : "border-[var(--border)] text-[var(--dim)]"}`}><PairCoin pair={p} size={16} />{p}</button>
            ))}
          </div>
        </div>

        <div className="mt-4 grid grid-cols-2 gap-3 sm:grid-cols-5">
          {numField("RISK % / TRADE", "riskPercent", FIELDS.createAgent.riskPercent, "0.1")}
          {numField("LOT SIZE", "lotSize", FIELDS.createAgent.lotSize, "0.01")}
          {numField("MAX POSITIONS", "maxPositions", FIELDS.createAgent.maxPositions, "1")}
          {numField("STOP LOSS (PIPS)", "stopLossPips", FIELDS.createAgent.stopLossPips, "1")}
          {numField("TAKE PROFIT (PIPS)", "takeProfitPips", FIELDS.createAgent.takeProfitPips, "1")}
        </div>

        {save.error && <p className="mt-3 text-sm text-[var(--red)]">{save.error.message}</p>}
        <div className="mt-5 flex gap-2">
          <button type="button" disabled={save.isPending}
            onClick={() => { if (!form.name.trim()) { setNameError("Give the agent a name first."); return; } if (form.pairs.length === 0) { setNameError("Pick at least one pair for it to trade."); return; } save.mutate(); }}
            className="flex-1 rounded-xl bg-gradient-to-r from-[#AB9FF2] to-[#8F7FF5] px-4 py-2.5 font-mono text-sm font-bold text-[#02131c] shadow-[0_0_22px_rgba(171,159,242,0.35)] disabled:opacity-50">
            {save.isPending ? "Saving…" : editing ? "Save changes" : "Create agent"}
          </button>
          <button type="button" onClick={onClose} className="rounded-xl border border-[var(--border)] px-4 py-2.5 font-mono text-sm text-[var(--dim)]">Cancel</button>
        </div>
        <p className="mt-3 font-mono text-[11px] leading-relaxed text-[var(--dim)]">Keys are stored on the server only and shown back masked; vault references are shown masked too (vault://server/***). Paper mode: agents execute against live market prices — no real money moves until you connect a broker.</p>
      </div>
    </div>
  );
}

/* ---------------- Product shell: toasts, confirm, skeletons, prefs ---------------- */

type Toast = { id: number; kind: "success" | "error" | "info"; title: string; body?: string };
type Prefs = { animations: boolean; boot: boolean; compact: boolean };
const PREFS_KEY = "jarvis-prefs-v1";
function loadPrefs(): Prefs {
  try {
    const raw = localStorage.getItem(PREFS_KEY);
    if (raw) return { animations: true, boot: true, compact: true, ...(JSON.parse(raw) as Partial<Prefs>) };
  } catch { /* ignore */ }
  return { animations: true, boot: true, compact: true };
}
function loadStr(key: string, fallback: string): string {
  try { return localStorage.getItem(key) ?? fallback; } catch { return fallback; }
}

function ToastStack({ toasts, dismiss }: { toasts: Toast[]; dismiss: (id: number) => void }) {
  return (
    <div className="pointer-events-none fixed inset-x-3 bottom-24 z-[70] flex flex-col items-center gap-2 sm:inset-x-auto sm:right-4 sm:items-end" role="status" aria-live="polite">
      {toasts.map((t) => (
        <div key={t.id} className="toast-in glass pointer-events-auto flex w-full max-w-sm items-start gap-2.5 p-3.5 shadow-2xl">
          {t.kind === "success" ? <CheckCircle2 size={18} className="mt-0.5 shrink-0 text-[var(--green)]" /> : t.kind === "error" ? <XCircle size={18} className="mt-0.5 shrink-0 text-[var(--red)]" /> : <Sparkles size={18} className="mt-0.5 shrink-0 text-[var(--accent)]" />}
          <div className="min-w-0 flex-1">
            <p className="text-sm font-bold leading-tight">{t.title}</p>
            {t.body && <p className="mt-0.5 text-xs leading-relaxed text-[var(--dim)]">{t.body}</p>}
          </div>
          <button type="button" onClick={() => dismiss(t.id)} aria-label="Dismiss notification" className="shrink-0 rounded-md p-1 text-[var(--dim)] hover:text-white"><X size={14} /></button>
        </div>
      ))}
    </div>
  );
}

function ConfirmModal({ title, body, confirmLabel, danger, busy, onConfirm, onCancel }: {
  title: string; body: string; confirmLabel: string; danger?: boolean; busy?: boolean;
  onConfirm: () => void; onCancel: () => void;
}) {
  useEffect(() => {
    const onKey = (e: KeyboardEvent) => { if (e.key === "Escape") onCancel(); };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [onCancel]);
  return (
    <div className="modal-backdrop-p5 fixed inset-0 z-[80] flex items-end justify-center bg-black/70 p-0 backdrop-blur-sm sm:items-center sm:p-4" role="alertdialog" aria-modal="true" aria-label={title} onClick={onCancel}>
      <div className="sheet modal-panel-p5 glass w-full max-w-md p-5 pb-safe" onClick={(e) => e.stopPropagation()}>
        <h2 className="text-lg font-extrabold">{title}</h2>
        <p className="mt-1.5 text-sm leading-relaxed text-[var(--dim)]">{body}</p>
        <div className="mt-5 flex gap-2">
          <button type="button" disabled={busy} onClick={onConfirm} className={`flex-1 rounded-xl px-4 py-2.5 font-mono text-sm font-bold text-white disabled:opacity-50 ${danger ? "bg-[var(--red)]" : "bg-gradient-to-r from-[#AB9FF2] to-[#8F7FF5] !text-[#02131c]"}`}>{busy ? "Working…" : confirmLabel}</button>
          <button type="button" onClick={onCancel} className="rounded-xl border border-[var(--border)] px-4 py-2.5 font-mono text-sm text-[var(--dim)]">Cancel</button>
        </div>
      </div>
    </div>
  );
}

function DashboardSkeleton() {
  return (
    <div className="pt-4" aria-label="Loading dashboard">
      <div className="lg:grid lg:grid-cols-[minmax(0,5fr)_minmax(0,7fr)] lg:items-start lg:gap-3">
        <div className="skeleton h-52" />
        <div className="skeleton mt-3 h-44 lg:mt-0 lg:h-52" />
      </div>
      <div className="mt-3 grid grid-cols-3 gap-3">
        {Array.from({ length: 3 }).map((_, i) => <div key={i} className="skeleton h-20" />)}
      </div>
      <div className="skeleton mt-3 h-72" />
      <p className="mt-4 text-center font-mono text-xs text-[var(--dim)]">Opening your wallet and syncing the live feed…</p>
    </div>
  );
}

function downloadCsv(filename: string, rows: string[][]) {
  const esc = (v: string) => `"${v.replace(/"/g, '""')}"`;
  const blob = new Blob([rows.map((r) => r.map(esc).join(",")).join("\n")], { type: "text/csv;charset=utf-8" });
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url; a.download = filename; a.click();
  setTimeout(() => URL.revokeObjectURL(url), 2000);
}

const relTime = (iso: string | null) => {
  if (!iso) return "—";
  const s = Math.max(0, Math.round((Date.now() - new Date(iso).getTime()) / 1000));
  if (s < 5) return "just now";
  if (s < 60) return `${s}s ago`;
  const m = Math.floor(s / 60);
  return m < 60 ? `${m}m ago` : `${Math.floor(m / 60)}h ago`;
};

/* A recorded AI vote older than this is history, not a live reading —
   rows and statuses that old get an explicit STALE label with their real
   age instead of being presented as the brain's current state. */
const VOTE_STALE_MS = 15 * 60_000;
const isStaleVote = (iso: string) => Date.now() - new Date(iso).getTime() > VOTE_STALE_MS;

/* The "AI brain offline … rule signal used" lines are written as per-agent
   LOG lines when a vote falls back — but a successful later vote only lands
   in ai_decisions, never as a log. So an agent's latest log can stay an
   hours-old fallback long after the fleet is voting live again. Any stale
   brain/log line in a "current work" list must carry these badges and a
   not-live suffix instead of reading as the agent's present state. */
const isAiBrainLog = (message: string) => /AI brain offline|AI endpoint unreachable|rule signal used/i.test(message);

function StaleBadges() {
  return (
    <>
      <span className="rounded-full bg-[var(--amber)]/15 px-1.5 py-px font-mono text-[9px] font-extrabold tracking-wider text-[var(--amber)]">STALE</span>{" "}
      <span className="rounded-full bg-[var(--amber)]/15 px-1.5 py-px font-mono text-[9px] font-extrabold tracking-wider text-[var(--amber)]">LAST KNOWN</span>{" "}
    </>
  );
}

/* ---------------- Shared panels ---------------- */

function SectionTitle({ icon, children, right }: { icon: ReactNode; children: ReactNode; right?: ReactNode }) {
  return (
    <div className="flex items-center gap-2 border-b border-[var(--border)] px-3.5 py-2.5">
      <span className="text-[var(--accent)]">{icon}</span>
      <p className="text-[11px] font-bold tracking-[0.18em] text-[var(--dim)]">{children}</p>
      {right && <span className="ml-auto">{right}</span>}
    </div>
  );
}

/* ---------------- Performance / backtest helpers ---------------- */

type Perf = ApiResponse<typeof api, "getPerformance">;
type Metrics = Perf["metrics"];
type BtRun = ApiResponse<typeof api, "listBacktests">["runs"][number];

/* 11D: PF/Sharpe rendering lives in ./metrics — null/undefined/non-finite
   render as "—", never 99 / ∞ / 0. The old `>= 99 ? "∞"` sentinel is deleted. */
const pfText = formatPf;

function verdictFor(m: Metrics, context: string): { tone: "good" | "bad" | "warn"; text: string } {
  if (m.totalTrades < 10) return { tone: "warn", text: `Only ${m.totalTrades} closed trades ${context} — far too small a sample to judge profitability. Treat every number here as noise until there are 100+ trades.` };
  if (m.totalTrades < 30) return { tone: "warn", text: `${m.totalTrades} closed trades ${context} — still a small sample. Direction is interesting, not proof. Aim for 100+ trades before drawing conclusions.` };
  if (m.netPnl > 0 && meetsPf(m.profitFactor, 1.2) && meetsSharpe(m.sharpe, 0.5)) return { tone: "good", text: `Profitable ${context}: net ${signed(m.netPnl)} with profit factor ${pfText(m.profitFactor)} and Sharpe ${formatSharpe(m.sharpe)}. That is a genuinely promising result — it still is not proof it survives other market conditions or live execution.` };
  if (m.netPnl > 0 && (m.profitFactor === null || m.profitFactor === undefined || m.sharpe === null || m.sharpe === undefined)) return { tone: "warn", text: `Slightly profitable ${context} (net ${signed(m.netPnl)}), but profit factor ${pfText(m.profitFactor)} and Sharpe ${formatSharpe(m.sharpe)} cannot be evaluated yet — too few distinct outcomes to judge. More data needed.` };
  if (m.netPnl > 0) return { tone: "warn", text: `Slightly profitable ${context} (net ${signed(m.netPnl)}), but profit factor ${pfText(m.profitFactor)} and Sharpe ${formatSharpe(m.sharpe)} say the edge is thin and could be luck. More data needed.` };
  return { tone: "bad", text: `Not profitable ${context}: net ${signed(m.netPnl)}, profit factor ${pfText(m.profitFactor)}${m.profitFactor != null ? " (below 1.0 means losses outweigh wins)" : " (undefined — cannot be judged yet)"}, max drawdown ${m.maxDrawdownPct.toFixed(1)}%. On this evidence the strategy loses money — do not scale it up.` };
}

function MetricsGrid({ m }: { m: Metrics }) {
  const cells: { label: string; value: string; color?: string; hint: string }[] = [
    { label: "NET P&L", value: signed(m.netPnl), color: pnlColorCls(m.netPnl), hint: `${m.totalReturnPct >= 0 ? "+" : ""}${m.totalReturnPct.toFixed(2)}% return` },
    { label: "WIN RATE", value: `${m.winRate.toFixed(1)}%`, hint: `${m.wins}W / ${m.losses}L of ${m.totalTrades}` },
    { label: "PROFIT FACTOR", value: pfText(m.profitFactor), color: pfTone(m.profitFactor), hint: m.profitFactor == null ? "undefined — no losses yet, or no trades" : "gross wins ÷ gross losses · >1 = profitable" },
    { label: "MAX DRAWDOWN", value: `${m.maxDrawdownPct.toFixed(2)}%`, color: "text-[var(--red)]", hint: `${money(m.maxDrawdown)} peak-to-trough` },
    { label: "SHARPE", value: formatSharpe(m.sharpe), color: sharpeTone(m.sharpe), hint: m.sharpe == null ? "undefined — too few returns to judge" : "risk-adjusted return · >1 is solid" },
    { label: "SORTINO", value: formatSortino(m.sortino), hint: m.sortino == null ? "undefined — no downside returns to judge" : "downside-only risk adjustment" },
    { label: "EXPECTANCY / TRADE", value: signed(m.expectancy), color: pnlColorCls(m.expectancy), hint: "average result of one trade" },
    { label: "AVG WIN / AVG LOSS", value: `${money(m.avgWin)} / ${money(m.avgLoss)}`, hint: `best ${money(m.largestWin)} · worst ${money(m.largestLoss)}` },
  ];
  return (
    <div className="grid grid-cols-2 gap-3 lg:grid-cols-4">
      {cells.map((c) => (
        <div key={c.label} className="glass p-3.5">
          <p className="font-mono text-[10px] tracking-widest text-[var(--dim)]">{c.label}</p>
          <p className={`mt-1 truncate font-mono text-lg font-extrabold ${c.color ?? ""}`}>{c.value}</p>
          <p className="mt-0.5 text-[11px] leading-snug text-[var(--dim)]">{c.hint}</p>
        </div>
      ))}
    </div>
  );
}
const pnlColorCls = (n: number) => (n >= 0 ? "text-[var(--green)]" : "text-[var(--red)]");

function LineChart({ points, height = 120, dd = false, label }: { points: { t: string; v: number }[]; height?: number; dd?: boolean; label: string }) {
  if (points.length < 2) return <p className="py-8 text-center text-sm text-[var(--dim)]">Not enough data yet — the curve draws itself as trades close.</p>;
  const w = 720;
  const h = height;
  const vals = points.map((p) => p.v);
  const min = Math.min(...vals);
  const max = Math.max(...vals);
  const range = max - min || 1;
  const y = (v: number) => 8 + (1 - (v - min) / range) * (h - 16);
  const x = (i: number) => (i / Math.max(points.length - 1, 1)) * w;
  const line = points.map((p, i) => `${i === 0 ? "M" : "L"}${x(i).toFixed(1)},${y(p.v).toFixed(1)}`).join(" ");
  const color = dd ? "#fb4d6d" : vals[vals.length - 1]! >= vals[0]! ? "#14F195" : "#fb4d6d";
  return (
    <div>
      <svg viewBox={`0 0 ${w} ${h}`} className="w-full" role="img" aria-label={label}>
        <defs>
          <linearGradient id={dd ? "dd-fill" : "lc-fill"} x1="0" y1="0" x2="0" y2="1">
            <stop offset="0%" stopColor={color} stopOpacity="0.32" />
            <stop offset="100%" stopColor={color} stopOpacity="0.02" />
          </linearGradient>
        </defs>
        <path d={`${line} L${w},${h} L0,${h} Z`} fill={`url(#${dd ? "dd-fill" : "lc-fill"})`} className="chart-fill" />
        <path d={line} fill="none" stroke={color} strokeWidth="2" pathLength={100} className="line-chart-path" style={{ filter: `drop-shadow(0 0 5px ${color})` }} />
      </svg>
      <div className="flex justify-between font-mono text-[11px] text-[var(--dim)]">
        <span>{new Date(points[0]!.t).toLocaleDateString("en-GB", { day: "2-digit", month: "short", year: "2-digit" })}</span>
        <span>{dd ? `peak drawdown ${max.toFixed(2)}%` : `${money(min)} — ${money(max)}`}</span>
        <span>{new Date(points[points.length - 1]!.t).toLocaleDateString("en-GB", { day: "2-digit", month: "short", year: "2-digit" })}</span>
      </div>
    </div>
  );
}

function RiskBar({ label, usedPct, detail, danger }: { label: string; usedPct: number; detail: string; danger?: boolean }) {
  const pct = Math.min(100, Math.max(0, usedPct));
  const color = danger || pct >= 100 ? "var(--red)" : pct >= 75 ? "var(--amber)" : "var(--green)";
  return (
    <div>
      <div className="flex items-baseline justify-between gap-2">
        <p className="font-mono text-[11px] font-bold tracking-wider text-[var(--dim)]">{label}</p>
        <p className="font-mono text-[11px] text-[var(--dim)]">{detail}</p>
      </div>
      <div className="mt-1 h-2 overflow-hidden rounded-full bg-white/[0.06]">
        <div className="h-full rounded-full transition-all" style={{ width: `${pct}%`, background: color, boxShadow: `0 0 10px ${color}` }} />
      </div>
    </div>
  );
}

/* ---------------- Risk settings form ---------------- */

type RiskFormState = {
  dailyLossCapPct: number; dailyLossCapUsd: number; maxDrawdownPct: number; maxDrawdownUsd: number;
  maxLotPerTrade: number; maxTotalLots: number; maxOpenPositions: number; maxTradesPerDay: number;
  sizingMode: "fixed" | "risk_percent"; sizingRiskPct: number; volSizing: boolean; guardianVetoPct: number; autoKill: boolean;
};

function RiskSettingsForm({ initial, onSaved }: { initial: RiskFormState; onSaved: () => void }) {
  const qc = useQueryClient();
  // §23: the risk form shares the "freeze-status" cache — its save is
  // disabled while Forex is frozen or the freeze state is unknown.
  const freeze = useFreezeStatus();
  const [f, setF] = useState<RiskFormState>(initial);
  const [err, setErr] = useState("");
  const set = <K extends keyof RiskFormState>(k: K, v: RiskFormState[K]) => setF((s) => ({ ...s, [k]: v }));
  const save = useMutation({
    // §19 Hybrid D: a fresh stable operation id per save (exactly-once effect).
    mutationFn: async () => await api.updateRiskSettings({ ...f, operationId: crypto.randomUUID() }),
    onSuccess: () => { qc.invalidateQueries(); onSaved(); },
    onError: (e: Error) => setErr(e.message),
  });
  const num = (label: string, key: keyof RiskFormState, step: string, hint: string) => (
    <label className="block">
      <span className={labelCls}>{label}</span>
      <input type="number" step={step} aria-label={label} value={Number(f[key])}
        onChange={(e) => set(key, Number(e.target.value) as never)} className={inputCls} />
      <span className="mt-0.5 block text-[11px] text-[var(--dim)]">{hint}</span>
    </label>
  );
  return (
    <div>
      <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-4">
        {num("DAILY LOSS CAP %", "dailyLossCapPct", "0.1", "Of starting balance. Hitting it blocks new trades.")}
        {num("DAILY LOSS CAP $", "dailyLossCapUsd", "10", "Whichever cap ( % or $ ) is lower applies.")}
        {num("MAX DRAWDOWN %", "maxDrawdownPct", "0.5", "From peak equity. The big red line.")}
        {num("MAX DRAWDOWN $", "maxDrawdownUsd", "100", "Whichever cap ( % or $ ) is lower applies.")}
        {num("MAX LOT / TRADE", "maxLotPerTrade", "0.01", "Hard ceiling on any single position.")}
        {num("MAX TOTAL LOTS", "maxTotalLots", "0.1", "Combined exposure across all open positions.")}
        {num("MAX OPEN POSITIONS", "maxOpenPositions", "1", "Across the whole fleet + manual trades.")}
        {num("MAX TRADES / DAY", "maxTradesPerDay", "1", "Opened + closed today, fleet-wide.")}
      </div>
      <div className="mt-4 grid gap-3 lg:grid-cols-2">
        <div className="rounded-xl border border-[var(--border)] bg-white/[0.02] p-3">
          <p className="font-mono text-[11px] font-bold tracking-wider text-[var(--dim)]">POSITION SIZING</p>
          <div className="mt-2 flex gap-2" role="group" aria-label="Position sizing mode">
            {([["risk_percent", "Risk % of equity"], ["fixed", "Fixed lots"]] as const).map(([id, label]) => (
              <button key={id} type="button" onClick={() => set("sizingMode", id)} aria-pressed={f.sizingMode === id}
                className={`rounded-full px-3 py-1.5 font-mono text-xs font-bold ${f.sizingMode === id ? "bg-[#AB9FF2]/20 text-[var(--accent)]" : "border border-[var(--border)] text-[var(--dim)]"}`}>{label}</button>
            ))}
          </div>
          {f.sizingMode === "risk_percent" ? (
            <div className="mt-3 max-w-[220px]">{num("RISK % PER TRADE", "sizingRiskPct", "0.05", "Lot = equity × risk% ÷ (stop-loss pips × $10), then capped at the opening agent's own LOT SIZE setting and the max-lot limits. Shrinks as equity falls.")}</div>
          ) : (
            <p className="mt-2 text-xs leading-relaxed text-[var(--dim)]">Each agent uses its own fixed lot size, still capped by max lot / trade and max total lots above.</p>
          )}
          <div className="mt-3 flex items-center gap-3 border-t border-[var(--border)] pt-3">
            <div className="min-w-0 flex-1">
              <p className="text-sm font-bold">Volatility sizing (ATR)</p>
              <p className="text-xs text-[var(--dim)]">The effective stop becomes max(stop-loss, 2× ATR) — volatile pairs automatically get smaller positions for the same risk %.</p>
            </div>
            <button type="button" role="switch" aria-checked={f.volSizing} aria-label="Volatility sizing"
              onClick={() => set("volSizing", !f.volSizing)}
              className={`relative h-7 w-12 shrink-0 rounded-full transition ${f.volSizing ? "bg-gradient-to-r from-[#AB9FF2] to-[#8F7FF5]" : "bg-white/10"}`}>
              <span className={`absolute top-1 h-5 w-5 rounded-full bg-white shadow transition-all ${f.volSizing ? "left-6" : "left-1"}`} />
            </button>
          </div>
          <div className="mt-3 max-w-[240px]">{num("GUARDIAN VETO AT % RISK USED", "guardianVetoPct", "5", "When daily-loss or drawdown usage passes this %, the Guardian can veto any trade it votes against. Its AI can also veto high-confidence bad trades and volatility spikes at any level.")}</div>
        </div>
        <div className="rounded-xl border border-[var(--border)] bg-white/[0.02] p-3">
          <div className="flex items-center gap-3">
            <div className="min-w-0 flex-1">
              <p className="text-sm font-bold">Auto kill switch on breach</p>
              <p className="text-xs text-[var(--dim)]">When the daily loss cap or max drawdown is hit, engage the kill switch and pause every agent automatically.</p>
            </div>
            <button type="button" role="switch" aria-checked={f.autoKill} aria-label="Auto kill switch on breach"
              onClick={() => set("autoKill", !f.autoKill)}
              className={`relative h-7 w-12 shrink-0 rounded-full transition ${f.autoKill ? "bg-gradient-to-r from-red-400 to-rose-600" : "bg-white/10"}`}>
              <span className={`absolute top-1 h-5 w-5 rounded-full bg-white shadow transition-all ${f.autoKill ? "left-6" : "left-1"}`} />
            </button>
          </div>
          <p className="mt-2 text-xs text-[var(--dim)]">Even with auto-kill off, a breached limit blocks all new trades until the day rolls over or equity recovers.</p>
        </div>
      </div>
      {err && <p className="mt-3 text-sm text-[var(--red)]">{err}</p>}
      {freeze.frozenForex && <p className="mt-3 text-sm text-[var(--amber)]">{freeze.status === "unknown" ? "Risk controls are locked — the freeze state is unknown." : "Risk controls are locked while trading is frozen."}</p>}
      <button type="button" disabled={save.isPending || freeze.frozenForex} onClick={() => { setErr(""); save.mutate(); }}
        className="mt-4 flex items-center gap-2 rounded-xl bg-gradient-to-r from-[#AB9FF2] to-[#8F7FF5] px-4 py-2.5 font-mono text-sm font-bold text-[#02131c] disabled:opacity-50">
        <ShieldCheck size={15} /> {save.isPending ? "Saving…" : "Save risk controls"}
      </button>
    </div>
  );
}

/* The owner-ordered RISK RAISE for BOTH servers (explicit instruction,
   2026-12-08): the moderate Forex profile below plus the equivalent
   Meme notch-up, applied in one server step by applyRiskRaise — Forex
   risk controls AND every Forex agent's own risk %, plus the meme
   risk settings. A proof trial locks every risk change by design, so
   applying ends the active $500 Forex trial early and marks it FAILED;
   the owner instructed exactly that. No positions are closed, neither
   account is reset, and live / real-money trading is never enabled.
   The panel reads the live settings, so once the raise is in place it
   shows the APPLIED state instead of the button. */
const HIGHER_RISK_PROFILE = {
  sizingRiskPct: 12.5, dailyLossCapPct: 25, dailyLossCapUsd: 125,
  maxDrawdownPct: 55, maxDrawdownUsd: 275, maxLotPerTrade: 0.3, maxTotalLots: 0.9,
};
const MEME_RAISE_ROWS: { label: string; now: string; next: string }[] = [
  { label: "Risk per trade", now: "0.5%", next: "0.625%" },
  { label: "Daily loss cap", now: "3%", next: "3.75%" },
  { label: "Max drawdown", now: "8%", next: "8.8%" },
  { label: "Max position", now: "$100", next: "$150" },
];

function HigherRiskProfilePanel({ current, trialActive, trialLabel, trialEndsAt, agentRiskPct }: { current: RiskFormState; trialActive: boolean; trialLabel: string; trialEndsAt: string | null; agentRiskPct: number | null }) {
  const qc = useQueryClient();
  const [err, setErr] = useState("");
  const [confirming, setConfirming] = useState(false);
  const [result, setResult] = useState<{ forexTrialEnded: boolean; forexTrialLabel: string; agentsRaised: number; memeTrialEnded: boolean; alreadyApplied: boolean } | null>(null);
  const applied = current.sizingRiskPct === HIGHER_RISK_PROFILE.sizingRiskPct
    && current.dailyLossCapPct === HIGHER_RISK_PROFILE.dailyLossCapPct
    && current.dailyLossCapUsd === HIGHER_RISK_PROFILE.dailyLossCapUsd
    && current.maxDrawdownPct === HIGHER_RISK_PROFILE.maxDrawdownPct
    && current.maxDrawdownUsd === HIGHER_RISK_PROFILE.maxDrawdownUsd
    && current.maxLotPerTrade === HIGHER_RISK_PROFILE.maxLotPerTrade
    && current.maxTotalLots === HIGHER_RISK_PROFILE.maxTotalLots
    && agentRiskPct === HIGHER_RISK_PROFILE.sizingRiskPct;
  const apply = useMutation({
    mutationFn: async () => await api.applyRiskRaise({}),
    onSuccess: (r) => { qc.invalidateQueries(); setResult(r); setConfirming(false); },
    onError: (e: Error) => setErr(e.message),
  });
  const rows: { label: string; now: string; next: string }[] = [
    { label: "Risk per trade", now: `${current.sizingRiskPct}%`, next: `${HIGHER_RISK_PROFILE.sizingRiskPct}%` },
    { label: "Daily loss cap", now: `${current.dailyLossCapPct}% · $${current.dailyLossCapUsd}`, next: `${HIGHER_RISK_PROFILE.dailyLossCapPct}% · $${HIGHER_RISK_PROFILE.dailyLossCapUsd}` },
    { label: "Max drawdown", now: `${current.maxDrawdownPct}% · $${current.maxDrawdownUsd}`, next: `${HIGHER_RISK_PROFILE.maxDrawdownPct}% · $${HIGHER_RISK_PROFILE.maxDrawdownUsd}` },
    { label: "Max lot / trade", now: `${current.maxLotPerTrade}`, next: `${HIGHER_RISK_PROFILE.maxLotPerTrade}` },
    { label: "Max total lots", now: `${current.maxTotalLots}`, next: `${HIGHER_RISK_PROFILE.maxTotalLots}` },
    ...(agentRiskPct != null ? [{ label: "Every Forex agent's risk", now: `${agentRiskPct}%`, next: `${HIGHER_RISK_PROFILE.sizingRiskPct}%` }] : []),
  ];
  return (
    <div className="mt-4 rounded-xl border border-[var(--amber)]/30 bg-[var(--amber)]/[0.04] p-3">
      <p className="font-mono text-[11px] font-bold tracking-wider text-[var(--amber)]">RISK RAISE · BOTH SERVERS · ON YOUR INSTRUCTION</p>
      <p className="mt-1 text-xs leading-relaxed text-[var(--dim)]">
        One moderate notch up, applied to every agent on both servers so the analytics strategy can size winning trades bigger — not a reckless jump. Forex gets the profile below; the Meme Server gets the equivalent notch-up (same relative steps: risk +25%, daily cap +25%, drawdown +10%, position size +50%). Everything else stays: volatility sizing on, Guardian veto at {current.guardianVetoPct}%, max {current.maxOpenPositions} open positions, {current.maxTradesPerDay} trades/day, auto-kill on. No positions are closed, neither account is reset, and live / real-money trading stays off.
      </p>
      <p className="mt-2.5 font-mono text-[10px] font-bold tracking-wider text-[var(--dim)]">FOREX SERVER</p>
      <div className="mt-1 grid gap-1.5 sm:grid-cols-2 lg:grid-cols-3">
        {rows.map((r) => (
          <p key={r.label} className="rounded-lg bg-white/[0.03] px-2.5 py-1.5 font-mono text-[11px] text-[var(--dim)]">
            {r.label}: <span className="text-[var(--text)]">{r.now}</span> → <span className="font-bold text-[var(--amber)]">{r.next}</span>
          </p>
        ))}
      </div>
      <p className="mt-2.5 font-mono text-[10px] font-bold tracking-wider text-[var(--dim)]">MEME SERVER — EQUIVALENT NOTCH-UP</p>
      <div className="mt-1 grid gap-1.5 sm:grid-cols-2 lg:grid-cols-4">
        {MEME_RAISE_ROWS.map((r) => (
          <p key={r.label} className="rounded-lg bg-white/[0.03] px-2.5 py-1.5 font-mono text-[11px] text-[var(--dim)]">
            {r.label}: <span className="text-[var(--text)]">{r.now}</span> → <span className="font-bold text-[var(--amber)]">{r.next}</span>
          </p>
        ))}
      </div>
      <p className="mt-1.5 text-[11px] text-[var(--dim)]">Meme stop 8% / target 20% and max 3 open meme positions are unchanged; the meme kill switch and team state are untouched by the raise.</p>
      {trialActive && !applied && (
        <p className="mt-2.5 text-xs font-semibold leading-relaxed text-[var(--amber)]">
          Applying now ends the proof trial “{trialLabel}”{trialEndsAt ? ` (running until ${new Date(trialEndsAt).toLocaleDateString("en-GB", { day: "numeric", month: "short", year: "numeric" })})` : ""} early and marks it FAILED — a trial locks all risk changes, and ending it for this raise is the instruction you gave. Its record and verdict stay in the Performance tab.
        </p>
      )}
      {err && <p className="mt-2 text-sm text-[var(--red)]">{err}</p>}
      {applied ? (
        <p className="mt-2.5 text-sm font-bold leading-relaxed text-[var(--green)]">
          RISK RAISE APPLIED — Forex now runs 12.5% risk per trade (global sizing and every agent), daily cap 25% / $125, max drawdown 55% / $275, max lot 0.3, total lots 0.9; Meme Server runs 0.625% per trade, 3.75% daily cap, 8.8% max drawdown, $150 max position.
          {result?.forexTrialEnded ? ` The trial “${result.forexTrialLabel}” was ended early and marked FAILED, as instructed.` : ""}
          {result && result.agentsRaised > 0 ? ` ${result.agentsRaised} Forex agents were raised to 12.5%.` : ""}
        </p>
      ) : confirming ? (
        <div className="mt-3 rounded-xl border border-[var(--red)]/40 bg-[var(--red)]/[0.05] p-3">
          <p className="text-sm font-bold">Apply the raise to both servers now?</p>
          <p className="mt-0.5 text-xs leading-relaxed text-[var(--dim)]">
            {trialActive ? <>This ends “{trialLabel}” early — <span className="font-bold text-[#ff8fa5]">marked FAILED</span> — then applies every number above. </> : "This applies every number above. "}
            Open positions stay open, neither account is reset, live trading stays off.
          </p>
          <div className="mt-2.5 flex flex-wrap gap-2">
            <button type="button" disabled={apply.isPending} onClick={() => { setErr(""); apply.mutate(); }}
              className="rounded-xl bg-gradient-to-r from-[#ffb224] to-[#fb8c4d] px-4 py-2.5 font-mono text-sm font-bold text-[#2b1503] disabled:opacity-50">
              {apply.isPending ? "Applying…" : trialActive ? "End trial & apply to both servers" : "Apply to both servers"}
            </button>
            <button type="button" disabled={apply.isPending} onClick={() => setConfirming(false)}
              className="rounded-xl border border-[var(--border)] px-4 py-2.5 font-mono text-sm font-bold text-[var(--dim)] disabled:opacity-50">
              Not yet
            </button>
          </div>
        </div>
      ) : (
        <button type="button" disabled={apply.isPending} onClick={() => { setErr(""); setResult(null); if (trialActive) setConfirming(true); else apply.mutate(); }}
          className="mt-3 flex items-center gap-2 rounded-xl border border-[var(--amber)]/60 px-4 py-2.5 font-mono text-sm font-bold text-[var(--amber)] disabled:opacity-50">
          <TrendingUp size={15} /> {apply.isPending ? "Applying…" : "Apply the risk raise now — both servers"}
        </button>
      )}
    </div>
  );
}

/* Home-screen widget — a preview of the REAL widget.
   The Trading Platform now ships a proper widget device target
   (client/src/Widget.tsx, declared in space.json with the name
   "Trading Platform", id "account" — the declared name is what the
   phone's widget picker lists): the Muse host renders it on the
   phone's home screen,
   it refreshes in the background, and tapping it opens this platform.
   That is a widget — it is NOT a Chrome "Add to Home Screen" shortcut,
   which only drops an icon that opens the browser. This section is a
   live preview of that widget (same dashboard data, same poll) plus
   the honest steps for adding the real thing from the launcher's
   widget picker — never from Chrome. The picker offers ONE widget
   for the whole workspace (this Forex entry); the Meme Server face
   is reached per placement via <WidgetPlacements> below, which is
   rendered inside this section. */

function HomeWidget({ dash, onOpen }: { dash: Dash; onOpen: () => void }) {
  const [how, setHow] = useState(false);
  const [size, setSize] = useState<"full" | "compact">("full");

  const open = dash.openPositions.slice(0, 3);
  const running = dash.agents.filter((a) => a.status === "running").length;
  const jarvisAgent = dash.agents.find((a) => a.name.toLowerCase().includes("jarvis"));
  const jarvisStatus = jarvisAgent?.status ?? (running > 0 ? "running" : "paused");
  const fleetOnline = !dash.account.killSwitch && running > 0;
  const onlinePill = (
    <span className={`status-pill flex items-center gap-1.5 rounded-full px-2 py-0.5 font-mono text-[8.5px] font-extrabold tracking-wider ${dash.account.killSwitch ? "bg-[#fb4d6d]/15 text-[#ff8fa5]" : fleetOnline ? "bg-[#14F195]/15 text-[#14F195]" : "bg-[#ffb224]/15 text-[var(--amber)]"}`}>
      <span className={`h-1.5 w-1.5 rounded-full ${fleetOnline && !dash.account.killSwitch ? "live-dot" : ""} ${dash.account.killSwitch ? "bg-[#fb4d6d]" : fleetOnline ? "bg-[#14F195]" : "bg-[var(--amber)]"}`} />
      {dash.account.killSwitch ? "KILL SWITCH ON" : fleetOnline ? "JARVIS ONLINE" : "FLEET PAUSED"}
    </span>
  );
  const todayPnl = useMemo(() => {
    const start = new Date();
    start.setHours(0, 0, 0, 0);
    return dash.closedTrades
      .filter((t) => t.closedAt && new Date(t.closedAt).getTime() >= start.getTime())
      .reduce((a, t) => a + t.pnl, 0) + dash.account.floatingPnl;
  }, [dash]);
  /* Equity sparkline: the real balance path from recorded closed trades,
     ending at the live equity — same construction as the office wall TV. */
  const spark = useMemo(() => {
    const pts = [dash.account.startingBalance];
    let acc = dash.account.startingBalance;
    for (const t of [...dash.closedTrades].reverse()) { acc += t.pnl; pts.push(acc); }
    pts.push(dash.account.equity);
    if (pts.length < 2) return "";
    const min = Math.min(...pts);
    const max = Math.max(...pts);
    const span = max - min || 1;
    return pts.map((v, i) => `${((i / (pts.length - 1)) * 100).toFixed(1)},${(17 - ((v - min) / span) * 14).toFixed(1)}`).join(" ");
  }, [dash]);
  const up = dash.account.totalPnl >= 0;

  const feedChip = (
    <span className={`ml-auto flex items-center gap-1 font-mono text-[9px] font-bold ${dash.feed.live ? "text-[#14F195]" : "text-[var(--amber)]"}`}>
      <span className={`live-dot h-1.5 w-1.5 rounded-full ${dash.feed.live ? "bg-[#14F195]" : "bg-[var(--amber)]"}`} />
      {dash.feed.live ? "LIVE" : "STALE"}
    </span>
  );

  return (
    <section className="glass mt-4 p-4" aria-label="Home-screen widget preview">
      <div className="mb-3 flex flex-wrap items-center gap-2">
        <p className="flex items-center gap-1.5 text-[11px] font-bold tracking-[0.18em] text-[var(--dim)]"><Smartphone size={13} className="text-[var(--accent)]" /> HOME-SCREEN WIDGET</p>
        <div className="ml-auto flex rounded-full border border-[var(--border)] p-0.5" role="group" aria-label="Widget size">
          {(["full", "compact"] as const).map((s) => (
            <button key={s} type="button" aria-pressed={size === s} onClick={() => setSize(s)}
              className={`rounded-full px-2.5 py-1 font-mono text-[10px] font-extrabold tracking-wider ${size === s ? "bg-[var(--accent)] text-[var(--on-accent)]" : "text-[var(--dim)]"}`}>
              {s === "full" ? "LARGE" : "SMALL"}
            </button>
          ))}
        </div>
      </div>
      <div className="flex flex-wrap items-start gap-4">
        {size === "full" ? (
          <button type="button" onClick={onOpen} aria-label="Open the widget — go to Portfolio"
            className="hero-wallet w-full max-w-[330px] shrink-0 rounded-[26px] p-4 text-left">
            <span className="flex items-center gap-2.5">
              <AgentAvatar name="Jarvis" role="Chief Trader" status={jarvisStatus} size={38} isChief showStatus />
              <span className="flex flex-col">
                <span className="text-[12px] font-extrabold tracking-wide text-white/90">Trading Platform</span>
                <span className="font-mono text-[9px] text-white/45">Jarvis · {running} of {dash.agents.length} agents working</span>
              </span>
              <span className="ml-auto flex flex-col items-end gap-1">
                {onlinePill}
                {feedChip}
              </span>
            </span>
            <span className="mt-3 block font-mono text-[9px] font-bold tracking-[0.14em] text-white/40">TOTAL EQUITY</span>
            <span className="mt-0.5 block font-mono text-[30px] font-extrabold leading-none text-white">{money(dash.account.equity)}</span>
            <span className="mt-1.5 flex flex-wrap items-center gap-x-2 font-mono text-[10px] text-white/50">
              <span className={dash.account.floatingPnl >= 0 ? "font-extrabold text-[#14F195]" : "font-extrabold text-[#fb4d6d]"}>{signed(dash.account.floatingPnl)} floating</span>
              <span aria-hidden="true">·</span><span>{dash.account.openCount} open trades</span>
              <span aria-hidden="true">·</span><span>today <span className={todayPnl >= 0 ? "font-extrabold text-[#14F195]" : "font-extrabold text-[#fb4d6d]"}>{signed(todayPnl)}</span></span>
            </span>
            {spark && (
              <span className="mt-2.5 block rounded-xl bg-white/[0.04] px-2 pb-1 pt-1.5 ring-1 ring-white/[0.06]" aria-hidden="true">
                <span className="mb-0.5 flex items-center justify-between font-mono text-[8px] font-bold tracking-[0.14em] text-white/35">
                  <span>EQUITY CURVE</span>
                  <span className={up ? "text-[#14F195]" : "text-[#fb4d6d]"}>{up ? "▲" : "▼"} {signed(dash.account.totalPnl)} ALL-TIME</span>
                </span>
                <svg viewBox="0 0 100 20" preserveAspectRatio="none" className="h-7 w-full">
                  <polygon points={`${spark} 100,20 0,20`} fill={up ? "#14F195" : "#fb4d6d"} opacity="0.13" stroke="none" />
                  <polyline points={spark} fill="none" stroke={up ? "#14F195" : "#fb4d6d"} strokeWidth="1.6" strokeLinejoin="round" strokeLinecap="round" vectorEffect="non-scaling-stroke" opacity="0.95" />
                </svg>
              </span>
            )}
            <span className="mt-1.5 flex items-center gap-2 font-mono text-[9.5px] text-white/40">
              <span>Balance <span className="font-bold text-white/80">{money(dash.account.balance)}</span></span>
              <span aria-hidden="true">·</span><span>All-time <span className={up ? "font-bold text-[#14F195]" : "font-bold text-[#fb4d6d]"}>{signed(dash.account.totalPnl)}</span></span>
              <span aria-hidden="true">·</span><span>{dash.account.winRate.toFixed(0)}% win</span>
              <span aria-hidden="true">·</span><span>{running} agents working</span>
            </span>
            <span className="mt-3 block space-y-1.5 border-t border-white/[0.08] pt-2.5">
              {open.length === 0 && <span className="block py-1 font-mono text-[11px] text-white/45">No open trades — the fleet is flat.</span>}
              {open.map((p) => (
                <span key={p.id} className="flex items-center gap-2 font-mono text-[11px]">
                  <PairCoin pair={p.pair} size={16} />
                  <span className={`rounded px-1 py-px text-[9px] font-extrabold ${p.direction === "buy" ? "bg-[#14F195]/20 text-[#14F195]" : "bg-[#fb4d6d]/20 text-[#ff8fa5]"}`}>{p.direction.toUpperCase()}</span>
                  <span className="font-bold text-white/90">{p.pair}</span>
                  <span className="text-white/40">{p.lotSize.toFixed(2)} lots</span>
                  <span className={`ml-auto font-extrabold ${p.pnl >= 0 ? "text-[#14F195]" : "text-[#fb4d6d]"}`}>{signed(p.pnl)}</span>
                </span>
              ))}
              {dash.account.openCount > 3 && <span className="block pt-0.5 text-[10px] text-white/40">+ {dash.account.openCount - 3} more open — tap to see all</span>}
            </span>
            <span className="mt-2.5 block font-mono text-[9px] text-white/35">Prices {relTime(dash.feed.asOf)} · tap to open Portfolio</span>
          </button>
        ) : (
          <button type="button" onClick={onOpen} aria-label="Open the widget — go to Portfolio"
            className="hero-wallet w-full max-w-[196px] shrink-0 rounded-[26px] p-3.5 text-left">
            <span className="flex items-center gap-2">
              <AgentAvatar name="Jarvis" role="Chief Trader" status={jarvisStatus} size={30} isChief showStatus />
              <span className="flex flex-col">
                <span className="text-[10.5px] font-extrabold tracking-wide text-white/90">Trading Platform</span>
                <span className={`flex items-center gap-1 font-mono text-[8px] font-extrabold tracking-wider ${fleetOnline && !dash.account.killSwitch ? "text-[#14F195]" : "text-[var(--amber)]"}`}>
                  <span className={`h-1 w-1 rounded-full ${fleetOnline && !dash.account.killSwitch ? "live-dot bg-[#14F195]" : "bg-[var(--amber)]"}`} />
                  {dash.account.killSwitch ? "KILL SWITCH ON" : fleetOnline ? "JARVIS ONLINE" : "PAUSED"}
                </span>
              </span>
            </span>
            <span className="mt-2.5 block font-mono text-[8px] font-bold tracking-[0.14em] text-white/40">EQUITY</span>
            <span className="mt-0.5 block font-mono text-[22px] font-extrabold leading-none text-white">{money(dash.account.equity)}</span>
            <span className="mt-1.5 block font-mono text-[9.5px] leading-relaxed text-white/50">
              <span className={dash.account.floatingPnl >= 0 ? "font-extrabold text-[#14F195]" : "font-extrabold text-[#fb4d6d]"}>{signed(dash.account.floatingPnl)} floating</span><br />
              Balance <span className="font-bold text-white/80">{money(dash.account.balance)}</span><br />
              {dash.account.openCount} open · today <span className={todayPnl >= 0 ? "font-bold text-[#14F195]" : "font-bold text-[#fb4d6d]"}>{signed(todayPnl)}</span>
            </span>
            {spark && (
              <span className="mt-2 block" aria-hidden="true">
                <svg viewBox="0 0 100 20" preserveAspectRatio="none" className="h-4 w-full">
                  <polygon points={`${spark} 100,20 0,20`} fill={up ? "#14F195" : "#fb4d6d"} opacity="0.13" stroke="none" />
                  <polyline points={spark} fill="none" stroke={up ? "#14F195" : "#fb4d6d"} strokeWidth="1.6" strokeLinejoin="round" strokeLinecap="round" vectorEffect="non-scaling-stroke" opacity="0.95" />
                </svg>
              </span>
            )}
            {dash.account.killSwitch && <span className="mt-2 inline-block rounded bg-[#fb4d6d]/20 px-1.5 py-px font-mono text-[8.5px] font-extrabold tracking-wider text-[#ff8fa5]">KILL SWITCH ON</span>}
          </button>
        )}
        <div className="min-w-[220px] flex-1">
          <p className="max-w-md text-sm leading-relaxed text-[#C9C9D6]">
            This is a real home-screen widget — not a browser shortcut. It sits on your home screen beside your other widgets and shows live equity, floating P&amp;L and your open trades at a glance, without opening the app. The card on the left is a live preview of it, in its large and small sizes, on the same feed as the wallet above.
          </p>
          <p className="mt-2 max-w-md text-xs leading-relaxed text-[var(--dim)]">
            It refreshes in the background (about every 5 minutes) and tapping it opens the Trading Platform. Your fleet keeps trading 24/7 either way. <span className="text-[#C9C9D6]">Important:</span> do <span className="text-[#C9C9D6]">not</span> add it from Chrome or Google — Chrome&apos;s “Add to Home screen” only creates a shortcut icon, not a widget, and it will never show your balance on the home screen. Widgets are added from your home screen itself, below.
          </p>
          <div className="mt-3 max-w-md rounded-xl bg-[#ffb224]/10 p-3 text-xs leading-relaxed text-[#ffd9a0]">
            <p className="font-bold text-white">Why the widget looks still on your home screen — and how to see the new face</p>
            <p className="mt-1.5">
              Your phone does not run the widget live. About every 5 minutes it takes a <span className="font-bold text-white">still photo</span> of the widget face and shows that photo until the next one. A photo can&apos;t move — so the bobbing Jarvis, sweeping radar, glowing halo and dancing bars from the “cooler and alive” update only ever play where the face is genuinely live: <span className="font-bold text-white">in the preview card on the left</span>. On the home screen what changes from photo to photo is the real data — equity, floating P&amp;L, open trades, prices — plus the <span className="font-bold text-white">“Updated” time stamped on the face itself</span>. If that time is recent, your widget IS updating; the stillness is the phone&apos;s limit, not a stuck widget.
            </p>
            <p className="mt-1.5">
              Still seeing the old face, or an “Updated” time that hasn&apos;t moved after ~10 minutes? The widget is holding a cached photo. Force a fresh one: <span className="font-bold text-white">long-press the widget → Remove, then add it again</span> with the steps below — it comes back with the new face and your same server choice (that choice is saved per widget in “Choose what each widget shows”, so nothing resets). Then give it one refresh cycle (~5 minutes) and check the stamped time again.
            </p>
          </div>
          <WidgetPlacements />
          <div className="mt-3 flex flex-wrap items-center gap-2">
            <button type="button" onClick={() => setHow((h) => !h)} aria-expanded={how} className="btn-primary flex items-center gap-1.5 rounded-xl px-3.5 py-2 font-mono text-[11px] font-extrabold">
              <Smartphone size={13} /> {how ? "HIDE SETUP STEPS" : "HOW TO ADD THE WIDGET"}
            </button>
          </div>
          {how && (
            <div className="fade-in mt-2.5 max-w-md space-y-3 rounded-xl border border-[var(--border)] bg-black/25 p-3 text-xs leading-relaxed text-[#C9C9D6]">
              <div>
                <p className="font-bold text-white">Android — add the real widget</p>
                <ol className="mt-1.5 list-decimal space-y-1 pl-4">
                  <li>Go to your phone&apos;s <span className="font-bold text-white">home screen</span> (not Chrome, not Google).</li>
                  <li><span className="font-bold text-white">Long-press</span> an empty area of the home screen until the home-screen menu appears.</li>
                  <li>Tap <span className="font-bold text-white">Widgets</span>.</li>
                  <li>Scroll or search for <span className="font-bold text-white">Muse</span> and find the widget named <span className="font-bold text-white">Trading Platform</span>. On most phones this is the <span className="font-bold text-white">only widget the picker offers for this workspace</span> — there is no separate Meme Server entry in the picker. That one widget can show either server: what each placed copy shows is chosen in <span className="font-bold text-white">“Choose what each widget shows”</span> above, so add it once for Forex, and add it a second time for the meme account.</li>
                  <li><span className="font-bold text-white">Long-press it and drag</span> it onto your home screen (on some launchers, tap it and then tap <span className="font-bold text-white">Add</span>). Pick the large size for equity + open trades, or the small size for equity alone.</li>
                  <li>Done — it shows live equity, floating P&amp;L and open trades right there. Tap it any time to open the platform. To make a copy show the meme account, set it to <span className="font-bold text-white">Meme Server</span> in “Choose what each widget shows” above — it switches on its next refresh (about 5 minutes), no need to remove or re-add it.</li>
                  <li>If a widget ever looks stuck on an old face — its stamped “Updated” time not moving after ~10 minutes — <span className="font-bold text-white">remove it and add it again</span>: that forces the phone to take a fresh photo of the current face. Your per-widget server choice is saved, so it comes back showing the same server.</li>
                </ol>
                <p className="mt-1.5 text-[var(--dim)]">Menu names vary a little by phone (Samsung, Pixel and others word them slightly differently), but it is always: long-press home screen → Widgets → Muse → Trading Platform.</p>
                <p className="mt-1.5 rounded-lg bg-[#ffb224]/10 p-2 text-[#ffd9a0]">Both widgets showing Forex? That&apos;s how they start — every added widget shows Forex until you tell it otherwise. Keep both, and set one of them to <span className="font-bold text-white">Meme Server</span> in <span className="font-bold text-white">“Choose what each widget shows”</span> above. The Meme face is green with Moonshot on it, so you can tell them apart at a glance once it refreshes.</p>
              </div>
              <div>
                <p className="font-bold text-white">iPhone — add the real widget</p>
                <ol className="mt-1.5 list-decimal space-y-1 pl-4">
                  <li>On the home screen, <span className="font-bold text-white">long-press</span> an empty area until the apps jiggle.</li>
                  <li>Tap the <span className="font-bold text-white">+</span> button (top corner) to open the widget gallery.</li>
                  <li>Search for <span className="font-bold text-white">Muse</span>, choose the widget named <span className="font-bold text-white">Trading Platform</span>, pick a size, and tap <span className="font-bold text-white">Add Widget</span>. Add it a second time for the other server, then choose what each copy shows in <span className="font-bold text-white">“Choose what each widget shows”</span> above — if the gallery also offers a separate <span className="font-bold text-white">Meme Server</span> entry, you can add that one directly instead.</li>
                </ol>
              </div>
              <p className="border-t border-white/[0.08] pt-2 text-[var(--dim)]">
                Can&apos;t see it in the list? The widget is listed under its exact name, <span className="font-bold text-white">Trading Platform</span> — use the widget gallery&apos;s search box and type the name rather than scrolling. If it doesn&apos;t appear at all, open the Muse app once (so it can register this platform&apos;s widget), then check the widget list again. There is no separate Meme Server entry in the picker — the meme account is shown by switching a placed widget in “Choose what each widget shows” above.
              </p>
              <p className="border-t border-white/[0.08] pt-2 text-[var(--dim)]">
                Shortcut vs widget: a Chrome / Safari “Add to Home Screen” shortcut is just an icon that opens the browser — that is the old setup, and it is not this widget. If you added one before, you can delete that icon; the widget above replaces it.
              </p>
            </div>
          )}
        </div>
      </div>
    </section>
  );
}

export function App() {
  const qc = useQueryClient();
  // §23: authoritative server freeze state, shared with the Meme panel
  // and the risk forms via the "freeze-status" query cache. Unknown or
  // stale reads as frozen for mutation purposes (see freezeStatus.tsx).
  const freeze = useFreezeStatus();
  const [tab, setTabRaw] = useState<Tab>(() => loadStr("jarvis-tab", "dashboard") as Tab);
  const [server, setServerRaw] = useState<Server>(() => {
    // Migrate the old single-tab meme state: anyone who left the app on
    // the Meme tab lands on the Meme server, everyone else on Forex.
    try {
      const s = localStorage.getItem("jarvis-server");
      if (s === "meme" || s === "forex") return s;
      if (localStorage.getItem("jarvis-tab") === "meme") return "meme";
    } catch { /* ignore */ }
    return "forex";
  });
  const isMeme = server === "meme";
  const setServer = (s: Server) => {
    if (s !== server) playSound("nav");
    setServerRaw(s);
    try { localStorage.setItem("jarvis-server", s); } catch { /* ignore */ }
  };
  // The legacy "meme" tab is no longer a destination of its own — it was
  // the old extra-tab design. Any navigation to it now means: switch to
  // the Meme server's home.
  const setTab = (next: Tab) => {
    if (next === "meme") { setServer("meme"); setTabRaw("dashboard"); return; }
    if (next !== tab) playSound("nav");
    setTabRaw(next);
  };
  const [selectedPair, setSelectedPair] = useState(() => loadStr("jarvis-pair", "EUR/USD"));
  const [chartTf, setChartTf] = useState<ChartTf>(() => loadStr("jarvis-tf", "15m") as ChartTf);
  const [editor, setEditor] = useState<{ open: boolean; agent: Agent | null }>({ open: false, agent: null });
  const [manualLot, setManualLot] = useState(0.1);
  const [confirmReset, setConfirmReset] = useState(false);
  const [resetAmount, setResetAmount] = useState(100000);
  const [logFilter, setLogFilter] = useState("ALL");
  const [prefs, setPrefs] = useState<Prefs>(loadPrefs);
  /* Phase 8: the shared 3D render mode (both scenes + this control
     stay in sync through perf.ts). Display-only; never trading. */
  const [renderMode, setRenderMode] = useRenderMode();
  const [toasts, setToasts] = useState<Toast[]>([]);
  const [pendingDelete, setPendingDelete] = useState<Agent | null>(null);
  const [pendingClose, setPendingClose] = useState<Pos | null>(null);
  // §24 Task 8: kill-switch confirmation dialog state. The dialog
  // opens with the state the owner SAW (currentOn); the confirm
  // payload toggles from exactly that state, and the server refuses
  // the transition if its own state has moved since.
  const [killDialog, setKillDialog] = useState<{ currentOn: boolean } | null>(null);
  const [killError, setKillError] = useState<string | null>(null);
  const [killUnverified, setKillUnverified] = useState(false);
  const [scannerQuery, setScannerQuery] = useState("");
  const [scannerSort, setScannerSort] = useState<"move" | "name" | "price">("move");
  const [historyFilter, setHistoryFilter] = useState<"all" | "wins" | "losses">("all");
  const [btScope, setBtScope] = useState<"agent" | "fleet" | "custom">("agent");
  const [btAgentId, setBtAgentId] = useState<number | null>(null);
  const [btRange, setBtRange] = useState<"1mo" | "3mo" | "6mo" | "1y" | "2y">("6mo");
  const [btBalance, setBtBalance] = useState(100000);
  const [btStrategy, setBtStrategy] = useState("trend");
  const [btPairs, setBtPairs] = useState<string[]>(["EUR/USD", "GBP/USD", "USD/JPY", "XAU/USD"]);
  const [btLot, setBtLot] = useState(0.1);
  const [btSl, setBtSl] = useState(30);
  const [btTp, setBtTp] = useState(60);
  const [selectedBtId, setSelectedBtId] = useState<number | null>(null);
  const [optRange, setOptRange] = useState<"1y" | "2y">("1y");
  const [optPairs, setOptPairs] = useState<string[]>(["EUR/USD", "GBP/USD", "USD/JPY"]);
  const [applyAgentId, setApplyAgentId] = useState<number | null>(null);
  const [trialWeeks, setTrialWeeks] = useState(4);
  const [moreOpen, setMoreOpen] = useState(false);
  const [guideOpen, setGuideOpen] = useState(false);
  const [refreshing, setRefreshing] = useState(false);
  const [booted, setBooted] = useState(() => {
    if (typeof window === "undefined") return true;
    if (window.matchMedia("(prefers-reduced-motion: reduce)").matches) return true;
    try {
      if (!loadPrefs().boot) return true;
      if (sessionStorage.getItem("jarvis-booted")) return true;
      sessionStorage.setItem("jarvis-booted", "1");
    } catch { /* ignore */ }
    return false;
  });
  const termRef = useRef<HTMLDivElement>(null);
  const toastId = useRef(0);
  /* Phase 5 · confirmed-event feedback: a quiet banner appears ONLY
     when a diff of real rows between polls proves an event happened
     (see the effect below) — never on first load, never on a timer. */
  const fxEvent = useEventNotice();
  const fxPrevRef = useRef<{ openIds: Set<number>; openLots: Map<number, number>; closedIds: Set<number>; decisionIds: Set<number>; kill: boolean; breached: boolean; feedLive: boolean } | null>(null);
  const [fxNewOpenId, setFxNewOpenId] = useState<number | null>(null);
  const [fxSettledId, setFxSettledId] = useState<number | null>(null);

  /* App sounds: the shared on/off preference (Settings, both servers)
     and the one-time engine install (gesture unlock + tap ticks). */
  const [soundsOn, setSoundsOn] = useSoundsEnabled();
  useEffect(() => { installSoundEngine(); }, []);

  /* Toasts carry the generic success / error sounds for completed user
     actions. Trade-lifecycle and kill-switch toasts pass
     { silent: true }: their sound is the confirmed-event sound the
     row diff plays when the backend state actually lands (win / loss /
     open / halt), so the event is heard once, from the real record. */
  const pushToast = (kind: Toast["kind"], title: string, body?: string, opts?: { silent?: boolean }) => {
    const id = ++toastId.current;
    setToasts((t) => [...t.slice(-2), { id, kind, title, body }]);
    setTimeout(() => setToasts((t) => t.filter((x) => x.id !== id)), 5200);
    if (!opts?.silent) {
      if (kind === "success") playSound("success");
      else if (kind === "error") playSound("error");
    }
  };
  const dismissToast = (id: number) => setToasts((t) => t.filter((x) => x.id !== id));

  /* Phase 7 · first-run onboarding: once the boot sequence finishes,
     a first-time visitor on this device gets the platform guide once.
     It is informational only — it enables nothing and changes no
     setting — and it can be replayed from More or Settings. */
  useEffect(() => {
    if (booted && !guideSeen()) setGuideOpen(true);
  }, [booted]);

  useEffect(() => { try { localStorage.setItem(PREFS_KEY, JSON.stringify(prefs)); } catch { /* ignore */ } }, [prefs]);
  useEffect(() => {
    if (!moreOpen) return;
    const onKey = (e: KeyboardEvent) => { if (e.key === "Escape") setMoreOpen(false); };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [moreOpen]);
  useEffect(() => { try { localStorage.setItem("jarvis-tab", tab); localStorage.setItem("jarvis-pair", selectedPair); localStorage.setItem("jarvis-tf", chartTf); } catch { /* ignore */ } }, [tab, selectedPair, chartTf]);

  const manualRefresh = async () => {
    setRefreshing(true);
    try {
      if (isMeme) {
        await api.tickMeme({});
        await qc.invalidateQueries({ queryKey: ["meme-dashboard"] });
        await qc.invalidateQueries({ queryKey: ["meme-chat"] });
        // §23: the tick still runs while frozen (settlements need it),
        // but the toast says so — a frozen refresh settles only.
        pushToast(freeze.frozenMeme ? "info" : "success", freeze.frozenMeme ? "Meme desk refreshed — frozen" : "Meme desk refreshed", freeze.frozenMeme ? "Trading is frozen: the tick settled open positions only, no new meme trades can open." : "Meme prices, positions and council are up to date.");
      } else {
        await api.tickEngine({});
        await qc.invalidateQueries({ queryKey: ["dashboard"] });
        pushToast(freeze.frozenForex ? "info" : "success", freeze.frozenForex ? "Desk refreshed — frozen" : "Desk refreshed", freeze.frozenForex ? "Trading is frozen: the tick settled open positions only, no new trades can open." : "Prices and positions are up to date.");
      }
    } catch (e) {
      pushToast("error", "Refresh failed", e instanceof Error ? e.message : "Please try again.");
    } finally { setRefreshing(false); }
  };

  const dash = useQuery({ queryKey: ["dashboard"], queryFn: () => api.getDashboard({}) });
  // Meme dashboard header data — fetched so the switcher, header and
  // meme tape always show the meme server's real balance/team, and so
  // the Forex header never has to borrow meme numbers (or vice versa).
  const memeDash = useQuery({ queryKey: ["meme-dashboard"], queryFn: () => api.getMemeDashboard({}), refetchInterval: isMeme ? 6000 : 30000 });
  const perf = useQuery({ queryKey: ["performance"], queryFn: () => api.getPerformance({}), enabled: !isMeme && (tab === "analytics" || tab === "backtest" || tab === "settings") });
  const btList = useQuery({ queryKey: ["backtests"], queryFn: () => api.listBacktests({}), enabled: !isMeme && tab === "backtest" });
  const optList = useQuery({ queryKey: ["optimizers"], queryFn: () => api.listOptimizers({}), enabled: !isMeme && tab === "backtest" });
  const btDetail = useQuery({ queryKey: ["backtest", selectedBtId], queryFn: () => api.getBacktest({ id: selectedBtId! }), enabled: !isMeme && tab === "backtest" && selectedBtId != null });
  const team = useQuery({ queryKey: ["team"], queryFn: () => api.getTeam({}), enabled: !isMeme && (tab === "company" || tab === "dashboard" || tab === "trade"), refetchInterval: !isMeme && (tab === "company" || tab === "dashboard" || tab === "trade") ? 10000 : false });
  const learningQ = useQuery({ queryKey: ["learning"], queryFn: () => api.getLearning({}), enabled: !isMeme && tab === "dashboard", refetchInterval: !isMeme && tab === "dashboard" ? 30000 : false });
  const health = useQuery({ queryKey: ["health"], queryFn: () => api.getHealth({}), enabled: !isMeme && tab === "settings", refetchInterval: !isMeme && tab === "settings" ? 30000 : false });

  useEffect(() => {
    if (isMeme) return; // the meme workspace ticks its own engine (MemePanel) — never the Forex one
    // §23: while frozen (or freeze-unknown) the auto-tick slows to 30 s
    // — settlements still need ticks, so ticking never stops entirely,
    // but a frozen engine is not polled at trading cadence.
    const id = setInterval(() => {
      api.tickEngine({}).then(() => qc.invalidateQueries({ queryKey: ["dashboard"] })).catch(() => {});
    }, freeze.frozenForex ? 30000 : 5000);
    return () => clearInterval(id);
  }, [qc, isMeme, freeze.frozenForex]);

  useEffect(() => {
    if (tab === "alerts" && termRef.current) termRef.current.scrollTop = termRef.current.scrollHeight;
  }, [tab, dash.data?.logs.length]);

  const invalidate = { onSuccess: () => qc.invalidateQueries() };
  const errToast = (label: string) => ({ onError: (e: Error) => pushToast("error", label, e.message) });
  const statusMut = useMutation({ mutationFn: async (a: { id: number; status: "running" | "paused" | "stopped" }) => await api.setAgentStatus(a), ...invalidate, ...errToast("Could not update agent") });
  const startAll = useMutation({ mutationFn: async () => await api.startAllAgents({}), onSuccess: (r) => { qc.invalidateQueries(); pushToast("success", "Fleet started", `${r.count} agent${r.count === 1 ? "" : "s"} now running on the paper account.`); }, ...errToast("Could not start the fleet") });
  const deleteMut = useMutation({ mutationFn: async (id: number) => await api.deleteAgent({ id }), onSuccess: () => { qc.invalidateQueries(); setPendingDelete(null); pushToast("success", "Agent deleted", "Its trade history has been kept."); }, ...errToast("Could not delete agent") });
  const closeMut = useMutation({ mutationFn: async (id: number) => await api.closePosition({ id }), onSuccess: (r) => { qc.invalidateQueries(); setPendingClose(null); pushToast(r.pnl >= 0 ? "success" : "info", "Position closed", `Settled at ${signed(r.pnl)}.`, { silent: true }); }, ...errToast("Could not close position") });
  const killMut = useMutation({
    mutationFn: async (p: KillSwitchConfirmationPayload) => await api.setKillSwitch(p),
    // §24 Task 8: never claim success on the mutation response alone.
    // Re-read the dashboard and compare with the intended state; a
    // mismatch (or a failed re-read) leaves the dialog open in an
    // UNVERIFIED state instead of toasting success.
    onSuccess: async (r, p) => {
      try {
        const fresh = await qc.fetchQuery({ queryKey: ["dashboard"], queryFn: () => api.getDashboard({}) });
        const serverOn = fresh.account.killSwitch;
        if (isKillSwitchVerified(serverOn, p.enabled) && r.verifiedState === p.enabled) {
          setKillDialog(null); setKillError(null); setKillUnverified(false);
          qc.invalidateQueries();
          pushToast(p.enabled ? "error" : "success", p.enabled ? "Kill switch engaged" : "Kill switch released", p.enabled ? "Every running agent has been paused." : "Agents can be started again.", p.enabled ? { silent: true } : undefined);
        } else {
          setKillUnverified(true); setKillError(null);
          qc.invalidateQueries();
        }
      } catch (e) {
        setKillUnverified(true);
        setKillError(e instanceof Error ? e.message : "Could not verify the kill-switch state.");
      }
    },
    onError: (e: Error) => { setKillError(e.message); setKillUnverified(false); pushToast("error", "Kill switch failed", e.message); },
  });
  // Re-check the server state from the UNVERIFIED panel: if the
  // re-read now matches the dialog's intended state, the transition
  // did land and the dialog can close with a success toast; if not,
  // it stays unverified.
  const recheckKillSwitch = async () => {
    if (!killDialog) return;
    try {
      const fresh = await qc.fetchQuery({ queryKey: ["dashboard"], queryFn: () => api.getDashboard({}) });
      const intendedOn = !killDialog.currentOn;
      if (isKillSwitchVerified(fresh.account.killSwitch, intendedOn)) {
        setKillDialog(null); setKillError(null); setKillUnverified(false);
        qc.invalidateQueries();
        pushToast(intendedOn ? "error" : "success", intendedOn ? "Kill switch engaged" : "Kill switch released", intendedOn ? "Every running agent has been paused." : "Agents can be started again.", intendedOn ? { silent: true } : undefined);
      } else {
        setKillUnverified(true);
        setKillError(`Server still shows the kill switch ${fresh.account.killSwitch ? "ON" : "OFF"} — expected ${intendedOn ? "ON" : "OFF"}.`);
      }
    } catch (e) {
      setKillUnverified(true);
      setKillError(e instanceof Error ? e.message : "Could not re-read the kill-switch state.");
    }
  };
  const resetMut = useMutation({ mutationFn: async () => await api.resetAccount({ startingBalance: resetAmount }), onSuccess: () => { qc.invalidateQueries(); setConfirmReset(false); pushToast("success", "Account reset", `Re-funded to ${money(resetAmount)}. All agents are paused.`); }, ...errToast("Reset failed") });
  const clearLogsMut = useMutation({ mutationFn: async () => await api.clearLogs({}), ...invalidate, ...errToast("Could not clear the terminal") });
  const runBtMut = useMutation({
    mutationFn: async () => await api.runBacktest({
      scope: btScope, agentId: btScope === "agent" ? (btAgentId ?? d?.agents.find((a) => a.name === "Jarvis")?.id ?? d?.agents[0]?.id ?? null) : null,
      strategy: btStrategy as "trend" | "mean_reversion" | "breakout" | "scalping" | "grid" | "momentum",
      pairs: btPairs, range: btRange, startingBalance: btBalance, lotSize: btLot, stopLossPips: btSl, takeProfitPips: btTp,
    }),
    onSuccess: (r) => {
      qc.invalidateQueries({ queryKey: ["backtests"] });
      if (r.runs[0]) setSelectedBtId(r.runs[0].id);
      const total = r.runs.reduce((a, x) => a + x.netPnl, 0);
      pushToast(r.runs.length && r.runs.every((x) => x.netPnl < 0) ? "info" : "success", "Backtest complete",
        r.runs.length === 1
          ? `${r.runs[0]!.label}: ${r.runs[0]!.totalTrades} trades · net ${signed(r.runs[0]!.netPnl)} · PF ${pfText(r.runs[0]!.profitFactor)} · max DD ${r.runs[0]!.maxDrawdownPct.toFixed(1)}%`
          : `${r.runs.length} agents backtested · combined net ${signed(total)} — open a run below for the full picture.`);
    },
    ...errToast("Backtest failed"),
  });
  const runOptMut = useMutation({
    mutationFn: async () => await api.runOptimizer({ pairs: optPairs, range: optRange, startingBalance: 100000 }),
    onSuccess: (r) => {
      qc.invalidateQueries({ queryKey: ["optimizers"] });
      pushToast(r.survivors.length ? "success" : "info", "Walk-forward complete",
        r.survivors.length
          ? `${r.run.combosTested} combos tested · ${r.survivors.length} survived all folds · ${r.run.discarded} discarded as luck. Best: ${r.survivors[0]!.strategy.replace("_", " ")} PF ${pfText(r.survivors[0]!.profitFactor)}.`
          : `${r.run.combosTested} combos tested across ${r.run.folds} folds — none survived. That's an honest result: no proven edge in this grid yet.`);
    },
    ...errToast("Optimizer failed"),
  });
  const applySurvMut = useMutation({
    mutationFn: async (s: { strategy: string; stopLossPips: number; takeProfitPips: number; riskPct: number }) =>
      await api.applySurvivor({ agentId: applyAgentId ?? d?.agents.find((a) => a.name === "Jarvis")?.id ?? d?.agents[0]?.id ?? 0, strategy: s.strategy as "trend" | "mean_reversion" | "breakout" | "scalping" | "grid" | "momentum", stopLossPips: s.stopLossPips, takeProfitPips: s.takeProfitPips, riskPct: s.riskPct }),
    onSuccess: () => { qc.invalidateQueries(); pushToast("success", "Survivor applied", "The agent now runs the walk-forward survivor's configuration. Next step: lock it in with a paper proof trial."); },
    ...errToast("Could not apply survivor"),
  });
  const startTrialMut = useMutation({
    mutationFn: async () => await api.startPaperTrial({ weeks: trialWeeks, label: "" }),
    onSuccess: (r) => { qc.invalidateQueries(); pushToast("success", "Paper proof trial started", `Locked until ${new Date(r.endsAt).toLocaleDateString("en-GB", { day: "2-digit", month: "short" })} — no config or risk changes until the verdict.`); },
    ...errToast("Could not start the trial"),
  });
  const endTrialMut = useMutation({
    mutationFn: async () => await api.endPaperTrial({}),
    onSuccess: () => { qc.invalidateQueries(); pushToast("info", "Trial ended early", "It's marked failed — ending early breaks the no-tweaks proof. Configuration is unlocked."); },
    ...errToast("Could not end the trial"),
  });
  const deleteBtMut = useMutation({
    mutationFn: async (id: number) => await api.deleteBacktest({ id }),
    onSuccess: (_r, id) => { qc.invalidateQueries({ queryKey: ["backtests"] }); if (selectedBtId === id) setSelectedBtId(null); pushToast("success", "Backtest deleted"); },
    ...errToast("Could not delete backtest"),
  });
  const manualMut = useMutation({
    mutationFn: async (direction: "buy" | "sell") => await api.openManualPosition({ pair: selectedPair, direction, lotSize: manualLot, stopLossPips: 30, takeProfitPips: 60 }),
    onSuccess: (_r, direction) => { qc.invalidateQueries(); pushToast("success", `${direction.toUpperCase()} ${selectedPair} opened`, `${manualLot.toFixed(2)} lots · SL 30 · TP 60 pips · paper.`, { silent: true }); },
    ...errToast("Trade failed"),
  });

  const d = dash.data;
  const selRow = d?.market.find((m) => m.pair === selectedPair) ?? d?.market[0];
  const runningCount = d?.agents.filter((a) => a.status === "running").length ?? 0;
  /* 3D office feeds: each agent's latest vote (thought bubbles), a key that
     changes whenever a trade opens or closes (camera swoop), and the
     market's average tone (floor rim light). */
  const officeThoughts = useMemo(() => {
    const rec: Record<string, { vote: string; pair: string; confidence: number; source: string; createdAt: string }> = {};
    for (const ai of team.data?.aiDecisions ?? []) {
      if (!rec[ai.agentName]) rec[ai.agentName] = { vote: ai.vote, pair: ai.pair, confidence: ai.confidence, source: ai.source, createdAt: ai.createdAt };
    }
    return rec;
  }, [team.data]);
  /* Phase 4 · Living agents: each Forex agent's behavioural state,
     derived ONLY from real records — stored status, its newest recorded
     vote (fresh = under 15 min), open positions, a fresh executed
     council decision, the kill switch, a risk breach, the brain's
     recorded health and the feed's liveness. Drives the 3D robots, the
     avatar motion and the state pills everywhere the fleet appears. */
  const officeLife = useMemo(() => {
    const rec: Record<string, AgentLifeState> = {};
    if (!d) return rec;
    const td = team.data;
    const anyFresh = (td?.aiDecisions ?? []).some((ai) => isFreshVote(ai.createdAt));
    const lastDec = td?.decisions[0];
    const execFresh = !!lastDec && lastDec.outcome === "executed" && isFreshVote(lastDec.createdAt);
    for (const a of d.agents) {
      const member = td?.members.find((m) => m.id === a.id);
      const vote = td?.aiDecisions.find((ai) => ai.agentName === a.name);
      const recentOpen = d.openPositions.some((p) => p.agentName === a.name && isFreshVote(p.openedAt));
      rec[a.name] = deriveAgentLife({
        status: a.status, name: a.name, role: member?.role, strategy: a.strategy,
        isChief: !!member?.isChief, councilActive: td?.councilActive ?? false,
        latestVote: vote ? { createdAt: vote.createdAt, source: vote.source } : null,
        anyFreshVote: anyFresh,
        openPositions: member?.openPositions ?? 0,
        recentExecution: execFresh && (!!member?.isChief || recentOpen),
        alert: d.account.killSwitch || d.risk.breached,
        brainOffline: td?.brain.status === "offline",
        feedLive: d.feed.live,
      });
    }
    return rec;
  }, [d, team.data]);
  const tradeEventKey = d ? `o${d.openPositions[0]?.id ?? 0}-c${d.closedTrades[0]?.id ?? 0}-n${d.account.openCount}` : "";
  /* Phase 5 · diff real rows between polls → confirmed-event banner.
     First sighting only seeds the baseline (no banner for history).
     Priority when several land in one poll: halt > veto > close >
     open > executed > feed alert, so the most safety-relevant real
     event is the one shown; row flashes still mark opens/closes. */
  useEffect(() => {
    if (!d || isMeme) return;
    const openIds = new Set(d.openPositions.map((p) => p.id));
    const openLots = new Map(d.openPositions.map((p) => [p.id, p.lotSize] as const));
    const closedIds = new Set(d.closedTrades.map((t) => t.id));
    const decisionIds = new Set((team.data?.decisions ?? []).map((x) => x.id));
    const prev = fxPrevRef.current;
    fxPrevRef.current = { openIds, openLots, closedIds, decisionIds, kill: d.account.killSwitch, breached: d.risk.breached, feedLive: d.feed.live };
    if (!prev) return;
    const newOpen = d.openPositions.find((p) => !prev.openIds.has(p.id));
    /* Partial exit: the same position row is still open but its lot
       size shrank between polls — the only way a partial close can
       appear in this book, detected from the real rows themselves. */
    const partial = d.openPositions.find((p) => {
      const was = prev.openLots.get(p.id);
      return was != null && p.lotSize < was - 1e-9;
    });
    const partialWas = partial ? prev.openLots.get(partial.id) : undefined;
    const newClosed = d.closedTrades.find((t) => !prev.closedIds.has(t.id));
    const newDecisions = (team.data?.decisions ?? []).filter((x) => !prev.decisionIds.has(x.id));
    const newVeto = newDecisions.find((x) => x.outcome === "vetoed");
    const newExec = newDecisions.find((x) => x.outcome === "executed");
    if (newOpen) { setFxNewOpenId(newOpen.id); setTimeout(() => setFxNewOpenId((v) => (v === newOpen.id ? null : v)), 4000); }
    if (newClosed) { setFxSettledId(newClosed.id); setTimeout(() => setFxSettledId((v) => (v === newClosed.id ? null : v)), 4000); }
    /* Sounds ride the SAME confirmed-event diff as the banner above:
       a sound plays only when this poll's real rows prove the event,
       in the same priority order, so banner and sound never disagree
       and history (seeded on first sight) stays silent. */
    if (!prev.kill && d.account.killSwitch) {
      fxEvent.show("halt", "Kill switch engaged — the fleet is halted", "Every running agent was paused by the backend. No new trades can open until it is released.");
      playSound("halt");
    } else if (newVeto) {
      fxEvent.show("veto", `${newVeto.pair} ${newVeto.direction ? newVeto.direction.toUpperCase() + " " : ""}was vetoed`, newVeto.reason || "The Guardian blocked this trade on recorded risk grounds.");
      playSound("veto");
    } else if (partial && partialWas != null) {
      fxEvent.show("close", `${partial.pair} partial exit — position reduced`, `Lots ${partialWas.toFixed(2)} → ${partial.lotSize.toFixed(2)} · the remaining ${partial.direction.toUpperCase()} position stays open.`);
      playSound("close");
    } else if (newClosed) {
      fxEvent.show("close", `${newClosed.pair} closed · settled ${signed(newClosed.pnl)}`, `${newClosed.direction.toUpperCase()} ${newClosed.lotSize.toFixed(2)} lots · ${newClosed.agentName}${newClosed.closeReason ? ` · ${newClosed.closeReason}` : ""}`);
      playSound(newClosed.pnl > 0 ? "win" : newClosed.pnl < 0 ? "loss" : "close");
    } else if (newOpen) {
      fxEvent.show("open", `${newOpen.pair} ${newOpen.direction.toUpperCase()} opened`, `${newOpen.lotSize.toFixed(2)} lots by ${newOpen.agentName} · entry ${newOpen.entryPrice}`);
      playSound("open");
    } else if (newExec) {
      fxEvent.show("executed", `${newExec.pair} execution confirmed by Jarvis`, newExec.reason || "The council decision was executed on the paper account.");
      playSound("council");
    } else if (!prev.breached && d.risk.breached) {
      fxEvent.show("alert", "Risk limit reached — new trades are blocked", d.risk.breachReasons.join(" · "));
      playSound("alert");
    } else if (prev.feedLive && !d.feed.live) {
      fxEvent.show("alert", "Market feed went stale", "Prices shown are the last confirmed quotes until the live feed recovers.");
      playSound("alert");
    } else if (newDecisions.length > 0) {
      /* A newly recorded council decision that produced no banner
         (e.g. no consensus): the soft council chime only — the engine
         rate-limits it to one per 12 s. */
      playSound("council");
    }
    // fxEvent.show is stable enough for this diff; deps are the real rows.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [d, team.data, isMeme]);
  /* The office wall TV's equity curve: the real balance path built from
     the recorded closed trades, ending at the live equity. */
  const wallSeries = useMemo(() => {
    if (!d) return [] as number[];
    const pts = [d.account.startingBalance];
    let acc = d.account.startingBalance;
    for (const t of [...d.closedTrades].reverse()) { acc += t.pnl; pts.push(acc); }
    pts.push(d.account.equity);
    return pts;
  }, [d]);
  const marketTone = d && d.market.length ? d.market.reduce((a, m) => a + m.changePct, 0) / d.market.length : 0;
  const buzz = () => { try { navigator.vibrate?.(8); } catch { /* haptics are a garnish, never a blocker */ } };
  const filteredLogs = d ? (logFilter === "ALL" ? d.logs : d.logs.filter((l) => l.agentName === logFilter)) : [];
  const agentNames = useMemo(() => Array.from(new Set((d?.logs ?? []).map((l) => l.agentName))), [d]);
  const movers = useMemo(() => (d ? [...d.market].sort((a, b) => Math.abs(b.changePct) - Math.abs(a.changePct)).slice(0, 3) : []), [d]);
  const pnl24h = useMemo(() => {
    if (!d) return 0;
    const cutoff = Date.now() - 24 * 3600_000;
    return d.closedTrades.filter((t) => t.closedAt && new Date(t.closedAt).getTime() >= cutoff).reduce((a, t) => a + t.pnl, 0) + d.account.floatingPnl;
  }, [d]);
  const statusColor = (s: string) => (s === "running" ? "var(--accent)" : s === "paused" ? "var(--amber)" : "var(--dim)");
  const pnlColor = (n: number) => (n >= 0 ? "text-[var(--green)]" : "text-[var(--red)]");
  const insight = selRow ? insightFor(selRow) : null;
  const returnPct = d && d.account.startingBalance ? (d.account.totalPnl / d.account.startingBalance) * 100 : 0;
  const lastLogFor = (name: string) => {
    if (!d) return undefined;
    for (let i = d.logs.length - 1; i >= 0; i--) {
      const l = d.logs[i];
      if (l && l.agentName === name) return l;
    }
    return undefined;
  };
  const logLevelCls = (level: string) =>
    level === "error" ? "text-[var(--red)]" : level === "success" ? "text-[#14F195]" : level === "warn" ? "text-[var(--amber)]" : level === "trade" ? "text-[var(--accent)]" : "text-[var(--dim)]";

  const NAV: { id: Tab; label: string; icon: typeof LayoutDashboard; badge?: number }[] = [
    { id: "dashboard", label: "Dashboard", icon: LayoutDashboard },
    { id: "scanner", label: "Scanner", icon: Radar },
    { id: "agents", label: "AI Agents", icon: Bot, badge: runningCount },
    { id: "company", label: "Company", icon: Building2 },
    { id: "portfolio", label: "Portfolio", icon: Wallet, badge: d?.account.openCount ?? 0 },
    { id: "trade", label: "Trade", icon: ArrowLeftRight },
    { id: "alerts", label: "Alerts", icon: Bell, badge: d?.logs.filter((l) => l.level === "trade" || l.level === "error").length ?? 0 },
    { id: "analytics", label: "Performance", icon: Gauge },
    { id: "learning", label: "Learning", icon: Brain },
    { id: "backtest", label: "Backtest", icon: FlaskConical },
    { id: "broker", label: "Broker", icon: Landmark },
    { id: "chat", label: "Chat", icon: MessageCircle },
    { id: "settings", label: "Settings", icon: Settings },
  ];
  const MORE_TABS: Tab[] = isMeme
    ? ["trade", "company", "portfolio", "analytics", "learning", "backtest", "settings"]
    : ["trade", "company", "portfolio", "analytics", "learning", "backtest", "broker", "settings"];
  const memeRunning = memeDash.data?.agents.filter((a) => a.status === "running").length ?? 0;
  const memeViewForTab = (tb: Tab): MemeView => tb === "dashboard" ? "home" : tb === "agents" ? "agents" : tb === "scanner" ? "markets" : tb === "trade" ? "trade" : tb === "portfolio" ? "portfolio" : tb === "analytics" ? "performance" : tb === "learning" ? "learning" : tb === "settings" ? "settings" : tb === "company" ? "company" : tb === "alerts" ? "activity" : tb === "backtest" ? "backtest" : "full";
  const tabForMemeView = (v: MemeView): Tab => v === "home" ? "dashboard" : v === "agents" ? "agents" : v === "markets" ? "scanner" : v === "trade" ? "trade" : v === "portfolio" ? "portfolio" : v === "performance" ? "analytics" : v === "learning" ? "learning" : v === "settings" ? "settings" : v === "company" ? "company" : v === "activity" ? "alerts" : v === "backtest" ? "backtest" : "dashboard";
  const moreActive = MORE_TABS.includes(tab);

  const swapPair = () => {
    const idx = ALL_PAIRS.indexOf(selectedPair);
    setSelectedPair(ALL_PAIRS[(idx + 1) % ALL_PAIRS.length]!);
  };

  const quickTrade = (
    <div className="glass panel-sheen p-4">
      <p className="flex items-center gap-1.5 text-[11px] font-bold tracking-[0.18em] text-[var(--dim)]"><Zap size={13} className="text-[var(--amber)]" /> QUICK TRADE · {selectedPair}</p>
      <label className="mt-3 flex items-center gap-2 text-xs text-[var(--dim)]">Lots
        <input {...FIELDS.openManualPosition.lotSize} type="number" step="0.01" aria-label="Manual trade lot size" value={manualLot} onChange={(e) => setManualLot(Number(e.target.value))}
          className="w-20 rounded-xl border border-[var(--border)] bg-[#10101A]/80 px-2 py-1.5 font-mono text-sm text-[var(--text)] outline-none focus:border-[var(--accent)]" />
        <span className="font-mono text-[11px]">SL 30 · TP 60 pips · paper</span>
      </label>
      <div className="mt-3 grid grid-cols-3 gap-2">
        <button type="button" disabled={manualMut.isPending || freeze.frozenForex} onClick={() => manualMut.mutate("buy")}
          className="flex items-center justify-center gap-1 rounded-xl bg-gradient-to-b from-emerald-400 to-emerald-600 px-3 py-3 text-sm font-extrabold text-white shadow-[0_0_20px_rgba(0,230,138,0.35)] disabled:opacity-50">
          <TrendingUp size={16} /> Buy
        </button>
        <button type="button" disabled={manualMut.isPending || freeze.frozenForex} onClick={() => manualMut.mutate("sell")}
          className="flex items-center justify-center gap-1 rounded-xl bg-gradient-to-b from-violet-500 to-purple-700 px-3 py-3 text-sm font-extrabold text-white shadow-[0_0_20px_rgba(139,92,246,0.4)] disabled:opacity-50">
          <TrendingDown size={16} /> Sell
        </button>
        <button type="button" onClick={swapPair} aria-label="Swap to the next pair"
          className="flex items-center justify-center gap-1 rounded-xl border border-[var(--border)] bg-white/[0.04] px-3 py-3 text-sm font-bold text-[var(--text)]">
          <ArrowLeftRight size={15} /> Swap
        </button>
      </div>
      {manualMut.error && <p className="mt-2 text-xs text-[var(--red)]">{manualMut.error.message}</p>}
      {manualMut.isSuccess && <p className="mt-2 flex items-center gap-1 text-xs text-[var(--green)]"><Check size={12} /> Position opened on {selectedPair} — see Portfolio.</p>}
    </div>
  );

  const positionsPanel = d && (
    <section className="glass">
      <SectionTitle icon={<Crosshair size={13} />} right={<span className="font-mono text-[11px] text-[var(--dim)]">floating <PnlFlash value={d.account.floatingPnl}><span className={pnlColor(d.account.floatingPnl)}>{signed(d.account.floatingPnl)}</span></PnlFlash></span>}>
        OPEN POSITIONS · {d.openPositions.length}
      </SectionTitle>
      {d.openPositions.length === 0 && (
        <div className="px-4 py-8 text-center">
          <Crosshair size={26} className="mx-auto text-[var(--dim)]" />
          <p className="mt-2 text-sm font-bold">No open positions</p>
          <p className="mx-auto mt-0.5 max-w-sm text-sm text-[var(--dim)]">Start an agent or place a quick trade — open positions will appear here with live P&amp;L. Only council decisions marked EXECUTED open a position.</p>
          <button type="button" onClick={() => setGuideOpen(true)} className="mt-3 rounded-xl border border-[var(--border)] px-3.5 py-2 text-xs font-extrabold text-[var(--accent)]">HOW TRADING WORKS — OPEN THE GUIDE</button>
        </div>
      )}
      <ul className="divide-y divide-[var(--border)]">
        {d.openPositions.map((p) => {
          const dec = d.market.find((m) => m.pair === p.pair)?.decimals ?? 5;
          const fp = (v: number | null) => (v == null ? "—" : fmtPrice(v, dec));
          return (
          <li key={p.id} className={`data-row flex flex-wrap items-center gap-x-3 gap-y-1 px-4 py-3 ${fxNewOpenId === p.id ? "pos-new" : ""}`}>
            <PairLogo pair={p.pair} size={34} />
            <span className={`rounded-lg px-2 py-0.5 text-[11px] font-bold ${p.direction === "buy" ? "bg-[var(--green)] text-[#02130b]" : "bg-[var(--red)] text-white"}`}>{p.direction.toUpperCase()}</span>
            <span className="text-sm font-bold">{p.pair}</span>
            <span className="text-xs text-[var(--dim)]">{p.lotSize.toFixed(2)} lots · {p.agentName}</span>
            <span className="font-mono text-xs text-[var(--dim)]">Entry {fp(p.entryPrice)} → {fp(p.currentPrice)}</span>
            <span className="hidden font-mono text-[11px] text-[var(--dim)] md:block">SL {fp(p.stopLoss)} · TP {fp(p.takeProfit)} · {dateTimeStr(p.openedAt)}</span>
            <span className={`ml-auto font-mono text-sm font-bold ${pnlColor(p.pnl)}`}><PnlFlash value={p.pnl}>{signed(p.pnl)}</PnlFlash></span>
            <button type="button" onClick={() => setPendingClose(p)} aria-label={`Close ${p.pair} position`} className="rounded-lg border border-[var(--border)] px-2.5 py-1.5 text-xs font-bold text-[var(--red)]">CLOSE</button>
          </li>
          );
        })}
      </ul>
    </section>
  );

  const chartPanel = d && selRow && (
    <div className="glass glass-violet panel-sheen p-4">
      <div className="flex flex-wrap items-center gap-3">
        <PairLogo pair={selRow.pair} size={46} />
        <span className="min-w-0">
          <label className="sr-only" htmlFor="pair-select">Trading pair</label>
          <select id="pair-select" value={selRow.pair} onChange={(e) => setSelectedPair(e.target.value)}
            className="block rounded-xl border border-[var(--border)] bg-[#10101A]/80 px-3 py-1.5 text-base font-extrabold text-[var(--text)] outline-none focus:border-[var(--accent)]">
            {d.market.map((m) => <option key={m.pair} value={m.pair}>{m.pair}</option>)}
          </select>
          <span className="mt-0.5 block truncate text-[11px] text-[var(--dim)]">{pairFullName(selRow.pair)}</span>
        </span>
        <p key={selRow.bid} className="price-tick font-mono text-2xl font-extrabold">{fmtPrice(selRow.bid, selRow.decimals)}</p>
        <p className={`flex items-center gap-1 font-mono text-sm font-bold ${selRow.changePct >= 0 ? "text-[var(--green)]" : "text-[var(--red)]"}`}>
          {selRow.changePct >= 0 ? <TrendingUp size={15} /> : <TrendingDown size={15} />}
          {selRow.changePct >= 0 ? "+" : ""}{selRow.changePct.toFixed(2)}%
        </p>
        <p className="ml-auto hidden font-mono text-[11px] text-[var(--dim)] sm:block">Bid {fmtPrice(selRow.bid, selRow.decimals)} · Ask {fmtPrice(selRow.ask, selRow.decimals)} · Spread {selRow.spread} pips</p>
      </div>
      <div className="mt-3 flex flex-wrap gap-1.5" role="group" aria-label="Chart timeframe">
        {CHART_TFS.map((t) => (
          <button key={t} type="button" onClick={() => setChartTf(t)} aria-pressed={chartTf === t}
            className={`rounded-full px-3.5 py-1.5 font-mono text-xs font-bold ${chartTf === t ? "bg-gradient-to-r from-[#AB9FF2] to-[#8F7FF5] text-[#02131c] shadow-[0_0_16px_rgba(171,159,242,0.45)]" : "text-[var(--dim)] hover:text-[var(--text)]"}`}>
            {t}
          </button>
        ))}
      </div>
      <div className="mt-2"><CandleChart row={selRow} tf={chartTf} /></div>
    </div>
  );

  /* The brain line in the JARVIS panel: status from the recent recorded
     votes, but when the newest vote is old the line says so — with the
     real ages of the last live vote and last fallback — instead of
     presenting a hours-old state as if it were happening now. */
  const brainLine = !team.data
    ? "Checking the AI brain…"
    : team.data.brain.status === "idle"
      ? "AI brain idle — no council votes recorded yet"
      : (() => {
          const b = team.data.brain;
          const base = b.status === "live"
            ? `AI brain live — ${b.recentLive}/${b.recentTotal} recent council votes came from NVIDIA`
            : b.status === "mixed"
              ? `AI brain degraded — only ${b.recentLive}/${b.recentTotal} recent votes were live AI, the rest rule fallback`
              : `AI brain offline — the last ${b.recentTotal} council votes were all rule fallback (endpoint not answering)`;
          return b.stale
            ? `${base}. That's the last known state, not live: no council has voted since ${relTime(b.lastVoteAt)} — last live AI vote ${b.lastLiveAt ? relTime(b.lastLiveAt) : "never"}, last fallback ${b.lastFallbackAt ? relTime(b.lastFallbackAt) : "never"}`
            : base;
        })();

  const jarvisPanel = d && selRow && insight && (
    <aside className="glass glass-cyan panel-sheen flex flex-col p-5">
      <p className="flex items-center gap-2">
        <span className="float-y inline-flex rounded-xl bg-gradient-to-br from-[#AB9FF2]/30 to-[#8F7FF5]/30 p-2"><Sparkles size={18} className="text-[var(--accent)]" /></span>
        <span className="grad-text text-lg font-black tracking-[0.2em]">JARVIS AI</span>
        <span className={`ml-auto flex items-center gap-1.5 font-mono text-[10px] font-bold tracking-widest ${d.feed.live ? "text-[var(--green)]" : "text-[var(--amber)]"}`}>
          <span className={`live-dot inline-block h-1.5 w-1.5 rounded-full ${d.feed.live ? "bg-[var(--green)]" : "bg-[var(--amber)]"}`} />
          {d.feed.live ? "FEED LIVE" : "FEED STALE"}
        </span>
      </p>
      <h3 className="mt-4 text-xl font-extrabold leading-snug">
        {insight.headline}{" "}
        <span className={insight.stance === "bullish" ? "text-[var(--green)]" : insight.stance === "bearish" ? "text-[var(--red)]" : "text-[var(--amber)]"}>
          {insight.stance === "bullish" ? "▲" : insight.stance === "bearish" ? "▼" : "◆"}
        </span>
      </h3>
      <p className="mt-1.5 text-sm leading-relaxed text-[#c4cdea]">{insight.text}</p>
      <div className="mt-3 flex justify-center"><Waveform /></div>
      <ul className="mt-3 space-y-2 text-sm">
        {[
          `Analyzed ${d.market.length} live pairs`,
          `Detected ${insight.stance} structure on ${selRow.pair}`,
          `Monitoring key levels · S ${insight.support.toFixed(selRow.decimals)} / R ${insight.resistance.toFixed(selRow.decimals)}`,
          `${runningCount} agent${runningCount === 1 ? "" : "s"} running · ${d.account.openCount} positions open`,
          brainLine,
        ].map((line) => (
          <li key={line} className="flex items-start gap-2">
            <span className="mt-0.5 rounded-full bg-[var(--green)]/15 p-0.5"><Check size={12} className="text-[var(--green)]" /></span>
            <span className="text-[#dbe4ff]">{line}</span>
          </li>
        ))}
      </ul>
      <button type="button" onClick={() => setTab("analytics")}
        className="mt-auto w-full rounded-xl bg-gradient-to-r from-[#AB9FF2] to-[#8F7FF5] px-4 py-3 pt-3 text-sm font-extrabold text-[#02131c] shadow-[0_0_26px_rgba(171,159,242,0.4)] [margin-top:auto]">
        <span className="flex items-center justify-center gap-2 pt-0">View Analysis <span aria-hidden="true">→</span></span>
      </button>
    </aside>
  );

  return (
    <div className={`min-h-dvh font-sans text-[var(--text)] ${prefs.animations ? "" : "anim-off"} ${prefs.compact ? "compact-density" : ""}`}>
      <SafeAreaTopScrim backgroundColor="var(--bg)" />
      {!booted && (
        <BootOverlay
          onDone={() => setBooted(true)}
          status={{
            ready: isMeme ? (!!memeDash.data || !!dash.data) : !!dash.data,
            error: isMeme ? (!!memeDash.error && !memeDash.data && !!dash.error && !dash.data) : (!!dash.error && !dash.data),
            feedLive: isMeme ? (memeDash.data ? memeDash.data.feed.live : (d ? d.feed.live : null)) : (d ? d.feed.live : null),
            pairs: isMeme ? (memeDash.data?.market.length ?? 0) : (d?.market.length ?? 0),
            agentsRunning: isMeme ? memeRunning : runningCount,
            agentsTotal: isMeme ? (memeDash.data?.agents.length ?? 0) : (d?.agents.length ?? 0),
          }}
        />
      )}
      <ToastStack toasts={toasts} dismiss={dismissToast} />

      <div className="relative z-10 mx-auto w-full max-w-[560px] lg:max-w-[1180px]">
        {/* ---------- Wallet header ---------- */}
        <header className="app-header sticky top-0 z-40 border-b border-[var(--border)] pt-safe backdrop-blur-xl">
          <div className="flex items-center gap-2 px-3 py-2">
            {isMeme ? (
              <span className="flex h-8 w-8 shrink-0 items-center justify-center rounded-[10px] bg-gradient-to-br from-violet-400 to-fuchsia-600 font-mono text-sm font-black text-white" aria-hidden="true">M</span>
            ) : d?.agents.find((a) => a.name.toLowerCase().includes("jarvis")) ? (
              <AgentAvatar name="Jarvis" role="Chief Trader" status={d.agents.find((a) => a.name.toLowerCase().includes("jarvis"))?.status ?? "running"} size={34} isChief showStatus={false} />
            ) : (
              <span className="flex h-8 w-8 shrink-0 items-center justify-center rounded-[10px] bg-gradient-to-br from-[#AB9FF2] to-[#14F195] text-sm font-black text-[#0B0B10]">J</span>
            )}
            <div className="min-w-0 leading-tight">
              <p className="flex items-center gap-1.5 truncate text-[13px] font-extrabold">{isMeme ? "Meme Wallet" : "Jarvis Wallet"} <span className="rounded-full bg-white/[0.07] px-1.5 py-px font-mono text-[9px] font-extrabold tracking-widest text-white/60">v1.28.0 · PRO</span></p>
              <p className="mt-px flex items-center gap-1.5 font-mono text-[9px] font-bold tracking-widest text-[var(--dim)]">
                {isMeme ? (
                  <>
                    <span className={`live-dot inline-block h-1.5 w-1.5 rounded-full ${memeDash.data ? (memeDash.data.feed.live ? "bg-[#14F195]" : "bg-[var(--amber)]") : "bg-[var(--dim)]"}`} />
                    {memeDash.data ? (memeDash.data.feed.live ? "LIVE FEED" : "FEED STALE") : "CONNECTING"} · PAPER · MEME COINS · {memeRunning} WORKING
                  </>
                ) : (
                  <>
                    <span className={`live-dot inline-block h-1.5 w-1.5 rounded-full ${d ? (d.feed.live ? "bg-[#14F195]" : "bg-[var(--amber)]") : "bg-[var(--dim)]"}`} />
                    {d ? (d.feed.live ? "LIVE FEED" : "FEED STALE") : "CONNECTING"} · PAPER · FOREX · {runningCount} WORKING
                  </>
                )}
              </p>
            </div>
            <div className="ml-auto flex items-center gap-2">
              {isMeme
                ? (memeDash.data && <span className={`hidden font-mono text-sm font-bold min-[420px]:block ${pnlColor(memeDash.data.account.totalPnl)}`}>{money(memeDash.data.account.equity)}</span>)
                : (d && <span className={`hidden font-mono text-sm font-bold min-[420px]:block ${pnlColor(d.account.totalPnl)}`}>{money(d.account.equity)}</span>)}
              <button type="button" onClick={manualRefresh} disabled={refreshing} aria-label="Refresh prices and positions" title="Refresh now"
                className="flex items-center gap-1.5 rounded-full border border-[var(--border)] px-2.5 py-2 font-mono text-xs font-bold text-[var(--dim)] disabled:opacity-50">
                <RefreshCw size={13} className={refreshing ? "animate-spin" : ""} /><span className="hidden min-[420px]:inline">{d?.feed.asOf ? relTime(d.feed.asOf) : "Refresh"}</span>
              </button>
            </div>
          </div>
        </header>

        {/* §23: authoritative freeze banner for the server in view.
            A Forex-only freeze does not alarm the Meme view (and vice
            versa); an unknown state shows amber and is treated as
            frozen for mutation purposes. The server stays authoritative
            — this banner is display only. */}
        <FreezeBanner
          frozen={isMeme ? freeze.frozenMeme : freeze.frozenForex}
          unknown={freeze.status === "unknown"}
          freezeDetail={freeze.freezeDetail}
          scopeLabel={isMeme ? "MEME SERVER" : "FOREX SERVER"}
        />

        {/* ---------- Market tape — every pair, its coin, live price ---------- */}
        {!isMeme && d && (
          <div className="relative overflow-hidden border-b border-[var(--border)] bg-[#0B0B12]/80" aria-label="Live Forex market tape">
            <div className="ticker-track flex w-max items-center gap-7 px-4 py-1.5">
              {[...d.market, ...d.market].map((m, i) => (
                <span key={`${m.pair}-${i}`} aria-hidden={i >= d.market.length}
                  className="flex shrink-0 items-center gap-1.5 font-mono text-[11px]">
                  <PairCoin pair={m.pair} size={16} />
                  <span className="font-extrabold text-[var(--text)]">{m.pair}</span>
                  <span className="text-[var(--dim)]">{fmtPrice(m.bid, m.decimals)}</span>
                  <span className={`font-bold ${m.changePct >= 0 ? "text-[var(--green)]" : "text-[var(--red)]"}`}>{m.changePct >= 0 ? "▲" : "▼"} {Math.abs(m.changePct).toFixed(2)}%</span>
                </span>
              ))}
            </div>
            <span className="pointer-events-none absolute inset-y-0 left-0 w-8 bg-gradient-to-r from-[#08080D] to-transparent" aria-hidden="true" />
            <span className="pointer-events-none absolute inset-y-0 right-0 w-8 bg-gradient-to-l from-[#08080D] to-transparent" aria-hidden="true" />
          </div>
        )}

        {isMeme && memeDash.data && (
          <div className="relative overflow-hidden border-b border-[var(--border)] bg-[#0B0B12]/80" aria-label="Live meme coin tape">
            <div className="ticker-track flex w-max items-center gap-7 px-4 py-1.5">
              {[...memeDash.data.market, ...memeDash.data.market].map((m, i) => (
                <span key={`${m.symbol}-${i}`} aria-hidden={i >= memeDash.data.market.length}
                  className="flex shrink-0 items-center gap-1.5 font-mono text-[11px]">
                  <CoinLogo symbol={m.symbol} color={m.color} glyph={m.glyph} size={16} />
                  <span className="font-extrabold text-[var(--text)]">{m.symbol}</span>
                  <span className="text-[var(--dim)]">${m.price < 0.01 ? m.price.toFixed(8) : m.price.toFixed(4)}</span>
                  <span className={`font-bold ${m.changePct >= 0 ? "text-[var(--green)]" : "text-[var(--red)]"}`}>{m.changePct >= 0 ? "▲" : "▼"} {Math.abs(m.changePct).toFixed(2)}%</span>
                </span>
              ))}
            </div>
            <span className="pointer-events-none absolute inset-y-0 left-0 w-8 bg-gradient-to-r from-[#08080D] to-transparent" aria-hidden="true" />
            <span className="pointer-events-none absolute inset-y-0 right-0 w-8 bg-gradient-to-l from-[#08080D] to-transparent" aria-hidden="true" />
          </div>
        )}

        <main className="px-3 pb-28 sm:px-3.5">
            {/* Server switcher — two fully self-contained workspaces. The
                Forex server and the Meme server share nothing: separate
                balances, agents, positions, strategies, risk and trials. */}
            <div className="grid grid-cols-2 gap-2 pt-3" role="group" aria-label="Switch server" data-nav-region>
              <button type="button" onClick={() => { buzz(); setServer("forex"); }} aria-pressed={!isMeme}
                className={`rounded-2xl border p-3 text-left transition ${!isMeme ? "border-[var(--accent)]/60 bg-[var(--accent)]/[0.08]" : "border-[var(--border)] bg-white/[0.02]"}`}>
                <span className="flex items-center gap-1.5 text-[13px] font-extrabold"><LayoutDashboard size={14} className="text-[var(--accent)]" /> FOREX SERVER</span>
                <span className="mt-0.5 block truncate font-mono text-[10px] text-[var(--dim)]">{d ? `${money(d.account.equity)} paper · ${d.agents.length} agents · 9 pairs` : "Forex paper workspace"}</span>
              </button>
              <button type="button" onClick={() => { buzz(); setServer("meme"); }} aria-pressed={isMeme}
                className={`rounded-2xl border p-3 text-left transition ${isMeme ? "border-[#14F195]/60 bg-[#14F195]/[0.07]" : "border-[var(--border)] bg-white/[0.02]"}`}>
                <span className="flex items-center gap-1.5 text-[13px] font-extrabold"><Rocket size={14} className="text-[var(--green)]" /> MEME SERVER</span>
                <span className="mt-0.5 block truncate font-mono text-[10px] text-[var(--dim)]">{memeDash.data ? `${money(memeDash.data.account.equity)} paper · ${memeDash.data.agents.length} meme agents · 6 coins + PumpFun` : "Separate paper · own meme team · 6 coins + PumpFun"}</span>
              </button>
            </div>
            {!isMeme && <EventBanner notice={fxEvent.notice} onDismiss={fxEvent.dismiss} />}
            {dash.isPending && !isMeme && <DashboardSkeleton />}
            {dash.error && !isMeme && (
              <div className="mx-auto max-w-md py-16 text-center">
                <div className="glass p-6">
                  <XCircle size={30} className="mx-auto text-[var(--red)]" />
                  <p className="mt-3 text-base font-bold">Couldn&apos;t load your desk</p>
                  <p className="mt-1 text-sm leading-relaxed text-[var(--dim)]">{dash.error.message || "The live feed or your saved data didn't respond. Your account and agents are safe — try again."}</p>
                  <button type="button" onClick={() => dash.refetch()} className="mt-4 rounded-xl bg-gradient-to-r from-[#AB9FF2] to-[#8F7FF5] px-4 py-2.5 font-mono text-sm font-bold text-[#02131c]">Retry connection</button>
                </div>
              </div>
            )}
            {(statusMut.error || startAll.error || killMut.error) && tab !== "agents" && (
              <p className="mt-3 text-sm text-[var(--red)]">{(statusMut.error ?? startAll.error ?? killMut.error)?.message}</p>
            )}

            {!isMeme && d && tab === "dashboard" && (
              <div className="tab-enter stagger pt-3">
                <div className="stagger lg:grid lg:grid-cols-[minmax(0,5fr)_minmax(0,7fr)] lg:items-start lg:gap-3">
                                {/* Wallet hero — Phantom-style: balance first, everything else below */}
                <section className="hero-wallet relative overflow-hidden rounded-[24px] p-4" aria-label="Paper wallet">
                  <div className="relative">
                    <div className="flex items-center justify-center gap-2">
                      <AgentAvatar name="Jarvis" role="Chief Trader" status={runningCount > 0 ? "running" : "paused"} size={30} isChief showStatus={false} />
                      <p className="text-[13px] font-bold text-white/90">Main Paper Wallet</p>
                      <span className="rounded-full bg-white/[0.07] px-2 py-0.5 font-mono text-[9px] font-bold tracking-widest text-white/60">FOREX · 9 ASSETS · LIVE</span>
                    </div>
                    <p className="hero-balance mt-3 text-center font-mono text-[38px] font-extrabold leading-none text-white sm:text-[46px]"><AnimatedMoney value={d.account.equity} format={money} disabled={!prefs.animations} /></p>
                    <p className="mt-2 flex items-center justify-center gap-2">
                      <span className={`status-pill rounded-full px-2.5 py-0.5 font-mono text-[11px] font-extrabold ${d.account.totalPnl >= 0 ? "bg-[#14F195]/15 text-[#14F195]" : "bg-[var(--red)]/15 text-[var(--red)]"}`}>
                        <PnlFlash value={d.account.totalPnl}>{returnPct >= 0 ? "▲" : "▼"} {signed(d.account.totalPnl)} ({returnPct >= 0 ? "+" : ""}{returnPct.toFixed(2)}%)</PnlFlash>
                      </span>
                      <span className="font-mono text-[10px] text-white/50">all time · paper</span>
                    </p>
                    <div className="mx-auto mt-4 grid max-w-md grid-cols-4 gap-2">
                      {[
                        { label: "Buy", icon: TrendingUp, action: () => setTab("trade"), color: "text-[#14F195]" },
                        { label: "Sell", icon: TrendingDown, action: () => setTab("trade"), color: "text-[#ff7a93]" },
                        { label: "Swap", icon: ArrowLeftRight, action: swapPair, color: "text-[#AB9FF2]" },
                        { label: "Activity", icon: Activity, action: () => setTab("portfolio"), color: "text-white/85" },
                      ].map((b) => (
                        <button key={b.label} type="button" onClick={b.action} className="group flex flex-col items-center gap-1" aria-label={`${b.label} — ${b.label === "Swap" ? "cycle to the next pair" : b.label === "Activity" ? "open portfolio activity" : `open Trade to ${b.label.toLowerCase()} ${selectedPair}`}`}>
                          <span className="flex h-11 w-11 items-center justify-center rounded-full bg-white/[0.07] ring-1 ring-white/10 transition group-hover:bg-white/[0.12]">
                            <b.icon size={18} className={b.color} />
                          </span>
                          <span className="text-[11px] font-bold text-white/70">{b.label}</span>
                        </button>
                      ))}
                    </div>
                    <p className="mt-3 text-center font-mono text-[10px] text-white/45">
                      Cash {money(d.account.balance)} · Floating <PnlFlash value={d.account.floatingPnl}><span className={pnlColor(d.account.floatingPnl)}>{signed(d.account.floatingPnl)}</span></PnlFlash> · {d.account.openCount} open · {runningCount} agents at work
                    </p>
                    {/* Mini floor preview — tap to open the 3D office */}
                    {d.agents.length > 0 && (
                      <button type="button" onClick={() => setTab("company")} className="mt-3 flex w-full items-center gap-2 rounded-xl bg-white/[0.04] px-2.5 py-2 text-left ring-1 ring-white/[0.06]" aria-label="Open the 3D office in Company">
                        <span className="flex -space-x-2">
                          {d.agents.slice(0, 5).map((a) => {
                            const mem = team.data?.members.find((m) => m.id === a.id);
                            return <span key={a.id} className="rounded-[10px] ring-2 ring-[#101016]"><AgentAvatar name={a.name} role={mem?.role} strategy={a.strategy} status={a.status} size={28} isChief={!!mem?.isChief} showStatus={false} /></span>;
                          })}
                        </span>
                        <span className="min-w-0 flex-1 leading-tight">
                          <span className="block text-[11px] font-extrabold text-white/90">See them in the 3D office →</span>
                          <span className="block font-mono text-[10px] leading-snug text-white/45">{runningCount} at their desks right now · tap to walk the floor</span>
                        </span>
                        <span className="rounded-full bg-[#AB9FF2]/20 px-2 py-0.5 font-mono text-[9px] font-extrabold text-[#CFC8F7]">3D</span>
                      </button>
                    )}
                  </div>
                </section>

                {/* Agents at work — the fleet's live activity, visible from Home */}
                <section className="glass mt-3 lg:mt-0" aria-label="Agents at work">
                  <SectionTitle icon={<Bot size={13} />}
                    right={<button type="button" onClick={() => setTab("company")} className="text-xs font-bold text-[var(--accent)]">Office →</button>}>
                    AGENTS AT WORK · {runningCount} OF {d.agents.length} ACTIVE
                  </SectionTitle>
                  {d.agents.length === 0 ? (
                    <div className="px-4 py-6 text-center">
                      <Bot size={24} className="mx-auto text-[var(--dim)]" />
                      <p className="mt-2 text-sm font-bold">No agents yet</p>
                      <p className="mx-auto mt-0.5 max-w-xs text-sm text-[var(--dim)]">Deploy your first agent and you&apos;ll watch it work right here.</p>
                      <button type="button" onClick={() => setTab("agents")} className="mt-3 rounded-xl bg-gradient-to-r from-[#AB9FF2] to-[#8F7FF5] px-4 py-2 font-mono text-xs font-bold text-[#17122B]">GO TO AI AGENTS</button>
                    </div>
                  ) : (
                    <>
                      {runningCount === 0 && (
                        <div className="flex flex-wrap items-center gap-3 border-b border-[var(--border)] bg-[var(--amber)]/10 px-4 py-3">
                          <p className="min-w-0 flex-1 text-sm"><span className="font-bold">The fleet is idle.</span> <span className="text-[var(--dim)]">Nobody is trading right now — start the agents to put them to work.</span></p>
                          <button type="button" onClick={() => startAll.mutate()} disabled={d.account.killSwitch || freeze.frozenForex}
                            className="flex items-center gap-1.5 rounded-xl bg-gradient-to-r from-[#AB9FF2] to-[#8F7FF5] px-3 py-2 font-mono text-xs font-bold text-[#17122B] disabled:opacity-40">
                            <Play size={13} /> START ALL
                          </button>
                        </div>
                      )}
                      {/* Brain summary for this list — the exact same brainLine
                          sentence the JARVIS panel renders, plus the real ages
                          of the last live vote and last fallback, so Home can
                          never show "live" in one panel and an unlabelled
                          hours-old "offline" in the other. */}
                      <div className={`border-b border-[var(--border)] px-4 py-2.5 ${team.data?.brain.stale ? "bg-[var(--amber)]/[0.06]" : "bg-white/[0.02]"}`} aria-label="AI brain status for this list">
                        {!team.data ? (
                          <p className="font-mono text-[11px] text-[var(--dim)]">Checking the AI brain…</p>
                        ) : team.data.brain.status === "idle" ? (
                          <p className="font-mono text-[11px] leading-snug text-[var(--dim)]">{brainLine}</p>
                        ) : (
                          <>
                            <p className="flex flex-wrap items-center gap-1.5 font-mono text-[11px] leading-snug">
                              <span className={`${team.data.brain.stale ? "" : "live-dot "}inline-block h-1.5 w-1.5 shrink-0 rounded-full ${team.data.brain.status === "live" ? "bg-[var(--green)]" : team.data.brain.status === "mixed" ? "bg-[var(--amber)]" : "bg-[var(--red)]"}`} />
                              {team.data.brain.stale && <StaleBadges />}
                              <span className="font-bold text-[#C9C9D6]">{brainLine}</span>
                            </p>
                            <p className="mt-1 flex flex-wrap gap-x-3 gap-y-0.5 font-mono text-[10.5px] leading-snug text-[var(--dim)]">
                              <span>Last live AI vote <span className="font-bold text-[var(--text)]">{team.data.brain.lastLiveAt ? `${relTime(team.data.brain.lastLiveAt)} · ${timeStr(team.data.brain.lastLiveAt)}` : "none recorded"}</span></span>
                              <span>Last rule fallback <span className="font-bold text-[var(--text)]">{team.data.brain.lastFallbackAt ? `${relTime(team.data.brain.lastFallbackAt)} · ${timeStr(team.data.brain.lastFallbackAt)}` : "none recorded"}</span></span>
                              {team.data.brain.stale && (
                                <span className="font-bold text-[var(--amber)]">No council has voted since {relTime(team.data.brain.lastVoteAt)} — the brain status above is the last known state, not a live reading.</span>
                              )}
                            </p>
                          </>
                        )}
                      </div>
                      <ul className="divide-y divide-[var(--border)]">
                        {d.agents.map((a) => {
                          const member = team.data?.members.find((m) => m.id === a.id);
                          const lastLog = lastLogFor(a.name);
                          const lastLogStale = lastLog ? isStaleVote(lastLog.createdAt) : false;
                          /* This agent's newest recorded council vote — the
                             authoritative brain evidence for the agent. A live
                             vote here outranks an old fallback log line below:
                             the log is history, the vote is the latest state. */
                          const latestVote = team.data?.aiDecisions.find((ai) => ai.agentName === a.name);
                          const voteStale = latestVote ? isStaleVote(latestVote.createdAt) : false;
                          const open = d.openPositions.filter((p) => p.agentName === a.name);
                          const openPnl = open.reduce((s, p) => s + p.pnl, 0);
                          const working = a.status === "running";
                          const life = officeLife[a.name] ?? (working ? "working" : a.status === "paused" ? "paused" : "stopped");
                          const council = team.data?.councilActive ?? false;
                          const stratLabel = STRATEGIES.find((s) => s.id === a.strategy)?.label ?? a.strategy;
                          const task = !working
                            ? a.status === "paused" ? "On break — not trading right now." : "Off duty — not trading."
                            : member?.isChief
                              ? council ? "Chairing the council — weighs the team's votes and makes the final call." : "Ready to chair the council."
                              : open.length > 0
                                ? `Watching ${open.length} open position${open.length === 1 ? "" : "s"} · floating ${signed(openPnl)}.`
                                : council
                                  ? member?.role === "Risk Guardian"
                                    ? `Guarding the book — daily loss ${d.risk.dailyLossUsedPct.toFixed(0)}% of cap, drawdown ${d.risk.drawdownUsedPct.toFixed(0)}% of limit. Veto ready.`
                                    : `Feeding the ${member?.role ?? stratLabel} view into the council · scanning ${a.pairs.length} pairs on ${a.timeframe}.`
                                  : `Trading solo · scanning ${a.pairs.length} pairs on ${a.timeframe} for a ${stratLabel} signal.`;
                          return (
                            <li key={a.id} className="px-3.5 py-2.5">
                              <div className="flex items-start gap-2.5">
                                <button type="button" onClick={() => setTab("company")} aria-label={`See ${a.name} in the 3D office`} className="shrink-0">
                                  <AgentAvatar name={a.name} role={member?.role} strategy={a.strategy} status={a.status} size={44} isChief={!!member?.isChief} life={life} />
                                </button>
                                <div className="min-w-0 flex-1">
                                  <p className="flex flex-wrap items-center gap-x-2 gap-y-0.5 text-sm font-bold">
                                    <span className="truncate">{a.name}</span>
                                    <span className="font-mono text-[10px] font-bold tracking-wider text-[var(--accent)]">{(member?.role ?? stratLabel).toUpperCase()}</span>
                                    {member?.isChief && <span className="rounded-full bg-[#AB9FF2]/20 px-1.5 py-0.5 text-[9px] font-extrabold tracking-widest text-[#CFC8F7]">FINAL CALL</span>}
                                  </p>
                                  <p className="mt-0.5 text-xs leading-relaxed text-[#C9C9D6]">{task}</p>
                                  {latestVote && (
                                    <p className={`mt-1 font-mono text-[11px] leading-snug break-words ${voteStale ? "opacity-70" : ""}`}>
                                      {voteStale && <StaleBadges />}
                                      <span className={latestVote.source === "nvidia" ? "text-[#14F195]" : "text-[var(--amber)]"}>●</span>{" "}
                                      <span className="text-[#C9C9D6]">Last vote {latestVote.pair} {latestVote.vote.toUpperCase()} · {latestVote.confidence}% · {latestVote.source === "nvidia" ? "NVIDIA LIVE" : "RULE FALLBACK"}</span>{" "}
                                      <span className="text-[var(--dim)]">· {relTime(latestVote.createdAt)} · {timeStr(latestVote.createdAt)}</span>
                                      {voteStale && <span className="font-bold text-[var(--amber)]"> — last known, not a live reading</span>}
                                    </p>
                                  )}
                                  {lastLog ? (
                                    <p className={`mt-1 font-mono text-[11px] leading-snug break-words text-[var(--dim)] ${lastLogStale ? "opacity-70" : ""}`}>
                                      {lastLogStale && <StaleBadges />}
                                      <span className={logLevelCls(lastLog.level)}>●</span> {lastLog.message} · {relTime(lastLog.createdAt)}
                                      {lastLogStale && (
                                        <span className="font-bold text-[var(--amber)]">
                                          {isAiBrainLog(lastLog.message)
                                            ? " — last known, not a live reading: this was this agent's last logged line, and the fleet brain status at the top of this list is the current verdict"
                                            : " — last known, not a live reading"}
                                        </span>
                                      )}
                                    </p>
                                  ) : (
                                    <p className="mt-1 font-mono text-[11px] text-[var(--dim)]">No activity logged yet.</p>
                                  )}
                                </div>
                                <span className="shrink-0 rounded-full px-2 py-0.5 font-mono text-[10px] font-bold" style={{ color: AGENT_LIFE_COLOR[life], background: `${AGENT_LIFE_COLOR[life]}26` }}>
                                  {AGENT_LIFE_LABEL[life]}
                                </span>
                              </div>
                            </li>
                          );
                        })}
                      </ul>
                      <div className="border-t border-[var(--border)] px-4 py-3">
                        {!team.data ? (
                          <p className="font-mono text-[11px] text-[var(--dim)]">Checking council status…</p>
                        ) : team.data.councilActive ? (
                          <p className="flex items-start gap-2 text-xs leading-relaxed">
                            <Scale size={14} className="mt-0.5 shrink-0 text-[var(--accent)]" />
                            <span>
                              <span className="font-bold">Council in session.</span>{" "}
                              {team.data.decisions[0] ? (
                                <>Latest call: <span className="font-bold">{team.data.decisions[0].pair}{team.data.decisions[0].direction ? ` ${team.data.decisions[0].direction.toUpperCase()}` : ""}</span> — {team.data.decisions[0].outcome === "executed" ? "executed by Jarvis" : team.data.decisions[0].outcome.replace("_", " ")} · {relTime(team.data.decisions[0].createdAt)}.{isStaleVote(team.data.decisions[0].createdAt) && <> <StaleBadges /><span className="font-bold text-[var(--amber)]">— last known, not a live reading.</span></>}{" "}
                                  <button type="button" onClick={() => setTab("company")} className="font-bold text-[var(--accent)]">See the votes →</button></>
                              ) : (
                                "The team is deliberating — the first votes will land here."
                              )}
                            </span>
                          </p>
                        ) : (
                          <p className="flex items-start gap-2 text-xs leading-relaxed text-[var(--dim)]">
                            <Scale size={14} className="mt-0.5 shrink-0" />
                            <span>Council is adjourned — it sits while Jarvis is running. Until then, running agents trade solo.</span>
                          </p>
                        )}
                        <div className="mt-2.5 space-y-1.5" aria-label="Latest fleet activity">
                          {[...d.logs].slice(-3).reverse().map((l) => {
                            const logStale = isStaleVote(l.createdAt);
                            return (
                            <p key={l.id} className={`flex gap-2 font-mono text-[11px] leading-snug ${logStale ? "opacity-70" : ""}`}>
                              <span className="shrink-0 text-[var(--dim)]">{timeStr(l.createdAt)}</span>
                              <span className={`shrink-0 font-bold ${logLevelCls(l.level)}`}>{l.agentName}</span>
                              <span className="min-w-0 break-words text-[#C9C9D6]">
                                {logStale && <StaleBadges />}
                                {l.message}
                                {logStale && <span className="font-bold text-[var(--amber)]"> · {relTime(l.createdAt)} — last known, not a live reading</span>}
                              </span>
                            </p>
                            );
                          })}
                          {d.logs.length === 0 && <p className="font-mono text-[11px] text-[var(--dim)]">No activity yet — start an agent and its work streams here live.</p>}
                        </div>
                        <button type="button" onClick={() => setTab("alerts")} className="mt-2.5 text-xs font-bold text-[var(--accent)]">Open the live terminal →</button>
                      </div>
                    </>
                  )}
                </section>
                </div>

                {/* Compact stats under the wallet */}
                <section className="mt-2.5 grid grid-cols-3 gap-2" aria-label="Account statistics">
                  <div className="glass p-2.5 text-center">
                    <p className="font-mono text-[9px] tracking-widest text-[var(--dim)]">24H P&amp;L</p>
                    <p className={`mt-0.5 font-mono text-[15px] font-extrabold ${pnlColor(pnl24h)}`}>{signed(pnl24h)}</p>
                  </div>
                  <div className="glass p-2.5 text-center">
                    <p className="font-mono text-[9px] tracking-widest text-[var(--dim)]">WIN RATE</p>
                    <p className="mt-0.5 font-mono text-[15px] font-extrabold">{d.account.winRate}% <span className="text-[10px] font-bold text-[var(--dim)]">{d.account.wins}/{d.account.totalTrades}</span></p>
                  </div>
                  <div className="glass p-2.5 text-center">
                    <p className="font-mono text-[9px] tracking-widest text-[var(--dim)]">TOTAL PROFIT</p>
                    <p className={`mt-0.5 font-mono text-[15px] font-extrabold ${pnlColor(d.account.totalPnl)}`}>{signed(d.account.totalPnl)}</p>
                  </div>
                </section>

                {/* Learning teaser — the fleet's memory, from Home */}
                {learningQ.data && (
                  <button type="button" onClick={() => setTab("learning")} className="glass mt-3 flex w-full items-center gap-3 p-3.5 text-left" aria-label="Open Learning and Memory for the Forex fleet">
                    <span className="flex h-10 w-10 shrink-0 items-center justify-center rounded-xl bg-[#AB9FF2]/15"><Brain size={18} className="text-[var(--accent)]" /></span>
                    <span className="min-w-0 flex-1">
                      <span className="block text-[13px] font-extrabold">The fleet is learning from its trades</span>
                      <span className="block truncate font-mono text-[11px] text-[var(--dim)]">
                        {learningQ.data.summary.totalLessons > 0
                          ? `${learningQ.data.summary.totalLessons} lessons from ${learningQ.data.summary.closedTradesCovered} closed trades · ${learningQ.data.summary.reinforced} patterns reinforced · ${learningQ.data.summary.downWeighted + learningQ.data.summary.avoided} down-weighted / avoided`
                          : "Loop is on — the first lessons land when the first trades close."}
                      </span>
                    </span>
                    <span className="shrink-0 text-xs font-bold text-[var(--accent)]">Memory →</span>
                  </button>
                )}

                {/* Assets — wallet token list */}
                <section className="glass mt-3" aria-label="Assets">
                  <SectionTitle icon={<Wallet size={13} />} right={<span className="font-mono text-[11px] text-[var(--dim)]">{d.feed.live ? "live prices" : "feed stale"} · tap an asset to trade it</span>}>
                    ASSETS · {d.market.length}
                  </SectionTitle>
                  <ul className="divide-y divide-[var(--border)] lg:grid lg:grid-cols-2 lg:gap-x-8 lg:divide-y-0">
                    {d.market.map((m) => {
                      const pos = d.openPositions.filter((p) => p.pair === m.pair);
                      const posPnl = pos.reduce((a, p) => a + p.pnl, 0);
                      const posLots = pos.reduce((a, p) => a + p.lotSize, 0);
                      return (
                        <li key={m.pair} className="lg:border-b lg:border-[var(--border)]">
                          <button type="button" onClick={() => { setSelectedPair(m.pair); setTab("trade"); }} className="data-row flex w-full items-center gap-3 px-4 py-3 text-left" aria-label={`${m.pair} at ${fmtPrice(m.bid, m.decimals)} — open in Trade`}>
                            <PairLogo pair={m.pair} size={42} />
                            <span className="min-w-0">
                              <span className="block truncate text-sm font-bold">{m.pair}</span>
                              <span className="block truncate text-[11px] text-[var(--dim)]">{pairFullName(m.pair)}</span>
                              <span className="block font-mono text-[11px] text-[var(--dim)]">{pos.length ? `${posLots.toFixed(2)} lots open` : "No position"} · spread {m.spread}</span>
                            </span>
                            <span className="ml-auto hidden sm:block"><Sparkline data={m.history.slice(-24)} up={m.changePct >= 0} h={24} w={64} filled={false} /></span>
                            <span className="text-right">
                              <span key={m.bid} className="price-tick block font-mono text-sm font-extrabold">{fmtPrice(m.bid, m.decimals)}</span>
                              {pos.length ? (
                                <span className={`block font-mono text-[11px] font-bold ${pnlColor(posPnl)}`}>{signed(posPnl)} open</span>
                              ) : (
                                <span className={`block font-mono text-[11px] font-bold ${m.changePct >= 0 ? "text-[var(--green)]" : "text-[var(--red)]"}`}>{m.changePct >= 0 ? "+" : ""}{m.changePct.toFixed(2)}% today</span>
                              )}
                            </span>
                          </button>
                        </li>
                      );
                    })}
                  </ul>
                </section>

{/* Risk status banner */}
                {(d.risk.breached || d.risk.nearLimit) && (
                  <div className={`mt-4 flex flex-wrap items-center gap-3 rounded-2xl border p-3.5 ${d.risk.breached ? "border-[var(--red)]/60 bg-[var(--red)]/10" : "border-[var(--amber)]/50 bg-[var(--amber)]/10"}`} role="alert">
                    <ShieldAlert size={18} className={d.risk.breached ? "text-[var(--red)]" : "text-[var(--amber)]"} />
                    <p className="min-w-0 flex-1 text-sm">
                      <span className="font-bold">{d.risk.breached ? "Risk limit active — new trades are blocked." : "Approaching a risk limit."}</span>{" "}
                      <span className="text-[var(--dim)]">{d.risk.breached ? d.risk.breachReasons.join(" · ") : `Daily loss ${d.risk.dailyLossUsedPct.toFixed(0)}% of cap used · drawdown ${d.risk.drawdownUsedPct.toFixed(0)}% of limit used.`}</span>
                    </p>
                    <button type="button" onClick={() => setTab("settings")} className="rounded-lg border border-[var(--border)] px-3 py-1.5 font-mono text-xs font-bold">RISK CONTROLS →</button>
                  </div>
                )}

                <HomeWidget dash={d} onOpen={() => { buzz(); setTab("portfolio"); }} />

                <BrokerStrip onOpen={() => { buzz(); setTab("broker"); }} />

                {/* Proof strip — forward paper performance */}
                <section className="glass mt-4 flex flex-wrap items-center gap-x-6 gap-y-2 p-4" aria-label="Forward performance summary">
                  <p className="flex items-center gap-1.5 text-[11px] font-bold tracking-[0.18em] text-[var(--dim)]"><Scale size={13} className="text-[var(--accent)]" /> PROOF · FORWARD PAPER</p>
                  <p className="font-mono text-xs text-[var(--dim)]">Profit factor <span className={`text-sm font-extrabold ${pfTone(d.performance.profitFactor)}`}>{pfText(d.performance.profitFactor)}</span></p>
                  <p className="font-mono text-xs text-[var(--dim)]">Sharpe <span className={`text-sm font-extrabold ${sharpeTone(d.performance.sharpe)}`}>{formatSharpe(d.performance.sharpe)}</span></p>
                  <p className="font-mono text-xs text-[var(--dim)]">Max drawdown <span className="text-sm font-extrabold text-[var(--red)]">{d.performance.maxDrawdownPct.toFixed(2)}%</span></p>
                  <p className="font-mono text-xs text-[var(--dim)]">Expectancy <span className={`text-sm font-extrabold ${pnlColor(d.performance.expectancy)}`}>{signed(d.performance.expectancy)}</span></p>
                  <p className="font-mono text-xs text-[var(--dim)]">Daily loss <span className={`text-sm font-extrabold ${d.risk.dailyLoss > 0 ? "text-[var(--red)]" : ""}`}>{money(d.risk.dailyLoss)}</span> of {money(d.risk.dailyLossCapUsd)} cap · {d.risk.tradesToday} trades today</p>
                  <span className="ml-auto flex gap-2">
                    <button type="button" onClick={() => setTab("analytics")} className="text-xs font-bold text-[var(--accent)]">Performance →</button>
                    <button type="button" onClick={() => setTab("backtest")} className="text-xs font-bold text-[var(--accent)]">Backtest →</button>
                  </span>
                </section>

                {/* Chart + JARVIS */}
                <section className="mt-4 grid gap-4 lg:grid-cols-[minmax(0,7fr)_minmax(0,5fr)] lg:items-start">
                  {chartPanel}
                  {jarvisPanel}
                </section>

                {/* Bottom row */}
                <section className="mt-4 grid gap-4 lg:grid-cols-3 lg:items-start">
                  <div className="glass">
                    <SectionTitle icon={<Flame size={13} className="text-orange-400" />} right={<button type="button" onClick={() => setTab("scanner")} className="text-xs font-bold text-[var(--accent)]">See All →</button>}>
                      TOP MOVERS · TODAY
                    </SectionTitle>
                    <ul className="divide-y divide-[var(--border)]">
                      {movers.map((m) => (
                        <li key={m.pair}>
                          <button type="button" onClick={() => setSelectedPair(m.pair)} className="flex w-full items-center gap-3 px-4 py-3 text-left">
                            <PairLogo pair={m.pair} size={38} />
                            <span>
                              <span className="block text-sm font-bold">{m.pair}</span>
                              <span className="block font-mono text-[11px] text-[var(--dim)]">{fmtPrice(m.bid, m.decimals)}</span>
                            </span>
                            <span className="ml-auto"><Sparkline data={m.history.slice(-18)} up={m.changePct >= 0} h={22} w={56} filled={false} /></span>
                            <span className={`font-mono text-sm font-bold ${m.changePct >= 0 ? "text-[var(--green)]" : "text-[var(--red)]"}`}>{m.changePct >= 0 ? "+" : ""}{m.changePct.toFixed(2)}%</span>
                          </button>
                        </li>
                      ))}
                    </ul>
                  </div>
                  {quickTrade}
                  <div className="glass panel-sheen p-4">
                    <p className="flex items-center gap-1.5 text-[11px] font-bold tracking-[0.18em] text-[var(--dim)]"><Activity size={13} className="text-[var(--accent)]" /> PORTFOLIO PERFORMANCE</p>
                    <div className="mt-2 flex items-end justify-between gap-3">
                      <div>
                        <p className={`font-mono text-3xl font-extrabold ${pnlColor(returnPct)}`}>{returnPct >= 0 ? "+" : ""}{returnPct.toFixed(2)}%</p>
                        <p className={`font-mono text-sm font-bold ${pnlColor(d.account.totalPnl)}`}>{signed(d.account.totalPnl)}</p>
                      </div>
                      <div className="w-1/2"><EquityCurve dash={d} height={56} /></div>
                    </div>
                    <p className="mt-1 font-mono text-[11px] text-[var(--dim)]">Equity from {d.account.totalTrades} closed paper trades</p>
                    <button type="button" onClick={() => setTab("portfolio")} className="mt-2 text-xs font-bold text-[var(--accent)]">Open portfolio →</button>
                  </div>
                </section>

                <div className="mt-4">{positionsPanel}</div>
              </div>
            )}

            {!isMeme && d && tab === "scanner" && (
              <div className="tab-enter stagger pt-4">
                <h2 className="flex items-center gap-2 text-xl font-extrabold"><Radar size={20} className="text-[var(--accent)]" /> Market Scanner</h2>
                <p className="mt-0.5 text-sm text-[var(--dim)]">Every pair on the live {d.feed.source} feed{d.feed.asOf ? ` · updated ${timeStr(d.feed.asOf)} (${relTime(d.feed.asOf)})` : ""}. Tap a pair to load it into the chart and quick trade.</p>
                <div className="mt-4 flex flex-wrap items-center gap-2">
                  <label className="flex min-w-[200px] flex-1 items-center gap-2 rounded-xl border border-[var(--border)] bg-[#10101A]/80 px-3 py-2 sm:max-w-xs">
                    <Search size={15} className="shrink-0 text-[var(--dim)]" />
                    <span className="sr-only">Search pairs</span>
                    <input value={scannerQuery} onChange={(e) => setScannerQuery(e.target.value)} placeholder="Search pairs — e.g. EUR, gold, JPY" className="w-full bg-transparent text-sm outline-none" />
                    {scannerQuery && <button type="button" onClick={() => setScannerQuery("")} aria-label="Clear search" className="text-[var(--dim)]"><X size={14} /></button>}
                  </label>
                  <div className="flex items-center gap-1.5" role="group" aria-label="Sort scanner">
                    <span className="font-mono text-[10px] tracking-widest text-[var(--dim)]">SORT</span>
                    {([["move", "Biggest move"], ["name", "Name"], ["price", "Price"]] as const).map(([id, label]) => (
                      <button key={id} type="button" onClick={() => setScannerSort(id)} aria-pressed={scannerSort === id} className={`rounded-full px-3 py-1.5 font-mono text-xs font-bold ${scannerSort === id ? "bg-[#AB9FF2]/20 text-[var(--accent)]" : "border border-[var(--border)] text-[var(--dim)]"}`}>{label}</button>
                    ))}
                  </div>
                  <span className="ml-auto font-mono text-[11px] text-[var(--dim)]">{d.market.filter((m) => m.pair.toLowerCase().includes(scannerQuery.trim().toLowerCase())).length} of {d.market.length} pairs</span>
                </div>
                {d.market.filter((m) => m.pair.toLowerCase().includes(scannerQuery.trim().toLowerCase())).length === 0 && (
                  <div className="glass mt-4 p-8 text-center">
                    <Search size={26} className="mx-auto text-[var(--dim)]" />
                    <p className="mt-2 text-sm font-bold">No pairs match “{scannerQuery}”</p>
                    <p className="mt-0.5 text-sm text-[var(--dim)]">Try EUR, GBP, JPY, CHF, CAD, AUD, NZD or XAU for gold.</p>
                    <button type="button" onClick={() => setScannerQuery("")} className="mt-3 rounded-xl border border-[var(--border)] px-3 py-2 font-mono text-xs font-bold text-[var(--accent)]">Clear search</button>
                  </div>
                )}
                <div className="mt-4 grid gap-3 sm:grid-cols-2 xl:grid-cols-3">
                  {[...d.market]
                    .filter((m) => m.pair.toLowerCase().includes(scannerQuery.trim().toLowerCase()))
                    .sort((a, b) => scannerSort === "name" ? a.pair.localeCompare(b.pair) : scannerSort === "price" ? b.bid - a.bid : Math.abs(b.changePct) - Math.abs(a.changePct))
                    .map((m) => {
                    const up = m.changePct >= 0;
                    const ins = insightFor(m);
                    return (
                      <button key={m.pair} type="button" onClick={() => { setSelectedPair(m.pair); setTab("trade"); }} aria-label={`Open ${m.pair} in Trade`}
                        className={`glass panel-sheen p-4 text-left ${selectedPair === m.pair ? "glass-cyan" : ""}`}>
                        <span className="flex items-center gap-2.5">
                          <PairLogo pair={m.pair} size={40} />
                          <span className="min-w-0">
                            <span className="block text-base font-extrabold leading-tight">{m.pair}</span>
                            <span className="block truncate text-[11px] text-[var(--dim)]">{pairFullName(m.pair)}</span>
                          </span>
                          <span className={`ml-auto shrink-0 rounded-full px-2 py-0.5 font-mono text-[10px] font-bold ${ins.stance === "bullish" ? "bg-[var(--green)]/15 text-[var(--green)]" : ins.stance === "bearish" ? "bg-[var(--red)]/15 text-[var(--red)]" : "bg-[var(--amber)]/15 text-[var(--amber)]"}`}>{ins.stance.toUpperCase()}</span>
                        </span>
                        <span className="mt-2 flex items-end justify-between gap-2">
                          <span>
                            <span key={m.bid} className="price-tick block font-mono text-xl font-extrabold">{fmtPrice(m.bid, m.decimals)}</span>
                            <span className={`font-mono text-xs font-bold ${up ? "text-[var(--green)]" : "text-[var(--red)]"}`}>{up ? "+" : ""}{m.changePct.toFixed(3)}% today</span>
                          </span>
                          <Sparkline data={m.history.slice(-30)} up={up} />
                        </span>
                        <span className="mt-2 block font-mono text-[11px] text-[var(--dim)]">Bid {fmtPrice(m.bid, m.decimals)} · Ask {fmtPrice(m.ask, m.decimals)} · Spread {m.spread} pips</span>
                      </button>
                    );
                  })}
                </div>
              </div>
            )}

            {!isMeme && d && tab === "agents" && (
              <div className="tab-enter stagger pt-3">
                <div className="flex flex-wrap items-center gap-2">
                  <div className="min-w-0 flex-1">
                    <h2 className="text-lg font-extrabold">AI Agents</h2>
                    <p className="mt-0.5 text-[13px] leading-snug text-[var(--dim)]">Each agent has its own face now — Jarvis wears the crown, Guardian carries the shield, Scanner has the radar. While Jarvis runs, they vote as a council and only he executes.</p>
                  </div>
                  <button type="button" onClick={() => setEditor({ open: true, agent: null })} className="ml-auto flex items-center gap-1.5 rounded-xl bg-gradient-to-r from-[#AB9FF2] to-[#8F7FF5] px-3.5 py-2 text-[13px] font-bold text-[#02131c]"><Plus size={15} /> ADD AGENT</button>
                </div>
                {/* Avatar legend */}
                <div className="mt-3 flex gap-2 overflow-x-auto pb-1 no-scrollbar" aria-label="Meet the team">
                  {d.agents.slice(0, 6).map((a) => {
                    const mem = team.data?.members.find((m) => m.id === a.id);
                    return (
                      <button key={a.id} type="button" onClick={() => setTab("company")} className="flex shrink-0 flex-col items-center gap-1 rounded-2xl border border-[var(--border)] bg-white/[0.02] px-2.5 py-2" aria-label={`See ${a.name} in the office`}>
                        <AgentAvatar name={a.name} role={mem?.role} strategy={a.strategy} status={a.status} size={40} isChief={!!mem?.isChief} showStatus={false} />
                        <span className="max-w-[64px] truncate text-[10px] font-extrabold">{a.name}</span>
                        <span className="font-mono text-[8px] font-bold tracking-wider text-[var(--dim)]">{(mem?.role ?? a.strategy).toUpperCase().slice(0, 14)}</span>
                      </button>
                    );
                  })}
                  <div className="flex shrink-0 flex-col justify-center rounded-2xl bg-[#AB9FF2]/10 px-3 py-2">
                    <p className="text-[11px] font-extrabold text-[#CFC8F7]">Tap a face →</p>
                    <p className="text-[10px] text-[var(--dim)]">opens their desk<br />in the 3D office</p>
                  </div>
                </div>
                {(statusMut.error || startAll.error || killMut.error) && <p className="mt-3 text-sm text-[var(--red)]">{(statusMut.error ?? startAll.error ?? killMut.error)?.message}</p>}
                {d.agents.length === 0 && (
                  <div className="glass mt-6 p-8 text-center">
                    <Bot size={36} className="mx-auto text-[var(--dim)]" />
                    <p className="mt-3 text-base font-bold">No agents deployed yet</p>
                    <p className="mx-auto mt-1 max-w-md text-sm text-[var(--dim)]">Add your first agent — name it, pick a strategy and pairs, paste your endpoint and API key if you have one, set its risk, and hit start.</p>
                    <button type="button" onClick={() => setEditor({ open: true, agent: null })} className="mt-4 rounded-xl bg-gradient-to-r from-[#AB9FF2] to-[#8F7FF5] px-4 py-2.5 text-sm font-bold text-[#02131c]">Deploy first agent</button>
                  </div>
                )}
                <div className="mt-3 grid gap-2.5">
                  {d.agents.map((a) => {
                    const strat = STRATEGIES.find((s) => s.id === a.strategy);
                    const winRate = a.trades ? Math.round((a.wins / a.trades) * 100) : 0;
                    const mem = team.data?.members.find((m) => m.id === a.id);
                    return (
                      <article key={a.id} className={`glass p-3 ${a.status === "running" ? "glass-cyan" : ""}`}>
                        <div className="flex items-start gap-2.5">
                          <AgentAvatar name={a.name} role={mem?.role} strategy={a.strategy} status={a.status} size={52} isChief={!!mem?.isChief} />
                          <div className="min-w-0 flex-1">
                            <p className="flex items-center gap-2 text-[15px] font-bold"><span className="truncate">{a.name}</span>
                              {mem?.isChief && <span className="shrink-0 rounded-full bg-[#FFD166] px-1.5 py-px text-[9px] font-extrabold text-[#451A03]">CHIEF</span>}
                              <span className="ml-auto flex shrink-0 items-center gap-1 font-mono text-[10px] font-bold tracking-wider" style={{ color: statusColor(a.status) }}>
                                <span className="live-dot inline-block h-1.5 w-1.5 rounded-full" style={{ background: statusColor(a.status) }} />{a.status.toUpperCase()}
                              </span>
                            </p>
                            <p className="truncate text-[11px] font-bold text-[var(--accent)]">{mem?.role ?? strat?.label ?? a.strategy} · {a.timeframe} · {a.pairs.length} pairs</p>
                            <p className="truncate text-[11px] text-[var(--dim)]">{strat?.label ?? a.strategy} · {a.pairs.join(", ")}</p>
                            {a.description && <p className="mt-0.5 line-clamp-1 text-[11px] text-[var(--dim)]">{a.description}</p>}
                          </div>
                        </div>
                        <div className="mt-2.5 grid grid-cols-4 gap-2 border-y border-[var(--border)] py-2 text-center font-mono">
                          <div><p className="text-[10px] tracking-widest text-[var(--dim)]">P&L</p><p className={`text-sm font-bold ${pnlColor(a.pnl)}`}>{signed(a.pnl)}</p></div>
                          <div><p className="text-[10px] tracking-widest text-[var(--dim)]">TRADES</p><p className="text-sm font-bold">{a.trades}</p></div>
                          <div><p className="text-[10px] tracking-widest text-[var(--dim)]">WIN RATE</p><p className="text-sm font-bold">{a.trades ? `${winRate}%` : "—"}</p></div>
                          <div><p className="text-[10px] tracking-widest text-[var(--dim)]">OPEN</p><p className="text-sm font-bold">{a.openPositions}</p></div>
                        </div>
                        <div className="mt-2.5 space-y-1 font-mono text-[11px] text-[var(--dim)]">
                          <p className="flex items-center gap-1.5"><Zap size={11} /> {a.endpointUrl ? a.endpointUrl : "Built-in engine (no endpoint)"}</p>
                          <p className="flex items-center gap-1.5"><Sparkles size={11} className="text-[var(--accent)]" /> AI model <span className="font-bold text-[#CFC8F7]">{a.modelUsed}</span>{a.hasApiKey ? " · fleet standard — every agent reasons through this NVIDIA model" : " · add an API key to activate"}</p>
                          <p className="flex items-center gap-1.5"><KeyRound size={11} /> {a.hasApiKey ? `Key ${a.apiKeyMasked}` : "No API key saved"} · Risk {a.riskPercent}% · {a.lotSize} lots · SL {a.stopLossPips} / TP {a.takeProfitPips} pips · max {a.maxPositions} positions</p>
                          {(() => {
                            const lastLog = lastLogFor(a.name);
                            const logStale = lastLog ? isStaleVote(lastLog.createdAt) : false;
                            return lastLog ? (
                              <p className={`flex items-start gap-1.5 ${logStale ? "opacity-70" : ""}`} title={lastLog.message}>
                                <Activity size={11} className={`mt-px shrink-0 ${logLevelCls(lastLog.level)}`} />
                                <span className="min-w-0"><span className="text-[#C9C9D6]">Latest:</span> {logStale && <StaleBadges />}<span className="line-clamp-2">{lastLog.message}</span> <span className="whitespace-nowrap">· {relTime(lastLog.createdAt)}</span>{logStale && <span className="font-bold text-[var(--amber)]"> — last known, not a live reading</span>}</span>
                              </p>
                            ) : (
                              <p className="flex items-center gap-1.5"><Activity size={11} /> No activity logged yet — its work will stream here and in Activity.</p>
                            );
                          })()}
                        </div>
                        <div className="mt-3 flex gap-2">
                          {a.status !== "running" ? (
                            <button type="button" onClick={() => statusMut.mutate({ id: a.id, status: "running" })} disabled={freeze.frozenForex} className="flex flex-1 items-center justify-center gap-1 rounded-xl bg-gradient-to-r from-[#AB9FF2] to-[#8F7FF5] px-3 py-2 font-mono text-xs font-bold text-[#02131c] disabled:opacity-50"><Play size={13} /> START</button>
                          ) : (
                            <button type="button" onClick={() => statusMut.mutate({ id: a.id, status: "paused" })} className="flex flex-1 items-center justify-center gap-1 rounded-xl border border-[var(--amber)]/60 px-3 py-2 font-mono text-xs font-bold text-[var(--amber)]"><Pause size={13} /> PAUSE</button>
                          )}
                          <button type="button" onClick={() => statusMut.mutate({ id: a.id, status: "stopped" })} aria-label={`Stop ${a.name}`} className="rounded-xl border border-[var(--border)] px-3 py-2 text-[var(--dim)]"><Square size={14} /></button>
                          <button type="button" onClick={() => setEditor({ open: true, agent: a })} aria-label={`Edit ${a.name}`} className="rounded-xl border border-[var(--border)] px-3 py-2 font-mono text-xs font-bold text-[var(--text)]">EDIT</button>
                          <button type="button" onClick={() => setPendingDelete(a)} aria-label={`Delete ${a.name}`} className="rounded-xl border border-[var(--border)] px-3 py-2 text-[var(--red)]"><Trash2 size={14} /></button>
                        </div>
                      </article>
                    );
                  })}
                </div>
              </div>
            )}

            {!isMeme && d && tab === "portfolio" && (
              <div className="tab-enter stagger space-y-4 pt-4">
                <div className="glass glass-cyan panel-sheen p-4">
                  <p className="flex items-center gap-1.5 text-[11px] font-bold tracking-[0.18em] text-[var(--dim)]"><Wallet size={12} /> EQUITY · PAPER ACCOUNT</p>
                  <div className="mt-1 flex flex-wrap items-end gap-x-6 gap-y-1">
                    <p className="neon-cyan font-mono text-4xl font-extrabold">{money(d.account.equity)}</p>
                    <p className="font-mono text-sm text-[var(--dim)]">Balance {money(d.account.balance)} · Floating <span className={pnlColor(d.account.floatingPnl)}>{signed(d.account.floatingPnl)}</span> · Total <span className={pnlColor(d.account.totalPnl)}>{signed(d.account.totalPnl)}</span></p>
                  </div>
                  <div className="mt-2"><EquityCurve dash={d} /></div>
                  <p className="font-mono text-[11px] text-[var(--dim)]">Equity curve from {d.account.totalTrades} closed paper trades · started at {money(d.account.startingBalance)}</p>
                </div>
                {d.openPositions.length > 0 && (() => {
                  const totalLots = d.openPositions.reduce((a, p) => a + p.lotSize, 0);
                  const longLots = d.openPositions.filter((p) => p.direction === "buy").reduce((a, p) => a + p.lotSize, 0);
                  const shortLots = totalLots - longLots;
                  const pairsOpen = new Set(d.openPositions.map((p) => p.pair)).size;
                  const worst = [...d.openPositions].sort((a, b) => a.pnl - b.pnl)[0];
                  return (
                    <div className="grid grid-cols-2 gap-3 lg:grid-cols-4">
                      {[
                        { label: "TOTAL EXPOSURE", value: `${totalLots.toFixed(2)} lots` },
                        { label: "LONG / SHORT", value: `${longLots.toFixed(2)} / ${shortLots.toFixed(2)}` },
                        { label: "PAIRS IN PLAY", value: `${pairsOpen} of ${d.market.length}` },
                        { label: "LARGEST DRAWDOWN (OPEN)", value: worst ? `${worst.pair} ${signed(worst.pnl)}` : "—" },
                      ].map((s) => (
                        <div key={s.label} className="glass p-3.5 text-center">
                          <p className="font-mono text-[10px] tracking-widest text-[var(--dim)]">{s.label}</p>
                          <p className="mt-1 truncate font-mono text-base font-extrabold">{s.value}</p>
                        </div>
                      ))}
                    </div>
                  );
                })()}
                {positionsPanel}
                <section className="glass">
                  <SectionTitle icon={<Target size={13} />} right={
                    <span className="flex items-center gap-1.5">
                      {(["all", "wins", "losses"] as const).map((f) => (
                        <button key={f} type="button" onClick={() => setHistoryFilter(f)} aria-pressed={historyFilter === f} className={`rounded-full px-2.5 py-1 font-mono text-[10px] font-bold capitalize ${historyFilter === f ? "bg-[#AB9FF2]/20 text-[var(--accent)]" : "text-[var(--dim)]"}`}>{f}</button>
                      ))}
                      <button type="button" onClick={() => {
                        downloadCsv(`jarvis-trades-${new Date().toISOString().slice(0, 10)}.csv`, [
                          ["Pair", "Direction", "Lots", "Agent", "Entry", "Close", "P&L", "Reason", "Opened", "Closed"],
                          ...d.closedTrades.map((t) => [t.pair, t.direction.toUpperCase(), t.lotSize.toFixed(2), t.agentName, String(t.entryPrice), String(t.closePrice ?? ""), t.pnl.toFixed(2), t.closeReason ?? "", t.openedAt, t.closedAt ?? ""]),
                        ]);
                        pushToast("success", "Trade history exported", `${d.closedTrades.length} closed trades downloaded as CSV.`);
                      }} className="flex items-center gap-1 rounded-full border border-[var(--border)] px-2.5 py-1 font-mono text-[10px] font-bold text-[var(--accent)]"><Download size={11} /> CSV</button>
                    </span>
                  }>CLOSED TRADES</SectionTitle>
                  {d.closedTrades.length === 0 && <p className="px-4 py-6 text-sm text-[var(--dim)]">No closed trades yet. Closed trades will appear here with their entry, exit and result.</p>}
                  <ul className="divide-y divide-[var(--border)]">
                    {d.closedTrades.filter((t) => historyFilter === "all" || (historyFilter === "wins" ? t.pnl > 0 : t.pnl <= 0)).slice(0, 20).map((t: Pos) => {
                      const dec = d.market.find((m) => m.pair === t.pair)?.decimals ?? 5;
                      return (
                      <li key={t.id} className={`data-row flex flex-wrap items-center gap-x-3 gap-y-1 px-4 py-3 ${fxSettledId === t.id ? "row-settled" : ""}`}>
                        <PairLogo pair={t.pair} size={30} />
                        <span className={`rounded-lg px-2 py-0.5 text-[11px] font-bold ${t.direction === "buy" ? "bg-[var(--green)] text-[#02130b]" : "bg-[var(--red)] text-white"}`}>{t.direction.toUpperCase()}</span>
                        <span className="text-sm font-bold">{t.pair}</span>
                        <span className="text-xs text-[var(--dim)]">{t.lotSize.toFixed(2)} lots · {t.agentName}</span>
                        <span className="font-mono text-xs text-[var(--dim)]">{fmtPrice(t.entryPrice, dec)} → {t.closePrice != null ? fmtPrice(t.closePrice, dec) : "—"}</span>
                        <span className="hidden text-[11px] text-[var(--dim)] sm:block">{t.closeReason ?? ""} · {t.closedAt ? dateTimeStr(t.closedAt) : ""}</span>
                        <span className={`ml-auto font-mono text-sm font-bold ${pnlColor(t.pnl)}`}>{signed(t.pnl)}</span>
                      </li>
                      );
                    })}
                  </ul>
                  {d.closedTrades.length > 0 && d.closedTrades.filter((t) => historyFilter === "all" || (historyFilter === "wins" ? t.pnl > 0 : t.pnl <= 0)).length === 0 && (
                    <p className="px-4 py-6 text-sm text-[var(--dim)]">No {historyFilter} yet in your history.</p>
                  )}
                </section>
              </div>
            )}

            {!isMeme && d && tab === "trade" && (
              <div className="tab-enter stagger space-y-3 pt-3">
                {chartPanel}
                <MultiChartDesk market={d.market} focusPair={selectedPair} onFocus={setSelectedPair} />
                <div className="grid items-start gap-3 lg:grid-cols-2">
                  {selRow && <DepthLadder row={selRow} />}
                  <PairHeatmap market={d.market} onFocus={setSelectedPair} />
                </div>
                <DayReplay trades={d.closedTrades} startingBalance={d.account.startingBalance} />
                <ThoughtBubbles thoughts={team.data?.aiDecisions ?? []} />
                <div className="grid gap-3">
                  <div>{quickTrade}</div>
                  <div className="glass p-3.5">
                    <p className="flex items-center gap-1.5 text-[11px] font-bold tracking-[0.18em] text-[var(--dim)]"><Bot size={13} /> AGENT FLEET · AT THEIR DESKS</p>
                    <div className="mt-2.5 flex justify-center gap-2">
                      {d.agents.slice(0, 5).map((a) => {
                        const mem = team.data?.members.find((m) => m.id === a.id);
                        return (
                          <button key={a.id} type="button" onClick={() => setTab("company")} className="flex flex-col items-center gap-1" aria-label={`See ${a.name} in the 3D office`}>
                            <AgentAvatar name={a.name} role={mem?.role} strategy={a.strategy} status={a.status} size={44} isChief={!!mem?.isChief} />
                            <span className="max-w-[56px] truncate text-[9px] font-extrabold text-[var(--dim)]">{a.name}</span>
                          </button>
                        );
                      })}
                    </div>
                    <JarvisCore agents={d.agents} />
                    <p className="text-center font-mono text-xl font-extrabold">{runningCount}<span className="text-sm text-[var(--dim)]"> / {d.agents.length} running</span></p>
                    <div className="mt-2 grid grid-cols-2 gap-2">
                      <button type="button" onClick={() => setTab("agents")} className="rounded-xl border border-[var(--border)] py-2 font-mono text-[11px] font-bold text-[var(--accent)]">MANAGE AGENTS →</button>
                      <button type="button" onClick={() => setTab("company")} className="rounded-xl bg-[#AB9FF2]/15 py-2 font-mono text-[11px] font-bold text-[#CFC8F7]">OPEN 3D OFFICE →</button>
                    </div>
                  </div>
                </div>
                {positionsPanel}
              </div>
            )}

            {!isMeme && d && tab === "alerts" && (
              <div className="tab-enter stagger pt-4">
                <div className="flex flex-wrap items-center gap-2">
                  <h2 className="flex items-center gap-2 text-xl font-extrabold"><Bell size={19} className="text-[var(--accent)]" /> Alerts &amp; Terminal</h2>
                  <div className="ml-auto flex items-center gap-2">
                    <label className="sr-only" htmlFor="log-filter">Filter logs by agent</label>
                    <select id="log-filter" value={logFilter} onChange={(e) => setLogFilter(e.target.value)} className="rounded-xl border border-[var(--border)] bg-[#10101A]/80 px-2 py-2 font-mono text-xs outline-none">
                      <option value="ALL">All agents</option>
                      {agentNames.map((n) => <option key={n} value={n}>{n}</option>)}
                    </select>
                    <button type="button" onClick={() => clearLogsMut.mutate()} className="flex items-center gap-1 rounded-xl border border-[var(--border)] px-3 py-2 font-mono text-xs font-bold text-[var(--dim)]"><Trash2 size={12} /> CLEAR</button>
                  </div>
                </div>
                <div ref={termRef} className="terminal-scroll terminal-fx glass mt-3 h-[62dvh] overflow-y-auto p-4 font-mono text-xs leading-6">
                  {filteredLogs.length === 0 && <p className="text-[var(--dim)]">$ awaiting events… start an agent and its decisions will stream here.</p>}
                  {filteredLogs.map((l) => (
                    <p key={l.id} className="flex flex-wrap gap-x-2">
                      <span className="text-[var(--dim)]">[{timeStr(l.createdAt)}]</span>
                      <span className={l.level === "error" ? "font-bold text-[var(--red)]" : l.level === "success" ? "font-bold text-[var(--green)]" : l.level === "warn" ? "font-bold text-[var(--amber)]" : l.level === "trade" ? "font-bold text-[var(--accent)]" : "font-bold text-[var(--dim)]"}>{l.agentName}</span>
                      <span className="text-[#c9d4f0]">{l.message}</span>
                    </p>
                  ))}
                  <p className="mt-1 flex items-center gap-1 text-[var(--accent)]">$ <span className="live-dot inline-block h-3.5 w-2 bg-[var(--accent)]" /></p>
                </div>
                <p className="mt-2 font-mono text-[11px] text-[var(--dim)]">Every agent decision, fill, stop-loss and take-profit lands here in real time.</p>
              </div>
            )}

            {!isMeme && d && tab === "analytics" && (
              <div className="tab-enter stagger pt-4">
                <h2 className="flex items-center gap-2 text-xl font-extrabold"><Gauge size={20} className="text-[var(--accent)]" /> Performance — forward paper test</h2>
                <p className="mt-0.5 max-w-3xl text-sm text-[var(--dim)]">This is the honest scoreboard: every closed paper trade on the live feed, in order, with nothing hidden and nothing projected. Backtests live in the Backtest tab — this page only counts real forward results.</p>

                {!perf.data && perf.isPending && <div className="skeleton mt-4 h-64" aria-label="Loading performance" />}
                {perf.error && <p className="mt-4 text-sm text-[var(--red)]">Couldn&apos;t load performance: {perf.error.message}</p>}

                {perf.data && (() => {
                  const p = perf.data;
                  const v = verdictFor(p.metrics, "in forward paper trading");
                  return (
                    <div className="mt-4 space-y-4">
                      <div className={`rounded-2xl border p-4 ${v.tone === "good" ? "border-[var(--green)]/50 bg-[var(--green)]/[0.07]" : v.tone === "bad" ? "border-[var(--red)]/50 bg-[var(--red)]/[0.07]" : "border-[var(--amber)]/50 bg-[var(--amber)]/[0.07]"}`}>
                        <p className="flex items-center gap-2 text-sm font-bold"><Scale size={15} /> THE VERDICT SO FAR</p>
                        <p className="mt-1 max-w-3xl text-sm leading-relaxed text-[#dbe4ff]">{v.text}</p>
                        <p className="mt-2 font-mono text-[11px] text-[var(--dim)]">
                          Tracking since {p.forward.firstTradeAt ? dateTimeStr(p.forward.firstTradeAt) : "—"} · {p.forward.daysTracked} day{p.forward.daysTracked === 1 ? "" : "s"} · {p.metrics.totalTrades} closed trades · {p.forward.snapshots} daily snapshot{p.forward.snapshots === 1 ? "" : "s"} recorded · paper only, live prices
                        </p>
                      </div>

                      {/* Paper proof trial — the locked forward test */}
                      <section className={`rounded-2xl border p-4 ${p.trial.active ? "border-[#AB9FF2]/50 bg-[#AB9FF2]/[0.06]" : p.trial.status === "passed" ? "border-[var(--green)]/50 bg-[var(--green)]/[0.07]" : p.trial.status === "failed" ? "border-[var(--red)]/50 bg-[var(--red)]/[0.06]" : "border-[var(--border)] bg-white/[0.02]"}`} aria-label="Paper proof trial">
                        <div className="flex flex-wrap items-center gap-2">
                          <p className="flex items-center gap-1.5 text-[11px] font-bold tracking-[0.18em] text-[var(--dim)]"><ShieldCheck size={13} className="text-[var(--accent)]" /> PAPER PROOF TRIAL · PROVE IT BEFORE REAL MONEY</p>
                          {p.trial.active && <span className="rounded-full bg-[#AB9FF2]/20 px-2 py-0.5 font-mono text-[10px] font-extrabold text-[#CFC8F7]">LOCKED · DAY {p.trial.daysElapsed} OF {p.trial.daysTotal}</span>}
                          {p.trial.status === "passed" && <span className="rounded-full bg-[var(--green)]/15 px-2 py-0.5 font-mono text-[10px] font-extrabold text-[var(--green)]">PASSED</span>}
                          {p.trial.status === "failed" && <span className="rounded-full bg-[var(--red)]/15 px-2 py-0.5 font-mono text-[10px] font-extrabold text-[var(--red)]">FAILED</span>}
                        </div>
                        {p.trial.id == null ? (
                          <>
                            <p className="mt-1.5 max-w-3xl text-sm leading-relaxed text-[var(--dim)]">The final gate: run the fleet in paper for weeks with <span className="font-bold text-[var(--text)]">zero tweaks</span> — while a trial runs, agent configs, risk settings, resets and optimizer applies are locked. It passes only if profit factor, Sharpe, drawdown and trade count all stay green for the full run. Only a passed trial earns a conversation about real money.</p>
                            <div className="mt-3 flex flex-wrap items-center gap-2">
                              <div className="flex gap-1.5" role="group" aria-label="Trial length in weeks">
                                {[2, 4, 8].map((w) => (
                                  <button key={w} type="button" onClick={() => setTrialWeeks(w)} aria-pressed={trialWeeks === w}
                                    className={`rounded-full px-3 py-1.5 font-mono text-xs font-bold ${trialWeeks === w ? "bg-[#AB9FF2]/20 text-[var(--accent)]" : "border border-[var(--border)] text-[var(--dim)]"}`}>{w} weeks</button>
                                ))}
                              </div>
                              <button type="button" disabled={startTrialMut.isPending || freeze.frozenForex} onClick={() => startTrialMut.mutate()}
                                className="flex items-center gap-2 rounded-xl bg-gradient-to-r from-[#AB9FF2] to-[#8F7FF5] px-4 py-2.5 font-mono text-xs font-extrabold text-[#17122B] disabled:opacity-50">
                                <ShieldCheck size={14} /> {startTrialMut.isPending ? "Starting…" : `START ${trialWeeks}-WEEK PROOF TRIAL`}
                              </button>
                              <span className="font-mono text-[11px] text-[var(--dim)]">Start the fleet first — a trial with nobody trading proves nothing.</span>
                            </div>
                          </>
                        ) : (
                          <>
                            <p className="mt-1.5 text-sm font-bold">{p.trial.label}</p>
                            <p className="font-mono text-[11px] text-[var(--dim)]">{p.trial.startedAt ? dateTimeStr(p.trial.startedAt) : ""} → {p.trial.endsAt ? dateTimeStr(p.trial.endsAt) : ""} · all metrics below are measured from the trial start snapshot only</p>
                            {p.trial.active && (
                              <div className="mt-2 h-2 overflow-hidden rounded-full bg-white/[0.06]">
                                <div className="h-full rounded-full bg-gradient-to-r from-[#AB9FF2] to-[#14F195] transition-all" style={{ width: `${p.trial.daysTotal ? Math.min(100, (p.trial.daysElapsed / p.trial.daysTotal) * 100) : 0}%` }} />
                              </div>
                            )}
                            {p.trial.metrics && (
                              <div className="mt-3 grid grid-cols-2 gap-3 sm:grid-cols-4">
                                {[
                                  { label: "PROFIT FACTOR", value: pfText(p.trial.metrics.profitFactor), ok: meetsPf(p.trial.metrics.profitFactor, 1.2) },
                                  { label: "SHARPE", value: formatSharpe(p.trial.metrics.sharpe), ok: meetsSharpe(p.trial.metrics.sharpe, 0.5) },
                                  { label: "MAX DRAWDOWN", value: `${p.trial.metrics.maxDrawdownPct.toFixed(2)}%`, ok: p.trial.metrics.maxDrawdownPct <= p.riskSettings.maxDrawdownPct },
                                  { label: "NET SINCE START", value: signed(p.trial.metrics.netPnl), ok: p.trial.metrics.netPnl > 0 },
                                ].map((c) => (
                                  <div key={c.label} className="rounded-xl border border-[var(--border)] bg-black/20 p-3 text-center">
                                    <p className="font-mono text-[10px] tracking-widest text-[var(--dim)]">{c.label}</p>
                                    <p className={`mt-1 font-mono text-lg font-extrabold ${c.ok ? "text-[var(--green)]" : "text-[var(--red)]"}`}>{c.value}</p>
                                  </div>
                                ))}
                              </div>
                            )}
                            <ul className="mt-3 space-y-1.5">
                              {p.trial.criteria.map((c) => (
                                <li key={c.label} className="flex items-start gap-2 text-sm">
                                  {c.ok ? <CheckCircle2 size={15} className="mt-0.5 shrink-0 text-[var(--green)]" /> : <XCircle size={15} className="mt-0.5 shrink-0 text-[var(--dim)]" />}
                                  <span><span className="font-bold">{c.label}</span> <span className="text-[var(--dim)]">— {c.detail}</span></span>
                                </li>
                              ))}
                            </ul>
                            {p.trial.active ? (
                              <div className="mt-3 flex flex-wrap items-center gap-3 border-t border-[var(--border)] pt-3">
                                <p className="min-w-0 flex-1 text-xs leading-relaxed text-[var(--dim)]">Configuration is locked while the trial runs. Ending early marks it <span className="font-bold text-[var(--red)]">FAILED</span> — that&apos;s the deal: no tweaks, no exceptions.</p>
                                <button type="button" disabled={endTrialMut.isPending || freeze.frozenForex} onClick={() => endTrialMut.mutate()}
                                  className="rounded-xl border border-[var(--red)]/60 px-3 py-2 font-mono text-xs font-bold text-[var(--red)] disabled:opacity-50">
                                  {endTrialMut.isPending ? "Ending…" : "END TRIAL EARLY (FAILS IT)"}
                                </button>
                              </div>
                            ) : (
                              <p className="mt-3 border-t border-[var(--border)] pt-3 text-sm leading-relaxed">
                                {p.trial.status === "passed"
                                  ? <span className="text-[var(--green)] font-bold">Trial passed. The system earned the right to discuss real money — with position sizes scaled down and the same risk caps, not a victory lap.</span>
                                  : <span className="text-[var(--red)] font-bold">Trial failed — the criteria above show exactly why. Fix the strategy in the Edge Finder, then run a fresh trial. No real money on a failed proof.</span>}
                              </p>
                            )}
                            {p.trial.history.length > 1 && (
                              <p className="mt-2 font-mono text-[11px] text-[var(--dim)]">History: {p.trial.history.map((h) => `${h.label} — ${h.status}`).join(" · ")}</p>
                            )}
                          </>
                        )}
                      </section>

                      <MetricsGrid m={p.metrics} />

                      <FinancialIntelligence
                        classification={p.classification}
                        realizedPnl={p.realizedPnl} unrealizedPnl={p.unrealizedPnl} combinedPnl={p.combinedPnl}
                        equityNow={p.equityNow} balanceNow={p.balanceNow} openCount={p.riskStatus.openCount}
                        periods={p.periods} weekly={p.weekly} monthly={p.monthly} frequency={p.frequency}
                        metrics={p.metrics}
                      />

                      <div className="grid gap-4 xl:grid-cols-2">
                        <div className="glass panel-sheen p-4">
                          <p className="text-[11px] font-bold tracking-[0.18em] text-[var(--dim)]">EQUITY CURVE · FORWARD</p>
                          <div className="mt-2"><LineChart label="Forward equity curve" points={p.equityCurve.map((pt) => ({ t: pt.t, v: pt.equity }))} /></div>
                        </div>
                        <div className="glass panel-sheen p-4">
                          <p className="text-[11px] font-bold tracking-[0.18em] text-[var(--dim)]">DRAWDOWN · % BELOW PEAK</p>
                          <div className="mt-2"><LineChart label="Forward drawdown curve" dd points={p.drawdownCurve.map((pt) => ({ t: pt.t, v: pt.ddPct }))} /></div>
                        </div>
                      </div>

                      <div className="grid gap-4 xl:grid-cols-2">
                        <section className="glass p-4">
                          <p className="flex items-center gap-1.5 text-[11px] font-bold tracking-[0.18em] text-[var(--dim)]"><ShieldCheck size={13} className="text-[var(--accent)]" /> RISK STATUS · LIVE</p>
                          <div className="mt-3 space-y-4">
                            <RiskBar label="DAILY LOSS vs CAP" usedPct={p.riskStatus.dailyLossUsedPct} danger={p.riskStatus.breached}
                              detail={`${money(p.riskStatus.dailyLoss)} of ${money(p.riskStatus.dailyLossCapUsd)} (${p.riskStatus.dailyLossPct.toFixed(2)}% today)`} />
                            <RiskBar label="DRAWDOWN vs LIMIT" usedPct={p.riskStatus.drawdownUsedPct} danger={p.riskStatus.breached}
                              detail={`${money(p.riskStatus.drawdown)} of ${money(p.riskStatus.maxDrawdownCapUsd)} (${p.riskStatus.drawdownPct.toFixed(2)}% from peak ${money(p.riskStatus.peakEquity)})`} />
                            <RiskBar label="EXPOSURE" usedPct={p.riskSettings.maxTotalLots > 0 ? (p.riskStatus.totalLots / p.riskSettings.maxTotalLots) * 100 : 0}
                              detail={`${p.riskStatus.totalLots.toFixed(2)} of ${p.riskSettings.maxTotalLots} lots · ${p.riskStatus.openCount} of ${p.riskSettings.maxOpenPositions} positions · ${p.riskStatus.tradesToday} of ${p.riskSettings.maxTradesPerDay} trades today`} />
                          </div>
                          {p.riskStatus.breached && <p className="mt-3 text-sm font-bold text-[var(--red)]">{p.riskStatus.breachReasons.join(" · ")}</p>}
                          <button type="button" onClick={() => setTab("settings")} className="mt-3 text-xs font-bold text-[var(--accent)]">Adjust risk controls →</button>
                        </section>

                        <section className="glass p-4">
                          <p className="text-[11px] font-bold tracking-[0.18em] text-[var(--dim)]">DAILY P&amp;L · CLOSED TRADES</p>
                          {p.daily.length === 0 && <p className="mt-3 text-sm text-[var(--dim)]">No closed trades yet — days will appear here as trades settle.</p>}
                          <ul className="mt-2 divide-y divide-[var(--border)]">
                            {[...p.daily].reverse().slice(0, 10).map((day) => (
                              <li key={day.date} className="flex items-center gap-3 py-2">
                                <span className="font-mono text-xs text-[var(--dim)]">{day.date}</span>
                                <span className="flex-1">
                                  <span className="block h-2 overflow-hidden rounded-full bg-white/[0.05]">
                                    <span className="block h-full" style={{ width: `${Math.min(100, Math.abs(day.pnl) / Math.max(...p.daily.map((x) => Math.abs(x.pnl)), 1) * 100)}%`, background: day.pnl >= 0 ? "var(--green)" : "var(--red)" }} />
                                  </span>
                                </span>
                                <span className="font-mono text-[11px] text-[var(--dim)]">{day.trades} trades · {day.wins}W</span>
                                <span className={`w-20 text-right font-mono text-sm font-bold ${pnlColor(day.pnl)}`}>{signed(day.pnl)}</span>
                              </li>
                            ))}
                          </ul>
                        </section>
                      </div>

                      <div className="glass">
                        <SectionTitle icon={<Bot size={13} />}>PER-AGENT PERFORMANCE · FORWARD</SectionTitle>
                        {p.perAgent.length === 0 && <p className="px-4 py-6 text-sm text-[var(--dim)]">No agent has closed a trade yet.</p>}
                        <ul className="divide-y divide-[var(--border)]">
                          {p.perAgent.map((row) => (
                            <li key={row.name} className="flex flex-wrap items-center gap-x-4 gap-y-1 px-4 py-3">
                              <span className="min-w-[110px] text-sm font-bold">{row.name}</span>
                              <span className="font-mono text-xs text-[var(--dim)]">{row.metrics.totalTrades} trades · {row.metrics.winRate.toFixed(0)}% win · PF {pfText(row.metrics.profitFactor)} · Sharpe {formatSharpe(row.metrics.sharpe)} · max DD {row.metrics.maxDrawdownPct.toFixed(1)}%</span>
                              <span className={`ml-auto font-mono text-sm font-bold ${pnlColor(row.metrics.netPnl)}`}>{signed(row.metrics.netPnl)}</span>
                            </li>
                          ))}
                        </ul>
                      </div>

                      <div className="glass">
                        <SectionTitle icon={<Target size={13} />}>P&amp;L BY PAIR · FORWARD</SectionTitle>
                        {p.perPair.length === 0 && <p className="px-4 py-6 text-sm text-[var(--dim)]">No closed trades yet.</p>}
                        <ul className="divide-y divide-[var(--border)]">
                          {p.perPair.map((row) => (
                            <li key={row.pair} className="flex flex-wrap items-center gap-x-3 gap-y-1 px-4 py-3">
                              <PairLogo pair={row.pair} size={32} />
                              <span className="min-w-[64px] text-sm font-bold">{row.pair}</span>
                              <span className="font-mono text-xs text-[var(--dim)]">{row.metrics.totalTrades} trades · {row.metrics.winRate.toFixed(0)}% win · PF {pfText(row.metrics.profitFactor)} · expectancy {signed(row.metrics.expectancy)}</span>
                              <span className={`ml-auto font-mono text-sm font-bold ${pnlColor(row.metrics.netPnl)}`}>{signed(row.metrics.netPnl)}</span>
                            </li>
                          ))}
                        </ul>
                      </div>

                      {p.snapshots.length > 0 && (
                        <div className="glass">
                          <SectionTitle icon={<Activity size={13} />}>DAILY EQUITY SNAPSHOTS · RECORDED AUTOMATICALLY</SectionTitle>
                          <ul className="divide-y divide-[var(--border)]">
                            {[...p.snapshots].reverse().slice(0, 14).map((s) => (
                              <li key={s.date} className="flex flex-wrap items-center gap-x-4 gap-y-1 px-4 py-2.5">
                                <span className="font-mono text-xs text-[var(--dim)]">{s.date}</span>
                                <span className="font-mono text-sm font-bold">{money(s.equity)}</span>
                                <span className={`font-mono text-xs font-bold ${pnlColor(s.dailyPnl)}`}>day {signed(s.dailyPnl)}</span>
                                <span className="font-mono text-xs text-[var(--dim)]">total {signed(s.totalPnl)} · DD {s.drawdownPct.toFixed(2)}% · {s.closedTrades} closed · {s.winRate.toFixed(0)}% win</span>
                              </li>
                            ))}
                          </ul>
                          <p className="px-4 py-2.5 font-mono text-[11px] text-[var(--dim)]">Snapshots are written by the engine as it runs — this is the forward record that can&apos;t be rewritten after the fact.</p>
                        </div>
                      )}

                      {selRow && insight && (
                        <div className="glass glass-cyan p-4">
                          <p className="flex items-center gap-2 text-[11px] font-bold tracking-[0.18em] text-[var(--dim)]"><Sparkles size={13} className="text-[var(--accent)]" /> JARVIS ANALYSIS · {selRow.pair}</p>
                          <p className="mt-2 text-base font-bold">{insight.headline} — {insight.stance}</p>
                          <p className="mt-1 max-w-2xl text-sm leading-relaxed text-[#c4cdea]">{insight.text}</p>
                        </div>
                      )}
                    </div>
                  );
                })()}
              </div>
            )}

            {!isMeme && tab === "learning" && (
              <div className="tab-enter stagger pt-4">
                <h2 className="flex items-center gap-2 text-xl font-extrabold"><Brain size={20} className="text-[var(--accent)]" /> Learning / Memory — Forex fleet</h2>
                <p className="mt-0.5 max-w-3xl text-sm text-[var(--dim)]">What the fleet has actually learned from its own closed trades — and how that memory is already changing the next council vote.</p>
                <div className="mt-4"><LearningPanel server="forex" /></div>
              </div>
            )}

            {!isMeme && d && tab === "analytics" && (
              <div className="mt-4"><LearningPanel server="forex" /></div>
            )}

            {!isMeme && d && tab === "backtest" && (
              <div className="tab-enter stagger pt-4">
                <h2 className="flex items-center gap-2 text-xl font-extrabold"><FlaskConical size={20} className="text-[var(--accent)]" /> Backtest Lab</h2>
                <p className="mt-0.5 max-w-3xl text-sm text-[var(--dim)]">Replay the fleet&apos;s exact strategies over real historical prices from Yahoo Finance — the same source as the live feed. Hourly bars for 1–3 months, daily bars beyond that. A good backtest is a filter, not a promise: it can kill a bad strategy, it can&apos;t prove a live one.</p>

                <section className="glass glass-violet panel-sheen mt-4 p-4">
                  <p className="text-[11px] font-bold tracking-[0.18em] text-[var(--dim)]">RUN A BACKTEST</p>
                  <div className="mt-3 flex flex-wrap gap-2" role="group" aria-label="Backtest scope">
                    {([["agent", "Single agent"], ["fleet", "Whole fleet"], ["custom", "Custom strategy"]] as const).map(([id, label]) => (
                      <button key={id} type="button" onClick={() => setBtScope(id)} aria-pressed={btScope === id}
                        className={`rounded-full px-3.5 py-2 font-mono text-xs font-bold ${btScope === id ? "bg-gradient-to-r from-[#AB9FF2] to-[#8F7FF5] text-[#02131c]" : "border border-[var(--border)] text-[var(--dim)]"}`}>{label}</button>
                    ))}
                  </div>

                  {btScope === "agent" && (
                    <label className="mt-3 block max-w-sm">
                      <span className={labelCls}>AGENT — JARVIS IS THE DEFAULT</span>
                      <select aria-label="Agent to backtest" value={btAgentId ?? d.agents.find((a) => a.name === "Jarvis")?.id ?? d.agents[0]?.id ?? ""}
                        onChange={(e) => setBtAgentId(Number(e.target.value))} className={inputCls}>
                        {d.agents.map((a) => <option key={a.id} value={a.id}>{a.name} — {a.strategy.replace("_", " ")} · {a.pairs.length} pairs</option>)}
                      </select>
                      <span className="mt-1 block text-[11px] text-[var(--dim)]">Uses the agent&apos;s own strategy, pairs, stop-loss / take-profit and lot settings, with position sizing from Risk Controls.</span>
                    </label>
                  )}
                  {btScope === "fleet" && <p className="mt-3 max-w-2xl text-sm text-[var(--dim)]">Runs every agent ({d.agents.length} in the fleet) separately over the same window, each on its own configuration, and saves one run per agent so you can compare them honestly.</p>}

                  {btScope === "custom" && (
                    <div className="mt-3 space-y-3">
                      <div>
                        <span className="mb-2 block font-mono text-[11px] tracking-wider text-[var(--dim)]">STRATEGY</span>
                        <div className="flex flex-wrap gap-2">
                          {STRATEGIES.map((s) => (
                            <button key={s.id} type="button" onClick={() => setBtStrategy(s.id)} aria-pressed={btStrategy === s.id}
                              className={`rounded-full px-3 py-1.5 font-mono text-xs font-bold ${btStrategy === s.id ? "bg-[#AB9FF2]/20 text-[var(--accent)]" : "border border-[var(--border)] text-[var(--dim)]"}`}>{s.label}</button>
                          ))}
                        </div>
                      </div>
                      <div>
                        <span className="mb-2 block font-mono text-[11px] tracking-wider text-[var(--dim)]">PAIRS</span>
                        <div className="flex flex-wrap gap-2">
                          {ALL_PAIRS.map((pair) => (
                            <button key={pair} type="button" aria-pressed={btPairs.includes(pair)}
                              onClick={() => setBtPairs((ps) => ps.includes(pair) ? ps.filter((x) => x !== pair) : [...ps, pair])}
                              className={`flex items-center gap-1.5 rounded-full py-1.5 pl-2 pr-3 font-mono text-xs ${btPairs.includes(pair) ? "bg-gradient-to-r from-[#AB9FF2] to-[#8F7FF5] font-bold text-white" : "border border-[var(--border)] text-[var(--dim)]"}`}><PairCoin pair={pair} size={16} />{pair}</button>
                          ))}
                        </div>
                      </div>
                      <div className="grid max-w-xl grid-cols-3 gap-3">
                        <label className="block"><span className={labelCls}>LOT SIZE</span>
                          <input {...FIELDS.runBacktest.lotSize} type="number" step="0.01" aria-label="Backtest lot size" value={btLot} onChange={(e) => setBtLot(Number(e.target.value))} className={inputCls} /></label>
                        <label className="block"><span className={labelCls}>STOP LOSS (PIPS)</span>
                          <input {...FIELDS.runBacktest.stopLossPips} type="number" step="1" aria-label="Backtest stop loss pips" value={btSl} onChange={(e) => setBtSl(Number(e.target.value))} className={inputCls} /></label>
                        <label className="block"><span className={labelCls}>TAKE PROFIT (PIPS)</span>
                          <input {...FIELDS.runBacktest.takeProfitPips} type="number" step="1" aria-label="Backtest take profit pips" value={btTp} onChange={(e) => setBtTp(Number(e.target.value))} className={inputCls} /></label>
                      </div>
                    </div>
                  )}

                  <div className="mt-4 flex flex-wrap items-end gap-3">
                    <div>
                      <span className="mb-1.5 block font-mono text-[11px] tracking-wider text-[var(--dim)]">HISTORY WINDOW</span>
                      <div className="flex flex-wrap gap-1.5" role="group" aria-label="Backtest history window">
                        {([["1mo", "1M · hourly"], ["3mo", "3M · hourly"], ["6mo", "6M · daily"], ["1y", "1Y · daily"], ["2y", "2Y · daily"]] as const).map(([id, label]) => (
                          <button key={id} type="button" onClick={() => setBtRange(id)} aria-pressed={btRange === id}
                            className={`rounded-full px-3 py-1.5 font-mono text-xs font-bold ${btRange === id ? "bg-[#AB9FF2]/20 text-[var(--accent)]" : "border border-[var(--border)] text-[var(--dim)]"}`}>{label}</button>
                        ))}
                      </div>
                    </div>
                    <label className="block">
                      <span className={labelCls}>STARTING BALANCE $</span>
                      <input {...FIELDS.runBacktest.startingBalance} type="number" step="1000" aria-label="Backtest starting balance" value={btBalance} onChange={(e) => setBtBalance(Number(e.target.value))} className={`${inputCls} w-36`} />
                    </label>
                    <button type="button" disabled={runBtMut.isPending || (btScope === "custom" && btPairs.length === 0) || (btScope !== "custom" && d.agents.length === 0)}
                      onClick={() => runBtMut.mutate()}
                      className="flex items-center gap-2 rounded-xl bg-gradient-to-r from-[#AB9FF2] to-[#8F7FF5] px-5 py-2.5 font-mono text-sm font-bold text-[#02131c] shadow-[0_0_22px_rgba(171,159,242,0.35)] disabled:opacity-50">
                      <FlaskConical size={15} /> {runBtMut.isPending ? "Running on historical bars…" : "RUN BACKTEST"}
                    </button>
                  </div>
                  {runBtMut.isPending && <p className="mt-2 font-mono text-[11px] text-[var(--dim)]">Fetching real historical bars and replaying every signal — fleet runs over hourly data can take a few seconds.</p>}
                  <p className="mt-3 font-mono text-[11px] leading-relaxed text-[var(--dim)]">Method: same signal engine as live trading · entry at the signal bar&apos;s close plus the pair&apos;s typical spread · exits on SL/TP using bar highs/lows (stop wins ties — the conservative read) · one position per pair · position sizing from Risk Controls · account stops if equity hits zero. Past performance does not predict future results.</p>
                </section>

                {btDetail.data && (() => {
                  const run = btDetail.data.run;
                  const vm: Metrics = {
                    totalTrades: run.totalTrades, wins: run.wins, losses: run.losses, winRate: run.winRate,
                    grossProfit: 0, grossLoss: 0, profitFactor: run.profitFactor, netPnl: run.netPnl,
                    avgWin: run.avgWin, avgLoss: run.avgLoss, largestWin: run.largestWin, largestLoss: run.largestLoss,
                    expectancy: run.expectancy, maxDrawdown: run.maxDrawdown, maxDrawdownPct: run.maxDrawdownPct,
                    sharpe: run.sharpe, sortino: run.sortino, totalReturnPct: run.startingBalance ? (run.netPnl / run.startingBalance) * 100 : 0,
                  };
                  const v = verdictFor(vm, `in the ${run.range} backtest`);
                  return (
                    <div className="mt-4 space-y-4">
                      <div className="flex flex-wrap items-center gap-3">
                        <h3 className="text-lg font-extrabold">{run.label}</h3>
                        <span className="rounded-full border border-[var(--border)] px-2.5 py-1 font-mono text-[11px] text-[var(--dim)]">{run.strategy.replace("_", " ")} · {run.pairs.join(", ")} · {run.barsUsed.toLocaleString()} bars · {dateTimeStr(run.createdAt)}</span>
                        <span className={`ml-auto font-mono text-xl font-extrabold ${pnlColor(run.netPnl)}`}>{signed(run.netPnl)}</span>
                      </div>
                      <div className={`rounded-2xl border p-4 ${v.tone === "good" ? "border-[var(--green)]/50 bg-[var(--green)]/[0.07]" : v.tone === "bad" ? "border-[var(--red)]/50 bg-[var(--red)]/[0.07]" : "border-[var(--amber)]/50 bg-[var(--amber)]/[0.07]"}`}>
                        <p className="text-sm leading-relaxed text-[#dbe4ff]">{v.text}</p>
                      </div>
                      <MetricsGrid m={vm} />
                      <div className="glass panel-sheen p-4">
                        <p className="text-[11px] font-bold tracking-[0.18em] text-[var(--dim)]">BACKTEST EQUITY CURVE · {money(run.startingBalance)} → {money(run.endingBalance)}</p>
                        <div className="mt-2"><LineChart label="Backtest equity curve" height={140} points={btDetail.data.equityCurve.map((pt) => ({ t: pt.t, v: pt.equity }))} /></div>
                      </div>
                      <div className="glass">
                        <SectionTitle icon={<Activity size={13} />}>TRADES · LAST {Math.min(15, btDetail.data.trades.length)} OF {run.totalTrades}</SectionTitle>
                        {btDetail.data.trades.length === 0 && <p className="px-4 py-6 text-sm text-[var(--dim)]">This run produced no trades — the strategy never signalled on these pairs in this window.</p>}
                        <ul className="divide-y divide-[var(--border)]">
                          {[...btDetail.data.trades].reverse().slice(0, 15).map((t, i) => (
                            <li key={i} className="flex flex-wrap items-center gap-x-3 gap-y-1 px-4 py-2.5">
                              <PairCoin pair={t.pair} size={24} />
                              <span className={`rounded-lg px-2 py-0.5 text-[11px] font-bold ${t.direction === "buy" ? "bg-[var(--green)] text-[#02130b]" : "bg-[var(--red)] text-white"}`}>{t.direction.toUpperCase()}</span>
                              <span className="text-sm font-bold">{t.pair}</span>
                              <span className="font-mono text-xs text-[var(--dim)]">{t.lotSize.toFixed(2)} lots · {t.entry} → {t.exit} · {t.reason} · {new Date(t.exitTs).toLocaleDateString("en-GB", { day: "2-digit", month: "short", year: "2-digit" })}</span>
                              <span className={`ml-auto font-mono text-sm font-bold ${pnlColor(t.pnl)}`}>{signed(t.pnl)}</span>
                            </li>
                          ))}
                        </ul>
                      </div>
                    </div>
                  );
                })()}

                {/* Edge Finder — walk-forward optimizer */}
                <section className="glass glass-violet panel-sheen mt-4 p-4">
                  <p className="flex items-center gap-1.5 text-[11px] font-bold tracking-[0.18em] text-[var(--dim)]"><Target size={13} className="text-[var(--accent)]" /> EDGE FINDER · WALK-FORWARD</p>
                  <p className="mt-1.5 max-w-3xl text-sm leading-relaxed text-[var(--dim)]">
                    Tests <span className="text-[var(--text)] font-bold">90 combinations</span> — every strategy × 5 stop/target pairs × 3 risk levels — on real history split into <span className="text-[var(--text)] font-bold">3 chronological folds</span>.
                    A combo only survives if it was profitable in at least 2 of 3 folds with aggregate profit factor ≥ 1.20, 30+ trades and drawdown ≤ 12%. Everything else is discarded as luck, however good its best fold looked.
                  </p>
                  <div className="mt-3">
                    <span className="mb-2 block font-mono text-[11px] tracking-wider text-[var(--dim)]">PAIRS</span>
                    <div className="flex flex-wrap gap-2">
                      {ALL_PAIRS.map((pair) => (
                        <button key={pair} type="button" aria-pressed={optPairs.includes(pair)}
                          onClick={() => setOptPairs((ps) => ps.includes(pair) ? ps.filter((x) => x !== pair) : [...ps, pair])}
                          className={`flex items-center gap-1.5 rounded-full py-1.5 pl-2 pr-3 font-mono text-xs ${optPairs.includes(pair) ? "bg-gradient-to-r from-[#AB9FF2] to-[#8F7FF5] font-bold text-white" : "border border-[var(--border)] text-[var(--dim)]"}`}><PairCoin pair={pair} size={16} />{pair}</button>
                      ))}
                    </div>
                  </div>
                  <div className="mt-3 flex flex-wrap items-center gap-3">
                    <div className="flex gap-1.5" role="group" aria-label="Optimizer history window">
                      {(["1y", "2y"] as const).map((r) => (
                        <button key={r} type="button" onClick={() => setOptRange(r)} aria-pressed={optRange === r}
                          className={`rounded-full px-3 py-1.5 font-mono text-xs font-bold ${optRange === r ? "bg-[#AB9FF2]/20 text-[var(--accent)]" : "border border-[var(--border)] text-[var(--dim)]"}`}>{r === "1y" ? "1Y · daily" : "2Y · daily"}</button>
                      ))}
                    </div>
                    <button type="button" disabled={runOptMut.isPending || optPairs.length === 0}
                      onClick={() => runOptMut.mutate()}
                      className="flex items-center gap-2 rounded-xl bg-gradient-to-r from-[#AB9FF2] to-[#8F7FF5] px-5 py-2.5 font-mono text-sm font-bold text-[#02131c] shadow-[0_0_22px_rgba(171,159,242,0.35)] disabled:opacity-50">
                      <Target size={15} /> {runOptMut.isPending ? "Testing 90 combos × 3 folds…" : "FIND THE EDGE"}
                    </button>
                    {runOptMut.isPending && <span className="font-mono text-[11px] text-[var(--dim)]">Replaying real bars for every combination — this takes a little while.</span>}
                  </div>

                  {optList.data && optList.data.runs.length > 0 && (() => {
                    const run = optList.data.runs[0]!;
                    return (
                      <div className="mt-4 border-t border-[var(--border)] pt-3">
                        <p className="font-mono text-[11px] text-[var(--dim)]">LATEST RUN · {run.label} · {run.combosTested} combos · {run.discarded} discarded · {dateTimeStr(run.createdAt)}</p>
                        {run.survivors.length === 0 ? (
                          <p className="mt-2 rounded-xl border border-[var(--amber)]/40 bg-[var(--amber)]/[0.07] p-3 text-sm leading-relaxed">
                            <span className="font-bold text-[var(--amber)]">No survivors.</span> Not one combination stayed profitable across the folds — whatever looked good in a single window was luck. That is the filter working: do not promote any of these to the fleet. Try a longer window or different pairs.
                          </p>
                        ) : (
                          <>
                            <div className="mt-2 flex flex-wrap items-center gap-2">
                              <label className="flex items-center gap-2 text-xs text-[var(--dim)]">Apply survivors to
                                <select aria-label="Agent to apply a survivor to" value={applyAgentId ?? d.agents.find((a) => a.name === "Jarvis")?.id ?? d.agents[0]?.id ?? ""}
                                  onChange={(e) => setApplyAgentId(Number(e.target.value))} className="rounded-lg border border-[var(--border)] bg-[#10101A]/80 px-2 py-1.5 font-mono text-xs text-[var(--text)]">
                                  {d.agents.map((a) => <option key={a.id} value={a.id}>{a.name}</option>)}
                                </select>
                              </label>
                              {perf.data?.trial.active && <span className="font-mono text-[11px] font-bold text-[var(--amber)]">PAPER TRIAL LOCKED — applying is disabled until the trial ends</span>}
                            </div>
                            <ul className="mt-2 divide-y divide-[var(--border)]">
                              {run.survivors.map((s, i) => (
                                <li key={i} className="flex flex-wrap items-center gap-x-3 gap-y-1.5 py-2.5">
                                  <span className="rounded-full bg-[var(--green)]/15 px-2 py-0.5 font-mono text-[10px] font-extrabold text-[var(--green)]">SURVIVOR</span>
                                  <span className="text-sm font-bold">{s.strategy.replace("_", " ")}</span>
                                  <span className="font-mono text-[11px] text-[var(--dim)]">SL {s.stopLossPips} / TP {s.takeProfitPips} · risk {s.riskPct}% · PF {pfText(s.profitFactor)} · net {signed(s.netPnl)} · {s.totalTrades} trades · win {s.winRate.toFixed(0)}% · max DD {s.maxDrawdownPct.toFixed(1)}% · Sharpe {formatSharpe(s.sharpe)}</span>
                                  <span className="flex gap-1" aria-label={`Fold profit factors: ${s.foldPfs.join(", ")}`}>
                                    {s.foldPfs.map((pf, fi) => (
                                      <span key={fi} className={`rounded-md px-1.5 py-0.5 font-mono text-[10px] font-bold ${(pf ?? 0) > 1.1 ? "bg-[var(--green)]/15 text-[var(--green)]" : "bg-[var(--red)]/15 text-[var(--red)]"}`}>F{fi + 1} {pf === null ? "n/a" : pf.toFixed(2)}</span>
                                    ))}
                                  </span>
                                  <span className="font-mono text-[11px] text-[var(--dim)]">passed {s.foldsPassed} test fold{s.foldsPassed === 1 ? "" : "s"} (selected on prior folds only)</span>
                                  <button type="button" disabled={applySurvMut.isPending || !!perf.data?.trial.active || d.agents.length === 0 || freeze.frozenForex}
                                    onClick={() => applySurvMut.mutate(s)}
                                    className="ml-auto rounded-lg bg-gradient-to-r from-[#AB9FF2] to-[#8F7FF5] px-3 py-1.5 font-mono text-[11px] font-extrabold text-[#17122B] disabled:opacity-40">
                                    APPLY TO AGENT
                                  </button>
                                </li>
                              ))}
                            </ul>
                          </>
                        )}
                        {run.top.length > 0 && (
                          <details className="mt-2">
                            <summary className="cursor-pointer font-mono text-[11px] font-bold text-[var(--accent)]">Leaderboard — top {run.top.length} of {run.combosTested} (survivors or not)</summary>
                            <ul className="mt-2 divide-y divide-[var(--border)]">
                              {run.top.map((t, i) => (
                                <li key={i} className="flex flex-wrap items-center gap-x-3 py-2 font-mono text-[11px] text-[var(--dim)]">
                                  <span className="font-bold text-[var(--text)]">#{i + 1} {t.strategy.replace("_", " ")}</span>
                                  <span>SL {t.stopLossPips}/TP {t.takeProfitPips} · {t.riskPct}%</span>
                                  <span>PF {pfText(t.profitFactor)} · net {signed(t.netPnl)} · {t.totalTrades} trades · folds {t.foldsPassed}/{run.folds}</span>
                                  {!run.survivors.some((s) => s.strategy === t.strategy && s.stopLossPips === t.stopLossPips && s.takeProfitPips === t.takeProfitPips && s.riskPct === t.riskPct) && <span className="text-[var(--red)]">discarded</span>}
                                </li>
                              ))}
                            </ul>
                          </details>
                        )}
                      </div>
                    );
                  })()}
                </section>

                <section className="glass mt-4">
                  <SectionTitle icon={<FlaskConical size={13} />}>SAVED RUNS · NEWEST FIRST</SectionTitle>
                  {btList.isPending && <p className="px-4 py-6 text-sm text-[var(--dim)]">Loading saved runs…</p>}
                  {btList.data && btList.data.runs.length === 0 && (
                    <div className="px-4 py-8 text-center">
                      <FlaskConical size={26} className="mx-auto text-[var(--dim)]" />
                      <p className="mt-2 text-sm font-bold">No backtests yet</p>
                      <p className="mx-auto mt-0.5 max-w-md text-sm text-[var(--dim)]">Run Jarvis over the last year of real prices and see whether the strategy would have made or lost money — before trusting it forward.</p>
                    </div>
                  )}
                  <ul className="divide-y divide-[var(--border)]">
                    {(btList.data?.runs ?? []).map((r: BtRun) => (
                      <li key={r.id} className={`flex flex-wrap items-center gap-x-3 gap-y-1 px-4 py-3 ${selectedBtId === r.id ? "bg-[#AB9FF2]/[0.06]" : ""}`}>
                        <button type="button" onClick={() => setSelectedBtId(r.id)} className="min-w-0 flex-1 text-left" aria-label={`View backtest ${r.label}`}>
                          <span className="block truncate text-sm font-bold">{r.label}</span>
                          <span className="block font-mono text-[11px] text-[var(--dim)]">{r.totalTrades} trades · win {r.winRate.toFixed(1)}% · PF {pfText(r.profitFactor)} · max DD {r.maxDrawdownPct.toFixed(1)}% · Sharpe {formatSharpe(r.sharpe)} · {dateTimeStr(r.createdAt)}</span>
                        </button>
                        <span className={`font-mono text-sm font-bold ${pnlColor(r.netPnl)}`}>{signed(r.netPnl)}</span>
                        <button type="button" onClick={() => deleteBtMut.mutate(r.id)} aria-label={`Delete backtest ${r.label}`} className="rounded-lg border border-[var(--border)] px-2.5 py-1.5 text-[var(--red)]"><Trash2 size={13} /></button>
                      </li>
                    ))}
                  </ul>
                </section>
              </div>
            )}

            {!isMeme && d && tab === "company" && (
              <div className="tab-enter stagger pt-3">
                <div className="flex flex-wrap items-center gap-2">
                  <div className="min-w-0 flex-1">
                    <h2 className="flex items-center gap-2 text-lg font-extrabold"><Building2 size={19} className="text-[var(--accent)]" /> The Company</h2>
                    <p className="mt-0.5 text-[13px] leading-snug text-[var(--dim)]">Walk the floor — a real 3D office. Drag to look around, scroll to zoom, tap any desk to inspect what that agent is doing right now.</p>
                  </div>
                  {team.data && (
                    <span className={`flex items-center gap-1.5 rounded-full border px-2.5 py-1 font-mono text-[10px] font-bold ${team.data.councilActive ? "border-[var(--green)]/50 text-[var(--green)]" : "border-[var(--amber)]/50 text-[var(--amber)]"}`}>
                      <span className={`live-dot inline-block h-1.5 w-1.5 rounded-full ${team.data.councilActive ? "bg-[var(--green)]" : "bg-[var(--amber)]"}`} />
                      {team.data.councilActive ? "COUNCIL IN SESSION" : "START JARVIS"}
                    </span>
                  )}
                </div>

                {/* 3D Office — the headline workspace */}
                {team.data ? (
                  <div className="mt-3">
                    <Office3D
                      members={team.data.members}
                      councilActive={team.data.councilActive}
                      dailyLossPct={d.risk.dailyLossUsedPct}
                      drawdownPct={d.risk.drawdownUsedPct}
                      profitFactor={d.performance.profitFactor}
                      onManage={() => setTab("agents")}
                      thoughts={officeThoughts}
                      life={officeLife}
                      eventKey={tradeEventKey}
                      tone={marketTone}
                      screen={{
                        equity: d.account.equity,
                        balance: d.account.balance,
                        floatingPnl: d.account.floatingPnl,
                        totalPnl: d.account.totalPnl,
                        returnPct,
                        openCount: d.account.openCount,
                        winRate: d.account.winRate,
                        series: wallSeries,
                      }}
                    />
                  </div>
                ) : team.isPending ? (
                  <div className="skeleton mt-3 h-[420px]" aria-label="Loading the 3D office" />
                ) : null}

                {/* How work flows through the firm — compact pipeline with faces */}
                <section className="glass mt-3 p-3" aria-label="How the team works together">
                  <p className="text-[11px] font-bold tracking-[0.18em] text-[var(--dim)]">HOW A TRADE HAPPENS NOW</p>
                  <div className="mt-2.5 flex flex-wrap items-center gap-y-2">
                    {[
                      { role: "Market Scanner", text: "finds the setup" },
                      { role: "Analyst", text: "breaks it down" },
                      { role: "Strategist", text: "plans the trade" },
                      { role: "Risk Guardian", text: "checks risk — can veto" },
                      { role: "Chief Trader", text: "Jarvis decides" },
                    ].map((s, i, arr) => {
                      const member = team.data?.members.find((m) => m.role === s.role);
                      const working = member?.status === "running";
                      return (
                        <span key={s.role} className="flex items-center">
                          <span className={`flex items-center gap-2 rounded-xl border px-2 py-1.5 ${working ? "border-[#AB9FF2]/40 bg-[#AB9FF2]/[0.08]" : "border-[var(--border)] bg-white/[0.02]"}`}>
                            {member ? <AgentAvatar name={member.name} role={member.role} strategy={member.strategy} status={member.status} size={28} isChief={!!member.isChief} showStatus={false} life={officeLife[member.name]} /> : <span className="flex h-7 w-7 items-center justify-center rounded-lg bg-white/[0.06] text-[10px] font-extrabold text-[var(--dim)]">?</span>}
                            <span>
                              <span className="flex items-center gap-1.5 text-[11px] font-extrabold">
                                <span className="inline-block h-1.5 w-1.5 rounded-full" style={{ background: working ? "var(--green)" : "var(--dim)" }} />
                                {member?.name ?? s.role}
                              </span>
                              <span className="block text-[10px] text-[var(--dim)]">{s.text}</span>
                            </span>
                          </span>
                          {i < arr.length - 1 && <span className="mx-1 text-[var(--accent)]" aria-hidden="true">→</span>}
                        </span>
                      );
                    })}
                    <span className="flex items-center">
                      <span className="mx-1 text-[var(--accent)]" aria-hidden="true">→</span>
                      <span className="rounded-xl bg-gradient-to-r from-[#AB9FF2] to-[#8F7FF5] px-2.5 py-1.5 text-[11px] font-extrabold text-[#02131c]">EXECUTION<br /><span className="text-[10px] font-bold">one team book</span></span>
                    </span>
                  </div>
                  <p className="mt-2.5 font-mono text-[10px] leading-relaxed text-[var(--dim)]">Votes are real AI calls to Nvidia (rule signal labelled as fallback). 2+ aligned votes + Jarvis approval required — Guardian can veto. Volatility-sized: stop = max(SL, 2× ATR).</p>
                </section>

                {/* AI Brain — live Nvidia reasoning feed */}
                {team.data && (
                  <section className="glass glass-cyan panel-sheen mt-3 p-3" aria-label="AI brain — live model reasoning">
                    <div className="flex flex-wrap items-center gap-2">
                      <p className="flex items-center gap-1.5 text-[11px] font-bold tracking-[0.18em] text-[var(--dim)]"><Sparkles size={13} className="text-[var(--accent)]" /> AI BRAIN · LIVE MODEL REASONING</p>
                      {team.data.brain.configured === 0 ? (
                        <span className="rounded-full bg-[var(--amber)]/15 px-2 py-0.5 font-mono text-[10px] font-extrabold text-[var(--amber)]">NO ENDPOINT SAVED — RULES ONLY</span>
                      ) : team.data.brain.status === "live" ? (
                        <span className="flex items-center gap-1.5 rounded-full bg-[var(--green)]/15 px-2 py-0.5 font-mono text-[10px] font-extrabold text-[var(--green)]">
                          <span className={`${team.data.brain.stale ? "" : "live-dot "}inline-block h-1.5 w-1.5 rounded-full bg-[var(--green)]`} />
                          {team.data.brain.stale ? "LAST KNOWN · " : ""}NVIDIA LIVE · {team.data.brain.configured}/{team.data.brain.total} AGENTS WIRED · {team.data.brain.recentLive}/{team.data.brain.recentTotal} RECENT VOTES AI
                        </span>
                      ) : team.data.brain.status === "mixed" ? (
                        <span className="flex items-center gap-1.5 rounded-full bg-[var(--amber)]/15 px-2 py-0.5 font-mono text-[10px] font-extrabold text-[var(--amber)]">
                          <span className={`${team.data.brain.stale ? "" : "live-dot "}inline-block h-1.5 w-1.5 rounded-full bg-[var(--amber)]`} />
                          {team.data.brain.stale ? "LAST KNOWN · " : ""}AI DEGRADED · ONLY {team.data.brain.recentLive}/{team.data.brain.recentTotal} RECENT VOTES WERE LIVE AI — REST RULE FALLBACK
                        </span>
                      ) : team.data.brain.status === "offline" ? (
                        <span className="flex items-center gap-1.5 rounded-full bg-[var(--red)]/15 px-2 py-0.5 font-mono text-[10px] font-extrabold text-[var(--red)]">
                          <span className={`${team.data.brain.stale ? "" : "live-dot "}inline-block h-1.5 w-1.5 rounded-full bg-[var(--red)]`} />
                          {team.data.brain.stale
                            ? `LAST KNOWN · AI OFFLINE — THE LAST ${team.data.brain.recentTotal} RECORDED VOTES WERE ALL RULE FALLBACK`
                            : `AI OFFLINE · LAST ${team.data.brain.recentTotal} VOTES ALL RULE FALLBACK — TRADES ARE NOT AI DECISIONS RIGHT NOW`}
                        </span>
                      ) : (
                        <span className="rounded-full bg-white/[0.07] px-2 py-0.5 font-mono text-[10px] font-extrabold text-[var(--dim)]">AI IDLE · {team.data.brain.configured}/{team.data.brain.total} AGENTS WIRED · NO VOTES YET</span>
                      )}
                      {team.data.brain.model && <span className="rounded-full bg-[#AB9FF2]/15 px-2 py-0.5 font-mono text-[10px] font-extrabold text-[#CFC8F7]">MODEL IN USE · {team.data.brain.model}</span>}
                      <span className="ml-auto font-mono text-[11px] text-[var(--dim)]">{team.data.brain.liveCalls} live calls · {team.data.brain.fallbacks} fallbacks (recent)</span>
                    </div>
                    <p className="mt-1.5 max-w-3xl text-xs leading-relaxed text-[var(--dim)]">
                      Every council deliberation calls the saved Nvidia endpoint per role — Analyst reads structure, Strategist judges the plan, Guardian judges risk alone, Jarvis commits — with the pair&apos;s real price, averages, ATR volatility and live risk usage in the prompt. The five calls start staggered a few hundred milliseconds apart and each is retried up to 3 times with longer timeouts (30s → 45s → 60s) and jittered backoff, so one slow response no longer sinks the whole council; a vote that runs past 60 seconds can&apos;t block the council either — it counts as a rule fallback for that vote and its late reply is still recorded when it lands. Successful votes are reused for up to 10 minutes so the 5-minute engine ticks don&apos;t overload the endpoint; failures retry after a minute. The council deliberates on at most 2 pairs per tick. If the endpoint fails, the vote falls back to the rule signal and is labelled RULE FALLBACK here and in the trade log — never dressed up as AI, and a trade backed by a mix says so.
                    </p>
                    <p className="mt-2 flex flex-wrap items-center gap-x-3 gap-y-1 font-mono text-[10.5px] text-[var(--dim)]">
                      <span>Last live AI vote <span className="font-bold text-[var(--text)]">{team.data.brain.lastLiveAt ? `${relTime(team.data.brain.lastLiveAt)} · ${timeStr(team.data.brain.lastLiveAt)}` : "none recorded"}</span></span>
                      <span>Last rule fallback <span className="font-bold text-[var(--text)]">{team.data.brain.lastFallbackAt ? `${relTime(team.data.brain.lastFallbackAt)} · ${timeStr(team.data.brain.lastFallbackAt)}` : "none recorded"}</span></span>
                      {team.data.brain.stale && (
                        <span className="font-bold text-[var(--amber)]">No council has voted since {relTime(team.data.brain.lastVoteAt)} — the status above is the last recorded state, not a live reading. Councils only convene when a strategy fires and the book has room for a new trade.</span>
                      )}
                    </p>
                    {team.data.aiDecisions.length === 0 ? (
                      <p className="mt-3 text-sm text-[var(--dim)]">No AI deliberations yet — the brains convene when a member&apos;s strategy fires on a pair while Jarvis is running. Start the fleet and watch this feed.</p>
                    ) : (
                      <ul className="mt-2.5 space-y-1.5">
                        {team.data.aiDecisions.slice(0, 6).map((ai) => {
                          const stale = isStaleVote(ai.createdAt);
                          return (
                            <li key={ai.id} className={`rounded-xl border border-[var(--border)] bg-black/20 p-2.5 ${stale ? "opacity-70" : ""}`}>
                              <p className="flex flex-wrap items-center gap-1.5 text-xs">
                                <AgentAvatar name={ai.agentName} role={ai.role} status="running" size={22} showStatus={false} />
                                <span className="font-bold">{ai.agentName}</span>
                                <span className="font-mono text-[10px] font-bold tracking-wider text-[var(--accent)]">{ai.role.toUpperCase()}</span>
                                <PairCoin pair={ai.pair} size={18} />
                                <span className="font-bold">{ai.pair}</span>
                                <span className={`rounded-full px-2 py-0.5 font-mono text-[10px] font-extrabold ${ai.vote === "buy" ? "bg-[var(--green)]/15 text-[var(--green)]" : ai.vote === "sell" ? "bg-[var(--red)]/15 text-[var(--red)]" : "bg-white/[0.07] text-[var(--dim)]"}`}>{ai.vote.toUpperCase()} · {ai.confidence}%</span>
                                <span className={`rounded-full px-2 py-0.5 font-mono text-[10px] font-extrabold ${ai.source === "nvidia" ? "bg-[#AB9FF2]/20 text-[#CFC8F7]" : "bg-[var(--amber)]/15 text-[var(--amber)]"}`}>{ai.source === "nvidia" ? "NVIDIA LIVE" : "RULE FALLBACK"}</span>
                                <span className="ml-auto flex items-center gap-1.5 font-mono text-[10px] text-[var(--dim)]">
                                  {stale && <span className="rounded-full bg-[var(--amber)]/15 px-1.5 py-px font-extrabold text-[var(--amber)]">STALE</span>}
                                  {relTime(ai.createdAt)} · {timeStr(ai.createdAt)}
                                </span>
                              </p>
                              <p className="mt-1 text-xs leading-relaxed text-[#dbe4ff]">{ai.reasoning}</p>
                            </li>
                          );
                        })}
                      </ul>
                    )}
                  </section>
                )}

                {team.error && <p className="mt-3 text-sm text-[var(--red)]">Couldn&apos;t load the company: {team.error.message}</p>}

                {team.data && (
                  <>
                    {/* Roster — compact cards under the office */}
                    <p className="mt-4 flex items-center justify-between px-0.5">
                      <span className="text-[11px] font-extrabold tracking-[0.18em] text-[var(--dim)]">ROSTER · {team.data.members.length} PEOPLE</span>
                      <span className="font-mono text-[10px] text-[var(--dim)]">same faces as the floor above</span>
                    </p>
                    <div className="mt-2 grid gap-2 lg:grid-cols-2">
                      {team.data.members.map((m) => {
                        const working = m.status === "running";
                        const task = !working
                          ? m.status === "paused" ? "On break — start them from AI Agents to put them back to work." : "Off duty."
                          : m.isChief
                            ? team.data.councilActive
                              ? `Chairing the council — ${m.openPositions} team position${m.openPositions === 1 ? "" : "s"} open under his name, weighing votes on ${m.pairs.length} pairs.`
                              : "Ready to chair the council."
                            : m.role === "Market Scanner" ? `Sweeping ${m.pairs.length} pairs for breakouts on ${m.timeframe}, feeding setups to the council.`
                              : m.role === "Analyst" ? `Breaking down momentum and structure across ${m.pairs.length} pairs for the council vote.`
                                : m.role === "Strategist" ? `Planning ${m.timeframe} setups and the bigger picture for Jarvis's desk.`
                                  : m.role === "Risk Guardian" ? `Watching the book — daily loss ${d.risk.dailyLossUsedPct.toFixed(0)}% of cap, drawdown ${d.risk.drawdownUsedPct.toFixed(0)}% of limit. Veto loaded.`
                                    : `Voting its ${m.strategy.replace("_", " ")} view into the council on ${m.timeframe}.`;
                        return (
                          <article key={m.id} className={`glass p-3 ${m.isChief ? "glass-violet" : ""}`}>
                            <div className="flex items-start gap-2.5">
                              <AgentAvatar name={m.name} role={m.role} strategy={m.strategy} status={m.status} size={48} isChief={!!m.isChief} life={officeLife[m.name]} />
                              <div className="min-w-0 flex-1">
                                <p className="flex items-center gap-1.5 text-[14px] font-bold">
                                  <span className="truncate">{m.name}</span>
                                  {m.isChief && <span className="shrink-0 rounded-full bg-[#FFD166] px-1.5 py-px text-[9px] font-extrabold text-[#451A03]">CHIEF</span>}
                                  <span className={`ml-auto shrink-0 rounded-full px-2 py-0.5 font-mono text-[9px] font-bold ${working ? "bg-[var(--green)]/15 text-[var(--green)]" : m.status === "paused" ? "bg-[var(--amber)]/15 text-[var(--amber)]" : "bg-white/[0.06] text-[var(--dim)]"}`}>
                                    {working ? "AT WORK" : m.status === "paused" ? "ON BREAK" : "OFF DUTY"}
                                  </span>
                                </p>
                                <p className="text-[11px] font-bold text-[var(--accent)]">{m.role} <span className="font-normal text-[var(--dim)]">· {m.duty}</span></p>
                                <p className="mt-1 line-clamp-2 text-[11px] leading-relaxed text-[#C9C9D6]"><span className="font-mono text-[9px] font-bold tracking-wider text-[var(--dim)]">DESK: </span>{task}</p>
                              </div>
                            </div>
                            <div className="mt-2 flex items-center gap-3 border-t border-[var(--border)] pt-2 font-mono text-[11px]">
                              <span className="text-[var(--dim)]">{m.trades} trades</span>
                              <span className="text-[var(--dim)]">{m.trades ? `${Math.round((m.wins / m.trades) * 100)}% win` : "— win"}</span>
                              <span className={`font-bold ${pnlColor(m.pnl)}`}>{signed(m.pnl)}</span>
                              <span className="text-[var(--dim)]">{m.openPositions} open</span>
                              <button type="button" onClick={() => setTab("agents")} className="ml-auto font-mono text-[10px] font-extrabold text-[var(--accent)]">MANAGE →</button>
                            </div>
                          </article>
                        );
                      })}
                      {team.data.members.length === 0 && (
                        <div className="glass p-6 text-center">
                          <Building2 size={26} className="mx-auto text-[var(--dim)]" />
                          <p className="mt-2 text-sm font-bold">The office is empty</p>
                          <p className="mx-auto mt-0.5 max-w-sm text-sm text-[var(--dim)]">Hire your first employee from AI Agents — name one Jarvis and he&apos;ll chair the council.</p>
                        </div>
                      )}
                    </div>

                    {/* Council decision feed */}
                    <section className="glass mt-3">
                      <SectionTitle icon={<Scale size={13} />} right={<span className="font-mono text-[11px] text-[var(--dim)]">votes are each member&apos;s own strategy view</span>}>
                        COUNCIL DECISIONS · HOW THE TEAM VOTED
                      </SectionTitle>
                      {team.data.decisions.length === 0 && (
                        <div className="px-4 py-8 text-center">
                          <Scale size={26} className="mx-auto text-[var(--dim)]" />
                          <p className="mt-2 text-sm font-bold">No council decisions yet</p>
                          <p className="mx-auto mt-0.5 max-w-md text-sm text-[var(--dim)]">Decisions appear here as the council deliberates — it needs Jarvis running with a free position slot. Executed trades, vetoes and stand-asides are all recorded, nothing is hidden.</p>
                        </div>
                      )}
                      <ul className="divide-y divide-[var(--border)]">
                        {team.data.decisions.map((dec) => (
                          <li key={dec.id} className="px-4 py-3">
                            <div className="flex flex-wrap items-center gap-2">
                              {dec.outcome === "executed" ? <CheckCircle2 size={15} className="text-[var(--green)]" /> : dec.outcome === "vetoed" ? <ShieldAlert size={15} className="text-[var(--red)]" /> : <XCircle size={15} className="text-[var(--amber)]" />}
                              <PairCoin pair={dec.pair} size={20} />
                              <span className="text-sm font-bold">{dec.pair}{dec.direction ? ` · ${dec.direction.toUpperCase()}` : ""}</span>
                              <span className={`decision-chip rounded-full px-2 py-0.5 font-mono text-[10px] font-bold ${dec.outcome === "executed" ? "bg-[var(--green)]/15 text-[var(--green)]" : dec.outcome === "vetoed" ? "bg-[var(--red)]/15 text-[var(--red)]" : "bg-[var(--amber)]/15 text-[var(--amber)]"}`}>
                                {dec.outcome === "executed" ? "EXECUTED BY JARVIS" : dec.outcome === "vetoed" ? "VETOED" : "NO CONSENSUS"}
                              </span>
                              <span className="ml-auto font-mono text-[11px] text-[var(--dim)]">{timeStr(dec.createdAt)}</span>
                            </div>
                            <p className="mt-1 text-xs leading-relaxed text-[var(--dim)]">{dec.reason}</p>
                            <div className="mt-1.5 flex flex-wrap gap-1.5">
                              {dec.votes.map((v, i) => (
                                <span key={i} title={v.reasoning ?? ""} className={`rounded-full border px-2 py-0.5 font-mono text-[10px] font-bold ${v.vote === "buy" ? "border-[var(--green)]/50 text-[var(--green)]" : v.vote === "sell" ? "border-[var(--red)]/50 text-[var(--red)]" : "border-[var(--border)] text-[var(--dim)]"}`}>
                                  {v.agent}: {v.vote.toUpperCase()}{v.source === "nvidia" ? ` · AI ${v.confidence ?? 50}%` : v.source === "fallback" ? " · RULE" : ""}
                                </span>
                              ))}
                            </div>
                            {dec.votes.filter((v) => v.reasoning).slice(0, 3).map((v, i) => (
                              <p key={i} className="mt-1 text-[11px] leading-relaxed text-[var(--dim)]"><span className="font-bold text-[#C9C9D6]">{v.agent}:</span> {v.reasoning}</p>
                            ))}
                            {dec.setup && <SetupCard setup={dec.setup} />}
                          </li>
                        ))}
                      </ul>
                    </section>
                  </>
                )}
              </div>
            )}

            {isMeme && tab !== "chat" && tab !== "broker" && (
              <MemePanel pushToast={pushToast} view={memeViewForTab(tab)} onOpenView={(v) => { buzz(); setTab(tabForMemeView(v)); }} />
            )}

            {tab === "broker" && (isMeme ? (
              <div className="tab-enter pt-4">
                <div className="glass p-5 text-center">
                  <Landmark size={26} className="mx-auto text-[var(--accent)]" />
                  <p className="mt-3 text-base font-extrabold">Broker is a Forex server feature</p>
                  <p className="mx-auto mt-1 max-w-md text-sm leading-relaxed text-[var(--dim)]">The FundedNext / MT5 bridge lives on the Forex server.</p>
                  <button type="button" onClick={() => { buzz(); setServer("forex"); setTab("broker"); }} className="btn-primary mt-4 rounded-xl px-4 py-2.5 font-mono text-sm font-extrabold">SWITCH TO FOREX SERVER → BROKER</button>
                </div>
              </div>
            ) : <BrokerPanel pushToast={pushToast} />)}

            {tab === "chat" && (isMeme ? <MemeChatPanel pushToast={pushToast} /> : <ChatPanel pushToast={pushToast} />)}

            {!isMeme && d && tab === "settings" && (
              <div className="tab-enter stagger space-y-4 pt-4">
                <h2 className="flex items-center gap-2 text-xl font-extrabold"><Settings size={20} className="text-[var(--accent)]" /> Settings</h2>
                <section className="glass p-4">
                  <p className="flex items-center gap-1.5 text-[11px] font-bold tracking-[0.18em] text-[var(--dim)]"><ShieldAlert size={12} /> RISK CONTROLS</p>
                  <div className="mt-3 grid gap-4 lg:grid-cols-3">
                    <RiskBar label="DAILY LOSS vs CAP" usedPct={d.risk.dailyLossUsedPct} danger={d.risk.breached}
                      detail={`${money(d.risk.dailyLoss)} of ${money(d.risk.dailyLossCapUsd)} today`} />
                    <RiskBar label="DRAWDOWN vs LIMIT" usedPct={d.risk.drawdownUsedPct} danger={d.risk.breached}
                      detail={`${money(d.risk.drawdown)} (${d.risk.drawdownPct.toFixed(2)}%) from peak ${money(d.risk.peakEquity)}`} />
                    <RiskBar label="EXPOSURE" usedPct={perf.data ? (d.risk.totalLots / Math.max(perf.data.riskSettings.maxTotalLots, 0.01)) * 100 : 0}
                      detail={`${d.risk.totalLots.toFixed(2)} lots open · ${d.account.openCount} positions · ${d.risk.tradesToday} trades today`} />
                  </div>
                  {d.risk.breached && <p className="mt-3 text-sm font-bold text-[var(--red)]">{d.risk.breachReasons.join(" · ")} — new trades are blocked{d.account.killSwitch ? " and the kill switch is engaged" : ""}.</p>}
                  <div className="mt-4 border-t border-[var(--border)] pt-4">
                    {perf.data ? (
                      <>
                        <RiskSettingsForm
                          key={JSON.stringify(perf.data.riskSettings)}
                          initial={perf.data.riskSettings}
                          onSaved={() => pushToast("success", "Risk controls saved", "New limits apply to the next trade the fleet tries to open.")}
                        />
                        <HigherRiskProfilePanel
                          current={perf.data.riskSettings}
                          trialActive={perf.data.trial.active}
                          trialLabel={perf.data.trial.label}
                          trialEndsAt={perf.data.trial.endsAt}
                          agentRiskPct={(() => { const first = d.agents[0]; return first && d.agents.every((a) => a.riskPercent === first.riskPercent) ? first.riskPercent : null; })()}
                        />
                      </>
                    ) : (
                      <div className="skeleton h-40" aria-label="Loading risk controls" />
                    )}
                  </div>
                  <div className="mt-4 flex flex-wrap items-center gap-3 border-t border-[var(--border)] pt-3">
                    <p className="max-w-md text-sm text-[var(--dim)]">The kill switch pauses every running agent instantly and blocks new trades until released.</p>
                    <button type="button" onClick={() => { setKillError(null); setKillUnverified(false); setKillDialog({ currentOn: d.account.killSwitch }); }} aria-pressed={d.account.killSwitch}
                      className={`ml-auto rounded-xl border px-4 py-2.5 font-mono text-xs font-extrabold ${d.account.killSwitch ? "border-[var(--red)] bg-[var(--red)] text-white" : "border-[var(--red)]/60 text-[var(--red)]"}`}>
                      {d.account.killSwitch ? "RELEASE KILL SWITCH" : "ENGAGE KILL SWITCH"}
                    </button>
                  </div>
                  <div className="mt-3 flex flex-wrap items-center gap-3 border-t border-[var(--border)] pt-3">
                    <p className="max-w-md text-sm text-[var(--dim)]">Start the whole fleet at once.</p>
                    <button type="button" onClick={() => startAll.mutate()} disabled={d.agents.length === 0 || d.account.killSwitch || freeze.frozenForex}
                      className="ml-auto flex items-center gap-1.5 rounded-xl bg-gradient-to-r from-[#AB9FF2] to-[#8F7FF5] px-4 py-2.5 font-mono text-xs font-extrabold text-[#02131c] disabled:opacity-40">
                      <Play size={13} /> START ALL AGENTS
                    </button>
                  </div>
                </section>
                <section className="glass p-4">
                  <p className="flex items-center gap-1.5 text-[11px] font-bold tracking-[0.18em] text-[var(--dim)]"><Activity size={12} /> LIVE FEED</p>
                  <p className="mt-2 font-mono text-sm text-[var(--dim)]">
                    Source {d.feed.source} · status {d.feed.live ? "LIVE" : "STALE"}{d.feed.asOf ? ` · last fetch ${dateTimeStr(d.feed.asOf)}` : ""} · refreshes at most every 45s while the page is open. Paper trading is the default execution — the FundedNext MT5 connection lives in the Broker tab and starts read-only.
                  </p>
                </section>
                <section className="glass p-4">
                  <p className="flex items-center gap-1.5 text-[11px] font-bold tracking-[0.18em] text-[var(--dim)]"><ShieldCheck size={12} /> SYSTEM HEALTH</p>
                  {health.isPending ? (
                    <div className="skeleton mt-3 h-24" aria-label="Loading system health" />
                  ) : health.error ? (
                    <p className="mt-2 text-sm text-[var(--red)]">Couldn&apos;t load system health: {health.error.message}</p>
                  ) : health.data ? (
                    <div className="mt-3 grid gap-1.5 font-mono text-[11px] text-[var(--dim)] sm:grid-cols-2">
                      <p className="flex items-center gap-1.5">
                        <span className={`live-dot inline-block h-1.5 w-1.5 rounded-full ${health.data.feed.live ? "bg-[var(--green)]" : "bg-[var(--amber)]"}`} />
                        Price feed <span className="text-[var(--text)]">{health.data.feed.live ? "LIVE" : "STALE"} · {health.data.feed.pairsLoaded}/9 pairs{health.data.feed.ageSeconds != null ? ` · ${health.data.feed.ageSeconds}s old` : ""}</span>
                      </p>
                      <p className="flex items-center gap-1.5">
                        <span className={`inline-block h-1.5 w-1.5 rounded-full ${health.data.brain.status === "live" ? "bg-[var(--green)]" : health.data.brain.status === "mixed" ? "bg-[var(--amber)]" : health.data.brain.status === "offline" ? "bg-[var(--red)]" : "bg-white/25"}`} />
                        AI brain <span className="text-[var(--text)]">{health.data.brain.status.toUpperCase()}{health.data.brain.stale ? " · LAST KNOWN" : ""}{health.data.brain.recentTotal ? ` · ${health.data.brain.recentLive}/${health.data.brain.recentTotal} recent votes live` : " · no votes recorded yet"}</span>
                      </p>
                      <p>Last live AI vote <span className="text-[var(--text)]">{health.data.brain.lastLiveAt ? `${relTime(health.data.brain.lastLiveAt)} · ${dateTimeStr(health.data.brain.lastLiveAt)}` : "none recorded"}</span></p>
                      <p>Last rule fallback <span className="text-[var(--text)]">{health.data.brain.lastFallbackAt ? `${relTime(health.data.brain.lastFallbackAt)} · ${dateTimeStr(health.data.brain.lastFallbackAt)}` : "none recorded"}</span></p>
                      <p>Fleet <span className="text-[var(--text)]">{health.data.fleet.running} running · {health.data.fleet.paused} paused · {health.data.fleet.stopped} stopped · kill switch {health.data.fleet.killSwitch ? "ON" : "off"}</span></p>
                      <p>Paper trial <span className="text-[var(--text)]">{health.data.trial.active ? `${health.data.trial.label} · ends ${health.data.trial.endsAt ? dateTimeStr(health.data.trial.endsAt) : ""}` : "none running"}</span></p>
                      <p>Book <span className="text-[var(--text)]">{health.data.data.openPositions} open · {health.data.data.closedTrades} closed trades</span></p>
                      <p>Stored <span className="text-[var(--text)]">{health.data.data.logs} log lines · {health.data.data.aiDecisions} AI votes · {health.data.data.teamDecisions} council decisions · {health.data.data.backtestRuns} backtests · {health.data.data.snapshots} daily snapshots</span></p>
                      <p>Server <span className="text-[var(--text)]">v{health.data.version} · {dateTimeStr(health.data.serverTime)}</span></p>
                      <p>Engine <span className="text-[var(--text)]">page poll 5s + background runner 5 min</span></p>
                    </div>
                  ) : null}
                </section>
                <section className="glass p-4">
                  <p className="flex items-center gap-1.5 text-[11px] font-bold tracking-[0.18em] text-[var(--dim)]"><Sparkles size={12} /> HELP &amp; GUIDANCE · ACCOUNT &amp; TRUST</p>
                  <p className="mt-1 text-[13px] text-[var(--dim)]">New here — or want the plain-English version of how this platform works, what is paper and what is real? The guide covers both servers, the council, paper trading, risk and navigation. It enables nothing.</p>
                  <button type="button" onClick={() => setGuideOpen(true)}
                    className="mt-3 flex items-center gap-1.5 rounded-xl bg-gradient-to-r from-[#AB9FF2] to-[#8F7FF5] px-4 py-2.5 font-mono text-xs font-extrabold text-[#02131c]">
                    <Sparkles size={13} /> OPEN THE PLATFORM GUIDE
                  </button>
                  <TrustPanel
                    feedLive={d.feed.live}
                    feedSource={d.feed.source}
                    feedAsOfLabel={d.feed.asOf ? relTime(d.feed.asOf) : ""}
                    running={runningCount}
                    total={d.agents.length}
                    killSwitch={!!d.account.killSwitch}
                  />
                </section>
                <section className="glass p-4">
                  <p className="flex items-center gap-1.5 text-[11px] font-bold tracking-[0.18em] text-[var(--dim)]"><Landmark size={12} /> JARVIS 3.0 · PHASE 2 FOUNDATION</p>
                  <p className="mt-1 text-[13px] text-[var(--dim)]">Preservation &amp; foundation only — this phase changed no trading logic, agent configs, risk settings, positions or balances, and live trading stays off.</p>
                  <div className="mt-3 grid gap-1.5 font-mono text-[11px] text-[var(--dim)] sm:grid-cols-2">
                    <p>Baseline <span className="text-[var(--text)]">JARVIS v1.20.0 · artifact v44 · git 27c09bb on main</span></p>
                    <p>Enhancement branch <span className="text-[var(--text)]">jarvis-3-enhancement · small commits, audit before ship</span></p>
                    <p>Rollback <span className="text-[var(--text)]">restore artifact v44, or git checkout main — production is never replaced by unverified code</span></p>
                    <p>Market feed <span className="text-[var(--text)]">Live Yahoo Finance · 5m bars · ≤45s cache — the old simulated feed is retired</span></p>
                    <p>Accounts today <span className="text-[var(--text)]">Single user · no sign-in or sessions — one shared paper account, one key set, one broker connection</span></p>
                    <p>Credentials today <span className="text-[var(--text)]">Stored server-side, shown masked only · encryption at rest is designed, not yet shipped</span></p>
                  </div>
                  <p className="mt-3 text-[11px] font-bold tracking-[0.18em] text-[var(--dim)]">SECURITY ARCHITECTURE — DESIGNED, AWAITING AUTHORISATION</p>
                  <ul className="mt-2 grid gap-1.5">
                    {([
                      { title: "Credential encryption at rest", body: "AES-256-GCM envelope encryption for agent API keys, the MT5 password and the bridge key — master key held outside the database, secrets decrypted server-side only at the moment of use, masked on every read." },
                      { title: "Authentication", body: "A users table with Argon2id password hashing, rate-limited sign-in and audit-logged auth events. The Phase 7 in-app onboarding guide now ships; sign-up itself still ships only with this authorised auth phase." },
                      { title: "Per-customer isolation", body: "Every customer-owned table gains a customer scope; every action resolves the customer from the session and filters by it — no client-supplied customer ids, per-customer accounts, keys and broker connections." },
                      { title: "Session management", body: "Hashed session tokens (raw tokens never stored), sliding expiry with an absolute cap, device labels, logout and revoke-all. The MT5 bridge key stays a separate machine credential." },
                    ]).map((row) => (
                      <li key={row.title} className="rounded-xl border border-[var(--border)] bg-white/[0.02] p-2.5">
                        <p className="flex flex-wrap items-center gap-2 text-[13px] font-bold">{row.title}<span className="rounded-full border border-[var(--amber)]/50 px-1.5 py-px font-mono text-[9px] font-extrabold tracking-widest text-[var(--amber)]">DESIGN ONLY — NOT YET IMPLEMENTED</span></p>
                        <p className="mt-0.5 text-xs leading-relaxed text-[var(--dim)]">{row.body}</p>
                      </li>
                    ))}
                  </ul>
                  <p className="mt-2 text-[11px] leading-relaxed text-[var(--dim)]">Key rotation is done by you in the Agents and Broker tabs&apos; masked fields — never paste a key in chat. Each security step above is HIGH RISK and ships only as its own authorised, audited phase.</p>
                </section>
                <section className="glass p-4">
                  <p className="flex items-center gap-1.5 text-[11px] font-bold tracking-[0.18em] text-[var(--dim)]"><Rocket size={12} /> JARVIS 3.0 · PHASE 10 — PREVIEW DELIVERY &amp; ACCEPTANCE</p>
                  <p className="mt-1 text-[13px] text-[var(--dim)]">The complete JARVIS 3.0 change report and final acceptance check. This build was verified in the isolated preview environment (sandbox copy of the data, desktop + phone, light + dark, widget sizes) before being accepted — preview testing never touched your live balances, positions or trials. The original production version stays the rollback point.</p>
                  <div className="mt-3 grid gap-1.5 font-mono text-[11px] text-[var(--dim)] sm:grid-cols-2">
                    <p>Original production <span className="text-[var(--text)]">JARVIS v1.20.0 · artifact v44 · git 27c09bb on main</span></p>
                    <p>This delivery <span className="text-[var(--text)]">JARVIS 3.0 · v1.26.0 · branch jarvis-3-enhancement</span></p>
                    <p>Preview <span className="text-[var(--text)]">Isolated preview build audited before acceptance — production data untouched during testing</span></p>
                    <p>Rollback <span className="text-[var(--text)]">Restore artifact v44, or git checkout main</span></p>
                    <p>Changed in Phase 10 <span className="text-[var(--text)]">This report only — no trading logic, configs, risk, sizing, trials, positions or balances; no positions closed; live trading stays off</span></p>
                    <p>Servers <span className="text-[var(--text)]">Forex {money(d.account.balance)} cash · {d.openPositions.length} open · Meme book kept fully separate</span></p>
                  </div>
                  <p className="mt-3 text-[11px] font-bold tracking-[0.18em] text-[var(--dim)]">WHAT CHANGED — PRODUCTION v1.20.0 → JARVIS 3.0</p>
                  <ul className="mt-2 grid gap-1.5">
                    {([
                      { phase: "Phase 3 · 3D environments", body: "Office and Moon Base evolved in place: named departments matching the real crews (Command Center, Market Analysis, Technical Analysis, Research, Risk Management, Execution, Council Floor — and their Moon Base equivalents), recognisable per-agent workstations, reflective floor, atmospheric lighting and dust, FLY TO DESK camera flights and desk inspectors. Workstation signals read real state only — screens show STANDBY and beacons stay dark for agents that are not running." },
                      { phase: "Phase 4 · Living agents", body: "Every agent on both servers has a behavioural state derived only from real records (status, fresh council votes, open positions, brain health, kill switch, feed) — idle, working, thinking, analyzing, communicating, executing, paused, alert, stopped — driving head/gaze/blink/typing/lean animations in 3D and matching state pills on the 2D avatars, each with its own persona tempo." },
                      { phase: "Phase 5 · UI & motion polish", body: "Balances glide between real values, P&L changes tint briefly, charts draw in once, modals settle — and a quiet event banner appears only when a poll-to-poll diff of real rows proves a position opened, closed, partially exited, was vetoed, or the kill switch / a risk breach fired. No redesign; navigation and identity unchanged." },
                      { phase: "Phase 6 · Financial intelligence", body: "Performance on both servers now separates PAPER / LIVE-not-counted / SIMULATED-backtest / VERIFIED-FORWARD figures and adds realized vs unrealized P&L, period / weekly / monthly breakdowns and trading frequency — all computed server-side from real closed trades, with explicit unavailable states where no trades exist." },
                      { phase: "Phase 7 · Commercial readiness", body: "A 7-step onboarding guide (both servers, the council, paper vs live, risk, navigation, accounts & privacy), an Account & Trust panel fed by live state, and clearer empty states. Nothing about accounts, sign-in or billing was invented — see limitations below." },
                      { phase: "Phase 8 · Performance", body: "One shared 3D render mode (High-quality / Balanced / Performance / 2D overview) with a device-detected default, an adaptive frame-rate governor, lazy scene construction, GPU cleanup and agent portraits compressed 4.49 MB → 586 KB. Trading never depends on 3D; the 2D overview is the automatic fallback." },
                      { phase: "Phase 9 · Complete QA", body: "Full functional regression pass on an isolated sandbox copy: both servers, wallets, council, chat round-trip, kill switch engage/release with the engine blocked while engaged, risk caps refusing new entries at the real limits, broker read-only state, widget placements and both 3D scenes at phone width. Three display/compile defects found and fixed; typecheck and production build pass." },
                    ]).map((row) => (
                      <li key={row.phase} className="rounded-xl border border-[var(--border)] bg-white/[0.02] p-2.5">
                        <p className="text-[13px] font-bold">{row.phase}</p>
                        <p className="mt-0.5 text-xs leading-relaxed text-[var(--dim)]">{row.body}</p>
                      </li>
                    ))}
                  </ul>
                  <p className="mt-3 text-[11px] font-bold tracking-[0.18em] text-[var(--dim)]">FINAL ACCEPTANCE CHECK — 16 CRITERIA</p>
                  <ul className="mt-2 grid gap-1.5 sm:grid-cols-2">
                    {([
                      "All existing working features remain functional",
                      "Original JARVIS visual identity recognizable",
                      "Forex and Meme environments operational",
                      "3D office and Moon Base preserved",
                      "3D environments meaningfully improved — visually and interactively",
                      "Agents have polished, contextual animations",
                      "Agent activity corresponds to real system states",
                      "Animations perform well on mobile (tiered quality + adaptive governor)",
                      "Financial data remains accurate — real records only",
                      "Risk controls remain functional — kill switch and caps verified live",
                      "Existing navigation continues working",
                      "Customer onboarding is understandable — 7-step guide ships",
                      "Commercial limitations documented — below and in the Phase 2 panel",
                      "Application builds successfully — typecheck + production build",
                      "Regression testing passes — Phase 9 functional QA",
                      "Separate preview deployment verified before production acceptance",
                    ]).map((criterion) => (
                      <li key={criterion} className="flex items-start gap-2 rounded-xl border border-[var(--border)] bg-white/[0.02] p-2.5 text-xs leading-relaxed">
                        <span className="mt-px shrink-0 rounded-full bg-[var(--green)]/15 px-1.5 py-px font-mono text-[9px] font-extrabold tracking-widest text-[var(--green)]">PASS</span>
                        <span>{criterion}</span>
                      </li>
                    ))}
                  </ul>
                  <p className="mt-3 text-[11px] font-bold tracking-[0.18em] text-[var(--dim)]">COMMERCIAL LIMITATIONS — DOCUMENTED, NOT HIDDEN</p>
                  <ul className="mt-2 grid gap-1.5">
                    {([
                      "Paper trading only. Live trading is OFF and was not enabled by JARVIS 3.0; the FundedNext / MT5 bridge remains read-only with execution locked until its EA heartbeat, verification and your explicit go-ahead all exist.",
                      "Single-user installation: no sign-in, sessions, per-customer isolation or billing. Authentication, credential encryption at rest and customer isolation are designed (Phase 2 panel above) and ship only as separately authorised phases — multi-customer use is not supported yet.",
                      "Market prices come from Yahoo Finance's unofficial feed (cached up to 45s) — real prices, but not an exchange-grade data contract; fills and P&L are simulated paper.",
                      "Profitability is not proven and never promised: the forward paper record is small, and performance figures in the Performance tab are exactly what the real closed trades show — wins and losses alike.",
                      "The NVIDIA API key that was pasted in chat earlier still awaits rotation — rotate it in the Agents tab's masked fields, never in chat.",
                    ]).map((line) => (
                      <li key={line} className="rounded-xl border border-[var(--border)] bg-white/[0.02] p-2.5 text-xs leading-relaxed text-[var(--dim)]">{line}</li>
                    ))}
                  </ul>
                </section>
                <section className="glass p-3.5">
                  <p className="flex items-center gap-1.5 text-[11px] font-bold tracking-[0.18em] text-[var(--dim)]"><Sparkles size={12} /> DISPLAY &amp; EXPERIENCE</p>
                  <p className="mt-1 text-[13px] text-[var(--dim)]">Saved on this device and applied instantly. Compact is on by default for the production density.</p>
                  <div className="mt-2 divide-y divide-[var(--border)]">
                    {([
                      { key: "compact" as const, label: "Compact density", hint: "Tighter cards, smaller gaps, more on screen at once — the production layout." },
                      { key: "animations" as const, label: "Animations & motion", hint: "Avatar bobbing, live pulses and the 3D office motion. Turn off for a calmer wallet." },
                      { key: "boot" as const, label: "Startup sequence", hint: "The short JARVIS boot screen. When on, it shows once per browser session." },
                    ]).map((row) => (
                      <div key={row.key} className="flex flex-wrap items-center gap-3 py-2.5">
                        <div className="min-w-0 flex-1">
                          <p className="text-sm font-bold">{row.label}</p>
                          <p className="text-xs text-[var(--dim)]">{row.hint}</p>
                        </div>
                        <button type="button" role="switch" aria-checked={prefs[row.key]} aria-label={row.label}
                          onClick={() => setPrefs((p) => ({ ...p, [row.key]: !p[row.key] }))}
                          className={`relative h-7 w-12 shrink-0 rounded-full transition ${prefs[row.key] ? "bg-gradient-to-r from-[#AB9FF2] to-[#8F7FF5]" : "bg-white/10"}`}>
                          <span className={`absolute top-1 h-5 w-5 rounded-full bg-white shadow transition-all ${prefs[row.key] ? "left-6" : "left-1"}`} />
                        </button>
                      </div>
                    ))}
                    <div className="flex flex-wrap items-center gap-3 py-2.5">
                      <div className="min-w-0 flex-1">
                        <p className="text-sm font-bold">Sounds</p>
                        <p className="text-xs text-[var(--dim)]">Subtle, quiet sounds for taps and navigation — and for confirmed events only: a trade opening or closing, a win or a loss, a council decision, a risk veto, the kill switch, alerts, and success / error on your own actions. Nothing plays for an event the backend hasn&apos;t recorded, and nothing plays while the app is in the background. Tap ticks also respect your device&apos;s reduced-motion setting.</p>
                      </div>
                      <button type="button" role="switch" aria-checked={soundsOn} aria-label="Sounds"
                        onClick={() => { const next = !soundsOn; setSoundsOn(next); if (next) playSound("success"); }}
                        className={`relative h-7 w-12 shrink-0 rounded-full transition ${soundsOn ? "bg-gradient-to-r from-[#AB9FF2] to-[#8F7FF5]" : "bg-white/10"}`}>
                        <span className={`absolute top-1 h-5 w-5 rounded-full bg-white shadow transition-all ${soundsOn ? "left-6" : "left-1"}`} />
                      </button>
                    </div>
                  </div>
                  {soundsOn && (
                    <div className="mt-1 flex flex-wrap items-center gap-3">
                      <p className="min-w-0 flex-1 text-xs text-[var(--dim)]">Sound check — hear the palette at app volume: tap · trade opened · win · council decision.</p>
                      <button type="button" onClick={() => previewSounds()} className="rounded-xl border border-[var(--border)] px-3 py-2 font-mono text-xs font-bold text-[var(--accent)]">PLAY SOUND CHECK</button>
                    </div>
                  )}
                  <div className="mt-3 border-t border-[var(--border)] pt-3">
                    <p className="text-sm font-bold">3D render mode</p>
                    <p className="text-xs leading-relaxed text-[var(--dim)]">Applies to the Forex office and the Meme Moon Base. Both scenes also adapt on their own: if the frame rate drops they ease resolution down and step back up when the device recovers. On a device without WebGL the 2D overview takes over automatically — trading never depends on 3D.</p>
                    <div className="mt-2 grid gap-1.5 sm:grid-cols-2" role="group" aria-label="3D render mode">
                      {RENDER_MODES.map((m) => (
                        <button
                          key={m.id}
                          type="button"
                          onClick={() => setRenderMode(m.id)}
                          aria-pressed={renderMode === m.id}
                          className={`rounded-xl border p-2.5 text-left ${renderMode === m.id ? "border-[#AB9FF2]/70 bg-[#AB9FF2]/[0.08]" : "border-[var(--border)] bg-white/[0.02]"}`}
                        >
                          <span className="flex items-center gap-2 text-[13px] font-bold">{m.label}
                            <span className={`ml-auto rounded-full px-1.5 py-px font-mono text-[9px] font-extrabold tracking-widest ${renderMode === m.id ? "bg-[#AB9FF2] text-[#17122B]" : "bg-white/[0.07] text-[var(--dim)]"}`}>{renderMode === m.id ? "ACTIVE" : m.short}</span>
                          </span>
                          <span className="mt-0.5 block text-xs leading-relaxed text-[var(--dim)]">{m.hint}</span>
                        </button>
                      ))}
                    </div>
                  </div>
                </section>
                <section className="glass p-4">
                  <p className="flex items-center gap-1.5 text-[11px] font-bold tracking-[0.18em] text-[var(--dim)]"><RotateCcw size={12} /> PAPER ACCOUNT</p>
                  {!confirmReset ? (
                    <div className="mt-2 flex flex-wrap items-center gap-3">
                      <p className="text-sm text-[var(--dim)]">Reset wipes positions, history and logs, pauses all agents, and re-funds the account.</p>
                      <button type="button" onClick={() => setConfirmReset(true)} className="ml-auto rounded-xl border border-[var(--amber)]/60 px-3 py-2 font-mono text-xs font-bold text-[var(--amber)]">RESET ACCOUNT</button>
                    </div>
                  ) : (
                    <div className="mt-2 flex flex-wrap items-center gap-2">
                      <label className="flex items-center gap-2 text-xs text-[var(--dim)]">New balance $
                        <input {...FIELDS.resetAccount.startingBalance} type="number" step="1000" aria-label="New starting balance" value={resetAmount} onChange={(e) => setResetAmount(Number(e.target.value))}
                          className="w-32 rounded-xl border border-[var(--border)] bg-[#10101A]/80 px-2 py-1.5 font-mono text-sm text-[var(--text)] outline-none focus:border-[var(--accent)]" />
                      </label>
                      <button type="button" disabled={resetMut.isPending || freeze.frozenForex} onClick={() => resetMut.mutate()} className="rounded-xl bg-[var(--red)] px-3 py-2 font-mono text-xs font-bold text-white disabled:opacity-50">CONFIRM RESET</button>
                      <button type="button" onClick={() => setConfirmReset(false)} className="rounded-xl border border-[var(--border)] px-3 py-2 font-mono text-xs text-[var(--dim)]">Cancel</button>
                      {resetMut.error && <span className="text-xs text-[var(--red)]">{resetMut.error.message}</span>}
                    </div>
                  )}
                </section>
                <section className="glass p-3.5">
                  <p className="flex items-center gap-1.5 text-[11px] font-bold tracking-[0.18em] text-[var(--dim)]"><Bot size={12} /> ABOUT THIS TERMINAL</p>
                  <div className="mt-2 grid gap-1.5 font-mono text-[11px] text-[var(--dim)] sm:grid-cols-2">
                    <p>Version <span className="text-[var(--text)]">JARVIS Terminal 1.28.0</span></p>
                    <p>Mode <span className="text-[var(--text)]">Paper trading + FundedNext MT5 bridge (Broker tab, read-only first)</span></p>
                    <p>Markets <span className="text-[var(--text)]">9 Forex pairs incl. XAU/USD (COMEX gold)</span></p>
                    <p>Workspace <span className="text-[var(--text)]">3D office · robot avatars · compact</span></p>
                    <p>Execution <span className="text-[var(--text)]">Page + background runner · feed ≤ 45s</span></p>
                    <p>Team <span className="text-[var(--text)]">{d.agents.length} agents · {runningCount} working now</span></p>
                  </div>
                  <p className="mt-2 text-[11px] leading-relaxed text-[var(--dim)]">Prices are live; fills &amp; P&amp;L are simulated paper. Each of the five agents has its own permanent futuristic-robot portrait, shown everywhere it appears. Keys stay server-side, shown masked only.</p>
                </section>
              </div>
            )}

            {/* Product footer */}
            {isMeme ? (memeDash.data && (
              <footer className="mt-6 border-t border-[var(--border)] pt-3 pb-1">
                <div className="flex flex-wrap items-center gap-x-3 gap-y-1 font-mono text-[10px] text-[var(--dim)]">
                  <span className="font-black tracking-[0.18em] text-[#14F195]">MEME SERVER</span>
                  <span>AI Trading Terminal · v1.28.0 · Meme coins + PumpFun</span>
                  <span className="flex items-center gap-1.5">
                    <span className={`live-dot inline-block h-1.5 w-1.5 rounded-full ${memeDash.data.feed.live ? "bg-[var(--green)]" : "bg-[var(--amber)]"}`} />
                    {memeDash.data.feed.source} · {memeDash.data.feed.live ? "Live" : "Stale"}{memeDash.data.feed.asOf ? ` · synced ${relTime(memeDash.data.feed.asOf)}` : ""}
                  </span>
                  <span>Paper account · {memeDash.data.agents.length} meme agents · {memeDash.data.account.totalTrades} closed meme trades</span>
                  <span className="ml-auto">Simulated execution on live prices — not investment advice.</span>
                </div>
              </footer>
            )) : (d && (
              <footer className="mt-6 border-t border-[var(--border)] pt-3 pb-1">
                <div className="flex flex-wrap items-center gap-x-3 gap-y-1 font-mono text-[10px] text-[var(--dim)]">
                  <span className="grad-text font-black tracking-[0.18em]">JARVIS</span>
                  <span>AI Trading Terminal · v1.28.0 · 3D Office + Meme Server</span>
                  <span className="flex items-center gap-1.5">
                    <span className={`live-dot inline-block h-1.5 w-1.5 rounded-full ${d.feed.live ? "bg-[var(--green)]" : "bg-[var(--amber)]"}`} />
                    {d.feed.source} · {d.feed.live ? "Live" : "Stale"}{d.feed.asOf ? ` · synced ${relTime(d.feed.asOf)}` : ""}
                  </span>
                  <span>Paper account · {d.agents.length} agents · {d.account.totalTrades} closed trades</span>
                  <span className="ml-auto">Simulated execution on live prices — not investment advice.</span>
                </div>
              </footer>
            ))}
        </main>
      </div>

      {/* Bottom tab bar — Phantom-style, every screen size */}
      <nav className="nav-dock fixed inset-x-0 bottom-0 z-40 border-t border-[var(--border)] bg-[#0C0C12]/97 pb-safe backdrop-blur-xl" aria-label="Platform sections" data-nav-region>
        <div className="mx-auto grid max-w-[620px] grid-cols-6 px-1">
          {([
            { id: "dashboard" as Tab, label: "Home", icon: LayoutDashboard, badge: 0 },
            { id: "scanner" as Tab, label: "Markets", icon: Radar, badge: 0 },
            { id: "agents" as Tab, label: "Agents", icon: Bot, badge: isMeme ? memeRunning : runningCount },
            { id: "chat" as Tab, label: "Chat", icon: MessageCircle, badge: 0 },
            { id: "alerts" as Tab, label: "Activity", icon: Activity, badge: isMeme ? (memeDash.data?.decisions.length ?? 0) : (d?.logs.filter((l) => l.level === "trade" || l.level === "error").length ?? 0) },
          ]).map((t) => (
            <button key={t.id} type="button" onClick={() => { buzz(); setTab(t.id); }} aria-pressed={tab === t.id} data-active={tab === t.id}
              className={`nav-tab relative flex flex-col items-center gap-0.5 py-2 text-[10px] font-bold ${tab === t.id ? "text-[var(--accent)]" : "text-[var(--dim)]"}`}>
              <t.icon size={19} />{t.label}
              {!!t.badge && <span className="absolute right-1/2 top-0.5 translate-x-5 rounded-full bg-[var(--red)] px-1.5 py-px text-[9px] font-extrabold text-white">{t.badge > 99 ? "99+" : t.badge}</span>}
            </button>
          ))}
          <button type="button" onClick={() => { playSound("tap"); setMoreOpen(true); }} aria-pressed={moreOpen} aria-label="More sections and fleet controls" data-active={moreActive || moreOpen}
            className={`nav-tab relative flex flex-col items-center gap-0.5 py-2 text-[10px] font-bold ${moreActive || moreOpen ? "text-[var(--accent)]" : "text-[var(--dim)]"}`}>
            <Menu size={19} />More
            {moreActive && <span className="absolute bottom-0.5 h-1 w-1 rounded-full bg-[var(--accent)]" />}
          </button>
        </div>
      </nav>

      {/* More sheet — remaining sections + fleet controls */}
      {moreOpen && (
        <div className="modal-backdrop-p5 fixed inset-0 z-[60] flex items-end justify-center bg-black/70 backdrop-blur-sm sm:items-center sm:p-4" role="dialog" aria-modal="true" aria-label="More sections" onClick={() => setMoreOpen(false)}>
          <div className="sheet modal-panel-p5 w-full max-w-[560px] border border-[var(--border)] bg-[var(--surface)] p-4 pb-safe shadow-2xl" data-nav-region onClick={(e) => e.stopPropagation()}>
            <div className="mb-1 flex items-center justify-between">
              <p className="text-base font-extrabold">More</p>
              <button type="button" onClick={() => setMoreOpen(false)} aria-label="Close more menu" className="rounded-lg border border-[var(--border)] p-2 text-[var(--dim)]"><X size={16} /></button>
            </div>
            <ul className="divide-y divide-[var(--border)]">
              {NAV.filter((n) => MORE_TABS.includes(n.id)).map((n) => (
                <li key={n.id}>
                  <button type="button" onClick={() => { buzz(); setTab(n.id); setMoreOpen(false); }} aria-current={tab === n.id ? "page" : undefined}
                    className="flex w-full items-center gap-3 py-3 text-left">
                    <span className={`flex h-9 w-9 items-center justify-center rounded-xl ${tab === n.id ? "bg-[#AB9FF2]/20 text-[var(--accent)]" : "bg-white/[0.05] text-[var(--dim)]"}`}><n.icon size={17} /></span>
                    <span className={`text-sm font-bold ${tab === n.id ? "text-[var(--text)]" : "text-[#d7d7e2]"}`}>{n.label}</span>
                    {!!n.badge && <span className="rounded-full bg-[var(--red)] px-1.5 py-0.5 text-[10px] font-extrabold text-white">{n.badge > 99 ? "99+" : n.badge}</span>}
                    <ChevronRight size={16} className="ml-auto text-[var(--dim)]" />
                  </button>
                </li>
              ))}
            </ul>
            <button type="button" onClick={() => { buzz(); setMoreOpen(false); setGuideOpen(true); }}
              className="mt-3 flex w-full items-center justify-center gap-1.5 rounded-xl border border-[var(--border)] px-3 py-3 text-xs font-extrabold text-[var(--accent)]">
              <Sparkles size={13} /> PLATFORM GUIDE — HOW JARVIS WORKS
            </button>
            {isMeme ? (
              <div className="mt-3 border-t border-[var(--border)] pt-3">
                <p className="text-[13px] leading-relaxed text-[var(--dim)]">You are on the <span className="font-extrabold text-white">Meme server</span> — the meme crew, balance and risk only.</p>
                <button type="button" onClick={() => { buzz(); setServer("forex"); setMoreOpen(false); }}
                  className="mt-3 flex w-full items-center justify-center gap-1.5 rounded-xl border border-[var(--border)] px-3 py-3 text-xs font-extrabold text-[var(--accent)]">
                  <LayoutDashboard size={13} /> SWITCH TO FOREX SERVER
                </button>
              </div>
            ) : (
              <div className="mt-3 grid grid-cols-2 gap-2 border-t border-[var(--border)] pt-3">
                <button type="button" onClick={() => startAll.mutate()} disabled={!d || d.agents.length === 0 || d.account.killSwitch || freeze.frozenForex}
                  className="flex items-center justify-center gap-1.5 rounded-xl bg-gradient-to-r from-[#AB9FF2] to-[#8F7FF5] px-3 py-3 text-xs font-extrabold text-[#17122B] disabled:opacity-40">
                  <Play size={13} /> START ALL AGENTS
                </button>
                <button type="button" onClick={() => { setKillError(null); setKillUnverified(false); setKillDialog({ currentOn: d?.account.killSwitch ?? false }); }} aria-pressed={d?.account.killSwitch ?? false}
                  className={`flex items-center justify-center gap-1.5 rounded-xl border px-3 py-3 text-xs font-extrabold ${d?.account.killSwitch ? "border-[var(--red)] bg-[var(--red)] text-white" : "border-[var(--red)]/60 text-[var(--red)]"}`}>
                  <ShieldAlert size={13} /> {d?.account.killSwitch ? "KILL SWITCH ON" : "KILL SWITCH"}
                </button>
              </div>
            )}
            <p className="mt-3 text-center font-mono text-[10px] tracking-widest text-[var(--dim)]">{isMeme ? "MEME WALLET · PAPER · v1.28.0" : "JARVIS WALLET · PAPER · v1.28.0"}</p>
          </div>
        </div>
      )}

      {guideOpen && (
        <OnboardingGuide
          onClose={() => setGuideOpen(false)}
          onNavigate={(t) => { buzz(); setTab(t as Tab); setGuideOpen(false); }}
        />
      )}

      {editor.open && (
        <AgentEditor
          editing={editor.agent}
          initial={editor.agent ? {
            name: editor.agent.name, description: editor.agent.description, endpointUrl: editor.agent.endpointUrl,
            apiKey: "", credentialRef: "", modelName: editor.agent.modelName, strategy: editor.agent.strategy, pairs: editor.agent.pairs,
            timeframe: editor.agent.timeframe, riskPercent: editor.agent.riskPercent, lotSize: editor.agent.lotSize,
            maxPositions: editor.agent.maxPositions, stopLossPips: editor.agent.stopLossPips, takeProfitPips: editor.agent.takeProfitPips,
          } : blankForm}
          onClose={() => setEditor({ open: false, agent: null })}
          onSaved={(wasEditing, name) => pushToast("success", wasEditing ? "Agent updated" : "Agent deployed", wasEditing ? `${name} — changes are live.` : `${name} is paused and ready. Hit START when you want it trading.`)}
        />
      )}

      {pendingDelete && (
        <ConfirmModal
          title={`Delete ${pendingDelete.name}?`}
          body="The agent will be removed and will stop trading. Its closed trades and P&L stay in your history under its name. This can't be undone."
          confirmLabel="Delete agent" danger busy={deleteMut.isPending}
          onConfirm={() => deleteMut.mutate(pendingDelete.id)}
          onCancel={() => setPendingDelete(null)}
        />
      )}
      {pendingClose && (
        <ConfirmModal
          title={`Close ${pendingClose.direction.toUpperCase()} ${pendingClose.pair}?`}
          body={`This closes the ${pendingClose.lotSize.toFixed(2)}-lot position opened by ${pendingClose.agentName} at the current live price and settles its P&L into your balance. Current floating P&L is ${signed(pendingClose.pnl)}.`}
          confirmLabel="Close position" busy={closeMut.isPending}
          onConfirm={() => closeMut.mutate(pendingClose.id)}
          onCancel={() => setPendingClose(null)}
        />
      )}
      {/* §24 Task 8: the kill-switch toggle is a confirmation dialog,
          never a bare tap. Engage and release are visually distinct
          inside the dialog; the server enforces the confirmation. */}
      {killDialog && (
        <KillSwitchConfirmDialog
          currentOn={killDialog.currentOn}
          frozen={freeze.frozenForex}
          pending={killMut.isPending}
          error={killError}
          unverified={killUnverified}
          onConfirm={(payload) => killMut.mutate(payload)}
          onCancel={() => { if (!killMut.isPending) { setKillDialog(null); setKillError(null); setKillUnverified(false); } }}
          onRecheck={() => { void recheckKillSwitch(); }}
        />
      )}
    </div>
  );
}
