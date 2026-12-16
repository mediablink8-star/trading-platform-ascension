import { useEffect, useMemo, useRef, useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { api, type ApiResponse } from "./api";
import { useFreezeStatus, FreezeBanner } from "./freezeStatus";
import { actionFields } from "@hatch/space-sdk/fields" with { type: "macro" };
import type { Actions } from "../../server/src/actions";
import {
Activity, ArrowLeftRight, Bot, Brain, CheckCircle2, ExternalLink, Flame, Gauge, Pause, Play, Rocket, Scale, ShieldAlert, ShieldCheck,
Smartphone, Sparkles, Square, TrendingDown, TrendingUp, Wallet, X,
} from "lucide-react";
import { MemeAgentAvatar } from "./avatar";
import { SetupCard } from "./setup-card";
import { LearningPanel } from "./learning";
import { MemeOffice3D, type MemeOfficeMember, type MemeOfficeThought } from "./meme-office";
import { AGENT_LIFE_COLOR, AGENT_LIFE_LABEL, deriveAgentLife, isFreshVote, type AgentLifeState } from "./agent-life";
import { WidgetPlacements } from "./widget-placements";
import { AnimatedMoney, PnlFlash, EventBanner, useEventNotice } from "./polish";
import { playSound, previewSounds, useSoundsEnabled } from "./sounds";
import { FinancialIntelligence } from "./financial-intelligence";
import { formatPf, formatSharpe, pfTone, sharpeTone } from "./metrics";
// §25: the Meme kill switch uses the same confirmation dialog and
// pure workflow helpers as the Forex kill switch (§24 Task 8). The
// dialog is UX only — the server enforces the confirmation contract.
import { KillSwitchConfirmDialog, type KillSwitchConfirmationPayload } from "./killSwitchConfirm";
import { isKillSwitchVerified } from "./killSwitchConfirmLogic";

const FIELDS = actionFields<typeof Actions>();

type ToastFn = (kind: "success" | "error" | "info", title: string, body?: string, opts?: { silent?: boolean }) => void;
type MemeDash = ApiResponse<typeof api, "getMemeDashboard">;
type MemeCoin = MemeDash["market"][number];
type MemePos = MemeDash["openPositions"][number];

const money = (n: number) => `${n < 0 ? "-" : ""}$${Math.abs(n).toLocaleString("en-US", { minimumFractionDigits: 2, maximumFractionDigits: 2 })}`;
const signed = (n: number) => `${n >= 0 ? "+" : "-"}$${Math.abs(n).toFixed(2)}`;
const pnlCls = (n: number) => (n >= 0 ? "text-[var(--green)]" : "text-[var(--red)]");
const fmtCoinPrice = (n: number, d: number) => (n >= 1 ? n.toFixed(Math.min(d, 4)) : n.toPrecision(3));
const relTime = (iso: string | null) => {
  if (!iso) return "—";
  const s = Math.max(0, Math.round((Date.now() - new Date(iso).getTime()) / 1000));
  if (s < 60) return `${s}s ago`;
  const m = Math.floor(s / 60);
  return m < 60 ? `${m}m ago` : `${Math.floor(m / 60)}h ago`;
};
const VOTE_STALE_MS = 15 * 60_000;
const isStaleVote = (iso: string) => Date.now() - new Date(iso).getTime() > VOTE_STALE_MS;
const timeStr = (iso: string) => new Date(iso).toLocaleTimeString("en-GB", { hour: "2-digit", minute: "2-digit" });
const ageStr = (iso: string | null) => {
  if (!iso) return "age unknown";
  const mins = Math.max(0, Math.floor((Date.now() - new Date(iso).getTime()) / 60000));
  if (mins < 60) return `${mins}m old`;
  const h = Math.floor(mins / 60);
  return h < 24 ? `${h}h old` : `${Math.floor(h / 24)}d old`;
};

export function CoinLogo({ symbol, color, glyph, size = 36 }: { symbol: string; color: string; glyph: string; size?: number }) {
  return (
    <span
      className="relative inline-flex shrink-0 items-center justify-center rounded-full font-extrabold text-white"
      style={{
        width: size, height: size, fontSize: size * 0.42,
        background: `radial-gradient(circle at 32% 28%, ${color}ee, ${color} 55%, rgba(0,0,0,0.35) 130%)`,
        boxShadow: `inset 0 0 0 2px rgba(255,255,255,0.25), inset 0 -3px 6px rgba(0,0,0,0.35), 0 4px 10px rgba(0,0,0,0.4)`,
        textShadow: "0 1px 2px rgba(0,0,0,0.5)",
      }}
      role="img" aria-label={`${symbol} coin logo`}
    >
      {glyph}
    </span>
  );
}

function launchColor(address: string): string {
  let h = 0;
  for (let i = 0; i < address.length; i++) h = (h * 31 + address.charCodeAt(i)) % 360;
  return `hsl(${h} 65% 45%)`;
}

function Spark({ data, up }: { data: number[]; up: boolean }) {
  if (data.length < 2) return <span className="inline-block h-[26px] w-[76px] rounded bg-white/[0.04]" aria-hidden="true" />;
  const min = Math.min(...data);
  const max = Math.max(...data);
  const range = max - min || 1;
  const pts = data.map((v, i) => `${(i / (data.length - 1)) * 76},${23 - ((v - min) / range) * 20}`).join(" ");
  const color = up ? "var(--green)" : "var(--red)";
  return (
    <svg width={76} height={26} className="shrink-0" aria-hidden="true">
      <polyline points={pts} fill="none" stroke={color} strokeWidth="1.6" strokeLinejoin="round" pathLength={100} className="spark-draw" />
    </svg>
  );
}

function RiskBar({ label, usedPct, detail }: { label: string; usedPct: number; detail: string }) {
  const pct = Math.min(100, Math.max(0, usedPct));
  const color = pct >= 100 ? "var(--red)" : pct >= 75 ? "var(--amber)" : "var(--green)";
  return (
    <div>
      <div className="flex items-baseline justify-between gap-2">
        <p className="font-mono text-[11px] font-bold tracking-wider text-[var(--dim)]">{label}</p>
        <p className="font-mono text-[11px] text-[var(--dim)]">{detail}</p>
      </div>
      <div className="mt-1 h-2 overflow-hidden rounded-full bg-white/[0.06]">
        <div className="h-full rounded-full transition-all" style={{ width: `${pct}%`, background: color }} />
      </div>
    </div>
  );
}

const STRATEGY_LABELS: Record<string, string> = {
  momentum_surge: "Momentum Surge",
  breakout_chase: "Breakout Chase",
  dip_sniper: "Dip Sniper",
  volatility_guard: "Volatility Guard",
  virality_scout: "Virality Scout",
};

export type MemeView = "full" | "home" | "agents" | "markets" | "trade" | "portfolio" | "performance" | "settings" | "company" | "activity" | "backtest" | "learning";

export function MemePanel({ pushToast, view = "full", onOpenView }: { pushToast: ToastFn; view?: MemeView; onOpenView?: (view: MemeView) => void }) {
  const show = (...names: MemeView[]) => view === "full" || names.includes(view);
  const qc = useQueryClient();
  // §23: authoritative server freeze state, shared with App.tsx via the
  // "freeze-status" query cache. Unknown or stale reads as frozen for
  // mutation purposes (see freezeStatus.tsx).
  const freeze = useFreezeStatus();
  const dash = useQuery({ queryKey: ["meme-dashboard"], queryFn: () => api.getMemeDashboard({}), refetchInterval: 6000 });
  const memePerf = useQuery({ queryKey: ["meme-performance"], queryFn: () => api.getMemePerformance({}), enabled: view === "full" || view === "performance" || view === "backtest", refetchInterval: 15000 });
  const learningQ = useQuery({ queryKey: ["meme-learning"], queryFn: () => api.getMemeLearning({}), refetchInterval: 30000 });
  const [selCoin, setSelCoin] = useState("DOGE");
  const [widgetHow, setWidgetHow] = useState(false);
  const [notional, setNotional] = useState(50);
  const [confirmReset, setConfirmReset] = useState(false);
  // §25: Meme kill-switch confirmation dialog state (mirrors the Forex
  // wiring in App.tsx). The toggle button only OPENS the dialog; the
  // server enforces the confirmation.
  const [killDialog, setKillDialog] = useState<{ currentOn: boolean } | null>(null);
  const [killError, setKillError] = useState<string | null>(null);
  const [killUnverified, setKillUnverified] = useState(false);
  const [riskForm, setRiskForm] = useState<MemeDash["riskSettings"] | null>(null);
  const [trialWeeks, setTrialWeeks] = useState(4);

  // The meme engine ticks on its own cadence while this server is open —
  // it only ever touches meme data. §23: while frozen (or freeze-unknown)
  // the tick slows to 30 s — settlements still need ticks, so ticking
  // never stops entirely, but a frozen engine is not polled at trading
  // cadence.
  useEffect(() => {
    let stop = false;
    const run = async () => { try { await api.tickMeme({}); if (!stop) qc.invalidateQueries({ queryKey: ["meme-dashboard"] }); } catch { /* feed hiccup — dashboard shows staleness honestly */ } };
    run();
    const t = setInterval(run, freeze.frozenMeme ? 30000 : 20000);
    return () => { stop = true; clearInterval(t); };
  }, [qc, freeze.frozenMeme]);

  const d = dash.data;
  useEffect(() => { if (d && !riskForm) setRiskForm(d.riskSettings); }, [d, riskForm]);

  // Hoisted ABOVE the loading/error early returns below on purpose: a
  // hook sitting under a conditional return runs only once data has
  // landed, which changes the hook count between renders and crashes
  // the whole app (React error #310) on a cold load / refresh that
  // starts on the Meme server — the panel mounts in its loading state,
  // then dies the moment the first payload arrives. When the user
  // switches to Meme interactively the cache is already warm, the
  // loading state never renders, and the bug stays hidden.
  const officeMembers: MemeOfficeMember[] = useMemo(
    () => (dash.data?.agents ?? []).map((a) => ({ id: a.id, name: a.name, role: a.role, duty: a.description, status: a.status, strategy: a.strategy, pairs: a.coins, timeframe: "Live", trades: a.trades, wins: a.wins, pnl: a.pnl, openPositions: a.openPositions, isChief: a.name.toLowerCase().includes("moonshot") })),
    [dash.data],
  );

  /* Phase 5 · confirmed-event feedback (meme rows only — never Forex).
     Same discipline as the Forex banner: first payload only seeds the
     baseline; a banner appears only when a later poll proves a new
     meme position / settled meme trade / vetoed meme decision / meme
     kill-switch change. Hoisted above the early returns like every
     other hook in this panel (see the #310 note above). */
  const memeEvent = useEventNotice();
  /* App sounds: the same shared preference as Forex Settings. */
  const [soundsOn, setSoundsOn] = useSoundsEnabled();
  const memePrevRef = useRef<{ openIds: Set<number>; openNotional: Map<number, number>; closedIds: Set<number>; decisionIds: Set<number>; kill: boolean; breached: boolean } | null>(null);
  const [memeNewOpenId, setMemeNewOpenId] = useState<number | null>(null);
  useEffect(() => {
    const md = dash.data;
    if (!md) return;
    const openIds = new Set(md.openPositions.map((p) => p.id));
    const openNotional = new Map(md.openPositions.map((p) => [p.id, p.notionalUsd] as const));
    const closedIds = new Set(md.closedTrades.map((t) => t.id));
    const decisionIds = new Set(md.decisions.map((x) => x.id));
    const prev = memePrevRef.current;
    memePrevRef.current = { openIds, openNotional, closedIds, decisionIds, kill: md.account.killSwitch, breached: md.risk.breached };
    if (!prev) return;
    const newOpen = md.openPositions.find((p) => !prev.openIds.has(p.id));
    /* Partial exit (meme): same position still open, notional shrank. */
    const partial = md.openPositions.find((p) => {
      const was = prev.openNotional.get(p.id);
      return was != null && p.notionalUsd < was - 1e-9;
    });
    const partialWas = partial ? prev.openNotional.get(partial.id) : undefined;
    const newClosed = md.closedTrades.find((t) => !prev.closedIds.has(t.id));
    const newDecisions = md.decisions.filter((x) => !prev.decisionIds.has(x.id));
    const newVeto = newDecisions.find((x) => x.outcome === "vetoed");
    const newExec = newDecisions.find((x) => x.outcome === "executed");
    if (newOpen) { setMemeNewOpenId(newOpen.id); setTimeout(() => setMemeNewOpenId((v) => (v === newOpen.id ? null : v)), 4000); }
    /* Sounds ride the SAME confirmed-event diff as the banner (meme
       rows only): same priority, same first-load silence. */
    if (!prev.kill && md.account.killSwitch) {
      memeEvent.show("halt", "Meme kill switch engaged — the meme team is halted", "No new meme trades can open until it is released.");
      playSound("halt");
    } else if (newVeto) {
      memeEvent.show("veto", `${newVeto.coin} ${newVeto.direction ? newVeto.direction.toUpperCase() + " " : ""}was vetoed`, newVeto.reason || "Vol Shield blocked this trade on recorded risk grounds.");
      playSound("veto");
    } else if (partial && partialWas != null) {
      memeEvent.show("close", `${partial.coin} partial exit — position reduced`, `Notional $${partialWas.toFixed(2)} → $${partial.notionalUsd.toFixed(2)} · the remaining position stays open.`);
      playSound("close");
    } else if (newClosed) {
      memeEvent.show("close", `${newClosed.coin} closed · settled ${signed(newClosed.pnl)}`, `${newClosed.direction.toUpperCase()} · ${newClosed.agentName}${newClosed.closeReason ? ` · ${newClosed.closeReason}` : ""}`);
      playSound(newClosed.pnl > 0 ? "win" : newClosed.pnl < 0 ? "loss" : "close");
    } else if (newOpen) {
      memeEvent.show("open", `${newOpen.coin} ${newOpen.direction.toUpperCase()} opened`, `$${newOpen.notionalUsd.toFixed(2)} notional by ${newOpen.agentName}`);
      playSound("open");
    } else if (newExec) {
      memeEvent.show("executed", `${newExec.coin} execution confirmed by Moonshot`, newExec.reason || "The meme council decision was executed on the meme paper account.");
      playSound("council");
    } else if (!prev.breached && md.risk.breached) {
      memeEvent.show("alert", "Meme risk limit reached — new meme trades are blocked", md.risk.breachReasons.join(" · "));
      playSound("alert");
    } else if (newDecisions.length > 0) {
      /* Newly recorded meme council decision with no banner (e.g. no
         consensus): the soft council chime only, rate-limited. */
      playSound("council");
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [dash.data]);

  const err = (label: string) => ({ onError: (e: Error) => pushToast("error", label, e.message) });
  const openTrade = useMutation({
    mutationFn: async (direction: "buy" | "sell") => await api.openMemePosition({ coin: selCoin as "DOGE" | "SHIB" | "PEPE" | "BONK" | "WIF" | "FLOKI", direction, notionalUsd: notional }),
    onSuccess: (_r, direction) => { qc.invalidateQueries({ queryKey: ["meme-dashboard"] }); pushToast("success", `Meme ${direction.toUpperCase()} opened`, `${selCoin} · $${notional.toFixed(2)} notional.`, { silent: true }); },
    ...err("Meme trade failed"),
  });
  const closeTrade = useMutation({
    mutationFn: async (id: number) => await api.closeMemePosition({ id }),
    onSuccess: (r) => { qc.invalidateQueries({ queryKey: ["meme-dashboard"] }); pushToast(r.pnl >= 0 ? "success" : "info", "Meme position closed", `Settled ${signed(r.pnl)}.`, { silent: true }); },
    ...err("Close failed"),
  });
  const agentStatus = useMutation({
    mutationFn: async (v: { id: number; status: "running" | "paused" | "stopped" }) => await api.setMemeAgentStatus(v),
    onSuccess: () => qc.invalidateQueries({ queryKey: ["meme-dashboard"] }),
    ...err("Agent update failed"),
  });
  const refreshVirality = useMutation({
    mutationFn: async () => await api.refreshVirality({}),
    onSuccess: (r) => pushToast(r.spawned ? "success" : "info", r.spawned ? "Hype Scout is researching" : "Research already running", r.spawned ? "Scanning X and the web for viral tokens — findings land here with their sources, usually within a few minutes." : "A virality scan is already in flight."),
    ...err("Virality research failed"),
  });
  // §25: the Meme kill switch is a confirmation dialog, never a bare
  // tap — exactly like the Forex kill switch (§24 Task 8). Never claim
  // success on the mutation response alone: re-read the meme dashboard
  // and compare with the intended state; a mismatch (or a failed
  // re-read) leaves the dialog open in an UNVERIFIED state instead of
  // toasting success.
  const killSwitch = useMutation({
    // The shared dialog payload carries `enabled`; the Meme action's
    // request field is `on` — mapped here, nothing else differs.
    mutationFn: async (p: KillSwitchConfirmationPayload) => await api.setMemeKillSwitch({ on: p.enabled, confirmed: p.confirmed, expectedCurrent: p.expectedCurrent, reason: p.reason, operationId: p.operationId }),
    onSuccess: async (r, p) => {
      try {
        const fresh = await qc.fetchQuery({ queryKey: ["meme-dashboard"], queryFn: () => api.getMemeDashboard({}) });
        const serverOn = fresh.account.killSwitch;
        if (isKillSwitchVerified(serverOn, p.enabled) && r.verifiedState === p.enabled) {
          setKillDialog(null); setKillError(null); setKillUnverified(false);
          qc.invalidateQueries();
          pushToast(p.enabled ? "error" : "success", p.enabled ? "Meme kill switch ON" : "Meme kill switch released", p.enabled ? "Meme trading is halted." : "The meme team can trade again.", p.enabled ? { silent: true } : undefined);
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
  const recheckMemeKillSwitch = async () => {
    if (!killDialog) return;
    try {
      const fresh = await qc.fetchQuery({ queryKey: ["meme-dashboard"], queryFn: () => api.getMemeDashboard({}) });
      const intendedOn = !killDialog.currentOn;
      if (isKillSwitchVerified(fresh.account.killSwitch, intendedOn)) {
        setKillDialog(null); setKillError(null); setKillUnverified(false);
        qc.invalidateQueries();
        pushToast(intendedOn ? "error" : "success", intendedOn ? "Meme kill switch ON" : "Meme kill switch released", intendedOn ? "Meme trading is halted." : "The meme team can trade again.", intendedOn ? { silent: true } : undefined);
      } else {
        setKillUnverified(true);
        setKillError(`Server still shows the kill switch ${fresh.account.killSwitch ? "ON" : "OFF"} — expected ${intendedOn ? "ON" : "OFF"}.`);
      }
    } catch (e) {
      setKillUnverified(true);
      setKillError(e instanceof Error ? e.message : "Could not re-read the kill-switch state.");
    }
  };
  const saveRisk = useMutation({
    // §19 Hybrid D: a fresh stable operation id per save, so a retried
    // save replays instead of double-applying.
    mutationFn: async () => await api.updateMemeRiskSettings({ ...riskForm!, operationId: crypto.randomUUID() }),
    onSuccess: () => { qc.invalidateQueries({ queryKey: ["meme-dashboard"] }); pushToast("success", "Meme risk controls saved"); },
    ...err("Risk save failed"),
  });
  const startTrial = useMutation({
    mutationFn: async () => await api.startMemeTrial({ weeks: trialWeeks, label: "" }),
    onSuccess: () => { qc.invalidateQueries({ queryKey: ["meme-dashboard"] }); pushToast("success", "Meme proof trial started", "Meme risk is locked until it ends."); },
    ...err("Trial start failed"),
  });
  const endTrial = useMutation({
    mutationFn: async () => await api.endMemeTrial({}),
    onSuccess: () => { qc.invalidateQueries({ queryKey: ["meme-dashboard"] }); pushToast("info", "Meme trial ended", "Ending early marks the meme trial FAILED."); },
    ...err("Trial end failed"),
  });
  const reset = useMutation({
    mutationFn: async () => await api.resetMemePortfolio({ startingBalance: 1000 }),
    onSuccess: () => { qc.invalidateQueries({ queryKey: ["meme-dashboard"] }); setConfirmReset(false); pushToast("success", "Meme portfolio reset", "Fresh $1,000 meme paper balance."); },
    ...err("Reset failed"),
  });

  if (dash.isLoading) {
    return (
      <div className="pt-4" aria-label="Loading meme server">
        <div className="skeleton h-52" />
        <div className="skeleton mt-3 h-64" />
        <p className="mt-4 text-center font-mono text-xs text-[var(--dim)]">Syncing live coin prices…</p>
      </div>
    );
  }
  if (dash.isError || !d) {
    return (
      <div className="glass mt-4 p-5 text-center">
        <p className="font-bold">The meme server did not answer.</p>
        <p className="mt-1 text-sm text-[var(--dim)]">{dash.error?.message ?? "Unknown error"}</p>
        <button type="button" onClick={() => dash.refetch()} className="mt-3 rounded-xl bg-[var(--accent)] px-4 py-2 font-mono text-sm font-bold text-[var(--on-accent)]">Retry</button>
      </div>
    );
  }

  const sel = d.market.find((c) => c.symbol === selCoin) ?? d.market[0];
  const up = d.account.totalPnl >= 0;

  const runningCount = d.agents.filter((a) => a.status === "running").length;
  const moonshotAgent = d.agents.find((a) => a.name.toLowerCase().includes("moonshot"));
  const councilActive = !!moonshotAgent && moonshotAgent.status === "running";
  const returnPct = d.account.startingBalance ? (d.account.totalPnl / d.account.startingBalance) * 100 : 0;
  const todayPnl = (() => { const start = new Date(); start.setHours(0, 0, 0, 0); return d.closedTrades.filter((t) => t.closedAt && new Date(t.closedAt).getTime() >= start.getTime()).reduce((a, t) => a + t.pnl, 0) + d.account.floatingPnl; })();
  const brainLine = !d.brain.configured ? "No NVIDIA key saved — meme votes are rule signals." : d.brain.status === "live" ? `NVIDIA LIVE · ${d.brain.recentLive}/${d.brain.recentTotal} recent meme votes AI` : d.brain.status === "mixed" ? `AI DEGRADED · ${d.brain.recentLive}/${d.brain.recentTotal} recent meme votes AI` : d.brain.status === "offline" ? `AI OFFLINE · last ${d.brain.recentTotal} meme votes all rule fallback` : "AI idle · wired · no meme votes yet";
  const latestVoteFor = (name: string) => d.aiDecisions.find((ai) => ai.agentName === name);
  const agentTask = (a: MemeDash["agents"][number]) => {
    if (a.status !== "running") return a.status === "paused" ? "On break — not trading right now." : "Off duty — not trading.";
    const open = d.openPositions.filter((pp) => pp.agentName === a.name);
    const openPnl = open.reduce((s2, pp) => s2 + pp.pnl, 0);
    const n = a.name.toLowerCase();
    if (n.includes("moonshot")) return councilActive ? "Chairing the meme council — weighs the team's votes and makes the final call." : "Ready to chair the meme council.";
    if (open.length > 0) return `Watching ${open.length} open position${open.length === 1 ? "" : "s"} · floating ${signed(openPnl)}.`;
    if (n.includes("shield")) return `Guarding the book — daily loss ${d.risk.dailyLossUsedPct.toFixed(0)}% of cap, drawdown ${d.risk.drawdownUsedPct.toFixed(0)}% of limit. Veto ready.`;
    if (n.includes("degen")) return `Hunting breakouts across ${a.coins.length} meme coins for the council.`;
    if (n.includes("sniper")) return `Scoped on stretched dips across ${a.coins.length} coins, waiting for the entry.`;
    return `Voting its ${STRATEGY_LABELS[a.strategy] ?? a.strategy} view into the meme council.`;
  };
  const officeThoughts: Record<string, MemeOfficeThought> = {};
  for (const a of d.agents) { const v = latestVoteFor(a.name); if (v) officeThoughts[a.name] = { vote: v.vote, pair: v.coin, confidence: v.confidence, source: v.source, createdAt: v.createdAt }; }
  /* Phase 4 · Living agents (meme crew): behavioural state derived ONLY
     from real meme records — stored status, newest recorded meme vote,
     open meme positions, a fresh executed meme decision, the meme kill
     switch, a meme risk breach, the meme brain's health and the meme
     feed's liveness. Never reads Forex state. */
  const memeLife: Record<string, AgentLifeState> = {};
  {
    const anyFresh = d.aiDecisions.some((ai) => isFreshVote(ai.createdAt));
    const lastDec = d.decisions[0];
    const execFresh = !!lastDec && lastDec.outcome === "executed" && isFreshVote(lastDec.createdAt);
    for (const a of d.agents) {
      const vote = latestVoteFor(a.name);
      const isChief = a.name.toLowerCase().includes("moonshot");
      const recentOpen = d.openPositions.some((p) => p.agentName === a.name && isFreshVote(p.openedAt));
      memeLife[a.name] = deriveAgentLife({
        status: a.status, name: a.name, role: a.role, strategy: a.strategy,
        isChief, councilActive,
        latestVote: vote ? { createdAt: vote.createdAt, source: vote.source } : null,
        anyFreshVote: anyFresh,
        openPositions: a.openPositions,
        recentExecution: execFresh && (isChief || recentOpen),
        alert: d.account.killSwitch || d.risk.breached,
        brainOffline: d.brain.status === "offline",
        feedLive: d.feed.live,
      });
    }
  }
  const wallSeries = (() => { const pts = [d.account.startingBalance]; let acc = d.account.startingBalance; for (const t of [...d.closedTrades].reverse()) { acc += t.pnl; pts.push(acc); } pts.push(d.account.equity); return pts; })();
  const memeEventKey = `${d.openPositions.map((pp) => pp.id).join(",")}|${d.closedTrades[0]?.id ?? 0}|${d.openPositions.length}`;
  const memeTone = d.market.length ? d.market.reduce((a, m) => a + m.changePct, 0) / d.market.length : 0;
  const cycleCoin = () => { const idx = d.market.findIndex((c) => c.symbol === selCoin); const next = d.market[(idx + 1) % Math.max(d.market.length, 1)]; if (next) setSelCoin(next.symbol); };

  /* Wallet hero — the same Phantom layout as the Forex home: Moonshot,
     big centred equity, P&L pill, Buy/Sell/Swap/Activity, cash line and
     the mini moon-base preview. */
  const heroSection = (
    <section className="hero-wallet relative overflow-hidden rounded-[24px] p-4" aria-label="Meme wallet">
      <div className="relative">
        <div className="flex items-center justify-center gap-2">
          <MemeAgentAvatar name="Moonshot" status={runningCount > 0 ? "running" : "paused"} size={30} showStatus={false} />
          <p className="text-[13px] font-bold text-white/90">Meme Paper Wallet</p>
          <span className="rounded-full bg-white/[0.07] px-2 py-0.5 font-mono text-[9px] font-bold tracking-widest text-white/60">MEME · {d.market.length} COINS · {d.feed.live ? "LIVE" : "STALE"}</span>
        </div>
        <p className="hero-balance mt-3 text-center font-mono text-[38px] font-extrabold leading-none text-white sm:text-[46px]"><AnimatedMoney value={d.account.equity} format={money} /></p>
        <p className="mt-2 flex items-center justify-center gap-2">
          <span className={`status-pill rounded-full px-2.5 py-0.5 font-mono text-[11px] font-extrabold ${up ? "bg-[#14F195]/15 text-[#14F195]" : "bg-[var(--red)]/15 text-[var(--red)]"}`}><PnlFlash value={d.account.totalPnl}>{returnPct >= 0 ? "▲" : "▼"} {signed(d.account.totalPnl)} ({returnPct >= 0 ? "+" : ""}{returnPct.toFixed(2)}%)</PnlFlash></span>
          <span className="font-mono text-[10px] text-white/50">all time · paper</span>
        </p>
        <div className="mx-auto mt-4 grid max-w-md grid-cols-4 gap-2">
          {[
            { label: "Buy", icon: TrendingUp, action: () => onOpenView?.("trade"), color: "text-[#14F195]" },
            { label: "Sell", icon: TrendingDown, action: () => onOpenView?.("trade"), color: "text-[#ff7a93]" },
            { label: "Swap", icon: ArrowLeftRight, action: cycleCoin, color: "text-[#AB9FF2]" },
            { label: "Activity", icon: Activity, action: () => onOpenView?.("portfolio"), color: "text-white/85" },
          ].map((b) => (
            <button key={b.label} type="button" onClick={b.action} className="group flex flex-col items-center gap-1" aria-label={`${b.label} — ${b.label === "Swap" ? `cycle coin, now ${selCoin}` : b.label === "Activity" ? "open meme portfolio" : `open Meme Trade for ${selCoin}`}`}>
              <span className="flex h-11 w-11 items-center justify-center rounded-full bg-white/[0.07] ring-1 ring-white/10 transition group-hover:bg-white/[0.12]"><b.icon size={18} className={b.color} /></span>
              <span className="text-[11px] font-bold text-white/70">{b.label}</span>
            </button>
          ))}
        </div>
        <p className="mt-3 text-center font-mono text-[10px] text-white/45">
          Cash {money(d.account.balance)} · Floating <PnlFlash value={d.account.floatingPnl}><span className={pnlCls(d.account.floatingPnl)}>{signed(d.account.floatingPnl)}</span></PnlFlash> · {d.account.openCount} open · {runningCount} agents at work
        </p>
        {d.agents.length > 0 && (
          <button type="button" onClick={() => onOpenView?.("company")} className="mt-3 flex w-full items-center gap-2 rounded-xl bg-white/[0.04] px-2.5 py-2 text-left ring-1 ring-white/[0.06]" aria-label="Open the 3D moon base in Meme Company">
            <span className="flex -space-x-2">
              {d.agents.slice(0, 4).map((a) => (
                <span key={a.id} className="rounded-[10px] ring-2 ring-[#101016]"><MemeAgentAvatar name={a.name} status={a.status} size={28} showStatus={false} /></span>
              ))}
            </span>
            <span className="min-w-0 flex-1 leading-tight">
              <span className="block text-[11px] font-extrabold text-white/90">See them in the 3D moon base →</span>
              <span className="block font-mono text-[10px] leading-snug text-white/45">{runningCount} at their desks right now · tap to walk the base</span>
            </span>
            <span className="rounded-full bg-[#14F195]/20 px-2 py-0.5 font-mono text-[9px] font-extrabold text-[#14F195]">3D</span>
          </button>
        )}
        <div className="mt-3 flex justify-center">
          <button type="button" onClick={() => setKillDialog({ currentOn: d.account.killSwitch })} disabled={killSwitch.isPending}
            className={`status-pill flex items-center gap-1.5 rounded-full px-3 py-1.5 font-mono text-[11px] font-extrabold ${d.account.killSwitch ? "bg-[#14F195]/20 text-[#14F195]" : "bg-[#fb4d6d]/15 text-[#ff8fa5]"}`}>
            <ShieldAlert size={13} /> {d.account.killSwitch ? "RELEASE KILL SWITCH" : "ENGAGE KILL SWITCH"}
          </button>
        </div>
      </div>
    </section>
  );

  /* Agents at work — the meme crew on the home dashboard itself, exactly
     like Forex: brain strip, per-agent task, latest real vote, positions. */
  const agentsPanel = (
    <section className="glass mt-3 lg:mt-0" aria-label="Meme agents at work">
      <div className="flex items-center gap-2 border-b border-[var(--border)] px-3.5 py-2.5">
        <span className="text-[var(--accent)]"><Bot size={13} /></span>
        <p className="text-[11px] font-bold tracking-[0.18em] text-[var(--dim)]">AGENTS AT WORK · {runningCount} OF {d.agents.length} ACTIVE</p>
        <button type="button" onClick={() => onOpenView?.("company")} className="ml-auto text-xs font-bold text-[var(--accent)]">Moon Base →</button>
      </div>
      {runningCount === 0 && d.agents.length > 0 && (
        <div className="flex flex-wrap items-center gap-3 border-b border-[var(--border)] bg-[var(--amber)]/10 px-4 py-3">
          <p className="min-w-0 flex-1 text-sm"><span className="font-bold">The meme team is idle.</span> <span className="text-[var(--dim)]">Start the crew to put them to work.</span></p>
          <button type="button" onClick={() => d.agents.filter((a) => a.status !== "running").forEach((a) => agentStatus.mutate({ id: a.id, status: "running" }))} disabled={d.account.killSwitch || freeze.frozenMeme}
            className="flex items-center gap-1.5 rounded-xl bg-gradient-to-r from-[#AB9FF2] to-[#8F7FF5] px-3 py-2 font-mono text-xs font-bold text-[#17122B] disabled:opacity-40">
            <Play size={13} /> START ALL
          </button>
        </div>
      )}
      <div className={`border-b border-[var(--border)] px-4 py-2.5 ${d.brain.stale ? "bg-[var(--amber)]/[0.06]" : "bg-white/[0.02]"}`} aria-label="Meme AI brain status">
        <p className="flex flex-wrap items-center gap-1.5 font-mono text-[11px] leading-snug">
          <span className={`${d.brain.stale ? "" : "live-dot "}inline-block h-1.5 w-1.5 shrink-0 rounded-full ${d.brain.status === "live" ? "bg-[var(--green)]" : d.brain.status === "mixed" ? "bg-[var(--amber)]" : d.brain.status === "offline" ? "bg-[var(--red)]" : "bg-[var(--dim)]"}`} />
          {d.brain.stale && <span className="rounded-full bg-[var(--amber)]/15 px-1.5 py-px font-mono text-[9px] font-extrabold tracking-wider text-[var(--amber)]">STALE · LAST KNOWN</span>}
          <span className="font-bold text-[#C9C9D6]">{brainLine}</span>
        </p>
        <p className="mt-1 flex flex-wrap gap-x-3 gap-y-0.5 font-mono text-[10.5px] leading-snug text-[var(--dim)]">
          <span>Last live AI vote <span className="font-bold text-[var(--text)]">{d.brain.lastLiveAt ? `${relTime(d.brain.lastLiveAt)} · ${timeStr(d.brain.lastLiveAt)}` : "none recorded"}</span></span>
          <span>Last rule fallback <span className="font-bold text-[var(--text)]">{d.brain.lastFallbackAt ? `${relTime(d.brain.lastFallbackAt)} · ${timeStr(d.brain.lastFallbackAt)}` : "none recorded"}</span></span>
        </p>
      </div>
      <ul className="divide-y divide-[var(--border)]">
        {d.agents.map((a) => {
          const vote = latestVoteFor(a.name);
          const voteStale = vote ? isStaleVote(vote.createdAt) : false;
          const working = a.status === "running";
          const isChief = a.name.toLowerCase().includes("moonshot");
          const life = memeLife[a.name] ?? (working ? "working" : a.status === "paused" ? "paused" : "stopped");
          return (
            <li key={a.id} className="px-3.5 py-2.5">
              <div className="flex items-start gap-2.5">
                <button type="button" onClick={() => onOpenView?.("company")} aria-label={`See ${a.name} in the 3D moon base`} className="shrink-0">
                  <MemeAgentAvatar name={a.name} status={a.status} size={44} life={life} />
                </button>
                <div className="min-w-0 flex-1">
                  <p className="flex flex-wrap items-center gap-x-2 gap-y-0.5 text-sm font-bold">
                    <span className="truncate">{a.name}</span>
                    <span className="font-mono text-[10px] font-bold tracking-wider text-[var(--accent)]">{a.role.toUpperCase()}</span>
                    {isChief && <span className="rounded-full bg-[#AB9FF2]/20 px-1.5 py-0.5 text-[9px] font-extrabold tracking-widest text-[#CFC8F7]">FINAL CALL</span>}
                  </p>
                  <p className="mt-0.5 text-xs leading-relaxed text-[#C9C9D6]">{agentTask(a)}</p>
                  {vote ? (
                    <p className={`mt-1 break-words font-mono text-[11px] leading-snug ${voteStale ? "opacity-70" : ""}`}>
                      {voteStale && <><span className="rounded-full bg-[var(--amber)]/15 px-1.5 py-px font-mono text-[9px] font-extrabold tracking-wider text-[var(--amber)]">STALE</span>{" "}<span className="rounded-full bg-[var(--amber)]/15 px-1.5 py-px font-mono text-[9px] font-extrabold tracking-wider text-[var(--amber)]">LAST KNOWN</span>{" "}</>}
                      <span className={vote.source === "nvidia" ? "text-[#14F195]" : "text-[var(--amber)]"}>●</span>{" "}
                      <span className="text-[#C9C9D6]">Last vote {vote.coin} {vote.vote.toUpperCase()} · {vote.confidence}% · {vote.source === "nvidia" ? "NVIDIA LIVE" : "RULE FALLBACK"}</span>{" "}
                      <span className="text-[var(--dim)]">· {relTime(vote.createdAt)} · {timeStr(vote.createdAt)}</span>
                      {voteStale && <span className="font-bold text-[var(--amber)]"> — last known, not a live reading</span>}
                    </p>
                  ) : (
                    <p className="mt-1 font-mono text-[11px] text-[var(--dim)]">No votes recorded yet.</p>
                  )}
                  <p className="mt-1 font-mono text-[11px] text-[var(--dim)]">{a.trades} closed · {a.wins}W · <span className={pnlCls(a.pnl)}>{signed(a.pnl)}</span>{a.openPositions > 0 ? ` · ${a.openPositions} open` : ""}</p>
                </div>
                <span className="shrink-0 rounded-full px-2 py-0.5 font-mono text-[10px] font-bold" style={{ color: AGENT_LIFE_COLOR[life], background: `${AGENT_LIFE_COLOR[life]}26` }}>{AGENT_LIFE_LABEL[life]}</span>
              </div>
            </li>
          );
        })}
      </ul>
      <div className="border-t border-[var(--border)] px-4 py-3">
        {councilActive ? (
          <p className="flex items-start gap-2 text-xs leading-relaxed">
            <Scale size={14} className="mt-0.5 shrink-0 text-[var(--accent)]" />
            <span>
              <span className="font-bold">Meme council in session.</span>{" "}
              {d.decisions[0] ? (
                <>Latest call: <span className="font-bold">{d.decisions[0].coin}{d.decisions[0].direction ? ` ${d.decisions[0].direction.toUpperCase()}` : ""}</span> — {d.decisions[0].outcome === "executed" ? "executed by Moonshot" : d.decisions[0].outcome.replace("_", " ")} · {relTime(d.decisions[0].createdAt)}.{" "}
                  <button type="button" onClick={() => onOpenView?.("company")} className="font-bold text-[var(--accent)]">See the votes →</button></>
              ) : (
                "The crew is deliberating — the first votes will land here."
              )}
            </span>
          </p>
        ) : (
          <p className="flex items-start gap-2 text-xs leading-relaxed text-[var(--dim)]">
            <Scale size={14} className="mt-0.5 shrink-0" />
            <span>Council is adjourned — it sits while Moonshot is running.</span>
          </p>
        )}
      </div>
    </section>
  );


  return (
    <div className="stagger space-y-4 pt-4">
      <EventBanner notice={memeEvent.notice} onDismiss={memeEvent.dismiss} />
      {/* §23: authoritative freeze banner for the Meme server. A
          Forex-only freeze does not alarm this view; an unknown state
          shows amber and is treated as frozen for mutation purposes.
          The server stays authoritative — this banner is display only. */}
      <FreezeBanner
        frozen={freeze.frozenMeme}
        unknown={freeze.status === "unknown"}
        freezeDetail={freeze.freezeDetail}
        scopeLabel="MEME SERVER"
      />
      {/* View heading — names the scoped workspace so every tab is explicit */}
      {view !== "full" && view !== "home" && (
        <h2 className="text-lg font-extrabold">
          {view === "agents" ? "Meme Agents" : view === "markets" ? "Meme Markets" : view === "trade" ? "Meme Trade" : view === "portfolio" ? "Meme Portfolio" : view === "performance" ? "Meme Performance" : view === "learning" ? "Meme Learning / Memory" : view === "settings" ? "Meme Settings & Risk" : view === "company" ? "Meme Company" : view === "activity" ? "Meme Activity" : "Meme History"}
        </h2>
      )}

      {/* Wallet hero + Agents at work — the Forex home layout: balance
          on top, the crew working right beside / below it */}
      {view === "home" ? (
        <div className="lg:grid lg:grid-cols-[minmax(0,5fr)_minmax(0,7fr)] lg:items-start lg:gap-3">
          {heroSection}
          {agentsPanel}
        </div>
      ) : show("portfolio", "performance") ? heroSection : null}

      {view === "home" && (
        <section className="grid grid-cols-3 gap-2" aria-label="Meme account statistics">
          <div className="glass p-2.5 text-center">
            <p className="font-mono text-[9px] tracking-widest text-[var(--dim)]">TODAY P&amp;L</p>
            <p className={`mt-0.5 font-mono text-[15px] font-extrabold ${pnlCls(todayPnl)}`}>{signed(todayPnl)}</p>
          </div>
          <div className="glass p-2.5 text-center">
            <p className="font-mono text-[9px] tracking-widest text-[var(--dim)]">WIN RATE</p>
            <p className="mt-0.5 font-mono text-[15px] font-extrabold">{d.account.winRate.toFixed(0)}% <span className="text-[10px] font-bold text-[var(--dim)]">{d.account.wins}/{d.account.totalTrades}</span></p>
          </div>
          <div className="glass p-2.5 text-center">
            <p className="font-mono text-[9px] tracking-widest text-[var(--dim)]">TOTAL PROFIT</p>
            <p className={`mt-0.5 font-mono text-[15px] font-extrabold ${pnlCls(d.account.totalPnl)}`}>{signed(d.account.totalPnl)}</p>
          </div>
        </section>
      )}

      {/* Learning teaser — the meme team's memory, from Home */}
      {view === "home" && learningQ.data && (
        <button type="button" onClick={() => onOpenView?.("learning")} className="glass flex w-full items-center gap-3 p-3.5 text-left" aria-label="Open Learning and Memory for the meme team">
          <span className="flex h-10 w-10 shrink-0 items-center justify-center rounded-xl bg-[#14F195]/12"><Brain size={18} className="text-[#14F195]" /></span>
          <span className="min-w-0 flex-1">
            <span className="block text-[13px] font-extrabold">The meme team is learning from its trades</span>
            <span className="block truncate font-mono text-[11px] text-[var(--dim)]">
              {learningQ.data.summary.totalLessons > 0
                ? `${learningQ.data.summary.totalLessons} lessons from ${learningQ.data.summary.closedTradesCovered} closed meme trades · ${learningQ.data.summary.reinforced} patterns reinforced · ${learningQ.data.summary.downWeighted + learningQ.data.summary.avoided} down-weighted / avoided`
                : "Loop is on — the first meme lessons land when the first meme trades close."}
            </span>
          </span>
          <span className="shrink-0 text-xs font-bold text-[#14F195]">Memory →</span>
        </button>
      )}

      {/* Meme Server home-screen widget — a live preview of the Meme
          Server widget face (declared in space.json as "Meme Server",
          id "meme"). It reads ONLY this meme dashboard: meme equity /
          balance, meme floating P&L, open meme positions and the meme
          equity path, fronted by Moonshot. The phone's widget picker
          offers only the one workspace (Forex) widget, so this face is
          reached by adding that widget and switching the placement to
          Meme Server in <WidgetPlacements> below. */}
      {view === "home" && (
        <section className="glass mt-3 p-4" aria-label="Meme Server home-screen widget preview">
          <div className="mb-3 flex flex-wrap items-center gap-2">
            <p className="flex items-center gap-1.5 text-[11px] font-bold tracking-[0.18em] text-[var(--dim)]"><Smartphone size={13} className="text-[#14F195]" /> MEME SERVER WIDGET</p>
            <span className={`ml-auto flex items-center gap-1 font-mono text-[9px] font-bold ${d.feed.live ? "text-[#14F195]" : "text-[var(--amber)]"}`}>
              <span className={`live-dot h-1.5 w-1.5 rounded-full ${d.feed.live ? "bg-[#14F195]" : "bg-[var(--amber)]"}`} />
              {d.feed.live ? "LIVE" : "STALE"}
            </span>
          </div>
          <div className="flex flex-wrap items-start gap-4">
            <div className="hero-wallet w-full max-w-[330px] shrink-0 rounded-[26px] p-4 text-left" aria-label="Preview of the Meme Server widget">
              <span className="flex items-center gap-2.5">
                <MemeAgentAvatar name="Moonshot" status={runningCount > 0 && !d.account.killSwitch ? "running" : "paused"} size={38} showStatus />
                <span className="flex flex-col">
                  <span className="text-[12px] font-extrabold tracking-wide text-white/90">Meme Server</span>
                  <span className="font-mono text-[9px] text-white/45">Moonshot · {runningCount} of {d.agents.length} meme agents working</span>
                </span>
                <span className={`ml-auto rounded-full px-2 py-0.5 font-mono text-[8.5px] font-extrabold tracking-wider ${d.account.killSwitch ? "bg-[#fb4d6d]/15 text-[#ff8fa5]" : runningCount > 0 ? "bg-[#14F195]/15 text-[#14F195]" : "bg-[#ffb224]/15 text-[var(--amber)]"}`}>
                  {d.account.killSwitch ? "KILL SWITCH ON" : runningCount > 0 ? "MOONSHOT ONLINE" : "TEAM PAUSED"}
                </span>
              </span>
              <span className="mt-3 block font-mono text-[9px] font-bold tracking-[0.14em] text-white/40">MEME EQUITY</span>
              <span className="mt-0.5 block font-mono text-[30px] font-extrabold leading-none text-white">{money(d.account.equity)}</span>
              <span className="mt-1.5 flex flex-wrap items-center gap-x-2 font-mono text-[10px] text-white/50">
                <span className={d.account.floatingPnl >= 0 ? "font-extrabold text-[#14F195]" : "font-extrabold text-[#fb4d6d]"}>{signed(d.account.floatingPnl)} floating</span>
                <span aria-hidden="true">·</span><span>{d.account.openCount} open meme trades</span>
                <span aria-hidden="true">·</span><span>today <span className={todayPnl >= 0 ? "font-extrabold text-[#14F195]" : "font-extrabold text-[#fb4d6d]"}>{signed(todayPnl)}</span></span>
              </span>
              {wallSeries.length >= 2 && (
                <span className="mt-2.5 block rounded-xl bg-white/[0.04] px-2 pb-1 pt-1.5 ring-1 ring-white/[0.06]" aria-hidden="true">
                  <span className="mb-0.5 flex items-center justify-between font-mono text-[8px] font-bold tracking-[0.14em] text-white/35">
                    <span>MEME EQUITY CURVE</span>
                    <span className={up ? "text-[#14F195]" : "text-[#fb4d6d]"}>{up ? "▲" : "▼"} {signed(d.account.totalPnl)} ALL-TIME</span>
                  </span>
                  <svg viewBox="0 0 100 20" preserveAspectRatio="none" className="h-7 w-full">
                    <polygon points={`${wallSeries.map((v, i) => `${((i / (wallSeries.length - 1)) * 100).toFixed(1)},${(17 - ((v - Math.min(...wallSeries)) / ((Math.max(...wallSeries) - Math.min(...wallSeries)) || 1)) * 14).toFixed(1)}`).join(" ")} 100,20 0,20`} fill={up ? "#14F195" : "#fb4d6d"} opacity="0.13" stroke="none" />
                    <polyline points={wallSeries.map((v, i) => `${((i / (wallSeries.length - 1)) * 100).toFixed(1)},${(17 - ((v - Math.min(...wallSeries)) / ((Math.max(...wallSeries) - Math.min(...wallSeries)) || 1)) * 14).toFixed(1)}`).join(" ")} fill="none" stroke={up ? "#14F195" : "#fb4d6d"} strokeWidth="1.6" strokeLinejoin="round" strokeLinecap="round" vectorEffect="non-scaling-stroke" opacity="0.95" />
                  </svg>
                </span>
              )}
              <span className="mt-1.5 flex items-center gap-2 font-mono text-[9.5px] text-white/40">
                <span>Balance <span className="font-bold text-white/80">{money(d.account.balance)}</span></span>
                <span aria-hidden="true">·</span><span>All-time <span className={up ? "font-bold text-[#14F195]" : "font-bold text-[#fb4d6d]"}>{signed(d.account.totalPnl)}</span></span>
                <span aria-hidden="true">·</span><span>{d.account.winRate.toFixed(0)}% win</span>
              </span>
              <span className="mt-3 block space-y-1.5 border-t border-white/[0.08] pt-2.5">
                {d.openPositions.length === 0 && <span className="block py-1 font-mono text-[11px] text-white/45">No open meme trades — the crew is flat.</span>}
                {d.openPositions.slice(0, 3).map((p) => (
                  <span key={p.id} className="flex items-center gap-2 font-mono text-[11px]">
                    <span className={`rounded px-1 py-px text-[9px] font-extrabold ${p.direction === "buy" ? "bg-[#14F195]/20 text-[#14F195]" : "bg-[#fb4d6d]/20 text-[#ff8fa5]"}`}>{p.direction.toUpperCase()}</span>
                    <span className="font-bold text-white/90">{p.coin}{p.tokenAddress ? " · NEW PAIR" : ""}</span>
                    <span className="text-white/40">${p.notionalUsd.toFixed(0)}</span>
                    <span className={`ml-auto font-extrabold ${p.pnl >= 0 ? "text-[#14F195]" : "text-[#fb4d6d]"}`}>{signed(p.pnl)}</span>
                  </span>
                ))}
                {d.account.openCount > 3 && <span className="block pt-0.5 text-[10px] text-white/40">+ {d.account.openCount - 3} more open meme trades</span>}
              </span>
            </div>
            <div className="min-w-[220px] flex-1">
              <p className="max-w-md text-sm leading-relaxed text-[#C9C9D6]">
                The meme account has its <span className="font-bold text-white">own widget face</span> — the green one on the left, with Moonshot on it — showing only meme equity, balance, floating P&amp;L and open meme positions. The card is a live preview of it, on the same meme feed as the wallet above.
              </p>
              <p className="mt-2 max-w-md text-xs leading-relaxed text-[var(--dim)]">
                One honest catch: your phone&apos;s widget picker offers <span className="font-bold text-white">one widget for this whole workspace</span> (the Trading Platform one) — there is no separate “Meme Server” entry in the picker to add. So the way to get this face on your home screen is: add the workspace widget, then switch that placed widget to <span className="font-bold text-white">Meme Server</span> in “Choose what each widget shows” below. It picks up the change on its next refresh (about 5 minutes) — no removing and re-adding.
              </p>
              <p className="mt-2 max-w-md rounded-xl bg-[#ffb224]/10 p-3 text-xs leading-relaxed text-[#ffd9a0]">
                And one more, about motion: the home screen shows a <span className="font-bold text-white">still photo</span> of this face, re-taken about every 5 minutes — a photo can&apos;t move, so Moonshot&apos;s bobbing, radar sweep and glow only play in the live preview card on the left. On the home screen, watch the <span className="font-bold text-white">“Updated” time stamped on the face</span>: when it changes, the widget refreshed with real new meme figures. If the face looks stuck on an old photo after ~10 minutes, <span className="font-bold text-white">remove the widget and add it again</span> to force a fresh photo — its Meme Server choice is saved, so it comes back as the meme face.
              </p>
              <WidgetPlacements />
              <div className="mt-3 flex flex-wrap items-center gap-2">
                <button type="button" onClick={() => setWidgetHow((h) => !h)} aria-expanded={widgetHow} className="btn-primary flex items-center gap-1.5 rounded-xl px-3.5 py-2 font-mono text-[11px] font-extrabold">
                  <Smartphone size={13} /> {widgetHow ? "HIDE SETUP STEPS" : "HOW TO ADD THE MEME WIDGET"}
                </button>
              </div>
              {widgetHow && (
                <div className="fade-in mt-2.5 max-w-md space-y-3 rounded-xl border border-[var(--border)] bg-black/25 p-3 text-xs leading-relaxed text-[#C9C9D6]">
                  <div>
                    <p className="font-bold text-white">Android — put the Meme Server on your home screen</p>
                    <ol className="mt-1.5 list-decimal space-y-1 pl-4">
                      <li>Go to your phone&apos;s <span className="font-bold text-white">home screen</span> (not Chrome, not Google).</li>
                      <li><span className="font-bold text-white">Long-press</span> an empty area until the home-screen menu appears, then tap <span className="font-bold text-white">Widgets</span>.</li>
                      <li>Scroll or search for <span className="font-bold text-white">Muse</span> and add the <span className="font-bold text-white">Trading Platform</span> widget — it is the only widget the picker offers for this workspace; there is no separate Meme Server entry to look for.</li>
                      <li><span className="font-bold text-white">Long-press it and drag</span> it onto your home screen (on some launchers, tap it and then tap <span className="font-bold text-white">Add</span>).</li>
                      <li>Back here, in <span className="font-bold text-white">“Choose what each widget shows”</span> above, set that widget to <span className="font-bold text-white">Meme Server</span>. On its next refresh (about 5 minutes) its face turns green, with Moonshot, meme equity, floating meme P&amp;L and open meme trades.</li>
                    </ol>
                  </div>
                  <div>
                    <p className="font-bold text-white">iPhone — put the Meme Server on your home screen</p>
                    <ol className="mt-1.5 list-decimal space-y-1 pl-4">
                      <li>On the home screen, <span className="font-bold text-white">long-press</span> an empty area until the apps jiggle.</li>
                      <li>Tap the <span className="font-bold text-white">+</span> button (top corner) to open the widget gallery.</li>
                      <li>Search for <span className="font-bold text-white">Muse</span> and add the <span className="font-bold text-white">Trading Platform</span> widget (if the gallery also offers a separate <span className="font-bold text-white">Meme Server</span> entry, you can add that one directly and skip the next step).</li>
                      <li>Set that widget to <span className="font-bold text-white">Meme Server</span> in “Choose what each widget shows” above — it switches on its next refresh.</li>
                    </ol>
                  </div>
                  <p className="border-t border-white/[0.08] pt-2 text-[#ffd9a0]">
                    Already have two widgets and both show Forex? Keep both — set one of them to <span className="font-bold text-white">Meme Server</span> in “Choose what each widget shows” above. The Forex widget keeps its own place and data — nothing is reset.
                  </p>
                </div>
              )}
            </div>
          </div>
        </section>
      )}

      {d.risk.breached && (
        <div className="rounded-2xl border border-[#fb4d6d]/30 bg-[#fb4d6d]/[0.06] p-3.5 text-[13px] leading-relaxed text-[#ffb3c2]" role="alert">
          <span className="font-extrabold">Meme risk limit reached.</span> {d.risk.breachReasons.join(" · ")} New meme trades are blocked.
        </div>
      )}

      {/* Established coins + manual trade */}
      {show("home", "markets", "trade") && (
      <section className="glass overflow-hidden" aria-label="Established meme coins">
        <div className="flex items-center gap-2 border-b border-[var(--border)] px-3.5 py-2.5">
          <Flame size={13} className="text-orange-400" />
          <p className="text-[11px] font-bold tracking-[0.18em] text-[var(--dim)]">ASSETS · MEME COINS</p>
          <span className="ml-auto flex items-center gap-2 font-mono text-[10px] text-[var(--dim)]"><span className="rounded-full bg-white/[0.06] px-1.5 py-px font-extrabold tracking-wider">ESTABLISHED · SECONDARY LIST</span>{d.feed.source}</span>
        </div>
        <div>
          {d.market.length === 0 && <p className="px-4 py-6 text-center text-sm text-[var(--dim)]">Live meme prices are unavailable right now — retrying automatically.</p>}
          {d.market.map((c: MemeCoin) => (
            <button key={c.symbol} type="button" onClick={() => { setSelCoin(c.symbol); if (view === "home") onOpenView?.("trade"); }} aria-pressed={selCoin === c.symbol}
              className={`data-row flex w-full items-center gap-3 px-3.5 py-3 text-left ${selCoin === c.symbol ? "bg-white/[0.04]" : ""}`}>
              <CoinLogo symbol={c.symbol} color={c.color} glyph={c.glyph} size={38} />
              <span className="min-w-0 flex-1">
                <span className="block truncate text-sm font-extrabold">{c.symbol} <span className="font-semibold text-[var(--dim)]">· {c.name}</span></span>
                <span className={`font-mono text-[11px] font-bold ${pnlCls(c.changePct)}`}>{c.changePct >= 0 ? "+" : ""}{c.changePct.toFixed(2)}% today</span>
              </span>
              <Spark data={c.history} up={c.changePct >= 0} />
              <span className="w-[92px] text-right font-mono text-sm font-extrabold">${fmtCoinPrice(c.price, c.decimals)}</span>
            </button>
          ))}
        </div>
        {sel && view !== "home" && (
          <div className="border-t border-[var(--border)] p-3.5">
            <p className="flex items-center gap-2 text-sm font-extrabold"><CoinLogo symbol={sel.symbol} color={sel.color} glyph={sel.glyph} size={24} /> Trade {sel.symbol} · ${fmtCoinPrice(sel.price, sel.decimals)}</p>
            <div className="mt-3 flex flex-wrap items-center gap-2">
              <label className="flex items-center gap-2 text-xs text-[var(--dim)]">Notional $
                <input {...FIELDS.openMemePosition.notionalUsd} type="number" step={10} aria-label="Meme trade notional in dollars" value={notional}
                  onChange={(e) => setNotional(Number(e.target.value))}
                  className="w-24 rounded-xl border border-[var(--border)] bg-[#10101A]/80 px-2 py-1.5 font-mono text-sm text-[var(--text)] outline-none focus:border-[var(--accent)]" />
              </label>
              <span className="font-mono text-[10px] text-[var(--dim)]">max ${d.riskSettings.maxPositionUsd.toFixed(0)} · SL {d.riskSettings.stopLossPct}% · TP {d.riskSettings.takeProfitPct}%</span>
            </div>
            <div className="mt-3 grid grid-cols-2 gap-2">
              <button type="button" disabled={openTrade.isPending || freeze.frozenMeme} onClick={() => openTrade.mutate("buy")}
                className="flex items-center justify-center gap-1.5 rounded-xl bg-[#14F195] px-4 py-2.5 font-mono text-sm font-extrabold text-[#04150c] disabled:opacity-50">
                <TrendingUp size={15} /> BUY {sel.symbol}
              </button>
              <button type="button" disabled={openTrade.isPending || freeze.frozenMeme} onClick={() => openTrade.mutate("sell")}
                className="flex items-center justify-center gap-1.5 rounded-xl bg-[#fb4d6d] px-4 py-2.5 font-mono text-sm font-extrabold text-white disabled:opacity-50">
                <TrendingDown size={15} /> SELL {sel.symbol}
              </button>
            </div>
          </div>
        )}
      </section>
      )}

      {/* Open positions */}
      {show("home", "trade", "portfolio") && (
      <section className="glass overflow-hidden" aria-label="Meme open positions">
        <div className="flex items-center gap-2 border-b border-[var(--border)] px-3.5 py-2.5">
          <Wallet size={13} className="text-[var(--accent)]" />
          <p className="text-[11px] font-bold tracking-[0.18em] text-[var(--dim)]">MEME POSITIONS · {d.openPositions.length} OPEN</p>
        </div>
        {d.openPositions.length === 0 && <p className="px-4 py-5 text-center text-sm text-[var(--dim)]">No open meme positions.</p>}
        {d.openPositions.map((p: MemePos) => {
          const cfg = d.market.find((c) => c.symbol === p.coin);
          const isLaunch = p.tokenAddress.length > 0;
          return (
            <div key={p.id} className={`data-row flex items-center gap-3 px-3.5 py-3 ${memeNewOpenId === p.id ? "pos-new" : ""}`}>
              {cfg ? <CoinLogo symbol={cfg.symbol} color={cfg.color} glyph={cfg.glyph} size={32} /> : <span className="flex h-8 w-8 shrink-0 items-center justify-center rounded-full font-mono text-[12px] font-extrabold text-white" style={{ background: launchColor(p.tokenAddress || p.coin), boxShadow: "inset 0 0 0 2px rgba(255,255,255,0.22)" }} aria-hidden="true">{(p.coin || "?").slice(0, 1)}</span>}
              <span className="min-w-0 flex-1">
                <span className="flex items-center gap-1.5 text-sm font-extrabold">{p.coin}
                  <span className={`rounded px-1 py-px font-mono text-[9px] font-extrabold ${p.direction === "buy" ? "bg-[#14F195]/20 text-[#14F195]" : "bg-[#fb4d6d]/20 text-[#ff8fa5]"}`}>{p.direction.toUpperCase()}</span>
                  {isLaunch && <span className="rounded-full bg-[#14F195]/15 px-1.5 py-px font-mono text-[8.5px] font-extrabold tracking-wider text-[#14F195]">NEW PAIR</span>}
                </span>
                <span className="block truncate font-mono text-[11px] text-[var(--dim)]">{money(p.notionalUsd)} · entry ${p.entryPrice ? fmtCoinPrice(p.entryPrice, cfg?.decimals ?? 6) : "—"} · by {p.agentName}</span>
              </span>
              <span className={`font-mono text-sm font-extrabold ${pnlCls(p.pnl)}`}><PnlFlash value={p.pnl}>{signed(p.pnl)}</PnlFlash></span>
              <button type="button" disabled={closeTrade.isPending} onClick={() => closeTrade.mutate(p.id)} aria-label={`Close ${p.coin} meme position`}
                className="rounded-lg border border-[var(--border)] px-2.5 py-1.5 font-mono text-[11px] font-bold text-[var(--dim)]">CLOSE</button>
            </div>
          );
        })}
      </section>
      )}

      {/* Moon Base — the meme team's own playful 3D environment:
          geometry-only robots, the live meme balance on the big screen,
          council gathering at the wall. No Forex data, no pasted faces. */}
      {view === "company" && (
        <MemeOffice3D
          members={officeMembers}
          councilActive={councilActive}
          dailyLossPct={d.risk.dailyLossUsedPct}
          drawdownPct={d.risk.drawdownUsedPct}
          profitFactor={d.performance.profitFactor}
          onManage={onOpenView ? () => onOpenView("agents") : undefined}
          thoughts={officeThoughts}
          life={memeLife}
          eventKey={memeEventKey}
          tone={memeTone}
          screen={{ equity: d.account.equity, balance: d.account.balance, floatingPnl: d.account.floatingPnl, totalPnl: d.account.totalPnl, returnPct, openCount: d.account.openCount, winRate: Math.round(d.account.winRate), series: wallSeries }}
        />
      )}
      {view === "company" && (
        <section className="glass p-3" aria-label="How the meme team works together">
          <p className="text-[11px] font-bold tracking-[0.18em] text-[var(--dim)]">HOW A MEME TRADE HAPPENS</p>
          <div className="mt-2.5 flex flex-wrap items-center gap-y-2">
            {[
              { name: "Degen Scout", text: "finds the setup" },
              { name: "Dip Sniper", text: "judges the dip" },
              { name: "Vol Shield", text: "checks risk — can veto" },
              { name: "Moonshot", text: "decides" },
            ].map((st, i, arr) => {
              const m = d.agents.find((a) => a.name === st.name);
              const working = m?.status === "running";
              return (
                <span key={st.name} className="flex items-center">
                  <span className={`flex items-center gap-2 rounded-xl border px-2 py-1.5 ${working ? "border-[#14F195]/40 bg-[#14F195]/[0.07]" : "border-[var(--border)] bg-white/[0.02]"}`}>
                    {m ? <MemeAgentAvatar name={m.name} status={m.status} size={28} showStatus={false} /> : <span className="flex h-7 w-7 items-center justify-center rounded-lg bg-white/[0.06] text-[10px] font-extrabold text-[var(--dim)]">?</span>}
                    <span>
                      <span className="flex items-center gap-1.5 text-[11px] font-extrabold">
                        <span className="inline-block h-1.5 w-1.5 rounded-full" style={{ background: working ? "var(--green)" : "var(--dim)" }} />
                        {st.name}
                      </span>
                      <span className="block text-[10px] text-[var(--dim)]">{st.text}</span>
                    </span>
                  </span>
                  {i < arr.length - 1 && <span className="mx-1 text-[var(--accent)]" aria-hidden="true">→</span>}
                </span>
              );
            })}
            <span className="flex items-center">
              <span className="mx-1 text-[var(--accent)]" aria-hidden="true">→</span>
              <span className="rounded-xl bg-gradient-to-r from-[#14F195] to-[#0ED47F] px-2.5 py-1.5 text-[11px] font-extrabold text-[#04150c]">EXECUTION<br /><span className="text-[10px] font-bold">one meme book</span></span>
            </span>
          </div>
        </section>
      )}

      {/* Meme team */}
      {show("agents", "company") && (
      <section className="glass overflow-hidden" aria-label="Meme agent team">
        <div className="flex items-center gap-2 border-b border-[var(--border)] px-3.5 py-2.5">
          <Bot size={13} className="text-[var(--accent)]" />
          <p className="text-[11px] font-bold tracking-[0.18em] text-[var(--dim)]">MEME TEAM</p>
        </div>
        {d.agents.map((a) => (
          <div key={a.id} className="data-row flex items-center gap-3 px-3.5 py-3">
            <MemeAgentAvatar name={a.name} status={a.status} size={44} />
            <span className="min-w-0 flex-1">
              <span className="block truncate text-sm font-extrabold">{a.name} <span className="font-semibold text-[var(--dim)]">· {a.role}</span></span>
              <span className="block truncate text-xs text-[var(--dim)]">{STRATEGY_LABELS[a.strategy] ?? a.strategy} · {a.trades} closed · {a.wins}W · <span className={pnlCls(a.pnl)}>{signed(a.pnl)}</span>{a.openPositions > 0 ? ` · ${a.openPositions} open` : ""}</span>
            </span>
            <span className={`rounded-full px-2 py-0.5 font-mono text-[9px] font-extrabold tracking-wider ${a.status === "running" ? "bg-[#14F195]/15 text-[#14F195]" : a.status === "paused" ? "bg-[#ffb224]/15 text-[var(--amber)]" : "bg-white/[0.06] text-[var(--dim)]"}`}>{a.status.toUpperCase()}</span>
            {a.status !== "running"
              ? <button type="button" onClick={() => agentStatus.mutate({ id: a.id, status: "running" })} disabled={freeze.frozenMeme} aria-label={`Start ${a.name}`} className="rounded-lg border border-[var(--border)] p-2 text-[var(--green)] disabled:opacity-40"><Play size={14} /></button>
              : <button type="button" onClick={() => agentStatus.mutate({ id: a.id, status: "paused" })} aria-label={`Pause ${a.name}`} className="rounded-lg border border-[var(--border)] p-2 text-[var(--amber)]"><Pause size={14} /></button>}
            {a.status !== "stopped" && <button type="button" onClick={() => agentStatus.mutate({ id: a.id, status: "stopped" })} aria-label={`Stop ${a.name}`} className="rounded-lg border border-[var(--border)] p-2 text-[var(--dim)]"><Square size={13} /></button>}
          </div>
        ))}
      </section>
      )}

      {/* Meme AI Brain — live NVIDIA reasoning, same endpoint/key as Forex */}
      {show("agents", "company") && (
      <section className="glass glass-violet panel-sheen overflow-hidden" aria-label="Meme AI brain — live NVIDIA reasoning">
        <div className="flex flex-wrap items-center gap-2 border-b border-[var(--border)] px-3.5 py-2.5">
          <Sparkles size={13} className="text-[var(--accent)]" />
          <p className="text-[11px] font-bold tracking-[0.18em] text-[var(--dim)]">MEME AI BRAIN</p>
          {!d.brain.configured ? (
            <span className="rounded-full bg-[var(--amber)]/15 px-2 py-0.5 font-mono text-[10px] font-extrabold text-[var(--amber)]">NO KEY SAVED ON FOREX FLEET — RULES ONLY</span>
          ) : d.brain.status === "live" ? (
            <span className="flex items-center gap-1.5 rounded-full bg-[#14F195]/12 px-2 py-0.5 font-mono text-[10px] font-extrabold text-[#14F195]">
              <span className={`${d.brain.stale ? "" : "live-dot "}inline-block h-1.5 w-1.5 rounded-full bg-[var(--green)]`} />
              {d.brain.stale ? "LAST KNOWN · " : ""}NVIDIA LIVE · {d.brain.recentLive}/{d.brain.recentTotal} RECENT MEME VOTES AI
            </span>
          ) : d.brain.status === "mixed" ? (
            <span className="flex items-center gap-1.5 rounded-full bg-[var(--amber)]/12 px-2 py-0.5 font-mono text-[10px] font-extrabold text-[var(--amber)]">
              <span className={`${d.brain.stale ? "" : "live-dot "}inline-block h-1.5 w-1.5 rounded-full bg-[var(--amber)]`} />
              {d.brain.stale ? "LAST KNOWN · " : ""}AI DEGRADED · ONLY {d.brain.recentLive}/{d.brain.recentTotal} RECENT MEME VOTES WERE LIVE AI — REST RULE FALLBACK
            </span>
          ) : d.brain.status === "offline" ? (
            <span className="flex items-center gap-1.5 rounded-full bg-[#fb4d6d]/12 px-2 py-0.5 font-mono text-[10px] font-extrabold text-[#ff8fa5]">
              <span className={`${d.brain.stale ? "" : "live-dot "}inline-block h-1.5 w-1.5 rounded-full bg-[var(--red)]`} />
              {d.brain.stale ? `LAST KNOWN · AI OFFLINE — THE LAST ${d.brain.recentTotal} MEME VOTES WERE ALL RULE FALLBACK` : `AI OFFLINE · LAST ${d.brain.recentTotal} MEME VOTES ALL RULE FALLBACK`}
            </span>
          ) : (
            <span className="rounded-full bg-white/[0.07] px-2 py-0.5 font-mono text-[10px] font-extrabold text-[var(--dim)]">AI IDLE · WIRED · NO MEME VOTES YET</span>
          )}
          <span className="rounded-full bg-[#AB9FF2]/15 px-2 py-0.5 font-mono text-[10px] font-extrabold text-[#CFC8F7]">MODEL IN USE · {d.brain.model}</span>
        </div>
        <div className="px-3.5 py-3">
          <p className="mt-2 flex flex-wrap gap-x-4 gap-y-1 font-mono text-[10.5px] text-[var(--dim)]">
            <span>Last live AI vote <span className="font-bold text-[var(--text)]">{d.brain.lastLiveAt ? `${relTime(d.brain.lastLiveAt)} · ${timeStr(d.brain.lastLiveAt)}` : "none recorded"}</span></span>
            <span>Last rule fallback <span className="font-bold text-[var(--text)]">{d.brain.lastFallbackAt ? `${relTime(d.brain.lastFallbackAt)} · ${timeStr(d.brain.lastFallbackAt)}` : "none recorded"}</span></span>
            {d.brain.stale && <span className="font-bold text-[var(--amber)]">STALE · LAST KNOWN — no meme vote since {relTime(d.brain.lastVoteAt)}.</span>}
          </p>
          {d.aiDecisions.length === 0 ? (
            <p className="mt-3 text-sm text-[var(--dim)]">No meme AI deliberations yet.</p>
          ) : (
            <div className="mt-3 space-y-2">
              {d.aiDecisions.slice(0, 6).map((ai) => {
                const stale = isStaleVote(ai.createdAt);
                return (
                  <div key={ai.id} className="flex gap-2.5 rounded-xl border border-[var(--border)] bg-white/[0.02] p-2.5">
                    <span className="mt-0.5 shrink-0"><MemeAgentAvatar name={ai.agentName} status="running" size={30} showStatus={false} /></span>
                    <div className="min-w-0 flex-1">
                      <p className="flex flex-wrap items-center gap-1.5 text-xs">
                        <span className="font-extrabold">{ai.agentName}</span>
                        <span className="font-mono text-[10px] font-bold text-[var(--dim)]">{ai.role}</span>
                        <span className="font-mono text-[10px] font-bold">{ai.coin} {ai.vote.toUpperCase()} · {ai.confidence}%</span>
                        <span className={`rounded-full px-1.5 py-px font-mono text-[9px] font-extrabold ${ai.source === "nvidia" ? "bg-[#AB9FF2]/20 text-[#CFC8F7]" : "bg-[var(--amber)]/15 text-[var(--amber)]"}`}>{ai.source === "nvidia" ? "NVIDIA LIVE" : "RULE FALLBACK"}</span>
                        {stale && <span className="rounded-full bg-[var(--amber)]/15 px-1.5 py-px font-mono text-[9px] font-extrabold text-[var(--amber)]">STALE</span>}
                        <span className="ml-auto font-mono text-[10px] text-[var(--dim)]">{relTime(ai.createdAt)}{stale ? " — last known" : ""}</span>
                      </p>
                      <p className="mt-0.5 break-words text-[12px] leading-relaxed text-white/75">{ai.reasoning}</p>
                    </div>
                  </div>
                );
              })}
            </div>
          )}
        </div>
      </section>
      )}

      {/* Council feed */}
      {show("company", "activity") && (
      <section className="glass overflow-hidden" aria-label="Meme council decisions">
        <div className="flex items-center gap-2 border-b border-[var(--border)] px-3.5 py-2.5">
          <CheckCircle2 size={13} className="text-[var(--accent)]" />
          <p className="text-[11px] font-bold tracking-[0.18em] text-[var(--dim)]">MEME COUNCIL · DECISIONS &amp; VOTES</p>
        </div>
        {d.decisions.length === 0 && <p className="px-4 py-5 text-center text-sm text-[var(--dim)]">No meme council decisions yet.</p>}
        {d.decisions.slice(0, 8).map((dec) => (
          <div key={dec.id} className="border-b border-[var(--border)] px-3.5 py-3 last:border-0">
            <p className="flex flex-wrap items-center gap-2 text-sm font-extrabold">{dec.coin}
              {dec.direction && <span className={`rounded px-1 py-px font-mono text-[9px] font-extrabold ${dec.direction === "buy" ? "bg-[#14F195]/20 text-[#14F195]" : "bg-[#fb4d6d]/20 text-[#ff8fa5]"}`}>{dec.direction.toUpperCase()}</span>}
              <span className={`rounded-full px-2 py-0.5 font-mono text-[9px] font-extrabold tracking-wider ${dec.outcome === "executed" ? "bg-[#14F195]/15 text-[#14F195]" : dec.outcome === "vetoed" ? "bg-[#fb4d6d]/15 text-[#ff8fa5]" : "bg-white/[0.06] text-[var(--dim)]"}`}>{dec.outcome.replace("_", " ").toUpperCase()}</span>
              <span className="ml-auto font-mono text-[10px] font-semibold text-[var(--dim)]">{relTime(dec.createdAt)}</span>
            </p>
            <p className="mt-1 text-[13px] leading-relaxed text-white/80">{dec.reason}</p>
            <div className="mt-2 space-y-1.5">
              {dec.votes.map((v, i) => (
                <div key={i} className="flex items-start gap-2">
                  <span className="mt-px shrink-0"><MemeAgentAvatar name={v.agent} status="running" size={22} showStatus={false} /></span>
                  <p className="min-w-0 flex-1 font-mono text-[10.5px] leading-relaxed text-[var(--dim)]">
                    <span className="font-bold text-white/85">{v.agent}</span>: <span className={v.vote === "buy" ? "font-bold text-[#14F195]" : v.vote === "sell" ? "font-bold text-[#ff8fa5]" : "font-bold text-white/60"}>{v.vote.toUpperCase()}</span>
                    {v.source === "nvidia" ? <span className="ml-1 rounded-full bg-[#AB9FF2]/20 px-1.5 py-px text-[9px] font-extrabold text-[#CFC8F7]">AI {v.confidence ?? 50}%</span> : v.source === "fallback" ? <span className="ml-1 rounded-full bg-[var(--amber)]/15 px-1.5 py-px text-[9px] font-extrabold text-[var(--amber)]">RULE FALLBACK</span> : v.source === "research" ? <span className="ml-1 rounded-full bg-[#14F195]/15 px-1.5 py-px text-[9px] font-extrabold text-[#14F195]">VIRALITY RESEARCH {v.confidence ?? 0}%</span> : null}
                    {(v.source === "nvidia" || v.source === "research") && v.reasoning ? <span className="mt-0.5 block break-words font-sans text-[11.5px] text-white/65">{v.reasoning}</span> : null}
                  </p>
                </div>
              ))}
            </div>
            {dec.setup && <SetupCard setup={dec.setup} />}
          </div>
        ))}
      </section>
      )}

      {/* PumpFun launches */}
      {show("home", "markets") && (
      <section className="glass overflow-hidden" aria-label="New PumpFun launches">
        <div className="flex items-center gap-2 border-b border-[var(--border)] px-3.5 py-2.5">
          <Rocket size={13} className="text-[var(--green)]" />
          <p className="text-[11px] font-bold tracking-[0.18em] text-[var(--dim)]">NEW ON PUMPFUN · JUST LAUNCHED</p>
          <span className="ml-auto flex items-center gap-2 font-mono text-[10px] text-[var(--dim)]"><span className="rounded-full bg-[#14F195]/15 px-1.5 py-px font-extrabold tracking-wider text-[#14F195]">COUNCIL PRIORITY · NEW PAIRS FIRST</span>{d.launchesAsOf ? `synced ${relTime(d.launchesAsOf)}` : ""}</span>
        </div>
        {d.launches.length === 0 && <p className="px-4 py-5 text-center text-sm text-[var(--dim)]">No PumpFun launches from the feed right now.</p>}
        {d.launches.map((l) => (
          <div key={l.address} className="data-row flex items-center gap-3 px-3.5 py-3">
            <span className="flex h-9 w-9 shrink-0 items-center justify-center rounded-full font-mono text-[13px] font-extrabold text-white" style={{ background: launchColor(l.address), boxShadow: "inset 0 0 0 2px rgba(255,255,255,0.22)" }} aria-hidden="true">{(l.symbol || "?").slice(0, 1)}</span>
            <span className="min-w-0 flex-1">
              <span className="flex items-center gap-1.5 truncate text-sm font-extrabold">{l.symbol || "—"} <span className="truncate font-semibold text-[var(--dim)]">{l.name}</span>
                <span className="shrink-0 rounded-full bg-[#14F195]/15 px-1.5 py-px font-mono text-[8.5px] font-extrabold tracking-wider text-[#14F195]">NEW · PUMPFUN</span>
                {l.tradeable && <span className="shrink-0 rounded-full bg-[#AB9FF2]/20 px-1.5 py-px font-mono text-[8.5px] font-extrabold tracking-wider text-[#CFC8F7]">IN COUNCIL RANGE</span>}
              </span>
              <span className="block truncate font-mono text-[10.5px] text-[var(--dim)]">
                {ageStr(l.pairCreatedAt)} · {l.liquidityUsd != null ? `liq ${money(l.liquidityUsd)}` : "no liquidity data"} · {l.volume24h != null ? `vol 24h ${money(l.volume24h)}` : "no volume data"}{l.priceChangeH1 != null ? <> · <span className={pnlCls(l.priceChangeH1)}>1h {l.priceChangeH1 >= 0 ? "+" : ""}{l.priceChangeH1.toFixed(1)}%</span></> : ""}
              </span>
            </span>
            <span className="text-right">
              {l.priceUsd != null
                ? <span className="block font-mono text-[13px] font-extrabold">${fmtCoinPrice(l.priceUsd, 8)}</span>
                : <span className="block font-mono text-[10px] font-bold text-[var(--amber)]">NO LIVE PRICE YET</span>}
              {l.dexUrl && <a href={l.dexUrl} target="_blank" rel="noreferrer" className="mt-0.5 inline-flex items-center gap-1 font-mono text-[10px] font-bold text-[var(--accent)]" aria-label={`Open ${l.symbol || "launch"} on DexScreener`}>DEX <ExternalLink size={10} /></a>}
            </span>
          </div>
        ))}
      </section>
      )}

      {/* Virality research — Hype Scout's X / web findings */}
      {show("home", "markets", "company") && (
      <section className="glass overflow-hidden" aria-label="Virality research">
        <div className="flex flex-wrap items-center gap-2 border-b border-[var(--border)] px-3.5 py-2.5">
          <Flame size={13} className="text-[#14F195]" />
          <p className="text-[11px] font-bold tracking-[0.18em] text-[var(--dim)]">VIRALITY RESEARCH · HYPE SCOUT ON X &amp; THE WEB</p>
          <span className="ml-auto flex items-center gap-2">
            <span className="font-mono text-[10px] text-[var(--dim)]">{d.virality.updatedAt ? `researched ${relTime(d.virality.updatedAt)}` : "no research yet"}</span>
            <button type="button" disabled={refreshVirality.isPending} onClick={() => refreshVirality.mutate()}
              className="rounded-full border border-[#14F195]/50 px-2.5 py-1 font-mono text-[10px] font-extrabold text-[#14F195] disabled:opacity-50">
              {refreshVirality.isPending ? "ASKING…" : "↻ RESEARCH NOW"}
            </button>
          </span>
        </div>
        <p className="px-3.5 pt-2.5 text-[11.5px] leading-relaxed text-[var(--dim)]">
          Hype Scout scans X and the web for tokens going viral and votes that research in the meme council — it only backs a token when fresh research scores it 60+/100, and virality also counts as a confluence factor on every meme scorecard. Every signal below carries the sources the research actually read. No sources, no signal — nothing here is invented, and a quiet scan honestly shows nothing.
        </p>
        {d.virality.signals.length === 0 && (
          <p className="px-4 py-4 text-center text-sm text-[var(--dim)]">No virality signals stored yet. Tap RESEARCH NOW and Hype Scout will scan X and the web; findings appear here with their sources.</p>
        )}
        {d.virality.signals.map((s, i) => (
          <div key={i} className="border-b border-[var(--border)] px-3.5 py-3 last:border-0">
            <p className="flex flex-wrap items-center gap-2 text-sm font-extrabold">
              {s.symbol} <span className="font-semibold text-[var(--dim)]">{s.name}</span>
              <span className={`rounded-full px-2 py-0.5 font-mono text-[9px] font-extrabold tracking-wider ${s.score >= 70 ? "bg-[#14F195]/15 text-[#14F195]" : s.score >= 50 ? "bg-[var(--amber)]/15 text-[var(--amber)]" : "bg-white/[0.06] text-[var(--dim)]"}`}>VIRALITY {Math.round(s.score)}/100</span>
              {s.tokenAddress && <span className="font-mono text-[9px] font-semibold text-[var(--dim)]">mint {s.tokenAddress.slice(0, 6)}…{s.tokenAddress.slice(-4)}</span>}
              <span className="ml-auto font-mono text-[10px] font-semibold text-[var(--dim)]">{relTime(s.createdAt)}</span>
            </p>
            <p className="mt-1 text-[13px] leading-relaxed text-white/80">{s.summary}</p>
            <p className="mt-1.5 flex flex-wrap gap-1.5">
              {s.sources.map((src, j) => (
                <a key={j} href={src.url} target="_blank" rel="noreferrer" className="inline-flex max-w-full items-center gap-1 truncate rounded-full border border-[var(--border)] px-2 py-0.5 font-mono text-[10px] font-bold text-[var(--accent)]">
                  {src.title || src.url} <ExternalLink size={9} />
                </a>
              ))}
            </p>
          </div>
        ))}
      </section>
      )}

      {/* Learning / Memory — meme lessons from closed meme trades only */}
      {show("performance", "learning") && <LearningPanel server="meme" />}

      {/* Performance + trial */}
      {show("performance", "backtest", "settings") && (
      <section className="glass p-4" aria-label="Meme performance and proof trial">
        <p className="flex items-center gap-1.5 text-[11px] font-bold tracking-[0.18em] text-[var(--dim)]"><Gauge size={13} className="text-[var(--accent)]" /> MEME PERFORMANCE</p>
        <div className="mt-3 grid grid-cols-2 gap-3 lg:grid-cols-4">
          {[
            { label: "NET P&L", value: signed(d.performance.netPnl), cls: pnlCls(d.performance.netPnl) },
            { label: "PROFIT FACTOR", value: formatPf(d.performance.profitFactor), cls: pfTone(d.performance.profitFactor) },
            { label: "SHARPE", value: formatSharpe(d.performance.sharpe), cls: sharpeTone(d.performance.sharpe) },
            { label: "MAX DRAWDOWN", value: `${d.performance.maxDrawdownPct.toFixed(2)}%`, cls: "text-[var(--red)]" },
          ].map((c) => (
            <div key={c.label} className="rounded-xl border border-[var(--border)] bg-white/[0.02] p-3">
              <p className="font-mono text-[10px] tracking-widest text-[var(--dim)]">{c.label}</p>
              <p className={`mt-1 font-mono text-lg font-extrabold ${c.cls}`}>{c.value}</p>
            </div>
          ))}
        </div>
        <div className="mt-4 space-y-3">
          <RiskBar label="DAILY LOSS" usedPct={d.risk.dailyLossUsedPct} detail={`${money(d.risk.dailyLoss)} of ${money(d.risk.dailyLossCapUsd)} cap (${d.riskSettings.dailyLossCapPct}% of start)`} />
          <RiskBar label="DRAWDOWN FROM PEAK" usedPct={d.risk.drawdownUsedPct} detail={`${d.risk.drawdownPct.toFixed(2)}% · cap ${d.riskSettings.maxDrawdownPct}%`} />
        </div>
        <div className="mt-4 rounded-xl border border-[var(--border)] bg-white/[0.02] p-3">
          {d.trial.status === "none" && (
            <>
              <p className="text-sm font-bold">No meme proof trial running.</p>
              <p className="mt-0.5 text-xs text-[var(--dim)]">Locks meme risk while it runs.</p>
              <div className="mt-3 flex flex-wrap items-center gap-2">
                <label className="flex items-center gap-2 text-xs text-[var(--dim)]">Weeks
                  <input {...FIELDS.startMemeTrial.weeks} type="number" step={1} aria-label="Meme trial weeks" value={trialWeeks} onChange={(e) => setTrialWeeks(Number(e.target.value))}
                    className="w-16 rounded-xl border border-[var(--border)] bg-[#10101A]/80 px-2 py-1.5 font-mono text-sm text-[var(--text)] outline-none focus:border-[var(--accent)]" />
                </label>
                <button type="button" disabled={startTrial.isPending || freeze.frozenMeme} onClick={() => startTrial.mutate()} className="rounded-xl bg-gradient-to-r from-[#AB9FF2] to-[#8F7FF5] px-4 py-2 font-mono text-xs font-extrabold text-[#17122B] disabled:opacity-50">START MEME PROOF TRIAL</button>
              </div>
            </>
          )}
          {d.trial.status !== "none" && (
            <>
              <p className="flex flex-wrap items-center gap-2 text-sm font-bold">{d.trial.label}
                <span className={`rounded-full px-2 py-0.5 font-mono text-[9px] font-extrabold tracking-wider ${d.trial.status === "active" ? "bg-[#14F195]/15 text-[#14F195]" : d.trial.status === "passed" ? "bg-[#14F195]/15 text-[#14F195]" : "bg-[#fb4d6d]/15 text-[#ff8fa5]"}`}>{d.trial.status.toUpperCase()}</span>
              </p>
              <p className="mt-0.5 font-mono text-[11px] text-[var(--dim)]">Day {d.trial.daysElapsed} of {d.trial.daysTotal}{d.trial.endsAt ? ` · ends ${new Date(d.trial.endsAt).toLocaleDateString("en-GB", { day: "2-digit", month: "short", year: "numeric" })}` : ""}</p>
              <div className="mt-2 space-y-1">
                {d.trial.criteria.map((c) => (
                  <p key={c.label} className="flex items-start gap-2 text-xs leading-relaxed">
                    <span className={c.ok ? "text-[var(--green)]" : "text-[var(--dim)]"}>{c.ok ? "✓" : "○"}</span>
                    <span><span className="font-bold">{c.label}</span> <span className="text-[var(--dim)]">— {c.detail}</span></span>
                  </p>
                ))}
              </div>
              {d.trial.active && <button type="button" disabled={endTrial.isPending || freeze.frozenMeme} onClick={() => endTrial.mutate()} className="mt-3 rounded-xl border border-[#fb4d6d]/40 px-3 py-1.5 font-mono text-[11px] font-bold text-[#ff8fa5] disabled:opacity-50">END TRIAL EARLY (FAILS IT)</button>}
            </>
          )}
        </div>
      </section>
      )}

      {/* Financial Intelligence — meme book only, from real closed meme trades */}
      {show("performance", "backtest") && (
        <div className="space-y-4">
          {!memePerf.data && memePerf.isPending && <div className="skeleton h-40" aria-label="Loading meme financial intelligence" />}
          {memePerf.error && <p className="text-sm text-[var(--red)]">Couldn&apos;t load meme performance detail: {memePerf.error.message}</p>}
          {memePerf.data && (() => {
            const mp = memePerf.data;
            return (
              <>
                <FinancialIntelligence
                  classification={mp.classification}
                  realizedPnl={mp.realizedPnl} unrealizedPnl={mp.unrealizedPnl} combinedPnl={mp.combinedPnl}
                  equityNow={mp.equityNow} balanceNow={mp.balanceNow} openCount={mp.openCount}
                  periods={mp.periods} weekly={mp.weekly} monthly={mp.monthly} frequency={mp.frequency}
                  metrics={mp.metrics}
                />
                <section className="glass p-4" aria-label="Meme equity curve">
                  <p className="text-[11px] font-bold tracking-[0.18em] text-[var(--dim)]">EQUITY CURVE · FORWARD MEME PAPER</p>
                  {mp.equityCurve.length < 2 ? (
                    <p className="mt-3 text-sm text-[var(--dim)]">Not enough data yet — the curve draws itself as meme trades close. Daily equity snapshots are not recorded for the meme book, so this curve is built from the real closed-trade P&amp;L path only.</p>
                  ) : (
                    <p className="mt-2 font-mono text-xs leading-relaxed text-[var(--dim)]">
                      {money(mp.equityCurve[0]!.equity)} → {money(mp.equityCurve[mp.equityCurve.length - 1]!.equity)} across {mp.metrics.totalTrades} closed trades · peak drawdown on this path {mp.metrics.maxDrawdownPct.toFixed(2)}% ({money(mp.metrics.maxDrawdown)})
                    </p>
                  )}
                </section>
                <div className="grid gap-4 xl:grid-cols-2">
                  <section className="glass p-4" aria-label="Meme performance by agent">
                    <p className="text-[11px] font-bold tracking-[0.18em] text-[var(--dim)]">PER-AGENT · FORWARD MEME</p>
                    {mp.perAgent.length === 0 && <p className="mt-3 text-sm text-[var(--dim)]">No meme agent has closed a trade yet — unavailable.</p>}
                    <ul className="mt-2 divide-y divide-[var(--border)]">
                      {mp.perAgent.map((row) => (
                        <li key={row.name} className="flex flex-wrap items-center gap-x-3 gap-y-1 py-2">
                          <span className="min-w-[96px] text-sm font-bold">{row.name}</span>
                          <span className="font-mono text-[11px] text-[var(--dim)]">{row.metrics.totalTrades} trades · {row.metrics.winRate.toFixed(0)}% win · PF {formatPf(row.metrics.profitFactor)}</span>
                          <span className={`ml-auto font-mono text-sm font-bold ${pnlCls(row.metrics.netPnl)}`}>{signed(row.metrics.netPnl)}</span>
                        </li>
                      ))}
                    </ul>
                  </section>
                  <section className="glass p-4" aria-label="Meme performance by coin">
                    <p className="text-[11px] font-bold tracking-[0.18em] text-[var(--dim)]">PER-COIN · FORWARD MEME</p>
                    {mp.perCoin.length === 0 && <p className="mt-3 text-sm text-[var(--dim)]">No closed meme trades yet — unavailable.</p>}
                    <ul className="mt-2 divide-y divide-[var(--border)]">
                      {mp.perCoin.map((row) => (
                        <li key={row.coin} className="flex flex-wrap items-center gap-x-3 gap-y-1 py-2">
                          <span className="min-w-[64px] text-sm font-bold">{row.coin}</span>
                          <span className="font-mono text-[11px] text-[var(--dim)]">{row.metrics.totalTrades} trades · {row.metrics.winRate.toFixed(0)}% win · PF {formatPf(row.metrics.profitFactor)} · expectancy {signed(row.metrics.expectancy)}</span>
                          <span className={`ml-auto font-mono text-sm font-bold ${pnlCls(row.metrics.netPnl)}`}>{signed(row.metrics.netPnl)}</span>
                        </li>
                      ))}
                    </ul>
                  </section>
                </div>
                <section className="glass p-4" aria-label="Meme daily profit and loss">
                  <p className="text-[11px] font-bold tracking-[0.18em] text-[var(--dim)]">DAILY P&amp;L · CLOSED MEME TRADES</p>
                  {mp.daily.length === 0 && <p className="mt-3 text-sm text-[var(--dim)]">No closed meme trades yet — days appear here as trades settle.</p>}
                  <ul className="mt-2 divide-y divide-[var(--border)]">
                    {[...mp.daily].reverse().slice(0, 10).map((day) => (
                      <li key={day.date} className="flex items-center gap-3 py-2">
                        <span className="font-mono text-xs text-[var(--dim)]">{day.date}</span>
                        <span className="font-mono text-[11px] text-[var(--dim)]">{day.trades} trades · {day.wins}W</span>
                        <span className={`ml-auto font-mono text-sm font-bold ${pnlCls(day.pnl)}`}>{signed(day.pnl)}</span>
                      </li>
                    ))}
                  </ul>
                </section>
              </>
            );
          })()}
        </div>
      )}

      {/* Meme risk controls */}
      {show("settings", "performance") && riskForm && (
        <section className="glass p-4" aria-label="Meme risk controls">
          <p className="flex items-center gap-1.5 text-[11px] font-bold tracking-[0.18em] text-[var(--dim)]"><ShieldCheck size={13} className="text-[var(--accent)]" /> MEME RISK CONTROLS</p>
          {(() => {
            const rs = d.riskSettings;
            const raised = rs.riskPctPerTrade >= 0.625 && rs.dailyLossCapPct >= 3.75 && rs.maxDrawdownPct >= 8.8 && rs.maxPositionUsd >= 150;
            return (
              <div className="mt-3 rounded-xl border border-[var(--amber)]/30 bg-[var(--amber)]/[0.04] p-3">
                <p className="font-mono text-[11px] font-bold tracking-wider text-[var(--amber)]">{raised ? "RISK RAISE APPLIED TO THIS SERVER" : "RISK RAISE ORDERED FOR THIS SERVER"}</p>
                <p className="mt-1 text-xs leading-relaxed text-[var(--dim)]">
                  The moderate notch-up ordered for both servers{raised ? " is live here" : ""}: risk per trade <span className="font-bold text-[var(--text)]">0.5% → 0.625%</span>, daily loss cap <span className="font-bold text-[var(--text)]">3% → 3.75%</span>, max drawdown <span className="font-bold text-[var(--text)]">8% → 8.8%</span>, max position <span className="font-bold text-[var(--text)]">$100 → $150</span> — the same relative steps as the Forex raise (risk +25%, daily cap +25%, drawdown +10%, position size +50%). Stop {rs.stopLossPct}% / target {rs.takeProfitPct}%, max {rs.maxOpenPositions} open positions and auto-kill are unchanged, and the meme kill switch and team state are untouched by the raise.
                </p>
              </div>
            );
          })()}
          <div className="mt-3 grid grid-cols-2 gap-3 lg:grid-cols-4">
            {([
              ["RISK % / TRADE", "riskPctPerTrade", "0.1"],
              ["DAILY LOSS CAP %", "dailyLossCapPct", "0.5"],
              ["MAX DRAWDOWN %", "maxDrawdownPct", "0.5"],
              ["MAX POSITION $", "maxPositionUsd", "10"],
              ["MAX OPEN POSITIONS", "maxOpenPositions", "1"],
              ["STOP LOSS %", "stopLossPct", "1"],
              ["TAKE PROFIT %", "takeProfitPct", "1"],
            ] as const).map(([label, key, step]) => (
              <label key={key} className="block">
                <span className="mb-1 block font-mono text-[11px] tracking-wider text-[var(--dim)]">{label}</span>
                <input type="number" step={step} aria-label={label} value={riskForm[key]}
                  onChange={(e) => setRiskForm((f) => (f ? { ...f, [key]: Number(e.target.value) } : f))}
                  className="w-full rounded-xl border border-[var(--border)] bg-[#10101A]/80 px-3 py-2 font-mono text-sm text-[var(--text)] outline-none focus:border-[var(--accent)]" />
              </label>
            ))}
            <div className="flex items-end pb-1">
              <button type="button" role="switch" aria-checked={riskForm.autoKill} aria-label="Meme auto kill switch on breach"
                onClick={() => setRiskForm((f) => (f ? { ...f, autoKill: !f.autoKill } : f))}
                className="flex items-center gap-2 text-xs font-bold">
                <span className={`relative h-6 w-11 shrink-0 rounded-full transition ${riskForm.autoKill ? "bg-gradient-to-r from-red-400 to-rose-600" : "bg-white/10"}`}>
                  <span className={`absolute top-0.5 h-5 w-5 rounded-full bg-white shadow transition-all ${riskForm.autoKill ? "left-[22px]" : "left-0.5"}`} />
                </span>
                Auto-kill on breach
              </button>
            </div>
          </div>
          <button type="button" disabled={saveRisk.isPending || freeze.frozenMeme} onClick={() => saveRisk.mutate()}
            className="mt-4 flex items-center gap-2 rounded-xl bg-gradient-to-r from-[#AB9FF2] to-[#8F7FF5] px-4 py-2.5 font-mono text-sm font-bold text-[#17122B] disabled:opacity-50">
            <ShieldCheck size={15} /> {saveRisk.isPending ? "Saving…" : "Save meme risk controls"}
          </button>
        </section>
      )}

      {/* History */}
      {show("portfolio", "activity", "backtest") && (
      <section className="glass overflow-hidden" aria-label="Meme trade history">
        <div className="flex items-center gap-2 border-b border-[var(--border)] px-3.5 py-2.5">
          <TrendingUp size={13} className="text-[var(--accent)]" />
          <p className="text-[11px] font-bold tracking-[0.18em] text-[var(--dim)]">MEME HISTORY · {d.closedTrades.length} RECENT CLOSED</p>
        </div>
        {d.closedTrades.length === 0 && <p className="px-4 py-5 text-center text-sm text-[var(--dim)]">No closed meme trades yet.</p>}
        {d.closedTrades.slice(0, 12).map((p: MemePos) => (
          <div key={p.id} className="data-row flex items-center gap-3 px-3.5 py-2.5">
            <span className="min-w-0 flex-1">
              <span className="text-sm font-extrabold">{p.coin} <span className={`font-mono text-[10px] font-extrabold ${p.direction === "buy" ? "text-[#14F195]" : "text-[#ff8fa5]"}`}>{p.direction.toUpperCase()}</span>{p.tokenAddress.length > 0 && <span className="ml-1 rounded-full bg-[#14F195]/15 px-1.5 py-px font-mono text-[8.5px] font-extrabold tracking-wider text-[#14F195]">NEW PAIR</span>}</span>
              <span className="block truncate font-mono text-[11px] text-[var(--dim)]">{money(p.notionalUsd)} · {p.agentName} · {p.closeReason ?? ""} · {p.closedAt ? new Date(p.closedAt).toLocaleString("en-GB", { day: "2-digit", month: "short", hour: "2-digit", minute: "2-digit" }) : ""}</span>
            </span>
            <span className={`font-mono text-sm font-extrabold ${pnlCls(p.pnl)}`}>{signed(p.pnl)}</span>
          </div>
        ))}
      </section>
      )}

      {/* Sounds — the shared app preference, same as Forex Settings */}
      {show("settings") && (
      <section className="glass p-4" aria-label="Sounds">
        <div className="flex flex-wrap items-center gap-3">
          <div className="min-w-0 flex-1">
            <p className="text-sm font-bold">Sounds</p>
            <p className="text-xs text-[var(--dim)]">Subtle, quiet sounds for taps and navigation — and for confirmed meme events only: a trade opening or closing, a win or a loss, a council decision, a Vol Shield veto, the kill switch and alerts. Nothing plays for an event the backend hasn&apos;t recorded, and nothing plays while the app is in the background.</p>
          </div>
          <button type="button" role="switch" aria-checked={soundsOn} aria-label="Sounds"
            onClick={() => { const next = !soundsOn; setSoundsOn(next); if (next) playSound("success"); }}
            className={`relative h-7 w-12 shrink-0 rounded-full transition ${soundsOn ? "bg-gradient-to-r from-[#14F195] to-[#0fd67e]" : "bg-white/10"}`}>
            <span className={`absolute top-1 h-5 w-5 rounded-full bg-white shadow transition-all ${soundsOn ? "left-6" : "left-1"}`} />
          </button>
        </div>
        {soundsOn && (
          <div className="mt-3 flex flex-wrap items-center gap-3 border-t border-[var(--border)] pt-3">
            <p className="min-w-0 flex-1 text-xs text-[var(--dim)]">Sound check — hear the palette at app volume: tap · trade opened · win · council decision.</p>
            <button type="button" onClick={() => previewSounds()} className="rounded-xl border border-[var(--border)] px-3 py-2 font-mono text-xs font-bold text-[var(--green)]">PLAY SOUND CHECK</button>
          </div>
        )}
      </section>
      )}

      {/* Reset — meme only */}
      {show("settings") && (
      <section className="glass p-4" aria-label="Reset meme portfolio">
        {!confirmReset ? (
          <button type="button" onClick={() => setConfirmReset(true)} className="flex items-center gap-2 font-mono text-xs font-bold text-[var(--dim)]">
            <X size={13} /> RESET MEME PORTFOLIO ONLY…
          </button>
        ) : (
          <div>
            <p className="text-sm font-bold">Reset the meme portfolio to a fresh $1,000?</p>
            <p className="mt-0.5 text-xs text-[var(--dim)]">Clears meme positions and meme council decisions only.</p>
            <div className="mt-3 flex gap-2">
              <button type="button" disabled={reset.isPending || freeze.frozenMeme} onClick={() => reset.mutate()} className="rounded-xl bg-[var(--red)] px-4 py-2 font-mono text-xs font-extrabold text-white disabled:opacity-50">YES, RESET MEME ONLY</button>
              <button type="button" onClick={() => setConfirmReset(false)} className="rounded-xl border border-[var(--border)] px-4 py-2 font-mono text-xs font-bold text-[var(--dim)]">Cancel</button>
            </div>
          </div>
        )}
      </section>
      )}

      {/* §25: the Meme kill-switch toggle is a confirmation dialog,
          never a bare tap. Engage and release are visually distinct
          inside the dialog; the server enforces the confirmation. */}
      {killDialog && (
        <KillSwitchConfirmDialog
          currentOn={killDialog.currentOn}
          frozen={freeze.frozenMeme}
          pending={killSwitch.isPending}
          error={killError}
          unverified={killUnverified}
          onConfirm={(payload) => killSwitch.mutate(payload)}
          onCancel={() => { if (!killSwitch.isPending) { setKillDialog(null); setKillError(null); setKillUnverified(false); } }}
          onRecheck={() => { void recheckMemeKillSwitch(); }}
        />
      )}
    </div>
  );
}
