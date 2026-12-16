import { useEffect, useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { actionFields } from "@hatch/space-sdk/fields" with { type: "macro" };
import type { Actions } from "../../server/src/actions";
import { api, type ApiResponse } from "./api";
import {
Cable, Check, CheckCircle2, Copy, Download, KeyRound, Landmark, Link2, Link2Off,
Lock, PlugZap, RefreshCw, ShieldAlert, ShieldCheck, XCircle,
} from "lucide-react";

const FIELDS = actionFields<typeof Actions>();
type Broker = ApiResponse<typeof api, "getBroker">;
type ToastFn = (kind: "success" | "error" | "info", title: string, body?: string) => void;

const money = (n: number) => `${n < 0 ? "-" : ""}$${Math.abs(n).toLocaleString("en-US", { minimumFractionDigits: 2, maximumFractionDigits: 2 })}`;
const signed = (n: number) => `${n >= 0 ? "+" : "-"}$${Math.abs(n).toFixed(2)}`;
const relTime = (iso: string | null) => {
  if (!iso) return "never";
  const s = Math.max(0, Math.round((Date.now() - new Date(iso).getTime()) / 1000));
  if (s < 5) return "just now";
  if (s < 60) return `${s}s ago`;
  const m = Math.floor(s / 60);
  return m < 60 ? `${m}m ago` : `${Math.floor(m / 60)}h ago`;
};
const inputCls = "w-full rounded-xl border border-[var(--border)] bg-[#10101A]/80 px-3 py-2 font-mono text-sm text-[var(--text)] outline-none focus:border-[var(--accent)]";
const labelCls = "mb-1 block font-mono text-[11px] tracking-wider text-[var(--dim)]";

/* Legacy copy path for webviews / non-secure contexts where the async
   Clipboard API is unavailable or rejects: a temporary off-screen (but
   selectable) textarea + execCommand("copy"). Must run synchronously
   inside the tap/click handler, so callers try this BEFORE awaiting
   anything when navigator.clipboard is missing. */
function legacyCopy(text: string): boolean {
  try {
    const ta = document.createElement("textarea");
    ta.value = text;
    ta.setAttribute("readonly", "");
    ta.style.position = "fixed";
    ta.style.top = "0";
    ta.style.left = "0";
    ta.style.width = "2em";
    ta.style.height = "2em";
    ta.style.padding = "0";
    ta.style.border = "none";
    ta.style.outline = "none";
    ta.style.opacity = "0.01";
    document.body.appendChild(ta);
    ta.focus();
    ta.select();
    ta.setSelectionRange(0, text.length);
    const ok = document.execCommand("copy");
    document.body.removeChild(ta);
    return ok;
  } catch {
    return false;
  }
}

/* One selectable, copyable value row: a read-only input showing the FULL
   value (tapping/clicking it selects everything, so long-press → Copy and
   Ctrl/Cmd+C both work on phone and desktop) plus a Copy button with a
   "Copied" confirmation. Used for the Bridge Key and the Bridge URL. */
function CopyField({ label, value, copied, onCopy, hint }: {
  label: string; value: string; copied: boolean;
  onCopy: () => void; hint?: string;
}) {
  return (
    <div className="rounded-xl bg-white/[0.03] p-3 ring-1 ring-white/[0.05]">
      <div className="flex items-center gap-2">
        <span className="font-mono text-[11px] tracking-wider text-[var(--dim)]">{label}</span>
        <button type="button" onClick={onCopy} aria-label={`Copy ${label.toLowerCase()}`}
          className={`ml-auto flex shrink-0 items-center gap-1.5 rounded-lg border px-3 py-1.5 font-mono text-[11px] font-bold ${copied ? "border-[#14F195]/50 text-[var(--green)]" : "border-[var(--border)] text-[var(--text)]"}`}>
          {copied ? <Check size={13} className="text-[var(--green)]" /> : <Copy size={13} />} {copied ? "Copied" : "Copy"}
        </button>
      </div>
      <input type="text" readOnly value={value} aria-label={`${label} — tap to select all, then copy`}
        onClick={(e) => e.currentTarget.select()}
        onFocus={(e) => e.currentTarget.select()}
        className="mt-2 w-full select-text rounded-lg border border-[var(--border)] bg-black/30 px-2.5 py-2 font-mono text-xs text-[var(--text)] outline-none focus:border-[var(--accent)]"
        style={{ userSelect: "text", WebkitUserSelect: "text" }} />
      {hint && <p className="mt-1.5 text-[11px] leading-relaxed text-[var(--dim)]">{hint}</p>}
    </div>
  );
}

const PLANS: { id: "stellar_2step" | "stellar_1step" | "stellar_lite" | "other"; label: string; daily: number; dd: number; guardDaily: number; guardDd: number }[] = [
  { id: "stellar_2step", label: "Stellar 2-Step — 5% daily / 10% max drawdown", daily: 5, dd: 10, guardDaily: 4, guardDd: 8 },
  { id: "stellar_1step", label: "Stellar 1-Step — 3% daily / 6% max drawdown", daily: 3, dd: 6, guardDaily: 2, guardDd: 5 },
  { id: "stellar_lite", label: "Stellar Lite — 4% daily / 8% max drawdown", daily: 4, dd: 8, guardDaily: 3, guardDd: 6 },
  { id: "other", label: "Other / demo — 5% daily / 10% max drawdown", daily: 5, dd: 10, guardDaily: 4, guardDd: 8 },
];

const STATUS_META: Record<Broker["status"], { label: string; cls: string; dot: string }> = {
  not_configured: { label: "NOT CONNECTED", cls: "bg-white/[0.07] text-[var(--dim)]", dot: "bg-white/30" },
  saved: { label: "SAVED · NOT SYNCED", cls: "bg-[var(--amber)]/15 text-[var(--amber)]", dot: "bg-[var(--amber)]" },
  waiting_for_ea: { label: "AWAITING VERIFICATION", cls: "bg-[var(--amber)]/15 text-[var(--amber)]", dot: "bg-[var(--amber)]" },
  verified_readonly: { label: "READ-ONLY · TEST MODE", cls: "bg-[#14F195]/15 text-[#14F195]", dot: "bg-[#14F195]" },
  live: { label: "LIVE EXECUTION ON", cls: "bg-[var(--red)]/15 text-[#ff8fa5]", dot: "bg-[var(--red)]" },
};

function GuardBar({ label, usedPct, guardPct, detail }: { label: string; usedPct: number; guardPct: number; detail: string }) {
  const pct = Math.min(100, Math.max(0, (usedPct / Math.max(guardPct, 0.01)) * 100));
  const color = usedPct >= guardPct ? "var(--red)" : pct >= 70 ? "var(--amber)" : "var(--green)";
  return (
    <div>
      <div className="flex items-baseline justify-between gap-2">
        <p className="font-mono text-[11px] font-bold tracking-wider text-[var(--dim)]">{label}</p>
        <p className="font-mono text-[11px] text-[var(--dim)]">{detail}</p>
      </div>
      <div className="relative mt-1 h-2 overflow-hidden rounded-full bg-white/[0.06]">
        <div className="h-full rounded-full transition-all" style={{ width: `${pct}%`, background: color }} />
      </div>
    </div>
  );
}

/* Compact Home strip — the broker connection's state at a glance. */
export function BrokerStrip({ onOpen }: { onOpen: () => void }) {
  const q = useQuery({ queryKey: ["broker"], queryFn: () => api.getBroker({}), refetchInterval: 15000 });
  const b = q.data;
  const meta = b ? STATUS_META[b.status] : null;
  return (
    <section className="glass mt-4 p-4" aria-label="FundedNext broker connection">
      <div className="flex flex-wrap items-center gap-3">
        <span className="flex h-10 w-10 items-center justify-center rounded-xl bg-[#AB9FF2]/15 text-[var(--accent)]"><Landmark size={19} /></span>
        <div className="min-w-0 flex-1">
          <p className="flex flex-wrap items-center gap-2 text-sm font-extrabold">
            FundedNext · MT5
            {meta && <span className={`flex items-center gap-1.5 rounded-full px-2 py-0.5 font-mono text-[9px] font-extrabold tracking-wider ${meta.cls}`}><span className={`h-1.5 w-1.5 rounded-full ${meta.dot} ${b?.bridgeFresh ? "live-dot" : ""}`} />{meta.label}</span>}
          </p>
          <p className="mt-0.5 truncate font-mono text-[11px] text-[var(--dim)]">
            {!b ? "Checking the broker connection…"
              : !b.configured ? "$15,000 demo account — not connected yet. Set it up in test / read-only mode first."
              : b.live.equity != null ? `Equity ${money(b.live.equity)} · balance ${money(b.live.balance ?? 0)} · ${b.live.positions.length} open in MT5 · synced ${relTime(b.lastHeartbeatAt)}`
              : `${b.server} · login ${b.login} — waiting for the MT5 EA to sync the account.`}
          </p>
        </div>
        <button type="button" onClick={onOpen} className="rounded-xl bg-gradient-to-r from-[#AB9FF2] to-[#8F7FF5] px-3.5 py-2 font-mono text-xs font-extrabold text-[#17122B]">
          {b?.configured ? "OPEN BROKER" : "CONNECT"}
        </button>
      </div>
    </section>
  );
}

export function BrokerPanel({ pushToast }: { pushToast: ToastFn }) {
  const qc = useQueryClient();
  const q = useQuery({ queryKey: ["broker"], queryFn: () => api.getBroker({}), refetchInterval: 8000 });
  const b = q.data;

  const [plan, setPlan] = useState<"stellar_2step" | "stellar_1step" | "stellar_lite" | "other">("stellar_2step");
  const [accountSize, setAccountSize] = useState(15000);
  const [server, setServer] = useState("");
  const [login, setLogin] = useState("");
  const [password, setPassword] = useState("");
  const [eaAddon, setEaAddon] = useState(false);
  const [riskPct, setRiskPct] = useState(1);
  const [guardDaily, setGuardDaily] = useState(4);
  const [guardDd, setGuardDd] = useState(8);
  const [maxLot, setMaxLot] = useState(0.5);
  const [formError, setFormError] = useState("");
  const [checks, setChecks] = useState<{ label: string; ok: boolean; detail: string }[] | null>(null);
  const [liveConfirm, setLiveConfirm] = useState(false);
  const [confirmLive, setConfirmLive] = useState(false);
  const [confirmDisconnect, setConfirmDisconnect] = useState(false);
  const [copied, setCopied] = useState("");

  /* Sync the form from the saved connection once it loads (and only then —
     never overwrite what the user is typing on a background refetch). */
  const [synced, setSynced] = useState(false);
  useEffect(() => {
    if (!b || synced) return;
    setPlan((b.plan as typeof plan) ?? "stellar_2step");
    setAccountSize(b.accountSize);
    setServer(b.server);
    setLogin(b.login);
    setEaAddon(b.eaAddonConfirmed);
    setRiskPct(b.safe.riskPct);
    setGuardDaily(b.safe.dailyGuardPct);
    setGuardDd(b.safe.maxDrawdownGuardPct);
    setMaxLot(b.safe.maxLotPerTrade);
    setSynced(true);
  }, [b, synced]);

  const err = (label: string) => ({ onError: (e: Error) => pushToast("error", label, e.message) });
  const saveMut = useMutation({
    mutationFn: async () => await api.saveBrokerConnection({
      plan, accountSize, server: server.trim(), login: login.trim(), password,
      eaAddonConfirmed: eaAddon, safeRiskPct: riskPct, dailyGuardPct: guardDaily,
      maxDrawdownGuardPct: guardDd, maxLotPerTrade: maxLot,
    }),
    onSuccess: () => { qc.invalidateQueries({ queryKey: ["broker"] }); setPassword(""); setChecks(null); pushToast("success", "Connection saved — read-only", "Test mode is on and live execution is off. Reveal the bridge key below, install the v1.12 EA in MT5, then run the test read."); },
    ...err("Could not save the connection"),
  });
  const testMut = useMutation({
    mutationFn: async () => await api.testBrokerConnection({}),
    onSuccess: (r) => {
      qc.invalidateQueries({ queryKey: ["broker"] });
      setChecks(r.checks);
      pushToast(r.ok ? "success" : "info", r.ok ? "Connection verified — read-only" : "Not verified yet", r.ok ? "The EA read the FundedNext account correctly. No live trades are enabled." : "See the checklist — the EA sync is what completes the verification.");
    },
    ...err("Test failed"),
  });
  const execMut = useMutation({
    mutationFn: async (enabled: boolean) => await api.setBrokerExecution({ enabled, confirm: enabled ? confirmLive : false }),
    onSuccess: (_r, enabled) => {
      qc.invalidateQueries({ queryKey: ["broker"] });
      setLiveConfirm(false); setConfirmLive(false);
      pushToast(enabled ? "error" : "success", enabled ? "LIVE execution enabled" : "Back to read-only", enabled ? "New agent decisions will now be sent to MT5 at FundedNext-safe sizes." : "New decisions are shadow-recorded only — nothing is sent to MT5.");
    },
    ...err("Could not change execution mode"),
  });
  const discMut = useMutation({
    mutationFn: async () => await api.disconnectBroker({}),
    onSuccess: () => { qc.invalidateQueries({ queryKey: ["broker"] }); setConfirmDisconnect(false); setSynced(false); setChecks(null); setPassword(""); setRevealedKey(""); pushToast("info", "Broker disconnected", "Credentials and bridge key cleared. Paper trading is untouched."); },
    ...err("Could not disconnect"),
  });
  /* §17 Task A — the bridge key is never in the getBroker poll. It is
     disclosed only through an explicit owner reveal (audited, human
     owner only) or a rotation (audited, returns the new key once).
     The revealed key lives in component state only, never in a query
     cache: leaving the tab or revealing again replaces it. */
  const [revealedKey, setRevealedKey] = useState("");
  const [confirmRotate, setConfirmRotate] = useState(false);
  const revealMut = useMutation({
    mutationFn: async () => await api.revealBridgeKey({}),
    onSuccess: (r) => { setRevealedKey(r.bridgeKey); pushToast("info", "Bridge key revealed — audited", "Paste it into the JarvisBridge EA's BridgeKey input. It is shown once here and never stored in the app."); },
    ...err("Could not reveal the bridge key"),
  });
  const rotateMut = useMutation({
    mutationFn: async () => await api.rotateBridgeKey({}),
    onSuccess: (r) => { setRevealedKey(r.bridgeKey); setConfirmRotate(false); qc.invalidateQueries({ queryKey: ["broker"] }); pushToast("info", `Bridge key rotated — nonce epoch ${r.nonceEpoch}`, "The old key is invalid immediately. Paste the new key into the EA inputs and set NonceEpoch to the value above, then re-run the test read."); },
    ...err("Could not rotate the bridge key"),
  });

  /* Copy with three layers so it works on phone webviews and desktop:
     1) async Clipboard API when available, 2) synchronous legacy
     execCommand fallback (runs inside the tap gesture), 3) if both fail,
     tell the user the field itself is selectable — tapping it selects
     the whole value for a manual copy. Success flips the button to
     "Copied" for ~2.5s. */
  const copyText = (label: string, text: string) => {
    if (!text) return;
    const done = () => {
      setCopied(label);
      setTimeout(() => setCopied((c) => (c === label ? "" : c)), 2500);
    };
    const fail = () => pushToast("error", "Copy didn't go through", "Tap the field itself — it selects the whole value — then choose Copy.");
    if (typeof navigator !== "undefined" && navigator.clipboard?.writeText && window.isSecureContext) {
      navigator.clipboard.writeText(text).then(done).catch(() => { if (!legacyCopy(text)) fail(); else done(); });
    } else if (legacyCopy(text)) {
      done();
    } else {
      fail();
    }
  };
  /* The Bridge URL is this platform's own actions endpoint — the same
     relative "./actions" address the app itself posts to, resolved
     against the address the page was opened at. */
  const bridgeUrl = (() => {
    try { return new URL("actions", document.baseURI).href; } catch { return ""; }
  })();
  /* The WebRequest allow-list entry: the SAME address's base origin only —
     scheme + host, no path. MT5 matches the allow-list by origin, so the
     full Bridge URL (with /spaces/v2/trading-platform/actions) often fails
     there; the full URL belongs only in the EA's BridgeUrl input. */
  const bridgeOrigin = (() => {
    try { return new URL(bridgeUrl).origin; } catch { return ""; }
  })();
  const downloadEa = () => {
    if (!b) return;
    const blob = new Blob([b.eaCode], { type: "text/plain;charset=utf-8" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url; a.download = "JarvisBridge.mq5"; a.click();
    setTimeout(() => URL.revokeObjectURL(url), 2000);
  };

  if (q.isPending) return <div className="pt-4"><div className="skeleton h-64" aria-label="Loading broker connection" /></div>;
  if (q.error || !b) return (
    <div className="glass mt-4 p-6 text-center">
      <XCircle size={26} className="mx-auto text-[var(--red)]" />
      <p className="mt-2 text-sm font-bold">Couldn&apos;t load the broker connection</p>
      <p className="mt-1 text-sm text-[var(--dim)]">{q.error?.message ?? "Try again."}</p>
      <button type="button" onClick={() => q.refetch()} className="mt-3 rounded-xl bg-gradient-to-r from-[#AB9FF2] to-[#8F7FF5] px-4 py-2 font-mono text-xs font-bold text-[#17122B]">RETRY</button>
    </div>
  );

  const meta = STATUS_META[b.status];
  const planCfg = PLANS.find((p) => p.id === plan) ?? PLANS[0]!;
  const canGoLive = b.status === "verified_readonly" || b.status === "live";

  return (
    <div className="tab-enter stagger space-y-4 pt-4">
      <div className="flex flex-wrap items-center gap-2">
        <h2 className="flex items-center gap-2 text-xl font-extrabold"><Landmark size={20} className="text-[var(--accent)]" /> Broker · FundedNext MT5</h2>
        <span className={`ml-auto flex items-center gap-1.5 rounded-full px-2.5 py-1 font-mono text-[10px] font-extrabold tracking-wider ${meta.cls}`}>
          <span className={`h-1.5 w-1.5 rounded-full ${meta.dot} ${b.bridgeFresh ? "live-dot" : ""}`} />{meta.label}
        </span>
      </div>
      <p className="-mt-2 max-w-3xl text-sm leading-relaxed text-[var(--dim)]">
        Your FundedNext demo account — <span className="font-bold text-[var(--text)]">$15,000 on MT5</span> — connected through an MT5 EA bridge.
        It starts in <span className="font-bold text-[var(--text)]">test / read-only mode</span>: the EA only reads the account, and the agents&apos; decisions are
        shadow-recorded at FundedNext-safe sizes. Nothing trades live until the read verifies <em>and</em> you give the explicit go-ahead below.
        Your paper $500 account, its 10% trial and its risk settings are completely separate and stay untouched.
      </p>

      {/* ---------- Live account read ---------- */}
      <section className="glass p-4" aria-label="FundedNext account read from MT5">
        <p className="flex items-center gap-1.5 text-[11px] font-bold tracking-[0.18em] text-[var(--dim)]">
          <PlugZap size={12} /> ACCOUNT READ · FROM MT5
          <span className="ml-auto font-mono text-[10px] normal-case tracking-normal">
            {b.lastHeartbeatAt ? <>last sync {relTime(b.lastHeartbeatAt)}{b.bridgeFresh ? " · live" : " · stale"}</> : "no sync yet"}
          </span>
        </p>
        {b.live.balance == null ? (
          <div className="mt-3 rounded-xl border border-dashed border-[var(--border)] px-4 py-6 text-center">
            <Cable size={24} className="mx-auto text-[var(--dim)]" />
            <p className="mt-2 text-sm font-bold">Waiting for the first EA sync</p>
            <p className="mx-auto mt-1 max-w-md text-sm leading-relaxed text-[var(--dim)]">
              Balance, equity and open positions appear here only when JarvisBridge — running in your MT5 — reports them.
              Nothing is estimated or filled in. Save the setup below, install the EA, and this panel reads the real account within seconds.
            </p>
          </div>
        ) : (
          <>
            <div className="mt-3 grid grid-cols-2 gap-2 lg:grid-cols-4">
              {[
                { label: "EQUITY", value: money(b.live.equity ?? 0), cls: "text-xl" },
                { label: "BALANCE", value: money(b.live.balance), cls: "" },
                { label: "FLOATING P&L", value: signed(b.live.floatingPnl ?? 0), cls: (b.live.floatingPnl ?? 0) >= 0 ? "text-[var(--green)]" : "text-[var(--red)]" },
                { label: "FREE MARGIN", value: money(b.live.freeMargin ?? 0), cls: "" },
                { label: "MARGIN USED", value: money(b.live.margin ?? 0), cls: "" },
                { label: "LEVERAGE", value: b.live.leverage ? `1:${b.live.leverage}` : "—", cls: "" },
                { label: "OPEN IN MT5", value: String(b.live.positions.length), cls: "" },
                { label: "SERVER · LOGIN", value: `${b.server}`, cls: "" },
              ].map((c) => (
                <div key={c.label} className="rounded-xl bg-white/[0.03] p-3 ring-1 ring-white/[0.05]">
                  <p className="font-mono text-[9px] tracking-widest text-[var(--dim)]">{c.label}</p>
                  <p className={`mt-0.5 truncate font-mono text-[15px] font-extrabold ${c.cls}`}>{c.value}</p>
                </div>
              ))}
            </div>
            <div className="mt-3 grid gap-3 lg:grid-cols-2">
              <GuardBar label="DAILY LOSS vs FUNDEDNEXT GUARD" usedPct={b.live.dailyLossPct} guardPct={b.safe.dailyGuardPct}
                detail={`down ${money(b.live.dailyLossUsd)} today (${b.live.dailyLossPct.toFixed(2)}%) · guard ${b.safe.dailyGuardPct}% · plan limit ${b.planDailyLossPct}%`} />
              <GuardBar label="DRAWDOWN vs FUNDEDNEXT GUARD" usedPct={b.live.drawdownPct} guardPct={b.safe.maxDrawdownGuardPct}
                detail={`${money(b.live.drawdownUsd)} from peak (${b.live.drawdownPct.toFixed(2)}%) · guard ${b.safe.maxDrawdownGuardPct}% · plan limit ${b.planMaxDrawdownPct}%`} />
            </div>
            {b.live.guardBlocked && <p className="mt-2 text-sm font-bold text-[var(--red)]">{b.live.guardReason} — live orders are blocked.</p>}
            {b.live.positions.length > 0 && (
              <ul className="mt-3 divide-y divide-[var(--border)] border-t border-[var(--border)]">
                {b.live.positions.map((p) => (
                  <li key={p.ticket} className="flex flex-wrap items-center gap-x-3 gap-y-1 py-2.5 font-mono text-xs">
                    <span className={`rounded px-1.5 py-0.5 text-[10px] font-extrabold ${p.direction === "buy" ? "bg-[#14F195]/20 text-[#14F195]" : "bg-[#fb4d6d]/20 text-[#ff8fa5]"}`}>{p.direction.toUpperCase()}</span>
                    <span className="font-bold text-[var(--text)]">{p.pair}</span>
                    <span className="text-[var(--dim)]">{p.lotSize.toFixed(2)} lots · #{p.ticket}</span>
                    <span className="text-[var(--dim)]">{p.entryPrice} → {p.currentPrice}</span>
                    <span className={`ml-auto font-extrabold ${p.pnl >= 0 ? "text-[var(--green)]" : "text-[var(--red)]"}`}>{signed(p.pnl)}</span>
                  </li>
                ))}
              </ul>
            )}
          </>
        )}
      </section>

      {/* ---------- Setup ---------- */}
      <section className="glass p-4" aria-label="Broker setup">
        <p className="flex items-center gap-1.5 text-[11px] font-bold tracking-[0.18em] text-[var(--dim)]"><KeyRound size={12} /> CONNECTION SETUP</p>
        <div className="mt-3 rounded-xl border border-[var(--amber)]/40 bg-[var(--amber)]/[0.07] p-3 text-[13px] leading-relaxed">
          <p className="flex items-start gap-2"><ShieldAlert size={15} className="mt-0.5 shrink-0 text-[var(--amber)]" /><span>
            <span className="font-bold">EA add-on required.</span> FundedNext allows Expert Advisors only on MT4/MT5 accounts
            <span className="font-bold"> under $50,000</span> with the <span className="font-bold">paid EA add-on</span> active — your $15,000 MT5 account qualifies on size,
            but the EA must not run until the add-on is bought for it. cTrader and Match-Trader accounts cannot use EAs at all.
          </span></p>
        </div>
        <div className="mt-3 grid gap-3 sm:grid-cols-2">
          <label className="block sm:col-span-2">
            <span className={labelCls}>FUNDEDNEXT PLAN</span>
            <select aria-label="FundedNext plan" value={plan} onChange={(e) => { const p = PLANS.find((x) => x.id === e.target.value) ?? PLANS[0]!; setPlan(p.id); setGuardDaily(p.guardDaily); setGuardDd(p.guardDd); }} className={inputCls}>
              {PLANS.map((p) => <option key={p.id} value={p.id}>{p.label}</option>)}
            </select>
            <span className="mt-1 block text-[11px] text-[var(--dim)]">Plan limits: {planCfg.daily}% daily loss / {planCfg.dd}% max drawdown. The guards below stop the fleet before either is reached. If your plan differs, pick the matching row — the server refuses guards that sit above the plan limits.</span>
          </label>
          <label className="block">
            <span className={labelCls}>MT5 SERVER *</span>
            <input {...FIELDS.saveBrokerConnection.server} aria-label="MT5 server" value={server} onChange={(e) => setServer(e.target.value)} placeholder="e.g. FundedNext-Server" className={inputCls} />
            <span className="mt-1 block text-[11px] text-[var(--dim)]">Exactly as shown in MT5 under your account.</span>
          </label>
          <label className="block">
            <span className={labelCls}>MT5 LOGIN *</span>
            <input {...FIELDS.saveBrokerConnection.login} aria-label="MT5 login" value={login} onChange={(e) => setLogin(e.target.value)} placeholder="Account number" className={inputCls} />
          </label>
          <label className="block">
            <span className={labelCls}>ACCOUNT SIZE (USD)</span>
            <input {...FIELDS.saveBrokerConnection.accountSize} type="number" step="500" aria-label="Account size" value={accountSize} onChange={(e) => setAccountSize(Number(e.target.value))} className={inputCls} />
          </label>
          <label className="block">
            <span className="mb-1 flex items-center gap-1 font-mono text-[11px] tracking-wider text-[var(--dim)]"><Lock size={11} /> MT5 PASSWORD {b.hasPassword ? "· STORED" : ""}</span>
            <input {...FIELDS.saveBrokerConnection.password} type="password" autoComplete="off" aria-label="MT5 password" value={password} onChange={(e) => setPassword(e.target.value)}
              placeholder={b.hasPassword ? "•••••••• — leave blank to keep the stored password" : "Type it here — secure entry"} className={inputCls} />
            <span className="mt-1 block text-[11px] leading-relaxed text-[var(--dim)]">Secure entry: type it here only — <span className="font-bold text-[var(--text)]">never paste it in chat</span>. It is stored server-side, shown back only as ••••••••, and the EA never needs it (your MT5 stays logged in locally).</span>
          </label>
        </div>
        <label className="mt-3 flex cursor-pointer items-start gap-2.5 rounded-xl border border-[var(--border)] bg-white/[0.02] p-3">
          <input type="checkbox" checked={eaAddon} onChange={(e) => setEaAddon(e.target.checked)} className="mt-0.5 h-4 w-4 shrink-0 accent-[#AB9FF2]" aria-label="EA add-on active on this account" />
          <span className="text-[13px] leading-relaxed"><span className="font-bold">The paid FundedNext EA add-on is active on this $15,000 MT5 account.</span> <span className="text-[var(--dim)]">Live execution stays locked until this is ticked — running an EA without it breaks FundedNext&apos;s rules and can void the account.</span></span>
        </label>

        <div className="mt-4 border-t border-[var(--border)] pt-3">
          <p className="flex items-center gap-1.5 text-[11px] font-bold tracking-[0.18em] text-[var(--dim)]"><ShieldCheck size={12} /> FUNDEDNEXT-SAFE SIZING · BROKER ONLY</p>
          <p className="mt-1 max-w-3xl text-[13px] leading-relaxed text-[var(--dim)]">
            This profile applies <em>only</em> to orders sent to FundedNext. It never reads or changes the paper account&apos;s 10% risk settings.
            At 1% on $15,000 with a 30-pip stop, a trade risks about $150 and sizes to ~{b.safe.exampleLot.toFixed(2)} lots — the paper trial&apos;s 10% would risk $1,500 and breach the max drawdown in one loss.
          </p>
          <div className="mt-3 grid grid-cols-2 gap-3 lg:grid-cols-4">
            <label className="block">
              <span className={labelCls}>RISK % / TRADE (MAX 1%)</span>
              <input {...FIELDS.saveBrokerConnection.safeRiskPct} type="number" step="0.05" aria-label="Broker risk percent per trade" value={riskPct} onChange={(e) => setRiskPct(Number(e.target.value))} className={inputCls} />
            </label>
            <label className="block">
              <span className={labelCls}>DAILY GUARD % (&lt; {planCfg.daily}%)</span>
              <input {...FIELDS.saveBrokerConnection.dailyGuardPct} type="number" step="0.25" aria-label="Daily loss guard percent" value={guardDaily} onChange={(e) => setGuardDaily(Number(e.target.value))} className={inputCls} />
            </label>
            <label className="block">
              <span className={labelCls}>DRAWDOWN GUARD % (&lt; {planCfg.dd}%)</span>
              <input {...FIELDS.saveBrokerConnection.maxDrawdownGuardPct} type="number" step="0.5" aria-label="Max drawdown guard percent" value={guardDd} onChange={(e) => setGuardDd(Number(e.target.value))} className={inputCls} />
            </label>
            <label className="block">
              <span className={labelCls}>MAX LOT / TRADE</span>
              <input {...FIELDS.saveBrokerConnection.maxLotPerTrade} type="number" step="0.01" aria-label="Broker max lot per trade" value={maxLot} onChange={(e) => setMaxLot(Number(e.target.value))} className={inputCls} />
            </label>
          </div>
        </div>
        {formError && <p className="mt-3 text-sm text-[var(--red)]">{formError}</p>}
        {saveMut.error && <p className="mt-3 text-sm text-[var(--red)]">{saveMut.error.message}</p>}
        <div className="mt-4 flex flex-wrap gap-2">
          <button type="button" disabled={saveMut.isPending}
            onClick={() => { if (!server.trim()) { setFormError("Enter the MT5 server name exactly as it appears in MT5."); return; } if (!login.trim()) { setFormError("Enter the MT5 account login number."); return; } setFormError(""); saveMut.mutate(); }}
            className="flex items-center gap-2 rounded-xl bg-gradient-to-r from-[#AB9FF2] to-[#8F7FF5] px-4 py-2.5 font-mono text-sm font-bold text-[#17122B] disabled:opacity-50">
            <Link2 size={15} /> {saveMut.isPending ? "Saving…" : "Save connection · read-only"}
          </button>
          <button type="button" disabled={testMut.isPending || !b.configured} onClick={() => testMut.mutate()}
            className="flex items-center gap-2 rounded-xl border border-[var(--border)] px-4 py-2.5 font-mono text-sm font-bold text-[var(--text)] disabled:opacity-40">
            <RefreshCw size={15} className={testMut.isPending ? "animate-spin" : ""} /> {testMut.isPending ? "Testing…" : "Test connection (read-only)"}
          </button>
          {b.configured && !confirmDisconnect && (
            <button type="button" onClick={() => setConfirmDisconnect(true)} className="ml-auto flex items-center gap-2 rounded-xl border border-[var(--red)]/50 px-4 py-2.5 font-mono text-sm font-bold text-[var(--red)]">
              <Link2Off size={15} /> Disconnect
            </button>
          )}
          {confirmDisconnect && (
            <span className="ml-auto flex items-center gap-2">
              <span className="text-xs text-[var(--dim)]">Clear credentials &amp; bridge key?</span>
              <button type="button" disabled={discMut.isPending} onClick={() => discMut.mutate()} className="rounded-xl bg-[var(--red)] px-3 py-2 font-mono text-xs font-bold text-white disabled:opacity-50">CONFIRM</button>
              <button type="button" onClick={() => setConfirmDisconnect(false)} className="rounded-xl border border-[var(--border)] px-3 py-2 font-mono text-xs text-[var(--dim)]">Cancel</button>
            </span>
          )}
        </div>
        {checks && (
          <ul className="mt-4 space-y-2 border-t border-[var(--border)] pt-3" aria-label="Connection test results">
            {checks.map((c) => (
              <li key={c.label} className="flex items-start gap-2 text-sm">
                {c.ok ? <CheckCircle2 size={16} className="mt-0.5 shrink-0 text-[var(--green)]" /> : <XCircle size={16} className="mt-0.5 shrink-0 text-[var(--amber)]" />}
                <span><span className="font-bold">{c.label}.</span> <span className="text-[var(--dim)]">{c.detail}</span></span>
              </li>
            ))}
          </ul>
        )}
        {b.verifiedAt && <p className="mt-3 flex items-center gap-1.5 text-sm font-bold text-[var(--green)]"><CheckCircle2 size={15} /> Verified read-only {relTime(b.verifiedAt)} — the EA read this account correctly. Live trades are still off.</p>}
      </section>

      {/* ---------- EA bridge ---------- */}
      <section className="glass p-4" aria-label="MT5 EA bridge">
        <p className="flex items-center gap-1.5 text-[11px] font-bold tracking-[0.18em] text-[var(--dim)]"><Cable size={12} /> MT5 EA BRIDGE · JARVISBRIDGE</p>
        <ol className="mt-3 list-decimal space-y-1.5 pl-5 text-sm leading-relaxed text-[#d7d7e2]">
          <li>Download <span className="font-mono font-bold text-[var(--text)]">JarvisBridge.mq5</span> below and save it into MT5: <span className="font-mono text-[13px]">File → Open Data Folder → MQL5 → Experts</span>.</li>
          <li>Open it in MetaEditor and compile (F7), then drag it onto any chart in the MT5 that is logged in to your FundedNext account.</li>
          <li>In MT5: <span className="font-mono text-[13px]">Tools → Options → Expert Advisors</span> — tick <span className="font-bold text-[var(--text)]">Allow WebRequest for listed URLs</span> and add <span className="font-bold text-[var(--text)]">ONLY the base origin</span> shown below as <span className="font-bold text-[var(--text)]">Allow-list URL</span>{bridgeOrigin && <> — <span className="font-mono text-[13px]">{bridgeOrigin}</span></>} — scheme + host only, <span className="font-bold text-[var(--text)]">no path</span>. Do <span className="font-bold text-[var(--text)]">not</span> add the full Bridge URL (ending in <span className="font-mono text-[13px]">/actions</span>) there — MT5 matches the allow-list by origin, so the full URL with its path often fails.</li>
          <li>After adding the base origin, <span className="font-bold text-[var(--text)]">restart the MT5 terminal</span> (or remove JarvisBridge from the chart and drag it on again) — allow-list changes often don&apos;t take effect until then.</li>
          <li>In the EA&apos;s inputs, paste the <span className="font-bold text-[var(--text)]">Bridge Key</span> below and the <span className="font-bold text-[var(--text)]">full Bridge URL</span> (ending in <span className="font-mono text-[13px]">/actions</span>) — the full URL belongs <span className="font-bold text-[var(--text)]">only</span> here, never in the allow-list. Leave <span className="font-mono text-[13px]">AllowLiveTrading</span> = <span className="font-bold text-[var(--text)]">false</span> for the whole test phase — the EA then only reports the account.</li>
          <li>Within ~5 seconds the account read above fills in. Run <span className="font-bold text-[var(--text)]">Test connection</span> — verification needs a live sync whose login matches the one saved here.</li>
        </ol>
        <div className="mt-3 rounded-xl border border-[var(--accent)]/30 bg-[var(--accent)]/[0.06] p-3 text-[13px] leading-relaxed">
          <p><span className="font-bold text-[var(--text)]">This EA build (v1.12) talks — here is how you know it is running.</span>{" "}
            After you attach it, MT5&apos;s <span className="font-mono text-[13px]">Toolbox → Experts</span> tab should fill with lines starting{" "}
            <span className="font-mono font-bold text-[var(--text)]">[JarvisBridge]</span>: an init banner showing BridgeUrl and BridgeKey as SET or EMPTY,
            AllowLiveTrading, and your account login / server — then a sync line every 5 seconds with the WebRequest result or its error code.
            The top-left corner of the chart itself also shows a live <span className="font-mono text-[13px]">JarvisBridge — LIVE STATUS</span> panel.
            The MT5 system line <span className="font-mono text-[13px]">&ldquo;automated trading is enabled&rdquo;</span> on its own is <span className="font-bold text-[var(--text)]">not</span> JarvisBridge —
            if that is all Experts shows, the EA is not running on that chart. Already downloaded an older copy? It stays silent — replace the file with this one,
            recompile (F7), remove the EA from the chart and drag it on again.</p>
        </div>
        <div className="mt-3 rounded-xl border border-[var(--amber)]/40 bg-[var(--amber)]/[0.07] p-3 text-[13px] leading-relaxed">
          <p className="flex items-start gap-2"><ShieldAlert size={15} className="mt-0.5 shrink-0 text-[var(--amber)]" /><span>
            <span className="font-bold">Seeing &ldquo;HTTP 1001, 0 bytes back. Response starts: (null)&rdquo; in Experts?</span>{" "}
            That is <span className="font-bold text-[var(--text)]">not</span> an answer from this platform — it means MetaTrader itself could not connect / the request timed out,
            so it <span className="font-bold text-[var(--text)]">never reached the platform</span> (0 bytes and a null response are exactly what that looks like).
            This build (v1.12) signs every request (HMAC-SHA256 + a persistent nonce) — v1.11 stops working entirely, so replace the file, recompile (F7), and paste the revealed bridge key into the EA inputs. It logs the <span className="font-mono text-[13px]">GetLastError</span> code alongside the 1001, retries each sync up to 3 times,
            and keeps logging every attempt instead of failing silently. Fix it in this order:
          </span></p>
          <ol className="mt-2 list-decimal space-y-1 pl-5">
            <li><span className="font-bold text-[var(--text)]">Allow-list = base origin only.</span> In <span className="font-mono text-[13px]">Tools → Options → Expert Advisors</span>, the list must contain <span className="font-bold text-[var(--text)]">only</span> the Allow-list URL below{bridgeOrigin && <> (<span className="font-mono text-[13px]">{bridgeOrigin}</span>)</>} — no path. If the full Bridge URL ending in <span className="font-mono text-[13px]">/actions</span> is in that list instead, replace it — that is the usual cause of 1001. The full Bridge URL stays only in the EA&apos;s <span className="font-mono text-[13px]">BridgeUrl</span> input.</li>
            <li><span className="font-bold text-[var(--text)]">Restart MT5 / re-attach the EA</span> after changing the allow-list — the change often doesn&apos;t take effect until then.</li>
            <li><span className="font-bold text-[var(--text)]">Check the terminal itself:</span> this PC online, and MT5 on a current build (<span className="font-mono text-[13px]">Help → About</span>).</li>
            <li><span className="font-bold text-[var(--text)]">Test WebRequest against a known site:</span> add <span className="font-mono text-[13px]">https://www.google.com</span> to the same allow-list — if requests to a known site also return 1001, the block is this terminal / PC / firewall, not the platform, the URL or the key.</li>
          </ol>
        </div>
        <div className="mt-3 space-y-2">
          {b.bridgeKeySet ? (
            revealedKey ? (
              <div>
                <CopyField label="BRIDGE KEY · REVEALED ONCE" value={revealedKey} copied={copied === "key"}
                  onCopy={() => copyText("key", revealedKey)}
                  hint="Shown once — it is not stored in the app. Paste it into the JarvisBridge EA's BridgeKey input in MT5, then hide it below. Every reveal is written to the audit log." />
                <button type="button" onClick={() => { setRevealedKey(""); setCopied(""); }} className="mt-2 rounded-xl border border-[var(--border)] px-3 py-2 font-mono text-xs font-bold text-[var(--text)]">Hide the key</button>
              </div>
            ) : (
              <div className="rounded-xl bg-white/[0.03] p-3 ring-1 ring-white/[0.05]">
                <span className="font-mono text-[11px] tracking-wider text-[var(--dim)]">BRIDGE KEY</span>
                <p className="mt-1.5 font-mono text-xs text-[var(--dim)]">{b.bridgeKeyHint ? `Set · ${b.bridgeKeyHint}` : "Set — the full key is never shown in this view."}</p>
                <div className="mt-2.5 flex flex-wrap gap-2">
                  <button type="button" disabled={revealMut.isPending} onClick={() => revealMut.mutate()}
                    className="flex items-center gap-1.5 rounded-xl border border-[var(--accent)]/50 px-3 py-2 font-mono text-xs font-bold text-[var(--accent)] disabled:opacity-50">
                    <KeyRound size={13} /> {revealMut.isPending ? "Revealing…" : "Reveal bridge key"}
                  </button>
                  {!confirmRotate ? (
                    <button type="button" onClick={() => setConfirmRotate(true)}
                      className="flex items-center gap-1.5 rounded-xl border border-[var(--border)] px-3 py-2 font-mono text-xs font-bold text-[var(--text)]">
                      <RefreshCw size={13} /> Rotate key…
                    </button>
                  ) : (
                    <span className="flex flex-wrap items-center gap-2">
                      <button type="button" disabled={rotateMut.isPending} onClick={() => rotateMut.mutate()}
                        className="rounded-xl bg-[var(--red)] px-3 py-2 font-mono text-xs font-bold text-white disabled:opacity-50">
                        {rotateMut.isPending ? "Rotating…" : "Rotate — old key dies now"}
                      </button>
                      <button type="button" onClick={() => setConfirmRotate(false)} className="rounded-xl border border-[var(--border)] px-3 py-2 font-mono text-xs text-[var(--dim)]">Cancel</button>
                    </span>
                  )}
                </div>
                <p className="mt-2 text-[11px] leading-relaxed text-[var(--dim)]">Revealing and rotating are audited and human-owner only. Rotating invalidates the old key immediately and bumps the nonce epoch — update the EA inputs (new key + new NonceEpoch) before it can sync again.</p>
              </div>
            )
          ) : (
            <div className="rounded-xl bg-white/[0.03] p-3 ring-1 ring-white/[0.05]">
              <span className="font-mono text-[11px] tracking-wider text-[var(--dim)]">BRIDGE KEY</span>
              <p className="mt-1.5 font-mono text-xs text-[var(--dim)]">— save the connection to generate one, then reveal it here —</p>
            </div>
          )}
          {bridgeOrigin && (
            <CopyField label="ALLOW-LIST URL · BASE ORIGIN ONLY" value={bridgeOrigin} copied={copied === "origin"}
              onCopy={() => copyText("origin", bridgeOrigin)}
              hint="Add ONLY this — scheme + host, no path — in MT5 under Tools → Options → Expert Advisors → Allow WebRequest for listed URLs, then restart MT5 / re-attach the EA. This is the ONLY address that goes in the allow-list." />
          )}
          {bridgeUrl && (
            <CopyField label="BRIDGE URL · EA INPUT ONLY" value={bridgeUrl} copied={copied === "url"}
              onCopy={() => copyText("url", bridgeUrl)}
              hint="Paste this full URL into the EA's BridgeUrl input ONLY (right-click chart → Expert Advisors → Properties → Inputs). Do NOT add this full URL to the Tools → Options allow-list — that list gets the base origin above, with no path." />
          )}
        </div>
        <p className="mt-2 text-[11px] leading-relaxed text-[var(--dim)]">The bridge key authenticates your EA to this platform — treat it like a password. Disconnecting the broker deletes it. The EA reads the account from your already-logged-in MT5, so your MT5 password never travels to the EA or leaves this platform&apos;s server storage.</p>
        <div className="mt-3 flex flex-wrap gap-2">
          <button type="button" onClick={downloadEa} className="flex items-center gap-2 rounded-xl bg-gradient-to-r from-[#AB9FF2] to-[#8F7FF5] px-4 py-2.5 font-mono text-sm font-bold text-[#17122B]">
            <Download size={15} /> Download JarvisBridge.mq5
          </button>
          <button type="button" onClick={() => copyText("ea", b.eaCode)} className="flex items-center gap-2 rounded-xl border border-[var(--border)] px-4 py-2.5 font-mono text-sm font-bold text-[var(--text)]">
            {copied === "ea" ? <Check size={15} className="text-[var(--green)]" /> : <Copy size={15} />} {copied === "ea" ? "Copied" : "Copy EA code"}
          </button>
        </div>
        <details className="mt-3">
          <summary className="cursor-pointer font-mono text-xs font-bold text-[var(--accent)]">View the EA source</summary>
          <pre className="terminal-scroll mt-2 max-h-72 select-text overflow-auto rounded-xl bg-black/40 p-3 font-mono text-[10.5px] leading-relaxed text-[#b9b9c9]" style={{ userSelect: "text", WebkitUserSelect: "text" }}>{b.eaCode}</pre>
        </details>
      </section>

      {/* ---------- Execution gate + orders ---------- */}
      <section className="glass p-4" aria-label="Live execution gate and broker orders">
        <p className="flex items-center gap-1.5 text-[11px] font-bold tracking-[0.18em] text-[var(--dim)]"><PlugZap size={12} /> EXECUTION · AGENTS → MT5</p>
        <div className={`mt-3 rounded-xl border p-3.5 ${b.mode === "live" ? "border-[var(--red)]/50 bg-[var(--red)]/[0.06]" : "border-[#14F195]/30 bg-[#14F195]/[0.04]"}`}>
          <p className="text-sm leading-relaxed">
            <span className="font-extrabold">{b.mode === "live" ? "LIVE — agent decisions are being sent to MT5." : "READ-ONLY — no live trades."}</span>{" "}
            <span className="text-[var(--dim)]">
              {b.mode === "live"
                ? "Every new council / agent / manual decision is queued at the FundedNext-safe size for JarvisBridge to execute, subject to the daily and drawdown guards."
                : "Every new decision is recorded below as a shadow order at the FundedNext-safe size, so you can audit exactly what would be sent before anything goes live."}
            </span>
          </p>
          {b.mode !== "live" && !liveConfirm && (
            <button type="button" disabled={!canGoLive} onClick={() => setLiveConfirm(true)}
              className="mt-3 rounded-xl border border-[var(--red)]/60 px-4 py-2.5 font-mono text-sm font-bold text-[var(--red)] disabled:opacity-40">
              Enable live execution…
            </button>
          )}
          {b.mode !== "live" && !canGoLive && (
            <p className="mt-2 text-xs text-[var(--dim)]">Locked until the read-only test verifies: save the setup, confirm the EA add-on, install the EA, and get a fresh verified account read.</p>
          )}
          {b.mode !== "live" && liveConfirm && (
            <div className="mt-3 border-t border-[var(--border)] pt-3">
              <label className="flex cursor-pointer items-start gap-2.5">
                <input type="checkbox" checked={confirmLive} onChange={(e) => setConfirmLive(e.target.checked)} className="mt-0.5 h-4 w-4 shrink-0 accent-[#fb4d6d]" aria-label="Confirm the live execution go-ahead" />
                <span className="text-[13px] leading-relaxed">This is my explicit go-ahead: the test read is verified, the EA add-on is active, and I understand new agent decisions will place real orders on the FundedNext {money(b.accountSize)} MT5 account at {b.safe.riskPct}% risk per trade with the {b.safe.dailyGuardPct}% daily / {b.safe.maxDrawdownGuardPct}% drawdown guards. The paper $500 trial keeps running separately, unchanged.</span>
              </label>
              <div className="mt-3 flex gap-2">
                <button type="button" disabled={!confirmLive || execMut.isPending} onClick={() => execMut.mutate(true)} className="rounded-xl bg-[var(--red)] px-4 py-2.5 font-mono text-sm font-bold text-white disabled:opacity-40">
                  {execMut.isPending ? "Enabling…" : "GO LIVE ON FUNDEDNEXT"}
                </button>
                <button type="button" onClick={() => { setLiveConfirm(false); setConfirmLive(false); }} className="rounded-xl border border-[var(--border)] px-4 py-2.5 font-mono text-sm text-[var(--dim)]">Not yet</button>
              </div>
              {execMut.error && liveConfirm && <p className="mt-2 text-sm text-[var(--red)]">{execMut.error.message}</p>}
            </div>
          )}
          {b.mode === "live" && (
            <button type="button" disabled={execMut.isPending} onClick={() => execMut.mutate(false)} className="mt-3 rounded-xl bg-[var(--red)] px-4 py-2.5 font-mono text-sm font-bold text-white disabled:opacity-50">
              {execMut.isPending ? "Switching…" : "STOP LIVE — BACK TO READ-ONLY"}
            </button>
          )}
        </div>

        <p className="mt-4 font-mono text-[11px] font-bold tracking-wider text-[var(--dim)]">BROKER ORDERS · WHAT THE AGENTS DECIDED</p>
        {b.orders.length === 0 ? (
          <p className="mt-2 text-sm leading-relaxed text-[var(--dim)]">No broker orders yet. Once the connection is saved, the next decision the fleet makes — council, solo agent or manual — is mirrored here at its FundedNext-safe size ({b.safe.exampleLot.toFixed(2)} lots on a 30-pip stop at the current profile).</p>
        ) : (
          <ul className="mt-2 divide-y divide-[var(--border)]">
            {b.orders.map((o) => (
              <li key={o.id} className="flex flex-wrap items-center gap-x-3 gap-y-1 py-2.5">
                <span className={`rounded px-1.5 py-0.5 font-mono text-[10px] font-extrabold ${o.direction === "buy" ? "bg-[#14F195]/20 text-[#14F195]" : "bg-[#fb4d6d]/20 text-[#ff8fa5]"}`}>{o.direction.toUpperCase()}</span>
                <span className="text-sm font-bold">{o.pair}</span>
                <span className="font-mono text-xs text-[var(--dim)]">{o.lotSize.toFixed(2)} lots safe · paper {o.paperLotSize.toFixed(2)} · {o.agentName}</span>
                <span className={`ml-auto rounded-full px-2 py-0.5 font-mono text-[9px] font-extrabold tracking-wider ${
                  o.status === "filled" ? "bg-[#14F195]/15 text-[#14F195]" : o.status === "shadow" ? "bg-white/[0.07] text-[var(--dim)]" :
                  o.status === "pending" || o.status === "sent" ? "bg-[var(--amber)]/15 text-[var(--amber)]" : "bg-[var(--red)]/15 text-[#ff8fa5]"}`}>
                  {o.status.toUpperCase()}{o.mt5Ticket ? ` · #${o.mt5Ticket}` : ""}
                </span>
                <span className="w-full font-mono text-[10.5px] leading-snug text-[var(--dim)]">{o.note}</span>
              </li>
            ))}
          </ul>
        )}
      </section>
    </div>
  );
}
