/* Phase 7 — Commercial readiness: first-run onboarding guide + the
   account & trust panel. Client-only, presentational: nothing here
   reads or writes trading state, enables anything, or changes a
   setting. The guide is shown once per device (localStorage) and can
   be replayed any time from the More sheet or Settings. Every claim
   in it is written to match the platform as it actually is today:
   paper-only accounts, live prices, single-user install with no
   sign-in yet, and no promise of profit anywhere. */

import { useEffect, useState } from "react";
import {
Activity, Bot, Check, ChevronLeft, ChevronRight, Compass, Landmark,
LifeBuoy, Lock, Server, ShieldCheck, Sparkles, Users, Wallet, X,
} from "lucide-react";

const GUIDE_KEY = "jarvis-guide-done-v1";

export function guideSeen(): boolean {
  try { return localStorage.getItem(GUIDE_KEY) === "1"; } catch { return true; }
}
export function markGuideSeen(): void {
  try { localStorage.setItem(GUIDE_KEY, "1"); } catch { /* ignore */ }
}

type Step = {
  icon: typeof Sparkles;
  kicker: string;
  title: string;
  body: string[];
  bullets?: string[];
};

const STEPS: Step[] = [
  {
    icon: Sparkles,
    kicker: "WELCOME",
    title: "What JARVIS does",
    body: [
      "JARVIS is an AI trading command center. A team of specialised AI agents watches live markets around the clock, debates each opportunity as a council, and trades a paper account under strict risk limits — while you supervise, question them in Chat, and stay in control.",
      "Nothing here is financial advice, and no result — past, simulated or paper — guarantees future performance. Trading is risky; treat every figure in this app as evidence to evaluate, not a promise.",
    ],
  },
  {
    icon: Server,
    kicker: "THE TWO SERVERS",
    title: "Forex and Meme run separately",
    body: [
      "The platform has two fully separate trading servers. Each has its own balance, agents, positions, risk limits and proof trial — a loss on one can never touch the other.",
    ],
    bullets: [
      "Forex server — 9 currency pairs including gold (XAU/USD), traded by Jarvis and the Forex fleet.",
      "Meme server — 6 established meme coins plus a watchlist of new PumpFun launches (watchlist-only, never traded by the council).",
      "Switch servers from the server switcher on Home or in the More menu. Your home-screen widgets can each be set to show either server.",
    ],
  },
  {
    icon: Users,
    kicker: "THE COUNCIL",
    title: "How the agents collaborate",
    body: [
      "No single agent trades alone. When a strategy signal fires, the council votes: the Scanner and Analyst read the market, the Strategist plans, the Guardian can veto on risk, and Jarvis — the chief — makes the final call.",
    ],
    bullets: [
      "Every vote is labelled honestly: AI (a live call to the NVIDIA model) or RULE FALLBACK (the model's answer didn't arrive, so the agent's rules voted instead).",
      "A proposal is not a trade. Only a decision marked EXECUTED opened a position — vetoed and no-consensus decisions are recorded too, in Company and Activity, with the full vote breakdown.",
      "Agents learn: every closed trade writes a lesson per voting agent, and pattern track records weight future votes. See the Learning tab.",
    ],
  },
  {
    icon: Wallet,
    kicker: "PAPER TRADING",
    title: "Real prices, simulated money",
    body: [
      "Both accounts are PAPER accounts. Prices are real and live (Yahoo Finance, refreshed at most every 45 seconds while the page is open), but fills and profit & loss are simulated — no real money is at risk and no real order ever leaves this app.",
      "The FundedNext / MT5 bridge in the Broker tab starts read-only: it can mirror decisions as shadow records, and live execution stays locked until it is verified and you explicitly enable it. This guide never turns live trading on.",
    ],
    bullets: [
      "Header and wallet always say PAPER — if that ever changes, it will say so just as plainly.",
      "Backtest and Edge Finder results are SIMULATED HISTORICAL performance. Performance-tab figures are VERIFIED FORWARD PAPER results from real recorded trades. The two are never mixed.",
    ],
  },
  {
    icon: ShieldCheck,
    kicker: "RISK MANAGEMENT",
    title: "Limits first, trades second",
    body: [
      "Every server runs under hard risk limits set in Settings: risk per trade, a daily loss cap, a maximum drawdown, position and lot caps. When a limit is breached, new trades are blocked and the app says why — the banner you see is the real state, not decoration.",
    ],
    bullets: [
      "The Guardian agent vetoes trades when risk usage runs hot or volatility spikes.",
      "The kill switch (More menu and Settings) is a real backend control: it pauses every agent instantly and blocks new trades until you release it.",
      "Each position carries its own stop-loss and take-profit from the moment it opens.",
    ],
  },
  {
    icon: Compass,
    kicker: "FINDING YOUR WAY",
    title: "How to navigate",
    body: [
      "The bottom bar is always there: Home (wallet, agents at work, the 3D office), Markets, Agents, Chat (talk to the fleet, including voice meetings) and Activity. More holds Trade, Company, Portfolio, Performance, Learning, Backtest, Broker and Settings.",
    ],
    bullets: [
      "Agent state is shown the same way everywhere: RUNNING, PAUSED or STOPPED, plus a live behavioural state (working, analyzing, in council, executing, alert) derived from real records.",
      "Prices carry a LIVE / FEED STALE badge with the last sync time — a stale badge means you are looking at the last real quote, never an invented one.",
      "You can replay this guide any time: More menu → Platform guide, or Settings → Help & guidance.",
    ],
  },
  {
    icon: Lock,
    kicker: "YOUR ACCOUNT, HONESTLY",
    title: "Accounts, privacy & support",
    body: [
      "This is currently a single-user installation: there is no sign-in, no separate customer accounts and no billing — one workspace, one paper account per server. Authentication, per-customer isolation and encrypted credential storage are designed and documented in Settings (Phase 2 Foundation) but are NOT yet implemented; they ship only as separately authorised phases.",
    ],
    bullets: [
      "API keys and the broker password are stored server-side and only ever shown masked. Never paste a key into chat — rotate keys in the Agents and Broker tabs.",
      "Your trading data lives in this workspace's own database. Nothing is sold or shared by the app.",
      "Support: there is no support desk or account team for this install. Help lives in this guide, the System Health panel in Settings, and the in-app status labels — if something looks wrong, check Health first; it reports the feed, the AI brain and the fleet from real records.",
    ],
  },
];

export function OnboardingGuide({ onClose, onNavigate }: {
  onClose: () => void;
  onNavigate: (tab: string) => void;
}) {
  const [step, setStep] = useState(0);
  const last = step === STEPS.length - 1;
  const s = STEPS[step]!;
  const Icon = s.icon;

  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if (e.key === "Escape") onClose();
      if (e.key === "ArrowRight") setStep((v) => Math.min(v + 1, STEPS.length - 1));
      if (e.key === "ArrowLeft") setStep((v) => Math.max(v - 1, 0));
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [onClose]);

  const finish = () => { markGuideSeen(); onClose(); };

  return (
    <div className="modal-backdrop-p5 fixed inset-0 z-[85] flex items-end justify-center bg-black/75 backdrop-blur-sm sm:items-center sm:p-4" role="dialog" aria-modal="true" aria-label="Platform guide">
      <div className="sheet modal-panel-p5 glass w-full max-w-[560px] p-5 pb-safe" onClick={(e) => e.stopPropagation()}>
        <div className="flex items-center gap-2">
          <span className="flex h-9 w-9 items-center justify-center rounded-xl bg-[#AB9FF2]/20 text-[var(--accent)]"><Icon size={18} /></span>
          <div className="min-w-0 leading-tight">
            <p className="font-mono text-[9px] font-extrabold tracking-[0.22em] text-[var(--dim)]">{s.kicker} · STEP {step + 1} OF {STEPS.length}</p>
            <h2 className="truncate text-lg font-extrabold">{s.title}</h2>
          </div>
          <button type="button" onClick={finish} aria-label="Close the platform guide" className="ml-auto rounded-lg border border-[var(--border)] p-2 text-[var(--dim)]"><X size={16} /></button>
        </div>

        <div key={step} className="tab-enter mt-3 min-h-[210px]">
          {s.body.map((p) => <p key={p.slice(0, 24)} className="mt-2 text-sm leading-relaxed text-[#d7d7e2] first:mt-0">{p}</p>)}
          {s.bullets && (
            <ul className="mt-3 space-y-2">
              {s.bullets.map((b) => (
                <li key={b.slice(0, 28)} className="flex items-start gap-2 text-[13px] leading-relaxed text-[var(--dim)]">
                  <span className="mt-0.5 rounded-full bg-[var(--green)]/15 p-0.5"><Check size={11} className="text-[var(--green)]" /></span>
                  <span>{b}</span>
                </li>
              ))}
            </ul>
          )}
        </div>

        <div className="mt-4 flex items-center gap-1.5" aria-hidden="true">
          {STEPS.map((st, i) => (
            <span key={st.kicker} className={`h-1.5 rounded-full transition-all ${i === step ? "w-6 bg-[var(--accent)]" : i < step ? "w-2.5 bg-[var(--accent)]/50" : "w-2.5 bg-white/12"}`} />
          ))}
        </div>

        <div className="mt-4 flex flex-wrap items-center gap-2">
          <button type="button" disabled={step === 0} onClick={() => setStep((v) => Math.max(v - 1, 0))}
            className="flex items-center gap-1 rounded-xl border border-[var(--border)] px-3.5 py-2.5 text-sm font-bold text-[var(--dim)] disabled:opacity-40">
            <ChevronLeft size={15} /> Back
          </button>
          {!last ? (
            <>
              <button type="button" onClick={finish} className="rounded-xl px-3 py-2.5 text-sm font-bold text-[var(--dim)]">Skip guide</button>
              <button type="button" onClick={() => setStep((v) => Math.min(v + 1, STEPS.length - 1))}
                className="ml-auto flex items-center gap-1 rounded-xl bg-gradient-to-r from-[#AB9FF2] to-[#8F7FF5] px-4 py-2.5 text-sm font-extrabold text-[#17122B]">
                Next <ChevronRight size={15} />
              </button>
            </>
          ) : (
            <>
              <button type="button" onClick={() => { finish(); onNavigate("company"); }} className="flex items-center gap-1.5 rounded-xl border border-[var(--border)] px-3.5 py-2.5 text-sm font-bold text-[var(--accent)]">
                <Bot size={15} /> Meet the team
              </button>
              <button type="button" onClick={finish}
                className="ml-auto rounded-xl bg-gradient-to-r from-[#AB9FF2] to-[#8F7FF5] px-4 py-2.5 text-sm font-extrabold text-[#17122B]">
                Start exploring
              </button>
            </>
          )}
        </div>
        <p className="mt-3 text-center font-mono text-[10px] tracking-widest text-[var(--dim)]">PAPER TRADING ONLY · THIS GUIDE ENABLES NOTHING</p>
      </div>
    </div>
  );
}

/* Account & trust status — every row is rendered from real props the
   caller already has (feed state, fleet counts, kill switch); the
   static rows state platform facts that are true today and are
   worded to stop being true loudly if the platform changes (they are
   copy, reviewed per release, not derived state). */
export function TrustPanel({ feedLive, feedSource, feedAsOfLabel, running, total, killSwitch }: {
  feedLive: boolean;
  feedSource: string;
  feedAsOfLabel: string;
  running: number;
  total: number;
  killSwitch: boolean;
}) {
  const rows: { icon: typeof Wallet; label: string; value: string }[] = [
    { icon: Wallet, label: "Account type", value: "PAPER — both servers. Prices are live; fills and P&L are simulated. No real money is at risk." },
    { icon: Landmark, label: "Live trading", value: "OFF. The FundedNext / MT5 bridge is read-only with execution disabled; nothing in onboarding or Settings can switch it on." },
    { icon: Activity, label: "Market data", value: `${feedSource} · ${feedLive ? "LIVE" : "STALE — showing the last real quote"}${feedAsOfLabel ? ` · last sync ${feedAsOfLabel}` : ""} · refreshes at most every 45s while the page is open.` },
    { icon: Bot, label: "Agents right now", value: `${running} of ${total} running · the rest paused or stopped · kill switch ${killSwitch ? "ENGAGED — new trades blocked" : "off"}. States are read from the fleet's real records.` },
    { icon: Users, label: "Proposed vs executed", value: "Council decisions are labelled EXECUTED, VETOED or NO CONSENSUS. Only EXECUTED opened a position; votes are labelled AI or RULE FALLBACK by their real source." },
    { icon: LifeBuoy, label: "Performance labels", value: "Performance tab = verified forward paper results from recorded trades. Backtest / Edge Finder = simulated historical. The two are never combined, and neither promises future returns." },
    { icon: Lock, label: "Privacy & data", value: "Single-user install — no sign-in, no customer accounts, no billing. Keys are stored server-side and shown masked only. Auth, per-customer isolation and encryption at rest are designed, not yet implemented (see Phase 2 Foundation above)." },
  ];
  return (
    <div className="mt-3 grid gap-1.5">
      {rows.map((r) => (
        <p key={r.label} className="flex items-start gap-2.5 rounded-xl border border-[var(--border)] bg-white/[0.02] p-2.5 text-[13px] leading-relaxed">
          <r.icon size={15} className="mt-0.5 shrink-0 text-[var(--accent)]" />
          <span><span className="font-bold">{r.label}.</span> <span className="text-[var(--dim)]">{r.value}</span></span>
        </p>
      ))}
      <p className="flex items-start gap-2 text-[11px] leading-relaxed text-[var(--dim)]">
        <LifeBuoy size={13} className="mt-0.5 shrink-0" />
        <span>Need help? There is no support desk for this single-user install — use the platform guide (replay above), the System Health panel for live status, and the status labels on each screen. Never share an API key or broker password with anyone asking for it, including in chat.</span>
      </p>
    </div>
  );
}
