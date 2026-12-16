import { useQuery } from "@tanstack/react-query";
import { Brain, GraduationCap, TrendingDown, TrendingUp } from "lucide-react";
import { api, type ApiResponse } from "./api";
import { AgentAvatar, MemeAgentAvatar } from "./avatar";

/* Learning / Memory panel — one component, two strictly separate data
   sources. Forex renders ONLY getLearning (Forex lessons from Forex
   closed trades); Meme renders ONLY getMemeLearning (meme lessons from
   meme closed trades). Nothing is shared or blended between servers. */

type Learning = ApiResponse<typeof api, "getLearning">;
type Lesson = Learning["recentLessons"][number];
type Pattern = Learning["agents"][number]["patterns"][number];

const signed = (n: number) => `${n >= 0 ? "+" : "-"}$${Math.abs(n).toFixed(2)}`;
const pnlCls = (n: number) => (n >= 0 ? "text-[var(--green)]" : "text-[var(--red)]");
const relTime = (iso: string) => {
  const s = Math.max(0, Math.round((Date.now() - new Date(iso).getTime()) / 1000));
  if (s < 60) return `${s}s ago`;
  const m = Math.floor(s / 60);
  if (m < 60) return `${m}m ago`;
  const h = Math.floor(m / 60);
  return h < 24 ? `${h}h ago` : `${Math.floor(h / 24)}d ago`;
};
const dateStr = (iso: string) => new Date(iso).toLocaleDateString("en-GB", { day: "2-digit", month: "short" });

const STATUS_STYLE: Record<Pattern["status"], { label: string; cls: string }> = {
  reinforced: { label: "REINFORCED", cls: "bg-[#14F195]/15 text-[#14F195]" },
  avoided: { label: "AVOIDED", cls: "bg-[#fb4d6d]/15 text-[#ff8fa5]" },
  down_weighted: { label: "DOWN-WEIGHTED", cls: "bg-[#ffb224]/15 text-[var(--amber)]" },
  neutral: { label: "NEUTRAL", cls: "bg-white/[0.07] text-[var(--dim)]" },
  learning: { label: "STILL LEARNING", cls: "bg-white/[0.07] text-[var(--dim)]" },
};

function PatternRow({ p, moveUnit }: { p: Pattern; moveUnit: string }) {
  const st = STATUS_STYLE[p.status];
  const barPct = Math.min(100, Math.max(0, p.winRate));
  return (
    <li className="py-2.5">
      <div className="flex flex-wrap items-center gap-x-2 gap-y-1">
        <span className="text-[13px] font-extrabold">{p.patternLabel}</span>
        <span className={`rounded-full px-1.5 py-px font-mono text-[9px] font-extrabold tracking-wider ${st.cls}`}>{st.label}</span>
        <span className="rounded-full bg-white/[0.06] px-1.5 py-px font-mono text-[9px] font-extrabold tracking-wider text-[#C9C9D6]">WEIGHT {p.weight.toFixed(2)}×</span>
        <span className={`ml-auto font-mono text-[13px] font-extrabold ${pnlCls(p.totalPnl)}`}>{signed(p.totalPnl)}</span>
      </div>
      <div className="mt-1.5 flex items-center gap-2">
        <span className="h-1.5 flex-1 overflow-hidden rounded-full bg-white/[0.06]">
          <span className="block h-full rounded-full" style={{ width: `${barPct}%`, background: p.winRate >= 50 ? "var(--green)" : "var(--red)" }} />
        </span>
        <span className="font-mono text-[11px] text-[var(--dim)]">{p.trades} trades · {p.wins}W–{p.losses}L · {p.winRate.toFixed(0)}% win · avg {signed(p.avgPnl)}</span>
      </div>
      <p className="mt-1 text-[11px] leading-relaxed text-[var(--dim)]">{p.note}</p>
      <span className="sr-only">Market moves for this pattern are measured in {moveUnit}.</span>
    </li>
  );
}

function LessonRow({ l, server }: { l: Lesson; server: "forex" | "meme" }) {
  const won = l.outcome === "win";
  const lost = l.outcome === "loss";
  return (
    <li className="py-2.5">
      <div className="flex flex-wrap items-center gap-x-2 gap-y-1">
        <span className={`flex items-center gap-1 rounded px-1.5 py-px font-mono text-[9px] font-extrabold ${won ? "bg-[#14F195]/20 text-[#14F195]" : lost ? "bg-[#fb4d6d]/20 text-[#ff8fa5]" : "bg-white/[0.08] text-[var(--dim)]"}`}>
          {won ? <TrendingUp size={10} /> : lost ? <TrendingDown size={10} /> : null}
          {l.outcome.toUpperCase()}
        </span>
        <span className="text-[13px] font-extrabold">{l.agentName}</span>
        <span className="font-mono text-[11px] text-[var(--dim)]">
          voted {l.agentVote.toUpperCase()}{l.confidence > 0 ? ` · ${l.confidence}%` : ""} · trade {l.direction.toUpperCase()} {l.symbol}{l.isLaunch ? " · NEW PAIR" : ""}
        </span>
        <span className={`ml-auto font-mono text-[13px] font-extrabold ${pnlCls(l.pnl)}`}>{signed(l.pnl)}</span>
      </div>
      <p className="mt-1 text-[12.5px] leading-relaxed text-[#d7d7e2]">{l.lesson}</p>
      {l.reasoning && (
        <p className="mt-1 break-words font-mono text-[11px] leading-snug text-[var(--dim)]">
          At the vote{l.source === "nvidia" ? " (NVIDIA AI)" : l.source === "fallback" ? " (rule fallback)" : ""}: “{l.reasoning}”
        </p>
      )}
      <p className="mt-0.5 font-mono text-[10.5px] text-[var(--dim)]">
        {server === "forex"
          ? <>Market moved {l.marketMove >= 0 ? "+" : ""}{l.marketMove.toFixed(1)} pips for the trade · {l.closeReason || "settled"} · {dateStr(l.createdAt)} · {relTime(l.createdAt)}</>
          : <>Market moved {l.marketMove >= 0 ? "+" : ""}{l.marketMove.toFixed(2)}% for the trade · {l.closeReason || "settled"} · {dateStr(l.createdAt)} · {relTime(l.createdAt)}</>}
      </p>
    </li>
  );
}

export function LearningPanel({ server }: { server: "forex" | "meme" }) {
  const isMeme = server === "meme";
  const q = useQuery({
    queryKey: [isMeme ? "meme-learning" : "learning"],
    queryFn: () => (isMeme ? api.getMemeLearning({}) : api.getLearning({})),
    refetchInterval: 20000,
  });
  const d = q.data;
  const teamWord = isMeme ? "meme team" : "Forex fleet";
  const tradeWord = isMeme ? "meme trades" : "Forex trades";

  return (
    <section className="glass p-4" aria-label={isMeme ? "Meme learning and memory" : "Forex learning and memory"}>
      <div className="flex flex-wrap items-center gap-2">
        <p className="flex items-center gap-1.5 text-[11px] font-bold tracking-[0.18em] text-[var(--dim)]">
          <Brain size={14} className="text-[var(--accent)]" /> LEARNING / MEMORY · {isMeme ? "MEME TEAM" : "FOREX FLEET"}
        </p>
        {d && d.summary.totalLessons > 0 && (
          <span className="ml-auto rounded-full bg-[#14F195]/15 px-2 py-0.5 font-mono text-[10px] font-extrabold text-[#14F195]">LOOP ACTIVE</span>
        )}
      </div>
      <p className="mt-2 max-w-3xl text-[13px] leading-relaxed text-[var(--dim)]">
        Every closed {isMeme ? "meme" : "Forex"} trade becomes a lesson for each agent who voted on it — what it voted, why, what the market did, and whether it won.
        Those lessons are fed back into the next council two ways: each agent&apos;s real track record is written into its AI prompt, and its vote is weighted —
        winning patterns are <span className="font-bold text-[#14F195]">reinforced</span>, losing patterns are <span className="font-bold text-[var(--amber)]">down-weighted</span>,
        and a pattern that keeps losing badly is <span className="font-bold text-[#ff8fa5]">downgraded to HOLD</span> unless conviction is exceptional.
        Win rates count only trades the agent actually backed (voted the same way). {isMeme ? "Meme learning uses meme trades only — it never reads Forex." : "Forex learning uses Forex trades only — it never reads meme."}
      </p>

      {/* The strategy rules — how entries and exits are actually decided now */}
      <div className="mt-3 rounded-xl border border-[var(--border)] bg-white/[0.02] p-3">
        <p className="font-mono text-[11px] font-bold tracking-wider text-[var(--dim)]">HOW THE {isMeme ? "MEME TEAM" : "FOREX FLEET"} TRADES NOW · ANALYTICS, NOT CHANCE</p>
        {isMeme ? (
          <ul className="mt-2 list-disc space-y-1 pl-4 text-[12.5px] leading-relaxed text-[var(--dim)]">
            <li><span className="font-bold text-[var(--text)]">Entries need confluence.</span> Every candidate is scored live — established coins on trend, momentum, extension vs the mean, volatility, virality research and the 2.5:1 risk-reward; fresh PumpFun launches on pair age, liquidity, 24h volume, 1h/6h momentum, buy/sell flow, virality and the stricter new-pair risk-reward. A trade needs score ≥ 4, at least 3 agreeing factors and zero hard rejects — the full scorecard is printed on every council decision.</li>
            <li><span className="font-bold text-[var(--text)]">Hard rejects stand aside.</span> Chasing a coin already +10% above its mean, bars too violent for the stop, sell pressure dominating a launch tape, or a launch that already ripped +80% in an hour — no vote total can override these.</li>
            <li><span className="font-bold text-[var(--text)]">Hype Scout votes research, not vibes.</span> It scans X and the web for tokens going viral, stores each signal with its sources, and only backs a token at 60+/100 fresh virality. No research, no vote.</li>
            <li><span className="font-bold text-[var(--text)]">Exits are analytical too.</span> Stop-loss / take-profit, a trend flip against the position, or a launch whose momentum collapses on the tape. There are no random entries and no random exits.</li>
            <li>Honest limit: better rules cut bad trades — they cannot guarantee profit. Meme coins stay the riskiest book on the platform, which is why its caps stay tight and separate.</li>
          </ul>
        ) : (
          <ul className="mt-2 list-disc space-y-1 pl-4 text-[12.5px] leading-relaxed text-[var(--dim)]">
            <li><span className="font-bold text-[var(--text)]">Entries need confluence.</span> Every candidate pair is scored live on trend (SMA5/20/50 + slope), momentum (in ATR units + RSI), volatility regime (ATR vs its day baseline), support/resistance room, activity, market session and risk-reward. A trade needs score ≥ 4, at least 3 agreeing factors and zero hard rejects — win or lose the vote, a failed scorecard means no trade. The full scorecard is printed on every council decision in the Company tab.</li>
            <li><span className="font-bold text-[var(--text)]">Hard rejects stand aside.</span> Buying into resistance under 0.75 ATR away, chasing at RSI above 78, a dead or chaotic ATR regime, dead activity, or risk-reward under 1.25:1 after volatility adjustment — the same discipline the fleet&apos;s walk-forward backtest rewarded (its survivor ran a 30/90 stop/target at PF 2.07; a backtest result, not a promise).</li>
            <li><span className="font-bold text-[var(--text)]">Exits are analytical too.</span> Stop-loss / take-profit, a trend flip against the position with momentum confirming, or a trade stale for 6h with under half an ATR of progress. The old random skips and random exits are gone — every entry and exit names its reason.</li>
            <li>Honest limit: these rules exist to cut low-quality trades and let real edges compound — they cannot guarantee the fleet turns profitable. The locked proof trial remains the judge.</li>
          </ul>
        )}
      </div>

      {q.isPending && <div className="skeleton mt-4 h-40" aria-label="Loading learning memory" />}
      {q.isError && (
        <div className="mt-4 text-center">
          <p className="text-sm text-[var(--red)]">Couldn&apos;t load learning memory: {q.error.message}</p>
          <button type="button" onClick={() => q.refetch()} className="mt-2 rounded-xl bg-[var(--accent)] px-4 py-2 font-mono text-xs font-bold text-[var(--on-accent)]">Retry</button>
        </div>
      )}

      {d && d.summary.totalLessons === 0 && (
        <div className="mt-4 rounded-xl border border-[var(--border)] bg-white/[0.02] px-4 py-6 text-center">
          <GraduationCap size={26} className="mx-auto text-[var(--dim)]" />
          <p className="mt-2 text-sm font-bold">No lessons yet — nothing has been learned, because nothing has closed.</p>
          <p className="mx-auto mt-1 max-w-md text-[13px] leading-relaxed text-[var(--dim)]">
            The {teamWord} has no closed {tradeWord} on record{isMeme ? "" : " since the account restart"}, so there is honestly nothing to learn from yet.
            The moment a {isMeme ? "meme " : ""}trade settles, every agent who voted on it gets a lesson here — and its next vote starts carrying that memory.
          </p>
        </div>
      )}

      {d && d.summary.totalLessons > 0 && (
        <>
          <div className="mt-4 grid grid-cols-2 gap-2 sm:grid-cols-4" aria-label="Learning summary">
            {[
              { label: "LESSONS RECORDED", value: `${d.summary.totalLessons}`, sub: `from ${d.summary.closedTradesCovered} closed ${isMeme ? "meme " : ""}trades` },
              { label: "ENDORSED WIN RATE", value: `${d.summary.overallWinRate.toFixed(0)}%`, sub: `${d.summary.endorsedTrades} backed trades` },
              { label: "PATTERNS TRACKED", value: `${d.summary.patternsTracked}`, sub: "per agent · pair/coin · direction" },
              { label: "ADJUSTMENTS LIVE", value: `${d.summary.reinforced + d.summary.downWeighted + d.summary.avoided}`, sub: `${d.summary.reinforced} reinforced · ${d.summary.downWeighted} down · ${d.summary.avoided} avoided` },
            ].map((c) => (
              <div key={c.label} className="rounded-xl border border-[var(--border)] bg-white/[0.02] p-3 text-center">
                <p className="font-mono text-[9px] tracking-widest text-[var(--dim)]">{c.label}</p>
                <p className="mt-1 font-mono text-xl font-extrabold">{c.value}</p>
                <p className="mt-0.5 font-mono text-[10px] text-[var(--dim)]">{c.sub}</p>
              </div>
            ))}
          </div>

          <div className="mt-4 space-y-3">
            {d.agents.map((a) => (
              <article key={a.agentName} className="rounded-2xl border border-[var(--border)] bg-white/[0.02] p-3.5" aria-label={`What ${a.agentName} has learned`}>
                <div className="flex items-start gap-2.5">
                  {isMeme
                    ? <MemeAgentAvatar name={a.agentName} size={42} showStatus={false} />
                    : <AgentAvatar name={a.agentName} role={a.role} strategy={a.strategy} size={42} showStatus={false} />}
                  <div className="min-w-0 flex-1">
                    <p className="flex flex-wrap items-center gap-x-2 text-sm font-extrabold">
                      {a.agentName}
                      <span className="font-mono text-[10px] font-bold tracking-wider text-[var(--accent)]">{a.role.toUpperCase()}</span>
                      <span className="font-mono text-[10px] text-[var(--dim)]">{a.strategy.replace(/_/g, " ")}</span>
                    </p>
                    <p className="mt-0.5 font-mono text-[11px] text-[var(--dim)]">
                      {a.lessonsCount} lesson{a.lessonsCount === 1 ? "" : "s"} · backed {a.endorsements} trades · {a.wins}W–{a.losses}L
                      {a.endorsements > 0 ? <> · {a.winRate.toFixed(0)}% win · net <span className={pnlCls(a.totalPnl)}>{signed(a.totalPnl)}</span></> : " · no endorsements yet"}
                    </p>
                  </div>
                </div>
                {a.patterns.length > 0 ? (
                  <ul className="mt-1 divide-y divide-[var(--border)]">
                    {a.patterns.map((p) => <PatternRow key={p.patternKey} p={p} moveUnit={isMeme ? "percent" : "pips"} />)}
                  </ul>
                ) : (
                  <p className="mt-2 text-[12px] leading-relaxed text-[var(--dim)]">
                    No pattern stats yet — {a.agentName} hasn&apos;t backed a closed trade so far (its votes were holds or against the trades that ran). Lessons below still record what it said and what happened.
                  </p>
                )}
                {a.recentLessons.length > 0 && (
                  <>
                    <p className="mt-3 font-mono text-[10px] font-bold tracking-widest text-[var(--dim)]">RECENT LESSONS · {a.agentName.toUpperCase()}</p>
                    <ul className="divide-y divide-[var(--border)]">
                      {a.recentLessons.slice(0, 4).map((l) => <LessonRow key={l.id} l={l} server={server} />)}
                    </ul>
                  </>
                )}
              </article>
            ))}
          </div>

          {d.recentLessons.length > 0 && (
            <div className="mt-4">
              <p className="font-mono text-[10px] font-bold tracking-widest text-[var(--dim)]">LATEST LESSONS ACROSS THE {isMeme ? "MEME TEAM" : "FLEET"}</p>
              <ul className="divide-y divide-[var(--border)]">
                {d.recentLessons.slice(0, 10).map((l) => <LessonRow key={l.id} l={l} server={server} />)}
              </ul>
            </div>
          )}
        </>
      )}
    </section>
  );
}
