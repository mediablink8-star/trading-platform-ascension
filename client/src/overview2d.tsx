import type { ReactNode } from "react";
import { AGENT_LIFE_COLOR, AGENT_LIFE_LABEL, type AgentLifeState } from "./agent-life";

/* ------------------------------------------------------------------ */
/* Phase 8 — the simplified 2D agent overview                          */
/*                                                                     */
/* The no-WebGL face of both workspaces: shown when the user picks     */
/* the 2D render mode, and automatically when WebGL cannot start on    */
/* the device. It carries the SAME real data as the 3D floor — every   */
/* agent's department, workstation, current task (derived from real    */
/* state by the caller), live behavioural state, trades and P&L —      */
/* as light cards that cost no GPU at all. Trading never depends on    */
/* either view: this is a display of the crew, not a control surface.  */
/* ------------------------------------------------------------------ */

export type Overview2DMember = {
  id: number;
  name: string;
  role: string;
  isChief?: boolean;
  life: AgentLifeState;
  task: string;
  dept: string;
  deptColor: string;
  station: string;
  pnl: number;
  trades: number;
  wins: number;
  openPositions: number;
  meta: string;
  avatar: ReactNode;
};

const moneySigned = (n: number) => `${n >= 0 ? "+" : "-"}$${Math.abs(n).toFixed(2)}`;

export function AgentOverview2D({
  members,
  councilActive,
  councilText,
  equityText,
  note,
  onRetry3D,
  selectedId,
  onSelect,
}: {
  members: Overview2DMember[];
  councilActive: boolean;
  councilText: string;
  equityText?: string;
  /** Honest context line — e.g. why the 2D view is showing. */
  note?: string;
  /** Shown when WebGL failed: lets the user try the 3D scene again. */
  onRetry3D?: () => void;
  selectedId?: number | null;
  onSelect?: (id: number) => void;
}) {
  return (
    <div className="bg-[#0B0B12] px-3 py-3" role="region" aria-label="2D agent overview">
      <div className="flex flex-wrap items-center gap-1.5">
        <span className="rounded-full bg-[#AB9FF2]/15 px-2 py-1 font-mono text-[9px] font-extrabold tracking-widest text-[#CFC8F7]">2D OVERVIEW · NO WEBGL</span>
        <span className={`flex items-center gap-1.5 rounded-full px-2 py-1 font-mono text-[9px] font-extrabold tracking-wider ${councilActive ? "bg-[#14F195]/15 text-[#14F195]" : "bg-white/[0.06] text-[var(--dim)]"}`}>
          <span className={`h-1.5 w-1.5 rounded-full ${councilActive ? "live-dot bg-[#14F195]" : "bg-[var(--dim)]"}`} aria-hidden="true" />
          {councilText}
        </span>
        {equityText && <span className="rounded-full bg-white/[0.06] px-2 py-1 font-mono text-[9px] font-extrabold tracking-wider text-white/75">{equityText}</span>}
        {onRetry3D && (
          <button type="button" onClick={onRetry3D} className="ml-auto rounded-full border border-[var(--border)] px-2.5 py-1 font-mono text-[9px] font-extrabold tracking-wider text-[var(--accent)]">
            TRY 3D AGAIN
          </button>
        )}
      </div>
      {note && <p className="mt-2 text-xs leading-relaxed text-[var(--dim)]">{note}</p>}
      {members.length === 0 ? (
        <p className="py-8 text-center text-sm text-[var(--dim)]">No agents yet — the crew appears here as soon as the first agent is hired.</p>
      ) : (
        <div className="mt-2.5 grid gap-2 min-[420px]:grid-cols-2 lg:grid-cols-3">
          {members.map((m) => {
            const active = selectedId === m.id;
            return (
              <button
                key={m.id}
                type="button"
                onClick={() => onSelect?.(m.id)}
                aria-pressed={active}
                aria-label={`${m.name}, ${m.role}, ${AGENT_LIFE_LABEL[m.life]}`}
                className={`rounded-2xl border p-3 text-left transition ${active ? "border-[#AB9FF2]/70 bg-[#AB9FF2]/[0.08]" : "border-[var(--border)] bg-white/[0.02]"}`}
              >
                <span className="flex items-start gap-2.5">
                  {m.avatar}
                  <span className="min-w-0 flex-1">
                    <span className="flex flex-wrap items-center gap-x-1.5 gap-y-0.5">
                      <span className="text-[13px] font-extrabold">{m.name}</span>
                      {m.isChief && <span className="rounded-full bg-[#FFD166] px-1.5 py-px text-[8px] font-extrabold text-[#451A03]">FINAL CALL</span>}
                      <span
                        className="ml-auto rounded-full px-1.5 py-px font-mono text-[8px] font-extrabold"
                        style={{ color: AGENT_LIFE_COLOR[m.life], background: `${AGENT_LIFE_COLOR[m.life]}22` }}
                      >
                        {AGENT_LIFE_LABEL[m.life]}
                      </span>
                    </span>
                    <span className="mt-0.5 block font-mono text-[9px] font-extrabold tracking-wider text-[var(--accent)]">{m.role.toUpperCase()}</span>
                    <span className="mt-1 line-clamp-2 block text-[11px] leading-snug text-[#C9C9D6]">{m.task}</span>
                  </span>
                </span>
                <span className="mt-2 block font-mono text-[9px] leading-snug text-[var(--dim)]">{m.station}</span>
                <span className="mt-1.5 flex flex-wrap gap-1 font-mono text-[9px] text-[var(--dim)]">
                  <span className="rounded-md px-1.5 py-0.5 font-extrabold" style={{ background: `${m.deptColor}22`, color: m.deptColor }}>{m.dept}</span>
                  <span className={`rounded-md bg-white/[0.05] px-1.5 py-0.5 font-extrabold ${m.pnl >= 0 ? "text-[#14F195]" : "text-[#FB4D6D]"}`}>{moneySigned(m.pnl)}</span>
                  <span className="rounded-md bg-white/[0.05] px-1.5 py-0.5">{m.trades ? `${m.trades} trades · ${Math.round((m.wins / m.trades) * 100)}% win` : "no trades yet"}</span>
                  <span className="rounded-md bg-white/[0.05] px-1.5 py-0.5">{m.openPositions} open</span>
                  <span className="rounded-md bg-white/[0.05] px-1.5 py-0.5">{m.meta}</span>
                </span>
              </button>
            );
          })}
        </div>
      )}
    </div>
  );
}
