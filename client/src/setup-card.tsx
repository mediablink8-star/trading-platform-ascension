/* The analytics scorecard rendered under a council decision — the
   visible "why" behind an entry or a stand-aside. Data comes straight
   from the server's setup_json on the decision: every factor the gate
   measured, its score, and the hard rejects when it said no. */

export type SetupFactorData = { key: string; label: string; score: number; detail: string; status: string };
export type SetupData = {
  symbol: string; direction: string; score: number; maxScore: number;
  verdict: string; summary: string; factors: SetupFactorData[]; rejects: string[];
};

export function SetupCard({ setup }: { setup: SetupData }) {
  const passed = setup.verdict === "pass";
  return (
    <div className={`mt-2 rounded-xl border px-3 py-2.5 ${passed ? "border-[var(--green)]/25 bg-[var(--green)]/[0.04]" : "border-[var(--amber)]/25 bg-[var(--amber)]/[0.04]"}`}>
      <p className="flex flex-wrap items-center gap-2 font-mono text-[10px] font-extrabold tracking-wider">
        <span className={passed ? "text-[var(--green)]" : "text-[var(--amber)]"}>
          ANALYTICS SCORECARD · {setup.score}/{setup.maxScore} · {passed ? "PASSED THE GATE" : "REJECTED BY THE GATE"}
        </span>
        <span className="font-semibold normal-case tracking-normal text-[var(--dim)]">{setup.summary}</span>
      </p>
      <div className="mt-2 grid gap-1.5 sm:grid-cols-2">
        {setup.factors.map((f) => (
          <p key={f.key} className="flex items-start gap-1.5 text-[11px] leading-snug text-[var(--dim)]">
            <span className={`mt-px shrink-0 rounded px-1 py-px font-mono text-[9px] font-extrabold ${f.status === "fail" ? "bg-[var(--red)]/15 text-[var(--red)]" : f.score > 0 ? "bg-[var(--green)]/15 text-[var(--green)]" : "bg-white/[0.06] text-white/60"}`}>
              {f.label} {f.score > 0 ? `+${f.score}` : f.score}
            </span>
            <span className="min-w-0">{f.detail}</span>
          </p>
        ))}
      </div>
      {setup.rejects.length > 0 && (
        <p className="mt-2 border-t border-[var(--border)] pt-1.5 text-[11px] font-semibold leading-snug text-[var(--amber)]">
          Why not: {setup.rejects.join(" · ")}
        </p>
      )}
    </div>
  );
}
