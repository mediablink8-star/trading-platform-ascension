import { useEffect, useMemo, useRef, useState } from "react";
import { Check, Loader2, Sparkles, X } from "lucide-react";
import { avatarImageForVariant } from "./avatar";

const reducedMotion = () =>
  typeof window !== "undefined" && window.matchMedia("(prefers-reduced-motion: reduce)").matches;

/* ---------------- Ambient deep-space background ----------------
   Drifting cyan / violet nebula orbs, a glowing "planet" arc across the
   top (echoing the reference), and a faint blue-violet particle mesh. */

export function AmbientBackground() {
  return (
    <div aria-hidden="true" className="pointer-events-none fixed inset-0 z-0 overflow-hidden">
      {/* Planet arc */}
      <div
        className="absolute left-1/2 top-[-46vh] h-[62vh] w-[130vw] max-w-none -translate-x-1/2 rounded-[100%]"
        style={{
          background:
            "radial-gradient(ellipse at 50% 100%, rgba(56,130,246,0.20) 0%, rgba(171,159,242,0.10) 42%, transparent 68%)",
          boxShadow: "0 2px 60px rgba(171,159,242,0.18), inset 0 -18px 44px rgba(171,159,242,0.10)",
          borderBottom: "1px solid rgba(125,211,252,0.35)",
        }}
      />
      <div className="orb-a absolute -left-32 top-1/4 h-96 w-96 rounded-full" style={{ background: "radial-gradient(circle, rgba(171,159,242,0.14) 0%, transparent 65%)" }} />
      <div className="orb-b absolute -right-24 top-10 h-[28rem] w-[28rem] rounded-full" style={{ background: "radial-gradient(circle, rgba(139,92,246,0.17) 0%, transparent 65%)" }} />
      <div className="orb-a absolute bottom-[-6rem] left-1/3 h-80 w-80 rounded-full" style={{ background: "radial-gradient(circle, rgba(37,99,235,0.12) 0%, transparent 65%)", animationDelay: "4s" }} />
    </div>
  );
}

/* ---------------- Particle mesh (blue / violet) ---------------- */

export function ParticleField() {
  const ref = useRef<HTMLCanvasElement>(null);

  useEffect(() => {
    if (reducedMotion()) return;
    const canvas = ref.current;
    if (!canvas) return;
    const ctx = canvas.getContext("2d");
    if (!ctx) return;
    let w = 0;
    let h = 0;
    let raf = 0;
    type P = { x: number; y: number; vx: number; vy: number; violet: boolean };
    let pts: P[] = [];
    const resize = () => {
      w = canvas.width = window.innerWidth;
      h = canvas.height = window.innerHeight;
      const n = Math.min(70, Math.floor((w * h) / 26000));
      pts = Array.from({ length: n }, () => ({
        x: Math.random() * w,
        y: Math.random() * h,
        vx: (Math.random() - 0.5) * 0.3,
        vy: (Math.random() - 0.5) * 0.3,
        violet: Math.random() > 0.55,
      }));
    };
    resize();
    window.addEventListener("resize", resize);
    const LINK = 130;
    const draw = () => {
      raf = requestAnimationFrame(draw);
      ctx.clearRect(0, 0, w, h);
      for (const p of pts) {
        p.x += p.vx;
        p.y += p.vy;
        if (p.x < 0 || p.x > w) p.vx *= -1;
        if (p.y < 0 || p.y > h) p.vy *= -1;
      }
      for (let i = 0; i < pts.length; i++) {
        const a = pts[i];
        if (!a) continue;
        for (let j = i + 1; j < pts.length; j++) {
          const b = pts[j];
          if (!b) continue;
          const dx = a.x - b.x;
          const dy = a.y - b.y;
          const d2 = dx * dx + dy * dy;
          if (d2 < LINK * LINK) {
            ctx.strokeStyle = a.violet
              ? `rgba(167,139,250,${0.12 * (1 - Math.sqrt(d2) / LINK)})`
              : `rgba(171,159,242,${0.12 * (1 - Math.sqrt(d2) / LINK)})`;
            ctx.lineWidth = 1;
            ctx.beginPath();
            ctx.moveTo(a.x, a.y);
            ctx.lineTo(b.x, b.y);
            ctx.stroke();
          }
        }
      }
      for (const p of pts) {
        ctx.fillStyle = p.violet ? "rgba(167,139,250,0.55)" : "rgba(171,159,242,0.5)";
        ctx.beginPath();
        ctx.arc(p.x, p.y, 1.3, 0, Math.PI * 2);
        ctx.fill();
      }
    };
    raf = requestAnimationFrame(draw);
    return () => {
      cancelAnimationFrame(raf);
      window.removeEventListener("resize", resize);
    };
  }, []);

  return <canvas ref={ref} aria-hidden="true" className="pointer-events-none fixed inset-0 z-0 opacity-60" />;
}

/* ---------------- Cursor aura (fine pointers only) ---------------- */

export function CursorGlow() {
  const ref = useRef<HTMLDivElement>(null);

  useEffect(() => {
    if (reducedMotion()) return;
    if (!window.matchMedia("(pointer: fine)").matches) return;
    let raf = 0;
    let x = -600;
    let y = -600;
    const update = () => {
      raf = 0;
      if (ref.current) ref.current.style.transform = `translate(${x - 260}px, ${y - 260}px)`;
    };
    const move = (e: MouseEvent) => {
      x = e.clientX;
      y = e.clientY;
      if (!raf) raf = requestAnimationFrame(update);
    };
    window.addEventListener("mousemove", move);
    return () => {
      window.removeEventListener("mousemove", move);
      if (raf) cancelAnimationFrame(raf);
    };
  }, []);

  return (
    <div
      ref={ref}
      aria-hidden="true"
      className="pointer-events-none fixed left-0 top-0 z-[2] hidden h-[520px] w-[520px] rounded-full md:block"
      style={{ background: "radial-gradient(circle, rgba(171,159,242,0.07) 0%, rgba(139,92,246,0.03) 42%, transparent 65%)" }}
    />
  );
}

/* ---------------- JARVIS core — the fleet's brain ---------------- */

type CoreAgent = { id: number; name: string; status: string };

export function JarvisCore({ agents, large = false }: { agents: CoreAgent[]; large?: boolean }) {
  const cx = 110;
  const cy = 76;
  const rx = 88;
  const ry = 52;
  const running = agents.filter((a) => a.status === "running").length;
  const slots: { key: string; label: string; status: string; x: number; y: number }[] =
    agents.length > 0
      ? agents.slice(0, 8).map((a, i, arr) => {
          const ang = (i / Math.max(arr.length, 1)) * Math.PI * 2 - Math.PI / 2;
          return { key: `a${a.id}`, label: a.name, status: a.status, x: cx + Math.cos(ang) * rx, y: cy + Math.sin(ang) * ry };
        })
      : Array.from({ length: 6 }, (_, i) => {
          const ang = (i / 6) * Math.PI * 2 - Math.PI / 2;
          return { key: `g${i}`, label: "standby", status: "idle", x: cx + Math.cos(ang) * rx, y: cy + Math.sin(ang) * ry };
        });

  return (
    <div
      className={`relative mx-auto w-full ${large ? "h-64 max-w-[430px]" : "h-40 max-w-[264px]"}`}
      role="img"
      aria-label={`JARVIS core — ${running} of ${agents.length} agents active`}
    >
      <svg viewBox="0 0 220 152" className="h-full w-full">
        <defs>
          <linearGradient id="core-link" x1="0" y1="0" x2="1" y2="1">
            <stop offset="0%" stopColor="#AB9FF2" />
            <stop offset="100%" stopColor="#a78bfa" />
          </linearGradient>
        </defs>
        <circle cx={cx} cy={cy} r={24} fill="none" stroke="#AB9FF2" strokeOpacity={0.5} strokeWidth={1} className="core-ring" style={{ transformOrigin: `${cx}px ${cy}px` }} />
        <circle cx={cx} cy={cy} r={24} fill="none" stroke="#a78bfa" strokeOpacity={0.5} strokeWidth={1} className="core-ring" style={{ transformOrigin: `${cx}px ${cy}px`, animationDelay: "1.4s" }} />
        <circle cx={cx} cy={cy} r={31} fill="none" stroke="rgba(130,160,255,0.3)" strokeWidth={1} />
        <circle cx={cx} cy={cy} r={45} fill="none" stroke="#AB9FF2" strokeOpacity={0.35} strokeWidth={1} strokeDasharray="4 7" className="spin-slow" style={{ transformOrigin: `${cx}px ${cy}px` }} />
        <circle cx={cx} cy={cy} r={60} fill="none" stroke="#a78bfa" strokeOpacity={0.22} strokeWidth={1} strokeDasharray="2 9" className="spin-rev" style={{ transformOrigin: `${cx}px ${cy}px` }} />
        <circle cx={cx} cy={cy} r={72} fill="none" stroke="#AB9FF2" strokeOpacity={0.08} strokeWidth={6} strokeDasharray="1 14" className="spin-slow" style={{ transformOrigin: `${cx}px ${cy}px`, animationDuration: "44s" }} />
        {slots.map((s) => (
          <line
            key={`l-${s.key}`}
            x1={cx}
            y1={cy}
            x2={s.x}
            y2={s.y}
            stroke="url(#core-link)"
            strokeOpacity={s.status === "running" ? 0.65 : 0.14}
            strokeWidth={1}
            strokeDasharray="3 5"
            className={s.status === "running" ? "dash-flow" : undefined}
          />
        ))}
        {slots.map((s) => (
          <g key={s.key}>
            <circle
              cx={s.x}
              cy={s.y}
              r={s.status === "running" ? 6 : 5}
              fill={s.status === "running" ? "#AB9FF2" : "#1B1B24"}
              stroke="#AB9FF2"
              strokeOpacity={0.7}
              strokeWidth={1}
              className={s.status === "running" ? "node-pulse" : undefined}
            />
            <title>{s.label}</title>
          </g>
        ))}
      </svg>
      <div className={`absolute left-1/2 top-[50%] -translate-x-1/2 -translate-y-[62%] rounded-full border border-[#AB9FF2]/50 bg-[#1B1B24]/90 ${large ? "p-5" : "p-3"} ${running > 0 ? "core-pulse" : ""}`}>
        <Sparkles size={large ? 44 : 26} className="text-[var(--accent)]" />
      </div>
      <p className={`absolute inset-x-0 bottom-0 text-center tracking-[0.3em] text-[var(--dim)] ${large ? "text-xs" : "text-[10px]"}`}>
        JARVIS CORE · {running} ACTIVE
      </p>
    </div>
  );
}

/* ---------------- AI voice waveform ---------------- */

export function Waveform({ bars = 18 }: { bars?: number }) {
  const heights = useMemo(
    () => Array.from({ length: bars }, (_, i) => 0.45 + 0.55 * Math.abs(Math.sin(i * 1.7) * 0.7 + Math.sin(i * 0.6) * 0.3)),
    [bars],
  );
  return (
    <div className="flex h-7 items-center gap-[3px]" aria-hidden="true">
      {heights.map((hgt, i) => (
        <span
          key={i}
          className="wave-bar w-[3px] rounded-full"
          style={{
            height: `${Math.round(hgt * 26)}px`,
            background: i % 3 === 2 ? "var(--violet)" : "var(--accent)",
            animationDelay: `${(i % 7) * 0.13}s`,
            opacity: 0.85,
          }}
        />
      ))}
    </div>
  );
}

/* ---------------- Boot sequence overlay ----------------
   The stages are real, not a timer pretending to load: restoring the
   workspace is local and completes on a short beat; the account, feed and
   fleet stages complete only when the first dashboard payload actually
   lands, fail honestly if the server can't be reached, and say so if the
   sync is merely slow. The progress bar counts completed stages. */

export type BootStatus = {
  ready: boolean;
  error: boolean;
  feedLive: boolean | null;
  pairs: number;
  agentsRunning: number;
  agentsTotal: number;
};

const BOOT_STAGES = [
  "Restoring your workspace",
  "Loading account & positions",
  "Syncing live prices",
  "Linking the agent fleet",
] as const;

export function BootOverlay({ onDone, status }: { onDone: () => void; status: BootStatus }) {
  const doneRef = useRef(onDone);
  doneRef.current = onDone;
  const jarvisImg = avatarImageForVariant("chief");
  const [done, setDone] = useState(0);
  const [leaving, setLeaving] = useState(false);
  const [slow, setSlow] = useState(false);

  // Stage 0 is local; stages 1–3 advance only once the first payload has
  // settled (ready or errored), then tick through quickly.
  useEffect(() => {
    if (done >= BOOT_STAGES.length) return;
    const cap = status.ready ? BOOT_STAGES.length : 1;
    if (done >= cap) return;
    const id = setTimeout(() => setDone((n) => Math.min(n + 1, cap)), done === 0 ? 340 : 220);
    return () => clearTimeout(id);
  }, [done, status.ready]);

  useEffect(() => {
    const id = setTimeout(() => setSlow(true), 6500);
    return () => clearTimeout(id);
  }, []);

  // All stages green → brief hold, fade out, hand over. On error we stay
  // put and let the user tap through to the app's own retry card.
  useEffect(() => {
    if (done < BOOT_STAGES.length || status.error) return;
    const a = setTimeout(() => setLeaving(true), 460);
    const b = setTimeout(() => doneRef.current(), 900);
    return () => { clearTimeout(a); clearTimeout(b); };
  }, [done, status.error]);

  useEffect(() => {
    const onKey = (e: KeyboardEvent) => { if (e.key === "Escape" || e.key === "Enter") doneRef.current(); };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, []);

  const pct = Math.round((done / BOOT_STAGES.length) * 100);
  const detail = (i: number): string => {
    if (!status.ready) return "";
    if (i === 2) return `${status.pairs} pairs · ${status.feedLive ? "LIVE" : "STALE"}`;
    if (i === 3) return `${status.agentsRunning} of ${status.agentsTotal} working`;
    return "";
  };

  return (
    <div
      className={`boot-shell fixed inset-0 z-[60] flex cursor-pointer items-center justify-center overflow-hidden bg-[#08080D] p-6 ${leaving ? "boot-shell-leaving" : ""}`}
      onClick={() => doneRef.current()}
      role="status"
      aria-label="JARVIS is starting up"
    >
      <div className="scanlines pointer-events-none absolute inset-0" aria-hidden="true" />
      <div className="orb-a absolute left-1/4 top-1/4 h-72 w-72 rounded-full" style={{ background: "radial-gradient(circle, rgba(139,92,246,0.20) 0%, transparent 65%)" }} aria-hidden="true" />
      <div className="orb-b absolute bottom-1/4 right-1/5 h-64 w-64 rounded-full" style={{ background: "radial-gradient(circle, rgba(20,241,149,0.07) 0%, transparent 65%)" }} aria-hidden="true" />
      <div className="relative w-full max-w-sm">
        <div className="mb-4 flex justify-center">
          <span className="core-pulse relative block h-[76px] w-[76px] overflow-hidden rounded-[22px] border border-[#AB9FF2]/50 bg-[#1B1B24]">
            {jarvisImg
              ? <img src={jarvisImg} alt="Jarvis" className="h-full w-full object-cover" />
              : <span className="flex h-full w-full items-center justify-center"><Sparkles size={34} className="text-[var(--accent)]" /></span>}
          </span>
        </div>
        <p className="grad-text mb-1 text-center font-sans text-[32px] font-black leading-none tracking-[0.28em]">JARVIS</p>
        <p className="mb-6 text-center font-mono text-[10px] tracking-[0.42em] text-[var(--dim)]">AI TRADING TERMINAL · v1.25.0</p>

        <div className="space-y-2.5" aria-live="polite">
          {BOOT_STAGES.map((label, i) => {
            const failed = status.error && i >= 1;
            const complete = !failed && i < done;
            const active = !failed && !status.error && i === done;
            return (
              <div key={label} className={`flex items-center gap-2.5 font-mono text-[12.5px] transition-opacity duration-300 ${complete || active ? "opacity-100" : "opacity-45"}`}>
                <span className={`flex h-5 w-5 shrink-0 items-center justify-center rounded-full border ${failed ? "border-[#fb4d6d]/50 bg-[#fb4d6d]/10" : complete ? "border-[#14F195]/40 bg-[#14F195]/10" : "border-white/15 bg-white/[0.04]"}`}>
                  {failed
                    ? <X size={11} className="text-[#fb4d6d]" />
                    : complete
                      ? <Check size={11} className="boot-check text-[#14F195]" />
                      : active
                        ? <Loader2 size={11} className="animate-spin text-[var(--accent)]" />
                        : <span className="h-1 w-1 rounded-full bg-white/30" />}
                </span>
                <span className={failed ? "text-[#ff8fa5]" : complete ? "text-[#E9E6FC]" : "text-[#B9B4D6]"}>{label}</span>
                {complete && detail(i) && <span className="ml-auto text-[11px] font-bold text-[var(--dim)]">{detail(i)}</span>}
                {active && <span className="ml-auto text-[11px] text-[var(--dim)]">syncing…</span>}
              </div>
            );
          })}
        </div>

        <div className="mt-6 flex items-center gap-3">
          <div className="h-1 flex-1 overflow-hidden rounded bg-[var(--surface2)]">
            <div
              className={`h-full rounded transition-[width] duration-300 ease-out ${status.error ? "bg-[#fb4d6d]" : ""}`}
              style={{ width: `${status.error ? 25 : pct}%`, background: status.error ? undefined : "linear-gradient(90deg, #AB9FF2, #14F195)" }}
            />
          </div>
          <span className="font-mono text-[11px] font-bold text-[var(--dim)]">{status.error ? "OFFLINE" : `${pct}%`}</span>
        </div>

        <p className="mt-5 min-h-4 text-center font-mono text-[10.5px] leading-relaxed tracking-[0.14em] text-[var(--dim)]">
          {status.error
            ? "COULDN'T REACH THE SERVER — TAP TO CONTINUE, THEN HIT RETRY"
            : done >= BOOT_STAGES.length
              ? "ALL SYSTEMS NOMINAL — WELCOME BACK"
              : slow && !status.ready
                ? "STILL SYNCING — THE LIVE FEED CAN TAKE A MOMENT. TAP TO ENTER ANYWAY"
                : "TAP TO SKIP"}
        </p>
      </div>
    </div>
  );
}
