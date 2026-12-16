import { useEffect, useRef, useState, type ReactNode } from "react";

/* Phase 5 · UI & Animation Polish — shared motion primitives.
   Everything here is presentation only: it interpolates between two
   REAL values the server already returned, or flashes when a real
   value changes. It never invents an event — callers pass only
   confirmed backend state (a new position row, a settled trade, a
   recorded veto, the kill-switch flag). All motion is transform /
   opacity / colour, throttled by rAF, and fully disabled when the
   user prefers reduced motion or has Animations off (the caller
   passes `disabled`). */

export function prefersReducedMotion(): boolean {
  try {
    return typeof window !== "undefined" && window.matchMedia("(prefers-reduced-motion: reduce)").matches;
  } catch {
    return false;
  }
}

/* Smoothly count from the previous real value to the new one.
   Snaps instantly when disabled / reduced-motion, on first mount,
   or when the jump is implausibly large for a single poll (e.g. an
   account reset the user performed — that should read as a reset,
   not a long count). */
export function useAnimatedNumber(target: number, disabled = false, duration = 650): number {
  const [display, setDisplay] = useState(target);
  const fromRef = useRef(target);
  const rafRef = useRef(0);

  useEffect(() => {
    const from = fromRef.current;
    if (disabled || prefersReducedMotion() || from === target || !Number.isFinite(from) || !Number.isFinite(target)) {
      fromRef.current = target;
      setDisplay(target);
      return;
    }
    // Large structural jumps (reset / server switch) snap, small live
    // ticks (price-driven equity drift, a settlement) glide.
    if (Math.abs(target - from) > Math.max(500, Math.abs(from) * 0.25)) {
      fromRef.current = target;
      setDisplay(target);
      return;
    }
    const start = performance.now();
    const tick = (now: number) => {
      const t = Math.min(1, (now - start) / duration);
      const eased = 1 - Math.pow(1 - t, 3);
      const v = from + (target - from) * eased;
      setDisplay(v);
      if (t < 1) {
        rafRef.current = requestAnimationFrame(tick);
      } else {
        fromRef.current = target;
      }
    };
    cancelAnimationFrame(rafRef.current);
    rafRef.current = requestAnimationFrame(tick);
    return () => cancelAnimationFrame(rafRef.current);
  }, [target, disabled, duration]);

  return display;
}

/* A money figure that glides between real values and briefly tints
   in the direction of the change (green up / red down). The tint is
   a class the theme removes under reduced-motion / Animations-off. */
export function AnimatedMoney({
  value,
  format,
  disabled = false,
  className = "",
}: {
  value: number;
  format: (n: number) => string;
  disabled?: boolean;
  className?: string;
}) {
  const animated = useAnimatedNumber(value, disabled);
  const prevRef = useRef(value);
  const [flash, setFlash] = useState<"" | "pnl-flash-up" | "pnl-flash-down">("");

  useEffect(() => {
    const prev = prevRef.current;
    prevRef.current = value;
    if (disabled || prefersReducedMotion() || prev === value) return;
    setFlash(value > prev ? "pnl-flash-up" : "pnl-flash-down");
    const id = setTimeout(() => setFlash(""), 900);
    return () => clearTimeout(id);
  }, [value, disabled]);

  return (
    <span className={`anim-value ${flash} ${className}`}>{format(animated)}</span>
  );
}

/* A wrapper that flashes its contents when a numeric value changes —
   for P&L pills and floating figures that are not the hero number. */
export function PnlFlash({
  value,
  children,
  className = "",
}: {
  value: number;
  children: ReactNode;
  className?: string;
}) {
  const prevRef = useRef(value);
  const [flash, setFlash] = useState<"" | "pnl-flash-up" | "pnl-flash-down">("");
  useEffect(() => {
    const prev = prevRef.current;
    prevRef.current = value;
    if (prefersReducedMotion() || prev === value || Math.abs(value - prev) < 0.005) return;
    setFlash(value > prev ? "pnl-flash-up" : "pnl-flash-down");
    const id = setTimeout(() => setFlash(""), 900);
    return () => clearTimeout(id);
  }, [value]);
  return <span className={`anim-value ${flash} ${className}`}>{children}</span>;
}

/* ---------------- Confirmed-event feedback ----------------
   One notice at a time, derived ONLY from a diff of real rows
   between two polls. Kinds map to the Phase 5 brief: open, close
   (incl. partial exits, which arrive as a settled row while the
   position stays open in this book — labelled from the row itself),
   executed, veto, halt, alert. */

export type EventKind = "open" | "close" | "executed" | "veto" | "halt" | "alert";
export type EventNotice = { id: number; kind: EventKind; title: string; body?: string };

const EVENT_META: Record<EventKind, { label: string; cls: string }> = {
  open: { label: "POSITION OPENED", cls: "event-open" },
  close: { label: "POSITION CLOSED", cls: "event-close" },
  executed: { label: "EXECUTION CONFIRMED", cls: "event-executed" },
  veto: { label: "RISK VETO", cls: "event-veto" },
  halt: { label: "EMERGENCY HALT", cls: "event-halt" },
  alert: { label: "MARKET / RISK ALERT", cls: "event-alert" },
};

export function EventBanner({ notice, onDismiss }: { notice: EventNotice | null; onDismiss: () => void }) {
  if (!notice) return null;
  const meta = EVENT_META[notice.kind];
  return (
    <div
      className={`event-banner ${meta.cls} mt-3 flex items-start gap-2.5 rounded-2xl border px-3.5 py-3`}
      role="status"
      aria-live="polite"
    >
      <span className="event-dot mt-1.5 h-2 w-2 shrink-0 rounded-full" aria-hidden="true" />
      <span className="min-w-0 flex-1">
        <span className="block font-mono text-[9px] font-extrabold tracking-[0.18em] opacity-80">{meta.label} · CONFIRMED</span>
        <span className="mt-0.5 block text-[13px] font-bold leading-snug">{notice.title}</span>
        {notice.body && <span className="mt-0.5 block text-xs leading-relaxed opacity-75">{notice.body}</span>}
      </span>
      <button
        type="button"
        onClick={onDismiss}
        aria-label="Dismiss event notice"
        className="shrink-0 rounded-md px-1.5 py-0.5 text-xs font-bold opacity-60 hover:opacity-100"
      >
        ✕
      </button>
    </div>
  );
}

/* Hook: keep an auto-dismissing single notice. Callers call `show`
   only from a real-data diff effect, never on first load. */
export function useEventNotice(timeoutMs = 5200) {
  const [notice, setNotice] = useState<EventNotice | null>(null);
  const idRef = useRef(0);
  const timerRef = useRef<ReturnType<typeof setTimeout> | null>(null);

  const show = (kind: EventKind, title: string, body?: string) => {
    const id = ++idRef.current;
    setNotice({ id, kind, title, body });
    if (timerRef.current) clearTimeout(timerRef.current);
    timerRef.current = setTimeout(() => setNotice((n) => (n?.id === id ? null : n)), timeoutMs);
  };
  const dismiss = () => {
    if (timerRef.current) clearTimeout(timerRef.current);
    setNotice(null);
  };
  useEffect(() => () => { if (timerRef.current) clearTimeout(timerRef.current); }, []);
  return { notice, show, dismiss };
}
