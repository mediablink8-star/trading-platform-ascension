import { useCallback, useEffect, useState } from "react";

/* ------------------------------------------------------------------ */
/* App sounds — subtle, premium, and ONLY for real events              */
/*                                                                     */
/* A tiny WebAudio synth (no audio files, nothing downloaded): each    */
/* sound is a few soft sine / triangle tones with fast attacks and     */
/* exponential decays, mixed through one low master gain. The palette: */
/*                                                                     */
/*   tap      — a 50 ms tick for ordinary button taps                  */
/*   nav      — a soft low blip for tab / server navigation            */
/*   open     — two rising notes: a position really opened             */
/*   close    — two falling notes: a position really closed flat       */
/*   win      — a warm major arpeggio: a close settled in profit       */
/*   loss     — a quiet descending line: a close settled at a loss     */
/*   council  — a calm two-tone: a council decision was recorded       */
/*   veto     — a low firm thud: the Guardian / Vol Shield vetoed      */
/*   halt     — two low pulses + a settle: the kill switch engaged     */
/*   alert    — a soft double ping: risk breach / feed went stale      */
/*   success  — a gentle confirm for a completed user action           */
/*   error    — a low muted note for a failed user action              */
/*                                                                     */
/* Event sounds (open / close / win / loss / council / veto / halt /   */
/* alert) are called ONLY from the confirmed-event diffs in App.tsx    */
/* and meme.tsx — the same poll-to-poll row diffs that drive the       */
/* Phase 5 event banners — so a sound can never play for an event      */
/* the backend did not actually record. First load only seeds the      */
/* diff baseline, so history never replays as sound.                   */
/*                                                                     */
/* Restraint rules:                                                    */
/*  - One shared on/off preference (Settings, both servers),           */
/*    default ON, persisted on this device only.                       */
/*  - The AudioContext is created / resumed only after a real user     */
/*    gesture (browser autoplay rules); before that, plays are no-ops. */
/*  - Nothing plays while the page is hidden (background tab / app).   */
/*  - Tap / nav ticks are decorative: they are silenced when the       */
/*    device reports prefers-reduced-motion. Event sounds carry        */
/*    information (like the banner they accompany) and still play.     */
/*  - Per-sound rate limits stop chatter (e.g. council is capped       */
/*    to one chime per 12 s no matter how often the council sits).     */
/*  - Volumes are deliberately low (master gain 0.6, per-note peaks    */
/*    0.03–0.10) — felt more than heard. The hardware silent switch    */
/*    is a device / webview audio-session matter the web cannot read;  */
/*    the in-app toggle is the guaranteed off switch, one tap away.    */
/* ------------------------------------------------------------------ */

export type SoundName =
  | "tap" | "nav" | "open" | "close" | "win" | "loss"
  | "council" | "veto" | "halt" | "alert" | "success" | "error";

const KEY = "jarvis-sounds-v1";
const EVENT = "jarvis-sounds-change";

let enabledNow: boolean | null = null;
function storedEnabled(): boolean {
  if (enabledNow !== null) return enabledNow;
  try {
    enabledNow = localStorage.getItem(KEY) !== "off";
  } catch {
    enabledNow = true;
  }
  return enabledNow;
}

/* Shared hook (same shape as perf.ts useRenderMode): the Forex
   Settings toggle, the Meme Settings toggle and the engine itself
   all read / write the one preference and stay in sync. */
export function useSoundsEnabled(): [boolean, (on: boolean) => void] {
  const [on, setOnState] = useState<boolean>(() => storedEnabled());

  useEffect(() => {
    const onEvent = (e: Event) => setOnState((e as CustomEvent<boolean>).detail === true);
    const onStorage = (e: StorageEvent) => {
      if (e.key !== KEY) return;
      enabledNow = null;
      setOnState(storedEnabled());
    };
    window.addEventListener(EVENT, onEvent);
    window.addEventListener("storage", onStorage);
    return () => {
      window.removeEventListener(EVENT, onEvent);
      window.removeEventListener("storage", onStorage);
    };
  }, []);

  const setOn = useCallback((next: boolean) => {
    enabledNow = next;
    setOnState(next);
    try {
      localStorage.setItem(KEY, next ? "on" : "off");
    } catch {
      /* private mode etc. — the in-memory state still applies */
    }
    window.dispatchEvent(new CustomEvent(EVENT, { detail: next }));
  }, []);

  return [on, setOn];
}

/* ------------------------- synth engine ------------------------- */

type Note = {
  f: number;          // start frequency (Hz)
  f2?: number;        // optional glide target
  at: number;         // offset seconds from sound start
  d: number;          // duration seconds
  g: number;          // peak gain
  type?: OscillatorType;
};

const PALETTE: Record<SoundName, Note[]> = {
  tap: [{ f: 1320, at: 0, d: 0.05, g: 0.03 }],
  nav: [{ f: 840, f2: 660, at: 0, d: 0.09, g: 0.045 }],
  open: [
    { f: 660, at: 0, d: 0.14, g: 0.06 },
    { f: 990, at: 0.07, d: 0.2, g: 0.06 },
  ],
  close: [
    { f: 880, at: 0, d: 0.12, g: 0.05 },
    { f: 587.33, at: 0.07, d: 0.2, g: 0.05 },
  ],
  win: [
    { f: 523.25, at: 0, d: 0.24, g: 0.055, type: "triangle" },
    { f: 659.25, at: 0.06, d: 0.26, g: 0.055, type: "triangle" },
    { f: 783.99, at: 0.12, d: 0.34, g: 0.06, type: "triangle" },
  ],
  loss: [
    { f: 392, at: 0, d: 0.3, g: 0.05 },
    { f: 329.63, at: 0.08, d: 0.32, g: 0.05 },
    { f: 261.63, at: 0.16, d: 0.42, g: 0.05 },
  ],
  council: [
    { f: 587.33, at: 0, d: 0.2, g: 0.055 },
    { f: 880, at: 0.1, d: 0.3, g: 0.055 },
  ],
  veto: [
    { f: 196, f2: 130.81, at: 0, d: 0.3, g: 0.1 },
    { f: 98, at: 0, d: 0.18, g: 0.07 },
  ],
  halt: [
    { f: 220, at: 0, d: 0.15, g: 0.09, type: "triangle" },
    { f: 220, at: 0.22, d: 0.15, g: 0.09, type: "triangle" },
    { f: 174.61, at: 0.44, d: 0.34, g: 0.09, type: "triangle" },
  ],
  alert: [
    { f: 1046.5, at: 0, d: 0.12, g: 0.045 },
    { f: 1046.5, at: 0.18, d: 0.16, g: 0.045 },
  ],
  success: [
    { f: 783.99, at: 0, d: 0.14, g: 0.05 },
    { f: 1046.5, at: 0.06, d: 0.22, g: 0.05 },
  ],
  error: [{ f: 233.08, f2: 196, at: 0, d: 0.24, g: 0.055, type: "triangle" }],
};

/* Minimum milliseconds between two plays of the same sound. */
const MIN_GAP: Record<SoundName, number> = {
  tap: 90, nav: 220, open: 500, close: 500, win: 500, loss: 500,
  council: 12000, veto: 1500, halt: 1500, alert: 5000, success: 400, error: 400,
};
const DECORATIVE: ReadonlySet<SoundName> = new Set(["tap", "nav"]);

let ctx: AudioContext | null = null;
let master: GainNode | null = null;
let lastAny = 0;
const lastByName = new Map<SoundName, number>();

function ensureCtx(): AudioContext | null {
  try {
    if (typeof window === "undefined") return null;
    if (!ctx) {
      const AC = window.AudioContext
        ?? (window as unknown as { webkitAudioContext?: typeof AudioContext }).webkitAudioContext;
      if (!AC) return null;
      ctx = new AC();
      master = ctx.createGain();
      master.gain.value = 0.6;
      master.connect(ctx.destination);
    }
    if (ctx.state === "suspended" || (ctx.state as string) === "interrupted") {
      void ctx.resume().catch(() => { /* stays silent until a gesture lands */ });
    }
    return ctx;
  } catch {
    return null;
  }
}

function reducedMotion(): boolean {
  try {
    return window.matchMedia("(prefers-reduced-motion: reduce)").matches;
  } catch {
    return false;
  }
}

export function playSound(name: SoundName): void {
  try {
    if (!storedEnabled()) return;
    if (typeof document !== "undefined" && document.hidden) return;
    if (DECORATIVE.has(name) && reducedMotion()) return;
    const now = performance.now();
    if (now - lastAny < 60) return;
    if (now - (lastByName.get(name) ?? -Infinity) < MIN_GAP[name]) return;
    const ac = ensureCtx();
    if (!ac || !master || ac.state !== "running") return;
    lastAny = now;
    lastByName.set(name, now);
    const t0 = ac.currentTime + 0.01;
    for (const n of PALETTE[name]) {
      const osc = ac.createOscillator();
      const gain = ac.createGain();
      osc.type = n.type ?? "sine";
      osc.frequency.setValueAtTime(n.f, t0 + n.at);
      if (n.f2) osc.frequency.exponentialRampToValueAtTime(Math.max(30, n.f2), t0 + n.at + n.d);
      gain.gain.setValueAtTime(0, t0 + n.at);
      gain.gain.linearRampToValueAtTime(n.g, t0 + n.at + 0.012);
      gain.gain.exponentialRampToValueAtTime(0.0004, t0 + n.at + n.d);
      osc.connect(gain);
      gain.connect(master);
      osc.start(t0 + n.at);
      osc.stop(t0 + n.at + n.d + 0.05);
    }
  } catch {
    /* sound is a garnish, never a blocker */
  }
}

/* The Settings "sound check": the palette's signature sounds, played
   because the user explicitly asked to hear them — never an event. */
export function previewSounds(): void {
  playSound("tap");
  window.setTimeout(() => playSound("open"), 280);
  window.setTimeout(() => playSound("win"), 660);
  window.setTimeout(() => playSound("council"), 1180);
}

let installed = false;
/* Call once from the app shell: unlocks the AudioContext on the first
   real gesture (autoplay policy) and installs the delegated tap tick
   for ordinary buttons. Navigation surfaces opt out with
   `data-nav-region` — they play the nav blip through setTab /
   setServer instead, so a tab change is one sound, not two. */
export function installSoundEngine(): void {
  if (installed || typeof window === "undefined") return;
  installed = true;
  const unlock = () => { ensureCtx(); };
  window.addEventListener("pointerdown", unlock, { passive: true });
  window.addEventListener("keydown", unlock);
  document.addEventListener("click", (e) => {
    try {
      const el = e.target as Element | null;
      if (!el || typeof el.closest !== "function") return;
      if (el.closest("[data-nav-region]")) return;
      const hit = el.closest("button, a, [role='button'], [role='switch'], [role='tab']");
      if (!hit) return;
      if (hit instanceof HTMLButtonElement && hit.disabled) return;
      if (hit.getAttribute("aria-disabled") === "true") return;
      playSound("tap");
    } catch {
      /* never block a click over a sound */
    }
  });
}
