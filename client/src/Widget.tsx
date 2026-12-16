// The real home-screen widgets for the Trading Platform.
//
// This is NOT the in-app preview card on Home and NOT a Chrome
// "Add to Home Screen" shortcut. The host renders this view
// (`#hatch_view=widget`) as a genuine home-screen widget: it lives on
// the phone's home screen beside other widgets, shows the account at a
// glance without opening the app, refreshes on the cadence declared in
// space.json (widgets[].refreshMinutes), and tapping it opens the
// platform. TWO widgets are declared in space.json, one per server —
// "account" (the Forex Trading Platform face below, reading the Forex
// dashboard) and "meme" (the Meme Server face, MemeGlance further
// down, reading only the meme dashboard) — and a host that lists both
// names the one it placed (`hatch_widget`). In practice the phone's
// widget picker offers ONE widget for this whole workspace (the
// Trading Platform entry), so placements arrive as "account" whatever
// the user intended; the per-placement server choice saved in the app
// (keyed by `hatch_instance`, resolved in `Widget()` below) is what
// lets one of those placements show the Meme Server. Each face reads
// the exact same live dashboard its server uses — equity, balance,
// floating P&L and open positions are never invented or cached in the
// widget itself.
//
// Design (v1.11 — the "beautiful widget" pass; alive pass on top):
// Jarvis himself is on the
// face — his real robot portrait with a pulsing halo and a live status
// dot — beside the full "Trading Platform" name at every size, so the
// widget reads as the fleet's chief reporting in, not a bare table of
// numbers. Equity is the hero figure, the cash BALANCE is its own
// labelled line (the two were conflated before), floating P&L keeps its
// level pill, an equity chart built from the real closed-trade balance
// path (starting balance → cumulative closed P&L → live equity, the
// same construction as the wallet hero and the office wall TV) shows at
// every size — previously it only appeared when the book was flat —
// and the per-trade P&L rows are kept at medium and large. The ONLINE
// state is animated: a pinging live dot, an expanding ring around
// Jarvis, and a pulsing end-dot on the chart, all driven by the fleet's
// real running state (paused / stopped / kill-switch states render
// dimmed and still, never faked as live).
//
// The face paints its own deep Phantom-style surface directly on the
// face element (violet-lit near-black gradients over the frame's dark
// surface), so the white text is measured — and reads — against the
// dark panel in both host colour schemes. Layout budgets are sized to
// the real boxes (small 168×168, medium 360×168, large 360×360, less
// the frame margins): the first audit of this design overflowed small
// and medium (name + six-figure equity side by side is wider than a
// small box), so each size now gets its own composed layout and every
// label is at least 11px, the widget minimum.
//
// Alive pass + snapshot honesty (this build): motion everywhere,
// always tied to real state — a rotating radar sweep + breathing
// glow on the chief's portrait while his fleet is really running,
// the crew portraits bobbing in stagger, a slow sheen across the
// face, the equity hero tweening between real values when a refresh
// lands a new one, the floating-P&L pill and each trade row flashing
// green / red in the direction the REAL figure just moved, the
// equity curve redrawing itself on new data, a cycling price tape
// of real pair / coin prices + day changes and a rotating activity
// line of real log lines (Forex) / real recorded votes, council
// calls and virality hits (Meme) on the large faces, the small
// face's status line rotating through the real top movers,
// equaliser bars beside PRICES LIVE, and pulsing NEW / FRESH badges
// only on trades and launches whose real timestamps are actually
// recent. Paused, stopped, stale or kill-switch states stay dimmed
// and still, and every loop honours prefers-reduced-motion.
//
// HOST REALITY — why the home screen itself does not move: the
// phone's widget host does NOT run this page live on the home
// screen. It photographs ONE still frame of the face and re-takes
// that photo on the refresh cadence (space.json refreshMinutes,
// ~5 minutes). A photograph cannot bob, sweep or tween, and each
// photo render starts fresh, so the change-flashes never fire in
// one either. All of the motion above is real, but it plays only
// where the page is genuinely live: the in-app widget preview and
// any live widget view. So the STILL FRAME is designed to carry
// the "alive" evidence on its own: the radar wedge is also drawn
// frozen (visible in every photo), the equaliser bars rest at
// varied heights, and every face stamps the real time its photo
// was taken ("Updated HH:MM" / "Snapshot HH:MM") — when that time
// changes, the home-screen widget HAS refreshed. A placed widget
// still showing an old face past two refresh cycles is holding a
// cached photo; removing and re-adding it forces a fresh one.

import { useQuery } from "@tanstack/react-query";
import { useEffect, useRef, useState, type ReactNode } from "react";
import { api, type ApiResponse } from "./api";
import { readWidgetKindFromLocation, widgetId, widgetInstance, widgetSize, type WidgetKind } from "./spaceTarget";
import { useWidgetSize, WidgetFrame } from "./widget-kit";
import jarvisImg from "./assets/avatar-jarvis.webp";
import analystImg from "./assets/avatar-analyst.webp";
import scannerImg from "./assets/avatar-scanner.webp";
import strategistImg from "./assets/avatar-strategist.webp";
import guardianImg from "./assets/avatar-guardian.webp";
import moonshotImg from "./assets/avatar-moonshot.webp";
import degenImg from "./assets/avatar-degen.webp";
import sniperImg from "./assets/avatar-sniper.webp";
import volshieldImg from "./assets/avatar-volshield.webp";
import { PairCoin } from "./pair";

type Dash = ApiResponse<typeof api, "getDashboard">;
type MemeDash = ApiResponse<typeof api, "getMemeDashboard">;

const GREEN = "#14F195";
const RED = "#FB4D6D";
const AMBER = "#FFB224";

const money = (n: number): string =>
  `${n < 0 ? "-" : ""}$${Math.abs(n).toLocaleString("en-US", { minimumFractionDigits: 2, maximumFractionDigits: 2 })}`;
const moneyCompact = (n: number): string => {
  const full = money(n);
  return full.length > 10
    ? `${n < 0 ? "-" : ""}$${Math.abs(Math.round(n)).toLocaleString("en-US")}`
    : full;
};
const signed = (n: number): string =>
  `${n >= 0 ? "+" : "-"}$${Math.abs(n).toLocaleString("en-US", { minimumFractionDigits: 2, maximumFractionDigits: 2 })}`;
const pnlCompact = (n: number): string =>
  `${n >= 0 ? "+" : "-"}$${Math.abs(n) % 1 === 0 ? Math.abs(n).toFixed(0) : Math.abs(n).toFixed(2)}`;

/** Widget-local animation + surface styles. The host photographs the
 *  widget, but a live render runs these animations, and the resting
 *  frame still reads "live" from the halo + dot treatment.
 *  Reduced-motion turns every loop off. */
const WIDGET_CSS = `
.tp-face{background:
  radial-gradient(420px 200px at 88% -10%, rgba(20,241,149,.13), transparent 58%),
  radial-gradient(520px 260px at 8% -16%, rgba(171,159,242,.28), transparent 62%),
  radial-gradient(300px 180px at 50% 118%, rgba(124,58,237,.15), transparent 60%),
  linear-gradient(165deg,#171726 0%,#0C0C14 55%,#08080D 100%);
  border-radius:22px;
  box-shadow:inset 0 0 0 1px rgba(255,255,255,.07), inset 0 1px 0 rgba(255,255,255,.06), 0 10px 26px -12px rgba(0,0,0,.6);}
@keyframes tp-ping{0%{transform:scale(.55);opacity:.9}100%{transform:scale(2.6);opacity:0}}
.tp-ping{animation:tp-ping 1.7s cubic-bezier(0,0,.2,1) infinite;}
@keyframes tp-halo{0%{transform:scale(.92);opacity:.75}100%{transform:scale(1.45);opacity:0}}
.tp-halo{animation:tp-halo 2.2s ease-out infinite;}
@keyframes tp-bob{0%,100%{transform:translateY(0)}50%{transform:translateY(-2.5px)}}
.tp-bob{animation:tp-bob 3s ease-in-out infinite;}
@keyframes tp-enddot{0%,100%{opacity:1}50%{opacity:.35}}
.tp-enddot{animation:tp-enddot 1.6s ease-in-out infinite;}
@keyframes tp-sweep{0%{transform:rotate(0deg)}100%{transform:rotate(360deg)}}
.tp-sweep{animation:tp-sweep 5.5s linear infinite;}
@keyframes tp-breathe{0%,100%{transform:scale(1)}50%{transform:scale(1.045)}}
.tp-breathe{animation:tp-breathe 3.2s ease-in-out infinite;}
@keyframes tp-sheen{0%{transform:translateX(-130%) skewX(-14deg)}55%,100%{transform:translateX(240%) skewX(-14deg)}}
.tp-sheen{animation:tp-sheen 6.5s ease-in-out infinite;}
@keyframes tp-drawline{0%{stroke-dashoffset:100}100%{stroke-dashoffset:0}}
.tp-drawline{stroke-dasharray:100;animation:tp-drawline 1.5s ease-out both;}
@keyframes tp-areafade{0%{opacity:0}100%{opacity:1}}
.tp-areafade{animation:tp-areafade 1.2s ease-out both;}
@keyframes tp-fadeup{0%{opacity:0;transform:translateY(5px)}100%{opacity:1;transform:translateY(0)}}
.tp-fadeup{animation:tp-fadeup .55s ease-out both;}
@keyframes tp-marquee{0%{transform:translateX(0)}100%{transform:translateX(-50%)}}
.tp-marquee{animation:tp-marquee 30s linear infinite;}
@keyframes tp-eqbar{0%,100%{transform:scaleY(.35)}50%{transform:scaleY(1)}}
.tp-eqbar{transform-origin:center bottom;animation:tp-eqbar 1.1s ease-in-out infinite;}
@keyframes tp-rowup{0%{background:rgba(20,241,149,.20)}100%{background:transparent}}
.tp-rowup{animation:tp-rowup 1.5s ease-out both;border-radius:8px;}
@keyframes tp-rowdown{0%{background:rgba(251,77,109,.20)}100%{background:transparent}}
.tp-rowdown{animation:tp-rowdown 1.5s ease-out both;border-radius:8px;}
@keyframes tp-newpulse{0%,100%{opacity:1;transform:scale(1)}50%{opacity:.55;transform:scale(.92)}}
.tp-newpulse{animation:tp-newpulse 1.3s ease-in-out infinite;}
@keyframes tp-numflash{0%{filter:brightness(1.7)}100%{filter:brightness(1)}}
.tp-numflash-up{animation:tp-numflash 1.1s ease-out both;color:#14F195 !important;}
.tp-numflash-down{animation:tp-numflash 1.1s ease-out both;color:#FB4D6D !important;}
@keyframes tp-shimmer{0%{background-position:-320px 0}100%{background-position:320px 0}}
.tp-shimmer{background:linear-gradient(100deg,rgba(255,255,255,.06) 40%,rgba(255,255,255,.16) 50%,rgba(255,255,255,.06) 60%);background-size:320px 100%;animation:tp-shimmer 1.6s linear infinite;border-radius:8px;}
.mm-face{background:
  radial-gradient(420px 200px at 88% -10%, rgba(20,241,149,.20), transparent 58%),
  radial-gradient(520px 260px at 8% -16%, rgba(255,164,9,.18), transparent 60%),
  radial-gradient(300px 180px at 50% 118%, rgba(162,89,217,.20), transparent 60%),
  linear-gradient(165deg,#14201A 0%,#0B100E 55%,#070A08 100%);
  border-radius:22px;
  box-shadow:inset 0 0 0 1px rgba(255,255,255,.07), inset 0 1px 0 rgba(255,255,255,.06), 0 10px 26px -12px rgba(0,0,0,.6);}
@media (prefers-reduced-motion: reduce){
  .tp-ping,.tp-halo,.tp-bob,.tp-enddot,.tp-sweep,.tp-breathe,.tp-sheen,.tp-drawline,.tp-areafade,.tp-fadeup,.tp-marquee,.tp-eqbar,.tp-rowup,.tp-rowdown,.tp-newpulse,.tp-numflash-up,.tp-numflash-down,.tp-shimmer{animation:none !important}
}
`;

/** The time THIS render happened, captured once at mount and never
 *  re-read. On the home screen each refresh is a fresh render the
 *  host photographs, so this stamp is the photo's own timestamp —
 *  the visible proof a refresh landed. In a live view it is simply
 *  when the face was opened. Viewer-local time. */
function useSnapshotClock(): string {
  const [stamp] = useState(() => {
    const now = new Date();
    return `${String(now.getHours()).padStart(2, "0")}:${String(now.getMinutes()).padStart(2, "0")}`;
  });
  return stamp;
}

/** True when the viewer asked for reduced motion — JS-driven tweens
 *  and cycling lines snap / hold still to match the CSS above. */
function prefersReducedMotion(): boolean {
  return typeof window !== "undefined" && typeof window.matchMedia === "function"
    && window.matchMedia("(prefers-reduced-motion: reduce)").matches;
}

/** Tweens a displayed number from its previous REAL value to the new
 *  real value when a refresh lands a different figure — the endpoints
 *  are always actual account values, never invented ones. Snaps
 *  instantly under reduced motion. */
function useTweenedNumber(value: number, durationMs = 750): number {
  const [display, setDisplay] = useState(value);
  const fromRef = useRef(value);
  const rafRef = useRef(0);
  useEffect(() => {
    const from = fromRef.current;
    if (from === value || prefersReducedMotion()) {
      fromRef.current = value;
      setDisplay(value);
      return;
    }
    const start = performance.now();
    const step = (now: number) => {
      const t = Math.min(1, (now - start) / durationMs);
      const eased = 1 - Math.pow(1 - t, 3);
      const current = from + (value - from) * eased;
      setDisplay(current);
      if (t < 1) {
        rafRef.current = requestAnimationFrame(step);
      } else {
        fromRef.current = value;
      }
    };
    rafRef.current = requestAnimationFrame(step);
    return () => cancelAnimationFrame(rafRef.current);
  }, [value, durationMs]);
  return display;
}

/** "up" / "down" for ~1.4s after a real value changes direction —
 *  drives the brief colour flash on P&L figures and trade rows.
 *  The first render never flashes (no change has happened yet). */
function useFlashDir(value: number): "up" | "down" | null {
  const [dir, setDir] = useState<"up" | "down" | null>(null);
  const prevRef = useRef(value);
  const firstRef = useRef(true);
  useEffect(() => {
    if (firstRef.current) {
      firstRef.current = false;
      prevRef.current = value;
      return;
    }
    if (value === prevRef.current) return;
    const d = value > prevRef.current ? "up" : "down";
    prevRef.current = value;
    setDir(d);
    const t = setTimeout(() => setDir(null), 1500);
    return () => clearTimeout(t);
  }, [value]);
  return dir;
}

/** Cycles an index through `length` items on an interval — the
 *  rotating activity / mover lines. Holds at 0 under reduced motion
 *  or with fewer than 2 items. */
function useCycleIndex(length: number, ms = 3400): number {
  const [idx, setIdx] = useState(0);
  useEffect(() => {
    if (length < 2 || prefersReducedMotion()) {
      setIdx(0);
      return;
    }
    const t = setInterval(() => setIdx((i) => (i + 1) % length), ms);
    return () => clearInterval(t);
  }, [length, ms]);
  return length > 0 ? idx % length : 0;
}

/** Three tiny equaliser bars that dance while a price feed is live —
 *  the "data is flowing" tell beside PRICES LIVE. Their RESTING
 *  heights differ (5 / 9 / 7) so a still photo of the face — which
 *  is all the home screen ever shows — still reads as a live
 *  equaliser instead of three identical ticks. */
function EqBars({ color }: { color: string }) {
  const heights = [5, 9, 7];
  return (
    <span aria-hidden="true" style={{ display: "inline-flex", alignItems: "flex-end", gap: 2, height: 9, flex: "none" }}>
      {[0, 1, 2].map((i) => (
        <span
          key={i}
          className="tp-eqbar"
          style={{ width: 3, height: heights[i] ?? 9, borderRadius: 2, background: color, animationDelay: `${i * 0.18}s`, animationDuration: `${1 + i * 0.13}s` }}
        />
      ))}
    </span>
  );
}

/** A slow light sheen that sweeps the face while the fleet is live —
 *  pure surface life, clipped by the face's own radius. */
function Sheen() {
  return (
    <span
      aria-hidden="true"
      style={{ position: "absolute", inset: 0, overflow: "hidden", borderRadius: 22, pointerEvents: "none" }}
    >
      <span
        className="tp-sheen"
        style={{
          position: "absolute", top: "-20%", bottom: "-20%", left: 0, width: "38%",
          background: "linear-gradient(90deg, transparent, rgba(255,255,255,.055), transparent)",
        }}
      />
    </span>
  );
}

/** The live price tape: real market rows (pair / coin, live price,
 *  real day change) on the large face, two at a time, cycling with
 *  a fade so every figure stays inside the widget box — a scrolling
 *  track would park most of its items outside the frame. Every
 *  figure is the dashboard's own. When the fleet is not live the
 *  tape holds on the first page, still. */
function TickerTape({ items, live }: { items: { label: string; price: string; changePct: number }[]; live: boolean }) {
  const pages = Math.ceil(items.length / 2);
  const idx = useCycleIndex(live ? pages : 1, 3000);
  if (items.length === 0) return null;
  const shown = items.slice(idx * 2, idx * 2 + 2);
  return (
    <div
      aria-hidden="true"
      style={{
        overflow: "hidden", flex: "none", borderRadius: 10, padding: "3px 2px",
        background: "rgba(255,255,255,.035)",
        boxShadow: "inset 0 0 0 1px rgba(255,255,255,.06)",
      }}
    >
      <div key={idx} className="tp-fadeup" style={{ display: "flex", alignItems: "center", justifyContent: "space-between", gap: 4 }}>
        {shown.map((it) => {
          const up = it.changePct >= 0;
          const c = up ? GREEN : RED;
          return (
            <span key={it.label} style={{ display: "inline-flex", alignItems: "center", gap: 5, fontSize: 11, lineHeight: 1.4, whiteSpace: "nowrap", minWidth: 0 }}>
              <span style={{ fontWeight: 800, color: "#F2F2F7", letterSpacing: ".02em" }}>{it.label}</span>
              <span style={{ color: "rgba(255,255,255,.65)", fontVariantNumeric: "tabular-nums" }}>{it.price}</span>
              <span style={{ color: c, fontWeight: 700, fontVariantNumeric: "tabular-nums" }}>
                {up ? "▲" : "▼"} {Math.abs(it.changePct).toFixed(2)}%
              </span>
            </span>
          );
        })}
      </div>
    </div>
  );
}

/** One rotating line of REAL recent activity (latest log lines on
 *  Forex, latest recorded AI votes / council calls on Meme), fading
 *  up as each new item takes the slot. */
function ActivityLine({ items, color, live }: { items: string[]; color: string; live: boolean }) {
  const idx = useCycleIndex(live ? items.length : 1);
  const raw = items[idx];
  if (!raw) return null;
  // Truncated in code, not by CSS ellipsis: the line's box then always
  // matches its text exactly, with the cut shown honestly as "…".
  const current = raw.length > 50 ? `${raw.slice(0, 49).trimEnd()}…` : raw;
  return (
    <span style={{ display: "flex", alignItems: "center", gap: 6, fontSize: 11.5, color: "rgba(255,255,255,.72)", minWidth: 0, flex: "none" }}>
      {live ? <LiveDot color={color} size={6} /> : <span aria-hidden="true" style={{ width: 6, height: 6, borderRadius: 999, background: color, flex: "none" }} />}
      <span key={idx} className={live ? "tp-fadeup" : undefined} style={{ whiteSpace: "nowrap", minWidth: 0 }}>
        {current}
      </span>
    </span>
  );
}

/** Jarvis's portrait with its online halo: an expanding ring + a pinging
 *  status dot while he is actually running; dimmed and still otherwise. */
function JarvisFace({ size, online, dimmed }: { size: number; online: boolean; dimmed: boolean }) {
  const dot = Math.max(9, Math.round(size * 0.26));
  return (
    <span
      className={online ? "tp-bob" : undefined}
      style={{ position: "relative", display: "inline-flex", flex: "none", width: size, height: size }}
      role="img"
      aria-label={online ? "Jarvis, online and working" : "Jarvis"}
    >
      {online ? (
        <>
          <span
            aria-hidden="true"
            className="tp-halo"
            style={{
              position: "absolute",
              inset: -3,
              borderRadius: Math.round(size * 0.36) + 3,
              border: `2px solid ${GREEN}`,
              pointerEvents: "none",
            }}
          />
          <span
            aria-hidden="true"
            className="tp-sweep"
            style={{
              position: "absolute",
              inset: -6,
              borderRadius: 999,
              background: `conic-gradient(from 0deg, transparent 0deg, transparent 265deg, rgba(20,241,149,.55) 325deg, transparent 360deg)`,
              pointerEvents: "none",
            }}
          />
          {/* Frozen wedge: the same radar sector held still, so a
              photographed frame (all the home screen shows) always
              carries the sweep — the rotating copy alone would be
              invisible or caught mid-turn in a still photo. */}
          <span
            aria-hidden="true"
            style={{
              position: "absolute",
              inset: -6,
              borderRadius: 999,
              transform: "rotate(-38deg)",
              background: `conic-gradient(from 0deg, transparent 0deg, transparent 282deg, rgba(20,241,149,.38) 330deg, transparent 360deg)`,
              pointerEvents: "none",
            }}
          />
        </>
      ) : null}
      <span
        className={online ? "tp-breathe" : undefined}
        style={{
          display: "block",
          width: size,
          height: size,
          borderRadius: Math.round(size * 0.32),
          overflow: "hidden",
          background: "#0B0B14",
          boxShadow: online
            ? `0 0 0 1.5px rgba(20,241,149,.55), 0 0 18px rgba(20,241,149,.35), 0 6px 16px rgba(0,0,0,.5)`
            : "0 0 0 1px rgba(255,255,255,.22), 0 6px 16px rgba(0,0,0,.5)",
        }}
      >
        <img
          src={jarvisImg}
          alt=""
          width={size}
          height={size}
          draggable={false}
          style={{
            display: "block",
            width: "100%",
            height: "100%",
            objectFit: "cover",
            objectPosition: "50% 38%",
            filter: dimmed ? "saturate(.35) brightness(.7)" : undefined,
          }}
        />
      </span>
      <span
        aria-hidden="true"
        style={{
          position: "absolute",
          right: -2,
          bottom: -2,
          width: dot,
          height: dot,
          borderRadius: 999,
          background: online ? GREEN : dimmed ? "#6B7280" : AMBER,
          border: "2px solid #0C0C14",
          boxShadow: online ? `0 0 8px ${GREEN}` : undefined,
        }}
      />
    </span>
  );
}

/** A live dot with an expanding ping ring — the "we're online" tell. */
function LiveDot({ color, size = 8 }: { color: string; size?: number }) {
  return (
    <span aria-hidden="true" style={{ position: "relative", display: "inline-flex", flex: "none", width: size, height: size }}>
      <span className="tp-ping" style={{ position: "absolute", inset: 0, borderRadius: 999, background: color }} />
      <span style={{ position: "relative", width: size, height: size, borderRadius: 999, background: color, boxShadow: `0 0 7px ${color}` }} />
    </span>
  );
}

/** The equity chart: a filled sparkline from the real balance path with
 *  a glowing line and a pulsing end dot at the live equity. */
function EquityChart({ points, height, id }: { points: readonly number[]; height: number; id: string }) {
  if (points.length < 2) return null;
  const first = points[0] ?? 0;
  const last = points[points.length - 1] ?? first;
  const up = last >= first;
  const stroke = up ? GREEN : RED;
  const low = Math.min(...points);
  const span = Math.max(...points) - low || 1;
  const step = 100 / (points.length - 1);
  const coords = points.map((p, i) => ({
    x: i * step,
    y: 34 - ((p - low) / span) * 30,
  }));
  const line = coords.map((c, i) => `${i === 0 ? "M" : "L"}${c.x.toFixed(2)} ${c.y.toFixed(2)}`).join(" ");
  const end = coords[coords.length - 1];
  // Remount key: a fresh data path replays the draw-in, so a refresh
  // visibly redraws the curve instead of silently swapping it.
  const drawKey = points.map((p) => p.toFixed(2)).join(",");
  return (
    <div style={{ position: "relative", height, flex: "none" }} aria-hidden="true">
      <svg key={drawKey} viewBox="0 0 100 38" preserveAspectRatio="none" style={{ display: "block", width: "100%", height: "100%", overflow: "visible" }}>
        <defs>
          <linearGradient id={id} x1="0" y1="0" x2="0" y2="1">
            <stop offset="0%" stopColor={stroke} stopOpacity="0.32" />
            <stop offset="100%" stopColor={stroke} stopOpacity="0.01" />
          </linearGradient>
        </defs>
        <path className="tp-areafade" d={`${line} L100 38 L0 38 Z`} fill={`url(#${id})`} stroke="none" />
        <path
          className="tp-drawline"
          pathLength={100}
          d={line}
          fill="none"
          stroke={stroke}
          strokeWidth="2"
          strokeLinecap="round"
          strokeLinejoin="round"
          vectorEffect="non-scaling-stroke"
          style={{ filter: `drop-shadow(0 0 5px ${stroke}66)` }}
        />
      </svg>
      {end ? (
        <span
          className="tp-enddot"
          style={{
            position: "absolute",
            left: `calc(${end.x}% - 3.5px)`,
            top: `calc(${(end.y / 38) * 100}% - 3.5px)`,
            width: 7,
            height: 7,
            borderRadius: 999,
            background: stroke,
            boxShadow: `0 0 9px ${stroke}, 0 0 0 2px rgba(8,8,13,.65)`,
          }}
        />
      ) : null}
    </div>
  );
}

/** True when an ISO timestamp is within the last `mins` minutes —
 *  drives the pulsing NEW badge on genuinely fresh trades only. */
function isFresh(iso: string | null | undefined, mins: number): boolean {
  if (!iso) return false;
  const t = new Date(iso).getTime();
  return Number.isFinite(t) && Date.now() - t >= 0 && Date.now() - t < mins * 60_000;
}

function TradeRow({ pair, direction, pnl, lots, showLots, fontSize, pad = 3, openedAt }: { pair: string; direction: string; pnl: number; lots: number; showLots?: boolean; fontSize: number; pad?: number; openedAt?: string }) {
  const buy = direction.toLowerCase() === "buy";
  const flash = useFlashDir(pnl);
  const fresh = isFresh(openedAt, 20);
  return (
    <div className={flash === "up" ? "tp-rowup" : flash === "down" ? "tp-rowdown" : undefined} style={{ display: "flex", alignItems: "center", gap: 6, minWidth: 0, padding: `${pad}px 2px`, borderTop: "1px solid rgba(255,255,255,.07)", fontSize, lineHeight: 1.3 }}>
      <PairCoin pair={pair} size={17} bare />
      <span style={{ fontWeight: 800, letterSpacing: ".02em", color: buy ? GREEN : RED, flex: "none" }}>
        {buy ? "BUY" : "SELL"}
      </span>
      <span style={{ flex: "1 1 0", minWidth: 0, overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap", fontWeight: 600, color: "#F2F2F7" }}>
        {pair}
        {fresh ? <span className="tp-newpulse" style={{ display: "inline-block", color: GREEN, fontWeight: 800, fontSize: 9.5, letterSpacing: ".04em" }}>{" · NEW"}</span> : null}
        {showLots ? <span style={{ color: "rgba(255,255,255,.55)", fontWeight: 500 }}>{` · ${lots.toFixed(2)} lots`}</span> : null}
      </span>
      <span style={{ flex: "none", fontWeight: 800, fontVariantNumeric: "tabular-nums", color: pnl >= 0 ? GREEN : RED }}>
        {pnlCompact(pnl)}
      </span>
    </div>
  );
}

/** The tiny fleet stack: the other four robots, mini portraits beside
 *  Jarvis in the large face — the whole crew, not just the chief. */
function FleetStack({ online }: { online: boolean }) {
  const imgs = [analystImg, scannerImg, strategistImg, guardianImg];
  const labels = ["Analyst", "Scanner", "Strategist", "Guardian"];
  return (
    <span style={{ display: "inline-flex", alignItems: "center", flex: "none" }} aria-hidden="true">
      {imgs.map((src, i) => (
        <img
          key={labels[i] ?? i}
          src={src}
          alt=""
          width={19}
          height={19}
          draggable={false}
          className={online ? "tp-bob" : undefined}
          style={{
            width: 19,
            height: 19,
            borderRadius: 6,
            objectFit: "cover",
            objectPosition: "50% 38%",
            marginLeft: i === 0 ? 0 : -6,
            boxShadow: "0 0 0 1.5px #10101A",
            filter: online ? undefined : "saturate(.4) brightness(.75)",
            animationDelay: `${i * 0.45}s`,
            animationDuration: "3.4s",
          }}
        />
      ))}
    </span>
  );
}

/** The loaded widget face. Split out from `Widget` so it can read the
 *  size of its box from the WidgetFrame context. */
function AccountGlance({ d }: { d: Dash }) {
  const size = useWidgetSize();
  const compact = size === "small" || size === "watch" || size === "watch_round";
  const large = size === "large";

  const acct = d.account;
  const floating = acct.floatingPnl;
  const floatColor = floating > 0 ? GREEN : floating < 0 ? RED : "rgba(255,255,255,.8)";

  const jarvis = d.agents.find((a) => a.name.toLowerCase().includes("jarvis")) ?? d.agents[0];
  const running = d.agents.filter((a) => a.status === "running").length;
  const jarvisOnline = !acct.killSwitch && jarvis?.status === "running";
  const fleetOnline = !acct.killSwitch && running > 0;
  const online = jarvisOnline || fleetOnline;
  const statusText = acct.killSwitch
    ? "KILL SWITCH ON"
    : jarvisOnline
      ? "JARVIS ONLINE"
      : fleetOnline
        ? "FLEET ONLINE"
        : "FLEET PAUSED";
  const statusColor = acct.killSwitch ? RED : online ? GREEN : AMBER;

  // ——— Alive layer (Forex): every motion below is driven by this
  // dashboard's own real figures — tweened equity between real
  // refreshes, a flash when the real floating P&L moves, the real
  // top movers, the real price tape and the fleet's real log lines.
  // The stamp is this photo's own time — see useSnapshotClock.
  const stamp = useSnapshotClock();
  const equityShown = useTweenedNumber(acct.equity);
  const floatFlash = useFlashDir(floating);
  const movers = [...d.market]
    .sort((a, b) => Math.abs(b.changePct) - Math.abs(a.changePct))
    .slice(0, 3)
    .map((m) => ({
      text: `${m.changePct >= 0 ? "▲" : "▼"} ${m.pair} ${m.changePct >= 0 ? "+" : ""}${m.changePct.toFixed(2)}%`,
      color: m.changePct >= 0 ? GREEN : RED,
    }));
  const smallItems = [{ text: statusText, color: statusColor }, ...movers];
  const smallIdx = useCycleIndex(online ? smallItems.length : 1, 4000);
  const smallShown = smallItems[smallIdx] ?? smallItems[0] ?? { text: statusText, color: statusColor };
  const activityItems = d.logs.slice(0, 4).map((l) => `${l.agentName} · ${l.message}`);
  const mediumItems = [`Jarvis · ${running} of ${d.agents.length} agents working`, ...activityItems.slice(0, 2)];
  const mediumIdx = useCycleIndex(online ? mediumItems.length : 1, 4000);
  const mediumShown = mediumItems[mediumIdx] ?? mediumItems[0] ?? "";
  const tapeItems = d.market.map((m) => ({
    label: m.pair,
    price: m.bid.toFixed(m.decimals),
    changePct: m.changePct,
  }));

  // Equity trend from the real closed-trade balance path, ending at the
  // live equity — the same construction the wallet hero and wall TV use.
  const trend: number[] = (() => {
    const pts = [acct.startingBalance];
    let acc = acct.startingBalance;
    for (const t of [...d.closedTrades].reverse()) {
      acc += t.pnl;
      pts.push(acc);
    }
    pts.push(acct.equity);
    return pts.length >= 2 ? pts : [];
  })();

  const statusPill = (
    <span
      style={{
        display: "inline-flex",
        alignItems: "center",
        gap: 6,
        padding: "3px 8px",
        borderRadius: 999,
        background: `color-mix(in srgb, ${statusColor} 16%, transparent)`,
        boxShadow: `inset 0 0 0 1px color-mix(in srgb, ${statusColor} 45%, transparent)`,
        color: statusColor,
        fontSize: 11,
        lineHeight: 1.3,
        fontWeight: 800,
        letterSpacing: ".04em",
        whiteSpace: "nowrap",
        flex: "none",
      }}
    >
      {online ? <LiveDot color={statusColor} size={7} /> : <span aria-hidden="true" style={{ width: 7, height: 7, borderRadius: 999, background: statusColor, flex: "none" }} />}
      {statusText}
    </span>
  );

  const floatPill = (fontSize: number) => (
    <span
      className={floatFlash ? `tp-numflash-${floatFlash}` : undefined}
      style={{
        display: "inline-flex",
        padding: "3px 9px",
        borderRadius: 999,
        background: `color-mix(in srgb, ${floatColor} 15%, transparent)`,
        color: floatColor,
        fontSize,
        lineHeight: 1.3,
        fontWeight: 700,
        fontVariantNumeric: "tabular-nums",
        whiteSpace: "nowrap",
      }}
    >
      {signed(floating)} floating
    </span>
  );

  /* ————— Small / watch (168 wide, ~122px of usable text width and
         ~128px of height): the name gets its own line so it never
         truncates, Jarvis + the ONLINE word share a row (his portrait
         already carries the pulsing dot, so no second dot competes
         for width), and the equity label + open count give way — the
         hero figure, floating pill, balance and chart all stay.
         The hero ALWAYS shows the full money() value including cents
         (e.g. $100,200.26) — never the rounded moneyCompact() form —
         and its font steps down with length so the complete figure
         fits the ~122px text width: 11 chars at 19px, longer values
         smaller still. ————— */
  if (compact) {
    const equityText = money(equityShown);
    const equityFontSize = equityText.length <= 10 ? 22 : equityText.length === 11 ? 19 : equityText.length === 12 ? 17.5 : 16;
    return (
      <div
        className="tp-face"
        style={{ position: "relative", display: "flex", flexDirection: "column", flex: "1 1 0", minHeight: 0, padding: "6px 8px", justifyContent: "center", gap: 3, color: "#F2F2F7" }}
      >
        {online ? <Sheen /> : null}
        <span style={{ fontSize: 13, fontWeight: 800, letterSpacing: "-.01em", whiteSpace: "nowrap" }}>Trading Platform</span>
        <div style={{ display: "flex", alignItems: "center", gap: 6, minWidth: 0 }}>
          <JarvisFace size={24} online={online} dimmed={!online} />
          <span key={smallIdx} className="tp-fadeup" style={{ fontSize: 11, fontWeight: 800, letterSpacing: ".02em", color: smallShown.color, whiteSpace: "nowrap", overflow: "hidden", textOverflow: "ellipsis", minWidth: 0 }}>
            {smallShown.text}
          </span>
        </div>
        <span style={{ fontSize: equityFontSize, lineHeight: 1.05, fontWeight: 800, letterSpacing: "-.03em", fontVariantNumeric: "tabular-nums", textShadow: "0 2px 16px rgba(171,159,242,.35)", whiteSpace: "nowrap" }}>
          {equityText}
        </span>
        <div>{floatPill(12)}</div>
        <span style={{ fontSize: 11.5, lineHeight: 1.3, color: "rgba(255,255,255,.65)", fontVariantNumeric: "tabular-nums", whiteSpace: "nowrap" }}>
          Balance <span style={{ color: "#F2F2F7", fontWeight: 700 }}>{money(acct.balance)}</span>
        </span>
        <span style={{ fontSize: 11, lineHeight: 1.25, color: "rgba(255,255,255,.45)", fontVariantNumeric: "tabular-nums", whiteSpace: "nowrap" }}>
          Updated {stamp} · ~5 min
        </span>
        <EquityChart points={trend} height={12} id="tp-chart-small" />
      </div>
    );
  }

  /* ————— Medium (360×168): header row (Jarvis, name, pill), the
         agents-working line on its OWN row indented past the avatar
         so the halo never touches it, then equity / balance / chart
         on the left and the live trades on the right. ————— */
  if (!large) {
    return (
      <div
        className="tp-face"
        style={{ position: "relative", display: "flex", flexDirection: "column", flex: "1 1 0", minHeight: 0, padding: "7px 12px", gap: 3, color: "#F2F2F7" }}
      >
        {online ? <Sheen /> : null}
        <div style={{ display: "flex", alignItems: "center", gap: 9, minWidth: 0 }}>
          <JarvisFace size={30} online={online} dimmed={!online} />
          <span style={{ fontSize: 14, fontWeight: 800, letterSpacing: "-.01em", whiteSpace: "nowrap", flex: "1 1 0", minWidth: 0 }}>Trading Platform</span>
          {statusPill}
        </div>
        <div style={{ display: "flex", alignItems: "center", gap: 8, paddingLeft: 39, minWidth: 0 }}>
          <span style={{ fontSize: 11, color: "rgba(255,255,255,.6)", whiteSpace: "nowrap", overflow: "hidden", textOverflow: "ellipsis", minWidth: 0, flex: "1 1 0" }}>
            <span key={mediumIdx} className="tp-fadeup" style={{ display: "inline-block", maxWidth: "100%", overflow: "hidden", textOverflow: "ellipsis", verticalAlign: "bottom" }}>
              {mediumShown}
            </span>
          </span>
          <span style={{ fontSize: 11, color: "rgba(255,255,255,.45)", fontVariantNumeric: "tabular-nums", whiteSpace: "nowrap", flex: "none" }}>
            Updated {stamp}
          </span>
        </div>
        <div style={{ display: "flex", gap: 14, flex: "1 1 0", minHeight: 0 }}>
          <div style={{ display: "flex", flexDirection: "column", flex: "1.02 1 0", minWidth: 0, justifyContent: "flex-end", gap: 1 }}>
            <span style={{ fontSize: 22, lineHeight: 1.08, fontWeight: 800, letterSpacing: "-.02em", fontVariantNumeric: "tabular-nums", textShadow: "0 2px 16px rgba(171,159,242,.35)", whiteSpace: "nowrap" }}>
              {money(equityShown)}
            </span>
            <span className={floatFlash ? `tp-numflash-${floatFlash}` : undefined} style={{ fontSize: 12.5, fontWeight: 700, color: floatColor, fontVariantNumeric: "tabular-nums", whiteSpace: "nowrap" }}>
              {signed(floating)} floating
            </span>
            <span style={{ fontSize: 11.5, color: "rgba(255,255,255,.65)", fontVariantNumeric: "tabular-nums", whiteSpace: "nowrap" }}>
              Balance <span style={{ color: "#F2F2F7", fontWeight: 700 }}>{moneyCompact(acct.balance)}</span>
            </span>
            <div style={{ marginTop: 2 }}>
              <EquityChart points={trend} height={14} id="tp-chart-medium" />
            </div>
          </div>
          <div style={{ display: "flex", flexDirection: "column", flex: "1 1 0", minWidth: 0, justifyContent: "flex-end" }}>
            {d.openPositions.length > 0 ? (
              <div>
                {d.openPositions.slice(0, 4).map((p) => (
                  <TradeRow key={p.id} pair={p.pair} direction={p.direction} pnl={p.pnl} lots={p.lotSize} fontSize={11} pad={2} openedAt={p.openedAt} />
                ))}
              </div>
            ) : (
              <div style={{ display: "flex", flexDirection: "column", gap: 3 }}>
                <span style={{ fontSize: 12.5, fontWeight: 700, color: "rgba(255,255,255,.85)" }}>No open trades</span>
                <span style={{ fontSize: 11.5, color: "rgba(255,255,255,.6)" }}>
                  All-time {signed(acct.totalPnl)} · Win rate {acct.winRate.toFixed(0)}%
                </span>
              </div>
            )}
          </div>
        </div>
      </div>
    );
  }

  /* ————— Large (360×360): the full showcase — Jarvis and the crew,
         the status, equity with balance beside it, the big chart,
         then the trades. The status pill sits beside the NAME line
         only, and the crew row runs full-width under the header, so
         nothing overlaps. ————— */
  return (
    <div
      className="tp-face"
      style={{ position: "relative", display: "flex", flexDirection: "column", flex: "1 1 0", minHeight: 0, padding: "8px 12px", gap: 4, color: "#F2F2F7" }}
    >
      {online ? <Sheen /> : null}
      <div style={{ display: "flex", flexDirection: "column", gap: 3 }}>
        <div style={{ display: "flex", alignItems: "center", gap: 10, minWidth: 0 }}>
          <JarvisFace size={40} online={online} dimmed={!online} />
          <span style={{ fontSize: 15, fontWeight: 800, letterSpacing: "-.01em", whiteSpace: "nowrap", flex: "1 1 0", minWidth: 0 }}>
            Trading Platform
          </span>
          {statusPill}
        </div>
        <div style={{ display: "flex", alignItems: "center", gap: 7, paddingLeft: 2 }}>
          <FleetStack online={online} />
          <span style={{ fontSize: 11.5, color: "rgba(255,255,255,.6)", whiteSpace: "nowrap" }}>
            Jarvis and the crew · {running} of {d.agents.length} agents working
          </span>
        </div>
      </div>

      <div style={{ display: "flex", flexDirection: "column", gap: 1 }}>
        <span style={{ fontSize: 11, fontWeight: 700, letterSpacing: ".13em", color: "rgba(255,255,255,.55)" }}>TOTAL EQUITY</span>
        <div style={{ display: "flex", alignItems: "center", gap: 10, flexWrap: "wrap" }}>
          <span style={{ fontSize: 32, lineHeight: 1.05, fontWeight: 800, letterSpacing: "-.025em", fontVariantNumeric: "tabular-nums", textShadow: "0 2px 22px rgba(171,159,242,.4)", whiteSpace: "nowrap" }}>
            {money(equityShown)}
          </span>
          {floatPill(13)}
        </div>
        <span style={{ fontSize: 12.5, color: "rgba(255,255,255,.65)", fontVariantNumeric: "tabular-nums" }}>
          Balance <span style={{ color: "#F2F2F7", fontWeight: 700 }}>{money(acct.balance)}</span>
          <span aria-hidden="true" style={{ color: "rgba(255,255,255,.5)" }}>{"  ·  "}</span>
          All-time <span style={{ color: acct.totalPnl >= 0 ? GREEN : RED, fontWeight: 700 }}>{signed(acct.totalPnl)}</span>
          <span aria-hidden="true" style={{ color: "rgba(255,255,255,.5)" }}>{"  ·  "}</span>
          Win rate {acct.winRate.toFixed(0)}%
        </span>
      </div>

      <div
        style={{
          borderRadius: 16,
          padding: "7px 11px 5px",
          background: "rgba(255,255,255,.035)",
          boxShadow: "inset 0 0 0 1px rgba(255,255,255,.07), inset 0 1px 0 rgba(255,255,255,.05)",
        }}
      >
        <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", marginBottom: 1 }}>
          <span style={{ fontSize: 11, fontWeight: 700, letterSpacing: ".12em", color: "rgba(255,255,255,.55)" }}>EQUITY CURVE</span>
          <span style={{ display: "inline-flex", alignItems: "center", gap: 5, fontSize: 11, fontWeight: 700, letterSpacing: ".06em", color: d.feed.live ? GREEN : AMBER }}>
            {d.feed.live ? <LiveDot color={GREEN} size={6} /> : null}
            {d.feed.live ? "PRICES LIVE" : "FEED STALE"}
            {d.feed.live ? <EqBars color={GREEN} /> : null}
            <span style={{ color: "rgba(255,255,255,.55)", fontWeight: 600, letterSpacing: 0 }}>· {stamp}</span>
          </span>
        </div>
        <EquityChart points={trend} height={20} id="tp-chart-large" />
      </div>

      <TickerTape items={tapeItems} live={online} />

      <div style={{ display: "flex", flexDirection: "column", minHeight: 0 }}>
        <span style={{ fontSize: 11, fontWeight: 700, letterSpacing: ".12em", color: "rgba(255,255,255,.55)", marginBottom: 1 }}>
          OPEN TRADES · {acct.openCount}
        </span>
        {d.openPositions.length > 0 ? (
          d.openPositions.slice(0, 3).map((p) => (
            <TradeRow key={p.id} pair={p.pair} direction={p.direction} pnl={p.pnl} lots={p.lotSize} showLots fontSize={12} pad={2} openedAt={p.openedAt} />
          ))
        ) : (
          <span style={{ fontSize: 12.5, color: "rgba(255,255,255,.65)", paddingTop: 5 }}>
            Flat right now — Jarvis is watching the markets for the next setup.
          </span>
        )}
      </div>

      {activityItems.length > 0 ? <ActivityLine items={activityItems} color={GREEN} live={online} /> : null}

      {acct.killSwitch ? (
        <span style={{ fontSize: 11.5, color: RED, fontWeight: 600 }}>Kill switch is ON — the fleet is stopped from opening new trades.</span>
      ) : null}
    </div>
  );
}

/* ==================== MEME SERVER WIDGET ====================
 *  A SEPARATE home-screen widget for the Meme server, declared as its
 *  own entry ("meme" / "Meme Server") in space.json beside the Forex
 *  "account" widget, so the user adds it independently. It reads ONLY
 *  the meme dashboard (getMemeDashboard): the meme account's own
 *  balance / equity / P&L, its own open positions (established coins
 *  and fresh PumpFun launch positions alike) and an equity chart from
 *  the meme closed-trade balance path. Moonshot — the Meme Chief —
 *  fronts it with the same animated online treatment as Jarvis gets on
 *  the Forex face, in meme colours (mint / gold / violet on deep
 *  green-black). No Forex figure ever appears here. */

/** Moonshot's portrait with its online halo — same treatment as
 *  JarvisFace, meme crew colours. */
function MoonshotFace({ size, online, dimmed }: { size: number; online: boolean; dimmed: boolean }) {
  const dot = Math.max(9, Math.round(size * 0.26));
  return (
    <span
      className={online ? "tp-bob" : undefined}
      style={{ position: "relative", display: "inline-flex", flex: "none", width: size, height: size }}
      role="img"
      aria-label={online ? "Moonshot, online and working" : "Moonshot"}
    >
      {online ? (
        <>
          <span
            aria-hidden="true"
            className="tp-halo"
            style={{
              position: "absolute",
              inset: -3,
              borderRadius: Math.round(size * 0.36) + 3,
              border: `2px solid ${GREEN}`,
              pointerEvents: "none",
            }}
          />
          <span
            aria-hidden="true"
            className="tp-sweep"
            style={{
              position: "absolute",
              inset: -6,
              borderRadius: 999,
              background: `conic-gradient(from 0deg, transparent 0deg, transparent 265deg, rgba(20,241,149,.55) 325deg, transparent 360deg)`,
              pointerEvents: "none",
            }}
          />
          {/* Frozen wedge: the same radar sector held still, so a
              photographed frame (all the home screen shows) always
              carries the sweep — the rotating copy alone would be
              invisible or caught mid-turn in a still photo. */}
          <span
            aria-hidden="true"
            style={{
              position: "absolute",
              inset: -6,
              borderRadius: 999,
              transform: "rotate(-38deg)",
              background: `conic-gradient(from 0deg, transparent 0deg, transparent 282deg, rgba(20,241,149,.38) 330deg, transparent 360deg)`,
              pointerEvents: "none",
            }}
          />
        </>
      ) : null}
      <span
        className={online ? "tp-breathe" : undefined}
        style={{
          display: "block",
          width: size,
          height: size,
          borderRadius: Math.round(size * 0.32),
          overflow: "hidden",
          background: "#0B120C",
          boxShadow: online
            ? `0 0 0 1.5px rgba(20,241,149,.55), 0 0 18px rgba(20,241,149,.35), 0 6px 16px rgba(0,0,0,.5)`
            : "0 0 0 1px rgba(255,255,255,.22), 0 6px 16px rgba(0,0,0,.5)",
        }}
      >
        <img
          src={moonshotImg}
          alt=""
          width={size}
          height={size}
          draggable={false}
          style={{
            display: "block",
            width: "100%",
            height: "100%",
            objectFit: "cover",
            objectPosition: "50% 38%",
            filter: dimmed ? "saturate(.35) brightness(.7)" : undefined,
          }}
        />
      </span>
      <span
        aria-hidden="true"
        style={{
          position: "absolute",
          right: -2,
          bottom: -2,
          width: dot,
          height: dot,
          borderRadius: 999,
          background: online ? GREEN : dimmed ? "#6B7280" : AMBER,
          border: "2px solid #0B100E",
          boxShadow: online ? `0 0 8px ${GREEN}` : undefined,
        }}
      />
    </span>
  );
}

/** Deterministic coin colour from a mint address — the same hash the
 *  Meme tab uses for launch coin marks. */
function launchHueColor(address: string): string {
  let h = 0;
  for (let i = 0; i < address.length; i++) h = (h * 31 + address.charCodeAt(i)) % 360;
  return `hsl(${h} 65% 45%)`;
}

/** A meme position row: established coins get their brand coin mark;
 *  fresh-launch positions get a mint-hued initial mark + NEW PAIR tag. */
function MemeTradeRow({ d, coin, tokenAddress, direction, pnl, notional, showNotional, fontSize, pad = 3, openedAt }: {
  d: MemeDash; coin: string; tokenAddress: string; direction: string; pnl: number; notional: number;
  showNotional?: boolean; fontSize: number; pad?: number; openedAt?: string;
}) {
  const buy = direction.toLowerCase() === "buy";
  const flash = useFlashDir(pnl);
  const fresh = isFresh(openedAt, 20);
  const cfg = d.market.find((c) => c.symbol === coin);
  const isLaunch = tokenAddress.length > 0;
  return (
    <div className={flash === "up" ? "tp-rowup" : flash === "down" ? "tp-rowdown" : undefined} style={{ display: "flex", alignItems: "center", gap: 6, minWidth: 0, padding: `${pad}px 2px`, borderTop: "1px solid rgba(255,255,255,.07)", fontSize, lineHeight: 1.3 }}>
      <span
        aria-hidden="true"
        style={{
          display: "inline-flex", alignItems: "center", justifyContent: "center", flex: "none",
          width: 17, height: 17, borderRadius: 999, fontSize: 9, fontWeight: 800, color: "#fff",
          background: cfg ? cfg.color : launchHueColor(tokenAddress || coin),
          boxShadow: "inset 0 0 0 1.5px rgba(255,255,255,.25)",
          textShadow: "0 1px 2px rgba(0,0,0,.5)",
        }}
      >
        {cfg ? cfg.glyph : (coin || "?").slice(0, 1)}
      </span>
      <span style={{ fontWeight: 800, letterSpacing: ".02em", color: buy ? GREEN : RED, flex: "none" }}>
        {buy ? "BUY" : "SELL"}
      </span>
      <span style={{ flex: "1 1 0", minWidth: 0, overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap", fontWeight: 600, color: "#F2F2F7" }}>
        {coin}
        {isLaunch ? <span style={{ color: GREEN, fontWeight: 800, fontSize: 9.5, letterSpacing: ".04em" }}>{" · NEW PAIR"}</span> : null}
        {fresh ? <span className="tp-newpulse" style={{ display: "inline-block", color: GREEN, fontWeight: 800, fontSize: 9.5, letterSpacing: ".04em" }}>{" · NEW"}</span> : null}
        {showNotional ? <span style={{ color: "rgba(255,255,255,.55)", fontWeight: 500 }}>{` · $${notional.toFixed(0)}`}</span> : null}
      </span>
      <span style={{ flex: "none", fontWeight: 800, fontVariantNumeric: "tabular-nums", color: pnl >= 0 ? GREEN : RED }}>
        {pnlCompact(pnl)}
      </span>
    </div>
  );
}

/** The meme crew stack for the large face: Degen Scout, Dip Sniper and
 *  Vol Shield mini portraits beside Moonshot. */
function MemeCrewStack({ online }: { online: boolean }) {
  const imgs = [degenImg, sniperImg, volshieldImg];
  const labels = ["Degen Scout", "Dip Sniper", "Vol Shield"];
  return (
    <span style={{ display: "inline-flex", alignItems: "center", flex: "none" }} aria-hidden="true">
      {imgs.map((src, i) => (
        <img
          key={labels[i] ?? i}
          src={src}
          alt=""
          width={19}
          height={19}
          draggable={false}
          className={online ? "tp-bob" : undefined}
          style={{
            width: 19,
            height: 19,
            borderRadius: 6,
            objectFit: "cover",
            objectPosition: "50% 38%",
            marginLeft: i === 0 ? 0 : -6,
            boxShadow: "0 0 0 1.5px #0E130F",
            filter: online ? undefined : "saturate(.4) brightness(.75)",
            animationDelay: `${i * 0.45}s`,
            animationDuration: "3.4s",
          }}
        />
      ))}
    </span>
  );
}

function launchAgeText(iso: string | null): string {
  if (!iso) return "";
  const mins = Math.max(0, Math.floor((Date.now() - new Date(iso).getTime()) / 60000));
  if (mins < 60) return `${mins}m old`;
  const h = Math.floor(mins / 60);
  return h < 24 ? `${h}h old` : `${Math.floor(h / 24)}d old`;
}

/** The loaded meme widget face — mirrors the Forex face's composition
 *  (chief + name + status, hero equity, balance, chart, positions) in
 *  meme branding, plus the fresh-pairs line the meme desk lives by. */
function MemeGlance({ d }: { d: MemeDash }) {
  const size = useWidgetSize();
  const compact = size === "small" || size === "watch" || size === "watch_round";
  const large = size === "large";

  const acct = d.account;
  const floating = acct.floatingPnl;
  const floatColor = floating > 0 ? GREEN : floating < 0 ? RED : "rgba(255,255,255,.8)";

  const moonshot = d.agents.find((a) => a.name.toLowerCase().includes("moonshot")) ?? d.agents[0];
  const running = d.agents.filter((a) => a.status === "running").length;
  const moonOnline = !acct.killSwitch && moonshot?.status === "running";
  const teamOnline = !acct.killSwitch && running > 0;
  const online = moonOnline || teamOnline;
  const statusText = acct.killSwitch
    ? "KILL SWITCH ON"
    : moonOnline
      ? "MOONSHOT ONLINE"
      : teamOnline
        ? "MEME TEAM ONLINE"
        : "TEAM PAUSED";
  const statusColor = acct.killSwitch ? RED : online ? GREEN : AMBER;

  // Meme equity trend from the meme closed-trade balance path, ending
  // at the live meme equity — same construction as the Forex face.
  const trend: number[] = (() => {
    const pts = [acct.startingBalance];
    let acc = acct.startingBalance;
    for (const t of [...d.closedTrades].reverse()) {
      acc += t.pnl;
      pts.push(acc);
    }
    pts.push(acct.equity);
    return pts.length >= 2 ? pts : [];
  })();

  // ——— Alive layer (Meme): driven ONLY by the meme dashboard's own
  // real figures — tweened meme equity, a flash when the real meme
  // floating P&L moves, the meme coins' real top movers and price
  // tape, and the meme team's real recorded votes / virality hits.
  // The stamp is this photo's own time — see useSnapshotClock.
  const stamp = useSnapshotClock();
  const equityShown = useTweenedNumber(acct.equity);
  const floatFlash = useFlashDir(floating);
  const movers = [...d.market]
    .sort((a, b) => Math.abs(b.changePct) - Math.abs(a.changePct))
    .slice(0, 3)
    .map((m) => ({
      text: `${m.changePct >= 0 ? "▲" : "▼"} ${m.symbol} ${m.changePct >= 0 ? "+" : ""}${m.changePct.toFixed(2)}%`,
      color: m.changePct >= 0 ? GREEN : RED,
    }));
  const smallItems = [{ text: statusText, color: statusColor }, ...movers];
  const smallIdx = useCycleIndex(online ? smallItems.length : 1, 4000);
  const smallShown = smallItems[smallIdx] ?? smallItems[0] ?? { text: statusText, color: statusColor };
  const activityItems = [
    ...d.aiDecisions.slice(0, 3).map((v) => `${v.agentName} voted ${v.vote.toUpperCase()} ${v.coin} · ${Math.round(v.confidence)}%${v.source === "fallback" ? " · RULE" : ""}`),
    ...d.decisions.slice(0, 2).map((dc) => `Council ${dc.coin} · ${dc.outcome.replace("_", " ")}`),
    ...d.virality.signals.slice(0, 2).map((s) => `Hype Scout · ${s.symbol} virality ${Math.round(s.score)}/100`),
  ];
  const mediumItems = [`Moonshot · ${running} of ${d.agents.length} meme agents working`, ...activityItems.slice(0, 2)];
  const mediumIdx = useCycleIndex(online ? mediumItems.length : 1, 4000);
  const mediumShown = mediumItems[mediumIdx] ?? mediumItems[0] ?? "";
  const tapeItems = d.market.map((m) => ({
    label: m.symbol,
    price: `$${m.price.toFixed(Math.min(Math.max(m.decimals, 2), 8))}`,
    changePct: m.changePct,
  }));

  const inRange = d.launches.filter((l) => l.tradeable).length;
  const newest = d.launches[0];
  const freshLine = d.launches.length === 0
    ? "No fresh PumpFun launches on the feed right now"
    : inRange > 0
      ? `${inRange} fresh pair${inRange === 1 ? "" : "s"} in council range${newest ? ` · newest ${newest.symbol || "?"} ${launchAgeText(newest.pairCreatedAt)}` : ""}`
      : `${d.launches.length} fresh launches watched · none in council range yet`;

  const statusPill = (
    <span
      style={{
        display: "inline-flex",
        alignItems: "center",
        gap: 6,
        padding: "3px 8px",
        borderRadius: 999,
        background: `color-mix(in srgb, ${statusColor} 16%, transparent)`,
        boxShadow: `inset 0 0 0 1px color-mix(in srgb, ${statusColor} 45%, transparent)`,
        color: statusColor,
        fontSize: 11,
        lineHeight: 1.3,
        fontWeight: 800,
        letterSpacing: ".04em",
        whiteSpace: "nowrap",
        flex: "none",
      }}
    >
      {online ? <LiveDot color={statusColor} size={7} /> : <span aria-hidden="true" style={{ width: 7, height: 7, borderRadius: 999, background: statusColor, flex: "none" }} />}
      {statusText}
    </span>
  );

  const floatPill = (fontSize: number) => (
    <span
      className={floatFlash ? `tp-numflash-${floatFlash}` : undefined}
      style={{
        display: "inline-flex",
        padding: "3px 9px",
        borderRadius: 999,
        background: `color-mix(in srgb, ${floatColor} 15%, transparent)`,
        color: floatColor,
        fontSize,
        lineHeight: 1.3,
        fontWeight: 700,
        fontVariantNumeric: "tabular-nums",
        whiteSpace: "nowrap",
      }}
    >
      {signed(floating)} floating
    </span>
  );

  /* ————— Small / watch: name on its own line, Moonshot + status,
         full equity figure, floating pill, balance, chart. ————— */
  if (compact) {
    const equityText = money(equityShown);
    const equityFontSize = equityText.length <= 10 ? 22 : equityText.length === 11 ? 19 : equityText.length === 12 ? 17.5 : 16;
    return (
      <div
        className="mm-face"
        style={{ position: "relative", display: "flex", flexDirection: "column", flex: "1 1 0", minHeight: 0, padding: "6px 8px", justifyContent: "center", gap: 3, color: "#F2F2F7" }}
      >
        {online ? <Sheen /> : null}
        <span style={{ fontSize: 13, fontWeight: 800, letterSpacing: "-.01em", whiteSpace: "nowrap" }}>Meme Server</span>
        <div style={{ display: "flex", alignItems: "center", gap: 6, minWidth: 0 }}>
          <MoonshotFace size={24} online={online} dimmed={!online} />
          <span key={smallIdx} className="tp-fadeup" style={{ fontSize: 11, fontWeight: 800, letterSpacing: ".02em", color: smallShown.color, whiteSpace: "nowrap", overflow: "hidden", textOverflow: "ellipsis", minWidth: 0 }}>
            {smallShown.text}
          </span>
        </div>
        <span style={{ fontSize: equityFontSize, lineHeight: 1.05, fontWeight: 800, letterSpacing: "-.03em", fontVariantNumeric: "tabular-nums", textShadow: "0 2px 16px rgba(20,241,149,.35)", whiteSpace: "nowrap" }}>
          {equityText}
        </span>
        <div>{floatPill(12)}</div>
        <span style={{ fontSize: 11.5, lineHeight: 1.3, color: "rgba(255,255,255,.65)", fontVariantNumeric: "tabular-nums", whiteSpace: "nowrap" }}>
          Balance <span style={{ color: "#F2F2F7", fontWeight: 700 }}>{money(acct.balance)}</span>
        </span>
        <span style={{ fontSize: 11, lineHeight: 1.25, color: "rgba(255,255,255,.45)", fontVariantNumeric: "tabular-nums", whiteSpace: "nowrap" }}>
          Updated {stamp} · ~5 min
        </span>
        <EquityChart points={trend} height={12} id="mm-chart-small" />
      </div>
    );
  }

  /* ————— Medium (360×168): header, team line, equity / balance /
         chart left, live meme positions right. ————— */
  if (!large) {
    return (
      <div
        className="mm-face"
        style={{ position: "relative", display: "flex", flexDirection: "column", flex: "1 1 0", minHeight: 0, padding: "7px 12px", gap: 3, color: "#F2F2F7" }}
      >
        {online ? <Sheen /> : null}
        <div style={{ display: "flex", alignItems: "center", gap: 9, minWidth: 0 }}>
          <MoonshotFace size={30} online={online} dimmed={!online} />
          <span style={{ fontSize: 14, fontWeight: 800, letterSpacing: "-.01em", whiteSpace: "nowrap", flex: "1 1 0", minWidth: 0 }}>Meme Server</span>
          {statusPill}
        </div>
        <div style={{ display: "flex", alignItems: "center", gap: 8, paddingLeft: 39, minWidth: 0 }}>
          <span style={{ fontSize: 11, color: "rgba(255,255,255,.6)", whiteSpace: "nowrap", overflow: "hidden", textOverflow: "ellipsis", minWidth: 0, flex: "1 1 0" }}>
            <span key={mediumIdx} className="tp-fadeup" style={{ display: "inline-block", maxWidth: "100%", overflow: "hidden", textOverflow: "ellipsis", verticalAlign: "bottom" }}>
              {mediumShown}
            </span>
          </span>
          <span style={{ fontSize: 11, color: "rgba(255,255,255,.45)", fontVariantNumeric: "tabular-nums", whiteSpace: "nowrap", flex: "none" }}>
            Updated {stamp}
          </span>
        </div>
        <div style={{ display: "flex", gap: 14, flex: "1 1 0", minHeight: 0 }}>
          <div style={{ display: "flex", flexDirection: "column", flex: "1.02 1 0", minWidth: 0, justifyContent: "flex-end", gap: 1 }}>
            <span style={{ fontSize: 22, lineHeight: 1.08, fontWeight: 800, letterSpacing: "-.02em", fontVariantNumeric: "tabular-nums", textShadow: "0 2px 16px rgba(20,241,149,.35)", whiteSpace: "nowrap" }}>
              {money(equityShown)}
            </span>
            <span className={floatFlash ? `tp-numflash-${floatFlash}` : undefined} style={{ fontSize: 12.5, fontWeight: 700, color: floatColor, fontVariantNumeric: "tabular-nums", whiteSpace: "nowrap" }}>
              {signed(floating)} floating
            </span>
            <span style={{ fontSize: 11.5, color: "rgba(255,255,255,.65)", fontVariantNumeric: "tabular-nums", whiteSpace: "nowrap" }}>
              Balance <span style={{ color: "#F2F2F7", fontWeight: 700 }}>{moneyCompact(acct.balance)}</span>
            </span>
            <div style={{ marginTop: 2 }}>
              <EquityChart points={trend} height={14} id="mm-chart-medium" />
            </div>
          </div>
          <div style={{ display: "flex", flexDirection: "column", flex: "1 1 0", minWidth: 0, justifyContent: "flex-end" }}>
            {d.openPositions.length > 0 ? (
              <div>
                {d.openPositions.slice(0, 3).map((p) => (
                  <MemeTradeRow key={p.id} d={d} coin={p.coin} tokenAddress={p.tokenAddress} direction={p.direction} pnl={p.pnl} notional={p.notionalUsd} fontSize={11} pad={2} openedAt={p.openedAt} />
                ))}
              </div>
            ) : (
              <div style={{ display: "flex", flexDirection: "column", gap: 3 }}>
                <span style={{ fontSize: 12.5, fontWeight: 700, color: "rgba(255,255,255,.85)" }}>No open meme trades</span>
                <span style={{ fontSize: 11.5, color: "rgba(255,255,255,.6)" }}>
                  All-time {signed(acct.totalPnl)} · Win rate {acct.winRate.toFixed(0)}%
                </span>
              </div>
            )}
          </div>
        </div>
      </div>
    );
  }

  /* ————— Large (360×360): the full meme showcase — Moonshot and the
         crew, equity with balance, the big chart, the open meme
         trades, and the fresh-pairs line. ————— */
  return (
    <div
      className="mm-face"
      style={{ position: "relative", display: "flex", flexDirection: "column", flex: "1 1 0", minHeight: 0, padding: "8px 12px", gap: 3, color: "#F2F2F7" }}
    >
      {online ? <Sheen /> : null}
      <div style={{ display: "flex", flexDirection: "column", gap: 3 }}>
        <div style={{ display: "flex", alignItems: "center", gap: 10, minWidth: 0 }}>
          <MoonshotFace size={40} online={online} dimmed={!online} />
          <span style={{ fontSize: 15, fontWeight: 800, letterSpacing: "-.01em", whiteSpace: "nowrap", flex: "1 1 0", minWidth: 0 }}>
            Meme Server
          </span>
          {statusPill}
        </div>
        <div style={{ display: "flex", alignItems: "center", gap: 7, paddingLeft: 2, minWidth: 0 }}>
          <MemeCrewStack online={online} />
          <span style={{ fontSize: 11.5, color: "rgba(255,255,255,.6)", whiteSpace: "nowrap", overflow: "hidden", textOverflow: "ellipsis", minWidth: 0 }}>
            Moonshot + meme crew · {running} of {d.agents.length} working
          </span>
        </div>
      </div>

      <div style={{ display: "flex", flexDirection: "column", gap: 1 }}>
        <span style={{ fontSize: 11, fontWeight: 700, letterSpacing: ".13em", color: "rgba(255,255,255,.55)" }}>MEME EQUITY</span>
        <div style={{ display: "flex", alignItems: "center", gap: 10, flexWrap: "wrap" }}>
          <span style={{ fontSize: 32, lineHeight: 1.05, fontWeight: 800, letterSpacing: "-.025em", fontVariantNumeric: "tabular-nums", textShadow: "0 2px 22px rgba(20,241,149,.4)", whiteSpace: "nowrap" }}>
            {money(equityShown)}
          </span>
          {floatPill(13)}
        </div>
        <span style={{ fontSize: 12.5, color: "rgba(255,255,255,.65)", fontVariantNumeric: "tabular-nums" }}>
          Balance <span style={{ color: "#F2F2F7", fontWeight: 700 }}>{money(acct.balance)}</span>
          <span aria-hidden="true" style={{ color: "rgba(255,255,255,.5)" }}>{"  ·  "}</span>
          All-time <span style={{ color: acct.totalPnl >= 0 ? GREEN : RED, fontWeight: 700 }}>{signed(acct.totalPnl)}</span>
          <span aria-hidden="true" style={{ color: "rgba(255,255,255,.5)" }}>{"  ·  "}</span>
          Win rate {acct.winRate.toFixed(0)}%
        </span>
      </div>

      <div
        style={{
          borderRadius: 16,
          padding: "5px 11px 3px",
          background: "rgba(255,255,255,.035)",
          boxShadow: "inset 0 0 0 1px rgba(255,255,255,.07), inset 0 1px 0 rgba(255,255,255,.05)",
        }}
      >
        <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", marginBottom: 1 }}>
          <span style={{ fontSize: 11, fontWeight: 700, letterSpacing: ".12em", color: "rgba(255,255,255,.55)" }}>MEME EQUITY CURVE</span>
          <span style={{ display: "inline-flex", alignItems: "center", gap: 5, fontSize: 11, fontWeight: 700, letterSpacing: ".06em", color: d.feed.live ? GREEN : AMBER }}>
            {d.feed.live ? <LiveDot color={GREEN} size={6} /> : null}
            {d.feed.live ? "PRICES LIVE" : "FEED STALE"}
            {d.feed.live ? <EqBars color={GREEN} /> : null}
            <span style={{ color: "rgba(255,255,255,.55)", fontWeight: 600, letterSpacing: 0 }}>· {stamp}</span>
          </span>
        </div>
        <EquityChart points={trend} height={11} id="mm-chart-large" />
      </div>

      <TickerTape items={tapeItems} live={online} />

      <div style={{ display: "flex", flexDirection: "column", minHeight: 0 }}>
        <span style={{ fontSize: 11, fontWeight: 700, letterSpacing: ".12em", color: "rgba(255,255,255,.55)", marginBottom: 1 }}>
          OPEN MEME TRADES · {acct.openCount}
        </span>
        {d.openPositions.length > 0 ? (
          d.openPositions.slice(0, 3).map((p) => (
            <MemeTradeRow key={p.id} d={d} coin={p.coin} tokenAddress={p.tokenAddress} direction={p.direction} pnl={p.pnl} notional={p.notionalUsd} showNotional fontSize={12} pad={2} openedAt={p.openedAt} />
          ))
        ) : (
          <span style={{ fontSize: 12.5, color: "rgba(255,255,255,.65)", paddingTop: 3, whiteSpace: "nowrap", overflow: "hidden", textOverflow: "ellipsis", flex: "none" }}>
            Flat right now — scanning fresh PumpFun pairs.
          </span>
        )}
      </div>

      {activityItems.length > 0 ? <ActivityLine items={activityItems} color={GREEN} live={online} /> : null}

      <span style={{ display: "flex", alignItems: "center", gap: 6, fontSize: 11.5, color: "rgba(255,255,255,.7)", minWidth: 0, flex: "none" }}>
        {newest && isFresh(newest.pairCreatedAt, 60) ? (
          <span className="tp-newpulse" style={{ flex: "none", fontSize: 10, fontWeight: 800, letterSpacing: ".05em", color: "#0B100E", background: GREEN, borderRadius: 6, padding: "1px 6px" }}>FRESH</span>
        ) : (
          <span aria-hidden="true" style={{ position: "relative", display: "inline-flex", flex: "none", width: 7, height: 7 }}>
            <span className="tp-ping" style={{ position: "absolute", inset: 0, borderRadius: 999, background: GREEN }} />
            <span style={{ position: "relative", width: 7, height: 7, borderRadius: 999, background: GREEN, boxShadow: `0 0 7px ${GREEN}` }} />
          </span>
        )}
        <span style={{ overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap" }}>{freshLine}</span>
      </span>

      {acct.killSwitch ? (
        <span style={{ fontSize: 11.5, color: RED, fontWeight: 600, flex: "none" }}>Meme kill switch is ON — the meme team is stopped from opening new trades.</span>
      ) : null}
    </div>
  );
}

function MemeWidget() {
  const dash = useQuery({
    queryKey: ["meme-dashboard"],
    queryFn: () => api.getMemeDashboard({}),
    staleTime: 30_000,
  });

  if (dash.isPending) {
    return (
      <FaceShell kind="meme">
        <div className="mm-face" style={{ position: "relative", display: "flex", flexDirection: "column", flex: "1 1 0", padding: "10px 12px", justifyContent: "center", gap: 10, color: "#F2F2F7" }}>
          <div style={{ display: "flex", alignItems: "center", gap: 9 }}>
            <MoonshotFace size={40} online={false} dimmed={false} />
            <span style={{ fontSize: 15, fontWeight: 800 }}>Meme Server</span>
          </div>
          <span style={{ fontSize: 13, color: "rgba(255,255,255,.65)" }}>Loading the meme account…</span>
          <div aria-hidden="true" style={{ display: "flex", flexDirection: "column", gap: 6 }}>
            <span className="tp-shimmer" style={{ display: "block", height: 22, width: "62%" }} />
            <span className="tp-shimmer" style={{ display: "block", height: 12, width: "84%", animationDelay: ".25s" }} />
            <span className="tp-shimmer" style={{ display: "block", height: 12, width: "48%", animationDelay: ".5s" }} />
          </div>
        </div>
      </FaceShell>
    );
  }

  if (dash.isError || !dash.data) {
    return (
      <FaceShell kind="meme">
        <div className="mm-face" style={{ position: "relative", display: "flex", flexDirection: "column", flex: "1 1 0", padding: "10px 12px", justifyContent: "center", gap: 10, color: "#F2F2F7" }}>
          <div style={{ display: "flex", alignItems: "center", gap: 9 }}>
            <MoonshotFace size={40} online={false} dimmed />
            <span style={{ fontSize: 15, fontWeight: 800 }}>Meme Server</span>
          </div>
          <span style={{ fontSize: 13, color: "rgba(255,255,255,.65)" }}>
            Couldn&apos;t load the meme account — tap to open the platform and retry. No balance is shown when the account can&apos;t be reached.
          </span>
        </div>
      </FaceShell>
    );
  }

  return (
    <FaceShell kind="meme">
      <MemeGlance d={dash.data} />
    </FaceShell>
  );
}

/** A face shell with the painted surface, shared by the loading and
 *  error states so they look like the same widget. The frame's own
 *  dark surface sits behind the face panel. `kind` is the RESOLVED
 *  server for this placement ("account" = Forex, "meme" = Meme
 *  Server), stamped on the root so the two faces are never confused. */
function FaceShell({ kind, children }: { kind: WidgetKind; children: ReactNode }) {
  return (
    <WidgetFrame surface>
      <style>{WIDGET_CSS}</style>
      <div data-widget={kind} data-server={kind === "meme" ? "meme" : "forex"} style={{ display: "contents" }}>
        {children}
      </div>
    </WidgetFrame>
  );
}

function ForexWidget() {
  const dash = useQuery({
    queryKey: ["dashboard"],
    queryFn: () => api.getDashboard({}),
    staleTime: 30_000,
  });

  // Loading: Jarvis is already here; the numbers are on their way.
  if (dash.isPending) {
    return (
      <FaceShell kind="account">
        <div className="tp-face" style={{ position: "relative", display: "flex", flexDirection: "column", flex: "1 1 0", padding: "10px 12px", justifyContent: "center", gap: 10, color: "#F2F2F7" }}>
          <div style={{ display: "flex", alignItems: "center", gap: 9 }}>
            <JarvisFace size={40} online={false} dimmed={false} />
            <span style={{ fontSize: 15, fontWeight: 800 }}>Trading Platform</span>
          </div>
          <span style={{ fontSize: 13, color: "rgba(255,255,255,.65)" }}>Loading your account…</span>
          <div aria-hidden="true" style={{ display: "flex", flexDirection: "column", gap: 6 }}>
            <span className="tp-shimmer" style={{ display: "block", height: 22, width: "62%" }} />
            <span className="tp-shimmer" style={{ display: "block", height: 12, width: "84%", animationDelay: ".25s" }} />
            <span className="tp-shimmer" style={{ display: "block", height: 12, width: "48%", animationDelay: ".5s" }} />
          </div>
        </div>
      </FaceShell>
    );
  }

  // Error / offline: honest state, no stale numbers dressed up as live.
  if (dash.isError || !dash.data) {
    return (
      <FaceShell kind="account">
        <div className="tp-face" style={{ position: "relative", display: "flex", flexDirection: "column", flex: "1 1 0", padding: "10px 12px", justifyContent: "center", gap: 10, color: "#F2F2F7" }}>
          <div style={{ display: "flex", alignItems: "center", gap: 9 }}>
            <JarvisFace size={40} online={false} dimmed />
            <span style={{ fontSize: 15, fontWeight: 800 }}>Trading Platform</span>
          </div>
          <span style={{ fontSize: 13, color: "rgba(255,255,255,.65)" }}>
            Couldn&apos;t load your account — tap to open the platform and retry. No balance is shown when the account can&apos;t be reached.
          </span>
        </div>
      </FaceShell>
    );
  }

  return (
    <FaceShell kind="account">
      <AccountGlance d={dash.data} />
    </FaceShell>
  );
}

/** The widget kind for THIS placement, resolved from the live
 *  location and kept current: if the host re-points an already-loaded
 *  widget view at the other widget by changing the URL fragment (no
 *  full reload, so module-level constants never re-read), the face
 *  must still switch servers instead of staying on whichever face
 *  loaded first. The `key` on each face forces a full remount on a
 *  switch, so no query or state from the other server can linger. */
function useWidgetKind(): WidgetKind {
  const [kind, setKind] = useState<WidgetKind>(() => readWidgetKindFromLocation());
  useEffect(() => {
    const update = () => setKind(readWidgetKindFromLocation());
    update();
    window.addEventListener("hashchange", update);
    window.addEventListener("popstate", update);
    return () => {
      window.removeEventListener("hashchange", update);
      window.removeEventListener("popstate", update);
    };
  }, []);
  return kind;
}

/** The widget entry point. Two layers decide which server a placement
 *  shows:
 *  1. The entry it was added as (`hatch_widget`) — resolved defensively
 *     in spaceTarget (normalised, multiple parameter names, hash +
 *     query), so a variant id can never silently fall through to Forex.
 *     "account" is the Forex Trading Platform face (getDashboard only);
 *     "meme" is the Meme Server face (getMemeDashboard only).
 *  2. The user's per-placement choice, saved server-side by placement
 *     id (`hatch_instance`) — this is what makes the Meme Server widget
 *     reachable on phones whose widget picker offers only ONE widget
 *     for the whole workspace (the Forex entry): every placement
 *     arrives as "account", the user flips one placement to Meme
 *     Server in the app, and this render honours that choice. The
 *     widget registers its placement on the same call, so it appears
 *     in the app's switcher after its first refresh.
 *  While the placement answer is in flight (hosts that send an
 *  instance id), neither server's numbers render — a neutral loading
 *  face shows instead, so a Meme-assigned placement never flashes
 *  Forex figures. Hosts that send no instance id keep the added-as
 *  behaviour exactly. */
export function Widget() {
  const locationKind = useWidgetKind();
  const placement = useQuery({
    queryKey: ["widget-placement", widgetInstance ?? ""],
    queryFn: () => api.resolveWidgetPlacement({
      instanceId: widgetInstance ?? "",
      widgetId: widgetId ?? "",
      size: widgetSize ?? "",
    }),
    enabled: !!widgetInstance,
    staleTime: 60_000,
    retry: 1,
  });
  const saved = placement.data?.server ?? null;
  const kind: WidgetKind = saved === "meme" ? "meme" : saved === "forex" ? "account" : locationKind;
  if (widgetInstance && placement.isPending) {
    return (
      <FaceShell kind={locationKind}>
        <div className="tp-face" style={{ position: "relative", display: "flex", flexDirection: "column", flex: "1 1 0", padding: "10px 12px", justifyContent: "center", gap: 10, color: "#F2F2F7" }}>
          <span style={{ fontSize: 15, fontWeight: 800 }}>Trading Platform</span>
          <span style={{ fontSize: 13, color: "rgba(255,255,255,.65)" }}>Loading your widget…</span>
        </div>
      </FaceShell>
    );
  }
  return kind === "meme" ? <MemeWidget key="meme" /> : <ForexWidget key="account" />;
}
