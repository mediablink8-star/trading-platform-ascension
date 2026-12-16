import { useCallback, useEffect, useState } from "react";

/* ------------------------------------------------------------------ */
/* Phase 8 — shared 3D render mode                                     */
/*                                                                     */
/* One device-level preference drives BOTH 3D scenes (Forex office +   */
/* Meme Moon Base) and the Settings control:                           */
/*   high        — full quality: pixel ratio ≤ 2, soft shadows,        */
/*                 full dust, fastest desk-monitor redraws             */
/*   balanced    — pixel ratio ≤ 1.5, shadows on, thinner dust,        */
/*                 slower monitor redraws                              */
/*   performance — pixel ratio 1, shadows off, no dust, ~30 fps cap,   */
/*                 slowest monitor redraws, no auto-orbit              */
/*   2d          — no WebGL at all: the lightweight 2D agent overview  */
/*                                                                     */
/* On top of the chosen mode, each scene adapts live: if the measured  */
/* frame rate stays low it eases resolution (and finally shadows)      */
/* down in steps, and steps back up when the device recovers. The      */
/* mode is a display preference only — it never touches trading.       */
/* ------------------------------------------------------------------ */

export type RenderMode = "high" | "balanced" | "performance" | "2d";
export type RenderMode3D = Exclude<RenderMode, "2d">;

export const RENDER_MODES: { id: RenderMode; short: string; label: string; hint: string }[] = [
  { id: "high", short: "HQ", label: "High-quality 3D", hint: "Full detail, soft shadows, pixel ratio up to 2." },
  { id: "balanced", short: "BAL", label: "Balanced 3D", hint: "Shadows on, pixel ratio up to 1.5, lighter atmosphere." },
  { id: "performance", short: "PERF", label: "Performance mode", hint: "Pixel ratio 1, shadows and dust off, animation capped near 30 fps." },
  { id: "2d", short: "2D", label: "2D agent overview", hint: "No WebGL — a light card overview of the crew and their real states." },
];

const KEY = "jarvis-render-mode-v1";
const EVENT = "jarvis-render-mode-change";

let webglCache: boolean | null = null;
export function webglAvailable(): boolean {
  if (webglCache !== null) return webglCache;
  try {
    const c = document.createElement("canvas");
    webglCache = !!(c.getContext("webgl2") || c.getContext("webgl"));
  } catch {
    webglCache = false;
  }
  return webglCache;
}

/* First-run default from the device itself: no WebGL → 2D overview;
   a small screen with few cores / little memory / data-saver → the
   lightest 3D; a small screen alone → balanced; anything else → high. */
export function detectDefaultRenderMode(): RenderMode {
  if (typeof window === "undefined") return "balanced";
  if (!webglAvailable()) return "2d";
  const nav = window.navigator as Navigator & {
    deviceMemory?: number;
    connection?: { saveData?: boolean };
  };
  const smallScreen = window.innerWidth < 768;
  const weak =
    (typeof nav.deviceMemory === "number" && nav.deviceMemory <= 4) ||
    (typeof nav.hardwareConcurrency === "number" && nav.hardwareConcurrency <= 4) ||
    nav.connection?.saveData === true;
  if (smallScreen && weak) return "performance";
  if (smallScreen || weak) return "balanced";
  return "high";
}

function storedRenderMode(): RenderMode | null {
  try {
    const raw = localStorage.getItem(KEY);
    return raw === "high" || raw === "balanced" || raw === "performance" || raw === "2d" ? raw : null;
  } catch {
    return null;
  }
}

/* Shared hook: every consumer (Settings, Forex office, Moon Base) sees
   the same mode and updates together via a window event + storage. */
export function useRenderMode(): [RenderMode, (m: RenderMode) => void] {
  const [mode, setModeState] = useState<RenderMode>(() => storedRenderMode() ?? detectDefaultRenderMode());

  useEffect(() => {
    const onEvent = (e: Event) => {
      const m = (e as CustomEvent<RenderMode>).detail;
      if (m === "high" || m === "balanced" || m === "performance" || m === "2d") setModeState(m);
    };
    const onStorage = (e: StorageEvent) => {
      if (e.key !== KEY) return;
      const m = storedRenderMode();
      if (m) setModeState(m);
    };
    window.addEventListener(EVENT, onEvent);
    window.addEventListener("storage", onStorage);
    return () => {
      window.removeEventListener(EVENT, onEvent);
      window.removeEventListener("storage", onStorage);
    };
  }, []);

  const setMode = useCallback((m: RenderMode) => {
    setModeState(m);
    try {
      localStorage.setItem(KEY, m);
    } catch {
      /* private mode etc. — the in-memory state still applies */
    }
    window.dispatchEvent(new CustomEvent(EVENT, { detail: m }));
  }, []);

  return [mode, setMode];
}
