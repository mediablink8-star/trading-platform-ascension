import { useEffect, useMemo, useRef, useState } from "react";
import * as THREE from "three";
import { OrbitControls } from "three/addons/controls/OrbitControls.js";
import { RoundedBoxGeometry } from "three/addons/geometries/RoundedBoxGeometry.js";
import { RoomEnvironment } from "three/addons/environments/RoomEnvironment.js";
import { MemeAgentAvatar, paletteFor } from "./avatar";
import { AGENT_LIFE_COLOR, AGENT_LIFE_HEX, AGENT_LIFE_LABEL, personaFor, type AgentLifeState } from "./agent-life";
import { RENDER_MODES, useRenderMode, type RenderMode3D } from "./perf";
import { AgentOverview2D, type Overview2DMember } from "./overview2d";
import type { OfficeMember, OfficeScreenData, OfficeThought } from "./office";
import { Coffee, Leaf, MousePointer2, RotateCw, Sparkles } from "lucide-react";
export type { OfficeMember as MemeOfficeMember, OfficeScreenData as MemeOfficeScreenData, OfficeThought as MemeOfficeThought } from "./office";

const moneySigned = (n: number) => `${n >= 0 ? "+" : "-"}$${Math.abs(n).toFixed(2)}`;
const moneyFull = (n: number) => `${n < 0 ? "-$" : "$"}${Math.abs(n).toLocaleString("en-US", { minimumFractionDigits: 2, maximumFractionDigits: 2 })}`;

/* ------------------------------------------------------------------ */
/* Canvas textures — every screen in the room is drawn from real data  */
/* ------------------------------------------------------------------ */

function makeCanvas(w: number, h: number) {
  const c = document.createElement("canvas");
  c.width = w;
  c.height = h;
  return { c, ctx: c.getContext("2d")! };
}

function chartTexture(seed: number, working: boolean) {
  const { c, ctx } = makeCanvas(256, 152);
  const data = Array.from({ length: 28 }, (_, i) => 76 + Math.sin(i * 0.55 + seed) * 22 + Math.sin(i * 0.16 + seed * 2) * 14);
  const tex = new THREE.CanvasTexture(c);
  tex.colorSpace = THREE.SRGBColorSpace;
  const draw = () => {
    ctx.fillStyle = working ? "#061510" : "#101018";
    ctx.fillRect(0, 0, 256, 152);
    ctx.fillStyle = "rgba(255,255,255,0.08)";
    ctx.fillRect(0, 0, 256, 20);
    ctx.fillStyle = working ? "#14F195" : "#5b5b6e";
    ctx.beginPath(); ctx.arc(12, 10, 3.5, 0, Math.PI * 2); ctx.fill();
    ctx.fillStyle = "rgba(255,255,255,0.35)";
    ctx.beginPath(); ctx.arc(24, 10, 3, 0, Math.PI * 2); ctx.fill();
    ctx.beginPath(); ctx.arc(35, 10, 3, 0, Math.PI * 2); ctx.fill();
    if (!working) {
      ctx.fillStyle = "#4b4b5e";
      ctx.font = "700 17px monospace";
      ctx.textAlign = "center";
      ctx.fillText("STANDBY", 128, 86);
      tex.needsUpdate = true;
      return;
    }
    ctx.strokeStyle = "rgba(20,241,149,0.14)";
    ctx.lineWidth = 1;
    for (let y = 36; y < 148; y += 22) { ctx.beginPath(); ctx.moveTo(0, y); ctx.lineTo(256, y); ctx.stroke(); }
    ctx.beginPath();
    data.forEach((v, i) => { const x = (i / (data.length - 1)) * 250 + 3; if (i === 0) ctx.moveTo(x, v); else ctx.lineTo(x, v); });
    ctx.strokeStyle = "#14F195";
    ctx.lineWidth = 2.4;
    ctx.stroke();
    ctx.lineTo(253, 152); ctx.lineTo(3, 152); ctx.closePath();
    ctx.fillStyle = "rgba(20,241,149,0.13)";
    ctx.fill();
    tex.needsUpdate = true;
  };
  draw();
  return { tex, data, draw, working };
}

// 11D: pf is number | null — null = undefined PF, rendered as "-" on the board.
function boardTexture(pf: number | null | undefined) {
  const { c, ctx } = makeCanvas(512, 256);
  ctx.fillStyle = "#F8F7FF";
  ctx.fillRect(0, 0, 512, 256);
  ctx.fillStyle = "#6D28D9";
  ctx.font = "800 21px monospace";
  ctx.fillText("COUNCIL BOARD", 22, 38);
  ctx.strokeStyle = "#7C3AED";
  ctx.lineWidth = 4;
  ctx.lineJoin = "round";
  ctx.beginPath();
  const pts = [196, 168, 182, 138, 152, 120, 92, 106, 66, 84, 52];
  pts.forEach((y, i) => { const x = 22 + i * 46; if (i === 0) ctx.moveTo(x, y); else ctx.lineTo(x, y); });
  ctx.stroke();
  ctx.strokeStyle = "#14B87A";
  ctx.lineWidth = 3;
  ctx.setLineDash([8, 7]);
  ctx.beginPath();
  [214, 206, 210, 192, 198, 178, 188, 168, 176, 158, 166].forEach((y, i) => { const x = 22 + i * 46; if (i === 0) ctx.moveTo(x, y); else ctx.lineTo(x, y); });
  ctx.stroke();
  ctx.setLineDash([]);
  ctx.fillStyle = "#FB4D6D";
  ctx.beginPath(); ctx.arc(22 + 8 * 46, 66, 7, 0, Math.PI * 2); ctx.fill();
  ctx.fillStyle = "#64748B";
  ctx.font = "700 17px monospace";
  ctx.fillText("FORWARD", 22, 240);
  ctx.fillStyle = "#0F172A";
  ctx.fillText(`PF ${pf != null ? pf.toFixed(2) : "—"}`, 130, 240);
  ctx.fillStyle = "#059669";
  ctx.fillText("● LIVE", 420, 240);
  const tex = new THREE.CanvasTexture(c);
  tex.colorSpace = THREE.SRGBColorSpace;
  return tex;
}

function riskTexture(lossPct: number, ddPct: number) {
  const { c, ctx } = makeCanvas(384, 256);
  ctx.fillStyle = "#12121E";
  ctx.fillRect(0, 0, 384, 256);
  ctx.strokeStyle = "rgba(255,255,255,0.14)";
  ctx.strokeRect(1, 1, 382, 254);
  ctx.fillStyle = "#8E8E9E";
  ctx.font = "800 16px monospace";
  ctx.fillText("RISK WALL", 20, 36);
  const bar = (y: number, label: string, pct: number, color: string) => {
    ctx.fillStyle = "#E7E7F0";
    ctx.font = "700 17px monospace";
    ctx.fillText(`${label} ${Math.round(pct)}%`, 20, y);
    ctx.fillStyle = "rgba(255,255,255,0.10)";
    ctx.fillRect(20, y + 12, 344, 16);
    ctx.fillStyle = color;
    ctx.fillRect(20, y + 12, Math.max(4, Math.min(344, (pct / 100) * 344)), 16);
    ctx.fillStyle = "#8E8E9E";
    ctx.font = "600 12px monospace";
    ctx.fillText("OF CAP / LIMIT", 20, y + 46);
  };
  bar(76, "DAILY LOSS", lossPct, lossPct >= 75 ? "#FB4D6D" : "#14F195");
  bar(168, "DRAWDOWN", ddPct, ddPct >= 75 ? "#FB4D6D" : "#AB9FF2");
  const tex = new THREE.CanvasTexture(c);
  tex.colorSpace = THREE.SRGBColorSpace;
  return tex;
}

/* The big wall TV — the firm's money on one screen. Redrawn in place
   whenever the account moves (same pattern as the thought bubbles), so
   the number on the wall is always the live account, never a snapshot
   baked in when the scene was built. */
function screenTexture() {
  const { c, ctx } = makeCanvas(1024, 424);
  const tex = new THREE.CanvasTexture(c);
  tex.colorSpace = THREE.SRGBColorSpace;
  tex.anisotropy = 4;
  const money = (n: number) => `${n < 0 ? "-$" : "$"}${Math.abs(n).toLocaleString("en-US", { minimumFractionDigits: 2, maximumFractionDigits: 2 })}`;
  const signed = (n: number) => `${n >= 0 ? "+" : "-"}$${Math.abs(n).toLocaleString("en-US", { minimumFractionDigits: 2, maximumFractionDigits: 2 })}`;
  const redraw = (s: OfficeScreenData | undefined) => {
    const g = ctx.createLinearGradient(0, 0, 0, 424);
    g.addColorStop(0, "#111122");
    g.addColorStop(1, "#07070E");
    ctx.fillStyle = g;
    ctx.fillRect(0, 0, 1024, 424);
    ctx.strokeStyle = "rgba(171,159,242,0.07)";
    ctx.lineWidth = 1;
    for (let x = 0; x <= 1024; x += 64) { ctx.beginPath(); ctx.moveTo(x, 0); ctx.lineTo(x, 424); ctx.stroke(); }
    for (let y = 0; y <= 424; y += 53) { ctx.beginPath(); ctx.moveTo(0, y); ctx.lineTo(1024, y); ctx.stroke(); }
    /* header */
    ctx.fillStyle = "#14F195";
    ctx.beginPath(); ctx.arc(46, 34, 7, 0, Math.PI * 2); ctx.fill();
    ctx.font = "800 25px monospace";
    ctx.textAlign = "left";
    ctx.fillText("LIVE", 64, 43);
    ctx.fillStyle = "#CFC8F7";
    ctx.fillText("MOONSHOT MEME CO · THE WALL", 150, 43);
    ctx.fillStyle = "#8E8E9E";
    ctx.font = "700 20px monospace";
    ctx.textAlign = "right";
    ctx.fillText("PAPER · MEME COINS", 984, 43);
    ctx.textAlign = "left";
    ctx.fillStyle = "rgba(255,255,255,0.12)";
    ctx.fillRect(40, 62, 944, 2);
    if (!s) {
      ctx.fillStyle = "#5B5B6E";
      ctx.font = "800 34px monospace";
      ctx.fillText("ACCOUNT FEED —", 44, 220);
      tex.needsUpdate = true;
      return;
    }
    const up = s.totalPnl >= 0;
    const col = up ? "#14F195" : "#FB4D6D";
    /* equity block */
    ctx.fillStyle = "#8E8E9E";
    ctx.font = "800 21px monospace";
    ctx.fillText("T O T A L   E Q U I T Y", 44, 122);
    ctx.fillStyle = "#FFFFFF";
    ctx.font = "800 88px monospace";
    ctx.fillText(money(s.equity), 40, 208);
    /* P&L pill */
    const pillText = `${signed(s.totalPnl)}  (${s.returnPct >= 0 ? "+" : ""}${s.returnPct.toFixed(2)}%)  ALL TIME`;
    ctx.font = "800 24px monospace";
    const pw = ctx.measureText(pillText).width + 40;
    ctx.fillStyle = up ? "rgba(20,241,149,0.14)" : "rgba(251,77,109,0.14)";
    ctx.beginPath(); ctx.roundRect(44, 232, pw, 46, 23); ctx.fill();
    ctx.fillStyle = col;
    ctx.fillText(pillText, 64, 264);
    /* equity curve — real path from the recorded closed trades */
    const bx = 648, by = 92, bw = 336, bh = 178;
    ctx.fillStyle = "#8E8E9E";
    ctx.font = "800 17px monospace";
    ctx.fillText("EQUITY CURVE", bx, by - 8);
    ctx.strokeStyle = "rgba(255,255,255,0.14)";
    ctx.strokeRect(bx, by, bw, bh);
    if (s.series.length >= 2) {
      const min = Math.min(...s.series);
      const max = Math.max(...s.series);
      const span = Math.max(1, max - min);
      ctx.beginPath();
      s.series.forEach((v, i) => {
        const x = bx + (i / (s.series.length - 1)) * bw;
        const y = by + bh - 10 - ((v - min) / span) * (bh - 20);
        if (i === 0) ctx.moveTo(x, y); else ctx.lineTo(x, y);
      });
      ctx.strokeStyle = col;
      ctx.lineWidth = 3;
      ctx.stroke();
      ctx.lineTo(bx + bw, by + bh); ctx.lineTo(bx, by + bh); ctx.closePath();
      ctx.fillStyle = up ? "rgba(20,241,149,0.12)" : "rgba(251,77,109,0.12)";
      ctx.fill();
      ctx.lineWidth = 1;
    } else {
      ctx.fillStyle = "#5B5B6E";
      ctx.font = "700 17px monospace";
      ctx.fillText("CURVE FORMS AS TRADES CLOSE", bx + 18, by + bh / 2);
    }
    /* bottom stat row */
    ctx.fillStyle = "rgba(255,255,255,0.12)";
    ctx.fillRect(40, 300, 944, 2);
    const cells: [string, string, string][] = [
      ["BALANCE", money(s.balance), "#E7E7F0"],
      ["FLOATING", signed(s.floatingPnl), s.floatingPnl >= 0 ? "#14F195" : "#FB4D6D"],
      ["OPEN POSITIONS", String(s.openCount), "#E7E7F0"],
      ["WIN RATE", `${s.winRate}%`, "#E7E7F0"],
    ];
    cells.forEach(([label, value, vc], i) => {
      const x = 44 + i * 240;
      ctx.fillStyle = "#8E8E9E";
      ctx.font = "800 18px monospace";
      ctx.fillText(label, x, 340);
      ctx.fillStyle = vc;
      ctx.font = "800 36px monospace";
      ctx.fillText(value, x, 386);
    });
    tex.needsUpdate = true;
  };
  redraw(undefined);
  return { tex, redraw };
}

function windowTexture(seed: number) {
  const { c, ctx } = makeCanvas(256, 320);
  const g = ctx.createLinearGradient(0, 0, 0, 320);
  g.addColorStop(0, "#0B1226");
  g.addColorStop(0.7, "#131a38");
  g.addColorStop(1, "#1a1430");
  ctx.fillStyle = g;
  ctx.fillRect(0, 0, 256, 320);
  for (let i = 0; i < 90; i++) {
    const x = ((i * 67 + seed * 131) % 250) + 3;
    const y = ((i * 41 + seed * 57) % 210) + 8;
    ctx.fillStyle = i % 5 === 0 ? "rgba(255,210,102,0.85)" : i % 3 === 0 ? "rgba(20,241,149,0.6)" : "rgba(210,220,255,0.75)";
    ctx.fillRect(x, y, i % 4 === 0 ? 2.4 : 1.4, i % 4 === 0 ? 2.4 : 1.4);
  }
  ctx.fillStyle = "rgba(230,236,255,0.92)";
  ctx.beginPath(); ctx.arc(208, 46, 17, 0, Math.PI * 2); ctx.fill();
  ctx.fillStyle = "rgba(11,18,38,0.35)";
  ctx.beginPath(); ctx.arc(201, 41, 14, 0, Math.PI * 2); ctx.fill();
  ctx.fillStyle = "#05060d";
  for (let i = 0; i < 9; i++) {
    const w = 16 + ((i * 29 + seed * 7) % 22);
    const h = 40 + ((i * 53 + seed * 11) % 80);
    ctx.fillRect(i * 29 + 2, 320 - h, w, h);
    ctx.fillStyle = "rgba(255,214,120,0.75)";
    for (let j = 0; j < 4; j++) ctx.fillRect(i * 29 + 5 + (j % 2) * 7, 320 - h + 8 + Math.floor(j / 2) * 12, 3.4, 4.4);
    ctx.fillStyle = "#05060d";
  }
  const tex = new THREE.CanvasTexture(c);
  tex.colorSpace = THREE.SRGBColorSpace;
  return tex;
}

function labelSprite(name: string, role: string) {
  const { c, ctx } = makeCanvas(320, 96);
  const tex = new THREE.CanvasTexture(c);
  tex.colorSpace = THREE.SRGBColorSpace;
  const mat = new THREE.SpriteMaterial({ map: tex, transparent: true, depthWrite: false });
  const spr = new THREE.Sprite(mat);
  spr.scale.set(2.5, 0.75, 1);
  /* Phase 4: the label's second line is the agent's LIVE behavioural
     state (agent-life.ts), redrawn in place whenever the state changes
     — never a fixed "WORKING" baked in at build time. */
  const redraw = (life: AgentLifeState) => {
    ctx.clearRect(0, 0, 320, 96);
    ctx.fillStyle = "rgba(8,8,14,0.72)";
    ctx.beginPath();
    ctx.roundRect(36, 6, 248, 56, 28);
    ctx.fill();
    const col = AGENT_LIFE_COLOR[life];
    ctx.fillStyle = col;
    ctx.beginPath(); ctx.arc(66, 34, 7, 0, Math.PI * 2); ctx.fill();
    ctx.fillStyle = "#FFFFFF";
    ctx.font = "800 25px system-ui, sans-serif";
    ctx.textAlign = "left";
    ctx.fillText(name.slice(0, 14), 84, 43);
    ctx.fillStyle = col;
    ctx.font = "800 17px monospace";
    ctx.textAlign = "center";
    ctx.fillText(`● ${AGENT_LIFE_LABEL[life]}`, 160, 86);
    tex.needsUpdate = true;
  };
  void role;
  return { spr, redraw };
}

function signTexture() {
  const { c, ctx } = makeCanvas(1024, 80);
  ctx.clearRect(0, 0, 1024, 80);
  ctx.fillStyle = "rgba(255,255,255,0.30)";
  ctx.font = "700 40px monospace";
  ctx.textAlign = "center";
  ctx.fillText("M O O N S H O T   M E M E   C O .", 512, 54);
  const tex = new THREE.CanvasTexture(c);
  tex.colorSpace = THREE.SRGBColorSpace;
  return tex;
}

/* Desk slots on the floor (x, z, facing) — chief at the head of the room */
const SLOTS: { x: number; z: number; ry: number }[] = [
  { x: 0, z: -3.6, ry: 0 },
  { x: -5.6, z: -0.6, ry: 0.16 },
  { x: 5.6, z: -0.6, ry: -0.16 },
  { x: -5.6, z: 3.4, ry: 0.1 },
  { x: 5.6, z: 3.4, ry: -0.1 },
  { x: 0, z: 3.6, ry: 0 },
];

/* Per-agent 3D character specs — PURE GEOMETRY, no portrait texture.
   Each robot is built only from meshes + materials in the same colours
   and futuristic style as its 2D avatar, so it reads as the same
   character without pasting the image onto the head:
   chief/Jarvis = purple + gold, tall helm + crown · analyst = blue,
   domed + glowing round glasses · scanner = green, round helm + radar
   dish + central scanning eye · strategist = violet, domed + headset
   + boom mic · guardian = red/pink, angular helm + energy shield. */
type HeadSpec = {
  skull: "tall" | "round" | "dome" | "helm";
  w: number; h: number; d: number; topY: number;
  glow: number;
  primary: number;
  shell: number;
};
const HEAD_SPECS: Record<string, HeadSpec> = {
  chief: { skull: "tall", w: 0.54, h: 0.68, d: 0.52, topY: 0.34, glow: 0xa78bfa, primary: 0x7c3aed, shell: 0xb7a6ff },
  analyst: { skull: "dome", w: 0.6, h: 0.58, d: 0.56, topY: 0.31, glow: 0x38bdf8, primary: 0x0284c7, shell: 0xa8d8ff },
  scanner: { skull: "round", w: 0.6, h: 0.6, d: 0.56, topY: 0.3, glow: 0x14f195, primary: 0x059669, shell: 0xa7f3d0 },
  strategist: { skull: "dome", w: 0.58, h: 0.6, d: 0.54, topY: 0.31, glow: 0xc084fc, primary: 0x9333ea, shell: 0xe9d5ff },
  guardian: { skull: "helm", w: 0.62, h: 0.62, d: 0.54, topY: 0.31, glow: 0xfb4d6d, primary: 0xe11d48, shell: 0xfecdd3 },
  moonshot: { skull: "tall", w: 0.56, h: 0.66, d: 0.52, topY: 0.33, glow: 0xffd166, primary: 0xd97706, shell: 0xfde68a },
  degen: { skull: "round", w: 0.6, h: 0.6, d: 0.56, topY: 0.3, glow: 0x14f195, primary: 0x059669, shell: 0xbef264 },
  sniper: { skull: "dome", w: 0.58, h: 0.6, d: 0.54, topY: 0.31, glow: 0x38bdf8, primary: 0x2563eb, shell: 0xbae6fd },
  volshield: { skull: "helm", w: 0.62, h: 0.62, d: 0.54, topY: 0.31, glow: 0xfb7185, primary: 0xbe185d, shell: 0xe7e5e4 },
};

/* Meme crew resolution — geometry-only robots in the meme team's own
   colours: Moonshot gold-orange, Degen Scout lime, Dip Sniper blue,
   Vol Shield silver/crimson. No portrait image is ever loaded here. */
function memeVariant(name: string): string {
  const n = (name || "").toLowerCase();
  if (n.includes("moonshot")) return "moonshot";
  if (n.includes("degen") || n.includes("scout")) return "degen";
  if (n.includes("sniper") || n.includes("dip")) return "sniper";
  if (n.includes("shield")) return "volshield";
  return "moonshot";
}
const MEME_PALETTES: Record<string, { bg1: string; bg2: string; accent: string }> = {
  moonshot: { bg1: "#FDE68A", bg2: "#F59E0B", accent: "#FFD166" },
  degen: { bg1: "#BEF264", bg2: "#22C55E", accent: "#14F195" },
  sniper: { bg1: "#BAE6FD", bg2: "#2563EB", accent: "#38BDF8" },
  volshield: { bg1: "#E7E5E4", bg2: "#BE185D", accent: "#FB7185" },
};



/* The floor's light follows the live market session (UTC): Tokyo/Sydney
   night, London morning, New York daylight, US-close dusk. */
function marketSession(now = new Date()): { id: "night" | "morning" | "day" | "dusk"; label: string } {
  const h = now.getUTCHours();
  if (h >= 7 && h < 12) return { id: "morning", label: "LONDON OPEN · MORNING LIGHT" };
  if (h >= 12 && h < 17) return { id: "day", label: "NEW YORK · DAYLIGHT FLOOR" };
  if (h >= 17 && h < 21) return { id: "dusk", label: "US CLOSE · DUSK FLOOR" };
  if (h >= 21 || h < 1) return { id: "night", label: "SYDNEY · NIGHT FLOOR" };
  return { id: "night", label: "TOKYO · NIGHT FLOOR" };
}

/* Thought bubble sprite — redrawn in place when a fresh vote lands. */
function bubbleSprite() {
  const { c, ctx } = makeCanvas(384, 132);
  const tex = new THREE.CanvasTexture(c);
  tex.colorSpace = THREE.SRGBColorSpace;
  const spr = new THREE.Sprite(new THREE.SpriteMaterial({ map: tex, transparent: true, depthWrite: false }));
  spr.scale.set(2.35, 0.81, 1);
  spr.visible = false;
  const redraw = (t: OfficeThought | null) => {
    if (!t) { spr.visible = false; return; }
    // A vote older than 15 minutes is history, not a live thought: the
    // bubble says so (amber frame, "· 2H OLD") instead of presenting an
    // old fallback as what the agent is thinking right now.
    const ageMs = t.createdAt ? Date.now() - new Date(t.createdAt).getTime() : 0;
    const stale = ageMs > 15 * 60_000;
    const ageLabel = ageMs >= 3_600_000 ? `${Math.floor(ageMs / 3_600_000)}H OLD` : ageMs >= 60_000 ? `${Math.floor(ageMs / 60_000)}M OLD` : "JUST NOW";
    ctx.clearRect(0, 0, 384, 132);
    ctx.fillStyle = "rgba(9,9,17,0.9)";
    ctx.beginPath(); ctx.roundRect(16, 6, 352, 86, 26); ctx.fill();
    ctx.strokeStyle = stale ? "rgba(255,178,36,0.65)" : "rgba(171,159,242,0.55)"; ctx.lineWidth = 2; ctx.stroke();
    ctx.beginPath(); ctx.moveTo(174, 90); ctx.lineTo(210, 90); ctx.lineTo(192, 120); ctx.closePath();
    ctx.fillStyle = "rgba(9,9,17,0.9)"; ctx.fill();
    const col = t.vote === "buy" ? "#14F195" : t.vote === "sell" ? "#FB4D6D" : "#C9C9D6";
    const arrow = t.vote === "buy" ? "▲" : t.vote === "sell" ? "▼" : "●";
    ctx.fillStyle = col;
    ctx.font = "800 29px system-ui, sans-serif";
    ctx.textAlign = "center";
    ctx.fillText(`${arrow} ${t.vote.toUpperCase()} ${t.pair}`, 192, 46);
    ctx.fillStyle = stale ? "#FFB224" : t.source === "nvidia" ? "#CFC8F7" : "#FFB224";
    ctx.font = "700 19px monospace";
    ctx.fillText(stale
      ? `${t.source === "nvidia" ? "AI VOTE" : "RULE SIGNAL"} · ${ageLabel}`
      : `${t.source === "nvidia" ? "AI THINKING" : "RULE SIGNAL"} · ${Math.round(t.confidence)}% SURE`, 192, 78);
    tex.needsUpdate = true;
    spr.visible = true;
  };
  return { spr, redraw };
}

/* Where the team stands when the council sits — a semicircle facing the
   big wall screen, chief front and centre under it */
const BOARD_SPOTS: { x: number; z: number }[] = [
  { x: 0, z: -5.7 },
  { x: -2.6, z: -5.35 },
  { x: 2.6, z: -5.35 },
  { x: -5.1, z: -4.65 },
  { x: 5.1, z: -4.65 },
  { x: 0, z: -4.1 },
];

/* ---------- Phase 3: named Moon Base departments + role workstations --
   Every desk sits in a department that matches the agent's real job,
   and every workstation prop is driven by the agent's real status:
   extra screens run through chartTexture(working) so they read STANDBY
   for an agent who is not running, and beacons / dishes / holograms
   stay dark or still while their agent is idle. Nothing performs work
   it isn't doing. */
type DeptInfo = { dept: string; station: string; color: string };
function deptFor(m: OfficeMember): DeptInfo {
  const n = (m.name || "").toLowerCase();
  if (m.isChief || n.includes("moonshot")) return { dept: "MOON COMMAND", station: "Command crater — dual screens, council link, final call", color: "#FFD166" };
  if (n.includes("hype")) return { dept: "VIRALITY RESEARCH", station: "Hype desk — X / web signal dish + trending-feed monitor", color: "#F472B6" };
  if (n.includes("degen") || n.includes("scout")) return { dept: "TREND SCOUTING", station: "Scout desk — triple monitors sweeping new launches", color: "#A3E635" };
  if (n.includes("sniper") || n.includes("dip")) return { dept: "DIP SNIPING", station: "Sniper desk — targeting monitor locked on dip zones", color: "#38BDF8" };
  if (n.includes("shield")) return { dept: "RISK SHIELD", station: "Shield desk — exposure beacon keyed to the real meme loss / drawdown caps", color: "#FB7185" };
  return { dept: "LAUNCH DESK", station: "Launch desk — new-pair terminal", color: "#14F195" };
}

/* A glowing floor plate naming a department or zone, drawn on canvas. */
function deptPlateTexture(text: string, color: string) {
  const { c, ctx } = makeCanvas(768, 104);
  ctx.clearRect(0, 0, 768, 104);
  ctx.font = "800 30px monospace";
  const tw = ctx.measureText(text).width;
  const pw = Math.min(736, tw + 110);
  const px = (768 - pw) / 2;
  ctx.fillStyle = "rgba(7,7,13,0.85)";
  ctx.beginPath(); ctx.roundRect(px, 14, pw, 76, 38); ctx.fill();
  ctx.strokeStyle = color; ctx.globalAlpha = 0.55; ctx.lineWidth = 2.5; ctx.stroke(); ctx.globalAlpha = 1;
  ctx.fillStyle = color;
  ctx.beginPath(); ctx.arc(px + 34, 52, 9, 0, Math.PI * 2); ctx.fill();
  ctx.fillStyle = "#EDEDF5";
  ctx.textAlign = "center";
  ctx.fillText(text, 768 / 2 + 14, 63);
  const tex = new THREE.CanvasTexture(c);
  tex.colorSpace = THREE.SRGBColorSpace;
  tex.anisotropy = 4;
  return tex;
}

export function MemeOffice3D({
  members,
  councilActive,
  dailyLossPct = 0,
  drawdownPct = 0,
  profitFactor,
  onManage,
  thoughts,
  life,
  eventKey,
  tone = 0,
  screen,
}: {
  members: OfficeMember[];
  councilActive: boolean;
  dailyLossPct?: number;
  drawdownPct?: number;
  profitFactor?: number | null; // 11D: null = undefined PF, rendered as "—" on the wall TV
  onManage?: () => void;
  thoughts?: Record<string, OfficeThought>;
  life?: Record<string, AgentLifeState>;
  eventKey?: string;
  tone?: number;
  screen?: OfficeScreenData;
}) {
  const mountRef = useRef<HTMLDivElement>(null);
  const sectionRef = useRef<HTMLElement>(null);
  const [view, setView] = useState<"iso" | "top">("iso");
  const [autoRotate, setAutoRotate] = useState(true);
  /* Phase 8: one shared render mode (Settings + both scenes stay in
     sync). "2d" never builds a WebGL scene at all; the other modes are
     quality tiers the live scene applies without rebuilding. */
  const [mode, setMode] = useRenderMode();
  const mode2d = mode === "2d";
  /* Lazy scene construction: the (expensive) scene builds only when
     this section is near the viewport, not on page load. */
  const [armed, setArmed] = useState(false);
  const [nonce, setNonce] = useState(0);
  const [autoNote, setAutoNote] = useState("");
  const adaptiveRef = useRef<(level: number) => void>(() => {});
  adaptiveRef.current = (level: number) =>
    setAutoNote(level === 0 ? "" : level === 1 ? "AUTO · resolution eased to hold the frame rate" : "AUTO · performance rescue — shadows off, resolution lowered");
  const [selectedId, setSelectedId] = useState<number | null>(null);
  const [failed, setFailed] = useState(false);
  const [ready, setReady] = useState(false);
  const [buildGen, setBuildGen] = useState(0);
  const [session, setSession] = useState(marketSession);
  const [flash, setFlash] = useState(false);
  const working = members.filter((m) => m.status === "running").length;

  /* The floor clock: lighting follows the market session, checked minutely */
  useEffect(() => {
    const id = setInterval(() => setSession(marketSession()), 60_000);
    return () => clearInterval(id);
  }, []);

  /* Arm the scene build when the section approaches the viewport —
     three.js initialisation, geometry and canvas textures are the
     heaviest work on the page, so none of it runs for a floor the
     user never scrolls to. */
  useEffect(() => {
    const el = sectionRef.current;
    if (!el || armed) return;
    const io = new IntersectionObserver(
      (es) => {
        if (es.some((e) => e.isIntersecting)) {
          setArmed(true);
          io.disconnect();
        }
      },
      { rootMargin: "400px" },
    );
    io.observe(el);
    return () => io.disconnect();
  }, [armed]);
  const viewRef = useRef(view);
  viewRef.current = view;
  const councilRef = useRef(councilActive);
  councilRef.current = councilActive;
  const screenRef = useRef(screen);
  screenRef.current = screen;

  const selected = useMemo(
    () => members.find((m) => m.id === selectedId) ?? members.find((m) => m.isChief) ?? members[0] ?? null,
    [members, selectedId],
  );

  /* Refs the render loop reads without re-creating the scene */
  const sceneRef = useRef<{
    controls: OrbitControls;
    camAnim: { t: number; fromP: THREE.Vector3; toP: THREE.Vector3; fromT: THREE.Vector3; toT: THREE.Vector3 } | null;
    rings: Map<number, THREE.Mesh>;
    setView: (v: "iso" | "top") => void;
    swoop: () => void;
    focusDesk: (id: number) => void;
    setQuality: (q: RenderMode3D) => void;
    bubbles: Map<number, { spr: THREE.Sprite; redraw: (t: OfficeThought | null) => void }>;
    applyLife: (map: Record<number, AgentLifeState>) => void;
    redrawScreen: (s: OfficeScreenData | undefined) => void;
    lights: {
      scene: THREE.Scene;
      key: THREE.DirectionalLight;
      hemi: THREE.HemisphereLight;
      rim: THREE.PointLight;
      warm: THREE.PointLight;
    };
  } | null>(null);
  const selectedRef = useRef<number | null>(null);
  selectedRef.current = selected?.id ?? null;
  const onSelectRef = useRef(setSelectedId);
  onSelectRef.current = setSelectedId;

  const sceneKey = useMemo(
    () =>
      [
        members.slice(0, 6).map((m) => `${m.id}:${m.status}:${m.name}`).join("|"),
        councilActive ? "c" : "-",
        profitFactor != null ? profitFactor.toFixed(2) : "-",
        Math.round(dailyLossPct / 5),
        Math.round(drawdownPct / 5),
      ].join("~"),
    [members, councilActive, profitFactor, dailyLossPct, drawdownPct],
  );

  useEffect(() => {
    const mount = mountRef.current;
    if (!mount || !armed || mode2d) return;
    let renderer: THREE.WebGLRenderer;
    try {
      renderer = new THREE.WebGLRenderer({ antialias: true, powerPreference: "high-performance" });
    } catch {
      setFailed(true);
      return;
    }
    const reduced = window.matchMedia("(prefers-reduced-motion: reduce)").matches;
    let disposed = false;
    let raf = 0;

    renderer.setPixelRatio(Math.min(window.devicePixelRatio, 2));
    renderer.shadowMap.enabled = true;
    renderer.shadowMap.type = THREE.PCFSoftShadowMap;
    renderer.toneMapping = THREE.ACESFilmicToneMapping;
    renderer.toneMappingExposure = 1.16;
    renderer.domElement.style.display = "block";
    renderer.domElement.style.width = "100%";
    renderer.domElement.style.height = "100%";
    renderer.domElement.setAttribute("aria-label", "3D moon base — drag to look around, tap a desk to inspect that agent");
    mount.appendChild(renderer.domElement);

    const scene = new THREE.Scene();
    scene.background = new THREE.Color(0x0d0a1a);
    scene.fog = new THREE.FogExp2(0x0d0a1a, 0.0095);

    const pmrem = new THREE.PMREMGenerator(renderer);
    scene.environment = pmrem.fromScene(new RoomEnvironment(), 0.04).texture;

    const camera = new THREE.PerspectiveCamera(42, 1, 0.1, 120);
    camera.position.set(9.5, 8, 12.5);

    const controls = new OrbitControls(camera, renderer.domElement);
    controls.target.set(0, 0.9, 0);
    controls.enableDamping = true;
    controls.dampingFactor = 0.06;
    controls.minDistance = 6;
    controls.maxDistance = 26;
    controls.maxPolarAngle = Math.PI * 0.49;
    controls.enablePan = false;
    controls.autoRotate = !reduced;
    controls.autoRotateSpeed = 0.55;
    controls.addEventListener("start", () => { controls.autoRotate = false; setAutoRotate(false); });

    /* ---------- lights: key, fill, rim + practicals ---------- */
    const hemi = new THREE.HemisphereLight(0xbdb2ff, 0x0b0b12, 0.55);
    scene.add(hemi);
    const key = new THREE.DirectionalLight(0xffffff, 1.6);
    key.position.set(7, 12, 7);
    key.castShadow = true;
    key.shadow.mapSize.set(2048, 2048);
    key.shadow.camera.left = -14; key.shadow.camera.right = 14;
    key.shadow.camera.top = 14; key.shadow.camera.bottom = -14;
    key.shadow.bias = -0.0004;
    scene.add(key);
    const rim = new THREE.PointLight(0x8f7ff5, 60, 40);
    rim.position.set(-9, 6, -7);
    scene.add(rim);
    const warm = new THREE.PointLight(0xffc98a, 26, 22);
    warm.position.set(0, 4.5, 2);
    scene.add(warm);

    /* ---------- room shell ---------- */
    const floorMat = new THREE.MeshStandardMaterial({ color: 0x1a1430, roughness: 0.6, metalness: 0.3, envMapIntensity: 0.7 });
    const floor = new THREE.Mesh(new THREE.BoxGeometry(27, 0.3, 17.5), floorMat);
    floor.position.y = -0.15;
    floor.receiveShadow = true;
    scene.add(floor);
    const grid = new THREE.GridHelper(26, 26, 0x14f195, 0x7c3aed);
    grid.position.y = 0.012;
    (grid.material as THREE.Material).transparent = true;
    (grid.material as THREE.Material).opacity = 0.30;
    scene.add(grid);
    const rug = new THREE.Mesh(
      new THREE.CircleGeometry(4.6, 48),
      new THREE.MeshStandardMaterial({ color: 0x14f195, roughness: 1, transparent: true, opacity: 0.10 }),
    );
    rug.rotation.x = -Math.PI / 2;
    rug.position.set(0, 0.02, 0);
    rug.receiveShadow = true;
    scene.add(rug);

    /* ---------- Phase 3 atmosphere: fill light, ceiling light panels,
       pendant lamps over the desks, corner pillars for depth, drifting
       dust motes, and the collaboration holo table (west lounge) ------ */
    const fill = new THREE.DirectionalLight(0x8f7ff5, 0.35);
    fill.position.set(-6, 9, -5);
    scene.add(fill);
    const trimMetal = new THREE.MeshStandardMaterial({ color: 0x2a2a3c, roughness: 0.35, metalness: 0.7 });
    const ceilMat = new THREE.MeshStandardMaterial({ color: 0x11111c, roughness: 0.6, metalness: 0.3, emissive: 0xcfc8f7, emissiveIntensity: 0.45 });
    [-6.5, 0, 6.5].forEach((x) => {
      const panel = new THREE.Mesh(new THREE.BoxGeometry(4.6, 0.08, 1.5), ceilMat);
      panel.position.set(x, 7.35, -1.5);
      scene.add(panel);
    });
    const pendantBulb = new THREE.MeshStandardMaterial({ color: 0x1b1b28, roughness: 0.4, metalness: 0.6, emissive: 0xffc98a, emissiveIntensity: 1.1 });
    SLOTS.forEach((s) => {
      const cord = new THREE.Mesh(new THREE.CylinderGeometry(0.015, 0.015, 2.7, 6), trimMetal);
      cord.position.set(s.x, 6.0, s.z - 0.3);
      scene.add(cord);
      const bulb = new THREE.Mesh(new THREE.SphereGeometry(0.09, 12, 10), pendantBulb);
      bulb.position.set(s.x, 4.62, s.z - 0.3);
      scene.add(bulb);
      const shade = new THREE.Mesh(new THREE.ConeGeometry(0.22, 0.18, 16, 1, true), trimMetal);
      shade.position.set(s.x, 4.78, s.z - 0.3);
      scene.add(shade);
    });
    const pillarMat = new THREE.MeshStandardMaterial({ color: 0x13131f, roughness: 0.7, metalness: 0.3 });
    const pillarGlow = new THREE.MeshBasicMaterial({ color: 0x14f195 });
    [[-13.1, -5.5], [13.1, -5.5], [-13.1, 5.5], [13.1, 5.5]].forEach(([px, pz]) => {
      const pillar = new THREE.Mesh(new THREE.BoxGeometry(0.5, 7.5, 0.5), pillarMat);
      pillar.position.set(px!, 3.75, pz!);
      pillar.castShadow = true;
      scene.add(pillar);
      const strip = new THREE.Mesh(new THREE.BoxGeometry(0.05, 6.4, 0.05), pillarGlow);
      strip.position.set(px! + (px! < 0 ? 0.28 : -0.28), 3.4, pz!);
      scene.add(strip);
    });
    const DUST_N = 130;
    const dustBase = new Float32Array(DUST_N * 3);
    const dustPos = new Float32Array(DUST_N * 3);
    for (let i = 0; i < DUST_N; i++) {
      const bx = (Math.random() - 0.5) * 24, by = 0.4 + Math.random() * 5.6, bz = (Math.random() - 0.5) * 15;
      dustBase.set([bx, by, bz], i * 3);
      dustPos.set([bx, by, bz], i * 3);
    }
    const dustGeo = new THREE.BufferGeometry();
    dustGeo.setAttribute("position", new THREE.BufferAttribute(dustPos, 3));
    const dust = new THREE.Points(dustGeo, new THREE.PointsMaterial({ color: 0xa7f3d0, size: 0.055, transparent: true, opacity: 0.45, depthWrite: false }));
    scene.add(dust);
    /* collaboration area — a holo table in the west lounge where the
       crew gathers outside council; ambient furniture, not an agent
       activity, so it turns gently regardless of who is working */
    const holoTable = new THREE.Group();
    const holoBase = new THREE.Mesh(new THREE.CylinderGeometry(0.62, 0.74, 0.5, 24), trimMetal);
    holoBase.position.y = 0.25;
    holoBase.castShadow = true;
    holoTable.add(holoBase);
    const holoMat = new THREE.MeshStandardMaterial({ color: 0x0b0b12, emissive: 0x14f195, emissiveIntensity: 1.1, roughness: 0.3, transparent: true, opacity: 0.92 });
    const holoRing = new THREE.Mesh(new THREE.TorusGeometry(0.5, 0.02, 8, 40), holoMat);
    holoRing.rotation.x = Math.PI / 2.3;
    holoRing.position.y = 1.05;
    holoTable.add(holoRing);
    const holoCore = new THREE.Mesh(new THREE.OctahedronGeometry(0.16), holoMat);
    holoCore.position.y = 1.05;
    holoTable.add(holoCore);
    [-0.3, 0, 0.3].forEach((bx, bi) => {
      const bar = new THREE.Mesh(new THREE.BoxGeometry(0.09, 0.3 + bi * 0.14, 0.09), holoMat);
      bar.position.set(bx, 0.72, 0.3);
      holoTable.add(bar);
    });
    [[-1.15, 0.4], [1.15, 0.4], [0, -1.15]].forEach(([sx, sz]) => {
      const stool = new THREE.Mesh(new THREE.CylinderGeometry(0.26, 0.26, 0.42, 14), trimMetal);
      stool.position.set(sx!, 0.21, sz!);
      stool.castShadow = true;
      holoTable.add(stool);
    });
    holoTable.position.set(-9.6, 0, 1.6);
    scene.add(holoTable);
    const zonePlate = (text: string, color: string, w: number, x: number, z: number) => {
      const p = new THREE.Mesh(new THREE.PlaneGeometry(w, w * (104 / 768)), new THREE.MeshBasicMaterial({ map: deptPlateTexture(text, color), transparent: true, depthWrite: false }));
      p.rotation.x = -Math.PI / 2;
      p.position.set(x, 0.03, z);
      p.renderOrder = 2;
      scene.add(p);
    };
    zonePlate("LAUNCH EXECUTION · COUNCIL CRATER", "#14F195", 4.6, 0, -7.0);
    zonePlate("CREW COLLAB", "#F472B6", 3.0, -9.6, 3.35);

    const wallMat = new THREE.MeshStandardMaterial({ color: 0x17112b, roughness: 0.95 });
    const backWall = new THREE.Mesh(new THREE.BoxGeometry(27, 7.5, 0.3), wallMat);
    backWall.position.set(0, 3.75, -8.6);
    backWall.receiveShadow = true;
    scene.add(backWall);
    const glowStrip = new THREE.Mesh(
      new THREE.BoxGeometry(27, 0.07, 0.06),
      new THREE.MeshBasicMaterial({ color: 0x14f195 }),
    );
    glowStrip.position.set(0, 0.35, -8.42);
    scene.add(glowStrip);

    /* windows with a night city — pushed to the corners so the centre of
       the wall belongs to the big screen */
    [-11.7, 11.7].forEach((x, i) => {
      const frame = new THREE.Mesh(new RoundedBoxGeometry(3.3, 4.6, 0.12, 3, 0.04), new THREE.MeshStandardMaterial({ color: 0x1d1d2c, roughness: 0.4, metalness: 0.4 }));
      frame.position.set(x, 4.1, -8.4);
      scene.add(frame);
      const glass = new THREE.Mesh(new THREE.PlaneGeometry(3.0, 4.2), new THREE.MeshBasicMaterial({ map: windowTexture(i + 1) }));
      glass.position.set(x, 4.1, -8.32);
      scene.add(glass);
    });

    /* THE BIG SCREEN — the firm's live equity, balance and curve on the
       wall where everyone can see it. Redrawn in place as the account
       moves; the light spill makes the room feel lit by it. */
    const wall = screenTexture();
    wall.redraw(screenRef.current);
    const tvFrame = new THREE.Mesh(new RoundedBoxGeometry(7.5, 3.5, 0.14, 3, 0.05), new THREE.MeshStandardMaterial({ color: 0x0c0c14, roughness: 0.3, metalness: 0.6 }));
    tvFrame.position.set(0, 4.3, -8.42);
    tvFrame.castShadow = true;
    scene.add(tvFrame);
    const tv = new THREE.Mesh(new THREE.PlaneGeometry(7.15, 3.15), new THREE.MeshBasicMaterial({ map: wall.tex }));
    tv.position.set(0, 4.3, -8.33);
    scene.add(tv);
    const tvGlowBar = new THREE.Mesh(new THREE.BoxGeometry(7.5, 0.05, 0.05), new THREE.MeshBasicMaterial({ color: 0x14f195 }));
    tvGlowBar.position.set(0, 2.5, -8.4);
    scene.add(tvGlowBar);
    const tvLight = new THREE.PointLight(0x14f195, 20, 14);
    tvLight.position.set(0, 4.2, -6.3);
    scene.add(tvLight);

    /* whiteboard — real forward PF, now flanking the screen */
    const boardFrame = new THREE.Mesh(new RoundedBoxGeometry(4.5, 2.5, 0.1, 3, 0.04), new THREE.MeshStandardMaterial({ color: 0x2a2a3c, roughness: 0.35, metalness: 0.5 }));
    boardFrame.position.set(-7.35, 4.2, -8.4);
    scene.add(boardFrame);
    const board = new THREE.Mesh(new THREE.PlaneGeometry(4.25, 2.25), new THREE.MeshBasicMaterial({ map: boardTexture(profitFactor) }));
    board.position.set(-7.35, 4.2, -8.33);
    scene.add(board);

    /* risk wall — real percentages, other flank */
    const riskFrame = new THREE.Mesh(new RoundedBoxGeometry(3.55, 2.5, 0.1, 3, 0.04), new THREE.MeshStandardMaterial({ color: 0x2a2a3c, roughness: 0.35, metalness: 0.5 }));
    riskFrame.position.set(7.15, 4.2, -8.4);
    scene.add(riskFrame);
    const risk = new THREE.Mesh(new THREE.PlaneGeometry(3.3, 2.2), new THREE.MeshBasicMaterial({ map: riskTexture(dailyLossPct, drawdownPct) }));
    risk.position.set(7.15, 4.2, -8.33);
    scene.add(risk);

    const sign = new THREE.Mesh(new THREE.PlaneGeometry(9, 0.7), new THREE.MeshBasicMaterial({ map: signTexture(), transparent: true, depthWrite: false }));
    sign.position.set(0, 6.9, -8.35);
    scene.add(sign);

    /* plants + coffee corner */
    const plantAt = (x: number, z: number, s = 1) => {
      const g = new THREE.Group();
      const pot = new THREE.Mesh(new THREE.CylinderGeometry(0.26, 0.2, 0.42, 14), new THREE.MeshStandardMaterial({ color: 0x78350f, roughness: 0.8 }));
      pot.position.y = 0.21; pot.castShadow = true;
      g.add(pot);
      const leafMat = new THREE.MeshStandardMaterial({ color: 0x1fae74, roughness: 0.75 });
      [[0, 0.95, 0, 0.42], [0.24, 0.78, 0.1, 0.3], [-0.22, 0.8, -0.08, 0.32]].forEach(([lx, ly, lz, r]) => {
        const leaf = new THREE.Mesh(new THREE.SphereGeometry(r!, 12, 10), leafMat);
        leaf.position.set(lx!, ly!, lz!);
        leaf.castShadow = true;
        g.add(leaf);
      });
      g.position.set(x, 0, z);
      g.scale.setScalar(s);
      scene.add(g);
    };
    plantAt(-12.2, -6.8, 1.25);
    plantAt(12.2, -6.8, 1.25);
    plantAt(-12.4, 6.9, 1);
    plantAt(12.4, 6.9, 1);

    const coffeeTable = new THREE.Mesh(new RoundedBoxGeometry(1.5, 0.08, 0.8, 2, 0.03), new THREE.MeshStandardMaterial({ color: 0x23232f, roughness: 0.5 }));
    coffeeTable.position.set(11.6, 0.75, 3.4);
    coffeeTable.castShadow = true;
    scene.add(coffeeTable);
    const machine = new THREE.Mesh(new RoundedBoxGeometry(0.55, 0.7, 0.5, 2, 0.05), new THREE.MeshStandardMaterial({ color: 0x2e2e40, roughness: 0.3, metalness: 0.6 }));
    machine.position.set(11.6, 1.15, 3.4);
    machine.castShadow = true;
    scene.add(machine);
    const machineGlow = new THREE.Mesh(new THREE.PlaneGeometry(0.3, 0.08), new THREE.MeshBasicMaterial({ color: 0x14f195 }));
    machineGlow.position.set(11.6, 1.32, 3.66);
    scene.add(machineGlow);

    /* ---------- moon-base props: the moon, a rocket, coin stacks ---------- */
    const floaters: THREE.Group[] = [];
    const moonBall = new THREE.Mesh(new THREE.SphereGeometry(1.05, 28, 22), new THREE.MeshStandardMaterial({ color: 0xf5f0dc, roughness: 0.9, emissive: 0x555033, emissiveIntensity: 0.35 }));
    moonBall.position.set(-10.6, 5.6, -7.6);
    scene.add(moonBall);
    [[-0.3, 0.25, 0.92, 0.16], [0.38, -0.2, 0.88, 0.12], [0.05, 0.55, 0.95, 0.1]].forEach(([cx, cy, cz, cr]) => {
      const crater = new THREE.Mesh(new THREE.CircleGeometry(cr!, 14), new THREE.MeshStandardMaterial({ color: 0xd8d2b8, roughness: 1 }));
      crater.position.set(-10.6 + cx!, 5.6 + cy!, -7.6 + cz!);
      scene.add(crater);
    });
    const rocket = new THREE.Group();
    const rocketBody = new THREE.Mesh(new THREE.CylinderGeometry(0.34, 0.4, 1.5, 18), new THREE.MeshStandardMaterial({ color: 0xf2f2f7, roughness: 0.3, metalness: 0.5 }));
    rocketBody.position.y = 0.95; rocketBody.castShadow = true; rocket.add(rocketBody);
    const rocketNose = new THREE.Mesh(new THREE.ConeGeometry(0.34, 0.62, 18), new THREE.MeshStandardMaterial({ color: 0xfb4d6d, roughness: 0.35, metalness: 0.4 }));
    rocketNose.position.y = 2.0; rocketNose.castShadow = true; rocket.add(rocketNose);
    const rocketWindow = new THREE.Mesh(new THREE.CircleGeometry(0.13, 16), new THREE.MeshBasicMaterial({ color: 0x38bdf8 }));
    rocketWindow.position.set(0, 1.25, 0.36); rocket.add(rocketWindow);
    [-1, 1].forEach((sd) => {
      const fin = new THREE.Mesh(new RoundedBoxGeometry(0.08, 0.55, 0.34, 2, 0.03), new THREE.MeshStandardMaterial({ color: 0xfb4d6d, roughness: 0.4 }));
      fin.position.set(sd * 0.42, 0.42, 0); fin.rotation.z = sd * -0.35; rocket.add(fin);
    });
    const flame = new THREE.Mesh(new THREE.ConeGeometry(0.2, 0.55, 12), new THREE.MeshBasicMaterial({ color: 0xffb224 }));
    flame.rotation.x = Math.PI; flame.position.y = -0.05; rocket.add(flame);
    rocket.position.set(10.9, 0.1, -6.4);
    rocket.rotation.z = -0.1;
    scene.add(rocket);
    floaters.push(rocket);
    const coinMat = new THREE.MeshStandardMaterial({ color: 0xffd166, roughness: 0.25, metalness: 0.9, emissive: 0x664d00, emissiveIntensity: 0.35 });
    const coinStack = (x: number, z: number, n: number) => {
      const g = new THREE.Group();
      for (let i = 0; i < n; i++) {
        const coin = new THREE.Mesh(new THREE.CylinderGeometry(0.3, 0.3, 0.07, 22), coinMat);
        coin.position.y = 0.05 + i * 0.075; coin.castShadow = true; g.add(coin);
      }
      g.position.set(x, 0, z); scene.add(g);
    };
    coinStack(-12.1, 2.2, 7); coinStack(-11.4, 2.9, 4); coinStack(12.2, -1.8, 6); coinStack(11.5, -1.1, 3);
    [[-4.5, -6.9], [4.8, -6.9], [0, -7.3]].forEach(([fx, fz], fi) => {
      const g = new THREE.Group();
      const coin = new THREE.Mesh(new THREE.CylinderGeometry(0.42, 0.42, 0.09, 26), coinMat);
      coin.rotation.x = Math.PI / 2.4; coin.castShadow = true; g.add(coin);
      const star = new THREE.Mesh(new THREE.OctahedronGeometry(0.12), new THREE.MeshBasicMaterial({ color: fi % 2 ? 0x14f195 : 0xfb7185 }));
      star.position.set(0.5, 0.42, 0.1); g.add(star);
      g.position.set(fx!, 3.4 + fi * 0.5, fz!);
      scene.add(g); floaters.push(g);
    });

    /* ---------- desks + agents ---------- */
    const deskGroups: THREE.Group[] = [];
    const rings = new Map<number, THREE.Mesh>();
    const charts: ReturnType<typeof chartTexture>[] = [];
    /* Phase 3 registries: role-workstation animatables + desk positions
       for the fly-to-desk camera */
    const beacons: { mat: THREE.MeshStandardMaterial; working: boolean; heat: number }[] = [];
    const deskHolos: { g: THREE.Group; working: boolean }[] = [];
    const deskPos = new Map<number, THREE.Vector3>();
    const deskRy = new Map<number, number>();
    const bubbles = new Map<number, { spr: THREE.Sprite; redraw: (t: OfficeThought | null) => void }>();
    const labels = new Map<number, { redraw: (l: AgentLifeState) => void }>();
    type EyePart = { o: THREE.Object3D; bx: number; by: number; bsy: number };
    type Walker = {
      id: number;
      root: THREE.Group; char: THREE.Group;
      legL: { thigh: THREE.Group; shin: THREE.Group };
      legR: { thigh: THREE.Group; shin: THREE.Group };
      armL: { arm: THREE.Group; fore: THREE.Group };
      armR: { arm: THREE.Group; fore: THREE.Group };
      head: THREE.Group;
      eyes: EyePart[];
      life: AgentLifeState;
      coreColor: number;
      persona: ReturnType<typeof personaFor>;
      core: THREE.MeshStandardMaterial;
      dish?: THREE.Group;
      pulseMats?: THREE.MeshStandardMaterial[];
      home: THREE.Vector3; homeRy: number;
      board: THREE.Vector3; boardRy: number;
      queue: THREE.Vector3[]; anchor: "home" | "board";
      phase: number; working: boolean; speed: number;
    };
    const walkers: Walker[] = [];
    let boardIdx = 1;
    const chiefPos = new THREE.Vector3(0, 1.8, -5.7);

    const deskMembers = members.slice(0, 6);
    deskMembers.forEach((m, i) => {
      const slot = SLOTS[i % SLOTS.length]!;
      const v = memeVariant(m.name);
      const pal = MEME_PALETTES[v] ?? paletteFor(m.name, "generic");
      const workingNow = m.status === "running";
      const g = new THREE.Group();
      g.position.set(slot.x, 0, slot.z);
      g.rotation.y = slot.ry;
      g.userData.memberId = m.id;
      scene.add(g);
      deskGroups.push(g);
      if (m.isChief) chiefPos.set(slot.x, 1.6, slot.z);

      const wood = new THREE.MeshStandardMaterial({ color: 0x262636, roughness: 0.42, metalness: 0.15 });
      const darkMetal = new THREE.MeshStandardMaterial({ color: 0x17171f, roughness: 0.35, metalness: 0.55 });

      const top = new THREE.Mesh(new RoundedBoxGeometry(2.3, 0.09, 0.95, 3, 0.035), wood);
      top.position.y = 0.78;
      top.castShadow = true; top.receiveShadow = true;
      g.add(top);
      [-0.95, 0.95].forEach((lx) => {
        const leg = new THREE.Mesh(new THREE.BoxGeometry(0.08, 0.78, 0.8), darkMetal);
        leg.position.set(lx, 0.39, 0);
        leg.castShadow = true;
        g.add(leg);
      });
      const modesty = new THREE.Mesh(new THREE.BoxGeometry(2.1, 0.5, 0.05), wood);
      modesty.position.set(0, 0.5, 0.42);
      g.add(modesty);
      deskPos.set(m.id, new THREE.Vector3(slot.x, 0, slot.z));
      deskRy.set(m.id, slot.ry);

      /* Phase 3 — department zone: a tinted floor pad under the desk and
         a glowing floor plate in front of it naming the department */
      const dept = deptFor(m);
      const pad = new THREE.Mesh(new THREE.PlaneGeometry(3.5, 2.9), new THREE.MeshBasicMaterial({ color: new THREE.Color(dept.color), transparent: true, opacity: 0.05, depthWrite: false }));
      pad.rotation.x = -Math.PI / 2;
      pad.position.set(0, 0.016, -0.35);
      g.add(pad);
      const plate = new THREE.Mesh(new THREE.PlaneGeometry(2.9, 2.9 * (104 / 768)), new THREE.MeshBasicMaterial({ map: deptPlateTexture(dept.dept, dept.color), transparent: true, depthWrite: false }));
      plate.rotation.x = -Math.PI / 2;
      plate.position.set(0, 0.03, 1.66);
      plate.renderOrder = 2;
      g.add(plate);

      /* monitor with a live chart */
      const chart = chartTexture(i * 1.7 + 1, workingNow);
      charts.push(chart);
      const frameM = new THREE.Mesh(new RoundedBoxGeometry(1.02, 0.64, 0.05, 3, 0.02), darkMetal);
      frameM.position.set(-0.28, 1.22, -0.18);
      frameM.castShadow = true;
      g.add(frameM);
      const screen = new THREE.Mesh(new THREE.PlaneGeometry(0.94, 0.56), new THREE.MeshBasicMaterial({ map: chart.tex }));
      screen.position.set(-0.28, 1.22, -0.15);
      g.add(screen);
      const stand = new THREE.Mesh(new THREE.CylinderGeometry(0.035, 0.05, 0.34, 10), darkMetal);
      stand.position.set(-0.28, 0.95, -0.18);
      g.add(stand);
      /* second small monitor for the chief */
      if (m.isChief) {
        const chart2 = chartTexture(9.3, workingNow);
        charts.push(chart2);
        const f2 = new THREE.Mesh(new RoundedBoxGeometry(0.72, 0.5, 0.05, 3, 0.02), darkMetal);
        f2.position.set(0.62, 1.16, -0.14);
        f2.rotation.y = -0.35;
        g.add(f2);
        const s2 = new THREE.Mesh(new THREE.PlaneGeometry(0.65, 0.43), new THREE.MeshBasicMaterial({ map: chart2.tex }));
        s2.position.set(0.6, 1.16, -0.11);
        s2.rotation.y = -0.35;
        g.add(s2);
      }
      /* Phase 3 — the role workstation: each desk carries the kit its
         job actually uses. Extra monitors run through
         chartTexture(workingNow), so an idle agent's whole array reads
         STANDBY; the shield beacon's colour comes from the real daily-
         loss / drawdown readings; dishes and holograms stay dark or
         still while their agent is not running. */
      const addMonitor = (w: number, h: number, x: number, y: number, z: number, mry: number, seed: number) => {
        const ct = chartTexture(seed, workingNow);
        charts.push(ct);
        const f = new THREE.Mesh(new RoundedBoxGeometry(w + 0.07, h + 0.07, 0.05, 3, 0.02), darkMetal);
        f.position.set(x, y, z);
        f.rotation.y = mry;
        f.castShadow = true;
        g.add(f);
        const s = new THREE.Mesh(new THREE.PlaneGeometry(w, h), new THREE.MeshBasicMaterial({ map: ct.tex }));
        s.position.set(x + Math.sin(mry) * 0.032, y, z + Math.cos(mry) * 0.032);
        s.rotation.y = mry;
        g.add(s);
        const st = new THREE.Mesh(new THREE.CylinderGeometry(0.03, 0.045, 0.16, 8), darkMetal);
        st.position.set(x, 0.9, z);
        g.add(st);
      };
      const nm = (m.name || "").toLowerCase();
      if (nm.includes("hype")) {
        /* Hype Scout's signal dish + trending-feed monitor — the dish
           sweeps only while the scout is actually running */
        addMonitor(0.66, 0.46, 0.58, 1.17, -0.08, -0.42, i * 3.7 + 6.1);
        const dishG = new THREE.Group();
        const mast = new THREE.Mesh(new THREE.CylinderGeometry(0.02, 0.03, 0.22, 8), darkMetal);
        mast.position.y = 0.11;
        dishG.add(mast);
        const bowl = new THREE.Mesh(new THREE.SphereGeometry(0.16, 18, 10, 0, Math.PI * 2, 0, Math.PI * 0.55), new THREE.MeshStandardMaterial({ color: 0xc7ccd8, roughness: 0.3, metalness: 0.9, side: THREE.DoubleSide }));
        bowl.rotation.x = Math.PI - 0.6;
        bowl.position.y = 0.26;
        bowl.castShadow = true;
        dishG.add(bowl);
        dishG.position.set(0.92, 0.83, 0.2);
        g.add(dishG);
        deskHolos.push({ g: dishG, working: workingNow });
      } else if (v === "degen") {
        /* triple-monitor sweep array */
        addMonitor(0.62, 0.44, -0.98, 1.18, -0.02, 0.52, i * 2.3 + 4.1);
        addMonitor(0.62, 0.44, 0.48, 1.18, -0.02, -0.52, i * 2.9 + 7.3);
      } else if (v === "sniper") {
        /* targeting monitor + a floating target ring that turns only
           while the sniper is running */
        addMonitor(0.66, 0.46, 0.58, 1.17, -0.08, -0.42, i * 3.1 + 5.2);
        const tG = new THREE.Group();
        const proj = new THREE.Mesh(new THREE.CylinderGeometry(0.07, 0.09, 0.04, 14), darkMetal);
        proj.position.y = 0.02;
        tG.add(proj);
        const tMat = new THREE.MeshStandardMaterial({ color: 0x0b0b12, emissive: 0x38bdf8, emissiveIntensity: workingNow ? 1.2 : 0.2, roughness: 0.3, transparent: true, opacity: 0.95 });
        const tRing = new THREE.Mesh(new THREE.TorusGeometry(0.13, 0.012, 8, 28), tMat);
        tRing.position.y = 0.3;
        tG.add(tRing);
        const tDot = new THREE.Mesh(new THREE.SphereGeometry(0.03, 10, 8), tMat);
        tDot.position.y = 0.3;
        tG.add(tDot);
        tG.position.set(0.82, 0.83, 0.24);
        g.add(tG);
        deskHolos.push({ g: tG, working: workingNow });
      } else if (v === "volshield") {
        /* exposure beacon — colour from the REAL risk readings */
        const heat = Math.max(dailyLossPct, drawdownPct);
        const bCol = heat >= 75 ? 0xfb4d6d : heat >= 45 ? 0xffb224 : 0x14f195;
        const bMat = new THREE.MeshStandardMaterial({ color: 0x111118, emissive: bCol, emissiveIntensity: workingNow ? 1.4 : 0.15, roughness: 0.3 });
        const bBase = new THREE.Mesh(new THREE.CylinderGeometry(0.05, 0.07, 0.05, 12), darkMetal);
        bBase.position.set(0.92, 0.85, 0.18);
        g.add(bBase);
        const bDome = new THREE.Mesh(new THREE.SphereGeometry(0.055, 14, 10, 0, Math.PI * 2, 0, Math.PI / 2), bMat);
        bDome.position.set(0.92, 0.88, 0.18);
        g.add(bDome);
        beacons.push({ mat: bMat, working: workingNow, heat });
      } else if (v === "moonshot") {
        /* command holo projector — spins only while Moonshot is running */
        const holoG = new THREE.Group();
        const proj = new THREE.Mesh(new THREE.CylinderGeometry(0.07, 0.09, 0.04, 14), darkMetal);
        proj.position.y = 0.02;
        holoG.add(proj);
        const hMat = new THREE.MeshStandardMaterial({ color: 0x0b0b12, emissive: 0xffd166, emissiveIntensity: workingNow ? 1.2 : 0.2, roughness: 0.3, transparent: true, opacity: 0.95 });
        const hRing = new THREE.Mesh(new THREE.TorusGeometry(0.13, 0.012, 8, 28), hMat);
        hRing.rotation.x = Math.PI / 2.4;
        hRing.position.y = 0.3;
        holoG.add(hRing);
        const hGem = new THREE.Mesh(new THREE.OctahedronGeometry(0.05), hMat);
        hGem.position.y = 0.3;
        holoG.add(hGem);
        holoG.position.set(0.8, 0.83, 0.24);
        g.add(holoG);
        deskHolos.push({ g: holoG, working: workingNow });
      }
      const kb = new THREE.Mesh(new RoundedBoxGeometry(0.62, 0.03, 0.2, 2, 0.01), darkMetal);
      kb.position.set(-0.28, 0.84, 0.12);
      g.add(kb);
      const mug = new THREE.Mesh(new THREE.CylinderGeometry(0.05, 0.045, 0.1, 12), new THREE.MeshStandardMaterial({ color: 0xf2f2f7, roughness: 0.4 }));
      mug.position.set(0.42, 0.88, 0.1);
      mug.castShadow = true;
      g.add(mug);
      const deskPlant = new THREE.Mesh(new THREE.SphereGeometry(0.075, 10, 8), new THREE.MeshStandardMaterial({ color: 0x1fae74, roughness: 0.8 }));
      deskPlant.position.set(0.85, 0.9, -0.2);
      g.add(deskPlant);

      /* chair */
      const chairMat = new THREE.MeshStandardMaterial({ color: 0x1b1b28, roughness: 0.6 });
      const seat = new THREE.Mesh(new RoundedBoxGeometry(0.62, 0.07, 0.58, 2, 0.03), chairMat);
      seat.position.set(0, 0.48, -0.78);
      seat.castShadow = true;
      g.add(seat);
      const back = new THREE.Mesh(new RoundedBoxGeometry(0.62, 0.72, 0.07, 2, 0.03), chairMat);
      back.position.set(0, 0.92, -1.05);
      back.castShadow = true;
      g.add(back);

      /* the agent — a real little robot in its fleet colours: jointed
         legs, an armoured torso with a glowing chest core, jointed arms
         and a metal head whose face is built from 3D eyes, a visor
         plate and lights — geometry only, no portrait image. The root lives at scene level so the robot can get up
         and WALK: to the big screen when the council sits, back to its
         desk afterwards. Seated, the pelvis rests on the chair (root
         y 0.16) with thighs forward and shins hanging, like sitting. */
      const root = new THREE.Group();
      const seatWorld = new THREE.Vector3(0, 0.16, -0.72)
        .applyAxisAngle(new THREE.Vector3(0, 1, 0), slot.ry)
        .add(new THREE.Vector3(slot.x, 0, slot.z));
      root.position.copy(seatWorld);
      root.rotation.y = slot.ry;
      root.userData.memberId = m.id;
      scene.add(root);
      deskGroups.push(root);
      const agent = new THREE.Group();
      root.add(agent);
      if (m.isChief) agent.scale.setScalar(1.1);
      const armorMat = new THREE.MeshStandardMaterial({ color: new THREE.Color(pal.bg2), roughness: 0.3, metalness: 0.8 });
      const trimMat = new THREE.MeshStandardMaterial({ color: new THREE.Color(m.isChief ? "#FFD166" : pal.accent), roughness: 0.3, metalness: 0.85 });
      const botDark = new THREE.MeshStandardMaterial({ color: 0x23232f, roughness: 0.4, metalness: 0.7 });
      const jointMat = new THREE.MeshStandardMaterial({ color: 0x14141c, roughness: 0.45, metalness: 0.6 });

      /* legs — thigh + shin joints, so the robot sits, stands and walks */
      const makeLeg = (side: number) => {
        const thigh = new THREE.Group();
        thigh.position.set(side * 0.13, 0.44, 0);
        const thighMesh = new THREE.Mesh(new THREE.CapsuleGeometry(0.07, 0.13, 4, 10), armorMat);
        thighMesh.position.y = -0.11;
        thighMesh.castShadow = true;
        thigh.add(thighMesh);
        const shin = new THREE.Group();
        shin.position.y = -0.23;
        thigh.add(shin);
        const shinMesh = new THREE.Mesh(new THREE.CapsuleGeometry(0.056, 0.12, 4, 10), botDark);
        shinMesh.position.y = -0.1;
        shinMesh.castShadow = true;
        shin.add(shinMesh);
        const boot = new THREE.Mesh(new RoundedBoxGeometry(0.15, 0.08, 0.25, 2, 0.03), jointMat);
        boot.position.set(0, -0.205, 0.035);
        boot.castShadow = true;
        shin.add(boot);
        agent.add(thigh);
        return { thigh, shin };
      };
      const legL = makeLeg(-1);
      const legR = makeLeg(1);

      /* pelvis + armoured torso with a glowing chest core */
      const pelvis = new THREE.Mesh(new RoundedBoxGeometry(0.42, 0.2, 0.3, 2, 0.05), botDark);
      pelvis.position.y = 0.52;
      pelvis.castShadow = true;
      agent.add(pelvis);
      const torso = new THREE.Mesh(new RoundedBoxGeometry(0.56, 0.52, 0.38, 3, 0.07), armorMat);
      torso.position.y = 0.86;
      torso.castShadow = true;
      agent.add(torso);
      const chestPlate = new THREE.Mesh(new RoundedBoxGeometry(0.4, 0.36, 0.05, 2, 0.02), botDark);
      chestPlate.position.set(0, 0.9, 0.185);
      agent.add(chestPlate);
      const coreMat = new THREE.MeshStandardMaterial({ color: 0x111118, emissive: new THREE.Color(pal.accent), emissiveIntensity: workingNow ? 1.6 : 0.25, roughness: 0.3 });
      const core = new THREE.Mesh(new THREE.CylinderGeometry(0.07, 0.07, 0.03, 20), coreMat);
      core.rotation.x = Math.PI / 2;
      core.position.set(0, 0.9, 0.215);
      agent.add(core);
      const coreRing = new THREE.Mesh(new THREE.TorusGeometry(0.098, 0.014, 8, 24), trimMat);
      coreRing.position.set(0, 0.9, 0.21);
      agent.add(coreRing);

      /* arms — shoulder pad, upper arm, forearm joint posed at the keys */
      const makeArm = (side: number) => {
        const arm = new THREE.Group();
        arm.position.set(side * 0.35, 1.06, 0);
        arm.rotation.z = side * -0.12;
        const pad = new THREE.Mesh(new THREE.SphereGeometry(0.115, 14, 12), trimMat);
        pad.castShadow = true;
        arm.add(pad);
        const upper = new THREE.Mesh(new THREE.CapsuleGeometry(0.062, 0.15, 4, 10), armorMat);
        upper.position.y = -0.15;
        upper.castShadow = true;
        arm.add(upper);
        const fore = new THREE.Group();
        fore.position.y = -0.3;
        fore.rotation.x = -0.95;
        arm.add(fore);
        const foreMesh = new THREE.Mesh(new THREE.CapsuleGeometry(0.052, 0.13, 4, 10), botDark);
        foreMesh.position.y = -0.11;
        foreMesh.castShadow = true;
        fore.add(foreMesh);
        const hand = new THREE.Mesh(new THREE.SphereGeometry(0.06, 10, 8), jointMat);
        hand.position.y = -0.24;
        fore.add(hand);
        agent.add(arm);
        return { arm, fore };
      };
      const armL = makeArm(-1);
      const armR = makeArm(1);

      /* neck + head — PURE 3D GEOMETRY, no image anywhere on the head.
         Each robot's face is built from meshes: a dark glossy visor
         plate (geometry), glowing 3D eyes, light-strip mouth, cheek
         lights and brow — in that agent's fleet colours. The skull is
         tinted metal in the avatar's palette, and the signature feature
         is real geometry: Jarvis's gold crown, Analyst's glowing round
         glasses, Scanner's rotating radar dish + scanning eye,
         Strategist's headset + boom mic, Guardian's energy shield.
         The 2D portrait is NOT loaded, textured or pasted here at all. */
      const neck = new THREE.Mesh(new THREE.CylinderGeometry(0.07, 0.09, 0.12, 12), jointMat);
      neck.position.y = 1.17;
      agent.add(neck);
      const headG = new THREE.Group();
      headG.position.y = 1.44;
      agent.add(headG);
      const spec = HEAD_SPECS[v];
      let dishGroup: THREE.Group | undefined;
      const eyeParts: EyePart[] = [];
      const pulseMats: THREE.MeshStandardMaterial[] = [];
      const glowPulse = (hex: number, base: number) => {
        const gm = new THREE.MeshStandardMaterial({ color: 0x0b0b12, emissive: new THREE.Color(hex), emissiveIntensity: base, roughness: 0.35 });
        gm.userData.base = base;
        pulseMats.push(gm);
        return gm;
      };
      const tube = (from: THREE.Vector3, to: THREE.Vector3, r: number, mat: THREE.Material) => {
        const dir = to.clone().sub(from);
        const len = dir.length();
        const mesh = new THREE.Mesh(new THREE.CylinderGeometry(r, r, len, 8), mat);
        mesh.position.copy(from).addScaledVector(dir, 0.5);
        mesh.quaternion.setFromUnitVectors(new THREE.Vector3(0, 1, 0), dir.normalize());
        mesh.castShadow = true;
        return mesh;
      };
      const earPods = (ringMat: THREE.Material) => {
        [-1, 1].forEach((side) => {
          const pod = new THREE.Mesh(new THREE.CylinderGeometry(0.085, 0.085, 0.07, 16), botDark);
          pod.rotation.z = Math.PI / 2;
          pod.position.set(side * 0.3, 0, 0);
          headG.add(pod);
          const podRing = new THREE.Mesh(new THREE.TorusGeometry(0.058, 0.012, 8, 20), ringMat);
          podRing.rotation.y = Math.PI / 2;
          podRing.position.set(side * 0.34, 0, 0);
          headG.add(podRing);
        });
      };

      if (spec) {
        const silverMat = new THREE.MeshStandardMaterial({ color: spec.shell, roughness: 0.28, metalness: 0.9 });
        const primaryMat = new THREE.MeshStandardMaterial({ color: spec.primary, roughness: 0.3, metalness: 0.85 });
        const goldMat = new THREE.MeshStandardMaterial({ color: 0xffd166, roughness: 0.22, metalness: 1, emissive: 0x664d00, emissiveIntensity: 0.4 });
        const glowMat = glowPulse(spec.glow, 1.35);
        const eyeMat = glowPulse(spec.glow, 2.1);
        const darkVisorMat = new THREE.MeshStandardMaterial({ color: 0x07070f, roughness: 0.16, metalness: 0.75, emissive: new THREE.Color(spec.glow), emissiveIntensity: 0.12 });
        /* skull — solid tinted-metal helm in the avatar's proportions */
        if (spec.skull === "round") {
          const dome = new THREE.Mesh(new THREE.SphereGeometry(0.31, 32, 24), silverMat);
          dome.scale.set(spec.w / 0.62, spec.h / 0.62, spec.d / 0.62);
          dome.castShadow = true;
          headG.add(dome);
          const cap = new THREE.Mesh(new THREE.SphereGeometry(0.315, 32, 16, 0, Math.PI * 2, 0, Math.PI * 0.42), primaryMat);
          cap.scale.copy(dome.scale);
          cap.position.y = 0.012;
          headG.add(cap);
        } else if (spec.skull === "dome") {
          const base = new THREE.Mesh(new RoundedBoxGeometry(spec.w, spec.h * 0.82, spec.d, 4, 0.09), silverMat);
          base.position.y = -spec.h * 0.09;
          base.castShadow = true;
          headG.add(base);
          const dome = new THREE.Mesh(new THREE.SphereGeometry(spec.w / 2, 32, 18, 0, Math.PI * 2, 0, Math.PI / 2), primaryMat);
          dome.scale.set(1, 0.58, spec.d / spec.w);
          dome.position.y = spec.h * 0.32;
          dome.castShadow = true;
          headG.add(dome);
          const sidePanelL = new THREE.Mesh(new RoundedBoxGeometry(0.04, spec.h * 0.5, spec.d * 0.72, 2, 0.015), primaryMat);
          sidePanelL.position.set(-spec.w / 2 + 0.01, -0.04, 0);
          headG.add(sidePanelL);
          const sidePanelR = sidePanelL.clone();
          sidePanelR.position.x = spec.w / 2 - 0.01;
          headG.add(sidePanelR);
        } else {
          const helm = new THREE.Mesh(new RoundedBoxGeometry(spec.w, spec.h, spec.d, 4, 0.09), silverMat);
          helm.castShadow = true;
          headG.add(helm);
          const topPlate = new THREE.Mesh(new RoundedBoxGeometry(spec.w * 0.92, 0.09, spec.d * 0.9, 2, 0.03), primaryMat);
          topPlate.position.y = spec.h / 2 - 0.03;
          headG.add(topPlate);
          const jaw = new THREE.Mesh(new RoundedBoxGeometry(spec.w * 0.78, 0.16, spec.d * 0.86, 2, 0.04), primaryMat);
          jaw.position.y = -spec.h / 2 + 0.07;
          headG.add(jaw);
          if (spec.skull === "tall") {
            const brow = new THREE.Mesh(new RoundedBoxGeometry(spec.w * 0.72, 0.07, 0.06, 2, 0.02), goldMat);
            brow.position.set(0, spec.h * 0.2, spec.d / 2 - 0.002);
            headG.add(brow);
            [-1, 1].forEach((s) => {
              const fin = new THREE.Mesh(new RoundedBoxGeometry(0.035, spec.h * 0.55, spec.d * 0.7, 2, 0.012), goldMat);
              fin.position.set(s * (spec.w / 2 - 0.008), 0.02, -0.02);
              headG.add(fin);
            });
          } else {
            const brow = new THREE.Mesh(new THREE.BoxGeometry(spec.w * 0.84, 0.09, 0.055), primaryMat);
            brow.position.set(0, spec.h * 0.23, spec.d / 2 - 0.002);
            brow.rotation.x = -0.14;
            headG.add(brow);
          }
        }
        if (v !== "strategist") earPods(v === "chief" ? goldMat : primaryMat);

        /* ——— THE FACE — pure geometry: visor plate + 3D eyes + lights ———
           A recessed dark visor (a rounded box, not a texture), then
           glowing eye meshes sitting proud of it, a light-bar mouth,
           cheek lights and a forehead sensor. Nothing is an image. */
        const faceW = spec.w * 0.78;
        const faceH = spec.h * 0.58;
        const visorZ = spec.d / 2 + 0.008;
        const bezel = new THREE.Mesh(new RoundedBoxGeometry(faceW + 0.05, faceH + 0.05, 0.05, 3, 0.025), jointMat);
        bezel.position.set(0, -0.02, spec.d / 2 - 0.014);
        headG.add(bezel);
        const visor = new THREE.Mesh(new RoundedBoxGeometry(faceW, faceH, 0.035, 3, 0.045), darkVisorMat);
        visor.position.set(0, -0.02, visorZ);
        headG.add(visor);
        const faceFrontZ = visorZ + 0.022;
        // forehead sensor light
        const foreLight = new THREE.Mesh(new THREE.CapsuleGeometry(0.012, 0.07, 4, 8), glowMat);
        foreLight.rotation.z = Math.PI / 2;
        foreLight.position.set(0, faceH * 0.32 - 0.02, faceFrontZ + 0.004);
        headG.add(foreLight);
        const foreDot = new THREE.Mesh(new THREE.SphereGeometry(0.016, 10, 8), eyeMat);
        foreDot.position.set(0, faceH * 0.32 - 0.02, faceFrontZ + 0.012);
        headG.add(foreDot);
        // mouth — glowing light bar + grille slits
        const mouth = new THREE.Mesh(new RoundedBoxGeometry(0.13, 0.022, 0.014, 2, 0.008), glowMat);
        mouth.position.set(0, -faceH * 0.32 - 0.02, faceFrontZ + 0.004);
        headG.add(mouth);
        [-0.032, 0, 0.032].forEach((mx) => {
          const slit = new THREE.Mesh(new THREE.BoxGeometry(0.012, 0.028, 0.008), jointMat);
          slit.position.set(mx, -faceH * 0.32 - 0.02, faceFrontZ + 0.012);
          headG.add(slit);
        });
        // cheek lights
        [-1, 1].forEach((s) => {
          const cheek = new THREE.Mesh(new THREE.SphereGeometry(0.02, 10, 8), glowPulse(spec.glow, 0.9));
          cheek.scale.set(1.3, 0.7, 0.4);
          cheek.position.set(s * faceW * 0.34, -faceH * 0.18 - 0.02, faceFrontZ + 0.002);
          headG.add(cheek);
          // chin / jaw light dot
          const jawDot = new THREE.Mesh(new THREE.SphereGeometry(0.009, 8, 8), glowMat);
          jawDot.position.set(s * 0.055, -faceH * 0.46 - 0.02, faceFrontZ);
          headG.add(jawDot);
        });
        if (v === "scanner" || v === "sniper") {
          // Dip Sniper's face IS the scope: one big central optic with a target ring
          const ring = new THREE.Mesh(new THREE.TorusGeometry(0.105, 0.018, 12, 36), primaryMat);
          ring.position.set(0, 0.045, faceFrontZ + 0.01);
          headG.add(ring);
          const ringGlow = new THREE.Mesh(new THREE.TorusGeometry(0.082, 0.01, 10, 32), eyeMat);
          ringGlow.position.set(0, 0.045, faceFrontZ + 0.014);
          headG.add(ringGlow);
          const pupil = new THREE.Mesh(new THREE.SphereGeometry(0.042, 16, 12), eyeMat);
          pupil.scale.set(1, 1, 0.55);
          pupil.position.set(0, 0.045, faceFrontZ + 0.016);
          headG.add(pupil);
          const glint = new THREE.Mesh(new THREE.SphereGeometry(0.013, 8, 8), new THREE.MeshBasicMaterial({ color: 0xffffff }));
          glint.position.set(0.016, 0.065, faceFrontZ + 0.045);
          headG.add(glint);
          // horizontal scan bar sweeping the lower visor
          const scanBar = new THREE.Mesh(new RoundedBoxGeometry(faceW * 0.82, 0.018, 0.012, 2, 0.006), eyeMat);
          scanBar.position.set(0, -0.13, faceFrontZ + 0.006);
          headG.add(scanBar);
          [-1, 1].forEach((s) => {
            const sideEye = new THREE.Mesh(new THREE.SphereGeometry(0.014, 8, 8), eyeMat);
            sideEye.position.set(s * faceW * 0.38, 0.045, faceFrontZ + 0.004);
            headG.add(sideEye);
          });
        } else if (v === "guardian" || v === "volshield") {
          // Guardian: stern angled eyes — rotated glowing bars + cores
          [-1, 1].forEach((s) => {
            const eyeBar = new THREE.Mesh(new RoundedBoxGeometry(0.115, 0.032, 0.018, 2, 0.01), eyeMat);
            eyeBar.position.set(s * 0.115, 0.045, faceFrontZ + 0.008);
            eyeBar.rotation.z = s * -0.22;
            headG.add(eyeBar);
            const browGuard = new THREE.Mesh(new RoundedBoxGeometry(0.13, 0.02, 0.014, 2, 0.006), primaryMat);
            browGuard.position.set(s * 0.115, 0.095, faceFrontZ + 0.01);
            browGuard.rotation.z = s * -0.22;
            headG.add(browGuard);
          });
          const noseGuard = new THREE.Mesh(new THREE.ConeGeometry(0.022, 0.05, 4), primaryMat);
          noseGuard.rotation.x = Math.PI;
          noseGuard.position.set(0, -0.045, faceFrontZ + 0.006);
          headG.add(noseGuard);
        } else {
          // Jarvis / Analyst / Strategist: two round glowing 3D eyes
          [-1, 1].forEach((s) => {
            const socket = new THREE.Mesh(new THREE.TorusGeometry(0.052, 0.011, 10, 28), v === "chief" ? goldMat : primaryMat);
            socket.position.set(s * 0.115, 0.04, faceFrontZ + 0.006);
            headG.add(socket);
            const eye = new THREE.Mesh(new THREE.SphereGeometry(0.04, 16, 12), eyeMat);
            eye.scale.set(1, 1.25, 0.5);
            eye.position.set(s * 0.115, 0.04, faceFrontZ + 0.008);
            headG.add(eye);
            const glint = new THREE.Mesh(new THREE.SphereGeometry(0.011, 8, 8), new THREE.MeshBasicMaterial({ color: 0xffffff }));
            glint.position.set(s * 0.115 + 0.014, 0.062, faceFrontZ + 0.026);
            headG.add(glint);
            const browLight = new THREE.Mesh(new RoundedBoxGeometry(0.09, 0.014, 0.01, 2, 0.005), glowMat);
            browLight.position.set(s * 0.115, 0.115, faceFrontZ + 0.004);
            browLight.rotation.z = s * 0.12;
            headG.add(browLight);
          });
          if (v === "chief" || v === "moonshot") {
            const thirdEye = new THREE.Mesh(new THREE.OctahedronGeometry(0.022), goldMat);
            thirdEye.position.set(0, 0.13, faceFrontZ + 0.008);
            headG.add(thirdEye);
          }
        }

        /* ——— the signature feature, in real geometry ——— */
        if (v === "moonshot") {
          /* Moonshot's crescent moon + rocket crest, worn on top of the helm */
          const crestG = new THREE.Group();
          crestG.position.y = spec.topY + 0.04;
          const crescent = new THREE.Mesh(new THREE.TorusGeometry(0.15, 0.045, 10, 26, Math.PI * 1.45), goldMat);
          crescent.rotation.z = Math.PI * 0.78;
          crescent.castShadow = true;
          crestG.add(crescent);
          const rocketTip = new THREE.Mesh(new THREE.ConeGeometry(0.05, 0.16, 10), new THREE.MeshStandardMaterial({ color: 0xfb4d6d, roughness: 0.35, metalness: 0.4 }));
          rocketTip.position.set(0.17, 0.1, 0);
          rocketTip.rotation.z = -0.5;
          crestG.add(rocketTip);
          const crestStar = new THREE.Mesh(new THREE.OctahedronGeometry(0.035), glowMat);
          crestStar.position.set(-0.13, 0.13, 0.02);
          crestG.add(crestStar);
          headG.add(crestG);
        } else if (v === "degen") {
          /* Degen Scout's explorer goggles — real torus frames + tinted lenses, plus his dish */
          const frameMat = new THREE.MeshStandardMaterial({ color: 0x14532d, roughness: 0.3, metalness: 0.85 });
          const lensMat = glowPulse(spec.glow, 1.15); (lensMat as THREE.MeshStandardMaterial).transparent = true; (lensMat as THREE.MeshStandardMaterial).opacity = 0.5;
          [-1, 1].forEach((side) => {
            const ringGeo = new THREE.Mesh(new THREE.TorusGeometry(0.092, 0.018, 10, 28), frameMat);
            ringGeo.position.set(side * 0.115, 0.04, faceFrontZ + 0.012);
            ringGeo.castShadow = true;
            headG.add(ringGeo);
            const lens = new THREE.Mesh(new THREE.CircleGeometry(0.082, 24), lensMat);
            lens.position.set(side * 0.115, 0.04, faceFrontZ + 0.006);
            headG.add(lens);
          });
          const strap = new THREE.Mesh(new THREE.TorusGeometry(0.31, 0.02, 8, 24, Math.PI), frameMat);
          strap.position.y = 0.1;
          headG.add(strap);
          const mast = new THREE.Mesh(new THREE.CylinderGeometry(0.012, 0.018, 0.15, 8), botDark);
          mast.position.y = spec.topY + 0.06;
          headG.add(mast);
          dishGroup = new THREE.Group();
          dishGroup.position.y = spec.topY + 0.16;
          const bowl = new THREE.Mesh(new THREE.SphereGeometry(0.1, 22, 12, 0, Math.PI * 2, 0, Math.PI * 0.55), new THREE.MeshStandardMaterial({ color: 0xd9f99d, roughness: 0.3, metalness: 0.9, side: THREE.DoubleSide }));
          bowl.rotation.x = Math.PI - 0.5;
          bowl.castShadow = true;
          dishGroup.add(bowl);
          const hub = new THREE.Mesh(new THREE.SphereGeometry(0.018, 10, 8), glowPulse(spec.glow, 1.8));
          hub.position.set(0, 0.05, 0.04);
          dishGroup.add(hub);
          headG.add(dishGroup);
        } else if (v === "sniper") {
          /* Dip Sniper's target scope on a forehead mount — rings + crosshair */
          const scopeMat = new THREE.MeshStandardMaterial({ color: 0x1e3a5f, roughness: 0.3, metalness: 0.85 });
          const mount = new THREE.Mesh(new THREE.CylinderGeometry(0.02, 0.03, 0.09, 8), botDark);
          mount.position.set(0, spec.topY + 0.02, 0.1);
          headG.add(mount);
          const scopeG = new THREE.Group();
          scopeG.position.set(0, spec.topY + 0.1, 0.1);
          const tubeM = new THREE.Mesh(new THREE.CylinderGeometry(0.055, 0.055, 0.2, 16), scopeMat);
          tubeM.rotation.x = Math.PI / 2;
          tubeM.castShadow = true;
          scopeG.add(tubeM);
          const scopeRing = new THREE.Mesh(new THREE.TorusGeometry(0.058, 0.012, 8, 22), glowPulse(spec.glow, 1.5));
          scopeRing.position.z = 0.1;
          scopeG.add(scopeRing);
          const crossV = new THREE.Mesh(new THREE.BoxGeometry(0.006, 0.085, 0.004), glowMat);
          crossV.position.z = 0.104;
          scopeG.add(crossV);
          const crossH = new THREE.Mesh(new THREE.BoxGeometry(0.085, 0.006, 0.004), glowMat);
          crossH.position.z = 0.104;
          scopeG.add(crossH);
          headG.add(scopeG);
        } else if (v === "chief") {
          /* Jarvis's gold crown, worn on top of the helm */
          const crown = new THREE.Group();
          crown.position.y = spec.topY - 0.015;
          const band = new THREE.Mesh(new THREE.CylinderGeometry(0.19, 0.2, 0.09, 24, 1, true), goldMat);
          band.castShadow = true;
          crown.add(band);
          const bandBase = new THREE.Mesh(new THREE.TorusGeometry(0.195, 0.014, 8, 28), goldMat);
          bandBase.rotation.x = Math.PI / 2;
          bandBase.position.y = -0.04;
          crown.add(bandBase);
          [-52, -26, 0, 26, 52, 128, 180, 232].forEach((deg) => {
            const a = (deg * Math.PI) / 180;
            const tall = deg === 0;
            const spike = new THREE.Mesh(new THREE.ConeGeometry(0.03, tall ? 0.14 : 0.1, 8), goldMat);
            spike.position.set(Math.sin(a) * 0.19, 0.045 + (tall ? 0.075 : 0.055), Math.cos(a) * 0.19);
            spike.castShadow = true;
            crown.add(spike);
          });
          [-26, 0, 26].forEach((deg) => {
            const a = (deg * Math.PI) / 180;
            const gem = new THREE.Mesh(new THREE.SphereGeometry(0.017, 10, 8), glowMat);
            gem.position.set(Math.sin(a) * 0.198, 0, Math.cos(a) * 0.198);
            crown.add(gem);
          });
          headG.add(crown);
        } else if (v === "analyst") {
          /* Analyst's round glowing glasses — real torus frames + emissive lenses over the 3D eyes */
          const frameMat = new THREE.MeshStandardMaterial({ color: 0x2b3444, roughness: 0.3, metalness: 0.85 });
          const lensMat = glowPulse(spec.glow, 1.15); (lensMat as THREE.MeshStandardMaterial).transparent = true; (lensMat as THREE.MeshStandardMaterial).opacity = 0.55;
          [-1, 1].forEach((side) => {
            const ringGeo = new THREE.Mesh(new THREE.TorusGeometry(0.088, 0.017, 10, 28), frameMat);
            ringGeo.position.set(side * 0.115, 0.04, faceFrontZ + 0.012);
            ringGeo.castShadow = true;
            headG.add(ringGeo);
            const lens = new THREE.Mesh(new THREE.CircleGeometry(0.079, 24), lensMat);
            lens.position.set(side * 0.115, 0.04, faceFrontZ + 0.006);
            headG.add(lens);
            const armBar = new THREE.Mesh(new THREE.BoxGeometry(0.018, 0.015, 0.27), frameMat);
            armBar.position.set(side * (spec.w / 2 - 0.045), 0.06, spec.d / 2 - 0.1);
            headG.add(armBar);
          });
          const bridge = new THREE.Mesh(new THREE.BoxGeometry(0.07, 0.02, 0.02), frameMat);
          bridge.position.set(0, 0.055, faceFrontZ + 0.012);
          headG.add(bridge);
        } else if (v === "scanner") {
          /* Scanner's radar dish on a mast — it sweeps while he works */
          const mast = new THREE.Mesh(new THREE.CylinderGeometry(0.013, 0.02, 0.17, 8), botDark);
          mast.position.y = spec.topY + 0.07;
          mast.castShadow = true;
          headG.add(mast);
          dishGroup = new THREE.Group();
          dishGroup.position.y = spec.topY + 0.17;
          const bowl = new THREE.Mesh(new THREE.SphereGeometry(0.115, 22, 12, 0, Math.PI * 2, 0, Math.PI * 0.55), new THREE.MeshStandardMaterial({ color: 0xc7ccd8, roughness: 0.3, metalness: 0.9, side: THREE.DoubleSide }));
          bowl.rotation.x = Math.PI - 0.5;
          bowl.castShadow = true;
          dishGroup.add(bowl);
          const hub = new THREE.Mesh(new THREE.SphereGeometry(0.02, 10, 8), glowPulse(spec.glow, 1.8));
          hub.position.set(0, 0.055, 0.045);
          dishGroup.add(hub);
          dishGroup.add(tube(new THREE.Vector3(0, 0, 0), new THREE.Vector3(0, 0.05, 0.04), 0.007, botDark));
          headG.add(dishGroup);
          /* extra scanning-eye halo above the visor eye */
          const eyeRing = new THREE.Mesh(new THREE.TorusGeometry(0.072, 0.013, 10, 28), glowPulse(spec.glow, 1.6));
          eyeRing.position.set(0, 0.03, faceFrontZ + 0.01);
          headG.add(eyeRing);
          const eyeCore = new THREE.Mesh(new THREE.SphereGeometry(0.027, 12, 10), glowPulse(spec.glow, 1.9));
          eyeCore.position.set(0, 0.03, faceFrontZ + 0.012);
          headG.add(eyeCore);
        } else if (v === "strategist") {
          /* Strategist's headset: band over the dome, big cups, boom mic */
          const band = new THREE.Mesh(new THREE.TorusGeometry(spec.w / 2 + 0.035, 0.028, 10, 28, Math.PI), botDark);
          band.position.y = 0.03;
          band.castShadow = true;
          headG.add(band);
          [-1, 1].forEach((side) => {
            const cup = new THREE.Mesh(new THREE.CylinderGeometry(0.115, 0.115, 0.1, 20), botDark);
            cup.rotation.z = Math.PI / 2;
            cup.position.set(side * (spec.w / 2 + 0.03), -0.01, 0);
            cup.castShadow = true;
            headG.add(cup);
            const cupRing = new THREE.Mesh(new THREE.TorusGeometry(0.076, 0.012, 8, 24), glowPulse(spec.glow, 1.2));
            cupRing.rotation.y = Math.PI / 2;
            cupRing.position.set(side * (spec.w / 2 + 0.085), -0.01, 0);
            headG.add(cupRing);
          });
          const micFrom = new THREE.Vector3(-(spec.w / 2 + 0.03), -0.07, 0.05);
          const micTo = new THREE.Vector3(-0.15, -0.22, 0.25);
          headG.add(tube(micFrom, micTo, 0.011, botDark));
          const micTip = new THREE.Mesh(new THREE.SphereGeometry(0.021, 10, 8), glowPulse(spec.glow, 1.7));
          micTip.position.copy(micTo);
          headG.add(micTip);
          const ant = new THREE.Mesh(new THREE.CylinderGeometry(0.008, 0.008, 0.17, 8), botDark);
          ant.position.set(spec.w / 2 + 0.03, 0.15, -0.02);
          headG.add(ant);
          const antTip = new THREE.Mesh(new THREE.SphereGeometry(0.014, 8, 8), glowPulse(spec.glow, 1.5));
          antTip.position.set(spec.w / 2 + 0.03, 0.245, -0.02);
          headG.add(antTip);
        } else if (v === "guardian" || v === "volshield") {
          /* Vol Shield's energy shield, held up at his left side */
          const shieldShape = new THREE.Shape();
          shieldShape.moveTo(-0.25, 0.27);
          shieldShape.lineTo(0.25, 0.27);
          shieldShape.lineTo(0.25, -0.05);
          shieldShape.quadraticCurveTo(0.25, -0.24, 0, -0.38);
          shieldShape.quadraticCurveTo(-0.25, -0.24, -0.25, -0.05);
          shieldShape.closePath();
          const shield = new THREE.Group();
          const plate = v === "volshield"
            ? new THREE.Mesh(new THREE.CylinderGeometry(0.3, 0.3, 0.05, 6), new THREE.MeshStandardMaterial({ color: 0x44403c, roughness: 0.3, metalness: 0.85 }))
            : new THREE.Mesh(
              new THREE.ExtrudeGeometry(shieldShape, { depth: 0.035, bevelEnabled: true, bevelThickness: 0.008, bevelSize: 0.008, bevelSegments: 1 }),
              new THREE.MeshStandardMaterial({ color: 0x35353f, roughness: 0.32, metalness: 0.85 }),
            );
          if (v === "volshield") plate.rotation.x = Math.PI / 2;
          plate.castShadow = true;
          shield.add(plate);
          const inner = new THREE.Mesh(new THREE.ShapeGeometry(shieldShape), glowPulse(spec.glow, 1.05));
          inner.scale.setScalar(0.8);
          inner.position.z = 0.045;
          shield.add(inner);
          const emblem = new THREE.Mesh(new THREE.ShapeGeometry(shieldShape), glowPulse(spec.glow, 1.8));
          emblem.scale.setScalar(0.36);
          emblem.position.set(0, 0.03, 0.052);
          shield.add(emblem);
          shield.position.set(-0.56, 0.8, 0.2);
          shield.rotation.set(-0.05, 0.5, 0.05);
          shield.scale.setScalar(1.12);
          agent.add(shield);
        }
        /* Phase 4: collect the glowing eye meshes (they share eyeMat)
           so the render loop can move the gaze and blink the lids. */
        headG.traverse((o) => {
          const mesh = o as THREE.Mesh;
          if (!mesh.isMesh) return;
          const mats = Array.isArray(mesh.material) ? mesh.material : [mesh.material];
          if (mats.includes(eyeMat as THREE.Material) && Math.abs(mesh.position.y - 0.04) < 0.035 && mesh.position.z > 0.2) {
            eyeParts.push({ o: mesh, bx: mesh.position.x, by: mesh.position.y, bsy: mesh.scale.y });
          }
        });
      } else {
        const skull = new THREE.Mesh(new RoundedBoxGeometry(0.54, 0.5, 0.5, 4, 0.1), armorMat);
        skull.castShadow = true;
        headG.add(skull);
        const crest = new THREE.Mesh(new RoundedBoxGeometry(0.16, 0.05, 0.4, 2, 0.02), trimMat);
        crest.position.y = 0.27;
        headG.add(crest);
        earPods(trimMat);
        const glowEyeMat = new THREE.MeshBasicMaterial({ color: 0x14f195 });
        [-0.11, 0.11].forEach((ex) => {
          const eye = new THREE.Mesh(new THREE.SphereGeometry(0.035, 10, 8), glowEyeMat);
          eye.scale.set(1, 1.5, 0.4);
          eye.position.set(ex, 0.03, 0.25);
          headG.add(eye);
        });
        headG.traverse((o) => {
          const mesh = o as THREE.Mesh;
          if (mesh.isMesh && mesh.material === glowEyeMat && Math.abs(mesh.position.y - 0.03) < 0.02) {
            eyeParts.push({ o: mesh, bx: mesh.position.x, by: mesh.position.y, bsy: mesh.scale.y });
          }
        });
        const mouth = new THREE.Mesh(new THREE.BoxGeometry(0.12, 0.016, 0.01), glowEyeMat);
        mouth.position.set(0, -0.12, 0.25);
        headG.add(mouth);
        /* a generic bot still gets its antenna */
        const pole = new THREE.Mesh(new THREE.CylinderGeometry(0.014, 0.014, 0.22, 8), jointMat);
        pole.position.y = 0.38;
        headG.add(pole);
        const tip = new THREE.Mesh(new THREE.SphereGeometry(0.04, 10, 8), new THREE.MeshStandardMaterial({ color: new THREE.Color(pal.accent), roughness: 0.3, emissive: new THREE.Color(pal.accent), emissiveIntensity: 0.4 }));
        tip.position.y = 0.51;
        headG.add(tip);
      }

      /* status ring on the floor + name label — both keyed to the
         agent's live behavioural state (Phase 4), not just its status */
      const initialLife: AgentLifeState = m.status === "running" ? "working" : m.status === "paused" ? "paused" : "stopped";
      const ring = new THREE.Mesh(
        new THREE.RingGeometry(1.32, 1.46, 48),
        new THREE.MeshBasicMaterial({ color: AGENT_LIFE_HEX[initialLife], transparent: true, opacity: 0.55, side: THREE.DoubleSide }),
      );
      ring.rotation.x = -Math.PI / 2;
      ring.position.y = 0.025;
      g.add(ring);
      rings.set(m.id, ring);
      const label = labelSprite(m.name, m.role);
      label.spr.position.set(0, 2.22, 0.3);
      root.add(label.spr);
      labels.set(m.id, label);
      label.redraw(initialLife);

      /* thought bubble — filled in place when this agent's latest vote lands */
      const bubble = bubbleSprite();
      bubble.spr.position.set(0, 2.88, 0.3);
      root.add(bubble.spr);
      bubbles.set(m.id, bubble);
      if (workingNow) bubble.redraw(thoughts?.[m.name] ?? null);

      /* walking: home seat ↔ a spot at the whiteboard */
      const spot = m.isChief ? BOARD_SPOTS[0]! : (BOARD_SPOTS[boardIdx++] ?? BOARD_SPOTS[BOARD_SPOTS.length - 1]!);
      walkers.push({
        id: m.id,
        root, char: agent,
        legL, legR, armL, armR, core: coreMat,
        head: headG, eyes: eyeParts, life: initialLife,
        coreColor: new THREE.Color(pal.accent).getHex(),
        persona: personaFor(v),
        dish: dishGroup, pulseMats,
        home: seatWorld.clone(), homeRy: slot.ry,
        board: new THREE.Vector3(spot.x, 0, spot.z), boardRy: Math.PI,
        queue: [], anchor: "home",
        phase: i * 1.37, working: workingNow, speed: 2.1 + (i % 3) * 0.3,
      });
    });

    /* council beams + travelling packets to the chief — at the whiteboard,
       where the council actually gathers */
    const chiefWalker = walkers.find((w) => Math.abs(w.board.x - BOARD_SPOTS[0]!.x) < 0.01 && Math.abs(w.board.z - BOARD_SPOTS[0]!.z) < 0.01);
    if (chiefWalker) chiefPos.set(chiefWalker.board.x, 1.7, chiefWalker.board.z);
    const beamMat = new THREE.LineBasicMaterial({ color: 0xab9ff2, transparent: true, opacity: councilActive ? 0.4 : 0.0 });
    const packets: { mesh: THREE.Mesh; from: THREE.Vector3; t: number; speed: number }[] = [];
    if (deskMembers.length > 1) {
      deskMembers.forEach((m, i) => {
        if (m.isChief) return;
        const w = walkers[i];
        const from = w ? new THREE.Vector3(w.board.x, 1.7, w.board.z) : new THREE.Vector3(0, 1.7, 0);
        const geo = new THREE.BufferGeometry().setFromPoints([from, chiefPos.clone()]);
        const line = new THREE.Line(geo, beamMat);
        scene.add(line);
        for (let k = 0; k < 2; k++) {
          const p = new THREE.Mesh(new THREE.SphereGeometry(0.055, 10, 8), new THREE.MeshBasicMaterial({ color: 0xcfc8f7, transparent: true, opacity: councilActive ? 0.95 : 0 }));
          p.userData.from = from;
          scene.add(p);
          packets.push({ mesh: p, from, t: (i * 0.3 + k * 0.5) % 1, speed: 0.25 + (i % 3) * 0.07 });
        }
      });
    }

    /* ---------- interaction: orbit presets + tap-to-select ---------- */
    const camAnim = { t: 1, fromP: camera.position.clone(), toP: camera.position.clone(), fromT: controls.target.clone(), toT: controls.target.clone() };
    const flyTo = (pos: THREE.Vector3, tgt: THREE.Vector3) => {
      camAnim.t = 0;
      camAnim.fromP.copy(camera.position);
      camAnim.toP.copy(pos);
      camAnim.fromT.copy(controls.target);
      camAnim.toT.copy(tgt);
    };
    let swoopTimer: ReturnType<typeof setTimeout> | null = null;
    const swoop = () => {
      /* A trade just opened or closed: dive to the chief, then glide back. */
      const target = chiefPos.clone();
      flyTo(target.clone().add(new THREE.Vector3(2.7, 1.5, 4.1)), target);
      if (swoopTimer) clearTimeout(swoopTimer);
      swoopTimer = setTimeout(() => {
        if (disposed) return;
        if (viewRef.current === "iso") flyTo(new THREE.Vector3(9.5, 8, 12.5), new THREE.Vector3(0, 0.9, 0));
        else flyTo(new THREE.Vector3(0.01, 17.5, 4.5), new THREE.Vector3(0, 0, 0.4));
      }, 2300);
    };
    /* ——— Phase 8 · performance state ———
       The chosen tier sets the ceiling (base pixel ratio, shadow map
       size, dust density, monitor-redraw cadence, frame cap). On top
       of that, an adaptive governor watches the REAL frame rate: two
       slow seconds step the effective resolution down (and finally
       shadows off); sustained smooth seconds step it back up — never
       above the tier the user picked. */
    let curMode: RenderMode3D = "high";
    let basePR = Math.min(window.devicePixelRatio, 2);
    let dynLevel = 0;
    let chartEvery = 0.55;
    let frameSkip = 0;
    let dustEvery = 1;
    const applyDyn = () => {
      const cap = dynLevel === 0 ? basePR : dynLevel === 1 ? Math.min(basePR, 1.25) : 1;
      renderer.setPixelRatio(cap);
      key.castShadow = curMode !== "performance" && dynLevel < 2;
      resize();
    };

    sceneRef.current = {
      controls,
      camAnim: camAnim as never,
      rings,
      setView: (vv) => {
        if (vv === "iso") flyTo(new THREE.Vector3(9.5, 8, 12.5), new THREE.Vector3(0, 0.9, 0));
        else flyTo(new THREE.Vector3(0.01, 17.5, 4.5), new THREE.Vector3(0, 0, 0.4));
      },
      swoop,
      focusDesk: (id: number) => {
        const p = deskPos.get(id);
        if (!p) return;
        const ry = deskRy.get(id) ?? 0;
        flyTo(
          new THREE.Vector3(p.x + Math.sin(ry) * 3.7, 2.1, p.z + Math.cos(ry) * 3.7),
          new THREE.Vector3(p.x, 1.0, p.z),
        );
      },
      setQuality: (q: RenderMode3D) => {
        curMode = q;
        basePR = q === "high" ? Math.min(window.devicePixelRatio, 2) : q === "balanced" ? Math.min(window.devicePixelRatio, 1.5) : 1;
        const shadowSize = q === "high" ? 2048 : q === "balanced" ? 1024 : 512;
        if (key.shadow.mapSize.x !== shadowSize) {
          key.shadow.mapSize.set(shadowSize, shadowSize);
          if (key.shadow.map) {
            key.shadow.map.dispose();
            key.shadow.map = null;
          }
        }
        chartEvery = q === "high" ? 0.55 : q === "balanced" ? 0.9 : 1.6;
        frameSkip = q === "performance" ? 1 : 0;
        dustEvery = q === "balanced" ? 2 : 1;
        dust.visible = q !== "performance";
        dustGeo.setDrawRange(0, q === "high" ? DUST_N : q === "balanced" ? 70 : 0);
        if (q === "performance") {
          controls.autoRotate = false;
          setAutoRotate(false);
        }
        applyDyn();
      },
      bubbles,
      applyLife: (map) => {
        for (const w of walkers) {
          const nextLife = map[w.id];
          if (!nextLife || nextLife === w.life) continue;
          w.life = nextLife;
          const ring = rings.get(w.id);
          if (ring) (ring.material as THREE.MeshBasicMaterial).color.setHex(AGENT_LIFE_HEX[nextLife]);
          labels.get(w.id)?.redraw(nextLife);
          w.core.emissive.setHex(nextLife === "error" ? 0xfb4d6d : w.coreColor);
        }
      },
      redrawScreen: wall.redraw,
      lights: { scene, key, hemi, rim, warm },
    };

    /* Phase 8: freeze static matrices. The base shell, desks, boards
       and furniture never move, so three can skip their per-frame
       matrix updates entirely (frustum culling already applies per
       object by default). Only genuinely animated roots — the robots,
       their floor rings, dust, the holo table, desk holos, the
       floating props and the council packets — stay dynamic. */
    const dynamicRoots = new Set<THREE.Object3D>();
    for (const w of walkers) dynamicRoots.add(w.root);
    rings.forEach((r) => dynamicRoots.add(r));
    dynamicRoots.add(dust);
    dynamicRoots.add(holoTable);
    for (const h of deskHolos) dynamicRoots.add(h.g);
    for (const f of floaters) dynamicRoots.add(f);
    for (const p of packets) dynamicRoots.add(p.mesh);
    scene.traverse((o) => {
      let p: THREE.Object3D | null = o;
      let dyn = false;
      while (p) {
        if (dynamicRoots.has(p)) { dyn = true; break; }
        p = p.parent;
      }
      if (!dyn) {
        o.matrixAutoUpdate = false;
        o.updateMatrix();
      }
    });

    const ray = new THREE.Raycaster();
    const ptr = new THREE.Vector2();
    let downAt = 0;
    const onDown = () => { downAt = performance.now(); };
    const onUp = (e: PointerEvent) => {
      if (performance.now() - downAt > 260) return; // it was a drag, not a tap
      const r = renderer.domElement.getBoundingClientRect();
      ptr.x = ((e.clientX - r.left) / r.width) * 2 - 1;
      ptr.y = -((e.clientY - r.top) / r.height) * 2 + 1;
      ray.setFromCamera(ptr, camera);
      const hits = ray.intersectObjects(deskGroups, true);
      for (const hit of hits) {
        let o: THREE.Object3D | null = hit.object;
        while (o && o.userData.memberId == null) o = o.parent;
        if (o && o.userData.memberId != null) { onSelectRef.current(o.userData.memberId as number); return; }
      }
    };
    renderer.domElement.addEventListener("pointerdown", onDown);
    renderer.domElement.addEventListener("pointerup", onUp);

    const resize = () => {
      const w = mount.clientWidth || 1;
      const h = mount.clientHeight || 1;
      renderer.setSize(w, h, false);
      camera.aspect = w / h;
      camera.updateProjectionMatrix();
    };
    resize();
    const ro = new ResizeObserver(resize);
    ro.observe(mount);

    /* ---------- render loop ---------- */
    const clock = new THREE.Clock();
    let chartTimer = 0;
    let visible = true;
    const io = new IntersectionObserver((es) => { visible = es[0]?.isIntersecting ?? true; }, { threshold: 0.05 });
    io.observe(mount);
    setReady(true);
    setBuildGen((g) => g + 1);

    let frameNo = 0;
    let lastFrameMs = performance.now();
    let fpsFrames = 0;
    let fpsElapsed = 0;
    let goodWindows = 0;
    const tick = () => {
      if (disposed) return;
      raf = requestAnimationFrame(tick);
      if (!visible || document.hidden) return;
      frameNo++;
      /* Adaptive governor: judge the device on ~2s windows of real
         frame times (long gaps — tab switches, swoops — are ignored).
         Two slow windows step quality down; two smooth ones step it
         back up toward the user's chosen tier, never above it. */
      const nowMs = performance.now();
      const rawDt = (nowMs - lastFrameMs) / 1000;
      lastFrameMs = nowMs;
      if (rawDt > 0 && rawDt < 0.25) {
        fpsFrames++;
        fpsElapsed += rawDt;
        if (fpsElapsed >= 2) {
          const fps = fpsFrames / fpsElapsed;
          fpsFrames = 0;
          fpsElapsed = 0;
          if (fps < 42 && dynLevel < 2) {
            dynLevel++;
            goodWindows = 0;
            applyDyn();
            adaptiveRef.current(dynLevel);
          } else if (fps > 57 && dynLevel > 0) {
            goodWindows++;
            if (goodWindows >= 2) {
              dynLevel--;
              goodWindows = 0;
              applyDyn();
              adaptiveRef.current(dynLevel);
            }
          } else {
            goodWindows = 0;
          }
        }
      }
      /* Performance tier animation throttle: render every other frame
         (~30 fps) — camera and robots stay smooth, the GPU rests. */
      if (frameSkip > 0 && frameNo % (frameSkip + 1) !== 0) return;
      const dt = Math.min(clock.getDelta(), 0.05);
      const t = clock.elapsedTime;

      if (camAnim.t < 1) {
        camAnim.t = Math.min(1, camAnim.t + dt / 0.9);
        const e = 1 - Math.pow(1 - camAnim.t, 3);
        camera.position.lerpVectors(camAnim.fromP, camAnim.toP, e);
        controls.target.lerpVectors(camAnim.fromT, camAnim.toT, e);
      }
      controls.update();

      /* Walking: when the council sits, everyone gets up and gathers at the
         whiteboard; when it adjourns, they walk back to their desks. */
      const wantBoard = councilRef.current;
      for (const w of walkers) {
        const dest = wantBoard ? "board" : "home";
        if (w.anchor !== dest) {
          w.anchor = dest;
          const target = dest === "board" ? w.board : w.home;
          const cur = w.root.position;
          const back = cur.clone().add(new THREE.Vector3(Math.sin(w.root.rotation.y), 0, Math.cos(w.root.rotation.y)).multiplyScalar(-0.9));
          back.y = 0;
          const aisle = new THREE.Vector3(target.x * 0.35, 0, -1.9);
          const approach = target.clone();
          approach.y = 0;
          if (dest === "board") approach.z += 1.25;
          w.queue = [back, aisle, approach, target.clone()];
        }
        const next = w.queue[0];
        const lp = (o: THREE.Object3D, target: number, k = 7) => { o.rotation.x += (target - o.rotation.x) * Math.min(1, dt * k); };
        if (next) {
          const p = w.root.position;
          const dx = next.x - p.x, dz = next.z - p.z;
          const dist = Math.hypot(dx, dz);
          const step = w.speed * dt;
          if (dist < Math.max(0.08, step)) {
            p.x = next.x; p.z = next.z;
            w.queue.shift();
          } else {
            p.x += (dx / dist) * step;
            p.z += (dz / dist) * step;
            const targetRy = Math.atan2(dx, dz);
            let diff = targetRy - w.root.rotation.y;
            while (diff > Math.PI) diff -= Math.PI * 2;
            while (diff < -Math.PI) diff += Math.PI * 2;
            w.root.rotation.y += diff * Math.min(1, dt * 10);
          }
          p.y += (0 - p.y) * Math.min(1, dt * 6);
          lp(w.legL.thigh, 0, 10); lp(w.legR.thigh, 0, 10);
          lp(w.legL.shin, 0, 10); lp(w.legR.shin, 0, 10);
          if (!reduced) {
            w.char.position.y = Math.abs(Math.sin(t * 9 + w.phase)) * 0.055;
            /* a real stride — legs swing opposite, arms counter-swing */
            const sw = Math.sin(t * 9 + w.phase);
            w.legL.thigh.rotation.x = sw * 0.55;
            w.legR.thigh.rotation.x = -sw * 0.55;
            w.legL.shin.rotation.x = Math.max(0, -sw) * 0.7;
            w.legR.shin.rotation.x = Math.max(0, sw) * 0.7;
            w.armL.arm.rotation.x = -sw * 0.3;
            w.armR.arm.rotation.x = sw * 0.3;
            w.armL.fore.rotation.x = -0.55;
            w.armR.fore.rotation.x = -0.55;
          }
        } else {
          const atHome = w.anchor === "home";
          const targetY = atHome ? w.home.y : 0;
          w.root.position.y += (targetY - w.root.position.y) * Math.min(1, dt * 5);
          const targetRy = atHome ? w.homeRy : w.boardRy;
          let diff = targetRy - w.root.rotation.y;
          while (diff > Math.PI) diff -= Math.PI * 2;
          while (diff < -Math.PI) diff += Math.PI * 2;
          w.root.rotation.y += diff * Math.min(1, dt * 5);
          if (!reduced) {
            w.char.position.y = w.working ? Math.sin(t * 2.1 + w.phase) * w.persona.bobAmp : Math.sin(t * 0.7 + w.phase) * 0.01;
            w.char.rotation.y = w.working && atHome ? Math.sin(t * 0.9 + w.phase) * 0.06 : 0;
          }
          /* settle into the pose for where the robot is */
          lp(w.armL.arm, 0); lp(w.armR.arm, 0);
          if (atHome) {
            /* seated: thighs forward, shins hanging, forearms typing —
               faster and bigger while executing, and a raised talking
               forearm while the agent is in council (Phase 4) */
            lp(w.legL.thigh, -1.35); lp(w.legR.thigh, -1.35);
            lp(w.legL.shin, 1.25); lp(w.legR.shin, 1.25);
            const typeSpeed = w.life === "executing" ? w.persona.typeSpeed * 1.5 : w.persona.typeSpeed;
            const typing = w.working && !reduced ? Math.sin(t * typeSpeed + w.phase) * (w.life === "executing" ? 0.1 : 0.07) : 0;
            lp(w.armL.fore, -0.95 + typing, 10);
            lp(w.armR.fore, -0.95 - typing, 10);
            if (w.life === "communicating" && !reduced) lp(w.armR.fore, -1.55 + Math.sin(t * 5.2 + w.phase) * w.persona.talkAmp, 10);
          } else {
            /* standing at the big screen, arms relaxed — talking agents
               gesture at the screen, a thinking chief weighs a point */
            lp(w.legL.thigh, 0); lp(w.legR.thigh, 0);
            lp(w.legL.shin, 0); lp(w.legR.shin, 0);
            lp(w.armL.fore, -0.3); lp(w.armR.fore, -0.3);
            if (w.life === "communicating" && !reduced) lp(w.armR.fore, -1.35 + Math.sin(t * 5.2 + w.phase) * w.persona.talkAmp, 10);
            else if (w.life === "thinking" && !reduced) lp(w.armL.fore, -0.78 + Math.sin(t * 0.9 + w.phase) * 0.08, 6);
          }
        }
        /* ——— Phase 4 · living behaviour ———
           Head, gaze, blink and torso follow the agent's REAL
           behavioural state (w.life, from agent-life.ts). Every angle
           is lerped toward its target, so a state change — a fresh
           vote landing, an execution, a pause, an alert — glides the
           robot into a new posture instead of snapping. The meme crew
           runs hotter than Forex: Degen sweeps wide and fast, Vol
           Shield barely turns, Moonshot tilts to think. */
        const P = w.persona;
        const L = w.life;
        const walkingNow = !!next;
        let headPitch = 0.14;
        let headYaw = Math.sin(t * P.lookSpeed + w.phase) * P.lookAmp;
        let headRoll = 0;
        let gazeX = Math.sin(t * P.lookSpeed * 1.3 + w.phase) * P.gazeAmp;
        let gazeY = Math.cos(t * P.lookSpeed * 0.9 + w.phase) * P.gazeAmp * 0.55;
        let eyeOpen = 1;
        if (walkingNow) { headPitch = 0.05; headYaw *= 0.3; }
        else if (L === "thinking") { headPitch = -0.05 + Math.sin(t * 0.8 + w.phase) * 0.03; headYaw = Math.sin(t * 0.45 + w.phase) * 0.14; headRoll = 0.05; }
        else if (L === "communicating") { headPitch = 0.04 + Math.sin(t * 5.2 + w.phase) * 0.035; headYaw = Math.sin(t * 1.4 + w.phase) * 0.1; }
        else if (L === "executing") { headPitch = 0.2; headYaw = Math.sin(t * 0.8 + w.phase) * 0.05; gazeY -= P.gazeAmp * 0.4; }
        else if (L === "analyzing") { headPitch = 0.17 + Math.sin(t * 1.1 + w.phase) * 0.025; }
        else if (L === "idle") { headPitch = 0.06; headYaw = Math.sin(t * 0.3 + w.phase * 2) * 0.3; }
        else if (L === "paused") { headPitch = 0.36; headYaw = 0; gazeY -= P.gazeAmp; eyeOpen = 0.4; }
        else if (L === "stopped") { headPitch = 0.44; headYaw = 0; eyeOpen = 0.12; }
        else if (L === "error") { const burst = (t + w.phase) % 2.6; headYaw = burst < 0.55 ? Math.sin(t * 26) * 0.09 : 0; headPitch = 0.02; }
        if (reduced) { headYaw = 0; gazeX = 0; gazeY = 0; }
        const hk = Math.min(1, dt * 5);
        w.head.rotation.x += (headPitch - w.head.rotation.x) * hk;
        w.head.rotation.y += (headYaw - w.head.rotation.y) * hk;
        w.head.rotation.z += (headRoll - w.head.rotation.z) * hk;
        /* blink — a quick lid close every few seconds, offset per agent */
        const blinkCycle = (t * 0.9 + w.phase * 1.7) % 4.1;
        const blink = !reduced && eyeOpen === 1 && blinkCycle < 0.11 ? 0.12 : eyeOpen;
        for (const e of w.eyes) {
          e.o.position.x = e.bx + gazeX;
          e.o.position.y = e.by + gazeY;
          const targetScaleY = e.bsy * blink;
          e.o.scale.y += (targetScaleY - e.o.scale.y) * Math.min(1, dt * 22);
        }
        /* torso sway / breath, and a slight forward lean while walking */
        if (!reduced) w.char.rotation.z = Math.sin(t * (L === "paused" || L === "stopped" ? 0.5 : 1.4) + w.phase) * P.swayAmp * (L === "stopped" ? 0.3 : 1);
        w.char.rotation.x += ((walkingNow ? 0.05 : 0) - w.char.rotation.x) * Math.min(1, dt * 4);
        /* the chest core breathes while the agent works — faster while
           executing, urgent on alert */
        const coreSpeed = L === "executing" ? 5.4 : L === "error" ? 7.5 : 3;
        w.core.emissiveIntensity = w.working ? (reduced ? 1.5 : 1.45 + Math.sin(t * coreSpeed + w.phase) * 0.55) : 0.25;
        /* signature gear stays alive: Degen's dish sweeps (faster while
           analyzing), the glow parts pulse — dimmed right down for
           paused / stopped agents, hot on alert */
        if (w.dish && !reduced && w.working) w.dish.rotation.y += dt * (L === "analyzing" ? 2.7 : 1.8);
        if (w.pulseMats) {
          const lifeGlow = L === "stopped" ? 0.2 : L === "paused" ? 0.45 : L === "error" ? 1.35 : 1;
          for (const pm of w.pulseMats) {
            const base = typeof pm.userData.base === "number" ? pm.userData.base : 1.3;
            pm.emissiveIntensity = (base + (reduced ? 0 : Math.sin(t * 3.1 + w.phase) * 0.45)) * lifeGlow;
          }
        }
      }
      for (let fi = 0; fi < floaters.length; fi++) {
        const fg = floaters[fi]!;
        fg.position.y = (fi === 0 ? 0.1 : 3.4 + (fi - 1) * 0.5) + (reduced ? 0 : Math.sin(t * 1.4 + fi * 1.7) * 0.14);
        if (!reduced) fg.rotation.y += dt * (fi === 0 ? 0.25 : 0.9);
      }
      rings.forEach((ring, id) => {
        const sel = selectedRef.current === id;
        const w = walkers.find((x) => x.id === id);
        const lively = !!w && (w.life === "executing" || w.life === "error" || w.life === "communicating");
        const s = !reduced && (sel || lively) ? 1 + Math.sin(t * (w?.life === "error" ? 6 : 3.2)) * (sel ? 0.045 : 0.032) : 1;
        ring.scale.setScalar(s);
        (ring.material as THREE.MeshBasicMaterial).opacity = sel ? 0.95 : lively ? 0.85 : 0.5;
      });
      if (councilActive && !reduced) {
        for (const p of packets) {
          p.t = (p.t + dt * p.speed) % 1;
          p.mesh.position.lerpVectors(p.from, chiefPos, p.t);
          p.mesh.position.y += Math.sin(p.t * Math.PI) * 0.5;
        }
      }
      chartTimer += dt;
      if (chartTimer > chartEvery) {
        chartTimer = 0;
        for (const ch of charts) {
          if (!ch.working) continue;
          ch.data.shift();
          const last = ch.data[ch.data.length - 1] ?? 76;
          ch.data.push(Math.max(34, Math.min(122, last + (Math.random() - 0.48) * 13)));
          ch.draw();
        }
      }
      /* Phase 3 environment life: dust drifts through the light, the
         collaboration holo turns, desk holograms / dishes spin ONLY
         while their agent is actually running, and risk beacons pulse
         faster as the real loss / drawdown readings approach their caps. */
      if (!reduced && frameNo % dustEvery === 0) {
        if (dust.visible) {
          const dp = dust.geometry.getAttribute("position") as THREE.BufferAttribute;
          const arr = dp.array as Float32Array;
          for (let i = 0; i < DUST_N; i++) {
            arr[i * 3] = (dustBase[i * 3] ?? 0) + Math.sin(t * 0.22 + i * 1.7) * 0.35;
            arr[i * 3 + 1] = (dustBase[i * 3 + 1] ?? 0) + Math.sin(t * 0.16 + i * 2.3) * 0.28;
            arr[i * 3 + 2] = (dustBase[i * 3 + 2] ?? 0) + Math.cos(t * 0.19 + i) * 0.35;
          }
          dp.needsUpdate = true;
        }
        holoRing.rotation.z += dt * 0.5;
        holoCore.rotation.y += dt * 0.8;
        holoCore.position.y = 1.05 + Math.sin(t * 1.3) * 0.05;
        for (const h of deskHolos) if (h.working) h.g.rotation.y += dt * 1.4;
      }
      for (const b of beacons) {
        b.mat.emissiveIntensity = b.working ? (reduced ? 1.3 : 1.15 + Math.sin(t * (2 + b.heat / 14)) * 0.75) : 0.15;
      }
      renderer.render(scene, camera);
    };
    tick();

    return () => {
      disposed = true;
      if (swoopTimer) clearTimeout(swoopTimer);
      cancelAnimationFrame(raf);
      io.disconnect();
      ro.disconnect();
      renderer.domElement.removeEventListener("pointerdown", onDown);
      renderer.domElement.removeEventListener("pointerup", onUp);
      controls.dispose();
      scene.traverse((o) => {
        const mesh = o as THREE.Mesh;
        if (mesh.geometry) mesh.geometry.dispose();
        const mat = (mesh as THREE.Mesh).material as THREE.Material | THREE.Material[] | undefined;
        if (Array.isArray(mat)) mat.forEach((mm) => { (mm as THREE.MeshBasicMaterial).map?.dispose(); mm.dispose(); });
        else if (mat) { (mat as THREE.MeshBasicMaterial).map?.dispose(); mat.dispose(); }
      });
      pmrem.dispose();
      renderer.dispose();
      /* Release the GPU context itself, not just the JS wrappers — a
         floor that is opened and closed all day must not accumulate
         contexts on the device. */
      try {
        renderer.forceContextLoss();
      } catch {
        /* context already gone */
      }
      if (renderer.domElement.parentElement === mount) mount.removeChild(renderer.domElement);
      sceneRef.current = null;
    };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [sceneKey, armed, mode2d, nonce]);

  /* view / rotation controls wired into the live scene */
  useEffect(() => { sceneRef.current?.setView(view); }, [view]);
  useEffect(() => {
    if (sceneRef.current) sceneRef.current.controls.autoRotate = autoRotate;
  }, [autoRotate, ready]);

  /* Render tier — pixel ratio, shadows, dust density, redraw cadence
     and frame cap, applied to the live scene without a rebuild. */
  useEffect(() => {
    if (mode !== "2d") sceneRef.current?.setQuality(mode);
  }, [mode, buildGen]);

  /* Day / night floor lighting follows the market session; the rim light
     takes the market's temperature — green when the board is up, red when
     it's down, lavender when it's flat. */
  useEffect(() => {
    const L = sceneRef.current?.lights;
    if (!L) return;
    const presets = {
      night: { key: 0.55, keyColor: 0x7d9bff, hemi: 0.32, warm: 34, bg: 0x06060d },
      morning: { key: 1.5, keyColor: 0xffdfae, hemi: 0.6, warm: 22, bg: 0x0a0a13 },
      day: { key: 1.95, keyColor: 0xffffff, hemi: 0.72, warm: 14, bg: 0x0b0b15 },
      dusk: { key: 1.05, keyColor: 0xffab66, hemi: 0.45, warm: 30, bg: 0x090910 },
    } as const;
    const p = presets[session.id];
    L.key.intensity = p.key;
    L.key.color.setHex(p.keyColor);
    L.hemi.intensity = p.hemi;
    L.warm.intensity = p.warm;
    L.scene.background = new THREE.Color(p.bg);
    L.scene.fog = new THREE.FogExp2(p.bg, 0.012);
    L.rim.color.setHex(tone > 0.03 ? 0x14f195 : tone < -0.03 ? 0xfb4d6d : 0x8f7ff5);
  }, [session.id, tone, buildGen]);

  /* The wall TV tracks the live account, redrawn in place as it moves. */
  useEffect(() => { sceneRef.current?.redrawScreen(screen); }, [screen, buildGen]);

  /* Thought bubbles track each agent's latest recorded vote, in place. */
  useEffect(() => {
    const b = sceneRef.current?.bubbles;
    if (!b) return;
    for (const m of members) {
      const entry = b.get(m.id);
      if (entry) entry.redraw(m.status === "running" ? (thoughts?.[m.name] ?? null) : null);
    }
  }, [thoughts, members, buildGen]);

  /* Phase 4: behavioural states stream into the live scene in place —
     a fresh vote, an execution, a pause or an alert re-poses the robot,
     recolours its floor ring and rewrites its label, no rebuild. */
  useEffect(() => {
    const s = sceneRef.current;
    if (!s || !life) return;
    const map: Record<number, AgentLifeState> = {};
    for (const m of members) {
      const l = life[m.name];
      if (l) map[m.id] = l;
    }
    s.applyLife(map);
  }, [life, members, buildGen]);

  const lifeOfMember = (m: OfficeMember): AgentLifeState =>
    life?.[m.name] ?? (m.status === "running" ? "working" : m.status === "paused" ? "paused" : "stopped");

  /* A trade opened or closed → camera swoop + a floor flash. */
  const lastEventRef = useRef<string | null>(null);
  useEffect(() => {
    if (!eventKey) return;
    if (lastEventRef.current === null) { lastEventRef.current = eventKey; return; }
    if (lastEventRef.current === eventKey) return;
    lastEventRef.current = eventKey;
    sceneRef.current?.swoop();
    setFlash(true);
    const id = setTimeout(() => setFlash(false), 4200);
    return () => clearTimeout(id);
  }, [eventKey]);

  const taskFor = (m: OfficeMember) => {
    if (m.status !== "running") return m.status === "paused" ? "On break — desk paused at the moon base." : "Off duty — desk dark.";
    if (m.isChief) return councilActive ? `Chairing the meme council — ${m.openPositions} meme position${m.openPositions === 1 ? "" : "s"} open, weighing votes on ${m.pairs.length} coins.` : "Ready to chair — waiting for the meme council to sit.";
    const n = m.name.toLowerCase();
    if (n.includes("degen") || n.includes("scout")) return `Hunting breakouts across ${m.pairs.length} meme coins — feeding setups to Moonshot.`;
    if (n.includes("sniper") || n.includes("dip")) return `Scoped on stretched dips across ${m.pairs.length} coins — waiting for the entry.`;
    if (n.includes("shield")) return `Guarding the meme book — daily loss ${dailyLossPct.toFixed(0)}% of cap, drawdown ${drawdownPct.toFixed(0)}% of limit. Veto ready.`;
    return `Voting its ${m.strategy.replace(/_/g, " ")} view into the meme council.`;
  };

  /* Phase 8: the 2D overview carries the same real per-agent data as
     the 3D moon base — department, workstation, live task, state,
     record. */
  const overviewMembers: Overview2DMember[] = members.slice(0, 6).map((m) => {
    const d = deptFor(m);
    const lifeState = lifeOfMember(m);
    return {
      id: m.id,
      name: m.name,
      role: m.role,
      isChief: m.isChief,
      life: lifeState,
      task: taskFor(m),
      dept: d.dept,
      deptColor: d.color,
      station: d.station,
      pnl: m.pnl,
      trades: m.trades,
      wins: m.wins,
      openPositions: m.openPositions,
      meta: `${m.pairs.length} coins`,
      avatar: <MemeAgentAvatar name={m.name} status={m.status} size={44} showStatus={false} life={lifeState} />,
    };
  });

  return (
    <section ref={sectionRef} className="glass overflow-hidden" aria-label="3D moon base — meme team workspace">
      {/* Header */}
      <div className="flex flex-wrap items-center gap-2 border-b border-[var(--border)] bg-gradient-to-b from-white/[0.035] to-transparent px-3.5 py-2.5">
        <span className="flex h-6 w-6 items-center justify-center rounded-lg bg-[#AB9FF2]/20 text-[var(--accent)]"><Sparkles size={13} /></span>
        <div className="min-w-0 leading-tight">
          <p className="flex items-center gap-1.5 text-[11px] font-extrabold tracking-[0.16em]">THE MOON BASE · 3D <span className="rounded-full bg-[#14F195]/15 px-1.5 py-px font-mono text-[8px] font-extrabold tracking-widest text-[#14F195]">{mode === "2d" ? "2D OVERVIEW" : "REAL 3D"}</span></p>
          <p className="flex items-start gap-1.5 font-mono text-[10px] leading-snug text-[var(--dim)]">
            <span className={`mt-[3px] inline-block h-1.5 w-1.5 shrink-0 rounded-full ${working > 0 ? "live-dot bg-[#14F195]" : "bg-[#6B7280]"}`} aria-hidden="true" />
            <span>{working} at their desks · {Array.from(new Set(members.slice(0, 6).map((m) => deptFor(m).dept))).length + 2} departments & zones · {councilActive ? "council in session — crew at the big screen" : "council adjourned"}{screen ? ` · wall TV ${moneyFull(screen.equity)}` : ""}</span>
          </p>
        </div>
        <div className="ml-auto flex flex-wrap items-center justify-end gap-1.5" role="group" aria-label="Office view">
          {mode !== "2d" && !failed && (["iso", "top"] as const).map((v) => (
            <button
              key={v}
              type="button"
              onClick={() => setView(v)}
              aria-pressed={view === v}
              className={`rounded-full px-2.5 py-1 font-mono text-[10px] font-extrabold tracking-wide ${view === v ? "bg-[#AB9FF2] text-[#17122B]" : "border border-[var(--border)] text-[var(--dim)]"}`}
            >
              {v === "iso" ? "3D VIEW" : "TOP VIEW"}
            </button>
          ))}
          {mode !== "2d" && !failed && (
          <button
            type="button"
            onClick={() => setAutoRotate((r) => !r)}
            aria-pressed={autoRotate}
            aria-label="Toggle slow auto-orbit"
            className={`flex items-center gap-1 rounded-full px-2.5 py-1 font-mono text-[10px] font-extrabold tracking-wide ${autoRotate ? "bg-[#14F195]/15 text-[#14F195]" : "border border-[var(--border)] text-[var(--dim)]"}`}
          >
            <RotateCw size={11} /> ORBIT
          </button>
          )}
          <div className="flex items-center gap-1" role="group" aria-label="Render mode">
            {RENDER_MODES.map((q) => (
              <button
                key={q.id}
                type="button"
                onClick={() => setMode(q.id)}
                aria-pressed={mode === q.id}
                aria-label={`Render mode: ${q.label}`}
                title={`${q.label} — ${q.hint}`}
                className={`rounded-full px-2 py-1 font-mono text-[10px] font-extrabold tracking-wide ${mode === q.id ? "bg-white/[0.12] text-white" : "border border-[var(--border)] text-[var(--dim)]"}`}
              >
                {q.short}
              </button>
            ))}
          </div>
          {autoNote && mode !== "2d" && (
            <span className="flex items-center rounded-full bg-[#FFB224]/15 px-2 py-1 font-mono text-[9px] font-extrabold tracking-wider text-[#FFB224]" role="status">{autoNote}</span>
          )}
          <span className="hidden items-center gap-1 rounded-full bg-white/[0.06] px-2 py-1 font-mono text-[10px] font-bold text-[#CFC8F7] md:flex" title="Floor lighting follows the live market session">
            {session.id === "day" || session.id === "morning" ? "☀" : session.id === "dusk" ? "🌆" : "🌙"} {session.label}
          </span>
          <span className={`hidden items-center gap-1 rounded-full px-2 py-1 font-mono text-[10px] font-bold sm:flex ${councilActive ? "bg-[#14F195]/15 text-[#14F195]" : "bg-white/[0.06] text-[var(--dim)]"}`}>
            <span className={`h-1.5 w-1.5 rounded-full ${councilActive ? "live-dot bg-[#14F195]" : "bg-[var(--dim)]"}`} />
            {councilActive ? "LIVE" : "IDLE"}
          </span>
        </div>
      </div>

      {/* Real WebGL scene — or, in 2D mode / when WebGL cannot start,
          the lightweight 2D agent overview with the same real data.
          Either way the rest of the platform is fully usable. */}
      {mode2d || failed ? (
        <AgentOverview2D
          members={overviewMembers}
          councilActive={councilActive}
          councilText={councilActive ? "COUNCIL IN SESSION" : "COUNCIL ADJOURNED"}
          equityText={screen ? `EQUITY ${moneyFull(screen.equity)}` : undefined}
          note={failed
            ? "WebGL didn't start on this device, so the moon base can't render — this overview shows the same crew, states and figures, and trading is unaffected."
            : "Lightweight overview — the same agents, departments and real states as the moon base, with no GPU work."}
          onRetry3D={failed ? () => { setFailed(false); setNonce((n) => n + 1); } : undefined}
          selectedId={selected?.id ?? null}
          onSelect={(id) => setSelectedId(id)}
        />
      ) : (
      <div className="relative">
        <div ref={mountRef} className="h-[430px] w-full cursor-grab touch-none active:cursor-grabbing sm:h-[470px] lg:h-[540px]" role="application" aria-label="Interactive 3D moon base. Drag to orbit, scroll or pinch to zoom, tap a desk to inspect that agent." />
        {/* vignette + hint overlays */}
        <div className="pointer-events-none absolute inset-0 bg-[radial-gradient(120%_90%_at_50%_40%,transparent_55%,rgba(4,4,9,0.5)_100%)]" aria-hidden="true" />
        {flash && (
          <p className="toast-in pointer-events-none absolute left-1/2 top-3 -translate-x-1/2 rounded-full bg-[#AB9FF2] px-3.5 py-1.5 font-mono text-[10px] font-extrabold tracking-widest text-[#17122B] shadow-lg" role="status">
            ⚡ TRADE EVENT — CAMERA ON THE FLOOR
          </p>
        )}
        <p className="pointer-events-none absolute bottom-2.5 left-3 flex items-center gap-1.5 rounded-full bg-black/45 px-2.5 py-1 font-mono text-[9px] font-bold tracking-wider text-white/70 backdrop-blur-sm">
          <MousePointer2 size={10} /> DRAG TO ORBIT · SCROLL TO ZOOM · TAP A DESK
        </p>
        <p className="pointer-events-none absolute bottom-2.5 right-3 hidden items-center gap-1.5 font-mono text-[9px] font-bold tracking-wider text-white/45 sm:flex">
          <Coffee size={10} /> COFFEE STATION · EAST CORNER <Leaf size={10} className="text-[#14F195]/60" />
        </p>
        {!ready && !failed && (
          <div className="absolute inset-0 flex flex-col items-center justify-center gap-3 bg-[#0B0B12]" role="status" aria-label="Loading the 3D moon base">
            <span className="floor-pulse block h-14 w-24 rounded-lg border border-[#AB9FF2]/40 bg-[linear-gradient(rgba(171,159,242,0.18)_1px,transparent_1px),linear-gradient(90deg,rgba(171,159,242,0.18)_1px,transparent_1px)] bg-[size:12px_12px]" aria-hidden="true" />
            <p className="font-mono text-xs text-[var(--dim)]">Building the moon base in 3D…</p>
            <div className="skeleton h-1.5 w-40" aria-hidden="true" />
          </div>
        )}
        {members.length === 0 && (
          <div className="pointer-events-none absolute inset-0 flex flex-col items-center justify-center px-6 text-center">
            <p className="text-sm font-bold drop-shadow">The moon base is empty</p>
            <p className="mt-1 max-w-[260px] text-xs text-white/60">The meme crew's desks appear here.</p>
          </div>
        )}
      </div>
      )}

      {/* Desk chips — precise selection on touch + a way in for everyone */}
      {members.length > 0 && (
        <div className="flex gap-1.5 overflow-x-auto border-t border-[var(--border)] bg-[#0C0C13] px-3 py-2 no-scrollbar" role="group" aria-label="Pick a desk">
          {members.slice(0, 6).map((m) => {
            const active = selected?.id === m.id;
            return (
              <button
                key={m.id}
                type="button"
                onClick={() => { setSelectedId(m.id); sceneRef.current?.focusDesk(m.id); }}
                aria-pressed={active}
                className={`flex shrink-0 items-center gap-1.5 rounded-full py-1 pl-1 pr-2.5 font-mono text-[10px] font-extrabold ${active ? "bg-[#AB9FF2] text-[#17122B]" : "bg-white/[0.05] text-white/75"}`}
              >
                <MemeAgentAvatar name={m.name} status={m.status} size={22} showStatus={false} life={lifeOfMember(m)} />
                {m.name}{m.isChief ? " ★" : ""}
                <span className="h-1.5 w-1.5 rounded-full" style={{ background: AGENT_LIFE_COLOR[lifeOfMember(m)] }} />
              </button>
            );
          })}
        </div>
      )}

      {/* Inspector strip */}
      {selected && (
        <div key={selected.id} className="fade-in flex items-start gap-3 border-t border-[var(--border)] bg-[#0E0E15] px-3.5 py-3">
          <MemeAgentAvatar name={selected.name} status={selected.status} size={46} life={lifeOfMember(selected)} />
          <div className="min-w-0 flex-1">
            <p className="flex flex-wrap items-center gap-x-2 gap-y-0.5">
              <span className="text-sm font-extrabold">{selected.name}</span>
              <span className="font-mono text-[10px] font-extrabold tracking-wider text-[var(--accent)]">{selected.role.toUpperCase()}</span>
              {selected.isChief && <span className="rounded-full bg-[#FFD166] px-1.5 py-px text-[9px] font-extrabold text-[#451A03]">FINAL CALL</span>}
              <span className="rounded-full px-1.5 py-px font-mono text-[9px] font-extrabold" style={{ color: AGENT_LIFE_COLOR[lifeOfMember(selected)], background: `${AGENT_LIFE_COLOR[lifeOfMember(selected)]}22` }}>{AGENT_LIFE_LABEL[lifeOfMember(selected)]}</span>
              <span className={`ml-auto font-mono text-[11px] font-extrabold ${selected.pnl >= 0 ? "text-[#14F195]" : "text-[#FB4D6D]"}`}>{moneySigned(selected.pnl)}</span>
            </p>
            <p className="mt-0.5 line-clamp-2 text-xs leading-relaxed text-[#C9C9D6]">{taskFor(selected)}</p>
            <p className="mt-1 font-mono text-[10px] leading-snug text-[var(--dim)]">{deptFor(selected).station}</p>
            <p className="mt-1.5 flex flex-wrap gap-1.5 font-mono text-[10px] text-[var(--dim)]">
              <span className="rounded-md px-1.5 py-0.5 font-extrabold" style={{ background: `${deptFor(selected).color}22`, color: deptFor(selected).color }}>{deptFor(selected).dept}</span>
              <span className="rounded-md bg-white/[0.05] px-1.5 py-0.5">{selected.trades} trades</span>
              <span className="rounded-md bg-white/[0.05] px-1.5 py-0.5">{selected.trades ? `${Math.round((selected.wins / selected.trades) * 100)}% win` : "no trades yet"}</span>
              <span className="rounded-md bg-white/[0.05] px-1.5 py-0.5">{selected.openPositions} open</span>
              <span className="rounded-md bg-white/[0.05] px-1.5 py-0.5">{selected.pairs.length} coins</span>
            </p>
          </div>
          <div className="flex shrink-0 flex-col gap-1.5">
            {mode !== "2d" && !failed && (
              <button type="button" onClick={() => sceneRef.current?.focusDesk(selected.id)} aria-label={`Fly the camera to ${selected.name}'s desk`} className="rounded-lg border border-[var(--border)] px-2.5 py-1.5 font-mono text-[10px] font-extrabold text-white/85">FLY TO DESK</button>
            )}
            {onManage && (
              <button type="button" onClick={onManage} className="rounded-lg border border-[var(--border)] px-2.5 py-1.5 font-mono text-[10px] font-extrabold text-[var(--accent)]">MANAGE →</button>
            )}
          </div>
        </div>
      )}
    </section>
  );
}
