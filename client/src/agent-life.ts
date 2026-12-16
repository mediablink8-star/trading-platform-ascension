/* ——— Phase 4 · Living AI Agents ———
   One honest derivation of an agent's *behavioural* state, shared by the
   2D agent rows, the avatar component and both 3D scenes (Forex office
   and Meme Moon Base). Every input is a real backend record — the
   agent's stored status, its newest recorded council vote, its open
   positions, a fresh executed council decision, the kill switch, a risk
   breach, the brain's recorded health and the price feed's liveness.
   Nothing here invents activity: a state is only claimed when a record
   backs it, and a vote older than 15 minutes is "last known" history,
   never a live thought (the same freshness rule the thought bubbles
   and the brain strip already use). */

export type AgentLifeState =
  | "idle"
  | "working"
  | "thinking"
  | "analyzing"
  | "communicating"
  | "executing"
  | "paused"
  | "error"
  | "stopped";

export const AGENT_LIFE_LABEL: Record<AgentLifeState, string> = {
  idle: "IDLE",
  working: "WORKING",
  thinking: "THINKING",
  analyzing: "ANALYZING",
  communicating: "IN COUNCIL",
  executing: "EXECUTING",
  paused: "PAUSED",
  error: "ALERT",
  stopped: "STOPPED",
};

/** CSS colour per life state — used by 2D pills, avatar halos and dots. */
export const AGENT_LIFE_COLOR: Record<AgentLifeState, string> = {
  idle: "#9a9aad",
  working: "#14F195",
  thinking: "#C084FC",
  analyzing: "#38BDF8",
  communicating: "#AB9FF2",
  executing: "#14F195",
  paused: "#FFB224",
  error: "#FB4D6D",
  stopped: "#6B7280",
};

/** Three.js hex per life state — floor rings and label sprites. */
export const AGENT_LIFE_HEX: Record<AgentLifeState, number> = {
  idle: 0x9a9aad,
  working: 0x14f195,
  thinking: 0xc084fc,
  analyzing: 0x38bdf8,
  communicating: 0xab9ff2,
  executing: 0x14f195,
  paused: 0xffb224,
  error: 0xfb4d6d,
  stopped: 0x5b5b6e,
};

export const FRESH_VOTE_MS = 15 * 60_000;

export function isFreshVote(createdAt: string | null | undefined, now = Date.now()): boolean {
  if (!createdAt) return false;
  const t = new Date(createdAt).getTime();
  return Number.isFinite(t) && now - t <= FRESH_VOTE_MS;
}

export type AgentLifeInput = {
  /** The agent's stored backend status: running | paused | stopped. */
  status: string;
  name?: string;
  role?: string;
  strategy?: string;
  isChief?: boolean;
  /** The council chair (Jarvis / Moonshot) is running. */
  councilActive?: boolean;
  /** This agent's newest recorded council vote, if any. */
  latestVote?: { createdAt: string; source: string } | null;
  /** Any fleet vote is fresh — the chief is weighing live input. */
  anyFreshVote?: boolean;
  /** Open positions this agent is carrying right now. */
  openPositions?: number;
  /** A council decision executed within the freshness window and this
   *  agent is the executor (chief) or opened a position in it. */
  recentExecution?: boolean;
  /** Kill switch engaged or a risk cap breached — a genuine fleet
   *  alert, but NOT every agent's personal state: it only puts the
   *  risk guardian (whose own job is that limit) into the error state.
   *  Everyone else keeps their working state; the breach itself is
   *  carried by the risk banner and the kill-switch control. */
  alert?: boolean;
  /** Brain health from recorded votes: an "offline" brain whose newest
   *  vote for this agent is a fresh rule fallback is a real failure. */
  brainOffline?: boolean;
  /** The live price feed is stale — a running agent has nothing fresh
   *  to work on, so it honestly reads as idle rather than working. */
  feedLive?: boolean;
};

const ANALYZER_HINTS = ["scanner", "analyst", "scout", "sniper", "research", "hype", "scan", "dip", "degen"];

export function deriveAgentLife(input: AgentLifeInput, now = Date.now()): AgentLifeState {
  if (input.status === "paused") return "paused";
  if (input.status !== "running") return "stopped";
  /* A fleet-wide alert is not every agent's personal state — only the
     risk guardian, whose own job is that limit, wears it. */
  const riskRole = `${input.name ?? ""} ${input.role ?? ""}`.toLowerCase();
  if (input.alert && (riskRole.includes("guardian") || riskRole.includes("shield") || riskRole.includes("risk"))) return "error";
  const ownVoteFresh = isFreshVote(input.latestVote?.createdAt, now);
  if (input.brainOffline && ownVoteFresh && input.latestVote?.source === "fallback") return "error";
  if (input.recentExecution) return "executing";
  if (ownVoteFresh && input.councilActive) return "communicating";
  if (input.isChief && input.councilActive && input.anyFreshVote) return "thinking";
  if (input.feedLive === false) return "idle";
  const hay = `${input.name ?? ""} ${input.role ?? ""} ${input.strategy ?? ""}`.toLowerCase();
  if (ANALYZER_HINTS.some((h) => hay.includes(h))) return "analyzing";
  return "working";
}

/* ——— Distinct personalities ———
   Animation temperament per character, keyed by the same variant the
   3D heads use. Scanner sweeps fast and wide, Guardian barely moves,
   the chiefs gesture broadly, the meme crew runs hotter than Forex.
   These numbers shape *how* an agent moves, never *whether* it is
   working — that always comes from deriveAgentLife above. */
export type AgentPersona = {
  lookAmp: number;   // head yaw sweep, radians
  lookSpeed: number; // head/eye sweep speed multiplier
  gazeAmp: number;   // eye offset range, scene units
  typeSpeed: number; // forearm typing frequency
  bobAmp: number;    // body bob amplitude while working
  swayAmp: number;   // torso sway amplitude
  talkAmp: number;   // gesture amplitude while communicating
};

const PERSONAS: Record<string, AgentPersona> = {
  chief: { lookAmp: 0.22, lookSpeed: 0.7, gazeAmp: 0.011, typeSpeed: 6.4, bobAmp: 0.03, swayAmp: 0.016, talkAmp: 0.34 },
  analyst: { lookAmp: 0.3, lookSpeed: 0.8, gazeAmp: 0.013, typeSpeed: 6.8, bobAmp: 0.028, swayAmp: 0.014, talkAmp: 0.22 },
  scanner: { lookAmp: 0.52, lookSpeed: 1.7, gazeAmp: 0.02, typeSpeed: 8.6, bobAmp: 0.04, swayAmp: 0.02, talkAmp: 0.26 },
  strategist: { lookAmp: 0.25, lookSpeed: 0.6, gazeAmp: 0.011, typeSpeed: 5.8, bobAmp: 0.026, swayAmp: 0.018, talkAmp: 0.4 },
  guardian: { lookAmp: 0.16, lookSpeed: 0.45, gazeAmp: 0.008, typeSpeed: 5.2, bobAmp: 0.02, swayAmp: 0.008, talkAmp: 0.16 },
  moonshot: { lookAmp: 0.26, lookSpeed: 0.85, gazeAmp: 0.012, typeSpeed: 7.2, bobAmp: 0.038, swayAmp: 0.02, talkAmp: 0.38 },
  degen: { lookAmp: 0.55, lookSpeed: 1.9, gazeAmp: 0.021, typeSpeed: 9.4, bobAmp: 0.048, swayAmp: 0.024, talkAmp: 0.3 },
  sniper: { lookAmp: 0.2, lookSpeed: 0.55, gazeAmp: 0.009, typeSpeed: 6.0, bobAmp: 0.024, swayAmp: 0.01, talkAmp: 0.2 },
  volshield: { lookAmp: 0.15, lookSpeed: 0.4, gazeAmp: 0.008, typeSpeed: 5.0, bobAmp: 0.02, swayAmp: 0.008, talkAmp: 0.15 },
  generic: { lookAmp: 0.3, lookSpeed: 0.9, gazeAmp: 0.012, typeSpeed: 7.0, bobAmp: 0.03, swayAmp: 0.015, talkAmp: 0.25 },
};

export function personaFor(variantKey: string): AgentPersona {
  return PERSONAS[variantKey] ?? PERSONAS.generic!;
}
