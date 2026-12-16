import jarvisImg from "./assets/avatar-jarvis.webp";
import { AGENT_LIFE_COLOR, type AgentLifeState } from "./agent-life";
import analystImg from "./assets/avatar-analyst.webp";
import scannerImg from "./assets/avatar-scanner.webp";
import strategistImg from "./assets/avatar-strategist.webp";
import guardianImg from "./assets/avatar-guardian.webp";
import moonshotImg from "./assets/avatar-moonshot.webp";
import degenImg from "./assets/avatar-degen.webp";
import sniperImg from "./assets/avatar-sniper.webp";
import volshieldImg from "./assets/avatar-volshield.webp";

export type AvatarVariant = "chief" | "guardian" | "scanner" | "analyst" | "strategist" | "generic";

export function variantFor(name: string, role?: string, strategy?: string): AvatarVariant {
  const n = (name || "").toLowerCase();
  const r = (role || "").toLowerCase();
  if (n.includes("jarvis") || r.includes("chief") || r.includes("final")) return "chief";
  if (n.includes("guardian") || r.includes("guardian") || r.includes("risk")) return "guardian";
  if (n.includes("scanner") || r.includes("scanner") || n.includes("scan")) return "scanner";
  if (n.includes("analyst") || r.includes("analyst")) return "analyst";
  if (n.includes("strategist") || r.includes("strategist") || n.includes("strateg")) return "strategist";
  if (strategy === "breakout") return "scanner";
  if (strategy === "mean_reversion") return "guardian";
  if (strategy === "momentum") return "analyst";
  return "generic";
}

/** The permanent futuristic-robot portraits for the five named agents.
 *  These are the exact user-generated images in client/src/assets/ —
 *  Jarvis (purple & gold, crowned), Analyst (blue, round glowing glasses),
 *  Scanner (green, radar antenna), Strategist (violet, headset) and
 *  Guardian (red & pink, with shield). */
export const AVATAR_IMAGE_BY_VARIANT: Record<Exclude<AvatarVariant, "generic">, string> = {
  chief: jarvisImg,
  analyst: analystImg,
  scanner: scannerImg,
  strategist: strategistImg,
  guardian: guardianImg,
};

export const AVATAR_LABEL_BY_VARIANT: Record<Exclude<AvatarVariant, "generic">, string> = {
  chief: "Jarvis — purple and gold futuristic robot, crowned",
  analyst: "Analyst — blue futuristic robot with round glowing glasses",
  scanner: "Scanner — green futuristic robot with radar antenna",
  strategist: "Strategist — violet futuristic robot with headset",
  guardian: "Guardian — red and pink futuristic robot with shield",
};

export function avatarImageForVariant(variant: AvatarVariant): string | null {
  if (variant === "generic") return null;
  return AVATAR_IMAGE_BY_VARIANT[variant];
}

export function avatarImageFor(name: string, role?: string, strategy?: string, isChief = false): string | null {
  const variant: AvatarVariant = isChief ? "chief" : variantFor(name, role, strategy);
  return avatarImageForVariant(variant);
}

/* ——— Meme team portraits — DISTINCT robots, never the Forex five ———
   Moonshot (gold-orange & violet, moon + rocket crest, Meme Chief),
   Degen Scout (lime green & teal, explorer goggles + scanning eye,
   Breakout Scanner), Dip Sniper (deep blue & cyan, target-scope eye,
   Dip Buyer) and Vol Shield (silver, crimson & magenta, hexagonal
   energy shield, Volatility Guardian). Generated in the same futuristic
   robot family as the Forex portraits. 2D UI only — the 3D office faces
   stay geometry-only and never use these images. */
export type MemeAvatarKey = "moonshot" | "degen" | "sniper" | "volshield";

export function memeAvatarKeyFor(name: string): MemeAvatarKey | null {
  const n = (name || "").toLowerCase();
  if (n.includes("moonshot")) return "moonshot";
  if (n.includes("degen") || n.includes("scout")) return "degen";
  if (n.includes("sniper") || n.includes("dip")) return "sniper";
  if (n.includes("vol shield") || n.includes("volshield") || n.includes("shield")) return "volshield";
  return null;
}

export const MEME_AVATAR_IMAGE: Record<MemeAvatarKey, string> = {
  moonshot: moonshotImg,
  degen: degenImg,
  sniper: sniperImg,
  volshield: volshieldImg,
};

export const MEME_AVATAR_LABEL: Record<MemeAvatarKey, string> = {
  moonshot: "Moonshot — gold-orange and violet futuristic robot with moon and rocket crest",
  degen: "Degen Scout — lime green and teal futuristic robot with explorer goggles and scanning eye",
  sniper: "Dip Sniper — deep blue and cyan futuristic robot with target-scope eye",
  volshield: "Vol Shield — silver, crimson and magenta futuristic robot with hexagonal energy shield",
};

export function memeAvatarImageFor(name: string): string | null {
  const k = memeAvatarKeyFor(name);
  return k ? MEME_AVATAR_IMAGE[k] : null;
}

/** The meme team's avatar — used everywhere the meme team appears
 *  (Meme Agents tab, meme chat, council feed, voice meeting, thought
 *  bubbles). Falls back to a coloured initial disc only for an unknown
 *  name, never to a Forex portrait. */
export function MemeAgentAvatar({ name, status, size = 34, showStatus = true, life }: { name: string; status?: string; size?: number; showStatus?: boolean; life?: AgentLifeState }) {
  const key = memeAvatarKeyFor(name);
  const image = key ? MEME_AVATAR_IMAGE[key] : null;
  const working = status === "running";
  const stopped = status === "stopped";
  /* Phase 4: the behavioural state (derived from real records by the
     caller) drives the avatar's motion + a coloured halo for the states
     worth noticing — in council, executing, alert. */
  const lifeState: AgentLifeState = life ?? (working ? "working" : status === "paused" ? "paused" : stopped ? "stopped" : "idle");
  const halo = lifeState === "communicating" || lifeState === "executing" || lifeState === "error" || lifeState === "thinking";
  if (image && key) {
    return (
      <span
        className={`avatar-3d avatar-life avatar-life-${lifeState} relative inline-flex shrink-0 select-none ${working && !life ? "avatar-bob" : ""}`}
        style={{ width: size, height: size, animationDelay: `${(hashStr(name) % 7) * 0.22}s` }}
        role="img"
        aria-label={`${name} avatar — ${MEME_AVATAR_LABEL[key]}${working ? ", working" : status === "paused" ? ", on break" : status ? ", off duty" : ""}`}
      >
        {halo && <span className="avatar-halo" style={{ borderColor: AGENT_LIFE_COLOR[lifeState] }} aria-hidden="true" />}
        <span
          className="block overflow-hidden shadow-[inset_0_1px_0_rgba(255,255,255,0.35),0_4px_14px_rgba(0,0,0,0.35)] ring-1 ring-white/20"
          style={{ width: size, height: size, borderRadius: Math.round(size * 0.32), background: "#0B0B14" }}
        >
          <img src={image} alt="" width={size} height={size} draggable={false} loading="lazy" decoding="async" className="block h-full w-full object-cover"
            style={{ objectPosition: "50% 38%", filter: stopped ? "saturate(0.35) brightness(0.72)" : status === "paused" ? "saturate(0.82) brightness(0.92)" : undefined }} />
        </span>
        {showStatus && status && (
          <span className={`absolute -bottom-0.5 -right-0.5 z-10 block rounded-full border-2 border-[#121218] ${working ? "live-dot bg-[#14F195]" : status === "paused" ? "bg-[#FFB224]" : "bg-[#6B7280]"}`}
            style={{ width: Math.max(10, size * 0.28), height: Math.max(10, size * 0.28) }} aria-hidden="true" />
        )}
      </span>
    );
  }
  const fallbackBg: Record<string, string> = {
    Moonshot: "linear-gradient(135deg,#D97706,#AB9FF2)", "Degen Scout": "linear-gradient(135deg,#059669,#14F195)",
    "Dip Sniper": "linear-gradient(135deg,#2563EB,#38BDF8)", "Vol Shield": "linear-gradient(135deg,#BE185D,#FB7185)",
  };
  return (
    <span className="relative inline-flex shrink-0 items-center justify-center font-extrabold text-white"
      style={{ width: size, height: size, borderRadius: Math.round(size * 0.32), background: fallbackBg[name] ?? "linear-gradient(135deg,#555,#888)", fontSize: size * 0.42, textShadow: "0 1px 2px rgba(0,0,0,0.4)" }}
      role="img" aria-label={`${name} avatar`}>
      {name.slice(0, 1)}
      {showStatus && status && <span className="absolute -bottom-0.5 -right-0.5 h-2.5 w-2.5 rounded-full ring-2 ring-[var(--surface)]" style={{ background: working ? "#14F195" : status === "paused" ? "#FFB224" : "#6B7280" }} aria-hidden="true" />}
    </span>
  );
}

function hashStr(s: string) {
  let h = 0;
  for (let i = 0; i < s.length; i++) h = (h * 31 + s.charCodeAt(i)) | 0;
  return Math.abs(h);
}

const PALETTES: Record<Exclude<AvatarVariant, "generic">, { bg1: string; bg2: string; accent: string; face: string; ear: string }> = {
  chief: { bg1: "#D8CFFC", bg2: "#8F7FF5", accent: "#FFD166", face: "#FFF6E0", ear: "#7C6CF0" },
  guardian: { bg1: "#FECACA", bg2: "#FB7185", accent: "#FFD166", face: "#FFF1F2", ear: "#E11D48" },
  scanner: { bg1: "#A7F3D0", bg2: "#14F195", accent: "#0F766E", face: "#ECFDF5", ear: "#059669" },
  analyst: { bg1: "#BAE6FD", bg2: "#38BDF8", accent: "#075985", face: "#F0F9FF", ear: "#0284C7" },
  strategist: { bg1: "#F5D0FE", bg2: "#C084FC", accent: "#7E22CE", face: "#FDF4FF", ear: "#9333EA" },
};

export function paletteFor(name: string, variant: AvatarVariant) {
  if (variant !== "generic") return PALETTES[variant];
  const hue = hashStr(name || "agent") % 360;
  return {
    bg1: `hsl(${hue} 85% 78%)`,
    bg2: `hsl(${(hue + 48) % 360} 78% 58%)`,
    accent: `hsl(${(hue + 180) % 360} 70% 45%)`,
    face: "#FFF8EE",
    ear: `hsl(${(hue + 48) % 360} 70% 48%)`,
  };
}

export function AgentAvatar({
  name,
  role,
  strategy,
  status = "paused",
  size = 44,
  showStatus = true,
  isChief = false,
  life,
}: {
  name: string;
  role?: string;
  strategy?: string;
  status?: string;
  size?: number;
  showStatus?: boolean;
  isChief?: boolean;
  life?: AgentLifeState;
}) {
  // Meme team members always get their OWN portraits — never a Forex
  // robot (Moonshot is a chief, but he is not Jarvis).
  if (memeAvatarKeyFor(name)) {
    return <MemeAgentAvatar name={name} status={status} size={size} showStatus={showStatus} life={life} />;
  }
  const variant: AvatarVariant = isChief ? "chief" : variantFor(name, role, strategy);
  const image = avatarImageForVariant(variant);
  const working = status === "running";
  const stopped = status === "stopped";
  /* Phase 4: behavioural state from real records drives motion + halo. */
  const lifeState: AgentLifeState = life ?? (working ? "working" : status === "paused" ? "paused" : stopped ? "stopped" : "idle");
  const halo = lifeState === "communicating" || lifeState === "executing" || lifeState === "error" || lifeState === "thinking";

  /* ——— Permanent robot portrait for the five named agents ——— */
  if (image && variant !== "generic") {
    const label = AVATAR_LABEL_BY_VARIANT[variant];
    return (
      <span
        className={`avatar-3d avatar-life avatar-life-${lifeState} relative inline-flex shrink-0 select-none ${working && !life ? "avatar-bob" : ""}`}
        style={{ width: size, height: size, animationDelay: `${(hashStr(name) % 7) * 0.22}s` }}
        role="img"
        aria-label={`${name} avatar — ${label}${working ? ", working" : status === "paused" ? ", on break" : ", off duty"}`}
      >
        {halo && <span className="avatar-halo" style={{ borderColor: AGENT_LIFE_COLOR[lifeState] }} aria-hidden="true" />}
        <span
          className="block overflow-hidden shadow-[inset_0_1px_0_rgba(255,255,255,0.35),0_4px_14px_rgba(0,0,0,0.35)] ring-1 ring-white/20"
          style={{ width: size, height: size, borderRadius: Math.round(size * 0.32), background: "#0B0B14" }}
        >
          <img
            src={image}
            alt=""
            width={size}
            height={size}
            draggable={false}
            loading="lazy"
            decoding="async"
            className="block h-full w-full object-cover"
            style={{
              objectPosition: "50% 38%",
              filter: stopped ? "saturate(0.35) brightness(0.72)" : status === "paused" ? "saturate(0.82) brightness(0.92)" : undefined,
            }}
          />
        </span>
        {showStatus && (
          <span
            className={`absolute -bottom-0.5 -right-0.5 z-10 block rounded-full border-2 border-[#121218] ${working ? "live-dot bg-[#14F195]" : status === "paused" ? "bg-[#FFB224]" : "bg-[#6B7280]"}`}
            style={{ width: Math.max(10, size * 0.28), height: Math.max(10, size * 0.28) }}
            aria-hidden="true"
          />
        )}
      </span>
    );
  }

  /* ——— Fallback drawn avatar — only for agents that are not one of the
         five named robots (e.g. a newly created custom agent). ——— */
  const rawId = `generic-${hashStr(name || "agent")}`;
  const gid = `av-${rawId}`;
  const pal = paletteFor(name, variant);
  const eyeY = 44;

  return (
    <span
      className={`avatar-3d avatar-life avatar-life-${lifeState} relative inline-flex shrink-0 select-none ${working && !life ? "avatar-bob" : ""}`}
      style={{ width: size, height: size, animationDelay: `${(hashStr(name) % 7) * 0.22}s` }}
      role="img"
      aria-label={`${name} avatar — ${variant}${working ? ", working" : status === "paused" ? ", on break" : ", off duty"}`}
    >
      {halo && <span className="avatar-halo" style={{ borderColor: AGENT_LIFE_COLOR[lifeState] }} aria-hidden="true" />}
      <span
        className="block overflow-hidden shadow-[inset_0_1px_0_rgba(255,255,255,0.35),0_4px_14px_rgba(0,0,0,0.28)] ring-1 ring-white/15"
        style={{
          width: size,
          height: size,
          borderRadius: Math.round(size * 0.32),
          background: `linear-gradient(145deg, ${pal.bg1} 0%, ${pal.bg2} 100%)`,
        }}
      >
        <svg viewBox="0 0 80 80" width={size} height={size} aria-hidden="true" className="block">
          <defs>
            <linearGradient id={gid} x1="0" y1="0" x2="1" y2="1">
              <stop offset="0%" stopColor={pal.bg1} />
              <stop offset="100%" stopColor={pal.bg2} />
            </linearGradient>
          </defs>
          <g>
            <line x1="40" y1="26" x2="40" y2="15" stroke="#1F2430" strokeWidth="2.2" strokeLinecap="round" opacity="0.55" />
            <circle cx="40" cy="12" r="3.2" fill={pal.accent} />
          </g>
          <rect x="9" y="40" width="7" height="16" rx="3.5" fill={pal.ear} />
          <rect x="64" y="40" width="7" height="16" rx="3.5" fill={pal.ear} />
          <rect x="15" y="24" width="50" height="42" rx="16" fill={pal.face} stroke="rgba(20,16,40,0.10)" strokeWidth="1" />
          <ellipse cx="31" cy="31" rx="15" ry="7" fill="white" opacity="0.5" />
          <path d="M17 56 Q40 68 63 56 L63 50 Q40 60 17 50 Z" fill="rgba(30,16,60,0.06)" />
          <rect x="15" y="24" width="50" height="42" rx="16" fill="none" stroke="rgba(255,255,255,0.55)" strokeWidth="0.7" opacity="0.5" />
          <ellipse cx="26" cy="53" rx="5.2" ry="3" fill="#FF9EBB" opacity="0.75" />
          <ellipse cx="54" cy="53" rx="5.2" ry="3" fill="#FF9EBB" opacity="0.75" />
          {stopped ? (
            <g stroke="#231F35" strokeWidth="2" strokeLinecap="round" fill="none">
              <path d="M27 44 Q32 47 37 44" />
              <path d="M43 44 Q48 47 53 44" />
            </g>
          ) : status === "paused" ? (
            <g>
              <ellipse cx="32" cy={eyeY} rx="4.2" ry="2.4" fill="#231F35" />
              <ellipse cx="48" cy={eyeY} rx="4.2" ry="2.4" fill="#231F35" />
              <circle cx="33.4" cy="43" r="1.1" fill="white" />
              <circle cx="49.4" cy="43" r="1.1" fill="white" />
            </g>
          ) : (
            <g className="avatar-eyes">
              <circle cx="32" cy={eyeY} r="4.6" fill="#231F35" />
              <circle cx="48" cy={eyeY} r="4.6" fill="#231F35" />
              <circle cx="33.6" cy="42.4" r="1.5" fill="white" />
              <circle cx="49.6" cy="42.4" r="1.5" fill="white" />
              <circle cx="30.8" cy="45.8" r="0.8" fill="white" opacity="0.8" />
              <circle cx="46.8" cy="45.8" r="0.8" fill="white" opacity="0.8" />
            </g>
          )}
          {stopped ? (
            <line x1="36" y1="57" x2="44" y2="57" stroke="#231F35" strokeWidth="1.8" strokeLinecap="round" />
          ) : working ? (
            <path d="M35 55 Q40 59 45 55" fill="none" stroke="#231F35" strokeWidth="1.9" strokeLinecap="round" />
          ) : (
            <path d="M37 56 Q40 57.6 43 56" fill="none" stroke="#231F35" strokeWidth="1.7" strokeLinecap="round" />
          )}
        </svg>
      </span>
      {showStatus && (
        <span
          className={`absolute -bottom-0.5 -right-0.5 z-10 block rounded-full border-2 border-[#121218] ${working ? "live-dot bg-[#14F195]" : status === "paused" ? "bg-[#FFB224]" : "bg-[#6B7280]"}`}
          style={{ width: Math.max(10, size * 0.28), height: Math.max(10, size * 0.28) }}
          aria-hidden="true"
        />
      )}
    </span>
  );
}

export function initialsHue(name: string) {
  return hashStr(name) % 360;
}
