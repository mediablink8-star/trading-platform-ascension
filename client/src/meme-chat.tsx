import { useEffect, useRef, useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { actionFields } from "@hatch/space-sdk/fields" with { type: "macro" };
import type { Actions } from "../../server/src/actions";
import { api, type ApiResponse } from "./api";
import { CoinLogo } from "./meme";
import { MemeAgentAvatar } from "./avatar";
import {
CheckCheck, Info, Mic, MicOff, Phone, PhoneOff, Send, Video, Volume2, VolumeX, X,
} from "lucide-react";
export { MemeAgentAvatar };

const FIELDS = actionFields<typeof Actions>();

/* Meme server group chat — fully separate from the Forex Fleet Group.
   Members are ONLY the meme team (Moonshot, Degen Scout, Dip Sniper,
   Vol Shield), messages live in meme_chat_messages, council chatter is
   materialised from meme_decisions only, and every reply / briefing line
   is grounded in the live meme snapshot (see server getMemeChat /
   sendMemeChatMessage). Nothing here reads Forex agents, Forex chat or
   the Forex account. */

type ChatData = ApiResponse<typeof api, "getMemeChat">;
type ChatMsg = ChatData["messages"][number];
type Member = ChatData["members"][number];
type Briefing = ApiResponse<typeof api, "getMemeMeetingBriefing">;
type Line = Briefing["lines"][number];

const money = (n: number) => `${n < 0 ? "-" : ""}$${Math.abs(n).toLocaleString("en-US", { minimumFractionDigits: 2, maximumFractionDigits: 2 })}`;
const signed = (n: number) => `${n >= 0 ? "+" : "-"}$${Math.abs(n).toFixed(2)}`;
const hm = (iso: string) => new Date(iso).toLocaleTimeString("en-GB", { hour: "2-digit", minute: "2-digit" });
const dayLabel = (iso: string) => {
  const d = new Date(iso);
  const today = new Date();
  const yest = new Date(Date.now() - 86_400_000);
  const same = (a: Date, b: Date) => a.getFullYear() === b.getFullYear() && a.getMonth() === b.getMonth() && a.getDate() === b.getDate();
  if (same(d, today)) return "Today";
  if (same(d, yest)) return "Yesterday";
  return d.toLocaleDateString("en-GB", { weekday: "short", day: "numeric", month: "short" });
};

/* MemeAgentAvatar now lives in ./avatar — the four distinct futuristic
   robot portraits (Moonshot / Degen Scout / Dip Sniper / Vol Shield),
   re-exported above so every existing import keeps working. */

const VOICE_STYLE: Record<string, { pitch: number; rate: number }> = {
  "Meme Chief": { pitch: 0.92, rate: 0.97 },
  "Breakout Scanner": { pitch: 1.07, rate: 1.03 },
  "Dip Buyer": { pitch: 1.0, rate: 1.0 },
  "Volatility Guardian": { pitch: 0.88, rate: 0.95 },
};
const ROLE_ORDER = ["Meme Chief", "Breakout Scanner", "Dip Buyer", "Volatility Guardian"];

function rankVoices(all: SpeechSynthesisVoice[]): SpeechSynthesisVoice[] {
  const NOVELTY = ["zarvox", "trinoids", "bells", "boing", "cellos", "bad news", "good news", "jester", "organ", "superstar", "whisper", "deranged", "hysterical", "bubbles", "bahh", "wobble", "albert", "fred", "pipe organ"];
  const GOOD = ["samantha", "daniel", "serena", "kate", "moira", "fiona", "karen", "tessa", "aria", "jenny", "guy", "sonia", "ryan", "libby", "ava", "emma"];
  const score = (v: SpeechSynthesisVoice): number => {
    const n = v.name.toLowerCase();
    const lang = v.lang.toLowerCase();
    if (!lang.startsWith("en")) return -1000;
    let s = lang.startsWith("en-gb") ? 14 : lang.startsWith("en-us") ? 12 : 4;
    if (n.includes("natural")) s += 60;
    if (n.includes("neural")) s += 55;
    if (n.includes("google")) s += 45;
    if (n.includes("premium")) s += 40;
    if (n.includes("enhanced")) s += 35;
    if (n.includes("online")) s += 30;
    if (GOOD.some((x) => n.includes(x))) s += 25;
    if (n.includes("microsoft")) s += 15;
    if (n.includes("compact")) s -= 50;
    if (NOVELTY.some((x) => n.includes(x))) s -= 200;
    return s;
  };
  const seen = new Set<string>();
  return all.map((v) => ({ v, s: score(v) })).filter(({ s }) => s > -100).sort((a, b) => b.s - a.s).map(({ v }) => v)
    .filter((v) => { const k = `${v.name}|${v.lang}`; if (seen.has(k)) return false; seen.add(k); return true; });
}

function speakable(raw: string): string {
  let t = raw;
  t = t.replace(/P&L/g, "profit and loss");
  t = t.replace(/([+-]?)\$([\d,]+(?:\.\d{1,2})?)/g, (_m, sign: string, num: string) => {
    const [dRaw, cRaw] = num.replace(/,/g, "").split(".");
    const dollars = Number(dRaw ?? 0);
    const cents = Number(cRaw ?? 0);
    const core = cents > 0 ? `${dollars} dollars and ${cents} cents` : `${dollars} dollars`;
    return sign === "-" ? `minus ${core}` : sign === "+" ? `plus ${core}` : core;
  });
  t = t.replace(/(\d+(?:\.\d+)?)\s*%/g, "$1 percent");
  t = t.replace(/[·•]/g, ",").replace(/—/g, ", ").replace(/\s+/g, " ");
  return t.trim();
}

function speechChunks(text: string): string[] {
  const parts = text.match(/[^.!?;]+[.!?;]*/g) ?? [text];
  const chunks: string[] = [];
  let cur = "";
  for (const p of parts) {
    const s = p.trim();
    if (!s) continue;
    if (cur && `${cur} ${s}`.length > 150) { chunks.push(cur); cur = s; } else cur = cur ? `${cur} ${s}` : s;
    while (cur.length > 190) { chunks.push(cur.slice(0, 190)); cur = cur.slice(190).trim(); }
  }
  if (cur) chunks.push(cur);
  return chunks.length ? chunks : [text];
}

const mmss = (s: number) => `${Math.floor(s / 60).toString().padStart(2, "0")}:${(s % 60).toString().padStart(2, "0")}`;

type RecResult = ArrayLike<{ transcript: string }> & { isFinal: boolean };
type SpeechRec = {
  lang: string; interimResults: boolean; continuous: boolean;
  onresult: ((e: { resultIndex: number; results: ArrayLike<RecResult> }) => void) | null;
  onend: (() => void) | null; onerror: ((e: { error?: string }) => void) | null;
  start: () => void; stop: () => void;
};

const COINS_IN_TEXT = ["DOGE", "SHIB", "PEPE", "BONK", "WIF", "FLOKI"];
const COIN_CFG: Record<string, { color: string; glyph: string }> = {
  DOGE: { color: "#C2A633", glyph: "Ð" }, SHIB: { color: "#FFA409", glyph: "S" }, PEPE: { color: "#3D8130", glyph: "P" },
  BONK: { color: "#F19C4B", glyph: "B" }, WIF: { color: "#A259D9", glyph: "W" }, FLOKI: { color: "#B98A2F", glyph: "F" },
};

export function MemeChatPanel({ pushToast }: { pushToast: (kind: "success" | "error" | "info", title: string, body?: string) => void }) {
  const qc = useQueryClient();
  const chat = useQuery({ queryKey: ["meme-chat"], queryFn: () => api.getMemeChat({}), refetchInterval: 9000 });
  const [text, setText] = useState("");
  const [textError, setTextError] = useState("");
  const [showInfo, setShowInfo] = useState(false);
  const [listening, setListening] = useState(false);
  const scrollRef = useRef<HTMLDivElement>(null);
  const inputRef = useRef<HTMLInputElement>(null);
  const recRef = useRef<SpeechRec | null>(null);

  const [inCall, setInCall] = useState(false);
  const [callLines, setCallLines] = useState<Line[]>([]);
  const [speakingIdx, setSpeakingIdx] = useState(-1);
  const [heard, setHeard] = useState<Line[]>([]);
  const [seconds, setSeconds] = useState(0);
  const [soundOn, setSoundOn] = useState(true);
  const [micOn, setMicOn] = useState(true);
  const callActiveRef = useRef(false);
  const secondsRef = useRef(0);
  const soundRef = useRef(true);
  const advanceTimer = useRef<ReturnType<typeof setTimeout> | null>(null);
  soundRef.current = soundOn;
  secondsRef.current = seconds;

  const [liveText, setLiveText] = useState("");
  const voicesRef = useRef<SpeechSynthesisVoice[]>([]);
  const micOnRef = useRef(true);
  const speechActiveRef = useRef(false);
  const awaitingReplyRef = useRef(false);
  const speakRunRef = useRef(0);
  const recModeRef = useRef<"call" | "composer" | null>(null);
  const finalBufRef = useRef("");
  const silenceTimerRef = useRef<ReturnType<typeof setTimeout> | null>(null);
  const sendVoiceRef = useRef<(t: string) => void>(() => {});
  micOnRef.current = micOn;

  useEffect(() => {
    const synth = typeof window !== "undefined" ? window.speechSynthesis : undefined;
    if (!synth) return;
    const load = () => { try { voicesRef.current = rankVoices(synth.getVoices()); } catch { /* keep */ } };
    load();
    synth.addEventListener?.("voiceschanged", load);
    return () => synth.removeEventListener?.("voiceschanged", load);
  }, []);

  const voiceForRole = (role: string): SpeechSynthesisVoice | undefined => {
    const vs = voicesRef.current;
    if (!vs.length) return undefined;
    const idx = Math.max(0, ROLE_ORDER.indexOf(role));
    return vs[idx % vs.length];
  };

  const members = chat.data?.members ?? [];
  const messages = chat.data?.messages ?? [];
  const online = members.filter((m) => m.status === "running").length;
  const speakingName = speakingIdx >= 0 ? callLines[speakingIdx]?.agentName : undefined;
  const memberFor = (name: string): Member | undefined => members.find((m) => m.name === name);

  const clearAdvance = () => { if (advanceTimer.current) { clearTimeout(advanceTimer.current); advanceTimer.current = null; } };
  const recSupported = () => {
    const w = window as unknown as { SpeechRecognition?: unknown; webkitSpeechRecognition?: unknown };
    return !!(w.SpeechRecognition ?? w.webkitSpeechRecognition);
  };
  const stopRec = () => {
    const rec = recRef.current;
    recRef.current = null;
    if (rec) { try { rec.onend = null; rec.onerror = null; rec.stop(); } catch { /* ignore */ } }
    setListening(false);
  };
  const pumpListening = () => {
    const want = callActiveRef.current && micOnRef.current && !speechActiveRef.current && !awaitingReplyRef.current;
    if (want) { recModeRef.current = "call"; startRec(); }
    else if (recModeRef.current === "call") stopRec();
  };
  const armSilenceTimer = () => {
    if (silenceTimerRef.current) clearTimeout(silenceTimerRef.current);
    silenceTimerRef.current = setTimeout(() => flushHeard(), 1500);
  };
  const flushHeard = () => {
    if (silenceTimerRef.current) { clearTimeout(silenceTimerRef.current); silenceTimerRef.current = null; }
    const said = finalBufRef.current.trim();
    finalBufRef.current = "";
    setLiveText("");
    const mode = recModeRef.current;
    if (mode === "composer") { recModeRef.current = null; stopRec(); setText(""); }
    if (!said) { if (mode === "call") pumpListening(); return; }
    if (mode === "call") { awaitingReplyRef.current = true; stopRec(); }
    sendVoiceRef.current(said);
  };
  const startRec = () => {
    if (recRef.current) return;
    const w = window as unknown as { SpeechRecognition?: new () => SpeechRec; webkitSpeechRecognition?: new () => SpeechRec };
    const Ctor = w.SpeechRecognition ?? w.webkitSpeechRecognition;
    if (!Ctor) return;
    try {
      const rec = new Ctor();
      rec.lang = "en-GB";
      rec.interimResults = true;
      rec.continuous = true;
      rec.onresult = (e) => {
        let interim = "";
        let finalAdd = "";
        for (let i = e.resultIndex; i < e.results.length; i++) {
          const r = e.results[i];
          if (!r) continue;
          const txt = r[0]?.transcript ?? "";
          if (r.isFinal) finalAdd += txt; else interim += txt;
        }
        if (finalAdd) finalBufRef.current = `${finalBufRef.current} ${finalAdd}`.replace(/\s+/g, " ").trim();
        const heardNow = `${finalBufRef.current} ${interim}`.replace(/\s+/g, " ").trim();
        setLiveText(heardNow);
        if (recModeRef.current === "composer") setText(heardNow);
        if (heardNow) armSilenceTimer();
      };
      rec.onend = () => {
        if (recRef.current === rec) recRef.current = null;
        setListening(false);
        if (recModeRef.current === "call") pumpListening();
        else if (recModeRef.current === "composer") { recModeRef.current = null; flushHeard(); }
      };
      rec.onerror = (ev) => {
        if (ev?.error === "not-allowed" || ev?.error === "service-not-allowed") {
          recModeRef.current = null;
          setMicOn(false);
          micOnRef.current = false;
          pushToast("info", "Microphone is blocked", "Allow microphone access for this page, then tap the mic to talk to the meme team hands-free.");
        }
      };
      recRef.current = rec;
      setListening(true);
      rec.start();
    } catch { recRef.current = null; setListening(false); }
  };
  const toggleMic = () => {
    const next = !micOn;
    setMicOn(next);
    micOnRef.current = next;
    if (!next) {
      finalBufRef.current = "";
      setLiveText("");
      if (silenceTimerRef.current) { clearTimeout(silenceTimerRef.current); silenceTimerRef.current = null; }
      stopRec();
    } else {
      pumpListening();
    }
  };

  const speakFrom = (lines: Line[], i: number) => {
    if (!callActiveRef.current) return;
    const run = ++speakRunRef.current;
    if (i >= lines.length) {
      setSpeakingIdx(-1);
      speechActiveRef.current = false;
      pumpListening();
      return;
    }
    const line = lines[i]!;
    setSpeakingIdx(i);
    setHeard((h) => (h.some((x) => x.agentName === line.agentName && x.text === line.text) ? h : [...h, line]));
    const finishLine = () => { if (run === speakRunRef.current) speakFrom(lines, i + 1); };
    const synth = typeof window !== "undefined" ? window.speechSynthesis : undefined;
    speechActiveRef.current = true;
    pumpListening();
    if (soundRef.current && synth) {
      try {
        synth.cancel();
        const chunks = speechChunks(speakable(line.text));
        let ci = 0;
        const speakChunk = () => {
          if (run !== speakRunRef.current || !callActiveRef.current) return;
          if (ci >= chunks.length) { finishLine(); return; }
          const chunk = chunks[ci++]!;
          const u = new SpeechSynthesisUtterance(chunk);
          const voice = voiceForRole(line.role);
          if (voice) { u.voice = voice; u.lang = voice.lang; }
          const style = VOICE_STYLE[line.role] ?? { pitch: 1, rate: 1 };
          u.pitch = style.pitch;
          u.rate = style.rate;
          u.volume = 1;
          let advanced = false;
          const nextChunk = () => { if (advanced) return; advanced = true; clearAdvance(); speakChunk(); };
          u.onend = nextChunk;
          u.onerror = nextChunk;
          advanceTimer.current = setTimeout(nextChunk, Math.max(4000, chunk.length * 115));
          try { synth.resume(); } catch { /* ignore */ }
          synth.speak(u);
        };
        speakChunk();
        return;
      } catch { /* fall through */ }
    }
    advanceTimer.current = setTimeout(() => {
      if (run !== speakRunRef.current) return;
      speechActiveRef.current = false;
      finishLine();
    }, Math.max(2600, line.text.length * 55));
  };

  const briefingMut = useMutation({
    mutationFn: async () => await api.getMemeMeetingBriefing({}),
    onSuccess: (b) => {
      qc.invalidateQueries({ queryKey: ["meme-chat"] });
      setCallLines(b.lines);
      setHeard([]);
      setSeconds(0);
      setSpeakingIdx(-1);
      setInCall(true);
      callActiveRef.current = true;
      recModeRef.current = "call";
      speechActiveRef.current = true;
      try { window.speechSynthesis?.getVoices(); } catch { /* ignore */ }
      pushToast("success", "Meme voice meeting started", `${new Set(b.lines.map((l) => l.agentName)).size} meme agents on the call — after the briefing, just talk: it sends itself when you pause.`);
      if (!recSupported()) pushToast("info", "Hands-free talking isn't available in this browser", "You'll still hear the briefing — type a question below and the meme team answers out loud.");
      setTimeout(() => speakFrom(b.lines, 0), 450);
    },
    onError: (e: Error) => pushToast("error", "Couldn't start the meeting", e.message),
  });

  const endMut = useMutation({
    mutationFn: async (dur: number) => await api.logMemeMeetingEnd({ durationSeconds: dur }),
    onSuccess: () => qc.invalidateQueries({ queryKey: ["meme-chat"] }),
  });

  const endCall = () => {
    callActiveRef.current = false;
    speakRunRef.current++;
    speechActiveRef.current = false;
    awaitingReplyRef.current = false;
    recModeRef.current = null;
    finalBufRef.current = "";
    setLiveText("");
    if (silenceTimerRef.current) { clearTimeout(silenceTimerRef.current); silenceTimerRef.current = null; }
    stopRec();
    clearAdvance();
    try { window.speechSynthesis?.cancel(); } catch { /* ignore */ }
    setInCall(false);
    setSpeakingIdx(-1);
    endMut.mutate(secondsRef.current);
    pushToast("info", "Meme meeting ended", "The wrap-up and transcript are in the meme group chat.");
  };

  useEffect(() => {
    if (!inCall) return;
    const id = setInterval(() => setSeconds((s) => s + 1), 1000);
    return () => clearInterval(id);
  }, [inCall]);

  useEffect(() => () => {
    callActiveRef.current = false;
    speakRunRef.current++;
    if (silenceTimerRef.current) clearTimeout(silenceTimerRef.current);
    clearAdvance();
    try { window.speechSynthesis?.cancel(); } catch { /* ignore */ }
    const rec = recRef.current;
    recRef.current = null;
    if (rec) { try { rec.onend = null; rec.stop(); } catch { /* ignore */ } }
  }, []);

  const sendMut = useMutation({
    mutationFn: async (t: string) => await api.sendMemeChatMessage({ text: t }),
    onSuccess: (r) => {
      qc.invalidateQueries({ queryKey: ["meme-chat"] });
      awaitingReplyRef.current = false;
      if (callActiveRef.current && r.replies.length) {
        const lines: Line[] = r.replies.map((x) => ({ agentName: x.senderName, role: x.role, text: x.text }));
        const base = callLines.length;
        setCallLines((prev) => [...prev, ...lines]);
        setTimeout(() => speakFrom([...callLines, ...lines], base), 350);
      } else {
        pumpListening();
      }
    },
    onError: (e: Error) => {
      awaitingReplyRef.current = false;
      pumpListening();
      pushToast("error", "Message didn't send", e.message);
    },
  });

  const send = (raw?: string) => {
    const t = (raw ?? text).trim();
    if (!t) { setTextError("Write a message first — ask about a coin, the meme book, or meme risk."); return; }
    setTextError("");
    if (raw == null) setText("");
    sendMut.mutate(t);
  };
  sendVoiceRef.current = send;

  const dictate = () => {
    if (inCall) { toggleMic(); return; }
    if (recModeRef.current === "composer") { flushHeard(); return; }
    if (!recSupported()) { pushToast("info", "Voice input isn't available here", "This browser has no speech recognition — type the message instead, it works the same."); return; }
    recModeRef.current = "composer";
    finalBufRef.current = "";
    setLiveText("");
    startRec();
  };

  useEffect(() => {
    const el = scrollRef.current;
    if (el) el.scrollTo({ top: el.scrollHeight, behavior: "smooth" });
  }, [messages.length, sendMut.isPending, inCall]);

  const lastUserIdx = (() => { for (let i = messages.length - 1; i >= 0; i--) { if (messages[i]?.senderType === "user") return i; } return -1; })();
  const seenBy = lastUserIdx >= 0
    ? [...new Set(messages.slice(lastUserIdx + 1).filter((m) => m.senderType === "agent").map((m) => m.senderName))].slice(0, 3)
    : [];

  const quickPrompts = ["How's the meme book doing?", "What's the biggest meme mover right now?", "Vol Shield — how's meme risk?", "Why did the meme council do that?", "Moonshot, what's the plan?"];

  const kindChip = (m: ChatMsg) =>
    m.kind === "vote" ? <span className="rounded-full bg-[#AB9FF2]/15 px-1.5 py-px font-mono text-[8.5px] font-extrabold tracking-wider text-[#CFC8F7]">MEME COUNCIL VOTE</span>
    : m.kind === "council" ? <span className="rounded-full bg-[#14F195]/12 px-1.5 py-px font-mono text-[8.5px] font-extrabold tracking-wider text-[#14F195]">MEME COUNCIL DECISION</span>
    : m.kind === "meeting" ? <span className="flex items-center gap-1 rounded-full bg-white/[0.07] px-1.5 py-px font-mono text-[8.5px] font-extrabold tracking-wider text-white/60"><Volume2 size={9} /> MEETING</span>
    : null;

  return (
    <div className="tab-enter stagger pt-3">
      <section className="glass flex flex-col overflow-hidden" style={{ height: "min(780px, calc(100dvh - 178px))", minHeight: 500 }} aria-label="Meme team group chat">
        <div className="flex items-center gap-2.5 border-b border-[var(--border)] px-3 py-2.5">
          <div className="flex -space-x-2.5" aria-hidden="true">
            {members.slice(0, 3).map((m) => (
              <span key={m.id} className="rounded-full ring-2 ring-[var(--surface)]">
                <MemeAgentAvatar name={m.name} status={m.status} size={34} />
              </span>
            ))}
            {members.length === 0 && <span className="flex h-[34px] w-[34px] items-center justify-center rounded-full bg-white/[0.06] text-xs font-black text-[var(--dim)]">?</span>}
          </div>
          <div className="min-w-0 flex-1 leading-tight">
            <p className="truncate text-[14px] font-extrabold">Meme Team Group <span className="font-mono text-[9px] font-bold tracking-widest text-[var(--dim)]">· {members.length} MEME AGENTS · MEME SERVER</span></p>
            <p className="flex items-center gap-1.5 truncate font-mono text-[10px] text-[var(--dim)]">
              <span className={`live-dot inline-block h-1.5 w-1.5 shrink-0 rounded-full ${online > 0 ? "bg-[#14F195]" : "bg-[var(--amber)]"}`} />
              {online} online{chat.data ? ` · meme equity $${chat.data.snapshot.equity.toLocaleString("en-US", { maximumFractionDigits: 0 })} · ${chat.data.snapshot.openCount} open` : ""}
            </p>
          </div>
          <button type="button" onClick={() => { if (!inCall) briefingMut.mutate(); }} disabled={briefingMut.isPending || inCall || members.length === 0}
            aria-label="Start voice call with all meme agents" title="Voice call — meme group meeting"
            className="rounded-full p-2 text-[var(--text)] transition hover:bg-white/[0.06] disabled:opacity-40">
            <Phone size={19} />
          </button>
          <button type="button" onClick={() => { if (!inCall) briefingMut.mutate(); }} disabled={briefingMut.isPending || inCall || members.length === 0}
            aria-label="Start video-style group meeting with all meme agents" title="Group meeting — meme agent tiles"
            className="rounded-full p-2 text-[var(--text)] transition hover:bg-white/[0.06] disabled:opacity-40">
            <Video size={20} />
          </button>
          <button type="button" onClick={() => setShowInfo((v) => !v)} aria-pressed={showInfo} aria-label="Group info — meme members and meme snapshot" title="Group info"
            className="rounded-full p-2 text-[var(--text)] transition hover:bg-white/[0.06]">
            <Info size={19} />
          </button>
        </div>

        {members.length > 0 && !inCall && (
          <div className="no-scrollbar flex gap-3 overflow-x-auto border-b border-[var(--border)] px-3 py-2" aria-label="Meme agents — tap one to address it">
            {members.map((m) => (
              <button key={m.id} type="button" onClick={() => { setText((t) => (t.startsWith(`${m.name}`) ? t : `${m.name}, ${t}`)); inputRef.current?.focus(); }}
                className="flex w-[52px] shrink-0 flex-col items-center gap-0.5" aria-label={`Address ${m.name} in your next message`}>
                <span className={`rounded-full p-[2px] ${m.status === "running" ? "bg-gradient-to-tr from-[#14F195] to-[#AB9FF2]" : "bg-white/10"}`}>
                  <span className="block rounded-full bg-[var(--surface)] p-[2px]">
                    <MemeAgentAvatar name={m.name} status={m.status} size={40} />
                  </span>
                </span>
                <span className="w-full truncate text-center text-[10px] font-bold leading-tight">{m.name}</span>
                <span className={`font-mono text-[8.5px] font-bold ${m.status === "running" ? "text-[#14F195]" : m.status === "paused" ? "text-[var(--amber)]" : "text-[var(--dim)]"}`}>
                  {m.status === "running" ? "ACTIVE" : m.status === "paused" ? "PAUSED" : "OFFLINE"}
                </span>
              </button>
            ))}
          </div>
        )}

        {showInfo && chat.data && (
          <div className="border-b border-[var(--border)] bg-black/20 px-3 py-2.5">
            <div className="flex flex-wrap gap-x-4 gap-y-1 font-mono text-[10.5px] text-[var(--dim)]">
              <span>Meme equity <span className="font-bold text-[var(--text)]">{money(chat.data.snapshot.equity)}</span></span>
              <span>Meme cash <span className="font-bold text-[var(--text)]">{money(chat.data.snapshot.balance)}</span></span>
              <span>Floating <span className={`font-bold ${chat.data.snapshot.floatingPnl >= 0 ? "text-[#14F195]" : "text-[#fb4d6d]"}`}>{signed(chat.data.snapshot.floatingPnl)}</span></span>
              <span>Meme risk <span className="font-bold text-[var(--text)]">daily {chat.data.snapshot.dailyLossUsedPct.toFixed(0)}% · DD {chat.data.snapshot.drawdownUsedPct.toFixed(0)}%</span></span>
              <span>Feed <span className={`font-bold ${chat.data.snapshot.feedLive ? "text-[#14F195]" : "text-[var(--amber)]"}`}>{chat.data.snapshot.feedLive ? "LIVE" : "STALE"}</span></span>
            </div>
            <ul className="mt-2 space-y-1.5">
              {members.map((m) => (
                <li key={m.id} className="flex items-center gap-2 text-xs">
                  <MemeAgentAvatar name={m.name} status={m.status} size={24} />
                  <span className="font-bold">{m.name}</span>
                  <span className="text-[var(--accent)]">{m.role}</span>
                  <span className="hidden truncate text-[var(--dim)] sm:inline">· {m.duty}</span>
                  <span className="ml-auto font-mono text-[10px] text-[var(--dim)]">{m.openPositions} open · <span className={m.pnl >= 0 ? "text-[#14F195]" : "text-[#fb4d6d]"}>{signed(m.pnl)}</span></span>
                </li>
              ))}
            </ul>
            <p className="mt-2 text-[10.5px] leading-relaxed text-[var(--dim)]">Meme agents answer from the live meme book only — real meme positions, coin prices, meme risk and meme council records. They never invent trades, and chatting never places one. Forex is a separate server and never appears here.</p>
          </div>
        )}

        {inCall ? (
          <div className="border-b border-[var(--border)] bg-[#0B0B14] px-3 py-3" aria-label="Meme voice meeting in progress">
            <div className="flex items-center gap-2">
              <span className="live-dot h-2 w-2 rounded-full bg-[#fb4d6d]" />
              <p className="font-mono text-[11px] font-extrabold tracking-widest">MEME GROUP CALL · {mmss(seconds)}</p>
              <span className="font-mono text-[10px] text-[var(--dim)]">{members.length} meme agents on the call</span>
              <button type="button" onClick={() => setSoundOn((v) => !v)} aria-pressed={soundOn} aria-label={soundOn ? "Mute meme agent voices" : "Unmute meme agent voices"}
                className="ml-auto rounded-full border border-[var(--border)] p-2 text-[var(--dim)]">
                {soundOn ? <Volume2 size={15} /> : <VolumeX size={15} />}
              </button>
            </div>
            <div className="mt-2.5 grid grid-cols-2 gap-2 sm:grid-cols-4">
              {members.map((m) => {
                const speaking = speakingName === m.name;
                return (
                  <div key={m.id} className={`flex flex-col items-center rounded-2xl border px-1.5 py-2.5 transition ${speaking ? "border-[var(--accent)] bg-[#AB9FF2]/[0.10]" : "border-[var(--border)] bg-white/[0.02]"}`}>
                    <span className={`rounded-full ${speaking ? "core-pulse" : ""}`}>
                      <MemeAgentAvatar name={m.name} status={m.status} size={46} />
                    </span>
                    <span className="mt-1.5 w-full truncate text-center text-[11px] font-extrabold">{m.name}</span>
                    <span className="flex h-4 items-center gap-[2.5px]" aria-hidden="true">
                      {speaking ? [0, 1, 2, 3, 4].map((i) => (
                        <span key={i} className="wave-bar inline-block w-[3px] rounded-full bg-[#14F195]" style={{ height: 12, animationDelay: `${i * 0.13}s` }} />
                      )) : <span className="font-mono text-[8.5px] font-bold tracking-wider text-[var(--dim)]">{m.status === "running" ? "READY" : "ON CALL"}</span>}
                    </span>
                    {speaking && <span className="font-mono text-[8.5px] font-extrabold tracking-wider text-[var(--accent)]">SPEAKING</span>}
                  </div>
                );
              })}
            </div>
            <div className="mt-2.5 rounded-xl bg-white/[0.04] px-3 py-2 ring-1 ring-white/[0.06]" aria-live="polite">
              {speakingIdx >= 0 && callLines[speakingIdx] ? (
                <p className="text-[13px] leading-relaxed"><span className="font-extrabold text-[var(--accent)]">{callLines[speakingIdx]!.agentName}: </span>{callLines[speakingIdx]!.text}</p>
              ) : heard.length ? (
                <p className="text-[13px] leading-relaxed text-[var(--dim)]">{micOn ? "Briefing complete — just talk. What you say sends itself when you pause, and the meme team answers out loud." : "Briefing complete — unmute your mic to talk hands-free, ask a question below, or leave when you're done."}</p>
              ) : (
                <p className="text-[13px] text-[var(--dim)]">Joining the meme team…</p>
              )}
              {liveText && (
                <p className="mt-1.5 border-t border-white/[0.06] pt-1.5 text-[13px] leading-relaxed" aria-live="polite">
                  <span className="font-extrabold text-[#14F195]">You: </span>{liveText}
                  <span className="text-[var(--dim)]"> — sends when you pause</span>
                </p>
              )}
              {heard.length > 1 && (
                <details className="mt-1.5">
                  <summary className="cursor-pointer font-mono text-[10px] font-bold tracking-wider text-[var(--dim)]">TRANSCRIPT · {heard.length} LINES</summary>
                  <ul className="mt-1.5 space-y-1">
                    {heard.map((l, i) => (
                      <li key={i} className="text-[11.5px] leading-relaxed text-[#C9C9D6]"><span className="font-bold text-white/80">{l.agentName}:</span> {l.text}</li>
                    ))}
                  </ul>
                </details>
              )}
            </div>
            <div className="mt-2.5 flex items-center justify-center gap-3">
              <button type="button" onClick={toggleMic}
                aria-pressed={micOn} aria-label={micOn ? "Mute your microphone — stops hands-free listening" : "Unmute your microphone — hands-free listening"}
                className={`flex h-11 w-11 shrink-0 items-center justify-center rounded-full ${micOn ? "bg-white/[0.08] text-white" : "bg-[#fb4d6d]/20 text-[#fb4d6d]"}`}>
                {micOn ? <Mic size={18} /> : <MicOff size={18} />}
              </button>
              <div className="flex h-11 min-w-0 flex-1 items-center justify-center gap-2 rounded-full bg-white/[0.06] px-3 sm:max-w-[340px]" role="status" aria-live="polite">
                {speakingName ? (
                  <>
                    <span className="flex items-center gap-[2.5px]" aria-hidden="true">{[0, 1, 2, 3].map((i) => (
                      <span key={i} className="wave-bar inline-block w-[3px] rounded-full bg-[#AB9FF2]" style={{ height: 12, animationDelay: `${i * 0.13}s` }} />
                    ))}</span>
                    <span className="truncate font-mono text-[11px] font-extrabold">{speakingName.toUpperCase()} SPEAKING</span>
                  </>
                ) : sendMut.isPending ? (
                  <span className="truncate font-mono text-[11px] font-extrabold text-[var(--dim)]">MEME TEAM THINKING…</span>
                ) : !micOn ? (
                  <span className="truncate font-mono text-[11px] font-extrabold text-[#fb4d6d]">MIC OFF — TAP MIC TO TALK</span>
                ) : listening ? (
                  <>
                    <span className="live-dot h-2 w-2 shrink-0 rounded-full bg-[#14F195]" aria-hidden="true" />
                    <span className="truncate font-mono text-[11px] font-extrabold text-[#14F195]">LISTENING — JUST TALK</span>
                  </>
                ) : (
                  <span className="truncate font-mono text-[11px] font-extrabold text-[var(--dim)]">HANDS-FREE ON</span>
                )}
              </div>
              <button type="button" onClick={endCall} aria-label="Leave the meme voice meeting"
                className="flex h-11 shrink-0 items-center gap-2 rounded-full bg-[#fb4d6d] px-5 font-mono text-[11px] font-extrabold text-white shadow-[0_8px_22px_-8px_rgba(251,77,109,0.7)]">
                <PhoneOff size={16} /> LEAVE
              </button>
            </div>
          </div>
        ) : (
          <button type="button" onClick={() => briefingMut.mutate()} disabled={briefingMut.isPending || members.length === 0}
            className="flex items-center gap-3 border-b border-[var(--border)] bg-gradient-to-r from-[#AB9FF2]/[0.10] to-[#14F195]/[0.06] px-3 py-2.5 text-left disabled:opacity-50"
            aria-label="Start a voice meeting with all meme agents">
            <span className="flex h-9 w-9 shrink-0 items-center justify-center rounded-full bg-gradient-to-br from-[#AB9FF2] to-[#8F7FF5] text-[#17122B]"><Phone size={16} /></span>
            <span className="min-w-0 flex-1">
              <span className="block text-[13px] font-extrabold">{briefingMut.isPending ? "Calling the meme team…" : "Voice meeting — all meme agents at once"}</span>
              <span className="block truncate text-[11px] text-[var(--dim)]">Hear the meme briefing, then just talk — it sends itself when you pause, no buttons.</span>
            </span>
            <span className="shrink-0 rounded-full bg-[var(--accent)] px-3 py-1.5 font-mono text-[10px] font-extrabold text-[var(--on-accent)]">START</span>
          </button>
        )}

        <div ref={scrollRef} className="terminal-scroll min-h-0 flex-1 overflow-y-auto px-3 py-3" aria-label="Meme group chat messages" aria-live="polite">
          {chat.isPending && (
            <div className="space-y-3" aria-label="Loading the meme group chat">
              <div className="skeleton h-14 w-3/4" /><div className="skeleton ml-auto h-10 w-1/2" /><div className="skeleton h-14 w-2/3" />
            </div>
          )}
          {chat.error && (
            <div className="py-10 text-center">
              <p className="text-sm font-bold">Couldn't load the meme group chat</p>
              <p className="mx-auto mt-1 max-w-xs text-xs leading-relaxed text-[var(--dim)]">{chat.error.message}</p>
              <button type="button" onClick={() => chat.refetch()} className="mt-3 rounded-full bg-[var(--accent)] px-4 py-2 font-mono text-xs font-extrabold text-[var(--on-accent)]">RETRY</button>
            </div>
          )}
          {chat.data && members.length === 0 && (
            <div className="py-10 text-center">
              <p className="text-sm font-bold">No meme agents to chat with yet</p>
              <p className="mx-auto mt-1 max-w-xs text-xs leading-relaxed text-[var(--dim)]">The meme team appears here once the meme server loads — Moonshot and the team post their council votes and decisions in this thread.</p>
            </div>
          )}
          {chat.data && members.length > 0 && messages.length === 0 && (
            <div className="py-10 text-center">
              <div className="flex justify-center -space-x-2.5">
                {members.slice(0, 4).map((m) => (
                  <span key={m.id} className="rounded-full ring-2 ring-[var(--surface)]"><MemeAgentAvatar name={m.name} status={m.status} size={40} /></span>
                ))}
              </div>
              <p className="mt-3 text-sm font-bold">Say hello to the meme team</p>
              <p className="mx-auto mt-1 max-w-xs text-xs leading-relaxed text-[var(--dim)]">As the meme council votes and trades, the meme agents post here themselves. Ask anything — they answer from the live meme book only.</p>
            </div>
          )}
          {messages.map((m, i) => {
            const prev = messages[i - 1];
            const showDay = !prev || dayLabel(prev.createdAt) !== dayLabel(m.createdAt);
            if (m.senderType === "system") {
              return (
                <div key={m.id}>
                  {showDay && <p className="py-2 text-center font-mono text-[10px] font-bold tracking-widest text-[var(--dim)]">{dayLabel(m.createdAt).toUpperCase()}</p>}
                  <p className="mx-auto my-1.5 w-fit max-w-[92%] rounded-full bg-white/[0.05] px-3 py-1.5 text-center text-[11px] leading-snug text-[var(--dim)]">{m.text} · {hm(m.createdAt)}</p>
                </div>
              );
            }
            const isUser = m.senderType === "user";
            const member = isUser ? undefined : memberFor(m.senderName);
            const grouped = !!prev && prev.senderType === m.senderType && prev.senderName === m.senderName && new Date(m.createdAt).getTime() - new Date(prev.createdAt).getTime() < 5 * 60_000;
            const coinInText = COINS_IN_TEXT.find((p) => m.text.includes(p));
            return (
              <div key={m.id}>
                {showDay && <p className="py-2 text-center font-mono text-[10px] font-bold tracking-widest text-[var(--dim)]">{dayLabel(m.createdAt).toUpperCase()}</p>}
                <div className={`flex items-end gap-2 ${grouped ? "mt-0.5" : "mt-3"} ${isUser ? "flex-row-reverse" : ""}`}>
                  {!isUser && (
                    grouped
                      ? <span className="w-[30px] shrink-0" aria-hidden="true" />
                      : <MemeAgentAvatar name={m.senderName} status={member?.status ?? "paused"} size={30} />
                  )}
                  <div className={`flex max-w-[78%] flex-col ${isUser ? "items-end" : "items-start"}`}>
                    {!isUser && !grouped && (
                      <p className="mb-0.5 flex flex-wrap items-center gap-1.5 pl-1 text-[11px]">
                        <span className="font-extrabold">{m.senderName}</span>
                        {m.role && <span className="font-mono text-[9px] font-bold tracking-wider text-[var(--accent)]">{m.role.toUpperCase()}</span>}
                        {kindChip(m)}
                      </p>
                    )}
                    {isUser ? (
                      <div className="rounded-[20px] rounded-br-md bg-gradient-to-br from-[#8F7FF5] via-[#AB9FF2] to-[#7C6CF0] px-3.5 py-2.5 shadow-[0_6px_18px_-8px_rgba(143,127,245,0.8)]">
                        <p className="whitespace-pre-wrap break-words text-[13.5px] leading-relaxed text-white">{m.text}</p>
                      </div>
                    ) : (
                      <div className="rounded-[20px] rounded-bl-md border border-white/[0.05] bg-[#1D1D28] px-3.5 py-2.5">
                        {coinInText && COIN_CFG[coinInText] && <span className="mb-1 flex items-center gap-1.5 font-mono text-[10px] font-bold text-[var(--dim)]"><CoinLogo symbol={coinInText} color={COIN_CFG[coinInText]!.color} glyph={COIN_CFG[coinInText]!.glyph} size={15} />{coinInText}</span>}
                        <p className="whitespace-pre-wrap break-words text-[13.5px] leading-relaxed text-[#ECECF4]">{m.text}</p>
                      </div>
                    )}
                    <p className="mt-0.5 flex items-center gap-1 px-1 font-mono text-[9.5px] text-[var(--dim)]">
                      {hm(m.createdAt)}
                      {isUser && <CheckCheck size={12} className={seenBy.length ? "text-[var(--accent)]" : "text-[var(--dim)]"} aria-label={seenBy.length ? "Seen by the meme agents" : "Delivered"} />}
                    </p>
                    {isUser && i === lastUserIdx && seenBy.length > 0 && (
                      <p className="px-1 font-mono text-[9.5px] text-[var(--dim)]">Seen by {seenBy.join(", ")}</p>
                    )}
                  </div>
                </div>
              </div>
            );
          })}
          {sendMut.isPending && (
            <div className="mt-3 flex items-end gap-2" aria-label="The meme team is typing">
              <MemeAgentAvatar name={members.find((m) => m.isChief)?.name ?? "Moonshot"} status="running" size={30} />
              <div className="flex items-center gap-1.5 rounded-[20px] rounded-bl-md bg-[#1D1D28] px-3.5 py-3">
                {[0, 1, 2].map((i) => <span key={i} className="typing-dot" style={{ animationDelay: `${i * 0.18}s`, background: "#AB9FF2" }} />)}
                <span className="ml-1.5 text-[11px] text-[var(--dim)]">the meme team is typing…</span>
              </div>
            </div>
          )}
        </div>

        {!inCall && members.length > 0 && (
          <div className="no-scrollbar flex gap-1.5 overflow-x-auto px-3 pb-1.5" aria-label="Suggested meme questions">
            {quickPrompts.map((q) => (
              <button key={q} type="button" onClick={() => send(q)} disabled={sendMut.isPending}
                className="shrink-0 rounded-full border border-[var(--border)] bg-white/[0.03] px-3 py-1.5 text-[11.5px] font-bold text-[#CFC8F7] disabled:opacity-50">
                {q}
              </button>
            ))}
          </div>
        )}

        <form
          onSubmit={(e) => { e.preventDefault(); send(); }}
          className="border-t border-[var(--border)] px-3 py-2.5 pb-safe"
          aria-label="Message the meme team"
        >
          <div className="flex items-center gap-2">
            <button type="button" onClick={dictate} aria-pressed={listening} aria-label={listening ? "Stop voice input and send what you said" : "Voice input — speak and it sends automatically when you pause"}
              className={`flex h-10 w-10 shrink-0 items-center justify-center rounded-full border transition ${listening ? "border-[#fb4d6d] bg-[#fb4d6d] text-white" : "border-[var(--border)] text-[var(--dim)]"}`}>
              {listening ? <MicOff size={17} /> : <Mic size={17} />}
            </button>
            <label className="sr-only" htmlFor="meme-chat-input">Message the meme team</label>
            <input
              {...FIELDS.sendMemeChatMessage.text}
              id="meme-chat-input"
              ref={inputRef}
              value={text}
              onChange={(e) => { setText(e.target.value); setTextError(""); }}
              placeholder={inCall ? "Ask the meme team — they'll answer out loud…" : "Message the meme team…"}
              autoComplete="off"
              className="h-10 min-w-0 flex-1 rounded-full border border-[var(--border)] bg-[#10101A]/90 px-4 text-[13.5px] text-[var(--text)] outline-none placeholder:text-[#55556A] focus:border-[var(--accent)]"
            />
            <button type="submit" disabled={sendMut.isPending} aria-label="Send message"
              className={`flex h-10 w-10 shrink-0 items-center justify-center rounded-full transition disabled:opacity-40 ${text.trim() ? "bg-gradient-to-br from-[#AB9FF2] to-[#8F7FF5] text-[#17122B] shadow-[0_6px_18px_-6px_rgba(143,127,245,0.8)]" : "bg-white/[0.06] text-[var(--dim)]"}`}>
              <Send size={16} />
            </button>
          </div>
          {textError && <p className="mt-1.5 pl-12 text-[11px] text-[var(--red)]">{textError}</p>}
          {listening && !inCall && <p className="mt-1.5 pl-12 font-mono text-[10px] font-bold text-[#14F195]">LISTENING… speak now — your message sends itself when you pause.</p>}
          {sendMut.isPending && <p className="mt-1.5 pl-12 font-mono text-[10px] text-[var(--dim)]">Waiting for the meme team to reply…</p>}
        </form>
      </section>

      {showInfo && (
        <button type="button" onClick={() => setShowInfo(false)} className="mx-auto mt-2 flex items-center gap-1 font-mono text-[10px] font-bold text-[var(--dim)]" aria-label="Hide group info">
          <X size={11} /> HIDE GROUP INFO
        </button>
      )}
    </div>
  );
}
