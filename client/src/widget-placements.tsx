/* "Choose what each widget shows" — the per-placement server switcher
   for the home-screen widgets, shared by the Forex Home widget section
   and the Meme Home widget section.

   Why this exists: the phone's widget picker offers ONE widget for
   this whole workspace (the "Trading Platform" / Forex entry). There
   is no separate "Meme Server" entry to pick, so every widget the
   user adds starts out showing the Forex account. Each placed widget
   registers itself server-side (by its host placement id) the first
   time it refreshes; this panel lists those placements and lets the
   user choose, per placement, which server it shows. The choice is
   saved on the server and the widget honours it on its next refresh
   (about every 5 minutes). Display state only — nothing here touches
   an account, a position or a trading setting. */

import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useState } from "react";
import { api, type ApiResponse } from "./api";

type Placement = ApiResponse<typeof api, "listWidgetPlacements">["placements"][number];
type Server = "forex" | "meme";

/** Which picker entry a placement was added as, in the user's words. */
function addedAsLabel(addedAs: string): string {
  const norm = addedAs.toLowerCase().replace(/[^a-z0-9]+/g, "");
  if (norm.includes("meme") || norm.includes("moonshot")) return "Meme Server";
  if (norm === "account" || norm === "tradingplatform") return "Trading Platform";
  if (norm === "default" || norm === "") return "the workspace widget";
  return addedAs;
}

/** The server a placement shows when the user hasn't chosen one. */
function defaultServer(addedAs: string): Server {
  return addedAsLabel(addedAs) === "Meme Server" ? "meme" : "forex";
}

function relSeen(ms: number): string {
  const diff = Date.now() - ms;
  if (diff < 60_000) return "just now";
  if (diff < 3_600_000) return `${Math.max(1, Math.floor(diff / 60_000))} min ago`;
  if (diff < 86_400_000) return `${Math.floor(diff / 3_600_000)} h ago`;
  return new Date(ms).toLocaleDateString("en-GB", { day: "numeric", month: "short" });
}

export function WidgetPlacements() {
  const qc = useQueryClient();
  const [saveError, setSaveError] = useState<string | null>(null);
  const q = useQuery({
    queryKey: ["widget-placements"],
    queryFn: () => api.listWidgetPlacements({}),
    staleTime: 15_000,
    refetchInterval: 30_000,
  });
  const setServer = useMutation({
    mutationFn: async (v: { instanceId: string; server: Server | null }) => await api.setWidgetPlacementServer(v),
    onSuccess: () => {
      setSaveError(null);
      void qc.invalidateQueries({ queryKey: ["widget-placements"] });
    },
    onError: (e) => setSaveError(e instanceof Error ? e.message : "Couldn't save that choice — try again."),
  });

  const placements: Placement[] = q.data?.placements ?? [];

  return (
    <div className="mt-3 max-w-md rounded-xl border border-[var(--border)] bg-black/25 p-3">
      <p className="font-mono text-[10px] font-extrabold tracking-[0.16em] text-[var(--accent)]">CHOOSE WHAT EACH WIDGET SHOWS</p>
      <p className="mt-1.5 text-xs leading-relaxed text-[#C9C9D6]">
        Your phone&apos;s widget picker offers <span className="font-bold text-white">one widget for this whole workspace</span> — the Trading Platform one. There isn&apos;t a separate Meme Server entry in the picker to pick, so every widget you add starts out showing the Forex account. That&apos;s a picker limit, not something you did wrong. Add the widget as many times as you like, then choose here which server each placed widget shows — the choice is saved per widget and applies on its next refresh (about 5 minutes).
      </p>
      {q.isPending ? (
        <p className="mt-2.5 text-xs text-[var(--dim)]">Checking for your placed widgets…</p>
      ) : placements.length === 0 ? (
        <p className="mt-2.5 rounded-lg bg-white/[0.04] p-2 text-xs leading-relaxed text-[var(--dim)]">
          No placed widget has checked in yet. Widgets check in when your phone refreshes them — after adding one (steps below), it should appear here within a few minutes. Then set one of them to <span className="font-bold text-white">Meme Server</span> and it switches on its next refresh.
        </p>
      ) : (
        <div className="mt-2.5 space-y-2">
          {placements.map((p, i) => {
            const effective: Server = p.server ?? defaultServer(p.addedAs);
            const busy = setServer.isPending && setServer.variables?.instanceId === p.instanceId;
            return (
              <div key={p.instanceId} className="rounded-lg bg-white/[0.04] p-2.5">
                <p className="text-xs font-bold text-white">
                  Widget {i + 1}
                  {p.size ? <span className="font-normal text-[var(--dim)]"> · {p.size}</span> : null}
                  <span className="font-normal text-[var(--dim)]"> · added as {addedAsLabel(p.addedAs)}</span>
                </p>
                <p className="mt-0.5 font-mono text-[10px] text-[var(--dim)]">
                  Last refreshed {relSeen(p.lastSeenAt)} · currently shows{" "}
                  <span className={effective === "meme" ? "font-extrabold text-[#14F195]" : "font-extrabold text-[var(--accent)]"}>
                    {effective === "meme" ? "MEME SERVER" : "FOREX"}
                  </span>
                  {p.server === null ? " (as added)" : ""}
                </p>
                <div className="mt-2 flex flex-wrap items-center gap-1.5" role="group" aria-label={`Server shown by widget ${i + 1}`}>
                  {(["forex", "meme"] as const).map((s) => (
                    <button
                      key={s}
                      type="button"
                      disabled={busy}
                      aria-pressed={effective === s}
                      aria-label={`Show ${s === "meme" ? "Meme Server" : "Forex"} on widget ${i + 1}`}
                      onClick={() => setServer.mutate({ instanceId: p.instanceId, server: s })}
                      className={`rounded-full px-3 py-1.5 font-mono text-[10px] font-extrabold tracking-wider ${effective === s ? (s === "meme" ? "bg-[#14F195] text-[#0b2417]" : "bg-[var(--accent)] text-[var(--on-accent)]") : "border border-[var(--border)] text-[var(--dim)]"}`}
                    >
                      {s === "meme" ? "MEME SERVER" : "FOREX"}
                    </button>
                  ))}
                  {p.server !== null && (
                    <button
                      type="button"
                      disabled={busy}
                      aria-label={`Reset widget ${i + 1} to the server it was added as`}
                      onClick={() => setServer.mutate({ instanceId: p.instanceId, server: null })}
                      className="rounded-full px-2 py-1.5 font-mono text-[10px] font-bold text-[var(--dim)] underline underline-offset-2"
                    >
                      Reset to as-added
                    </button>
                  )}
                  {busy && <span className="font-mono text-[10px] text-[var(--dim)]">Saving…</span>}
                </div>
              </div>
            );
          })}
        </div>
      )}
      {saveError && <p className="mt-2 text-xs font-bold text-[#ff8fa5]" role="alert">{saveError}</p>}
    </div>
  );
}
