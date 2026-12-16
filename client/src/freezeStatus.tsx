/**
 * Section 23 — client-side freeze state (Task F).
 *
 * Defence-in-depth ONLY. The server is authoritative: every
 * risk-increasing action is refused server-side while the freeze is
 * active, even if this client ignores every control here. These
 * controls exist to (a) show the operator the authoritative state,
 * (b) stop the UI from offering actions the server will refuse, and
 * (c) keep automatic loops from hammering refused actions.
 *
 * Fail-closed rule: any error, any staleness (> 90 s since the last
 * good reading), or any server-reported unknown renders as FROZEN for
 * mutation purposes. The banner never renders "trading live" on an
 * unknown state — unknown is its own amber state, distinct from the
 * red active-freeze state.
 *
 * One queryKey ("freeze-status") shared by every consumer, so the
 * Forex panel, the Meme panel and the risk forms all read the same
 * cached reading and the server sees one poll per 30 s per client,
 * not one per component. `retry: false` + a 30 s refetch interval:
 * a failed poll surfaces immediately and is retried on the next
 * interval tick, never in a tight loop.
 */
import { useQuery } from "@tanstack/react-query";
import { api } from "./api";

export type FreezeDisplay = "active" | "inactive" | "unknown";

/** A reading older than this is stale and treated as unknown. */
export const FREEZE_STALE_MS = 90_000;

export function useFreezeStatus() {
  const q = useQuery({
    queryKey: ["freeze-status"],
    queryFn: () => api.getFreezeStatus({}),
    refetchInterval: 30_000,
    retry: false,
  });
  const data = q.data;
  const stale = q.dataUpdatedAt === 0 || Date.now() - q.dataUpdatedAt > FREEZE_STALE_MS;
  // Fail closed: any error, any staleness, any server-reported unknown
  // renders as frozen for mutation purposes.
  const unknown =
    q.isError || !data || stale || !data.freezeOk || data.status === "unknown";
  const status: FreezeDisplay = unknown
    ? "unknown"
    : data.status === "active"
      ? "active"
      : "inactive";
  const frozenForex = unknown ? true : data.effective.forex;
  const frozenMeme = unknown ? true : data.effective.meme;
  return {
    status,
    frozenForex,
    frozenMeme,
    freezeOk: !unknown,
    freezeDetail:
      data?.freezeDetail ??
      (q.isError
        ? "Freeze status could not be fetched — the server is unreachable."
        : stale
          ? "Freeze status is stale — the last good reading is over 90 seconds old."
          : null),
    isFetching: q.isFetching,
    dataUpdatedAt: q.dataUpdatedAt,
  };
}

export type FreezeStatus = ReturnType<typeof useFreezeStatus>;

/** Full-width banner, rendered directly under the wallet header of the
 * affected server's view. Renders nothing while that server's freeze
 * is verifiably inactive. Red while the freeze is active; amber while
 * the state is unknown (never green, never "trading live"). The caller
 * passes the per-server frozen flag — a Forex-only freeze must not
 * alarm the Meme view, and vice versa. */
export function FreezeBanner({
  frozen,
  unknown,
  freezeDetail,
  scopeLabel,
}: {
  frozen: boolean;
  unknown: boolean;
  freezeDetail: string | null;
  scopeLabel: string;
}) {
  if (!frozen && !unknown) return null;
  const active = frozen && !unknown;
  return (
    <div
      role="alert"
      className={`flex items-start gap-2 border-b px-3 py-2 ${
        active
          ? "border-[#fb4d6d]/50 bg-[#fb4d6d]/12"
          : "border-[var(--amber)]/50 bg-[var(--amber)]/10"
      }`}
    >
      <span
        className={`mt-0.5 flex h-5 w-5 shrink-0 items-center justify-center rounded-full font-mono text-[11px] font-black ${
          active ? "bg-[#fb4d6d] text-white" : "bg-[var(--amber)] text-black"
        }`}
        aria-hidden="true"
      >
        !
      </span>
      <div className="min-w-0">
        <p className="font-mono text-[11px] font-extrabold tracking-widest">
          {active
            ? `TRADING FROZEN — ${scopeLabel}`
            : "FREEZE STATE UNKNOWN — TREATED AS FROZEN"}
        </p>
        <p className="mt-0.5 text-[11px] leading-snug text-[var(--dim)]">
          {active
            ? "No new trades, agent starts, risk changes or resets can run. Open positions can still be closed; the freeze does not close them. Engage/release is owner-only."
            : (freezeDetail ??
              "The server's freeze state could not be verified. New trades and other risk-increasing actions are disabled until it can be.")}
        </p>
      </div>
    </div>
  );
}
