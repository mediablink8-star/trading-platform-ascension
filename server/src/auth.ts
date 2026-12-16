/**
 * Caller authorisation — Section 12 Phase 1 (critical security remediation).
 *
 * THE TRUST ROOT. `ctx.viewer` is the ONLY caller identity in this system.
 * It is asserted by the platform, never by the action caller:
 * - Local runtime (owner's VM): the daemon builds `LocalViewer`/`PeerViewer`
 *   and places it in the worker's InvokeCommand envelope (worker/src/main.ts
 *   passes `command.viewer` through verbatim; the action's `args` are a
 *   separate, zod-parsed field). A browser caller cannot set it: the client
 *   SDK sends a daemon-issued `viewer_assertion` which the daemon verifies.
 * - Cloudflare runtime: `viewerFromHeaders` builds `CloudflareViewer` from
 *   platform-set `x-cloudflare-spaces-*` headers; the dispatcher returns 401
 *   before any action runs unless the viewer is authenticated against this
 *   space (worker-runtime.ts), except the public-guest path, which carries
 *   NO viewer — and is rejected by every guard in this module.
 *
 * Consequences, enforced here and nowhere else:
 * 1. Any identity field in an action's request args (`actor`, `role`,
 *    `isOwner`, `userId`, …) is UNTRUSTED and must be ignored. No request
 *    schema in this codebase carries one; if one ever appears, the handler
 *    must not read it. `auditActor()` below is the only source of actor
 *    attribution for audit rows.
 * 2. `ctx.viewer === undefined` means UNAUTHENTICATED. There is no public
 *    surface in this product: every action — reads included — rejects it.
 * 3. Trading agents (Jarvis, Analyst, …) are NOT callers. They are rows in
 *    `agents`/`meme_agents`; they never invoke actions. Their authority is
 *    enforced inside actions by role checks on those rows (sole executor,
 *    veto cells) and by council provenance — not by caller identity. Any
 *    future agent-invoked path must arrive as a new daemon-asserted caller
 *    class, never as a caller-supplied agent name.
 * 4. There is no distinct "internal system operation" caller. Internal work
 *    (settlement, outbox consumption, ledger maintenance) runs inside an
 *    already-authorised invocation and inherits that invocation's caller
 *    class; audit rows for such work use `systemActor(ctx)`, which records
 *    the invoking class. A system operation never grants itself authority.
 * 5. The scheduled worker is a distinct caller: `LocalViewer` with
 *    `delegate === "schedule"`. It may ONLY invoke the tick actions
 *    (`tickEngine`, `tickMeme`) and the reads the runner needs. It must
 *    NEVER be able to reset breakers, change risk, end trials, touch
 *    credentials, or touch the broker — `requireOwner` excludes it.
 * 6. The owner's Muse agent (`delegate === "agent"`) IS owner authority:
 *    the daemon asserts it only for the owner's own agent acting on the
 *    owner's instructions. It is distinguished from the human owner ONLY for
 *    audit attribution. Owner-only actions accept it. (If a future owner
 *    decision requires human-only for a specific destructive action, that
 *    action uses `requireOwnerHuman`.)
 * 7. On Cloudflare there is no `delegate` field, so owner-human and
 *    owner-agent are indistinguishable there; both are owner authority.
 *    This is a documented platform limitation, not a code gap.
 *
 * What this module does NOT establish (recorded limitations):
 * - It cannot distinguish a compromised owner browser session from the
 *   owner: the daemon's viewer assertion is the boundary. Host/session
 *   compromise is outside this module's scope.
 * - It cannot verify WHAT the daemon attaches to cron/widget invocations
 *   beyond the SDK type: the daemon (Rust) source is not inspectable from
 *   this repo. The design is fail-closed for that uncertainty — a tick
 *   invocation arriving with no viewer, or with a peer viewer, is REJECTED
 *   loudly (an error the runner surfaces) rather than silently accepted.
 *   Deployment verification must confirm the runner's invocations carry
 *   `delegate === "schedule"` (see the Phase 1 architecture doc).
 * - Bridge (MT5 EA) calls carry no viewer. They are authenticated by
 *   the bridge device credential — a signed, single-use, expiring
 *   envelope (HMAC over action + requestId + deviceId + nonce + epoch
 *   + issuedAt + canonical payload hash) verified by
 *   `authenticateBridgeRequest` in server/src/bridgeAuth.ts (Section 17
 *   Task A, protocol v2). That is a separate trust root from the viewer
 *   and is the ONLY exception to the viewer requirement. The class it
 *   yields is `bridge_device`, assigned there after device
 *   authentication — never from ctx.viewer (classifyCaller never
 *   returns it). bridge_device is NOT owner authority: it passes no
 *   guard in this module, and its only permissions are the three bridge
 *   actions. The bridge key itself must never be returned, logged, or
 *   accepted from a viewer-authenticated caller as a substitute for
 *   owner authority; the v1 key-only check is gone.
 */

import type { Ctx, Viewer } from "@hatch/space-sdk";
import {
  admitViewerForProofMinting, mintCallerProof,
  type CallerProofInput, type MintCallerProofOptions, type SignedOwnerDelegation,
} from "./callerProof";

/** Caller classes the server can distinguish. Derived ONLY from ctx.viewer,
 *  except `bridge_device`, which is assigned by bridgeAuth.ts after device
 *  authentication and never derives from a viewer. */
export type CallerClass =
  | "owner_human" // LocalViewer isOwner, no delegate; CloudflareViewer isOwner.
  | "owner_agent" // LocalViewer isOwner, delegate "agent" (owner's Muse agent).
  | "schedule" // LocalViewer isOwner, delegate "schedule" (cron runner).
  | "peer" // PeerViewer (any role), CloudflareViewer !isOwner, LocalViewer !isOwner.
  | "bridge_device" // MT5 EA, authenticated by the signed bridge envelope (bridgeAuth.ts). NOT owner authority.
  | "unauthenticated"; // ctx.viewer undefined, or a malformed viewer.

export class AuthorizationError extends Error {
  readonly code = "forbidden";
  constructor(message: string) {
    super(message);
    this.name = "AuthorizationError";
  }
}

function deny(message: string): never {
  throw new AuthorizationError(message);
}

/**
 * Classify the caller from ctx.viewer only. Never reads action args.
 * Malformed viewers (a delegate without owner authority, an unknown source
 * or delegate value) fail closed to "unauthenticated".
 */
export function classifyCaller(ctx: { viewer?: Viewer }): CallerClass {
  const v = ctx.viewer;
  if (!v || typeof v !== "object") return "unauthenticated";
  if (v.source === "local") {
    if (v.delegate === "schedule") return v.isOwner === true ? "schedule" : "unauthenticated";
    if (v.delegate === "agent") return v.isOwner === true ? "owner_agent" : "unauthenticated";
    if (v.delegate !== undefined) return "unauthenticated";
    return v.isOwner === true ? "owner_human" : "peer";
  }
  if (v.source === "cloudflare") {
    // No delegate field on Cloudflare: owner-human and owner-agent are
    // indistinguishable here; both are owner authority.
    return v.isOwner === true ? "owner_human" : "peer";
  }
  if (v.source === "peer") return "peer";
  return "unauthenticated";
}

export function isOwnerClass(cls: CallerClass): boolean {
  return cls === "owner_human" || cls === "owner_agent";
}

/** Any authenticated caller (owner, owner's agent, schedule, peer). */
export function requireAuthenticated(ctx: { viewer?: Viewer }): CallerClass {
  const cls = classifyCaller(ctx);
  if (cls === "unauthenticated") deny("Unauthenticated caller — sign in to open this app.");
  admitViewerForProofMinting(ctx); // §28 P07C: guard admission pins the viewer object for proof minting
  return cls;
}

/**
 * Owner authority: the human owner or the owner's Muse agent delegate.
 * The scheduled worker is EXCLUDED, as are peers and unauthenticated
 * callers. Use for every write that changes configuration, risk, trials,
 * credentials, broker state, or audit evidence.
 */
export function requireOwner(ctx: { viewer?: Viewer }): CallerClass {
  const cls = classifyCaller(ctx);
  if (!isOwnerClass(cls)) {
    deny(
      cls === "schedule"
        ? "Owner authority required — the scheduled worker may not perform this operation."
        : cls === "peer"
          ? "Owner authority required — this operation is not available to shared viewers."
          : "Owner authority required — unauthenticated caller.",
    );
  }
  admitViewerForProofMinting(ctx); // §28 P07C
  return cls;
}

/**
 * Human owner only (no agent delegate). Reserved for a future owner decision
 * if a specific destructive action must exclude agent-mediated calls.
 * Not currently required by any action; provided so the distinction exists
 * in code rather than being invented later under pressure.
 */
export function requireOwnerHuman(ctx: { viewer?: Viewer }): CallerClass {
  const cls = classifyCaller(ctx);
  if (cls !== "owner_human") deny("Human owner required — this operation cannot be performed by a delegate.");
  admitViewerForProofMinting(ctx); // §28 P07C
  return cls;
}

/**
 * Tick operations: the human owner, the owner's agent, or the scheduled
 * worker. Peers and unauthenticated callers are rejected. This is the ONLY
 * write permission that admits the schedule delegate.
 */
export function requireOwnerOrSchedule(ctx: { viewer?: Viewer }): CallerClass {
  const cls = classifyCaller(ctx);
  if (!isOwnerClass(cls) && cls !== "schedule") {
    deny(
      cls === "peer"
        ? "Tick operations are not available to shared viewers."
        : "Tick operations require the owner or the scheduled worker — unauthenticated caller.",
    );
  }
  admitViewerForProofMinting(ctx); // §28 P07C
  return cls;
}

/** Scheduled worker only. No other caller class may use it. */
export function requireSchedule(ctx: { viewer?: Viewer }): CallerClass {
  const cls = classifyCaller(ctx);
  if (cls !== "schedule") deny("Scheduled-worker identity required.");
  admitViewerForProofMinting(ctx); // §28 P07C
  return cls;
}

/**
 * Actor attribution for audit rows. Derived ONLY from ctx.viewer.
 * Never from action args. The returned `actor` string is what audit rows
 * and logs record; `actorId` is the stable platform identifier (user id,
 * token id, or Muse id) and is safe to store — it is an identifier, not
 * a secret.
 */
export function auditActor(ctx: { viewer?: Viewer }): { actor: string; actorId: string | null; callerClass: CallerClass } {
  const cls = classifyCaller(ctx);
  const v = ctx.viewer;
  if (cls === "unauthenticated" || !v) return { actor: "unauthenticated", actorId: null, callerClass: cls };
  if (v.source === "local") {
    return { actor: v.delegate === "agent" ? "owner:agent" : v.delegate === "schedule" ? "schedule" : "owner", actorId: v.userId, callerClass: cls };
  }
  if (v.source === "cloudflare") {
    return { actor: "owner", actorId: v.tokenId, callerClass: cls };
  }
  // PeerViewer
  return { actor: "peer", actorId: v.museId, callerClass: cls };
}

/**
 * §27 (R26-3) — caller proof for the MutationService boundary.
 *
 * Handlers must never read ctx.viewer (or .isOwner / .source /
 * .delegate) themselves — §12 P2, enforced by 12A-02c and
 * 17C-01e. The service needs the viewer object to classify the
 * caller inside the boundary (classifyCaller, also in this file),
 * so this helper is the single sanctioned seam: it forwards the
 * viewer opaquely. The handler makes no auth decision from it;
 * classification and enforcement happen in the service.
 *
 * Since §27 this mints a SIGNED envelope (callerProof.ts):
 * HMAC-SHA256 over the classified caller class + expiry + nonce,
 * keyed by a process-ephemeral key. The service verifies the
 * signature in-transaction; a plain `{viewer}` object fabricated
 * by a direct caller has no signature and is refused. Minting is
 * not authority — a signed peer proof still classifies as peer
 * and is refused for privileged ids.
 *
 * `delegation` would be a signed owner-human delegation for an
 * owner_agent viewer, but D-02 is ANSWERED (owner decision
 * 2026-12-13): delegation is DISALLOWED ENTIRELY. Minting one
 * refuses, a supplied one is never embedded, and the service
 * refuses the delegate for owner-only ids with the policy reason.
 * Owner-human direct action only; revisit only with a concrete
 * use case and a new owner decision.
 */
export function callerProof(
  ctx: { viewer?: Viewer },
  opts?: SignedOwnerDelegation | MintCallerProofOptions,
): CallerProofInput {
  // §28 P07C: this seam never admits the viewer — admission happens
  // only in the require* guards above (and execution entry points).
  // A fabricated viewer that never passed a guard mints no proof.
  // Handler mint sites pass { binding: { inventoryId, client } } so
  // the proof is bound to one mutation id on one database client.
  return mintCallerProof(ctx, opts);
}

/**
 * Actor label for work performed by internal code paths (settlement, outbox
 * consumption, ledger maintenance) inside an authorised invocation. The
 * system never has its own authority: the label always carries the invoking
 * caller class, so a system write is traceable to the invocation that
 * authorised it.
 */
export function systemActor(ctx: { viewer?: Viewer }): string {
  const { callerClass } = auditActor(ctx);
  return `system:${callerClass}`;
}

/**
 * Fail-closed guard for request payloads: if a future action ever accepts
 * an identity-shaped field, the handler must call this first. It throws
 * when the payload carries anything that looks like a caller-supplied
 * identity, so such a field can never silently become authority.
 * (No current request schema carries one — verified 2026-12-09.)
 */
export function rejectCallerSuppliedIdentity(args: unknown): void {
  if (!args || typeof args !== "object") return;
  const forbidden = ["actor", "role", "isOwner", "userId", "caller", "owner", "onBehalfOf"];
  for (const key of Object.keys(args as Record<string, unknown>)) {
    if (forbidden.includes(key)) {
      deny(`Caller-supplied identity field "${key}" is never accepted — identity comes from the platform caller context only.`);
    }
  }
}

/** Convenience: the Ctx type handlers already use. */
export type AuthCtx = Pick<Ctx, "viewer">;

/**
 * The platform source of the viewer ("local" | "cloudflare" | "peer"),
 * if any. The ONLY place outside this module that may need the source
 * is a handler that must distinguish runtimes (e.g. setFreeze: a
 * release is refused on Cloudflare, where human and agent are
 * indistinguishable — D-23-01). Handlers call this helper; they never
 * read ctx.viewer directly (§12: the viewer is read only here).
 */
export function viewerSource(ctx: { viewer?: Viewer }): string | undefined {
  const v = ctx.viewer;
  if (!v || typeof v !== "object") return undefined;
  const source = (v as { source?: unknown }).source;
  return typeof source === "string" ? source : undefined;
}
