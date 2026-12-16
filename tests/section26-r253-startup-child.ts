/**
 * Section 26 R25-3 startup probe (child process).
 *
 * A FRESH Bun process that imports the server actions module — the
 * genuine production startup path (the Hatch worker loads
 * `server/dist/actions.js` at boot via `loadActions`; module load of
 * `server/src/actions.ts` is where startup registration runs, next to
 * the existing module-load anchor-store resolution). It NEVER calls
 * `initializeFreezeAuthority()` directly: any arming must come from
 * the module-load startup gate. It then attempts a Forex entry
 * against the DB at S26_CHILD_DB (which the parent left in the
 * forged P3 state).
 *
 * Env: S26_CHILD_DB (required), S26_CHILD_TAG; FREEZE_AUTHORITY_*
 * inherited from the parent; HATCH_SPACE_SLUG set = simulated worker
 * boot (the worker requires it), unset = plain library import.
 * S26_CHILD_BUNDLE_PATH set = import the built bundle at that path
 * instead of the TS source (the exact artifact the worker loads).
 *
 * Exit 0 = entry refused (enforcement active).
 * Exit 1 = entry executed (unenforced) — stdout carries JSON.
 * Any other nonzero exit with NO entry JSON on stdout = the process
 * died during boot (e.g. the startup gate threw at module load);
 * the parent distinguishes boot failure from entry execution via
 * the presence of the JSON line and the stderr text.
 */
import { createClient } from "@libsql/client";
import { drizzle } from "drizzle-orm/libsql";
import * as schema from "../server/src/schema";
import { executeEntry, setIntegrityAnchorStore } from "../server/src/execution";
import { InMemoryAuditAnchorStore } from "../server/src/ledgerVerify";

// Importing the actions module IS the startup under test: its
// module-load top-level code runs the freeze-authority startup gate
// when HATCH_SPACE_SLUG is set (real worker boot). When the gate
// refuses, this import throws and the process dies before the entry
// attempt below — that death IS the fail-closed startup proof.
const bundlePath = process.env.S26_CHILD_BUNDLE_PATH;
if (bundlePath) {
  await import(bundlePath);
} else {
  await import("../server/src/actions");
}

const dbPath = process.env.S26_CHILD_DB!;
const tag = process.env.S26_CHILD_TAG ?? "s26-child";
const client = createClient({ url: `file:${dbPath}` });
const db = drizzle(client, { schema });
setIntegrityAnchorStore(new InMemoryAuditAnchorStore());
// §26 MERGE: direct executeEntry call carries an owner caller — the
// merged R25-2 service boundary refuses execute_entry
// (risk_increasing) without caller proof, and executeEntry forwards
// callerProof(ctx). Production handlers run under
// requireOwner/requireOwnerOrSchedule so ctx.viewer is always
// present; this child emulates that forwarding (same step the §25
// merge took at 5e417eb). Without it every child entry refuses for
// caller_unverified instead of the dimension under test (authority
// leg / library-default control).
const OWNER_HUMAN = { source: "local", authenticated: true, userId: "owner-user", ownerUserId: "owner-user", isOwner: true };
const res = await executeEntry({ db: () => db, viewer: OWNER_HUMAN } as never, {
  server: "forex", decisionId: null, idempotencyKey: `${tag}-${Date.now()}`, origin: "council",
  asset: "EUR/USD", direction: "buy", agentId: 1, agentName: "Jarvis",
  lotSize: 0.1, entryPrice: 1.085, stopLoss: 1.082, takeProfit: 1.091,
  price: { instrument: "EUR/USD", instrumentClass: "forex", price: 1.085, priceAtMs: Date.now(), fetchedAtMs: Date.now(), source: "yahoo" },
  provenance: "ai",
});
const positions = Number(((await client.execute("SELECT COUNT(*) n FROM positions")).rows[0] as { n: number }).n);
console.log(JSON.stringify({ entryOk: res.ok, reason: res.reason ?? null, positions }));
process.exit(res.ok ? 1 : 0);
