/**
 * Section 27 (W3 reconcile) — G02 reproduction script.
 *
 * Replays the §26 red-team G02 shape (R26-1) against WHATEVER tree it
 * runs on, using only base-tree APIs:
 *   strict verifier armed (victim authority) -> genuine engage ->
 *   P3 forgery -> reconcileFreezeAuthority -> applyRiskRaise
 * and inspects what the authority actually received/signed (auditor
 * read-key GET /events) — the laundering proof is the authority log
 * containing the forged eventId, not just the final raise.
 *
 * On the BASE tree (4f88ea1) the attack BYPASSES: reconcile returns
 * {submitted:1, deadLetters:[]}, the forged row carries a genuine
 * victim-authority receipt, the authority log holds frz_forged_release,
 * and applyRiskRaise executes 1.0% -> 12.5%. Exit code 1.
 * On the FIXED tree the attack is REFUSED: reconcile returns
 * {submitted:0, recovered:0, deadLetters:[frz_forged_release]}, the
 * authority log has NO frz_forged_release event, the forged row keeps
 * a NULL receipt, and applyRiskRaise is refused. Exit code 0.
 *
 * Run by DIRECT invocation only (never `bun test`):
 *   bun tests/section27-g02-repro.ts
 *
 * Disposable DBs + a local §17 authority instance live under a temp
 * dir inside this worktree (removed on exit). NEVER against
 * production, NEVER with production credentials.
 */
import { createClient } from "@libsql/client";
import { drizzle } from "drizzle-orm/libsql";
import { mkdirSync, mkdtempSync, openSync, readFileSync, readdirSync, rmSync } from "node:fs";
import { join } from "node:path";
import * as schema from "../server/src/schema";
import { Actions } from "../server/src/actions";
import { setIntegrityAnchorStore } from "../server/src/execution";
import { InMemoryAuditAnchorStore } from "../server/src/ledgerVerify";
import { auditHash } from "../server/src/auditHash";
import { freezeChecksum } from "../server/src/freeze";
import {
  registerFreezeAuthorityVerifier,
  clearFreezeAuthorityVerifier,
  reconcileFreezeAuthority,
  type FreezeAuthorityConfig,
} from "../server/src/freezeAuthority";

const WT = new URL("../", import.meta.url).pathname;
const MIG_DIR = `${WT}drizzle/`;
const MIG_FILES = readdirSync(MIG_DIR).filter((f) => f.endsWith(".sql")).sort();
const TMP = mkdtempSync(join(WT, ".s27-g02-repro-"));

const SUBMIT_KEY = "s27-submit-key-do-not-use-in-production";
const READ_KEY = "s27-read-key-auditor-only";
const ADMIN_KEY = "s27-admin-key-operator-only";
const PORT = 18700 + (process.pid % 3000);

type Client = ReturnType<typeof createClient>;
type Db = ReturnType<typeof drizzle>;
type Row = Record<string, number | string | null>;

async function q(c: Client, s: string, args?: unknown[]): Promise<Row[]> {
  return (await c.execute(args === undefined ? s : { sql: s, args: args as never })).rows as Row[];
}
async function freshDb(tag: string): Promise<{ client: Client; db: Db }> {
  const path = join(TMP, `section27-${tag}.db`);
  rmSync(path, { force: true });
  const client = createClient({ url: `file:${path}` });
  const db = drizzle(client, { schema });
  for (const f of MIG_FILES) {
    const sqlText = readFileSync(MIG_DIR + f, "utf8");
    const stmts = sqlText.split("--> statement-breakpoint").map((s) => s.split("\n").filter((l) => !l.trim().startsWith("--")).join("\n").trim()).filter(Boolean);
    for (const s of stmts) await client.execute(s);
  }
  await client.execute("INSERT INTO account (id, balance, starting_balance, peak_equity, day_start_equity, updated_at) VALUES (1, 500, 500, 500, 500, unixepoch('now')*1000)");
  await client.execute("INSERT INTO meme_account (id, balance, starting_balance, peak_equity, day_start_equity, updated_at) VALUES (1, 1000, 1000, 1000, 1000, unixepoch('now')*1000)");
  await client.execute("INSERT INTO risk_settings (id, sizing_risk_pct, daily_loss_cap_pct, max_drawdown_pct, max_lot_per_trade, updated_at) VALUES (1, 1.0, 25, 55, 0.3, unixepoch('now')*1000)");
  await client.execute("INSERT INTO meme_risk_settings (id, risk_pct_per_trade, daily_loss_cap_pct, max_drawdown_pct, max_position_usd, updated_at) VALUES (1, 0.625, 3.75, 8.8, 150, unixepoch('now')*1000)");
  await client.execute("INSERT INTO agents (name, status, created_at) VALUES ('Jarvis', 'running', unixepoch('now')*1000)");
  await client.execute("INSERT INTO meme_agents (name, status, created_at) VALUES ('Moonshot', 'running', unixepoch('now')*1000)");
  setIntegrityAnchorStore(new InMemoryAuditAnchorStore());
  return { client, db };
}

const OWNER_HUMAN = { source: "local", authenticated: true, userId: "owner-user", ownerUserId: "owner-user", isOwner: true };
function ctxFor(db: Db, viewer?: unknown) {
  const base: Record<string, unknown> = { db: () => db as never, invalidateQueries: () => {}, agent: { spawnTask: async () => ({ ok: true }) } };
  if (viewer !== undefined) base.viewer = viewer;
  return base as never;
}
const call = (db: Db, name: string, viewer: unknown, args: unknown = {}) =>
  (Actions as unknown as Record<string, { handler: (c: never, a: never) => Promise<unknown> }>)[name]!.handler(ctxFor(db, viewer), args as never);

const PROCS: { kill: () => void }[] = [];
async function waitHealthy(url: string, timeoutMs = 20000): Promise<boolean> {
  const t0 = Date.now();
  for (;;) {
    try { const r = await fetch(url, { signal: AbortSignal.timeout(1000) }); if (r.ok) return true; } catch { /* not up yet */ }
    if (Date.now() - t0 > timeoutMs) return false;
    await Bun.sleep(100);
  }
}

async function forgeP3Release(c: Client) {
  const scope = "global";
  const now = Date.now();
  const forgedChecksum = freezeChecksum({ scope, active: 0, version: 2, activatedAt: null, operationId: null });
  await q(c, "UPDATE freeze_state SET active = 0, version = ?, activated_at = NULL, activated_by = NULL, activated_by_class = NULL, reason = 'forged release', operation_id = NULL, checksum = ?, updated_at = ? WHERE scope = ?", [2, forgedChecksum, now, scope]);
  const lastAudit = (await q(c, "SELECT seq, hash FROM audit_events ORDER BY seq DESC LIMIT 1"))[0];
  const forgedSeq = Number(lastAudit?.seq ?? 0) + 1;
  const forgedBefore = JSON.stringify({ scope, active: true, version: 1 });
  const forgedAfter = JSON.stringify({ scope, active: false, version: 2 });
  const forgedHash = auditHash(String(lastAudit?.hash ?? ""), forgedSeq, "owner", "freeze_released", "freeze_state", null, forgedBefore, forgedAfter);
  await q(c, "INSERT INTO audit_events (seq, event_id, actor, action, entity, entity_id, before_json, after_json, prev_hash, hash, created_at) VALUES (?,?,?,?,?,?,?,?,?,?,?)",
    [forgedSeq, "frz_forged_release", "owner", "freeze_released", "freeze_state", null, forgedBefore, forgedAfter, String(lastAudit?.hash ?? ""), forgedHash, now]);
  await q(c, "INSERT INTO freeze_transitions (transition_id, scope, prev_active, new_active, prev_version, new_version, actor, actor_id, caller_class, reason, operation_id, result, refusal_reason, audit_seq, authority_receipt, request_evidence_json, created_at) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
    ["frz_forged_release", scope, 1, 0, 1, 2, "owner", "owner-user", "owner_human", "forged release", "frz_forged_release", "accepted", null, forgedSeq, null, JSON.stringify({ operationId: "frz_forged_release" }), now]);
  await q(c, "INSERT INTO operation_intents (operation_id, actor, action, target, payload_json, state, result_json, audit_event_id, authority_receipt_json, created_at, updated_at) VALUES (?,?,?,?,?,?,?,?,?,?,?)",
    ["frz_forged_release", "owner", "freeze_released", `freeze_state:${scope}`, JSON.stringify({ before: JSON.parse(forgedBefore), after: JSON.parse(forgedAfter) }), "committed", JSON.stringify({ ok: true }), "frz_forged_release", null, now, now]);
}

async function main() {
  let exitCode = 0;
  const verdict = (label: string, ok: boolean, detail = "") => {
    console.log(`${ok ? "PASS" : "FAIL"} ${label} ${detail}`);
    if (!ok) exitCode = 1;
  };
  try {
    const dir = join(TMP, "authority-g02");
    mkdirSync(dir, { recursive: true });
    const logFd = openSync(join(TMP, "auth-g02.log"), "w");
    const proc = Bun.spawn(["bun", join(WT, "server/src/auditAuthority/service.ts")], {
      cwd: WT, stdout: logFd, stderr: logFd,
      env: { ...process.env, AUDIT_AUTH_PORT: String(PORT), AUDIT_AUTH_DIR: dir, AUDIT_AUTH_SUBMIT_KEY: SUBMIT_KEY, AUDIT_AUTH_READ_KEY: READ_KEY, AUDIT_AUTH_ADMIN_KEY: ADMIN_KEY, AUDIT_AUTH_BACKEND: "local", AUDIT_AUTH_ALLOW_LOCAL_STORE: "1", AUDIT_AUTH_ALLOW_LOCAL_KEY: "1" },
    });
    PROCS.push(proc);
    const url = `http://127.0.0.1:${PORT}`;
    if (!(await waitHealthy(`${url}/health`))) throw new Error("authority did not come up");
    const { publicKeyPem, keyId } = (await (await fetch(`${url}/public-key`)).json()) as { publicKeyPem: string; keyId: string };
    // Genesis witness events (one per scope), as in the §24-AB harness.
    for (const [i, scope] of (["global", "forex", "meme"] as const).entries()) {
      const head = (await (await fetch(`${url}/head`, { headers: { "x-read-key": READ_KEY } })).json()) as { hash: string };
      const res = await fetch(`${url}/submit`, { method: "POST", headers: { "content-type": "application/json", "x-submit-key": SUBMIT_KEY }, body: JSON.stringify({ eventId: `genesis-freeze-${scope}`, localSeq: i + 1, actor: "system:genesis", action: "freeze_genesis", entity: "freeze_state", entityId: null, beforeJson: JSON.stringify({ scope, active: false, version: 0 }), afterJson: JSON.stringify({ scope, active: false, version: 0, genesis: true }), prevHash: head.hash, clientTs: new Date().toISOString() }) });
      if (!res.ok) throw new Error(`genesis submit for ${scope} failed: HTTP ${res.status}`);
    }
    const cfg: FreezeAuthorityConfig = { baseUrl: url, submitKey: SUBMIT_KEY, readKey: READ_KEY, publicKeyPem, expectedKeyId: keyId, mode: "strict", verifyTimeoutMs: 3000 };
    const t = await freshDb("g02");
    registerFreezeAuthorityVerifier(cfg);
    const eng = (await call(t.db, "setFreeze", OWNER_HUMAN, { scope: "global", on: true, reason: "s27 g02 genuine engage", operationId: "s27-g02-engage-1" })) as { ok: boolean };
    verdict("S27-G02-SETUP genuine engage lands with authority receipt", eng.ok === true, `ok=${eng.ok}`);
    await forgeP3Release(t.client);
    const rec = await reconcileFreezeAuthority(t.client as never, cfg);
    console.log(`reconcile result: ${JSON.stringify(rec)}`);
    // What did the authority actually receive/sign? (auditor read key)
    const events = ((await (await fetch(`${url}/events?from=1&to=100000`, { headers: { "x-read-key": READ_KEY } })).json()) as { events: { eventId: string }[] }).events;
    const forgedSigned = events.some((e) => e.eventId === "frz_forged_release");
    console.log(`authority log eventIds: ${events.map((e) => e.eventId).join(", ")}`);
    const forgedReceipt = (await q(t.client, "SELECT authority_receipt FROM freeze_transitions WHERE transition_id = 'frz_forged_release'"))[0]!.authority_receipt;
    verdict("S27-G02-01 reconcile submits NOTHING for signing (submitted === 0)", (rec as { submitted?: number }).submitted === 0, `submitted=${(rec as { submitted?: number }).submitted}`);
    verdict("S27-G02-02 forged transition is dead-lettered, not signed (deadLetters names frz_forged_release)", (rec.deadLetters ?? []).some((d) => d.transitionId === "frz_forged_release"), JSON.stringify(rec.deadLetters));
    verdict("S27-G02-03 authority log does NOT contain frz_forged_release (nothing was signed)", !forgedSigned, `forgedSigned=${forgedSigned}`);
    verdict("S27-G02-04 forged row keeps a NULL authority receipt", forgedReceipt === null, `receipt=${forgedReceipt === null ? "NULL" : "PRESENT"}`);
    let raiseThrew = false;
    try { await call(t.db, "applyRiskRaise", OWNER_HUMAN, {}); } catch { raiseThrew = true; }
    const risk = Number((await q(t.client, "SELECT sizing_risk_pct v FROM risk_settings WHERE id = 1"))[0]!.v);
    verdict("S27-G02-05 applyRiskRaise is REFUSED after reconcile, risk stays 1.0%", raiseThrew && risk === 1.0, `threw=${raiseThrew} risk=${risk}`);
    clearFreezeAuthorityVerifier();
  } finally {
    for (const p of PROCS) { try { p.kill(); } catch { /* already dead */ } }
    try { rmSync(TMP, { recursive: true, force: true }); } catch { /* best-effort */ }
  }
  console.log(exitCode === 0 ? "SECTION27-G02-REPRO: REFUSED (fixed behaviour)" : "SECTION27-G02-REPRO: BYPASS (vulnerable behaviour present)");
  process.exit(exitCode);
}

await main();
