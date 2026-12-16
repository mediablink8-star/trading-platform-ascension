/**
 * Ledger / audit verification — Remediation Section 12 Phase 3 (D-3, D-5).
 *
 * This module is DETECTION, not prevention, and it says so. What the
 * database can prevent is enforced by migration 0023's triggers and
 * CHECKs (A2V value-verifying ledger guards, audit append-only guards).
 * What it cannot prevent — a DB writer DROPping a guard trigger and then
 * writing, or deleting audit rows — this module DETECTS, provided the
 * comparison point lives outside the database:
 *
 * - Audit anchor: `anchorAuditHead` records the current audit head
 *   (max seq + hash) into an AuditAnchorStore that MUST live outside
 *   this database. `verifyAuditAgainstAnchor` then detects tail
 *   truncation (current max seq < anchored seq), head rewrite at the
 *   same seq, and loss of the anchored row — all cases where the
 *   in-DB `verifyAuditChain` (execution.ts) is blind, because a
 *   truncated chain still verifies. The persistent store now exists:
 *   `FileAuditAnchorStore` in `auditAnchor.ts` (append-only file, one
 *   checksummed record per head, fsync on append) — see its threat
 *   model there: it stops a DB-only attacker, NOT anyone with VM
 *   filesystem write access. A production store the SQL writer cannot
 *   reach at all (separate credentials/host, object-lock storage, or a
 *   timestamping service) is still an owner/platform decision (D-7);
 *   `InMemoryAuditAnchorStore` below remains the reference
 *   implementation for tests and for wiring a real store later. If the
 *   attacker can also rewrite the anchor store (e.g. re-anchor after
 *   the attack), the attack is undetectable — that boundary is tested,
 *   not hidden. Wiring: getHealth verifies against the anchor first,
 *   then advances it (verify-then-advance, never advance on failure);
 *   `writeAuditEvent` (execution.ts) refuses new entries while a
 *   persistent anchor's verification fails (fail-closed gate, armed
 *   only when a persistent store is configured).
 * - Ledger recompute: `verifyLedgerConsistency` recomputes both
 *   ledgers from the open positions in TypeScript (an independent
 *   implementation of the 0016 formulas) and compares them with the
 *   stored rows. A dropped guard + forged ledger is caught here.
 * - Trigger inventory: `checkTriggerInventory` lists sqlite_master
 *   triggers against the expected set, so a dropped guard is flagged
 *   directly — and, since Section 16 Task D, compares each stored
 *   trigger BODY against the SHA-256 of the migration-file body
 *   (`EXPECTED_TRIGGER_BODY_HASHES`, via `hashTriggerSql`), so a
 *   DROP + CREATE of a same-name permissive trigger is flagged as
 *   `trigger-tampered` instead of passing a name-only check. A DB
 *   writer could recreate a trigger to hide the drop — recreating it
 *   with the EXACT migration body restores the protection, so the
 *   inventory check only needs to run before the next guarded write
 *   matters; recreating it with ANY other body is now itself detected.
 *
 * Tolerances match migration 0023: lots 1e-9, USD 1e-6.
 *
 * Task 3 (Section 12, 2026-12-09) — independent position / ledger
 * integrity: `verifyFullIntegrity` reconciles every derived record
 * against the SOURCE records it was derived from, never two copies of
 * the same potentially corrupted value. Positions are cross-checked
 * against their `position_opened` audit events and their
 * `execution_requests` rows (tampered entry price / lots / direction
 * and deleted position rows are caught even though the triggers keep
 * the ledgers consistent with the corrupted positions); balances are
 * recomputed as starting balance + SUM(closed P&L) and every settled
 * position must carry exactly one settlement_id with exactly one
 * outbox row and one balance credit; the audit chain is walked in full
 * and the head is verified against the anchor store. Reconciliation
 * REPORTS discrepancies — it never repairs or rewrites history.
 * `verifyFullIntegrity(...).ok === false` is the Critical-integrity
 * gate: `executeEntry` refuses new entries while any Critical
 * discrepancy stands (see execution.ts `checkEntryIntegrityGate`).
 */
import { createHash } from "node:crypto";
import { eq, sql } from "drizzle-orm";
import type { Ctx } from "@hatch/space-sdk";
import * as schema from "./schema";
// §23: freeze-state validation (pure) for the FZ-1–FZ-3 checks below.
// freeze.ts imports nothing from this module, so there is no cycle.
import { validateFreezeRows, replayFreezeLedger, type FreezeLedgerTransition } from "./freeze";

type Db = ReturnType<Ctx["db"]>;

export const LEDGER_LOT_TOLERANCE = 0.000000001;
export const LEDGER_USD_TOLERANCE = 0.000001;

/** Forex USD notional for one position — the 0016 conversion, in TS:
 * base-USD pairs -> lotSize*100000; XAU/USD -> lotSize*100*entryPrice;
 * all others -> lotSize*100000*entryPrice. */
export function forexNotionalUsd(pair: string, lotSize: number, entryPrice: number): number {
  if (pair.startsWith("USD/")) return lotSize * 100000;
  if (pair === "XAU/USD") return lotSize * 100 * entryPrice;
  return lotSize * 100000 * entryPrice;
}

export function forexBaseCurrency(pair: string): string {
  return pair.slice(0, 3);
}

/* ---------------- Audit hash chain (T-02, moved here from execution.ts
   so the reconciliation module owns the whole audit verification story;
   execution.ts re-exports these two names for compatibility) ---------------- */

export function sha256Hex(input: string): string {
  return createHash("sha256").update(input, "utf8").digest("hex");
}

/** Walk the hash chain over already-fetched rows. Returns the first
 * broken seq, or null. Shared by verifyAuditChain (DB read) and
 * verifyAuditIntegrity (rows already in hand). An EMPTY row set returns
 * null here — the chain is not broken, it is absent; verifyAuditIntegrity
 * flags the absence separately as critical (genesis missing). */
function chainBreakSeq(
  rows: { seq: number; actor: string; action: string; entity: string; entityId: number | null; beforeJson: string; afterJson: string; prevHash: string; hash: string }[],
): number | null {
  let prev = "";
  for (const row of rows) {
    if (row.seq === 1 && row.prevHash === "" && row.hash === "GENESIS") {
      prev = "GENESIS";
      continue;
    }
    const expected = sha256Hex(
      `${row.prevHash}|${row.seq}|${row.actor}|${row.action}|${row.entity}|${row.entityId ?? ""}|${row.beforeJson}|${row.afterJson}`,
    );
    if (row.prevHash !== prev || row.hash !== expected) return row.seq;
    prev = row.hash;
  }
  return null;
}

/** Verify the audit hash chain. Returns the first broken seq, or null.
 * The migration-0016 genesis row (seq 1, hash 'GENESIS', prev_hash '')
 * is the trusted chain anchor: it is verified by identity, and every
 * subsequent row must chain from it. */
export async function verifyAuditChain(db: Db): Promise<number | null> {
  const rows = await db
    .select()
    .from(schema.auditEvents)
    .orderBy(schema.auditEvents.seq);
  return chainBreakSeq(rows);
}

/* ---------------- Audit anchor (D-3 detection) ---------------- */

export type AuditAnchorHead = { seq: number; hash: string };

/** A store OUTSIDE this database holding the latest anchored audit head.
 * Implementations: a file, an object store, a second database — anything
 * the DB writer cannot rewrite in the same stroke as the audit table.
 * `persistent` marks a store that survives process restarts; only a
 * persistent store arms the fail-closed write gate (execution.ts) and
 * the no-silent-re-anchor rule in getHealth. */
export interface AuditAnchorStore {
  readonly persistent?: boolean;
  getHead(): Promise<AuditAnchorHead | null>;
  putHead(head: AuditAnchorHead): Promise<void>;
  /** Prove the store is appendable right now, without writing. Only
   * the file store implements it; absent means "not probed". Section
   * 14 Task 2: the production gate calls it after the anchor verifies,
   * so a readable-but-not-appendable store still blocks entries. */
  probeWritable?(): void;
}

/** Reference implementation for tests / local wiring. NOT a production
 * store: it lives in the same process memory, so it proves the
 * mechanism only. A production store must survive process restarts and
 * be unreachable from the SQL writer. */
export class InMemoryAuditAnchorStore implements AuditAnchorStore {
  readonly persistent = false;
  private head: AuditAnchorHead | null = null;
  async getHead(): Promise<AuditAnchorHead | null> {
    return this.head;
  }
  async putHead(head: AuditAnchorHead): Promise<void> {
    this.head = { ...head };
  }
  /** In-memory is trivially appendable — nothing to probe. */
  probeWritable(): void {}
}

export type AnchorFailureReason = "no-anchor-recorded" | "audit-log-empty" | "tail-truncation" | "anchored-row-missing" | "anchor-head-mismatch";

export type AnchorVerification =
  | { ok: true; anchoredSeq: number; currentSeq: number }
  | { ok: false; reason: AnchorFailureReason; detail: string; anchoredSeq?: number; currentSeq?: number };

/** Record the current audit head (max seq + its hash) in the anchor store.
 * Returns the head, or null when the log is empty. */
export async function anchorAuditHead(db: Db, store: AuditAnchorStore): Promise<AuditAnchorHead | null> {
  const rows = await db
    .select({ seq: schema.auditEvents.seq, hash: schema.auditEvents.hash })
    .from(schema.auditEvents)
    .orderBy(sql`${schema.auditEvents.seq} DESC`)
    .limit(1);
  const head = rows[0];
  if (!head) return null;
  await store.putHead({ seq: head.seq, hash: head.hash });
  return { seq: head.seq, hash: head.hash };
}

/** Compare the live audit log against the anchored head. Detects exactly
 * the attacks verifyAuditChain cannot see: tail truncation (the newest
 * rows deleted, chain still verifies) and head rewrite at the same seq.
 * Mid-chain deletion/rewrite is caught by verifyAuditChain as well; this
 * check additionally catches a deleted anchored row. */
export async function verifyAuditAgainstAnchor(db: Db, store: AuditAnchorStore): Promise<AnchorVerification> {
  const anchored = await store.getHead();
  if (!anchored) return { ok: false, reason: "no-anchor-recorded", detail: "no audit head has been anchored yet" };
  const headRows = await db
    .select({ seq: schema.auditEvents.seq, hash: schema.auditEvents.hash })
    .from(schema.auditEvents)
    .orderBy(sql`${schema.auditEvents.seq} DESC`)
    .limit(1);
  const current = headRows[0];
  if (!current) {
    return { ok: false, reason: "audit-log-empty", detail: `audit log is empty but head seq ${anchored.seq} was anchored`, anchoredSeq: anchored.seq, currentSeq: 0 };
  }
  if (current.seq < anchored.seq) {
    return { ok: false, reason: "tail-truncation", detail: `anchored head seq ${anchored.seq} but current max seq is ${current.seq}: ${anchored.seq - current.seq} newest row(s) missing`, anchoredSeq: anchored.seq, currentSeq: current.seq };
  }
  const anchoredRows = await db
    .select({ hash: schema.auditEvents.hash })
    .from(schema.auditEvents)
    .where(sql`${schema.auditEvents.seq} = ${anchored.seq}`)
    .limit(1);
  const anchoredRow = anchoredRows[0];
  if (!anchoredRow) {
    return { ok: false, reason: "anchored-row-missing", detail: `anchored row seq ${anchored.seq} is gone while max seq is ${current.seq}`, anchoredSeq: anchored.seq, currentSeq: current.seq };
  }
  if (anchoredRow.hash !== anchored.hash) {
    return { ok: false, reason: "anchor-head-mismatch", detail: `row seq ${anchored.seq} hash ${anchoredRow.hash} does not match anchored hash ${anchored.hash}`, anchoredSeq: anchored.seq, currentSeq: current.seq };
  }
  return { ok: true, anchoredSeq: anchored.seq, currentSeq: current.seq };
}

/* ---------------- Ledger recompute (D-5 detection) ---------------- */

export type LedgerMismatch = {
  table: "exposure_ledger" | "currency_exposure_ledger" | "ledger_permit";
  key: string;
  field: string;
  stored: number;
  expected: number;
};

export type LedgerConsistency = {
  ok: boolean;
  mismatches: LedgerMismatch[];
  permitAtRest: boolean;
};

/** Recompute both ledgers from the open positions (TS implementation of
 * the 0016 formulas, independent of the SQL triggers) and compare with
 * the stored rows. Any mismatch means the stored ledger is not the true
 * exposure — e.g. a guard was dropped and the ledger forged. */
export async function verifyLedgerConsistency(db: Db): Promise<LedgerConsistency> {
  const mismatches: LedgerMismatch[] = [];
  const close = (a: number, b: number, tol: number) => Math.abs(a - b) <= tol;

  const forexOpen = await db.select().from(schema.positions).where(sql`${schema.positions.status} = 'open'`);
  const memeOpen = await db.select().from(schema.memePositions).where(sql`${schema.memePositions.status} = 'open'`);
  const exposureRows = await db.select().from(schema.exposureLedger);
  const currencyRows = await db.select().from(schema.currencyExposureLedger);
  const permitRows = await db.select().from(schema.ledgerPermit);

  const forexNotional = forexOpen.reduce((s, p) => s + forexNotionalUsd(p.pair, p.lotSize, p.entryPrice), 0);
  const forexLots = forexOpen.reduce((s, p) => s + p.lotSize, 0);
  const memeNotional = memeOpen.reduce((s, p) => s + p.notionalUsd, 0);
  const expectedExposure: Record<string, { openCount: number; totalLots: number; totalNotionalUsd: number }> = {
    forex: { openCount: forexOpen.length, totalLots: forexLots, totalNotionalUsd: forexNotional },
    meme: { openCount: memeOpen.length, totalLots: 0, totalNotionalUsd: memeNotional },
  };
  for (const server of ["forex", "meme"] as const) {
    const row = exposureRows.find((r) => r.server === server);
    const exp = expectedExposure[server];
    if (!row || !exp) {
      mismatches.push({ table: "exposure_ledger", key: server, field: "row", stored: 0, expected: 1 });
      continue;
    }
    if (row.openCount !== exp.openCount) mismatches.push({ table: "exposure_ledger", key: server, field: "open_count", stored: row.openCount, expected: exp.openCount });
    if (!close(row.totalLots, exp.totalLots, LEDGER_LOT_TOLERANCE)) mismatches.push({ table: "exposure_ledger", key: server, field: "total_lots", stored: row.totalLots, expected: exp.totalLots });
    if (!close(row.totalNotionalUsd, exp.totalNotionalUsd, LEDGER_USD_TOLERANCE)) mismatches.push({ table: "exposure_ledger", key: server, field: "total_notional_usd", stored: row.totalNotionalUsd, expected: exp.totalNotionalUsd });
  }

  const expectedCurrency = new Map<string, { net: number; gross: number }>();
  const addLeg = (server: string, currency: string, signed: number, gross: number) => {
    const k = `${server}:${currency}`;
    const cur = expectedCurrency.get(k) ?? { net: 0, gross: 0 };
    cur.net += signed;
    cur.gross += gross;
    expectedCurrency.set(k, cur);
  };
  for (const p of forexOpen) {
    const n = forexNotionalUsd(p.pair, p.lotSize, p.entryPrice);
    addLeg("forex", forexBaseCurrency(p.pair), p.direction === "buy" ? n : -n, n);
  }
  for (const p of memeOpen) {
    addLeg("meme", p.coin, p.direction === "buy" ? p.notionalUsd : -p.notionalUsd, p.notionalUsd);
  }
  for (const row of currencyRows) {
    const exp = expectedCurrency.get(`${row.server}:${row.currency}`) ?? { net: 0, gross: 0 };
    if (!close(row.netUsd, exp.net, LEDGER_USD_TOLERANCE)) mismatches.push({ table: "currency_exposure_ledger", key: `${row.server}:${row.currency}`, field: "net_usd", stored: row.netUsd, expected: exp.net });
    if (!close(row.grossUsd, exp.gross, LEDGER_USD_TOLERANCE)) mismatches.push({ table: "currency_exposure_ledger", key: `${row.server}:${row.currency}`, field: "gross_usd", stored: row.grossUsd, expected: exp.gross });
  }
  for (const [key, exp] of expectedCurrency) {
    if (exp.gross > 0 && !currencyRows.some((r) => `${r.server}:${r.currency}` === key)) {
      mismatches.push({ table: "currency_exposure_ledger", key, field: "row", stored: 0, expected: 1 });
    }
  }

  const permitAtRest = permitRows.length === 1 && permitRows[0]?.flag === 0;
  if (!permitAtRest) {
    mismatches.push({ table: "ledger_permit", key: "flag", field: "flag", stored: permitRows[0]?.flag ?? -1, expected: 0 });
  }
  return { ok: mismatches.length === 0, mismatches, permitAtRest };
}

/* ---------------- Trigger inventory (D-3/D-5 detection) ---------------- */

/** Every guard / maintenance trigger migrations 0016 + 0023 + 0024 + 0029 + 0032 must create.
 * Update this list when a migration adds, renames or drops a trigger. */
export const EXPECTED_TRIGGERS = [
  "led_g_ins", "led_g_upd", "led_g_del",
  "cur_g_ins", "cur_g_upd", "cur_g_del",
  "pos_ins", "pos_close", "pos_mod", "pos_reopen", "pos_del",
  "mpos_ins", "mpos_close", "mpos_mod", "mpos_reopen", "mpos_del",
  "aud_g_upd", "aud_g_del",
  "perm_g_ins", "perm_g_upd", "perm_g_del",
  // §23 (migration 0029): freeze-state guard. The interim entry
  // guards pos_frz / mpos_frz were deleted by migration 0030 (§24):
  // entry enforcement is in-transaction in the MutationService now,
  // so no trigger on the position tables is part of the inventory
  // (REG-S23-1 closed — a 0023 replay drops nothing enforced).
  "freeze_state_guard",
  // §27 (migration 0032): genesis anchor guards (genesis rows are
  // append-only; a rotation appends a version, never rewrites one),
  // authority-checkpoint guards (a checkpoint may only name a
  // receipted transition, forward-only), and config-audit guards.
  "gen_g_ins", "gen_g_upd", "gen_g_del",
  "ckpt_g_ins", "ckpt_g_upd", "ckpt_g_del",
  "cfgseen_g_upd", "cfgseen_g_del",
];

/** Normalise a trigger's SQL text for body comparison. SQLite stores a
 * trigger's CREATE statement in sqlite_master with the `IF NOT EXISTS`
 * dropped, its own whitespace/comment treatment, and the exact text
 * that was sent — so a byte comparison against the migration file can
 * never match. This normalisation is the comparison point, validated
 * empirically (Section 16 Task D, fresh DBs from migrations 0001–0024):
 * strip `--` line comments (cur_g_ins carries comment lines inside its
 * body, which SQLite stores verbatim when sent, while the test harness
 * strips them before executing — without this step the file text and
 * the stored text hash differently), lowercase, collapse
 * `CREATE TRIGGER IF NOT EXISTS` to `CREATE TRIGGER` (SQLite drops
 * `IF NOT EXISTS` from the stored text), drop ALL whitespace, drop
 * trailing semicolons. Under it, all 21 migration-file bodies hash
 * identically to their stored bodies; a whitespace-mangled or
 * comment-injected re-create hashes identically (benign rewrite, still
 * the same protection); a WHEN-clause change or a permissive
 * replacement body hashes differently (forgery). The rule is
 * deliberately unforgiving about body content and forgiving about
 * formatting: any semantic change to a guard is a tamper event. */
export function normalizeTriggerSql(sqlText: string): string {
  const noComments = sqlText
    .split("\n")
    .filter((line) => !line.trim().startsWith("--"))
    .join("\n");
  let s = noComments.toLowerCase();
  s = s.replace(/create\s+trigger\s+if\s+not\s+exists/g, "create trigger");
  s = s.replace(/\s+/g, "");
  s = s.replace(/;+$/, "");
  return s;
}

/** SHA-256 hex of a trigger body under `normalizeTriggerSql`. */
export function hashTriggerSql(sqlText: string): string {
  return createHash("sha256").update(normalizeTriggerSql(sqlText), "utf8").digest("hex");
}

/** Canonical stored-body SHA-256 for every expected trigger, computed
 * from fresh temp DBs built from migrations 0001–0024 (Section 16 Task
 * D — recomputed from scratch, 21/21 file-text hashes equal stored
 * hashes; the one handed-off value that did not match, mpos_reopen,
 * was a 72-character transcription error in the handoff list, and the
 * correct 64-character hash below is the first 64 characters of it).
 * If a migration ever changes a trigger body legitimately, this table
 * AND the migration must change together, and the file-derived
 * self-check in tests/section16-taskD-tampering.test.ts (which hashes
 * the migration files directly and compares) will fail loudly until
 * they agree again. Coverage of this table over EXPECTED_TRIGGERS is
 * enforced by that same test — a trigger with no recorded hash is
 * skipped by the body comparison below, never silently blessed. */
export const EXPECTED_TRIGGER_BODY_HASHES: Record<string, string> = {
  led_g_ins: "2bbfb1e6e37c74e787b40f3541a07bfe615135534e3e95baec6933672addf5e4",
  led_g_upd: "183d9241f609155b41a94f287844b7182455cd2247ecdd3c4e174489a0625890",
  led_g_del: "053c7f8001063c842e0cdf282e288cf4401a126819b6bf1e37b7765860c8e968",
  cur_g_ins: "418690966e832541427c7b6562e0f4b6f56783ca2ee35a76f596ef6b8665bca5",
  cur_g_upd: "db983bf5aded585638b979bf23417062aa83e76c527826c8a0f3828951028686",
  cur_g_del: "fe518e2cc2b22053a1808c5c11133fbc7330f1d60c20e4161ce2abb657e59001",
  pos_ins: "3b17ea7a6b793541b593a64f3ac75d4245fe3914a16e988b6a80115f0d4d0ea1",
  pos_close: "10d6608e114d92e74c0cd241107c9efa49dbc164373eb108cd4ef5c756b953ac",
  pos_mod: "ce578743f7033a9d14dc62d5e84957948e683718b1a9b9ff9e47222aea909477",
  pos_reopen: "8bb30e28413ff21e660910146909dddcfea33e64eb0c620ccde118a15c7f982b",
  pos_del: "1ac5c4a400720dc168a320cd2d0f7440abbed8e68e1262f35337f252da4a9c9b",
  mpos_ins: "591d0f5ce4d49b5eee0fb62c21881611e7e2d20d22b98573caf3b048907614fd",
  mpos_close: "326d3f87c6e975d02c2728776e386f025f5e26fb2b12841c45fd85fa2dcffac5",
  mpos_mod: "97a9ce6dd4c73ac5b6e83533807d094a55c4ced4837c1d0d376d9a0ebbca37ec",
  mpos_reopen: "c956b68e0471f481fbcbfaa508c3fef981f9aa277dff51d4d14a6b9feac517f9",
  mpos_del: "17e75e10f3b2aef96f0c5115bb34f7dd80807dbcf5fdd1d06d898bf0ea115e52",
  aud_g_upd: "4c281faae6282c7eae0da586e4a25702cc4b591ca5ce2dfbd8fb40f159d6eb81",
  aud_g_del: "044b6d040a0e53501aab6aa09246a65128200fdd06bab92eb1e811927a3fa3e4",
  perm_g_ins: "9151a0955bf5536bfaf279704312928344c0add2121c3e5264f5ee0667d7f3ee",
  perm_g_upd: "beafd97b0fe08d15ec53892485092dcd4d1536e6057b9f603aaf0d4fcc951de9",
  perm_g_del: "536b53074002466b730347865c084f95efbbbaa1810a024197baf0e61fd77350",
  // §23 (migration 0029) — hashes computed by hashTriggerSql over the
  // 0029 file chunks; verified against stored bodies by
  // tests/section16-taskD-tampering.test.ts (S16-D-01, now 24 triggers).
  freeze_state_guard: "11be442d1a8d0d51d2a1009a1c749e29acc66f9651113a0ef1a37e017d2a8d77",
  // §27 (migration 0032) — hashes computed by hashTriggerSql over the
  // 0032 file chunks; verified against stored bodies by
  // tests/section16-taskD-tampering.test.ts (S16-D-01, now 30 triggers).
  gen_g_ins: "5f3e88d99b02f82d4e5f708ba167cdabf48c0eac8c3197a5be0ff9dc6d389837",
  gen_g_upd: "9695dfe26a9a0db50638dcb0e7e119d9e990887f6c165e80d01961267fb6ff86",
  gen_g_del: "cbddabcae2c9360ff7d00dc757b9b8f63e2d1832e53f7c292fdd016c751e1a77",
  ckpt_g_ins: "da349281d64da356a763a10630a35b604e4736e98386c1b8b3adbd91214c74da",
  ckpt_g_upd: "507e9567bf504ab8263d516f67d642cf32ed45804412987ecbe95f8a23984edc",
  ckpt_g_del: "53a8e34320cee0f1e01cf8797ea66bfbef243fd7ebb57bd508ba406864431945",
  cfgseen_g_upd: "c5347e01df6cfe5582d8bc81d9c60f1e2d765b6d896218bf82652bb159541b3f",
  cfgseen_g_del: "de9511345b7a146c12ebf13f223fc77cd369fd7c31b7c25451e77c03bbfd8357",
};

export type TriggerInventory = { ok: boolean; missing: string[]; extra: string[]; found: string[]; tampered: string[] };

/** Compare sqlite_master's trigger list with the expected set, and
 * every stored trigger BODY against the canonical hash of its
 * migration-file body. A missing guard trigger means the protection it
 * provided is gone; a present-but-different body means the trigger was
 * REPLACED — the name-only check that preceded this would have passed
 * a same-name permissive trigger, and that gap is what the body hash
 * closes. `ok` requires no missing AND no tampered triggers. A trigger
 * with no recorded body hash is skipped by the body comparison (see
 * EXPECTED_TRIGGER_BODY_HASHES — coverage is enforced by test, not
 * silently blessed here); a trigger whose stored SQL is NULL is
 * tampered, not absent. */
export async function checkTriggerInventory(db: Db, expected: string[] = EXPECTED_TRIGGERS): Promise<TriggerInventory> {
  const rows = await db.all<{ name: string; sql: string | null }>(sql`SELECT name, sql FROM sqlite_master WHERE type = 'trigger'`);
  const found = rows.map((r) => r.name).sort();
  const missing = expected.filter((t) => !found.includes(t)).sort();
  const extra = found.filter((t) => !expected.includes(t)).sort();
  const tampered: string[] = [];
  for (const row of rows) {
    if (!expected.includes(row.name)) continue;
    const want = EXPECTED_TRIGGER_BODY_HASHES[row.name];
    if (want === undefined) continue; // no recorded hash: judged by the coverage test, not here
    if (row.sql == null || hashTriggerSql(row.sql) !== want) tampered.push(row.name);
  }
  tampered.sort();
  return { ok: missing.length === 0 && tampered.length === 0, missing, extra, found, tampered };
}

/* ---------------- Unique-index inventory (D-1/D-5, §14 T4) ---------------- */

/** Every UNIQUE index migration 0016 must create. A trigger inventory
 * cannot see indexes: dropping `positions_open_asset_unique` leaves
 * every trigger in place while the one-open-position-per-asset+direction
 * invariant silently stops being enforced — the next duplicate insert
 * succeeds, and until it does, nothing flags the loss. §14 T4 therefore
 * inventories these alongside the triggers. Only the expected unique
 * indexes are listed; ordinary (non-unique) indexes are out of scope
 * for this check. */
export const EXPECTED_UNIQUE_INDEXES = [
  "execution_requests_idempotency_key_unique",
  "audit_events_seq_unique",
  "positions_decision_id_unique",
  "positions_idempotency_key_unique",
  "positions_open_asset_unique",
  "meme_positions_decision_id_unique",
  "meme_positions_idempotency_key_unique",
  "meme_positions_open_asset_unique",
];

export type IndexInventory = { ok: boolean; missing: string[]; found: string[] };

/** Compare sqlite_master's named-index list with the expected unique
 * set. `sql IS NOT NULL` excludes SQLite's automatic PK indexes
 * (sqlite_autoindex_*), which carry no SQL text. */
export async function checkIndexInventory(db: Db, expected: string[] = EXPECTED_UNIQUE_INDEXES): Promise<IndexInventory> {
  const rows = await db.all<{ name: string }>(sql`SELECT name FROM sqlite_master WHERE type = 'index' AND sql IS NOT NULL`);
  const found = rows.map((r) => r.name).sort();
  const missing = expected.filter((t) => !found.includes(t)).sort();
  return { ok: missing.length === 0, missing, found };
}

/* ---------------- Independent position / settlement reconciliation (Task 3) ----------------
 * Every check below derives its expectation from the SOURCE records a
 * value came from — never by comparing two copies of the same value:
 * - Positions: entry fields (asset, direction, size, entry price) are
 *   re-read from the position's `position_opened` audit event
 *   (afterJson carries the original entry request) and from its
 *   `execution_requests` row. The triggers keep the ledgers consistent
 *   with corrupted positions (known Phase 3 residual), so the ledgers
 *   CANNOT catch a tampered position — these two source records can.
 * - Balances: stored balance vs starting balance + SUM(pnl) over ALL
 *   closed positions. Settlement is the only production balance
 *   mutation (execution.ts:483); resets delete the positions and reset
 *   the balance together, so the identity holds across resets. A
 *   double credit shows up here as stored > expected.
 * - Settlements: each closed position must carry exactly one
 *   settlement_id with exactly one outbox row whose position, server,
 *   pnl and close price agree; a settlement_id reused by two positions
 *   and an outbox row with no position are both critical.
 * - Audit: full chain walk (in-DB) + anchor verification (external
 *   store). Tail truncation is invisible to the chain walk and is
 *   caught only by the anchor.
 * Severity: "critical" = proven corruption of money, exposure or
 * audit state — blocks new entries via the gate. "warning" = a record
 * that cannot be verified (no source record survives, or a reset may
 * legitimately explain an orphan) — reported, never entry-blocking,
 * because absence of proof is not proof of tampering.
 * Nothing here writes. Reconciliation reports; it never repairs. */

export const BALANCE_TOLERANCE_USD = 0.01;
export const POSITION_FIELD_LOT_TOLERANCE = 0.000000001;
export const POSITION_FIELD_PRICE_TOLERANCE = 0.000000001;

/** §15 Task 4 — the anchor-advance gap allowance. Every legitimate
 * audit write goes through `writeAuditEvent`, which advances the
 * persistent anchor synchronously after commit (§14 T1), so at any
 * moment at most ONE event can sit unanchored — the one whose process
 * died in the commit→putHead window (residual O-1). Two or more
 * unanchored events means events reached the log WITHOUT an anchor
 * advance: direct-SQL writes bypassing the guarded path, or hash-correct
 * forgeries appended after the anchor. That is the
 * `audit-anchor-gap` Critical discrepancy (see `verifyAuditIntegrity`).
 * A single unanchored event is indistinguishable from the O-1 crash
 * window and stays an accepted residual — a one-event forgery is still
 * undetectable by any in-system check, and is recorded as such in the
 * §15 evidence file. The threshold is deliberately 1, not 0: a
 * verification running concurrently with one in-flight write would
 * otherwise false-positive on every write. */
export const MAX_UNANCHORED_EVENTS = 1;

export type DiscrepancySeverity = "critical" | "warning";

export type Discrepancy = {
  severity: DiscrepancySeverity;
  code: string;
  server: "forex" | "meme" | "shared";
  entity: string;
  entityId: number | string | null;
  detail: string;
};

export type BalanceCheck = {
  checked: boolean; // false when the account row is missing (unverifiable)
  stored: number | null;
  expected: number | null;
  ok: boolean;
};

export type IntegrityReport = {
  ok: boolean; // no critical discrepancies
  entriesBlocked: boolean; // === !ok — the executeEntry gate decision
  criticalCount: number;
  warningCount: number;
  ledgersOk: boolean;
  ledgerMismatches: number; // exposure + currency + permit mismatches
  currencyMismatches: number;
  aggregateMismatches: number;
  triggersOk: boolean;
  missingTriggers: string[];
  tamperedTriggers: string[];
  extraTriggers: string[];
  indexesOk: boolean;
  missingIndexes: string[];
  auditChainOk: boolean;
  brokenAtSeq: number | null;
  auditAnchor: "ok" | "unanchored" | "failed" | "empty" | "not-checked";
  auditAnchoredSeq: number | null;
  auditCurrentSeq: number | null;
  auditAnchorDetail: string | null;
  balances: { forex: BalanceCheck; meme: BalanceCheck };
  positionDiscrepancies: number;
  settlementDiscrepancies: number;
  balanceDiscrepancies: number;
  resetDiscrepancies: number;
  discrepancies: Discrepancy[];
};

const msOf = (v: Date | number | null | undefined): number | null =>
  v == null ? null : v instanceof Date ? v.getTime() : v;

const round2 = (n: number) => Math.round(n * 100) / 100;

type ResetArchiveRow = { seq: number; action: string; createdAt: Date | number };

/** The archive AND completion actions per server. §15 Task 4: a reset
 * is a two-step claim — `*_reset_archived` (written BEFORE the deletes,
 * §12 P2) and `*_reset_completed` (written AFTER the deletes and the
 * balance reset succeed). Only the COMPLETED event proves the reset
 * ran. An archive with no later completed event is a PHANTOM RESET:
 * either the process crashed between the archive write and the deletes
 * (the reset never ran, positions still there) or the deletes ran but
 * the completion write failed. Either way the archive alone must no
 * longer explain anything — see `explainedByReset` and
 * `verifyResetArchives`. */
const RESET_ARCHIVE_ACTIONS = ["account_reset_archived", "meme_portfolio_reset_archived"] as const;
const RESET_COMPLETED_ACTIONS = ["account_reset_completed", "meme_portfolio_reset_completed"] as const;

function resetServerOf(action: string): "forex" | "meme" | null {
  if (action === "account_reset_archived" || action === "account_reset_completed") return "forex";
  if (action === "meme_portfolio_reset_archived" || action === "meme_portfolio_reset_completed") return "meme";
  return null;
}

function latestCompletedReset(archives: ResetArchiveRow[], server: "forex" | "meme"): { seq: number; ms: number | null } | null {
  const action = server === "forex" ? "account_reset_completed" : "meme_portfolio_reset_completed";
  let latest: { seq: number; ms: number | null } | null = null;
  for (const a of archives) {
    if (a.action !== action) continue;
    // Latest by SEQ: seq order is the audit chain order, and it is the
    // ordering that matters for "did this reset run before/after X".
    if (latest == null || a.seq > latest.seq) latest = { seq: a.seq, ms: msOf(a.createdAt) };
  }
  return latest;
}

/** A missing position/settlement created BEFORE the latest COMPLETED
 * account reset for its server may have been deleted BY that reset
 * (resetAccount / resetMemePortfolio hard-delete all positions without
 * settling, and leave the execution requests + outbox rows behind).
 * The archive records only counts, not per-row identities, so such an
 * orphan is unattributable: reported as a warning, not a critical
 * discrepancy. §15 Task 4: the explanation now requires the COMPLETED
 * event, not the archive event. An archive alone proves nothing —
 * before §15 it was trusted as the explanation, so a forged archive
 * event (or a crash between the archive write and the deletes) could
 * launder a later deletion into a warning. RESIDUAL: after a completed
 * reset, a single maliciously deleted position row is still
 * indistinguishable from a reset deletion (the archive records counts,
 * not identities). Closing that needs a per-row reset archive (future
 * work, owner decision). An orphan created AFTER the latest completed
 * reset has no legitimate explanation and is critical.
 *
 * Ordering is by AUDIT SEQUENCE, not wall-clock time. `createdAt` is
 * millisecond-resolution, and a request created in the SAME
 * millisecond as the completed event (reproduced 2026-12-09: a fast
 * local reset followed immediately by a fresh entry landed both rows
 * in one ms, and the old `orphanMs <= resetMs` comparison wrongly
 * explained the fresh orphan as reset-deleted — RS-05 flaked
 * 30/30 → 29/30 across runs) is genuinely ambiguous. The
 * position's own `position_opened` event seq is exact: a position
 * opened before the completion (openedSeq < completedSeq) existed
 * when the reset ran, so its row may have been deleted BY the reset;
 * a position opened after the completion cannot have been. When the
 * opened event itself is gone (deleted alongside the row) there is no
 * seq to compare and the timestamp fallback applies with STRICT `<`
 * — same-millisecond is fail-closed (critical), because an orphan
 * created in the reset's own millisecond is not provably a reset
 * deletion. */
function explainedByReset(
  archives: ResetArchiveRow[],
  server: "forex" | "meme",
  createdAt: Date | number | null | undefined,
  openedSeq?: number | null,
): boolean {
  const completed = latestCompletedReset(archives, server);
  if (!completed) return false;
  if (openedSeq != null) return openedSeq < completed.seq;
  const orphanMs = msOf(createdAt);
  return orphanMs != null && completed.ms != null && orphanMs < completed.ms;
}

async function loadResetArchives(db: Db): Promise<ResetArchiveRow[]> {
  const actions = [...RESET_ARCHIVE_ACTIONS, ...RESET_COMPLETED_ACTIONS];
  return db
    .select({ seq: schema.auditEvents.seq, action: schema.auditEvents.action, createdAt: schema.auditEvents.createdAt })
    .from(schema.auditEvents)
    .where(sql`${schema.auditEvents.action} IN (${sql.join(actions.map((a) => sql`${a}`), sql`, `)})`);
}

/** §15 Task 4 — phantom-reset detection. Every `*_reset_archived`
 * event must be followed (higher seq) by a `*_reset_completed` event
 * for the same server. An archive with no later completion is a
 * Critical discrepancy: the reset either never ran (crash in the
 * archive→delete window — the §14 RS-04 phantom) or ran without its
 * completion record (completion write failed after the deletes). Both
 * cases block new entries until the owner resolves it — re-running the
 * reset to completion, or appending a corrective completion event
 * after verifying the deletes actually happened. Matching is by
 * "a completed event exists after this archive", not one-to-one: a
 * re-run reset's completion also satisfies an earlier dangling archive
 * from the same crashed attempt. */
export async function verifyResetArchives(db: Db): Promise<{ discrepancies: Discrepancy[] }> {
  const discrepancies: Discrepancy[] = [];
  const rows = await loadResetArchives(db);
  const completedSeqs = rows
    .filter((r) => (RESET_COMPLETED_ACTIONS as readonly string[]).includes(r.action))
    .map((r) => ({ server: resetServerOf(r.action), seq: r.seq }));
  for (const row of rows) {
    if (!(RESET_ARCHIVE_ACTIONS as readonly string[]).includes(row.action)) continue;
    const server = resetServerOf(row.action);
    if (!server) continue;
    const completed = completedSeqs.some((c) => c.server === server && c.seq > row.seq);
    if (!completed) {
      discrepancies.push({
        severity: "critical",
        code: "reset-archive-without-completion",
        server,
        entity: "audit_events",
        entityId: row.seq,
        detail: `${row.action} at seq ${row.seq} has no later ${server === "forex" ? "account_reset_completed" : "meme_portfolio_reset_completed"} event — the reset either never ran (crash between the archive write and the deletes, leaving a phantom reset claim) or ran without its completion record; the archive alone proves nothing, so it cannot explain any missing position or settlement`,
      });
    }
  }
  return { discrepancies };
}

/* ---------------- Reset completion (§15 T3, R-14-04 phantom reset) --------
 * A reset writes its archive audit event BEFORE deleting anything, so a
 * crash between the archive and the deletes leaves an archive event for
 * a reset that never ran — and verification reported `ok` (no
 * reset-completed event existed). Since §15 T3 the reset actions write
 * a `*_reset_completed` audit event AFTER the deletes. This detector
 * closes the gap for archives with no later completion event:
 *   - Take the LATEST archive per server. If a later completion event
 *     exists for that server, the reset completed — no flag.
 *   - Otherwise compare the archive's counts with the CURRENT table
 *     counts. An exact match across every archived table, with a
 *     non-zero total, means nothing was deleted after the archive was
 *     written: the reset never ran (critical `reset-incomplete`).
 *   - A completed reset can only false-positive here if, after it
 *     finished, every table was refilled to EXACTLY the archived
 *     counts — implausible across four tables at once, and impossible
 *     for resets performed after §15 T3 (they always carry a later
 *     completion event). Pre-§15 archives on a quiet database (counts
 *     now 0 vs archived > 0) never match, so old completed resets are
 *     not flagged. An unparseable archive is skipped (the chain check
 *     covers tampering); absence of proof is not proof of a phantom.
 * No recovery is attempted here — verification reports only, never
 * repairs. Finishing vs rolling back an incomplete reset is an owner
 * decision (the archive records counts only, not row identities). */
export async function verifyResetCompletion(db: Db): Promise<{ discrepancies: Discrepancy[] }> {
  const discrepancies: Discrepancy[] = [];
  const events = await db
    .select({ action: schema.auditEvents.action, seq: schema.auditEvents.seq, afterJson: schema.auditEvents.afterJson })
    .from(schema.auditEvents)
    .where(sql`${schema.auditEvents.action} IN ('account_reset_archived', 'meme_portfolio_reset_archived', 'account_reset_completed', 'meme_portfolio_reset_completed')`)
    .orderBy(schema.auditEvents.seq);
  const forexPos = await db.select({ id: schema.positions.id }).from(schema.positions);
  const forexLogs = await db.select({ id: schema.logs.id }).from(schema.logs);
  const forexSnaps = await db.select({ id: schema.equitySnapshots.id }).from(schema.equitySnapshots);
  const forexLessons = await db.select({ id: schema.agentLessons.id }).from(schema.agentLessons);
  const memePos = await db.select({ id: schema.memePositions.id }).from(schema.memePositions);
  const memeDec = await db.select({ id: schema.memeDecisions.id }).from(schema.memeDecisions);
  const memeAi = await db.select({ id: schema.memeAiDecisions.id }).from(schema.memeAiDecisions);
  const memeLessons = await db.select({ id: schema.memeAgentLessons.id }).from(schema.memeAgentLessons);

  const servers = [
    {
      server: "forex" as const, entity: "account",
      archiveAction: "account_reset_archived", completedAction: "account_reset_completed",
      archivedKeys: ["positions", "logs", "equitySnapshots", "agentLessons"] as const,
      current: [forexPos.length, forexLogs.length, forexSnaps.length, forexLessons.length],
    },
    {
      server: "meme" as const, entity: "meme_account",
      archiveAction: "meme_portfolio_reset_archived", completedAction: "meme_portfolio_reset_completed",
      archivedKeys: ["memePositions", "memeDecisions", "memeAiDecisions", "memeAgentLessons"] as const,
      current: [memePos.length, memeDec.length, memeAi.length, memeLessons.length],
    },
  ];
  for (const s of servers) {
    const archives = events.filter((e) => e.action === s.archiveAction);
    if (archives.length === 0) continue;
    const latestArchive = archives[archives.length - 1]!;
    const completions = events.filter((e) => e.action === s.completedAction);
    if (completions.length > 0 && completions[completions.length - 1]!.seq > latestArchive.seq) continue;
    let counts: Record<string, unknown>;
    try {
      const parsed = JSON.parse(latestArchive.afterJson) as { counts?: Record<string, unknown> };
      if (!parsed.counts) continue;
      counts = parsed.counts;
    } catch {
      continue; // unparseable archive: chain check judges it, not this detector
    }
    const archived = s.archivedKeys.map((k) => (typeof counts[k] === "number" ? (counts[k] as number) : -1));
    if (archived.some((n) => n < 0)) continue;
    const total = archived.reduce((a, b) => a + b, 0);
    if (total === 0) continue;
    if (archived.every((n, i) => n === s.current[i])) {
      discrepancies.push({
        severity: "critical", code: "reset-incomplete", server: s.server, entity: s.entity, entityId: 1,
        detail: `${s.server} reset archive (audit seq ${latestArchive.seq}) has no later reset-completed event, and the archived counts still match the live tables exactly (${s.archivedKeys.map((k, i) => `${k}=${archived[i]}`).join(", ")}) — the reset was archived but never ran (crash between archive and deletes); entries blocked until the owner finishes or rolls back the reset`,
      });
    }
  }
  return { discrepancies };
}

/** Cross-check every position row against its source records:
 * the `position_opened` audit event (original entry request) and the
 * `execution_requests` row (asset/direction/status/linkage). Also flags
 * duplicate open (asset, direction) rows, duplicate idempotency keys,
 * and committed requests whose position row is gone. */
export async function verifyPositionIntegrity(db: Db): Promise<{ discrepancies: Discrepancy[] }> {
  const discrepancies: Discrepancy[] = [];
  const forex = await db.select().from(schema.positions);
  const meme = await db.select().from(schema.memePositions);
  const requests = await db.select().from(schema.executionRequests);
  const openedEvents = await db
    .select()
    .from(schema.auditEvents)
    .where(eq(schema.auditEvents.action, "position_opened"));
  const archives = await loadResetArchives(db);

  const reqByKey = new Map<string, (typeof requests)[number]>();
  for (const r of requests) if (!reqByKey.has(r.idempotencyKey)) reqByKey.set(r.idempotencyKey, r);

  type OpenedAfter = {
    asset?: unknown; direction?: unknown; lotSize?: unknown; notionalUsd?: unknown;
    quantity?: unknown; entryPrice?: unknown; agentName?: unknown;
  };
  const auditByPos = new Map<string, OpenedAfter>();
  // §15 T4: the seq of each position's position_opened event, for the
  // sequence-based reset explanation in `explainedByReset` (wall-clock
  // createdAt is ms-resolution and cannot order two rows created in
  // the same millisecond). Earliest seq wins if duplicates exist.
  const openedSeqByPos = new Map<string, number>();
  for (const ev of openedEvents) {
    if (ev.entityId == null) continue;
    const key = `${ev.entity}:${ev.entityId}`;
    const prev = openedSeqByPos.get(key);
    if (prev == null || ev.seq < prev) openedSeqByPos.set(key, ev.seq);
  }
  // §14 T4: presence is tracked separately from parseability — a
  // position_opened event whose afterJson does not parse is a corrupt
  // source record, not an absent one.
  const auditEventPresent = new Set<string>();
  for (const ev of openedEvents) {
    if (ev.entityId == null) continue;
    auditEventPresent.add(`${ev.entity}:${ev.entityId}`);
    try {
      auditByPos.set(`${ev.entity}:${ev.entityId}`, JSON.parse(ev.afterJson) as OpenedAfter);
    } catch {
      // Unparseable audit JSON: the row cannot cross-check this
      // position. Tampering with the JSON is caught by the chain walk
      // (the hash will not verify); here it only means "unverifiable".
    }
  }
  const numEq = (a: unknown, b: number, tol: number) => typeof a === "number" && Math.abs(a - b) <= tol;

  type PosRow = {
    id: number; pair?: string; coin?: string; direction: string; lotSize?: number;
    notionalUsd?: number; quantity?: number; entryPrice: number; agentName: string;
    status: string; idempotencyKey: string; decisionId: number | null;
  };
  const checkPosition = (server: "forex" | "meme", p: PosRow) => {
    const asset = server === "forex" ? p.pair : p.coin;
    const entity = server === "forex" ? "positions" : "meme_positions";
    const audit = auditByPos.get(`${entity}:${p.id}`);
    const auditPresent = auditEventPresent.has(`${entity}:${p.id}`);
    const req = p.idempotencyKey ? reqByKey.get(p.idempotencyKey) : undefined;
    if (audit) {
      const mism: string[] = [];
      if (typeof audit.asset === "string" && audit.asset !== asset) mism.push(`asset ${asset} vs audit ${audit.asset}`);
      if (typeof audit.direction === "string" && audit.direction !== p.direction) mism.push(`direction ${p.direction} vs audit ${audit.direction}`);
      if (typeof audit.agentName === "string" && audit.agentName !== p.agentName) mism.push(`agent ${p.agentName} vs audit ${audit.agentName}`);
      if (server === "forex" && p.lotSize !== undefined && !numEq(audit.lotSize, p.lotSize, POSITION_FIELD_LOT_TOLERANCE)) mism.push(`lot_size ${p.lotSize} vs audit ${String(audit.lotSize)}`);
      if (server === "meme" && p.notionalUsd !== undefined && !numEq(audit.notionalUsd, p.notionalUsd, POSITION_FIELD_PRICE_TOLERANCE)) mism.push(`notional_usd ${p.notionalUsd} vs audit ${String(audit.notionalUsd)}`);
      if (server === "meme" && p.quantity !== undefined && !numEq(audit.quantity, p.quantity, POSITION_FIELD_LOT_TOLERANCE)) mism.push(`quantity ${p.quantity} vs audit ${String(audit.quantity)}`);
      if (!numEq(audit.entryPrice, p.entryPrice, POSITION_FIELD_PRICE_TOLERANCE)) mism.push(`entry_price ${p.entryPrice} vs audit ${String(audit.entryPrice)}`);
      for (const m of mism) {
        discrepancies.push({ severity: "critical", code: "position-field-mismatch", server, entity, entityId: p.id, detail: `${entity} id ${p.id}: ${m} — the position row disagrees with its position_opened audit event` });
      }
    }
    if (req) {
      const mism: string[] = [];
      if (req.server !== server) mism.push(`request server ${req.server}`);
      if (req.asset !== asset) mism.push(`request asset ${req.asset} vs position ${asset}`);
      if (req.direction !== p.direction) mism.push(`request direction ${req.direction} vs position ${p.direction}`);
      if (req.status !== "committed") mism.push(`request status ${req.status} (expected committed)`);
      if (req.positionId !== p.id) mism.push(`request position_id ${req.positionId} vs position ${p.id}`);
      for (const m of mism) {
        discrepancies.push({ severity: "critical", code: "position-request-mismatch", server, entity, entityId: p.id, detail: `${entity} id ${p.id}: ${m}` });
      }
      if (req.decisionId !== p.decisionId) {
        // Warning only: the decision is linked post-hoc (position AND
        // request are updated in sequence by the council handlers), so
        // a concurrent read can observe the linkage half-applied. A
        // persistent mismatch is still worth reporting, but it never
        // blocks entries.
        discrepancies.push({ severity: "warning", code: "position-decision-link-mismatch", server, entity, entityId: p.id, detail: `${entity} id ${p.id}: position decision_id ${p.decisionId} vs execution request ${req.decisionId}` });
      }
    }
    if (!auditPresent && !req) {
      // §14 T4 (narrowed after the §14 regression run): this stays a
      // WARNING regardless of the idempotency key. A row with neither
      // source record is UNPROVABLE either way — it could be a
      // directly-inserted row (remediation-0016's own fixtures insert
      // keyed positions straight into the table with no request or
      // audit row, and the gate must not block on those) or a row
      // whose both source records were deleted. The provable case is
      // the one below: a surviving committed request without its audit
      // event. An earlier, broader version of this fix (non-empty key
      // => critical) broke remediation-0016 T03-01/T03-02/T03-04 and
      // was narrowed back; see the §14 T4 evidence file.
      discrepancies.push({ severity: "warning", code: "position-unverifiable", server, entity, entityId: p.id, detail: `${entity} id ${p.id}: no execution request and no position_opened audit event — entry fields cannot be cross-checked (pre-remediation legacy row, a directly-inserted row, or its source records were deleted)` });
    } else if (!auditPresent && req) {
      // §14 T4: the committed request proves this position went through
      // executeEntry, which ALWAYS writes a position_opened audit event
      // after the insert. A missing event is therefore proof of deletion
      // (or of a crash in the narrow insert→audit window — see FI-04:
      // that false positive is fail-closed by design, and the owner
      // recovers by appending a corrective position_opened event).
      discrepancies.push({ severity: "critical", code: "position-opened-event-missing", server, entity, entityId: p.id, detail: `${entity} id ${p.id}: a committed execution request exists (key ${p.idempotencyKey}) but its position_opened audit event is gone — the event was deleted, or the entry crashed between the position insert and the audit write` });
    } else if (auditPresent && !audit) {
      discrepancies.push({ severity: "critical", code: "position-opened-event-corrupt", server, entity, entityId: p.id, detail: `${entity} id ${p.id}: its position_opened audit event exists but its afterJson does not parse — the source record is corrupt and the entry fields cannot be cross-checked` });
    }
  };
  for (const p of forex) checkPosition("forex", p);
  for (const p of meme) checkPosition("meme", p);

  // Duplicate open (asset, direction) — violates the E1 partial unique
  // index; reachable only if that index was dropped.
  const openGroups = new Map<string, { server: "forex" | "meme"; entity: string; ids: number[] }>();
  const groupOpen = (server: "forex" | "meme", entity: string, rows: PosRow[]) => {
    for (const p of rows) {
      if (p.status !== "open") continue;
      const asset = server === "forex" ? p.pair : p.coin;
      const key = `${server}:${asset}:${p.direction}`;
      const g = openGroups.get(key) ?? { server, entity, ids: [] };
      g.ids.push(p.id);
      openGroups.set(key, g);
    }
  };
  groupOpen("forex", "positions", forex);
  groupOpen("meme", "meme_positions", meme);
  for (const [key, g] of openGroups) {
    if (g.ids.length > 1) {
      discrepancies.push({ severity: "critical", code: "duplicate-open-position", server: g.server, entity: g.entity, entityId: key, detail: `${g.ids.length} open positions for ${key} (ids ${g.ids.join(", ")}) — violates the one-open-position-per-asset+direction invariant` });
    }
  }

  // Two live position rows sharing one idempotency key — the second
  // insert bypassed executeEntry (which replays on the key).
  const keyGroups = new Map<string, { server: "forex" | "meme"; entity: string; ids: number[] }>();
  const groupKey = (server: "forex" | "meme", entity: string, rows: PosRow[]) => {
    for (const p of rows) {
      if (!p.idempotencyKey) continue;
      const g = keyGroups.get(p.idempotencyKey) ?? { server, entity, ids: [] };
      g.ids.push(p.id);
      keyGroups.set(p.idempotencyKey, g);
    }
  };
  groupKey("forex", "positions", forex);
  groupKey("meme", "meme_positions", meme);
  for (const [key, g] of keyGroups) {
    if (g.ids.length > 1) {
      discrepancies.push({ severity: "critical", code: "position-idempotency-duplicate", server: g.server, entity: g.entity, entityId: key, detail: `idempotency key ${key} is carried by ${g.ids.length} position rows (ids ${g.ids.join(", ")})` });
    }
  }

  // Committed execution requests whose position row is gone.
  for (const r of requests) {
    if (r.status !== "committed" || r.positionId == null) continue;
    const srv = r.server === "meme" ? "meme" : "forex";
    const rows = srv === "forex" ? forex : meme;
    if (rows.some((p) => p.id === r.positionId)) continue;
    const entity = srv === "forex" ? "positions" : "meme_positions";
    if (explainedByReset(archives, srv, r.createdAt, openedSeqByPos.get(`${entity}:${r.positionId}`))) {
      discrepancies.push({ severity: "warning", code: "position-orphaned-by-reset", server: srv, entity, entityId: r.positionId, detail: `committed execution request ${r.id} points at missing ${entity} id ${r.positionId}, but a ${srv} account reset after the request was created may have deleted it` });
    } else {
      discrepancies.push({ severity: "critical", code: "position-row-deleted", server: srv, entity, entityId: r.positionId, detail: `committed execution request ${r.id} points at missing ${entity} id ${r.positionId} — the position row was deleted (or never existed) with no reset to explain it` });
    }
  }
  return { discrepancies };
}

/** Recompute each account balance from its settlement history and check
 * every settlement record: exactly one settlement_id per settled
 * position, exactly one outbox row per settlement_id, and exactly one
 * balance credit (detected via the balance recompute — a second credit
 * makes stored != starting + SUM(closed P&L)). */
export async function verifyBalancesAndSettlements(db: Db): Promise<{
  discrepancies: Discrepancy[];
  balances: { forex: BalanceCheck; meme: BalanceCheck };
}> {
  const discrepancies: Discrepancy[] = [];
  const forex = await db.select().from(schema.positions);
  const meme = await db.select().from(schema.memePositions);
  const outbox = await db.select().from(schema.settlementOutbox);
  const forexAcctRows = await db.select().from(schema.account).where(eq(schema.account.id, 1)).limit(1);
  const memeAcctRows = await db.select().from(schema.memeAccount).where(eq(schema.memeAccount.id, 1)).limit(1);
  const archives = await loadResetArchives(db);
  // §15 T4: seq of each position's position_opened event, for the
  // sequence-based reset explanation of settlement orphans (see
  // `explainedByReset` — wall-clock createdAt cannot order two rows
  // created in the same millisecond).
  const openedRows = await db
    .select({ seq: schema.auditEvents.seq, action: schema.auditEvents.action, entity: schema.auditEvents.entity, entityId: schema.auditEvents.entityId })
    .from(schema.auditEvents)
    .where(sql`${schema.auditEvents.action} IN ('position_opened', 'position_settled')`);
  const openedSeqByPos = new Map<string, number>();
  // §28 legacy fix: positions with any post-0016 lifecycle audit event
  // cannot claim the pre-0016 legacy exemption in checkSettlements.
  const lifecycleEventPos = new Set<string>();
  for (const ev of openedRows) {
    if (ev.entityId == null) continue;
    const key = `${ev.entity}:${ev.entityId}`;
    lifecycleEventPos.add(key);
    if (ev.action !== "position_opened") continue;
    const prev = openedSeqByPos.get(key);
    if (prev == null || ev.seq < prev) openedSeqByPos.set(key, ev.seq);
  }
  // §28 legacy fix: inputs for recognising the genuine 0016-backfilled
  // legacy shape (see isGenuineLegacy below). The migration epoch is
  // the created_at of the 0016 genesis audit row, inserted by the
  // migration itself after the backfill; a genuinely pre-existing
  // closed row opened and closed at or before it. No genesis row =>
  // no legacy exemption (fail closed).
  const genesisRows = await db
    .select({ createdAt: schema.auditEvents.createdAt })
    .from(schema.auditEvents)
    .where(eq(schema.auditEvents.action, "migration_0016_applied"))
    .orderBy(schema.auditEvents.seq)
    .limit(1);
  const migrationEpochMs = genesisRows[0]
    ? (genesisRows[0].createdAt instanceof Date ? genesisRows[0].createdAt.getTime() : Number(genesisRows[0].createdAt))
    : null;
  const requestKeys = new Set(
    (await db.select({ idempotencyKey: schema.executionRequests.idempotencyKey }).from(schema.executionRequests))
      .map((r) => r.idempotencyKey),
  );
  const outboxPos = new Set(outbox.map((o) => `${o.server}:${o.positionId}`));

  const checkBalance = (
    server: "forex" | "meme",
    entity: string,
    acct: { startingBalance: number; balance: number } | undefined,
    closed: { pnl: number }[],
    hasActivity: boolean,
  ): BalanceCheck => {
    if (!acct) {
      // §15 T3 (R-14-05, conditional closure): a missing account row
      // is CRITICAL when the server has activity that needed the row
      // (open/closed positions or settlement outbox rows) — the
      // settlement credit then lands nowhere while the settlement
      // "succeeds", and entries must not keep building on a book with
      // no balance to verify against. It stays a WARNING on a server
      // with no positions and no settlements at all, where the row is
      // legitimately unseeded (ensureAccount seeds it on first use).
      // This answers the §14 T4 rationale for leaving it warning-only:
      // the legitimately-missing case is exactly the no-activity case.
      const severity = hasActivity ? "critical" as const : "warning" as const;
      discrepancies.push({ severity, code: "account-row-missing", server, entity, entityId: 1, detail: `${entity} row id 1 is missing — the ${server} balance cannot be verified against settlements${hasActivity ? " (positions/settlements exist on this server, so the row is not legitimately unseeded)" : ""}` });
      // (Merged §15: T4 escalated this to unconditional critical; the
      // conditional form above is kept because it preserves T4's
      // behaviour exactly where it matters — activity present →
      // critical, entries blocked, settlement refused pre-mutation —
      // while a legitimately unseeded row on a server with no
      // positions and no settlements stays a warning, so a missing
      // meme row cannot block forex entries on a forex-only book.)
      return { checked: false, stored: null, expected: null, ok: false };
    }
    const closedPnl = round2(closed.reduce((s, p) => s + p.pnl, 0));
    const expected = round2(acct.startingBalance + closedPnl);
    const ok = Math.abs(acct.balance - expected) <= BALANCE_TOLERANCE_USD;
    if (!ok) {
      discrepancies.push({ severity: "critical", code: "balance-mismatch", server, entity, entityId: 1, detail: `${server} stored balance ${acct.balance} but starting balance ${acct.startingBalance} + SUM(closed P&L) ${closedPnl} = ${expected} — difference ${round2(acct.balance - expected)} (a double credit, a missed credit, or a tampered balance)` });
    }
    return { checked: true, stored: acct.balance, expected, ok };
  };
  const forexBal = checkBalance("forex", "account", forexAcctRows[0], forex.filter((p) => p.status === "closed"), forex.length > 0 || outbox.some((o) => o.server === "forex"));
  const memeBal = checkBalance("meme", "meme_account", memeAcctRows[0], meme.filter((p) => p.status === "closed"), meme.length > 0 || outbox.some((o) => o.server === "meme"));

  // §28 legacy fix (staging-rehearsal defect): migration 0016 backfills
  // idempotency_key='legacy-<server>-<id>' on every pre-existing
  // position, so on a genuinely migrated DB legacy closed rows carry a
  // NON-empty key and the empty-key test below judged every one of
  // them critical — entries/kill-release bricked permanently. The
  // exemption is bound to the exact shape 0016 produced, so merely
  // labelling a NEW position 'legacy-forex-<id>' does not evade the
  // check. Genuine legacy requires ALL of:
  //  - key exactly 'legacy-<server>-<id>' (server and id must match);
  //  - decision_id NULL and origin 'council' (0016 added both columns:
  //    decision_id NULL, origin blanket default 'council');
  //  - no 0017 provenance (requested_risk_usd / price_source NULL —
  //    added by 0017 with no backfill; executeEntry populates them);
  //  - opened_at and closed_at at or before the 0016 genesis audit
  //    row (the migration epoch; absent genesis => no exemption);
  //  - no execution_requests row under that key, no position_opened /
  //    position_settled audit event, and no settlement_outbox row —
  //    a row that went through the post-0016 entry/settle paths
  //    leaves at least one of those records.
  // Residual: a direct DB writer who backdates a forged row to before
  // the epoch and leaves no provenance records is indistinguishable
  // from genuine legacy history — the same residual the pre-existing
  // empty-key exemption already carries. This fix does not widen it
  // to any application-path caller: executeEntry/settle always leave
  // request/audit/outbox records and current timestamps.
  type SettlementRow = {
    id: number; status: string; settlementId: string | null; idempotencyKey: string;
    pnl: number; closePrice: number | null; closedAt: Date | null; openedAt: Date;
    decisionId: number | null; origin: string;
    requestedRiskUsd: number | null; priceSource: string | null;
  };
  const isGenuineLegacy = (server: "forex" | "meme", entity: string, p: SettlementRow): boolean =>
    p.idempotencyKey === `legacy-${server}-${p.id}`
    && p.decisionId == null
    && p.origin === "council"
    && p.requestedRiskUsd == null
    && p.priceSource == null
    && migrationEpochMs != null
    && p.openedAt.getTime() <= migrationEpochMs
    && p.closedAt != null && p.closedAt.getTime() <= migrationEpochMs
    && !requestKeys.has(p.idempotencyKey)
    && !lifecycleEventPos.has(`${entity}:${p.id}`)
    && !outboxPos.has(`${server}:${p.id}`);

  const checkSettlements = (
    server: "forex" | "meme",
    entity: string,
    rows: SettlementRow[],
  ) => {
    const closed = rows.filter((p) => p.status === "closed");
    for (const p of closed) {
      if (p.settlementId == null) {
        // Pre-remediation rows (opened before T-03, closed before T-04)
        // carry no settlement_id; their P&L is still counted in the
        // balance recompute above. Two legacy shapes: key '' (seeded
        // pre-0016 shape / 13C-23) and the 0016-backfilled
        // 'legacy-<server>-<id>' key bound by isGenuineLegacy. Any
        // other keyed row closed without a settlement_id is a genuine
        // inconsistency.
        if (!p.idempotencyKey || isGenuineLegacy(server, entity, p)) {
          discrepancies.push({ severity: "warning", code: "legacy-closed-no-settlement", server, entity, entityId: p.id, detail: `${entity} id ${p.id} closed before the settlement ledger existed (no settlement_id) — P&L still counted in the balance recompute` });
        } else {
          discrepancies.push({ severity: "critical", code: "settlement-id-missing", server, entity, entityId: p.id, detail: `${entity} id ${p.id} is closed but carries no settlement_id — its settlement cannot be proven exactly-once` });
        }
        continue;
      }
      const ob = outbox.filter((o) => o.settlementId === p.settlementId);
      if (ob.length === 0) {
        discrepancies.push({ severity: "critical", code: "settlement-outbox-missing", server, entity, entityId: p.id, detail: `${entity} id ${p.id} is closed under settlement_id ${p.settlementId} but no settlement_outbox row exists for it` });
      } else {
        const o = ob[0]!;
        const mism: string[] = [];
        if (o.positionId !== p.id) mism.push(`outbox position_id ${o.positionId} vs position ${p.id}`);
        if (o.server !== server) mism.push(`outbox server ${o.server} vs ${server}`);
        if (Math.abs(o.pnl - p.pnl) > BALANCE_TOLERANCE_USD) mism.push(`outbox pnl ${o.pnl} vs position ${p.pnl}`);
        if (o.closePrice != null && p.closePrice != null && Math.abs(o.closePrice - p.closePrice) > POSITION_FIELD_PRICE_TOLERANCE) mism.push(`outbox close_price ${o.closePrice} vs position ${p.closePrice}`);
        for (const m of mism) {
          discrepancies.push({ severity: "critical", code: "settlement-record-mismatch", server, entity, entityId: p.id, detail: `${entity} id ${p.id} settlement ${p.settlementId}: ${m}` });
        }
      }
      if (p.closePrice == null || p.closedAt == null) {
        discrepancies.push({ severity: "critical", code: "closed-position-incomplete", server, entity, entityId: p.id, detail: `${entity} id ${p.id} is closed but has no close price / close time — its settlement cannot be verified` });
      }
    }
    const bySid = new Map<string, number[]>();
    for (const p of closed) {
      if (!p.settlementId) continue;
      const ids = bySid.get(p.settlementId) ?? [];
      ids.push(p.id);
      bySid.set(p.settlementId, ids);
    }
    for (const [sid, ids] of bySid) {
      if (ids.length > 1) {
        discrepancies.push({ severity: "critical", code: "settlement-id-reused", server, entity, entityId: sid, detail: `settlement_id ${sid} is carried by ${ids.length} closed positions (ids ${ids.join(", ")}) — each settled position must have exactly one settlement_id` });
      }
    }
  };
  checkSettlements("forex", "positions", forex);
  checkSettlements("meme", "meme_positions", meme);

  // Outbox rows whose position row does not exist at all, or whose
  // position carries a DIFFERENT settlement_id (§14 T4: a phantom
  // outbox row — same position, different settlement_id — previously
  // passed this loop, which only checked that the position exists).
  for (const o of outbox) {
    const srv = o.server === "meme" ? "meme" : "forex";
    const rows = srv === "forex" ? forex : meme;
    const pos = rows.find((p) => p.id === o.positionId);
    if (!pos) {
      const entity = srv === "forex" ? "positions" : "meme_positions";
      if (explainedByReset(archives, srv, o.createdAt, openedSeqByPos.get(`${entity}:${o.positionId}`))) {
        discrepancies.push({ severity: "warning", code: "settlement-orphaned-by-reset", server: srv, entity, entityId: o.positionId, detail: `settlement_outbox ${o.settlementId} points at missing ${entity} id ${o.positionId}, but a ${srv} account reset after the settlement was created may have deleted the position` });
      } else {
        discrepancies.push({ severity: "critical", code: "settlement-without-position", server: srv, entity, entityId: o.positionId, detail: `settlement_outbox ${o.settlementId} (pnl ${o.pnl}) points at missing ${entity} id ${o.positionId} — a settlement with no position, with no reset to explain it` });
      }
      continue;
    }
    if (pos.settlementId !== o.settlementId) {
      const entity = srv === "forex" ? "positions" : "meme_positions";
      discrepancies.push({ severity: "critical", code: "settlement-outbox-mismatch", server: srv, entity, entityId: o.positionId, detail: `settlement_outbox ${o.settlementId} (pnl ${o.pnl}) points at ${entity} id ${o.positionId}, but that position carries settlement_id ${pos.settlementId ?? "none"} (status ${pos.status}) — the outbox row claims a settlement the position does not carry` });
    }
  }
  return { discrepancies, balances: { forex: forexBal, meme: memeBal } };
}

/** Full audit verification: the in-DB hash chain walk plus, when a
 * store is supplied, verification against the external anchor head.
 * The chain walk cannot see tail truncation (a truncated chain still
 * verifies); only the anchor sees it. */
export type AuditIntegrity = {
  discrepancies: Discrepancy[];
  chainOk: boolean;
  brokenAtSeq: number | null;
  anchor: "ok" | "unanchored" | "failed" | "empty" | "not-checked";
  anchoredSeq: number | null;
  currentSeq: number | null;
  anchorDetail: string | null;
};

export async function verifyAuditIntegrity(db: Db, store?: AuditAnchorStore): Promise<AuditIntegrity> {
  const discrepancies: Discrepancy[] = [];
  const rows = await db.select().from(schema.auditEvents).orderBy(schema.auditEvents.seq);
  let chainOk = true;
  let brokenAtSeq: number | null = null;
  let anchor: AuditIntegrity["anchor"] = rows.length === 0 ? "empty" : "not-checked";
  let anchoredSeq: number | null = null;
  let currentSeq: number | null = null;
  let anchorDetail: string | null = rows.length === 0 ? "audit log is empty — nothing to anchor yet" : null;
  if (rows.length === 0) {
    chainOk = false;
    discrepancies.push({ severity: "critical", code: "audit-log-empty", server: "shared", entity: "audit_events", entityId: null, detail: "audit log is empty — the genesis row (seq 1) is missing" });
  } else {
    brokenAtSeq = chainBreakSeq(rows);
    if (brokenAtSeq != null) {
      chainOk = false;
      discrepancies.push({ severity: "critical", code: "audit-chain-broken", server: "shared", entity: "audit_events", entityId: brokenAtSeq, detail: `audit hash chain breaks at seq ${brokenAtSeq} — a row was modified or removed mid-chain` });
    }
  }
  if (store) {
    // An anchor-store outage (corrupt/missing file) is a verification
    // result, not an exception that aborts the whole reconciliation:
    // callers (getHealth, the entry gate) must still get a report
    // they can act on, fail-closed. The legacy getHealth flow
    // distinguishes this as auditAnchor "error" via verifyAnchorStatus;
    // here it is a Critical discrepancy so entries stay blocked.
    let v: AnchorVerification;
    try {
      v = await verifyAuditAgainstAnchor(db, store);
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      anchor = "failed";
      anchorDetail = `audit anchor store unavailable: ${msg}`;
      discrepancies.push({ severity: "critical", code: "audit-anchor-store-unavailable", server: "shared", entity: "audit_events", entityId: null, detail: anchorDetail });
      return { discrepancies, chainOk, brokenAtSeq, anchor, anchoredSeq, currentSeq, anchorDetail };
    }
    if (v.ok) {
      anchor = "ok";
      anchoredSeq = v.anchoredSeq;
      currentSeq = v.currentSeq;
      // §16 Task C (O-1): a gap of exactly 1 on a PERSISTENT store is
      // now a WARNING, not silence. It used to produce no discrepancy
      // at all — a stranded event (crash in the commit→anchor window)
      // and a single forged event are indistinguishable on this log,
      // and the old silence meant neither was ever surfaced until the
      // next write or health read happened to advance over it. The
      // warning names the unanchored seq and its hash so an owner can
      // check it against an out-of-band record; it does NOT block
      // entries (a warning never does — the next guarded write or a
      // startup reconciliation heals a genuine crash-stranded event,
      // and blocking on every transient 1-event gap would false-
      // positive on every concurrent write). A gap of 0 produces no
      // warning; a gap >1 is Critical audit-anchor-gap (below).
      if (store.persistent && v.currentSeq - v.anchoredSeq === MAX_UNANCHORED_EVENTS) {
        const tailRows = await db
          .select({ seq: schema.auditEvents.seq, hash: schema.auditEvents.hash, action: schema.auditEvents.action })
          .from(schema.auditEvents)
          .where(sql`${schema.auditEvents.seq} = ${v.currentSeq}`)
          .limit(1);
        const tail = tailRows[0];
        discrepancies.push({
          severity: "warning",
          code: "audit-anchor-unanchored-tail",
          server: "shared",
          entity: "audit_events",
          entityId: v.currentSeq,
          detail: `1 audit event sits above the anchored head (anchor seq ${v.anchoredSeq}, log seq ${v.currentSeq}) without an anchor advance${tail ? ` — unanchored event seq ${tail.seq} (${tail.action}, hash ${tail.hash})` : ""}; consistent with a crash in the commit→anchor window (O-1) OR a single foreign event, which are indistinguishable on this log — the next guarded write or startup reconciliation advances the anchor over it`,
        });
      }
      // §15 Task 4 — anchor-advance gap. The anchor verifies (the
      // anchored row's hash matches and the chain is intact), but MORE
      // than MAX_UNANCHORED_EVENTS events sit above the anchored head.
      // Every legitimate write advances the anchor synchronously, so
      // at most one event can be unanchored (the O-1 crash window).
      // A larger gap means events reached the log without an anchor
      // advance — direct-SQL writes bypassing `writeAuditEvent`, or
      // hash-correct forgeries appended after the anchor — and the
      // next advance would BLESS them by moving the anchor past them.
      // Critical: entries block until the owner investigates and
      // re-anchors explicitly. The check applies ONLY when the store
      // is persistent: an in-memory store is never advanced by the
      // write path, so gaps of any size are normal there (and the
      // §14 FG-07 stale-anchor residual stands for unarmed stores).
      // A gap of exactly 1 stays an accepted residual (single-event
      // forgery indistinguishable from the O-1 crash window).
      if (store.persistent && v.currentSeq - v.anchoredSeq > MAX_UNANCHORED_EVENTS) {
        discrepancies.push({
          severity: "critical",
          code: "audit-anchor-gap",
          server: "shared",
          entity: "audit_events",
          entityId: v.anchoredSeq,
          detail: `${v.currentSeq - v.anchoredSeq} audit event(s) sit above the anchored head (anchor seq ${v.anchoredSeq}, log seq ${v.currentSeq}) without an anchor advance — at most ${MAX_UNANCHORED_EVENTS} can be explained by a crash in the commit→anchor window; the rest arrived outside the guarded write path (direct-SQL writes or appended forgeries) and must not be blessed by advancing the anchor`,
        });
      }
    } else if (v.reason === "no-anchor-recorded") {
      anchor = rows.length === 0 ? "empty" : "unanchored";
      anchorDetail = v.detail;
      if (rows.length > 0) {
        discrepancies.push({ severity: "warning", code: "audit-anchor-unestablished", server: "shared", entity: "audit_events", entityId: null, detail: v.detail });
      }
    } else {
      anchor = "failed";
      anchoredSeq = v.anchoredSeq ?? null;
      currentSeq = v.currentSeq ?? null;
      anchorDetail = v.detail;
      discrepancies.push({ severity: "critical", code: "audit-anchor-failed", server: "shared", entity: "audit_events", entityId: v.anchoredSeq ?? null, detail: v.detail });
    }
  }
  return { discrepancies, chainOk, brokenAtSeq, anchor, anchoredSeq, currentSeq, anchorDetail };
}

/** The single source of truth for "is the book intact". Runs every
 * independent check (ledgers, triggers, positions, balances,
 * settlements, audit) and returns one report. `report.ok === false`
 * means at least one Critical discrepancy: getHealth surfaces it and
 * the executeEntry gate refuses new entries. Read-only: it never
 * writes, repairs, or re-anchors anything. */
export async function verifyFullIntegrity(db: Db, opts: { anchorStore?: AuditAnchorStore } = {}): Promise<IntegrityReport> {
  const discrepancies: Discrepancy[] = [];

  const ledgers = await verifyLedgerConsistency(db);
  let currencyMismatches = 0;
  let aggregateMismatches = 0;
  for (const m of ledgers.mismatches) {
    if (m.table === "currency_exposure_ledger") currencyMismatches++;
    else aggregateMismatches++;
    const code = m.table === "ledger_permit" ? "ledger-permit-flag" : m.field === "row" ? "ledger-row-missing" : "ledger-mismatch";
    discrepancies.push({ severity: "critical", code, server: "shared", entity: m.table, entityId: m.key, detail: `${m.table} ${m.key} ${m.field}: stored ${m.stored}, recomputed ${m.expected}` });
  }

  const triggers = await checkTriggerInventory(db);
  for (const t of triggers.missing) {
    discrepancies.push({ severity: "critical", code: "trigger-missing", server: "shared", entity: "sqlite_master", entityId: t, detail: `guard/maintenance trigger ${t} is missing — the protection it provided is gone` });
  }
  for (const t of triggers.tampered) {
    discrepancies.push({ severity: "critical", code: "trigger-tampered", server: "shared", entity: "sqlite_master", entityId: t, detail: `guard/maintenance trigger ${t} is present but its stored body does not match the migration-file body (SHA-256 mismatch under the Section 16 normalisation) — the trigger was replaced, possibly with a permissive one that no longer enforces the guard` });
  }
  for (const t of triggers.extra) {
    discrepancies.push({ severity: "warning", code: "trigger-extra", server: "shared", entity: "sqlite_master", entityId: t, detail: `unexpected trigger ${t} present — not in the expected set; verify it is legitimate` });
  }

  const indexes = await checkIndexInventory(db);
  for (const t of indexes.missing) {
    discrepancies.push({ severity: "critical", code: "unique-index-missing", server: "shared", entity: "sqlite_master", entityId: t, detail: `unique index ${t} is missing — the invariant it enforced (one open position per asset+direction, one row per idempotency key / decision / audit seq) is no longer enforced` });
  }

  // §23 freeze authority (FZ-1–FZ-3, migration 0029). Server "shared":
  // a corrupt freeze table cannot be scoped to one server, so a
  // failure here blocks entries on BOTH servers via
  // checkEntryIntegrityGate. A missing freeze_state table (pre-0029
  // database) is Critical (D-6): a missing protection table blocks
  // protected operations, it never silently permits them.
  {
    try {
      const freezeRows = await db.select().from(schema.freezeState);
      let freezeValid = true;
      let freezeSnap: ReturnType<typeof validateFreezeRows> | null = null;
      try {
        freezeSnap = validateFreezeRows(freezeRows as unknown as Record<string, unknown>[]);
      } catch (e) {
        freezeValid = false;
        discrepancies.push({ severity: "critical", code: "freeze-state-invalid", server: "shared", entity: "freeze_state", entityId: null, detail: `freeze state failed validation (FZ-1): ${e instanceof Error ? e.message : String(e)}` });
      }
      if (freezeValid) {
        const transitions = await db.select().from(schema.freezeTransitions);
        // FZ-2 (§24 R6-1): FULL ledger replay, not just the latest
        // transition per scope. The §23 latest-only check could not
        // see a version-chain gap (e.g. a genuine re-engage built on
        // a forged version — the R6-3 laundering shape) and could not
        // see a missing/duplicated/reordered/altered transition whose
        // latest row still agreed with the state. The replay is the
        // same pure function the enforcement read uses, so health and
        // enforcement now agree; a discrepancy here is Critical and
        // blocks entries on both servers via checkEntryIntegrityGate.
        const snap = freezeSnap!;
        let committedIntentIds: Set<string> | null = null;
        try {
          const intentRows = await db.select({ operationId: schema.operationIntents.operationId, state: schema.operationIntents.state }).from(schema.operationIntents);
          committedIntentIds = new Set(intentRows.filter((r) => r.state === "committed").map((r) => r.operationId));
        } catch {
          // The intent table is unreadable: skip the intent cross-check
          // rather than failing the whole freeze block (the state /
          // ledger checks below still run).
          committedIntentIds = null;
        }
        const ledgerTransitions: FreezeLedgerTransition[] = transitions.map((t) => ({
          id: t.id,
          transitionId: t.transitionId,
          scope: t.scope as "global" | "forex" | "meme",
          prevActive: t.prevActive,
          newActive: t.newActive,
          prevVersion: t.prevVersion,
          newVersion: t.newVersion,
          operationId: t.operationId,
          result: t.result,
          createdAt: t.createdAt instanceof Date ? t.createdAt.getTime() : (t.createdAt as unknown as number),
        }));
        for (const detail of replayFreezeLedger(snap, ledgerTransitions, committedIntentIds, ["global", "forex", "meme"])) {
          discrepancies.push({ severity: "critical", code: "freeze-state-mismatch", server: "shared", entity: "freeze_state", entityId: null, detail: `freeze state disagrees with the transition ledger (FZ-2): ${detail}` });
        }
        // FZ-3: every accepted transition must have a matching
        // audit_events row (event_id = transition_id), unless its audit
        // event is durably queued in the emergency outbox (pending).
        const auditIds = new Set(
          (await db.select({ eventId: schema.auditEvents.eventId }).from(schema.auditEvents)).map((r) => r.eventId),
        );
        const outboxed = new Set(
          (await db.select({ eventId: schema.emergencyOutbox.eventId }).from(schema.emergencyOutbox).where(eq(schema.emergencyOutbox.status, "pending"))).map((r) => r.eventId),
        );
        for (const t of transitions) {
          if (t.result !== "accepted") continue;
          if (!auditIds.has(t.transitionId) && !outboxed.has(t.transitionId)) {
            discrepancies.push({ severity: "critical", code: "freeze-audit-gap", server: "shared", entity: "freeze_transitions", entityId: t.transitionId, detail: `accepted freeze transition ${t.transitionId} (scope ${t.scope}) has no audit_events row and no pending emergency-outbox row (FZ-3)` });
          }
        }
      }
    } catch (e) {
      const msg = e instanceof Error ? e.message : String(e);
      // Drizzle wraps the libsql error ("Failed query: select ...") and
      // hides the "no such table" text in .cause — test both, or the
      // freeze-table-missing code is unreachable (found by the §23
      // suite, S23-10b: the wrapped message never matches).
      const causeMsg = e instanceof Error && (e as { cause?: unknown }).cause instanceof Error ? (e as { cause: Error }).cause.message : "";
      if (/no such table/i.test(`${msg} ${causeMsg}`)) {
        discrepancies.push({ severity: "critical", code: "freeze-table-missing", server: "shared", entity: "freeze_state", entityId: null, detail: `freeze_state table missing — migration 0029 not applied (FZ-1/D-6): ${msg}` });
      } else {
        discrepancies.push({ severity: "critical", code: "freeze-check-failed", server: "shared", entity: "freeze_state", entityId: null, detail: `freeze integrity check itself failed: ${msg}` });
      }
    }
  }

  const pos = await verifyPositionIntegrity(db);
  const positionDiscrepancies = pos.discrepancies.length;
  discrepancies.push(...pos.discrepancies);

  const bals = await verifyBalancesAndSettlements(db);
  const balanceDiscrepancies = bals.discrepancies.filter((d) => d.code === "balance-mismatch" || d.code === "account-row-missing").length;
  const settlementDiscrepancies = bals.discrepancies.length - balanceDiscrepancies;
  discrepancies.push(...bals.discrepancies);

  // §15 merged (T3 R-14-04 + T4): a reset archived but never completed
  // (crash between the archive write and the deletes) is critical.
  // Both detectors run: verifyResetCompletion (critical
  // reset-incomplete, count-based explanation) and verifyResetArchives
  // (critical reset-archive-without-completion, seq-based ordering so
  // two rows created in the same millisecond cannot mis-explain).
  // A phantom reset therefore reports both codes; either alone is
  // enough to block entries.
  const resetsCompletion = await verifyResetCompletion(db);
  discrepancies.push(...resetsCompletion.discrepancies);

  const audit = await verifyAuditIntegrity(db, opts.anchorStore);
  discrepancies.push(...audit.discrepancies);

  const resetsArchives = await verifyResetArchives(db);
  const resetDiscrepancies = resetsCompletion.discrepancies.length + resetsArchives.discrepancies.length;
  discrepancies.push(...resetsArchives.discrepancies);

  const criticalCount = discrepancies.filter((d) => d.severity === "critical").length;
  const warningCount = discrepancies.filter((d) => d.severity === "warning").length;
  return {
    ok: criticalCount === 0,
    entriesBlocked: criticalCount !== 0,
    criticalCount,
    warningCount,
    ledgersOk: ledgers.ok,
    ledgerMismatches: ledgers.mismatches.length,
    currencyMismatches,
    aggregateMismatches,
    triggersOk: triggers.ok,
    missingTriggers: triggers.missing,
    tamperedTriggers: triggers.tampered,
    extraTriggers: triggers.extra,
    indexesOk: indexes.ok,
    missingIndexes: indexes.missing,
    auditChainOk: audit.chainOk,
    brokenAtSeq: audit.brokenAtSeq,
    auditAnchor: audit.anchor,
    auditAnchoredSeq: audit.anchoredSeq,
    auditCurrentSeq: audit.currentSeq,
    auditAnchorDetail: audit.anchorDetail,
    balances: bals.balances,
    positionDiscrepancies,
    settlementDiscrepancies,
    balanceDiscrepancies,
    resetDiscrepancies,
    discrepancies,
  };
}
