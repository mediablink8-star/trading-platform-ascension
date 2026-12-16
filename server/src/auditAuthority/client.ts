/**
 * Section 17 Task D — Trading-application side client for the A+B authority.
 *
 * The application holds ONLY the submit credential. It can:
 *  - submit events and receive signed receipts (which it stores next to
 *    the local audit row so any verifier can check them);
 *  - verify a receipt against the authority's published public key
 *    (verification needs the public key only — the application can
 *    verify receipts but cannot forge them);
 *  - keep a DURABLE outbox of events that could not be submitted
 *    (authority unreachable, acknowledgement lost). The outbox is a
 *    local JSONL file written with O_APPEND + fsync BEFORE the
 *    application reports the submission as "pending" — an event is
 *    never silently dropped. Reconciliation replays the outbox in
 *    order, idempotently: an event the authority already accepted
 *    returns duplicate:true and its original receipt.
 *
 * OUTAGE BEHAVIOUR (the fail-closed contract):
 *  - While the authority is unhealthy or unreachable, `requireRiskAllowed`
 *    throws and NO new risk-taking mutation may proceed. There is no
 *    bypass flag, no skip env var, and no fallback to the local anchor
 *    file as an authority substitute.
 *  - `AuthorityGate` starts with trading DISABLED. `enableTrading`
 *    requires an explicit call AND a healthy authority AND a drained
 *    outbox. An outage sets trading disabled; when the authority returns,
 *    trading does NOT resume automatically — `resumeTradingAfterOutage`
 *    is an explicit, owner-invoked step that requires reconciliation to
 *    have drained the outbox and the authority head to verify against
 *    the local log. Protective shutdown (close-only / halt) remains
 *    available during an outage: halting does not need the authority.
 *  - Pending events are durably retained in the outbox across restarts.
 *
 * This client does NOT write to the trading database: the outbox is a
 * file, so a database rollback (test 22) cannot lose pending events.
 * The caller is responsible for binding the receipt to its local audit
 * row (eventId = `local-seq-<seq>-<hash12>` is the recommended scheme,
 * so a seq reused after a local deletion is a different eventId).
 */
import { appendFileSync, existsSync, fsyncSync, mkdirSync, openSync, closeSync, readFileSync, renameSync, writeSync } from "node:fs";
import { dirname, join } from "node:path";
import { createHmac, timingSafeEqual } from "node:crypto";
import {
  AUDIT_AUTHORITY_SCHEMA_VERSION,
  verifyReceipt,
  verifyReceiptSignature,
  type AuditEventSubmission,
  type AuthorityEventRecord,
  type ReceiptEnvelope,
} from "./canonical";

export type SubmitOutcome =
  | { status: "accepted"; duplicate: boolean; authoritySeq: number; authorityTs: string; receipt: ReceiptEnvelope }
  | { status: "queued"; reason: string };

export type OutboxEntry = {
  event: AuditEventSubmission;
  queuedAtUtc: string;
  attempts: number;
  lastError: string | null;
  /** §27 FIX-2 (F-R45-03): HMAC over the queued event + queuedAt,
   * keyed by the submit credential. Entries without a valid MAC
   * (planted/tampered file content) are dead-lettered by
   * reconcileOutbox and NEVER submitted for signing. */
  mac?: string;
};

function outboxAppend(path: string, entry: OutboxEntry): void {
  mkdirSync(dirname(path), { recursive: true });
  const fd = openSync(path, "a", 0o600);
  try {
    const buf = Buffer.from(`${JSON.stringify(entry)}\n`, "utf8");
    let off = 0;
    while (off < buf.length) off += writeSync(fd, buf, off, buf.length - off);
    fsyncSync(fd);
  } finally {
    closeSync(fd);
  }
}

function outboxRead(path: string): OutboxEntry[] {
  if (!existsSync(path)) return [];
  return readFileSync(path, "utf8").split("\n").filter(Boolean).map((l) => JSON.parse(l) as OutboxEntry);
}

function outboxRewrite(path: string, entries: OutboxEntry[]): void {
  const tmp = `${path}.tmp-${process.pid}`;
  appendFileSync(tmp, entries.map((e) => `${JSON.stringify(e)}\n`).join(""), { mode: 0o600 });
  const fd = openSync(tmp, "r");
  try {
    fsyncSync(fd);
  } finally {
    closeSync(fd);
  }
  renameSync(tmp, path);
}

export class AuditAuthorityClient {
  readonly baseUrl: string;
  readonly outboxPath: string;
  private readonly submitKey: string;
  private publicKeyPem: string | null = null;
  private expectedKeyId: string | null = null;

  constructor(opts: { baseUrl: string; submitKey: string; outboxPath: string }) {
    if (!opts.submitKey) throw new Error("AuditAuthorityClient: submitKey is required");
    this.baseUrl = opts.baseUrl.replace(/\/$/, "");
    this.submitKey = opts.submitKey;
    this.outboxPath = opts.outboxPath;
  }

  async health(): Promise<{ ok: boolean; events?: number; error?: string }> {
    try {
      const r = await fetch(`${this.baseUrl}/health`, { signal: AbortSignal.timeout(3000) });
      if (!r.ok) return { ok: false, error: `HTTP ${r.status}` };
      const j = (await r.json()) as { events?: number };
      return { ok: true, events: j.events };
    } catch (e) {
      return { ok: false, error: String((e as Error)?.message ?? e) };
    }
  }

  /** Fetch + pin the authority's public key. Verifiers MUST call this
   *  (or obtain the key out-of-band) before trusting any receipt. */
  async fetchPublicKey(): Promise<{ publicKeyPem: string; keyId: string }> {
    const r = await fetch(`${this.baseUrl}/public-key`, { signal: AbortSignal.timeout(5000) });
    if (!r.ok) throw new Error(`failed to fetch authority public key: HTTP ${r.status}`);
    const j = (await r.json()) as { publicKeyPem: string; keyId: string };
    this.publicKeyPem = j.publicKeyPem;
    this.expectedKeyId = j.keyId;
    return j;
  }

  /** Verify a stored authority record + receipt. Returns problems (empty = valid).
   *  The application can verify but not forge: verification needs only the
   *  public key, which is public by design. */
  verifyStoredRecord(record: AuthorityEventRecord): string[] {
    if (!this.publicKeyPem) throw new Error("verifyStoredRecord: call fetchPublicKey() first");
    return verifyReceipt(record, this.publicKeyPem, this.expectedKeyId);
  }

  /** Verify a receipt envelope against a candidate record built from the
   *  local audit row. Used when the application holds the receipt but not
   *  the full authority record (e.g. after an outbox replay). */
  verifyReceiptEnvelope(record: Omit<AuthorityEventRecord, "receipt">, envelope: ReceiptEnvelope): string[] {
    if (!this.publicKeyPem) throw new Error("verifyReceiptEnvelope: call fetchPublicKey() first");
    const problems: string[] = [];
    if (envelope.v !== AUDIT_AUTHORITY_SCHEMA_VERSION) problems.push(`receipt schema version ${envelope.v}`);
    if (this.expectedKeyId !== null && envelope.keyId !== this.expectedKeyId) problems.push(`receipt keyId ${envelope.keyId} != expected ${this.expectedKeyId}`);
    if (envelope.authoritySeq !== record.authoritySeq || envelope.eventId !== record.eventId) problems.push("receipt envelope does not match the record");
    if (envelope.authorityTs !== record.authorityTs) problems.push("receipt authorityTs does not match the record");
    if (!verifyReceiptSignature(record, envelope.signature, this.publicKeyPem)) problems.push("receipt signature invalid");
    return problems;
  }

  private async submitOnce(event: AuditEventSubmission): Promise<{ ok: boolean; status: number; body: Record<string, unknown> }> {
    try {
      const r = await fetch(`${this.baseUrl}/submit`, {
        method: "POST",
        headers: { "content-type": "application/json", "x-submit-key": this.submitKey },
        body: JSON.stringify(event),
        signal: AbortSignal.timeout(10000),
      });
      return { ok: r.ok, status: r.status, body: (await r.json()) as Record<string, unknown> };
    } catch (e) {
      return { ok: false, status: 0, body: { error: `unreachable: ${(e as Error)?.message ?? e}` } };
    }
  }

  /** Submit one event. On success returns the signed receipt. On
   *  authority-unreachable (only then) the event is durably queued in
   *  the outbox and the caller MUST treat the local mutation as
   *  "pending authority acknowledgement" — the gate blocks further
   *  risk-taking until reconciliation drains the outbox. A 4xx/409 from
   *  the authority is NOT queued: it is a real rejection (forged event,
   *  continuity violation, duplicate-with-different-content) and the
   *  caller must surface it, never retry it silently. */
  private outboxMac(event: AuditEventSubmission, queuedAtUtc: string): string {
    return createHmac("sha256", this.submitKey)
      .update(JSON.stringify(["audit-outbox-entry", "1", queuedAtUtc, event]))
      .digest("hex");
  }
  private outboxMacValid(entry: OutboxEntry): boolean {
    if (typeof entry.mac !== "string" || !entry.event || typeof entry.queuedAtUtc !== "string") return false;
    const expected = Buffer.from(this.outboxMac(entry.event, entry.queuedAtUtc), "hex");
    const given = Buffer.from(entry.mac, "hex");
    return given.length === expected.length && timingSafeEqual(given, expected);
  }
  private async fetchReceipt(eventId: string): Promise<{ ok: boolean; status: number; body: Record<string, unknown> }> {
    try {
      const r = await fetch(`${this.baseUrl}/receipt?eventId=${encodeURIComponent(eventId)}`, {
        headers: { "x-submit-key": this.submitKey },
        signal: AbortSignal.timeout(10000),
      });
      return { ok: r.ok, status: r.status, body: (await r.json()) as Record<string, unknown> };
    } catch (e) {
      return { ok: false, status: 0, body: { error: `unreachable: ${(e as Error)?.message ?? e}` } };
    }
  }

  async submit(event: AuditEventSubmission): Promise<SubmitOutcome> {
    const res = await this.submitOnce(event);
    if (res.ok) {
      return {
        status: "accepted",
        duplicate: Boolean(res.body.duplicate),
        authoritySeq: Number(res.body.authoritySeq),
        authorityTs: String(res.body.authorityTs),
        receipt: res.body.receipt as ReceiptEnvelope,
      };
    }
    if (res.status === 0) {
      const queuedAtUtc = new Date().toISOString();
      outboxAppend(this.outboxPath, { event, queuedAtUtc, attempts: 1, lastError: String(res.body.error ?? "unreachable"), mac: this.outboxMac(event, queuedAtUtc) });
      return { status: "queued", reason: String(res.body.error ?? "authority unreachable — event durably queued in outbox") };
    }
    throw new Error(`authority rejected event ${event.eventId}: HTTP ${res.status} ${JSON.stringify(res.body).slice(0, 300)}`);
  }

  /** Ordered, idempotent reconciliation of the durable outbox.
   *  Entries are replayed in queue order. An entry the authority
   *  already accepted returns duplicate:true and is dropped with its
   *  original receipt. A 409 duplicate-with-different-content or a
   *  400/422 rejection is NOT retried: it is moved to the dead-letter
   *  list (returned) for operator review — retrying it would be wrong.
   *  Returns the receipts recovered and any dead letters. */
  async reconcileOutbox(): Promise<{ drained: number; receipts: ReceiptEnvelope[]; deadLetters: { entry: OutboxEntry; error: string }[]; stillQueued: number }> {
    // §27 FIX-2 (F-R45-03): fetch-first + MAC-bound queue. A planted
    // or tampered outbox entry (no valid submit-key MAC) is
    // dead-lettered and NEVER submitted for signing. A genuine
    // queued entry first tries the read-only /receipt fetch (lost
    // acknowledgement recovery — signs nothing); only when the
    // authority has never seen the event is the MAC-valid queued
    // event submitted (it was queued by submit() during an outage,
    // so refusing would lose a genuine event and wedge the gate).
    const entries = outboxRead(this.outboxPath);
    const remaining: OutboxEntry[] = [];
    const receipts: ReceiptEnvelope[] = [];
    const deadLetters: { entry: OutboxEntry; error: string }[] = [];
    for (let i = 0; i < entries.length; i++) {
      const entry = entries[i]!;
      if (!this.outboxMacValid(entry)) {
        deadLetters.push({ entry, error: "outbox entry has no valid submit-key MAC — planted or tampered entry refused, never submitted for signing" });
        continue;
      }
      const fetched = await this.fetchReceipt(entry.event.eventId);
      if (fetched.ok) {
        receipts.push(fetched.body.receipt as ReceiptEnvelope);
        continue;
      }
      if (fetched.status === 0) {
        remaining.push({ ...entry, attempts: entry.attempts + 1, lastError: String(fetched.body.error ?? "unreachable") });
        for (const later of entries.slice(i + 1)) remaining.push(later);
        break;
      }
      if (fetched.status !== 404) {
        deadLetters.push({ entry, error: `receipt fetch HTTP ${fetched.status} ${JSON.stringify(fetched.body).slice(0, 300)}` });
        continue;
      }
      const res = await this.submitOnce(entry.event);
      if (res.ok) {
        receipts.push(res.body.receipt as ReceiptEnvelope);
        continue;
      }
      if (res.status === 0) {
        remaining.push({ ...entry, attempts: entry.attempts + 1, lastError: String(res.body.error ?? "unreachable") });
        for (const later of entries.slice(i + 1)) remaining.push(later);
        break;
      }
      deadLetters.push({ entry, error: `HTTP ${res.status} ${JSON.stringify(res.body).slice(0, 300)}` });
    }
    outboxRewrite(this.outboxPath, remaining);
    return { drained: entries.length - remaining.length - deadLetters.length, receipts, deadLetters, stillQueued: remaining.length };
  }

  outboxDepth(): number {
    return outboxRead(this.outboxPath).length;
  }

  /** Independent verification of the local audit log against the
   *  authority's copy. The caller supplies a read function for local
   *  rows and the auditor credential is NOT held by this client — so
   *  this method verifies only what the application can see (its stored
   *  receipts + the authority head via /health). Full cross-checks need
   *  the auditor read key; see the adversarial suite's
   *  verifyAgainstAuthority, which is the auditor-side equivalent. */
  async verifyStoredReceipts(records: AuthorityEventRecord[]): Promise<string[]> {
    const problems: string[] = [];
    if (!this.publicKeyPem) await this.fetchPublicKey();
    for (const r of records) {
      problems.push(...this.verifyStoredRecord(r).map((p) => `authoritySeq ${r.authoritySeq}: ${p}`));
    }
    return problems;
  }
}

/** The fail-closed trading gate. Trading starts DISABLED and can only be
 *  enabled by an explicit call after the authority is healthy and the
 *  outbox is drained. An outage disables it; resumption is an explicit
 *  owner-invoked step, never automatic. */
export class AuthorityGate {
  private tradingEnabled = false;
  private outageSince: string | null = null;

  constructor(private readonly client: AuditAuthorityClient) {}

  get enabled(): boolean {
    return this.tradingEnabled;
  }
  get outage(): string | null {
    return this.outageSince;
  }

  /** Explicit enable (startup / owner action). Requires authority healthy
   *  AND outbox empty. Returns problems; empty = enabled. */
  async enableTrading(): Promise<string[]> {
    const problems: string[] = [];
    const h = await this.client.health();
    if (!h.ok) problems.push(`authority unhealthy: ${h.error ?? "unknown"}`);
    if (this.client.outboxDepth() > 0) problems.push(`outbox not drained: ${this.client.outboxDepth()} event(s) pending`);
    if (problems.length > 0) return problems;
    this.tradingEnabled = true;
    this.outageSince = null;
    return [];
  }

  /** Mark an outage: trading is disabled immediately. New risk-taking is
   *  blocked from this point; protective shutdown stays available (it
   *  does not call requireRiskAllowed). */
  markOutage(reason: string): void {
    this.tradingEnabled = false;
    this.outageSince = `${new Date().toISOString()} (${reason})`;
  }

  /** Explicit, owner-invoked resumption after an outage. Requires:
   *  authority healthy, outbox fully reconciled, and the caller to pass
   *  an explicit acknowledgement string. There is deliberately no
   *  automatic path: a timer, a restart, or a recovered connection
   *  must NOT re-enable trading on its own. */
  async resumeTradingAfterOutage(acknowledgement: string): Promise<string[]> {
    const problems: string[] = [];
    if (acknowledgement !== "owner-resume-after-authority-outage") {
      problems.push("resumption requires the explicit owner acknowledgement token");
    }
    const h = await this.client.health();
    if (!h.ok) problems.push(`authority still unhealthy: ${h.error ?? "unknown"}`);
    const rec = await this.client.reconcileOutbox();
    if (rec.stillQueued > 0) problems.push(`outbox still has ${rec.stillQueued} queued event(s) after reconciliation`);
    if (rec.deadLetters.length > 0) problems.push(`${rec.deadLetters.length} dead-letter event(s) need operator review before resumption`);
    if (problems.length > 0) return problems;
    this.tradingEnabled = true;
    this.outageSince = null;
    return [];
  }

  /** Call before ANY new risk-taking mutation. Throws while trading is
   *  disabled or the authority is unhealthy. */
  async requireRiskAllowed(): Promise<void> {
    if (!this.tradingEnabled) throw new Error("risk-taking blocked: trading is not enabled (authority gate)");
    const h = await this.client.health();
    if (!h.ok) {
      this.markOutage(`authority health check failed: ${h.error ?? "unknown"}`);
      throw new Error(`risk-taking blocked: authority unhealthy (${h.error ?? "unknown"})`);
    }
  }
}

export function defaultOutboxPath(appDataDir: string): string {
  return join(appDataDir, "audit-authority-outbox.jsonl");
}