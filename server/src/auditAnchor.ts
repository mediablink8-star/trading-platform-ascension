/**
 * External append-only audit anchor store — Remediation Task 2 (D-7).
 *
 * This module supplies the persistent anchor store that `ledgerVerify.ts`
 * only had as an in-memory reference. The store is a separate append-only
 * file holding one JSON record per anchored head:
 *
 *   {"v":1,"chain":"trading-platform-audit","seq":42,"hash":"<sha256>",
 *    "prevSeq":41,"prevHash":"<sha256>",
 *    "anchoredAtUtc":"2026-12-09T20:00:00.000Z","recordHash":"<sha256>"}
 *
 * Each record carries its own SHA-256 checksum (`recordHash`, computed
 * over the canonical payload without the checksum field) and links to the
 * previous anchor record (prevSeq/prevHash), so the anchor file is itself
 * a hash-linked append-only log. Reads validate every record: JSON shape,
 * checksum, chain identity, strictly increasing seq, and prev linkage.
 *
 * Integrity controls in `FileAuditAnchorStore.putHead` (the writer):
 * - never appends past a corrupt record (a corrupt file throws on read);
 * - refuses to rewind (new seq < last anchored seq);
 * - refuses to re-anchor the same seq with a different hash (a re-anchor
 *   after tampering would destroy the evidence — the stored anchor wins);
 * - same seq + same hash is an idempotent no-op (no duplicate line);
 * - appends with O_APPEND + fsync, file created mode 0600;
 * - once this process has ever seen a record, a later disappearance of
 *   the file is an outage (throws) rather than a silent "no anchor".
 *
 * THREAT MODEL — read this before trusting the store (also documented in
 * evidence/task2-anchor-architecture.md):
 * - STOPS a DB-only attacker: anyone whose reach is SQL against app.db
 *   (dropped guard triggers, forged ledgers, audit UPDATE/DELETE/truncate
 *   via the DB path). Such an attacker cannot touch this file, so tail
 *   truncation, head rewrite, anchored-row deletion and mid-chain tamper
 *   are all detected, and new audit entries are refused while the
 *   verification fails (fail-closed, see `assertAuditAnchorHealthy` in
 *   execution.ts).
 * - DOES NOT STOP anyone with write access to this VM's filesystem: they
 *   can delete or rewrite the anchor file. Deletion while the worker is
 *   alive is caught (outage error above); deletion across a restart is
 *   NOT distinguishable from "never anchored" by the file alone — it is
 *   reported by getHealth as "anchor missing with N entries" and can only
 *   be re-established by an explicit owner re-anchor after a full chain
 *   verify, never silently. A separate file on the same VM is NOT the same
 *   as an external service. Production must supply a store the DB writer
 *   cannot reach at all (separate credentials / volume / host, object
 *   storage with object-lock, or a timestamping service) — that is an
 *   owner/platform decision, still OPEN; see the integration contract in
 *   evidence/task2-anchor-architecture.md.
 * - §14 Task 3 (2026-12-09) closed one hole in the "fail-closed" claim:
 *   `readRecords` used to call `existsSync()` first, which returns false
 *   both when the file is absent AND when a parent directory cannot be
 *   traversed (EACCES) or the path is unusable (ENOTDIR). A worker that
 *   could not REACH the anchor file therefore read it as "no anchor"
 *   (bootstrap) and kept writing audit entries with no anchor at all —
 *   proven by running the worker as UID 65534 against a root-owned
 *   0700 directory (evidence/section14-t3-anchor-boundary.md, P-G2).
 *   `readRecords` now stats the path first: only ENOENT means "absent";
 *   any other stat failure is an outage (AnchorStoreError → the gate
 *   refuses writes). The cross-restart deletion residual above is
 *   unchanged: a genuinely absent file still reads as "no anchor".
 * - §16 Task B (S15-T4-R1, 2026-12-10) closes the truncation hole
 *   above for the file store: every successful `putHead` also writes a
 *   PROVISIONING MARKER (`<path>.provisioned.json`, mode 0600, atomic
 *   tmp+rename+fsync) recording the highest head the store has ever
 *   held (seq, hash, record count, anchor-file SHA-256, checksummed).
 *   `readRecords` then enforces it: an anchor file that is EMPTY,
 *   DELETED, or rolled back below the marker head throws
 *   AnchorStoreError (store-unavailable → Critical
 *   `audit-anchor-store-unavailable`, all protected writes refused)
 *   instead of reading as "never anchored". A marker that is itself
 *   corrupt or unreadable is also an outage, never a silent bootstrap.
 *   The marker lives on the SAME disk, under the SAME UID, as the
 *   anchor file — it is NOT an independent trust boundary and does
 *   NOT close FG-02: an attacker who truncates/deletes BOTH files
 *   together is still indistinguishable from "never provisioned"
 *   (exactly the both-components-rolled-back residual, now with three
 *   components instead of two). What the marker buys, precisely: the
 *   single-file attacks — emptying the anchor file, deleting it
 *   across a restart, replacing it with an older valid prefix — are
 *   now LOUD instead of silent, and recovery requires an explicit
 *   owner act (`recoverTruncatedAnchor`) that records the loss as
 *   evidence. The marker is a lower bound, not an exact head: a crash
 *   between the anchor append and the marker write leaves the marker
 *   one record behind, which is legitimate and tolerated (the next
 *   putHead for the same head refreshes it).
 * - The store never verifies the audit log itself; it only holds the head.
 *   Verification is `verifyAnchorStatus` (anchor) + `verifyAuditChain`
 *   (full hash chain) in the callers.
 *
 * Wiring: `resolveAuditAnchorStore()` reads `AUDIT_ANCHOR_PATH`. When it
 * is set, actions.ts uses the file store and arms the fail-closed write
 * gate; when unset, the in-memory reference store is used exactly as
 * before (mechanism-only, restart re-anchors, gate open — the pre-Task-2
 * behaviour, preserved so existing deployments and tests are unaffected).
 * No schema change is needed: the anchor lives outside the database, so
 * there is no migration for this task.
 */
import { createHash } from "node:crypto";
import { accessSync, closeSync, constants as fsConstants, existsSync, fsyncSync, openSync, readFileSync, renameSync, statSync, unlinkSync, writeSync } from "node:fs";
import { dirname } from "node:path";
import { eq, sql } from "drizzle-orm";
import type { Ctx } from "@hatch/space-sdk";
import * as schema from "./schema";
import {
  InMemoryAuditAnchorStore,
  verifyAuditAgainstAnchor,
  type AnchorFailureReason,
  type AuditAnchorHead,
  type AuditAnchorStore,
} from "./ledgerVerify";

type Db = ReturnType<Ctx["db"]>;

export const ANCHOR_CHAIN_ID = "trading-platform-audit";
const HASH_RE = /^(?:[0-9a-f]{64}|GENESIS)$/;

export class AnchorStoreError extends Error {}
export class AnchorVerificationError extends Error {}

function sha256Hex(input: string): string {
  return createHash("sha256").update(input, "utf8").digest("hex");
}

/** One anchor record. `recordHash` is the SHA-256 of the canonical JSON
 * of the payload object (all fields except `recordHash`, in this order). */
export type AnchorRecord = {
  v: 1;
  chain: string;
  seq: number;
  hash: string;
  prevSeq: number;
  prevHash: string;
  anchoredAtUtc: string;
  recordHash: string;
};

type AnchorPayload = Omit<AnchorRecord, "recordHash">;

function payloadOf(record: AnchorRecord): AnchorPayload {
  return {
    v: record.v,
    chain: record.chain,
    seq: record.seq,
    hash: record.hash,
    prevSeq: record.prevSeq,
    prevHash: record.prevHash,
    anchoredAtUtc: record.anchoredAtUtc,
  };
}

/* ---------------- Provisioning marker (§16 Task B, S15-T4-R1) --------
 * The marker is the store's memory that it was EVER provisioned. The
 * anchor file alone cannot carry that memory: an empty file is
 * byte-identical whether it was never written or truncated after
 * holding records, and a missing file is identical whether it was
 * never created or deleted after holding records. The marker is a
 * second file next to the anchor file:
 *
 *   <anchor-path>.provisioned.json
 *
 *   {"v":1,"chain":"trading-platform-audit","seq":42,"hash":"<sha256>",
 *    "recordCount":12,"anchorFileSha256":"<sha256 of the anchor file>",
 *    "provisionedAtUtc":"2026-12-10T...","recordHash":"<sha256>"}
 *
 * - WHERE IT LIVES: on the same disk, in the same directory, under
 *   the same UID as the anchor file. WHO CAN MODIFY IT: anyone who
 *   can write that directory — exactly the same party that can write
 *   the anchor file itself. It is therefore NOT an independent trust
 *   boundary (see the module header): it stops the attacker who
 *   touches ONLY the anchor file, not one who touches both files.
 * - WRITTEN: only by `FileAuditAnchorStore` itself, under the putHead
 *   lock, after a successful anchor append (atomic tmp+rename+fsync,
 *   mode 0600). No other code writes it; `recoverAnchorFile` rewrites
 *   it as part of an explicit owner recovery. Nothing ever deletes it
 *   except an owner deleting the whole anchor pair by hand.
 * - READ: on every `readRecords`, including cache hits (the marker is
 *   small; the check is cheap). The marker is a LOWER BOUND on the
 *   anchor head: `marker.seq` must be <= the file's last seq, the
 *   hash must agree when the seqs are equal, and `marker.recordCount`
 *   must be <= the file's record count. Anything else means the
 *   anchor file moved backwards relative to a head this store is
 *   known to have held, and `readRecords` throws AnchorStoreError
 *   (fail-closed) rather than returning the smaller state.
 * - A marker file that EXISTS but cannot be read or validated is an
 *   outage (throws), never a silent "never provisioned": its mere
 *   presence proves provisioning was attempted, so ignoring it would
 *   re-introduce the exact hole the marker closes. */
export type ProvisioningMarker = {
  v: 1;
  chain: string;
  seq: number;
  hash: string;
  recordCount: number;
  anchorFileSha256: string;
  provisionedAtUtc: string;
  recordHash: string;
};

type ProvisioningMarkerPayload = Omit<ProvisioningMarker, "recordHash">;

function markerPayloadOf(marker: ProvisioningMarker): ProvisioningMarkerPayload {
  return {
    v: marker.v,
    chain: marker.chain,
    seq: marker.seq,
    hash: marker.hash,
    recordCount: marker.recordCount,
    anchorFileSha256: marker.anchorFileSha256,
    provisionedAtUtc: marker.provisionedAtUtc,
  };
}

export function provisioningMarkerPath(anchorPath: string): string {
  return `${anchorPath}.provisioned.json`;
}

/** Read and validate the provisioning marker, or null when no marker
 * file exists (never provisioned). Throws AnchorStoreError when the
 * marker file exists but is unreadable or invalid — that state is an
 * outage, not a bootstrap (see the header note above). */
export function readProvisioningMarkerFile(anchorPath: string): ProvisioningMarker | null {
  const markerPath = provisioningMarkerPath(anchorPath);
  let st: { size: number };
  try {
    st = statSync(markerPath);
  } catch (e) {
    if ((e as NodeJS.ErrnoException)?.code === "ENOENT") return null;
    throw new AnchorStoreError(
      `cannot stat audit anchor provisioning marker ${markerPath}: ${e instanceof Error ? e.message : String(e)} — refusing to treat the anchor as unprovisioned`,
    );
  }
  void st;
  let text: string;
  try {
    text = readFileSync(markerPath, "utf8");
  } catch (e) {
    throw new AnchorStoreError(
      `cannot read audit anchor provisioning marker ${markerPath}: ${e instanceof Error ? e.message : String(e)} — refusing to treat the anchor as unprovisioned`,
    );
  }
  let parsed: unknown;
  try {
    parsed = JSON.parse(text);
  } catch {
    throw new AnchorStoreError(
      `audit anchor provisioning marker ${markerPath} is not valid JSON — the marker is corrupt, refusing to use the anchor store`,
    );
  }
  const m = parsed as Partial<ProvisioningMarker>;
  const bad = (why: string) =>
    new AnchorStoreError(`audit anchor provisioning marker ${markerPath} is invalid (${why}) — the marker is corrupt, refusing to use the anchor store`);
  if (m.v !== 1) throw bad(`unsupported version ${JSON.stringify(m.v)}`);
  if (m.chain !== ANCHOR_CHAIN_ID) throw bad(`wrong chain ${JSON.stringify(m.chain)}`);
  if (typeof m.seq !== "number" || !Number.isInteger(m.seq) || m.seq < 1) throw bad(`bad seq ${JSON.stringify(m.seq)}`);
  if (typeof m.hash !== "string" || !HASH_RE.test(m.hash)) throw bad("bad hash");
  if (typeof m.recordCount !== "number" || !Number.isInteger(m.recordCount) || m.recordCount < 1) throw bad(`bad recordCount ${JSON.stringify(m.recordCount)}`);
  if (typeof m.anchorFileSha256 !== "string" || !/^[0-9a-f]{64}$/.test(m.anchorFileSha256)) throw bad("bad anchorFileSha256");
  if (typeof m.provisionedAtUtc !== "string" || Number.isNaN(Date.parse(m.provisionedAtUtc))) throw bad("bad provisionedAtUtc");
  if (typeof m.recordHash !== "string" || m.recordHash !== sha256Hex(JSON.stringify(markerPayloadOf(m as ProvisioningMarker)))) {
    throw bad("recordHash checksum mismatch");
  }
  return m as ProvisioningMarker;
}

/** Atomically write the provisioning marker (tmp file + fsync +
 * rename + best-effort directory fsync), mode 0600. Throws
 * AnchorStoreError when the marker cannot be written durably. */
function writeProvisioningMarkerFile(anchorPath: string, head: AuditAnchorHead, recordCount: number): void {
  const markerPath = provisioningMarkerPath(anchorPath);
  let anchorFileSha256: string;
  try {
    anchorFileSha256 = sha256Hex(readFileSync(anchorPath, "utf8"));
  } catch (e) {
    throw new AnchorStoreError(
      `cannot hash audit anchor file ${anchorPath} for its provisioning marker: ${e instanceof Error ? e.message : String(e)}`,
    );
  }
  const payload: ProvisioningMarkerPayload = {
    v: 1,
    chain: ANCHOR_CHAIN_ID,
    seq: head.seq,
    hash: head.hash,
    recordCount,
    anchorFileSha256,
    provisionedAtUtc: new Date().toISOString(),
  };
  const marker: ProvisioningMarker = { ...payload, recordHash: sha256Hex(JSON.stringify(payload)) };
  const tmpPath = `${markerPath}.tmp-${process.pid}`;
  let fd: number;
  try {
    fd = openSync(tmpPath, "w", 0o600);
  } catch (e) {
    throw new AnchorStoreError(
      `cannot create audit anchor provisioning marker ${markerPath}: ${e instanceof Error ? e.message : String(e)}`,
    );
  }
  try {
    writeSync(fd, `${JSON.stringify(marker)}\n`);
    fsyncSync(fd);
  } finally {
    closeSync(fd);
  }
  try {
    renameSync(tmpPath, markerPath);
  } catch (e) {
    try {
      unlinkSync(tmpPath);
    } catch {
      /* best-effort cleanup of the orphaned tmp file */
    }
    throw new AnchorStoreError(
      `cannot install audit anchor provisioning marker ${markerPath}: ${e instanceof Error ? e.message : String(e)}`,
    );
  }
  try {
    const dirFd = openSync(dirname(markerPath), "r");
    try {
      fsyncSync(dirFd);
    } finally {
      closeSync(dirFd);
    }
  } catch {
    /* directory fsync is best-effort on filesystems that reject it */
  }
}

/** Append-only file implementation of `AuditAnchorStore`. One JSON record
 * per line; the file is only ever appended to (O_APPEND) or read — this
 * class has no truncate/overwrite/delete path.
 *
 * §14 T1 — cross-process single-writer guard: `putHead` is a
 * read-compute-append (read the head, compute prev linkage, append).
 * Two writers in different processes could both read the same head and
 * both append, producing two records with the same seq (or a record
 * whose prev linkage points at the wrong predecessor) — a corrupt file
 * that fails closed for EVERY later write until repaired by hand
 * (reproduced 2026-12-09: 6 concurrent `bun -e` writers, "line 15:
 * seq 18 does not increase past 18"). `putHead` therefore serialises
 * across processes with a lock file (`<path>.lock`, O_EXCL, holder PID
 * + timestamp inside): the whole read-compute-append runs under the
 * lock. A lock whose holder is dead, or older than 30s, is stolen; a
 * lock that cannot be acquired within 5s fails closed (no append).
 * Readers (`getHead`/`readRecords`) take no lock: a single small
 * O_APPEND write is atomic w.r.t. concurrent readers.
 *
 * `strict` (Section 14 Task 2): when true the size+mtime read cache is
 * bypassed and the file is re-read from disk on every access. The cache
 * cannot see a replacement that keeps the same size and mtime, so a
 * production store must not trust it — a file replaced mid-run must be
 * detected on the next gate check even when the replacement is crafted
 * to match. `resolveSecurityConfig` sets strict in production mode. */
export class FileAuditAnchorStore implements AuditAnchorStore {
  readonly persistent = true;
  readonly path: string;
  readonly strict: boolean;
  private cache: { size: number; mtimeMs: number; records: AnchorRecord[] } | null = null;
  private everSeenRecords = false;

  private static readonly LOCK_TIMEOUT_MS = 5000;
  private static readonly LOCK_STALE_MS = 30000;
  private static readonly LOCK_UNPARSEABLE_STALE_MS = 5000;

  constructor(path: string, opts: { strict?: boolean } = {}) {
    if (!path || !path.trim()) throw new AnchorStoreError("audit anchor file path is empty");
    this.path = path;
    this.strict = opts.strict ?? false;
  }

  /** Prove the store is appendable RIGHT NOW, without writing anything:
   * opens the file for append and closes it. This catches what a
   * permission-bit check cannot see — and what root bypasses: a
   * read-only mount (EROFS), an immutable file (EPERM), a directory
   * (EISDIR). A missing file probes its parent directory instead
   * (W_OK). Throws AnchorStoreError when the store cannot be appended
   * to; the production gate treats that as fail-closed. */
  probeWritable(): void {
    try {
      if (existsSync(this.path)) {
        const fd = openSync(this.path, "a");
        closeSync(fd);
      } else {
        accessSync(dirname(this.path), fsConstants.W_OK);
      }
    } catch (e) {
      throw new AnchorStoreError(
        `audit anchor file ${this.path} is not writable: ${e instanceof Error ? e.message : String(e)}`,
      );
    }
  }

  private lockPath(): string {
    return `${this.path}.lock`;
  }

  /** Acquire the cross-process putHead lock. Returns the lock token
   * (fd + content) the releaser must match before unlinking, so a
   * stolen/replaced lock is never removed from under its new holder. */
  private acquirePutLock(): { fd: number; token: string } {
    const lockPath = this.lockPath();
    const deadline = Date.now() + FileAuditAnchorStore.LOCK_TIMEOUT_MS;
    for (;;) {
      try {
        const fd = openSync(lockPath, "wx", 0o600);
        const token = `${process.pid}\n${Date.now()}\n`;
        writeSync(fd, token);
        fsyncSync(fd);
        return { fd, token };
      } catch (e) {
        const code = (e as NodeJS.ErrnoException)?.code;
        if (code !== "EEXIST") {
          throw new AnchorStoreError(
            `cannot create audit anchor lock file ${lockPath}: ${e instanceof Error ? e.message : String(e)}`,
          );
        }
        // Lock held by someone else: steal it only if the holder is
        // dead or the lock is stale; otherwise wait and retry.
        let steal = false;
        let content = "";
        try {
          content = readFileSync(lockPath, "utf8");
        } catch {
          content = "";
        }
        const lines = content.split("\n");
        const pid = Number.parseInt(lines[0] ?? "", 10);
        const ts = Number.parseInt(lines[1] ?? "", 10);
        if (Number.isInteger(pid) && pid > 0 && Number.isInteger(ts)) {
          let alive = true;
          try {
            process.kill(pid, 0);
          } catch (err) {
            alive = (err as NodeJS.ErrnoException)?.code !== "ESRCH";
          }
          if (!alive || Date.now() - ts > FileAuditAnchorStore.LOCK_STALE_MS) steal = true;
        } else {
          // Unparseable lock (holder died mid-create, or foreign
          // content): steal only once it has been sitting for a while,
          // so a just-created lock is never yanked from a live writer.
          try {
            const age = Date.now() - statSync(lockPath).mtimeMs;
            if (age > FileAuditAnchorStore.LOCK_UNPARSEABLE_STALE_MS) steal = true;
          } catch {
            steal = true; // lock vanished under us: retry the create.
          }
        }
        if (steal) {
          try {
            unlinkSync(lockPath);
          } catch {
            /* lost the race to another stealer: loop and retry */
          }
          continue;
        }
        if (Date.now() >= deadline) {
          throw new AnchorStoreError(
            `timed out waiting for audit anchor lock ${lockPath} after ${FileAuditAnchorStore.LOCK_TIMEOUT_MS}ms — refusing to append (fail-closed)`,
          );
        }
        Bun.sleepSync(5);
      }
    }
  }

  private releasePutLock(lock: { fd: number; token: string }): void {
    try {
      closeSync(lock.fd);
    } catch {
      /* already closed: still try to remove our lock file */
    }
    try {
      // Remove the lock only if it is still ours: a stealer may have
      // replaced it after we released the name, and unlinking theirs
      // would hand two writers the lock at once.
      if (readFileSync(this.lockPath(), "utf8") === lock.token) unlinkSync(this.lockPath());
    } catch {
      /* lock already gone or unreadable: nothing to release */
    }
  }

  async getHead(): Promise<AuditAnchorHead | null> {
    const records = await this.readRecords();
    const last = records[records.length - 1];
    return last ? { seq: last.seq, hash: last.hash } : null;
  }

  async putHead(head: AuditAnchorHead): Promise<void> {
    // Single-writer guard (§14 T1): the whole read-compute-append is
    // serialised across processes by the lock file, so two concurrent
    // writers can no longer both read the same head and append
    // conflicting records for the same seq.
    const lock = this.acquirePutLock();
    try {
      await this.putHeadLocked(head);
    } finally {
      this.releasePutLock(lock);
    }
  }

  private async putHeadLocked(head: AuditAnchorHead): Promise<void> {
    // Throws on corruption: never append past a corrupt record.
    const records = await this.readRecords();
    const last = records[records.length - 1];
    if (last) {
      if (head.seq < last.seq) {
        throw new AnchorStoreError(
          `refusing to rewind audit anchor from seq ${last.seq} to seq ${head.seq}`,
        );
      }
      if (head.seq === last.seq) {
        if (head.hash !== last.hash) {
          throw new AnchorStoreError(
            `refusing to re-anchor seq ${head.seq} with a different hash (stored ${last.hash}, requested ${head.hash}) — the stored anchor is evidence, not to be overwritten`,
          );
        }
        // Idempotent: same head already anchored, no duplicate line.
        // §16 Task B: still refresh the marker — a crash between the
        // anchor append and the marker write in an earlier putHead
        // leaves the marker behind, and a retry that returned here
        // without refreshing it would leave it behind forever.
        const marker = readProvisioningMarkerFile(this.path);
        if (!marker || marker.seq < head.seq || (marker.seq === head.seq && marker.hash !== head.hash)) {
          writeProvisioningMarkerFile(this.path, head, records.length);
        }
        return;
      }
    }
    const payload: AnchorPayload = {
      v: 1,
      chain: ANCHOR_CHAIN_ID,
      seq: head.seq,
      hash: head.hash,
      prevSeq: last?.seq ?? 0,
      prevHash: last?.hash ?? "",
      anchoredAtUtc: new Date().toISOString(),
    };
    const record: AnchorRecord = { ...payload, recordHash: sha256Hex(JSON.stringify(payload)) };
    const line = `${JSON.stringify(record)}\n`;
    let fd: number;
    try {
      fd = openSync(this.path, "a", 0o600);
    } catch (e) {
      throw new AnchorStoreError(
        `cannot open audit anchor file ${this.path}: ${e instanceof Error ? e.message : String(e)}`,
      );
    }
    try {
      writeSync(fd, line);
      fsyncSync(fd);
    } finally {
      closeSync(fd);
    }
    this.cache = null;
    // §16 Task B: the anchor record is durable; now record that this
    // store has been provisioned to this head. A marker-write failure
    // is fail-closed (the caller reports the advance as failed and a
    // retry refreshes the marker through the idempotent branch) —
    // silently leaving the marker behind would re-open the truncation
    // hole for exactly the head just appended.
    writeProvisioningMarkerFile(this.path, head, records.length + 1);
  }

  /** Read the provisioning marker for this store (null when never
   * provisioned; throws when the marker exists but is corrupt or
   * unreadable). Used by the owner recovery path and by diagnostics;
   * the read path (`readRecords`) enforces the marker on every read. */
  readProvisioningMarker(): ProvisioningMarker | null {
    return readProvisioningMarkerFile(this.path);
  }

  /** Path of this store's provisioning marker file. */
  markerPath(): string {
    return provisioningMarkerPath(this.path);
  }

  /** All records, oldest first, fully validated. Throws AnchorStoreError
   * on any corruption (bad JSON, bad checksum, wrong chain, non-monotonic
   * seq, broken prev linkage) or on disappearance after records were
   * seen. A missing file that never held a record reads as empty.
   *
   * §14 Task 3: the path is stat'ed first, and ONLY ENOENT means
   * "absent". Any other stat failure (EACCES on an untraversable parent
   * directory, ENOTDIR, ...) is an outage, not a bootstrap: the old
   * `existsSync()` check returned false for those too, so a worker that
   * could not REACH the anchor file silently treated it as "never
   * anchored" and kept writing audit entries with no anchor at all.
   *
   * §16 Task B (S15-T4-R1): the provisioning marker is enforced here
   * on EVERY read, cache hit included. The marker is the store's
   * memory that it was ever provisioned (see the header note):
   * - file missing + marker present → the file DISAPPEARED after
   *   provisioning (cross-restart deletion is now an outage, not a
   *   silent "no anchor" — the §14 T1 14T-5 expectation is superseded
   *   by this fix, see the §16 evidence file);
   * - file empty (0 bytes, or blank lines only) + marker present →
   *   the file was TRUNCATED after provisioning — throws, never a
   *   silent unanchored state;
   * - file head BELOW the marker head, head hash disagreeing at the
   *   marker seq, or fewer records than the marker count → the file
   *   was REPLACED with an older prefix or a different head — throws.
   * A missing/empty file with NO marker is still the genuine
   * never-provisioned bootstrap and reads as empty. A marker that
   * exists but is corrupt/unreadable throws (outage). The marker is a
   * lower bound only: a marker behind the file head (crash between
   * the anchor append and the marker write) is legitimate.
   *
   * READ ORDER MATTERS (§16, 14T-7 race): the marker is read FIRST,
   * before the anchor file is stat'ed or read. A marker's seq implies
   * the file had ALREADY reached that head when the marker was
   * written (the append precedes the marker write, both under the
   * putHead lock), and the file only grows by appends — so a marker
   * read first can never sit ahead of a file read second, in the
   * absence of a genuine loss. Reading the file first and the marker
   * second has the opposite property: a concurrent putHead landing
   * between the two reads makes the marker look ahead of the stale
   * file snapshot, which false-positives as "rolled back" under
   * concurrent writers (reproduced 2026-12-10: 14T-7, six processes
   * x 5 writes, one writer refused). Marker-first is therefore not
   * an optimisation but a correctness requirement. */
  async readRecords(): Promise<AnchorRecord[]> {
    // Marker first (see the note above): throws when the marker file
    // exists but is corrupt/unreadable, null when never provisioned.
    const marker = readProvisioningMarkerFile(this.path);
    let st: { size: number; mtimeMs: number };
    try {
      st = statSync(this.path);
    } catch (e) {
      const code = (e as NodeJS.ErrnoException)?.code;
      if (code === "ENOENT") {
        if (marker) {
          throw new AnchorStoreError(
            `audit anchor file ${this.path} disappeared after provisioning to seq ${marker.seq} (hash ${marker.hash}) — refusing to treat the anchor as unrecorded; the anchor may have been deleted, restore the file from backup or use the owner-only recoverTruncatedAnchor action after verifying the log`,
          );
        }
        if (this.everSeenRecords) {
          throw new AnchorStoreError(
            `audit anchor file ${this.path} disappeared after holding anchor records — refusing to treat the anchor as unrecorded`,
          );
        }
        return [];
      }
      throw new AnchorStoreError(
        `cannot stat audit anchor file ${this.path}: ${e instanceof Error ? e.message : String(e)}`,
      );
    }
    if (st.size === 0) {
      if (marker) {
        throw new AnchorStoreError(
          `audit anchor file ${this.path} is empty (0 bytes) after provisioning to seq ${marker.seq} (hash ${marker.hash}) — the anchor was truncated, refusing to treat the anchor as unestablished; restore the file from backup or use the owner-only recoverTruncatedAnchor action after verifying the log`,
        );
      }
      return [];
    }
    if (!this.strict && this.cache && this.cache.size === st.size && this.cache.mtimeMs === st.mtimeMs) {
      this.enforceProvisioningMarker(this.cache.records, marker);
      return this.cache.records;
    }
    let text: string;
    try {
      text = readFileSync(this.path, "utf8");
    } catch (e) {
      throw new AnchorStoreError(
        `cannot read audit anchor file ${this.path}: ${e instanceof Error ? e.message : String(e)}`,
      );
    }
    const lines = text.split("\n").filter((l) => l.length > 0);
    if (lines.length === 0) {
      if (marker) {
        throw new AnchorStoreError(
          `audit anchor file ${this.path} holds no anchor records after provisioning to seq ${marker.seq} (hash ${marker.hash}) — the anchor was truncated, refusing to treat the anchor as unestablished; restore the file from backup or use the owner-only recoverTruncatedAnchor action after verifying the log`,
        );
      }
      return [];
    }
    const records: AnchorRecord[] = [];
    for (let i = 0; i < lines.length; i++) {
      const lineNo = i + 1;
      let parsed: unknown;
      try {
        parsed = JSON.parse(lines[i]!);
      } catch {
        throw new AnchorStoreError(
          `audit anchor file ${this.path} line ${lineNo}: not valid JSON — store is corrupt, refusing to use it`,
        );
      }
      const rec = parsed as Partial<AnchorRecord>;
      const bad = (why: string) =>
        new AnchorStoreError(`audit anchor file ${this.path} line ${lineNo}: ${why} — store is corrupt, refusing to use it`);
      if (rec.v !== 1) throw bad(`unsupported record version ${JSON.stringify(rec.v)}`);
      if (rec.chain !== ANCHOR_CHAIN_ID) throw bad(`wrong chain ${JSON.stringify(rec.chain)}`);
      if (typeof rec.seq !== "number" || !Number.isInteger(rec.seq) || rec.seq < 1) {
        throw bad(`bad seq ${JSON.stringify(rec.seq)}`);
      }
      if (typeof rec.hash !== "string" || !HASH_RE.test(rec.hash)) throw bad("bad hash");
      if (typeof rec.prevSeq !== "number" || !Number.isInteger(rec.prevSeq) || rec.prevSeq < 0) {
        throw bad(`bad prevSeq ${JSON.stringify(rec.prevSeq)}`);
      }
      if (typeof rec.prevHash !== "string" || (rec.prevSeq === 0 ? rec.prevHash !== "" : !HASH_RE.test(rec.prevHash))) {
        throw bad("bad prevHash");
      }
      if (typeof rec.anchoredAtUtc !== "string" || Number.isNaN(Date.parse(rec.anchoredAtUtc))) {
        throw bad("bad anchoredAtUtc");
      }
      if (typeof rec.recordHash !== "string" || rec.recordHash !== sha256Hex(JSON.stringify(payloadOf(rec as AnchorRecord)))) {
        throw bad("recordHash checksum mismatch");
      }
      const prev = records[records.length - 1];
      if (prev) {
        if (rec.seq <= prev.seq) throw bad(`seq ${rec.seq} does not increase past ${prev.seq}`);
        if (rec.prevSeq !== prev.seq || rec.prevHash !== prev.hash) {
          throw bad(`prev linkage broken (prevSeq ${rec.prevSeq} / prevHash ${rec.prevHash} does not match record ${prev.seq})`);
        }
      } else if (rec.prevSeq !== 0 || rec.prevHash !== "") {
        throw bad("first record must have prevSeq 0 and empty prevHash");
      }
      records.push(rec as AnchorRecord);
    }
    if (records.length > 0) this.everSeenRecords = true;
    this.enforceProvisioningMarker(records, marker);
    this.cache = { size: st.size, mtimeMs: st.mtimeMs, records };
    return records;
  }

  /** Enforce the provisioning marker against already-parsed records
   * (§16 Task B). The marker is a lower bound on the anchor head: the
   * file must not sit below a head this store is known to have held.
   * Throws AnchorStoreError on any backward movement; a marker behind
   * the file head is legitimate (crash between append and marker
   * write) and passes silently. A missing marker passes (never
   * provisioned); the marker is read ONCE by `readRecords` (marker-
   * first — see its note) and passed in, never re-read here, so a
   * concurrent advance cannot make the enforcement disagree with the
   * snapshot it was taken against. */
  private enforceProvisioningMarker(records: AnchorRecord[], marker: ProvisioningMarker | null): void {
    if (!marker) return;
    const last = records[records.length - 1];
    if (!last) return; // empty record list is handled by the caller
    if (marker.seq > last.seq) {
      throw new AnchorStoreError(
        `audit anchor file ${this.path} was rolled back below the provisioned head (marker seq ${marker.seq}, hash ${marker.hash}; file head seq ${last.seq}) — refusing to use the rolled-back anchor; restore the file from backup or use the owner-only recoverTruncatedAnchor action after verifying the log`,
      );
    }
    if (marker.seq === last.seq && marker.hash !== last.hash) {
      throw new AnchorStoreError(
        `audit anchor file ${this.path} head at seq ${last.seq} (hash ${last.hash}) does not match the provisioned marker hash ${marker.hash} — the anchor file was replaced with a different head at the same seq, refusing to use it`,
      );
    }
    if (marker.recordCount > records.length) {
      throw new AnchorStoreError(
        `audit anchor file ${this.path} holds ${records.length} record(s) but the provisioning marker records ${marker.recordCount} — anchor records were removed, refusing to use the truncated anchor`,
      );
    }
  }

  /** Number of anchor records in the file (0 when the file does not exist yet). */
  async recordCount(): Promise<number> {
    return (await this.readRecords()).length;
  }

  /** Classify a non-empty anchor file for recovery: returns "corrupt"
   * when the file is unparseable (and will be preserved by renaming),
   * throws when the file is intact (not a loss) or in any other state
   * recovery must not overwrite (rolled back, replaced — restore from
   * backup instead). */
  private async requireCorruptAnchorFile(): Promise<"corrupt"> {
    try {
      await this.readRecords();
    } catch (e) {
      const msg = e instanceof Error ? e.message : String(e);
      if (/not valid JSON|store is corrupt/.test(msg)) return "corrupt";
      throw new AnchorStoreError(
        `refusing to recover audit anchor ${this.path}: the anchor file is in a state recovery must not overwrite (${msg}) — restore the file from backup instead of re-anchoring over it`,
      );
    }
    throw new AnchorStoreError(
      `cannot recover audit anchor ${this.path}: the anchor file is intact (it verifies) — this is not a provisioning loss; use the explicit owner reanchorAudit action instead`,
    );
  }

  /** Explicit owner recovery from a provisioning loss (§16 Task B).
   * Restarts the anchor file at the given head after a loss the
   * marker proves (file deleted, emptied, or corrupt) — the ONLY
   * path that may write an anchor file whose marker says it once held
   * a head. It is deliberately NOT `putHead`: `putHead` refuses to
   * touch a store whose marker disagrees with the file, and the
   * caller (`recoverTruncatedAnchor` in execution.ts) must first prove
   * the audit log itself is intact (chain verifies, the row at the
   * marker seq still carries the marker hash, the current head is at
   * or past the marker seq) before this runs.
   *
   * Behaviour by file state:
   * - deleted / empty: the loss is the file itself; a new anchor
   *   record for `head` is appended (the recovered file restarts the
   *   anchor chain at the current head, prevSeq 0 — the lost head is
   *   preserved in the returned evidence and in the recovery audit
   *   event, not in the file).
   * - corrupt (unparseable records): the corrupt file is PRESERVED
   *   by renaming it to `<path>.corrupt-<timestamp>-<pid>` before a
   *   fresh file is started — the evidence is never overwritten.
   * - intact, or rolled back to an older/different valid state:
   *   REFUSES. An intact file is not a loss (use reanchorAudit); a
   *   rolled-back file must be restored from backup, not re-anchored
   *   over (re-anchoring would bless the rollback).
   * - no marker at all: REFUSES — never provisioned, use the normal
   *   reanchorAudit path.
   * Returns the evidence of the original failure (lost seq/hash,
   * file state, preserved corrupt path if any) for the recovery audit
   * event. The caller writes that audit event; this method writes
   * only the anchor file and its marker. */
  async recoverAnchorFile(head: AuditAnchorHead): Promise<{
    fileState: "deleted" | "empty" | "corrupt";
    lostSeq: number;
    lostHash: string;
    preservedPath: string | null;
  }> {
    const marker = readProvisioningMarkerFile(this.path);
    if (!marker) {
      throw new AnchorStoreError(
        `cannot recover audit anchor ${this.path}: no provisioning marker exists — the store was never provisioned; use the explicit owner reanchorAudit action instead`,
      );
    }
    let fileState: "deleted" | "empty" | "corrupt";
    let preservedPath: string | null = null;
    let st: { size: number } | null = null;
    try {
      st = statSync(this.path);
    } catch (e) {
      if ((e as NodeJS.ErrnoException)?.code !== "ENOENT") {
        throw new AnchorStoreError(
          `cannot recover audit anchor ${this.path}: cannot stat the anchor file: ${e instanceof Error ? e.message : String(e)}`,
        );
      }
    }
    if (st === null) {
      fileState = "deleted";
    } else if (st.size === 0) {
      fileState = "empty";
    } else {
      fileState = await this.requireCorruptAnchorFile();
    }
    if (fileState === "corrupt") {
      const stamp = new Date().toISOString().replace(/[:.]/g, "-");
      preservedPath = `${this.path}.corrupt-${stamp}-${process.pid}`;
      try {
        renameSync(this.path, preservedPath);
      } catch (e) {
        throw new AnchorStoreError(
          `cannot recover audit anchor ${this.path}: cannot preserve the corrupt anchor file as ${preservedPath}: ${e instanceof Error ? e.message : String(e)} — refusing to overwrite the evidence`,
        );
      }
    }
    // Append the recovery head under the single-writer lock, exactly
    // as putHead does, but against a file known to be absent/empty/
    // freshly renamed (prevSeq 0 by construction: the recovered file
    // holds one record, the current head).
    const lock = this.acquirePutLock();
    try {
      const payload: AnchorPayload = {
        v: 1,
        chain: ANCHOR_CHAIN_ID,
        seq: head.seq,
        hash: head.hash,
        prevSeq: 0,
        prevHash: "",
        anchoredAtUtc: new Date().toISOString(),
      };
      const record: AnchorRecord = { ...payload, recordHash: sha256Hex(JSON.stringify(payload)) };
      let fd: number;
      try {
        fd = openSync(this.path, "a", 0o600);
      } catch (e) {
        throw new AnchorStoreError(
          `cannot open audit anchor file ${this.path} for recovery: ${e instanceof Error ? e.message : String(e)}`,
        );
      }
      try {
        writeSync(fd, `${JSON.stringify(record)}\n`);
        fsyncSync(fd);
      } finally {
        closeSync(fd);
      }
      this.cache = null;
      writeProvisioningMarkerFile(this.path, head, 1);
    } finally {
      this.releasePutLock(lock);
    }
    return { fileState, lostSeq: marker.seq, lostHash: marker.hash, preservedPath };
  }
}

/** Where the anchor store comes from. `AUDIT_ANCHOR_PATH` set → the file
 * store (fail-closed gate armed); unset → the in-memory reference store,
 * exactly as before Task 2 (mechanism-only, gate open). `opts.strict`
 * (production mode) makes the file store re-read on every access — see
 * FileAuditAnchorStore. */
export type ResolvedAnchorStore =
  | { kind: "file"; store: FileAuditAnchorStore; path: string }
  | { kind: "memory"; store: InMemoryAuditAnchorStore; path: null };

export function resolveAuditAnchorStore(
  env: NodeJS.ProcessEnv = process.env,
  opts: { strict?: boolean } = {},
): ResolvedAnchorStore {
  const p = (env.AUDIT_ANCHOR_PATH ?? "").trim();
  if (p) return { kind: "file", store: new FileAuditAnchorStore(p, opts), path: p };
  return { kind: "memory", store: new InMemoryAuditAnchorStore(), path: null };
}

/** Current audit head (max seq + its hash), or null when the log is empty. */
export async function readAuditHead(db: Db): Promise<AuditAnchorHead | null> {
  const rows = await db
    .select({ seq: schema.auditEvents.seq, hash: schema.auditEvents.hash })
    .from(schema.auditEvents)
    .orderBy(sql`${schema.auditEvents.seq} DESC`)
    .limit(1);
  const head = rows[0];
  return head ? { seq: head.seq, hash: head.hash } : null;
}

/* §24: the audit-anchor GATE store and the anchor ADVANCE live here
 * (moved from execution.ts) so MutationService can advance the anchor
 * after a committed service audit row without importing execution.ts
 * (which imports the service — a cycle). execution.ts re-exports
 * `setAuditAnchorGate` / `advanceAuditAnchor` so existing importers
 * are unaffected. */
/** Fail-closed audit-anchor gate (Task 2 / D-7). Armed ONLY when a
 * persistent anchor store is configured (actions.ts calls
 * `setAuditAnchorGate` with the file store when `AUDIT_ANCHOR_PATH` is
 * set). While armed, `writeAuditEvent` refuses to append when:
 * - the anchor store is unreadable/corrupt (outage), or
 * - an anchor exists and verification fails (tamper / truncation /
 *   head rewrite / anchored-row loss), or
 * - the full hash chain is broken (mid-chain tamper, incl. reorder).
 * It does NOT block the bootstrap window: no anchor recorded yet means
 * new entries are allowed (the first health read anchors genesis, and
 * getHealth never silently re-anchors a non-genesis log with a
 * persistent store — re-anchoring is an explicit owner action). When no
 * persistent store is configured the gate is open by design: the
 * in-memory store is mechanism-only, survives no restart, and cannot
 * fail anything closed. Cost: one file read + two indexed DB lookups +
 * one full chain scan (O(audit rows)) per audit write — negligible at
 * this platform's volume; if the audit log ever grows large, sample the
 * chain check on a schedule instead of per write.
 *
 * Section 14 Task 2 changes the picture in PRODUCTION security mode
 * (TRADING_SECURITY_MODE=production — see securityMode.ts):
 * `assertAuditAnchorHealthy` then delegates to `assertProductionGate`,
 * which requires a persistent store AND an established anchor, so the
 * bootstrap window is CLOSED: "no-anchor" blocks every protected
 * operation until the owner runs reanchorAudit. The off-mode behaviour
 * above is unchanged. */
let auditAnchorGateStore: AuditAnchorStore | null = null;
export function setAuditAnchorGate(store: AuditAnchorStore | null): void {
  auditAnchorGateStore = store;
}
export function getAuditAnchorGate(): AuditAnchorStore | null {
  return auditAnchorGateStore;
}

/** Minimal read surface `advanceAuditAnchor` needs over the audit log:
 * the current head, and one row's hash by seq. The drizzle reader
 * serves the guarded write path; the raw-SQL reader serves
 * MutationService, which only holds the raw libsql client. */
export interface AuditHeadReader {
  readHead(): Promise<AuditAnchorHead | null>;
  readHashBySeq(seq: number): Promise<string | null>;
}

function drizzleAuditHeadReader(db: Db): AuditHeadReader {
  return {
    readHead: () => readAuditHead(db),
    readHashBySeq: async (seq) => {
      const rows = await db
        .select({ hash: schema.auditEvents.hash })
        .from(schema.auditEvents)
        .where(eq(schema.auditEvents.seq, seq))
        .limit(1);
      return rows[0]?.hash ?? null;
    },
  };
}

/** Raw-SQL execute shape (matches MutationService's RawClient). */
export type RawSqlExecute = (
  sql: string | { sql: string; args?: unknown[] },
  args?: unknown[],
) => Promise<{ rows: Record<string, unknown>[]; rowsAffected: number }>;

function rawSqlAuditHeadReader(client: { execute: RawSqlExecute }): AuditHeadReader {
  return {
    readHead: async () => {
      const res = await client.execute({ sql: "SELECT seq, hash FROM audit_events ORDER BY seq DESC LIMIT 1" });
      const row = res.rows[0];
      return row ? { seq: Number(row.seq), hash: String(row.hash) } : null;
    },
    readHashBySeq: async (seq) => {
      const res = await client.execute({ sql: "SELECT hash FROM audit_events WHERE seq = ? LIMIT 1", args: [seq] });
      const row = res.rows[0];
      return row ? String(row.hash) : null;
    },
  };
}

/** Advance the persistent anchor store to the current audit head after
 * a successful `writeAuditEvent` insert. No-op unless a persistent
 * store is armed (same condition as the fail-closed gate).
 *
 * §15 Task 4 — the advance NEVER blesses events that arrived without
 * an anchor advance past an ESTABLISHED head, EXCEPT for the one
 * foreign event the O-1 crash window permits. The pre-§15 advance
 * moved the anchor to whatever the head happened to be, so a
 * hash-correct forgery appended after the anchor was silently blessed
 * by the next write or health read (verify-then-advance, §14 FG-02
 * extended). The advance now refuses (fail-closed) when the head is
 * more than one FOREIGN event past the anchored head: at most one
 * unanchored event that is NOT the advancing writer's own is
 * explicable (the O-1 commit→putHead crash window); the rest arrived
 * outside the guarded write path (direct-SQL writes or appended
 * forgeries). Refusing leaves the gap open and loud:
 * `verifyFullIntegrity` reports Critical `audit-anchor-gap` and the
 * entry gate blocks new entries until the owner investigates and
 * re-anchors.
 *
 * The rule, and why it is the soundest this architecture allows: a
 * single unanchored FOREIGN event is indistinguishable from the O-1
 * commit→putHead crash window (a legitimate writer committed one
 * event and died before advancing). No test on this log can tell a
 * single forged event from that stranded event — same seq, same hash
 * chain, same content shape. So a write may advance over at most ONE
 * foreign unanchored event: that is exactly the crash-heal path §14
 * T1's 14T-9c3 requires (the next write covers the stranded event),
 * and it is also exactly the single-event forgery residual (GAP-02 /
 * GAP-03): a lone forgery IS blessed by the next legitimate write,
 * just as a stranded event would be. Two or more foreign unanchored
 * events are NOT explicable by one crash and are refused. Closing
 * the single-event residual needs an authority outside this log (an
 * external/timestamping anchor store, D-7, or per-event external
 * attestation).
 *
 * Reads NEVER bless: `getHealth` calls this with no ownSeq, so it
 * advances only over a gap of ≤1 and refuses a larger one. A forgery
 * can therefore only be blessed by a WRITE, never by a health read.
 *
 * Concurrent writers: six processes hammering the log routinely open
 * transient gaps of several events (§14 T1 14T-7). A writer whose own
 * event is the immediate next one (ownSeq == last.seq + 1) advances
 * the anchor to ITS OWN event only — that blesses nothing but the
 * previously-anchored prefix plus its own guarded event — so a burst
 * closes one writer at a time. A writer that is NOT next waits
 * briefly (settle loop) for the writers ahead of it; a forgery gap
 * PERSISTS (no legitimate writer is ever next past a forged seq),
 * while a concurrency gap closes within milliseconds. The earlier
 * settle loop deadlocked here (reproduced 2026-12-09: every writer
 * waited for the gap to close, so none of them advanced it — 14T-7
 * failed 27/28); the per-writer own-seq advance is what makes the
 * loop terminate.
 *
 * Deliberately NOT refused here: establishing the FIRST anchor over a
 * log that already holds events (no head yet). That is the off-mode
 * bootstrap window the §14 design accepts (a fresh deployment's log
 * legitimately holds unverified events, and code alone cannot tell a
 * fresh deployment from a tampered log); production mode closes it —
 * `assertProductionGate` blocks every protected write while no anchor
 * is established, so the first anchor there comes only from the
 * explicit owner `reanchorAudit`, which warns about exactly that.
 *
 * @param ownSeq — the seq this caller just inserted through the
 * guarded write path (passed by `writeAuditEvent`). Omitted by
 * read-side callers, which own no event.
 *
 * §24: the read surface is an `AuditHeadReader` so the same decide /
 * settle / refuse logic serves two callers — the drizzle entry point
 * below (guarded write path) and `advanceAuditAnchorRaw` (MutationService,
 * which only holds the raw libsql client). The logic is identical; only
 * the two one-row reads differ. */
async function advanceAuditAnchorWithReader(reader: AuditHeadReader, ownSeq?: number): Promise<void> {
  const store = auditAnchorGateStore;
  if (!store || !store.persistent) return;
  const head = await reader.readHead();
  if (!head) return;
  // Decide whether the current head may be blessed, and how far.
  // "head" — advance to the head (at most one foreign event in the
  // gap, i.e. the O-1 crash window, or the gap is empty). "own" —
  // advance to the writer's own seq only (concurrent burst: this
  // writer is the immediate next one, so it blesses nothing but its
  // own guarded event). "covered" — nothing to do (another writer
  // already anchored a newer head). null — wait / refuse.
  const decide = (h: { seq: number; hash: string }, last: { seq: number; hash: string }): "head" | "own" | "covered" | null => {
    if (h.seq <= last.seq) return "covered";
    const ownInGap = ownSeq != null && ownSeq > last.seq && ownSeq <= h.seq;
    const foreign = h.seq - last.seq - (ownInGap ? 1 : 0);
    if (foreign <= 1) return "head";
    if (ownSeq != null && ownSeq === last.seq + 1) return "own";
    return null;
  };
  const advanceToOwn = async (): Promise<void> => {
    // Called only when decide() returned "own", so ownSeq is
    // last.seq + 1 by construction. Read the row's hash fresh: if
    // the row vanished between insert and advance, refuse
    // fail-closed rather than bless a head we cannot verify.
    if (ownSeq == null) throw new AnchorVerificationError("refusing to advance the audit anchor to an unknown own seq");
    const hash = await reader.readHashBySeq(ownSeq);
    if (!hash) {
      throw new AnchorVerificationError(
        `refusing to advance the audit anchor to own seq ${ownSeq}: the event row is gone — refusing to bless a head whose row vanished mid-advance`,
      );
    }
    await store.putHead({ seq: ownSeq, hash });
  };
  try {
    const last = await store.getHead();
    if (last) {
      const decision = decide(head, last);
      if (decision === "covered") return;
      if (decision === "head") {
        await store.putHead(head);
        return;
      }
      if (decision === "own") {
        await advanceToOwn();
        return;
      }
      // Gap of ≥2 foreign events: wait briefly for concurrent writers
      // ahead of us to close it one event at a time (see note above).
      // A forgery gap persists; a concurrency gap closes.
      let settledHead = head;
      let settledLast = last;
      for (let attempt = 0; attempt < 50; attempt++) {
        await Bun.sleep(100);
        const freshHead = await reader.readHead();
        const freshLast = await store.getHead();
        if (!freshHead || !freshLast) break;
        settledHead = freshHead;
        settledLast = freshLast;
        if (ownSeq != null && freshLast.seq >= ownSeq) return; // our event is covered now
        const d = decide(freshHead, freshLast);
        if (d === "covered") return;
        if (d === "head") {
          await store.putHead(freshHead);
          return;
        }
        if (d === "own") {
          await advanceToOwn();
          return;
        }
      }
      const ownInGap = ownSeq != null && ownSeq > settledLast.seq && ownSeq <= settledHead.seq;
      const foreign = settledHead.seq - settledLast.seq - (ownInGap ? 1 : 0);
      throw new AnchorVerificationError(
        `refusing to advance the audit anchor from seq ${settledLast.seq} to seq ${settledHead.seq}: ${foreign} foreign event(s) appeared without an anchor advance and the gap did not close within 5s (at most 1 foreign event is explicable by a crash in the commit→anchor window) — refusing to bless events that arrived outside the guarded write path; investigate, then owner re-anchor`,
      );
    }
    await store.putHead(head);
  } catch (err) {
    // A gap refusal above is already an AnchorVerificationError and
    // must stay a refusal — never fall through to the "already
    // covered" return below.
    if (err instanceof AnchorVerificationError) throw err;
    if (err instanceof AnchorStoreError) {
      // A concurrent writer may have anchored a newer head first, in
      // which case our putHead is refused as a rewind. That head's hash
      // chain commits (via prevHash) to every row up to and including
      // ours, so our event is already covered — not an error.
      let current: { seq: number; hash: string } | null = null;
      try {
        current = await store.getHead();
      } catch {
        current = null; // store unreadable: fall through to fail-closed.
      }
      if (current && current.seq >= head.seq) return;
    }
    throw new AnchorVerificationError(
      `audit anchor advance failed after committing audit seq ${head.seq}: ${err instanceof Error ? err.message : String(err)} — the event is committed but unanchored; refusing to report the write as clean (fail-closed)`,
    );
  }
}

/** Drizzle entry point — the guarded write path (`writeAuditEvent`)
 * and read-side callers. */
export async function advanceAuditAnchor(db: Db, ownSeq?: number): Promise<void> {
  return advanceAuditAnchorWithReader(drizzleAuditHeadReader(db), ownSeq);
}

/** Raw-SQL entry point — MutationService, which only holds the raw
 * libsql client. Same decide / settle / refuse logic as the drizzle
 * entry point; only the two one-row reads differ. */
export async function advanceAuditAnchorRaw(client: { execute: RawSqlExecute }, ownSeq?: number): Promise<void> {
  return advanceAuditAnchorWithReader(rawSqlAuditHeadReader(client), ownSeq);
}

export type AnchorStatus =
  | { status: "ok"; anchoredSeq: number; anchoredHash: string; currentSeq: number; currentHash: string; unanchoredCount: number }
  | { status: "no-anchor"; currentSeq: number; unanchoredCount: number }
  | { status: "failed"; reason: AnchorFailureReason; detail: string; anchoredSeq?: number; currentSeq?: number }
  | { status: "store-unavailable"; detail: string };

/** Verify the live audit log against the anchor store, with the counts
 * callers need to report unanchored events. A store read error (corrupt
 * file, file disappeared after holding records) is `store-unavailable`,
 * `no-anchor` means the store holds no record yet —
 * the caller decides whether that is a bootstrap (genesis-only log) or a
 * missing-anchor alarm; it is NOT auto-anchored here. §16 Task B: a
 * file store that was provisioned and then lost (emptied, deleted, or
 * rolled back) does NOT report `no-anchor` — the marker makes that
 * `store-unavailable`, so the loss is fail-closed everywhere this
 * status is consulted. */
export async function verifyAnchorStatus(db: Db, store: AuditAnchorStore): Promise<AnchorStatus> {
  let anchored: AuditAnchorHead | null;
  try {
    anchored = await store.getHead();
  } catch (e) {
    return { status: "store-unavailable", detail: e instanceof Error ? e.message : String(e) };
  }
  const current = await readAuditHead(db);
  if (!anchored) {
    return { status: "no-anchor", currentSeq: current?.seq ?? 0, unanchoredCount: current?.seq ?? 0 };
  }
  const v = await verifyAuditAgainstAnchor(db, store);
  if (v.ok) {
    return {
      status: "ok",
      anchoredSeq: v.anchoredSeq,
      anchoredHash: anchored.hash,
      currentSeq: v.currentSeq,
      currentHash: current?.hash ?? "",
      unanchoredCount: Math.max(0, v.currentSeq - v.anchoredSeq),
    };
  }
  return { status: "failed", reason: v.reason, detail: v.detail, anchoredSeq: v.anchoredSeq, currentSeq: v.currentSeq };
}
