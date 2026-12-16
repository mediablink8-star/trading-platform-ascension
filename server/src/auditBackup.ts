/**
 * Backup / restore verification for the audit anchor — Section 14 Task 3.
 *
 * Problem: the file anchor store (`server/src/auditAnchor.ts`) detects
 * tampering of the live audit log against the live anchor file, but a
 * BACKUP is a second copy of both components, and a RESTORE swaps the
 * live pair for a backed-up pair. The live checks alone cannot tell a
 * legitimate restore from a rollback:
 *
 * - DB rolled back, anchor current  → detected live (tail-truncation).
 * - Anchor rolled back, DB current → NOT detected live: an older anchor
 *   head still verifies against a DB that still contains that head; it
 *   only shows up as `unanchoredCount > 0`, which is also the normal
 *   state after any write. Detection needs a reference taken at backup
 *   time — the manifest below.
 * - BOTH rolled back together to an older consistent pair → NOT
 *   detectable by any in-system check, with or without a manifest,
 *   UNLESS the manifest used at restore time is the one taken at the
 *   NEWER point and was kept out-of-band (somewhere the DB writer
 *   cannot rewrite it). That is the fundamental rollback residual of
 *   any local anchor, and `verifyRestoredPair` can only compare
 *   against the manifest it is GIVEN: if the manifest was rolled back
 *   together with the pair, verification passes. The runbook therefore
 *   requires the manifest to be stored separately from the backup
 *   (owner-held copy, second host, printed head hash) and verified
 *   against that out-of-band copy, never against a manifest restored
 *   from the same backup.
 *
 * `captureBackupManifest` refuses to snapshot a system that is not
 * verifiably consistent at capture time (broken chain, failed anchor,
 * unanchored events, or a populated log with no anchor): a backup of a
 * compromised or half-anchored state is not a trustworthy restore
 * point, and snapshotting it would launder the damage. The caller must
 * first run getHealth (which advances the anchor) and, for a populated
 * log with no anchor, the explicit owner re-anchor.
 *
 * Nothing here writes to the database or the anchor file. Capturing a
 * manifest is read-only; verifying a restored pair is read-only.
 */
import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import type { Ctx } from "@hatch/space-sdk";
import { FileAuditAnchorStore, readAuditHead, verifyAnchorStatus } from "./auditAnchor";
import { verifyAuditChain, type AuditAnchorHead, type AuditAnchorStore } from "./ledgerVerify";

type Db = ReturnType<Ctx["db"]>;

export class BackupError extends Error {}

function sha256Hex(input: string | Buffer): string {
  return createHash("sha256").update(input).digest("hex");
}

/** A snapshot descriptor for one backup point. `dbHead` / `anchorHead`
 * are the two heads that must agree after a restore; `anchorFileSha256`
 * and `anchorRecordCount` bind the anchor FILE bytes as well, so a
 * rewrite that preserves the last head is still detected. Null file
 * fields mean "no anchor file existed at capture time" (empty log).
 * §16 Task B: `anchorMarkerSha256` binds the provisioning marker
 * file (`<anchor>.provisioned.json`) the same way — the marker is
 * part of the anchor component now, so a restore that swaps the
 * anchor file without its marker (or vice versa) is detected here
 * too. Null means "no marker existed at capture time". */
export type BackupManifest = {
  v: 1;
  kind: "trading-platform-audit-backup";
  capturedAtUtc: string;
  dbHead: AuditAnchorHead | null;
  anchorHead: AuditAnchorHead | null;
  anchorRecordCount: number | null;
  anchorFileSha256: string | null;
  anchorMarkerSha256?: string | null;
};

function sameHead(a: AuditAnchorHead | null, b: AuditAnchorHead | null): boolean {
  if (a === null || b === null) return a === b;
  return a.seq === b.seq && a.hash === b.hash;
}

function headDiff(live: AuditAnchorHead | null, snap: AuditAnchorHead | null, label: string): string {
  if (live === null && snap === null) return `${label} head: none (empty) — matches snapshot`;
  if (live === null) return `${label} head: none now, snapshot had seq ${snap!.seq} — ${label} is missing/empty`;
  if (snap === null) return `${label} head: seq ${live.seq} now, snapshot had none — ${label} advanced past the snapshot`;
  if (live.seq === snap.seq && live.hash === snap.hash) return `${label} head seq ${live.seq} — matches snapshot`;
  if (live.seq < snap.seq) return `${label} head seq ${live.seq} is ${snap.seq - live.seq} event(s) BEHIND the snapshot (rolled back)`;
  if (live.seq > snap.seq) return `${label} head seq ${live.seq} is ${live.seq - snap.seq} event(s) AHEAD of the snapshot (advanced past it)`;
  return `${label} head seq ${live.seq} with a DIFFERENT hash than the snapshot (head rewritten at the same seq)`;
}

/** Snapshot the current DB + anchor state into a manifest. Throws
 * BackupError unless the system is verifiably consistent right now:
 * the chain must be intact, the anchor must verify with zero
 * unanchored events (run getHealth first to advance it), and a
 * populated log with no anchor at all is refused (owner re-anchor
 * first). A manifest is only as trustworthy as the state it was taken
 * from — and only as trustworthy as where it is KEPT: store it
 * out-of-band from the backup itself (see the module header). */
export async function captureBackupManifest(db: Db, store: AuditAnchorStore): Promise<BackupManifest> {
  const brokenAt = await verifyAuditChain(db);
  if (brokenAt !== null) {
    throw new BackupError(
      `refusing to snapshot: audit hash chain is broken at seq ${brokenAt} — repair the log before taking a backup`,
    );
  }
  const status = await verifyAnchorStatus(db, store);
  if (status.status === "store-unavailable") {
    throw new BackupError(`refusing to snapshot: audit anchor store unavailable: ${status.detail}`);
  }
  if (status.status === "failed") {
    throw new BackupError(`refusing to snapshot: audit anchor verification failed: ${status.detail}`);
  }
  if (status.status === "no-anchor") {
    if (status.currentSeq !== 0) {
      throw new BackupError(
        `refusing to snapshot: audit log already has ${status.currentSeq} entries but no anchor is recorded — explicit owner re-anchor required before a trustworthy snapshot can be taken`,
      );
    }
  } else if (status.unanchoredCount !== 0) {
    throw new BackupError(
      `refusing to snapshot: ${status.unanchoredCount} unanchored event(s) (anchor seq ${status.anchoredSeq}, log seq ${status.currentSeq}) — advance the anchor first (getHealth), then snapshot, so the backup is a single consistent point`,
    );
  }
  const dbHead = await readAuditHead(db);
  const anchorHead = status.status === "ok" ? { seq: status.anchoredSeq, hash: status.anchoredHash } : null;
  let anchorRecordCount: number | null = null;
  let anchorFileSha256: string | null = null;
  let anchorMarkerSha256: string | null = null;
  if (store instanceof FileAuditAnchorStore) {
    try {
      anchorRecordCount = (await store.readRecords()).length;
    } catch (e) {
      throw new BackupError(
        `refusing to snapshot: cannot read anchor file: ${e instanceof Error ? e.message : String(e)}`,
      );
    }
    try {
      anchorFileSha256 = sha256Hex(readFileSync(store.path));
    } catch (e) {
      if ((e as NodeJS.ErrnoException)?.code === "ENOENT") {
        // No file yet (empty log, never anchored): a null sha is the
        // honest record — the restore must find no file either.
        anchorFileSha256 = null;
      } else {
        throw new BackupError(
          `refusing to snapshot: cannot read anchor file bytes: ${e instanceof Error ? e.message : String(e)}`,
        );
      }
    }
    try {
      anchorMarkerSha256 = sha256Hex(readFileSync(store.markerPath()));
    } catch (e) {
      if ((e as NodeJS.ErrnoException)?.code === "ENOENT") {
        // No marker yet (never provisioned): null is the honest record.
        anchorMarkerSha256 = null;
      } else {
        throw new BackupError(
          `refusing to snapshot: cannot read anchor provisioning marker bytes: ${e instanceof Error ? e.message : String(e)}`,
        );
      }
    }
  }
  return {
    v: 1,
    kind: "trading-platform-audit-backup",
    capturedAtUtc: new Date().toISOString(),
    dbHead,
    anchorHead,
    anchorRecordCount,
    anchorFileSha256,
    anchorMarkerSha256,
  };
}

export type BackupCheck = {
  id: string;
  name: string;
  pass: boolean;
  skipped: boolean;
  detail: string;
};

export type BackupVerification = {
  ok: boolean;
  checks: BackupCheck[];
  liveDbHead: AuditAnchorHead | null;
  liveAnchorHead: AuditAnchorHead | null;
  manifestDbHead: AuditAnchorHead | null;
  manifestAnchorHead: AuditAnchorHead | null;
  verdict: string;
};

/** Verify a restored DB + anchor pair against a manifest captured at
 * backup time. Read-only; never repairs, rewrites or re-anchors.
 * Returns one check per question, so a failure names the component
 * that moved and the direction it moved in. `ok === false` means the
 * restored pair does NOT match the backup point: do NOT resume trading
 * on it — investigate, restore again from a known-good backup, or
 * owner re-anchor after a full chain verify.
 *
 * What this catches, and what it cannot:
 * - DB rolled back (older DB, current anchor): `db-head` fails and
 *   `anchor-status` reports tail-truncation.
 * - Anchor rolled back (current DB, older anchor): `anchor-head`
 *   fails. Note `anchor-status` alone PASSES here (an older anchor
 *   still verifies) — the manifest is what detects it.
 * - Anchor file rewritten with the same last head: `anchor-file-bytes`
 *   fails (sha / record count differ) even though the head matches.
 * - Anchor file deleted: `anchor-status` reports store-unavailable.
 * - BOTH rolled back together: undetectable IF the manifest given is
 *   the one from the same (older) backup point — every check passes.
 *   It is detected only when the manifest is the NEWER out-of-band
 *   copy: then both head checks fail. Keep the manifest out-of-band. */
export async function verifyRestoredPair(
  db: Db,
  store: AuditAnchorStore,
  manifest: BackupManifest,
): Promise<BackupVerification> {
  const checks: BackupCheck[] = [];

  const brokenAt = await verifyAuditChain(db);
  checks.push({
    id: "chain-intact",
    name: "Audit hash chain intact",
    pass: brokenAt === null,
    skipped: false,
    detail: brokenAt === null ? "full chain verifies, no broken seq" : `audit hash chain broken at seq ${brokenAt} — a row was modified or removed mid-chain`,
  });

  const status = await verifyAnchorStatus(db, store);
  let anchorStatusPass = false;
  let anchorStatusDetail = "";
  if (status.status === "ok") {
    anchorStatusPass = true;
    anchorStatusDetail = `anchor seq ${status.anchoredSeq} verifies against log seq ${status.currentSeq} (${status.unanchoredCount} unanchored event(s))`;
  } else if (status.status === "no-anchor") {
    if (manifest.dbHead === null && manifest.anchorHead === null && status.currentSeq === 0) {
      anchorStatusPass = true;
      anchorStatusDetail = "log empty and no anchor recorded — matches an empty-log snapshot";
    } else {
      anchorStatusDetail = `no audit anchor recorded but the log already has ${status.currentSeq} entries — the anchor is missing (deleted, or never taken)`;
    }
  } else if (status.status === "failed") {
    anchorStatusDetail = `anchor verification failed: ${status.detail}`;
  } else {
    anchorStatusDetail = `anchor store unavailable: ${status.detail}`;
  }
  checks.push({ id: "anchor-status", name: "Live anchor verifies against live log", pass: anchorStatusPass, skipped: false, detail: anchorStatusDetail });

  const liveDbHead = await readAuditHead(db);
  const dbHeadPass = sameHead(liveDbHead, manifest.dbHead);
  checks.push({
    id: "db-head",
    name: "Database head matches the snapshot",
    pass: dbHeadPass,
    skipped: false,
    detail: headDiff(liveDbHead, manifest.dbHead, "database"),
  });

  let liveAnchorHead: AuditAnchorHead | null = null;
  let anchorHeadDetail = "";
  let anchorHeadPass = false;
  try {
    liveAnchorHead = await store.getHead();
    anchorHeadPass = sameHead(liveAnchorHead, manifest.anchorHead);
    anchorHeadDetail = headDiff(liveAnchorHead, manifest.anchorHead, "anchor");
  } catch (e) {
    anchorHeadDetail = `cannot read anchor head: ${e instanceof Error ? e.message : String(e)}`;
  }
  checks.push({ id: "anchor-head", name: "Anchor head matches the snapshot", pass: anchorHeadPass, skipped: false, detail: anchorHeadDetail });

  if (store instanceof FileAuditAnchorStore) {
    let liveSha: string | null = null;
    let liveCount: number | null = null;
    let fileDetail = "";
    try {
      liveSha = sha256Hex(readFileSync(store.path));
    } catch (e) {
      if ((e as NodeJS.ErrnoException)?.code !== "ENOENT") {
        fileDetail = `cannot read anchor file bytes: ${e instanceof Error ? e.message : String(e)}`;
      }
    }
    try {
      liveCount = (await store.readRecords()).length;
    } catch (e) {
      if (!fileDetail) fileDetail = `cannot read anchor records: ${e instanceof Error ? e.message : String(e)}`;
    }
    const shaPass = liveSha === manifest.anchorFileSha256;
    const countPass = liveCount === manifest.anchorRecordCount;
    checks.push({
      id: "anchor-file-bytes",
      name: "Anchor file bytes match the snapshot",
      pass: shaPass && countPass && fileDetail === "",
      skipped: false,
      detail:
        fileDetail ||
        (shaPass && countPass
          ? `anchor file sha256 matches snapshot (${liveCount} record(s))`
          : `anchor file differs from snapshot: sha256 ${shaPass ? "matches" : "MISMATCH"} (live ${liveSha ?? "missing"} vs snapshot ${manifest.anchorFileSha256 ?? "none"}), record count ${liveCount ?? "unreadable"} vs snapshot ${manifest.anchorRecordCount ?? "none"} — the file was rewritten, truncated or replaced even though the last head may look the same`),
    });
    // §16 Task B: the provisioning marker is part of the anchor
    // component — a restore that swaps the anchor file without its
    // marker (or the marker without the file) must fail here. Old
    // manifests (captured before §16) carry no marker sha: the check
    // is skipped for them rather than failing a legitimate restore
    // against a pre-marker snapshot.
    if (manifest.anchorMarkerSha256 === undefined) {
      checks.push({
        id: "anchor-marker-bytes",
        name: "Anchor provisioning marker matches the snapshot",
        pass: true,
        skipped: true,
        detail: "manifest predates the provisioning marker (captured before §16) — marker comparison does not apply",
      });
    } else {
      let liveMarkerSha: string | null = null;
      let markerDetail = "";
      try {
        liveMarkerSha = sha256Hex(readFileSync(store.markerPath()));
      } catch (e) {
        if ((e as NodeJS.ErrnoException)?.code !== "ENOENT") {
          markerDetail = `cannot read anchor provisioning marker bytes: ${e instanceof Error ? e.message : String(e)}`;
        }
      }
      const markerPass = liveMarkerSha === manifest.anchorMarkerSha256 && markerDetail === "";
      checks.push({
        id: "anchor-marker-bytes",
        name: "Anchor provisioning marker matches the snapshot",
        pass: markerPass,
        skipped: false,
        detail:
          markerDetail ||
          (markerPass
            ? `provisioning marker sha256 matches snapshot (${liveMarkerSha === null ? "no marker" : "marker present"})`
            : `provisioning marker differs from snapshot: live ${liveMarkerSha ?? "missing"} vs snapshot ${manifest.anchorMarkerSha256 ?? "none"} — the marker was rewritten, truncated or restored without the anchor file`),
      });
    }
  } else {
    checks.push({
      id: "anchor-file-bytes",
      name: "Anchor file bytes match the snapshot",
      pass: true,
      skipped: true,
      detail: "not a file anchor store — byte comparison does not apply (the external store's own integrity controls are the platform's responsibility)",
    });
    checks.push({
      id: "anchor-marker-bytes",
      name: "Anchor provisioning marker matches the snapshot",
      pass: true,
      skipped: true,
      detail: "not a file anchor store — no provisioning marker file exists for this store",
    });
  }

  const failed = checks.filter((c) => !c.skipped && !c.pass);
  const ok = failed.length === 0;
  return {
    ok,
    checks,
    liveDbHead,
    liveAnchorHead,
    manifestDbHead: manifest.dbHead,
    manifestAnchorHead: manifest.anchorHead,
    verdict: ok
      ? "RESTORE VERIFIED: the restored database + anchor pair matches the backup snapshot (heads and anchor file bytes all agree)."
      : `RESTORE REJECTED: ${failed.length} check(s) failed — ${failed.map((c) => c.id).join(", ")}. Do NOT resume trading on this pair.`,
  };
}

/** Plain-text rendering of a `verifyRestoredPair` result, for the
 * runbook log and for operators reading a restore report. */
export function summarizeBackupVerification(v: BackupVerification): string {
  const lines = v.checks.map(
    (c) => `${c.skipped ? "SKIP" : c.pass ? "PASS" : "FAIL"} ${c.id} — ${c.name}: ${c.detail}`,
  );
  lines.push(v.verdict);
  return lines.join("\n");
}

/** Validate the shape of a manifest parsed from JSON before trusting
 * it as the restore reference. A malformed manifest is a hard error,
 * not a failed check: verification against a manifest that is not what
 * it claims to be proves nothing. */
export function parseBackupManifest(raw: unknown): BackupManifest {
  const m = raw as Partial<BackupManifest>;
  const bad = (why: string) => new BackupError(`backup manifest is not valid: ${why}`);
  if (typeof m !== "object" || m === null) throw bad("not an object");
  if (m.v !== 1) throw bad(`unsupported version ${JSON.stringify(m.v)}`);
  if (m.kind !== "trading-platform-audit-backup") throw bad(`wrong kind ${JSON.stringify(m.kind)}`);
  if (typeof m.capturedAtUtc !== "string" || Number.isNaN(Date.parse(m.capturedAtUtc))) throw bad("bad capturedAtUtc");
  const headOk = (h: unknown): h is AuditAnchorHead | null =>
    h === null || (typeof h === "object" && h !== null && typeof (h as { seq: unknown }).seq === "number" && typeof (h as { hash: unknown }).hash === "string");
  if (!headOk(m.dbHead)) throw bad("bad dbHead");
  if (!headOk(m.anchorHead)) throw bad("bad anchorHead");
  if (m.anchorRecordCount !== null && typeof m.anchorRecordCount !== "number") throw bad("bad anchorRecordCount");
  if (m.anchorFileSha256 !== null && typeof m.anchorFileSha256 !== "string") throw bad("bad anchorFileSha256");
  // §16 Task B: the marker sha is optional so manifests captured
  // before §16 (which carry no marker field) still parse; when
  // present it must be a sha256 hex string or null.
  if (m.anchorMarkerSha256 !== undefined && m.anchorMarkerSha256 !== null && typeof m.anchorMarkerSha256 !== "string") throw bad("bad anchorMarkerSha256");
  return m as BackupManifest;
}

/** The canonical head-hash string an operator records out-of-band
 * (paper, second host, chat to themselves) as the cheapest independent
 * rollback detector: if the live anchor head hash ever differs from
 * the recorded one at the same seq, something moved. */
export function outOfBandHeadLine(manifest: BackupManifest): string {
  const h = manifest.anchorHead;
  return h
    ? `AUDIT-ANCHOR ${manifest.capturedAtUtc} seq=${h.seq} hash=${h.hash}`
    : `AUDIT-ANCHOR ${manifest.capturedAtUtc} (empty log, no anchor yet)`;
}
