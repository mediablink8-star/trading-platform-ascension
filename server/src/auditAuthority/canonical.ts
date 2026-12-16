/**
 * Section 17 Task D — Real A+B audit authority: canonical event/receipt protocol.
 *
 * Pure module (no I/O): shared by the authority service, the trading
 * application's client, and independent verifiers. Nothing in this file
 * talks to a network, a database, or a disk.
 *
 * PROTOCOL (schema version 1) — read before trusting any receipt:
 *
 * - An event is a claim by the trading application about its own local
 *   audit row. The authority NEVER attests that the claimed `actor` did
 *   anything, or that the payload is true. It attests only: (a) this
 *   exact payload was submitted by the authenticated submitter
 *   (`submittedBy`, bound to the submit credential) at the authority's
 *   own time (`authorityTs`), (b) it was accepted at this position
 *   (`authoritySeq`) in the authority's append-only sequence, and (c)
 *   its payload hash matches the payload the authority itself hashed.
 *   A signature over a lie is still a lie — the receipt proves
 *   provenance and ordering, never business truth. (Residual A-07:
 *   a false claimed actor submitted through the proper path is
 *   ACCEPTED and recorded as claimed; the receipt distinguishes the
 *   claimed actor from the authenticated submitter so a verifier can
 *   see the difference.)
 * - `hash` (payload hash) is computed by the AUTHORITY from the
 *   canonical payload fields, never trusted from the client. A client
 *   that sends a `hash` that does not match the authority's own
 *   computation is rejected (400). This is the forged-event defence
 *   the §16 simulation lacked (it trusted the client-supplied hash).
 * - `eventId` is the idempotency key, chosen by the submitter. An exact
 *   resubmission returns the original receipt with `duplicate: true`
 *   and no new record. The same `eventId` with different content is a
 *   409 conflict; the original wins.
 * - `prevHash` must equal the authority's stored head payload hash
 *   ("GENESIS" for the first event). Anything else is a 409 continuity
 *   error: no splicing, no reordering, no back-dated insert.
 * - `clientTs` must be within +/- 5 minutes of the authority clock.
 *   The authority stamps its own `authorityTs`; that, not `clientTs`,
 *   is the trusted time.
 * - The authority assigns `authoritySeq` itself (monotonic, gapless)
 *   and signs a receipt over the canonical record with Ed25519.
 *   The receipt envelope is { v, keyId, algorithm, signature }.
 *   `keyId` identifies the signing key; verifiers MUST check it
 *   matches the key they expect (a receipt from an unknown keyId
 *   verifies against nothing).
 */

import { createHash, createPublicKey, verify as edVerify, type KeyObject } from "node:crypto";

export const AUDIT_AUTHORITY_SCHEMA_VERSION = 1;
export const AUDIT_AUTHORITY_SIGNATURE_ALGORITHM = "Ed25519";
export const MAX_SKEW_MS = 5 * 60 * 1000;
export const GENESIS_HASH = "GENESIS";

/** The submitter-facing payload: what the trading application claims. */
export type AuditEventSubmission = {
  eventId: string;
  localSeq: number;
  actor: string;
  action: string;
  entity: string;
  entityId: number | null;
  beforeJson: string;
  afterJson: string;
  prevHash: string;
  /** Optional client-claimed payload hash. If present it MUST match the
   *  authority's own computation or the submission is rejected. */
  hash?: string;
  clientTs: string;
};

/** An accepted event as stored by the authority (receipt included). */
export type AuthorityEventRecord = {
  v: number;
  authoritySeq: number;
  eventId: string;
  localSeq: number;
  actor: string;
  action: string;
  entity: string;
  entityId: number | null;
  beforeJson: string;
  afterJson: string;
  prevHash: string;
  hash: string;
  clientTs: string;
  authorityTs: string;
  submittedBy: string;
  prevAuthorityHash: string;
  keyId: string;
  receipt: string; // base64 Ed25519 signature over canonicalRecord()
};

export type ReceiptEnvelope = {
  v: number;
  keyId: string;
  algorithm: string;
  authoritySeq: number;
  eventId: string;
  authorityTs: string;
  signature: string; // base64
};

export function sha256Hex(input: string): string {
  return createHash("sha256").update(input, "utf8").digest("hex");
}

/** Payload hash: the authority's own computation from canonical fields.
 *  Field order and separators are part of the protocol; do not change
 *  without bumping AUDIT_AUTHORITY_SCHEMA_VERSION. */
export function computePayloadHash(e: {
  prevHash: string;
  localSeq: number;
  actor: string;
  action: string;
  entity: string;
  entityId: number | null;
  beforeJson: string;
  afterJson: string;
}): string {
  return sha256Hex(
    `${e.prevHash}|${e.localSeq}|${e.actor}|${e.action}|${e.entity}|${e.entityId ?? ""}|${e.beforeJson}|${e.afterJson}`,
  );
}

export function canonicalRecord(e: Omit<AuthorityEventRecord, "receipt">): string {
  return JSON.stringify({
    v: e.v,
    authoritySeq: e.authoritySeq,
    eventId: e.eventId,
    localSeq: e.localSeq,
    actor: e.actor,
    action: e.action,
    entity: e.entity,
    entityId: e.entityId,
    beforeJson: e.beforeJson,
    afterJson: e.afterJson,
    prevHash: e.prevHash,
    hash: e.hash,
    clientTs: e.clientTs,
    authorityTs: e.authorityTs,
    submittedBy: e.submittedBy,
    prevAuthorityHash: e.prevAuthorityHash,
    keyId: e.keyId,
  });
}

/** Public-key fingerprint used as the local keyId: first 16 hex chars of
 *  SHA-256 over the SPKI DER. A KMS key uses its KMS key id / ARN instead. */
export function publicKeyFingerprint(publicKey: KeyObject): string {
  return sha256Hex(publicKey.export({ type: "spki", format: "der" }).toString("hex")).slice(0, 16);
}

export function verifyReceiptSignature(
  record: Omit<AuthorityEventRecord, "receipt">,
  receiptBase64: string,
  publicKeyPem: string,
): boolean {
  try {
    const pub = createPublicKey(publicKeyPem);
    return edVerify(
      null,
      Buffer.from(canonicalRecord(record), "utf8"),
      pub,
      Buffer.from(receiptBase64, "base64"),
    );
  } catch {
    return false;
  }
}

/* ---------------- Signed head (Section 24 Task AB) ----------------
 * The trading application holds ONLY the submit credential, so it
 * cannot read /head or /events (both require the auditor read key,
 * §18-B). It still needs two facts from the authority without a read
 * credential: (a) the current head payload hash, as the prevHash for
 * its next submission; and (b) a trustworthy statement of the head it
 * can compare its locally stored receipts against. GET /head-signed
 * publishes exactly those facts, signed with the authority's Ed25519
 * key over a canonical string. Anyone holding the pinned public key
 * can verify it; no read credential is needed, and a forged head
 * cannot be signed without the KMS-held private key. The signature
 * covers authoritySeq, the head payload hash, the authority timestamp,
 * the keyId, and headReceiptHash (sha256 of canonical(head record) +
 * head receipt) — the last of these is the prevAuthorityHash the
 * NEXT accepted record must carry, so a submitter can reconstruct
 * its full record (and its receipt) from the submission alone. */
export type SignedHead = {
  authoritySeq: number;
  hash: string;
  authorityTs: string;
  keyId: string;
  headReceiptHash: string;
  signature: string; // base64 Ed25519 over canonicalHeadString()
};

export function canonicalHeadString(h: Omit<SignedHead, "signature">): string {
  return `audit-authority-head/v1|${h.authoritySeq}|${h.hash}|${h.authorityTs}|${h.keyId}|${h.headReceiptHash}`;
}

export function verifyHeadSignature(head: Omit<SignedHead, "signature">, signatureBase64: string, publicKeyPem: string): boolean {
  try {
    const pub = createPublicKey(publicKeyPem);
    return edVerify(null, Buffer.from(canonicalHeadString(head), "utf8"), pub, Buffer.from(signatureBase64, "base64"));
  } catch {
    return false;
  }
}

/** sha256(canonicalRecord(record without receipt) + receipt): the
 *  linkage value the next record in the chain carries as
 *  prevAuthorityHash. The service computes this inline today; this
 *  helper is the single definition. */
export function headReceiptHash(record: AuthorityEventRecord): string {
  const { receipt, ...rest } = record;
  return sha256Hex(canonicalRecord(rest) + receipt);
}

/** Full receipt verification from the authority's published public key.
 *  Returns the list of problems (empty = valid). Checks: schema version,
 *  keyId matches the expected key, signature verifies, payload hash
 *  matches the payload, and the record is internally consistent. It does
 *  NOT check chain continuity — use verifyAuthorityChain for that. */
export function verifyReceipt(
  record: AuthorityEventRecord,
  publicKeyPem: string,
  expectedKeyId: string | null,
): string[] {
  const problems: string[] = [];
  if (record.v !== AUDIT_AUTHORITY_SCHEMA_VERSION) problems.push(`schema version ${record.v} != ${AUDIT_AUTHORITY_SCHEMA_VERSION}`);
  if (expectedKeyId !== null && record.keyId !== expectedKeyId) {
    problems.push(`keyId ${record.keyId} != expected ${expectedKeyId}`);
  }
  if (record.hash !== computePayloadHash(record)) problems.push("payload hash does not match payload fields");
  const { receipt, ...rest } = record;
  if (!verifyReceiptSignature(rest, receipt, publicKeyPem)) problems.push("receipt signature invalid");
  return problems;
}

/** Verify a whole authority log (authority order) from the authority's own
 *  copy alone: receipt signatures, payload hashes, prevHash chain, and
 *  receipt linkage (prevAuthorityHash = sha256(canonical(prev) + receipt)).
 *  Returns problems; empty = the log is internally consistent. */
export function verifyAuthorityChain(
  events: AuthorityEventRecord[],
  publicKeyPem: string,
  expectedKeyId: string | null,
): string[] {
  const problems: string[] = [];
  let prevHash = GENESIS_HASH;
  let prevReceiptHash = "";
  for (let i = 0; i < events.length; i++) {
    const e = events[i]!;
    if (e.authoritySeq !== i + 1) problems.push(`authoritySeq ${e.authoritySeq} at position ${i + 1}: sequence is not gapless`);
    problems.push(...verifyReceipt(e, publicKeyPem, expectedKeyId).map((p) => `seq ${e.authoritySeq}: ${p}`));
    if (e.prevHash !== prevHash) problems.push(`seq ${e.authoritySeq}: prevHash ${e.prevHash} != head ${prevHash}`);
    if (e.prevAuthorityHash !== prevReceiptHash) problems.push(`seq ${e.authoritySeq}: prevAuthorityHash linkage broken`);
    prevHash = e.hash;
    const { receipt, ...rest } = e;
    prevReceiptHash = sha256Hex(canonicalRecord(rest) + receipt);
  }
  return problems;
}

const EVENT_ID_RE = /^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$/;

/** Submission validation (authority side, before any state is touched).
 *  Returns problems; empty = structurally valid. Note this does NOT check
 *  continuity (prevHash vs head) or idempotency — those need the store. */
export function validateSubmission(body: unknown): { problems: string[]; event: AuditEventSubmission | null } {
  if (typeof body !== "object" || body === null || Array.isArray(body)) {
    return { problems: ["body must be a JSON object"], event: null };
  }
  const b = body as Record<string, unknown>;
  const problems: string[] = [];
  const reqStr = (k: string) => {
    const v = b[k];
    if (typeof v !== "string" || v === "") problems.push(`missing or empty field ${k}`);
    return typeof v === "string" ? v : "";
  };
  const eventId = reqStr("eventId");
  if (eventId && !EVENT_ID_RE.test(eventId)) problems.push("eventId must match [A-Za-z0-9._-]{1,128}, starting alphanumeric");
  const localSeq = b.localSeq;
  if (typeof localSeq !== "number" || !Number.isInteger(localSeq) || localSeq < 1) problems.push("localSeq must be a positive integer");
  const actor = reqStr("actor");
  const action = reqStr("action");
  const entity = reqStr("entity");
  const prevHash = reqStr("prevHash");
  if (prevHash && !/^(?:[0-9a-f]{64}|GENESIS)$/.test(prevHash)) problems.push("prevHash must be a sha256 hex or GENESIS");
  const clientTs = reqStr("clientTs");
  if (clientTs && Number.isNaN(Date.parse(clientTs))) problems.push("clientTs is not a valid timestamp");
  let entityId: number | null = null;
  if (b.entityId !== null && b.entityId !== undefined) {
    if (typeof b.entityId !== "number" || !Number.isInteger(b.entityId)) problems.push("entityId must be an integer or null");
    else entityId = b.entityId;
  }
  if (b.hash !== undefined && typeof b.hash !== "string") problems.push("hash must be a string when present");
  if (problems.length > 0) return { problems, event: null };
  return {
    problems: [],
    event: {
      eventId,
      localSeq: localSeq as number,
      actor,
      action,
      entity,
      entityId,
      beforeJson: typeof b.beforeJson === "string" ? b.beforeJson : "",
      afterJson: typeof b.afterJson === "string" ? b.afterJson : "",
      prevHash,
      hash: typeof b.hash === "string" ? b.hash : undefined,
      clientTs,
    },
  };
}
