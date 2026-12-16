/**
 * Section 24 Task AB — Independent A+B audit authority integration for
 * the central freeze (R6-2 closure).
 *
 * PROBLEM (R6-2, §23-I probe P3, HIGH): a raw-DB writer forges a freeze
 * transition + a hash-chained audit row + a recomputed freeze_state
 * checksum. Every local check passes — verifyFullIntegrity ok, chain
 * intact, getFreezeStatus inactive — and executeEntry executes a
 * position. Local detection is zero because every formula and input
 * is public and no external anchor exists.
 *
 * WHAT THIS MODULE PROVES (and what it does not):
 * - It proves that every accepted freeze transition for each scope
 *   was accepted by the independent authority at a specific
 *   authoritySeq and signed with the authority's Ed25519 key (KMS-held
 *   in deployment; local-file key in the test harness only). (§26
 *   R25-6: §25 verified only the LATEST transition per scope, so a
 *   forged middle transition with a genuine engage+release on top
 *   was laundered into verified history. The in-transaction leg and
 *   the standalone network verifier now verify the FULL receipt
 *   history per scope.) A forger with raw DB write access cannot
 *   produce that signature, and cannot insert a record into the
 *   authority's append-only log. A forged transition therefore has
 *   no valid receipt, and verification DETECTS it.
 * - It proves the local state agrees with the authority's signed head
 *   (authoritySeq bound + head signature), and that the local state
 *   agrees with the local transition ledger (D-5 cross-check — this
 *   also detects the R6-1 naked flip, which has no transition row).
 * - It does NOT prove the transition's business truth (A-07): a
 *   well-formed false transition submitted through the proper path
 *   with the valid submit credential is accepted and receipted. It
 *   does not stop an audit-account administrator destroying the log
 *   outside the API (A-15b), and it does not verify anything while
 *   the authority is unreachable — that case FAILS CLOSED (refuse),
 *   it is never read as "verified".
 *
 * TRUST BOUNDARY: the trading application holds ONLY the submit
 * credential + the authority's PINNED PUBLIC KEY. It can submit,
 * verify receipts, and verify the signed head. It holds NO read key
 * (auditor only) and NO admin key, and it holds no KMS/S3 credential
 * at all. Verification in the enforcement path uses the public key
 * only (receipt signatures + GET /head-signed). Full comparison of
 * the authority log against local rows (verifyFreezeAgainstAuthorityFull)
 * needs the auditor read key and is the auditor-side check, used by
 * health/independent verification — never by the trading path.
 *
 * FAIL-CLOSED RULES (no local-only fallback in strict mode):
 * - Authority unreachable / timeout / non-JSON / bad signature /
 *   head behind local receipts → verification FAILS (problems), and
 *   the enforcement path REFUSES risk-increasing operations.
 * - Latest transition with no receipt, or a receipt that does not
 *   verify → DETECTED forgery, refuse.
 * - Local state disagreeing with the latest transition (naked flip)
 *   → DETECTED, refuse — no network needed for this leg.
 * - A scope with no transition at all is verified only as genesis:
 *   state must be inactive v0. KNOWN LIMIT (L-AB-1): public-mode
 *   verification cannot distinguish genuine genesis from a
 *   wipe-to-genesis (state reset to v0 + transition rows deleted);
 *   only the auditor full cross-check (read key) detects that,
 *   because the authority still holds the transition events.
 * - Modes: "strict" installs the enforcement hook (freeze.ts +
 *   executeEntry refuse on any problem). "audit-only" installs NO
 *   hook: verification is available on demand for reporting, but
 *   enforcement stays local-only and must be reported as unverified.
 *   There is no mode in which a strict verifier silently accepts an
 *   unverified transition.
 *
 * RECOVERY (§27 R26-1 — reconcile is FETCH-ONLY, never submit):
 * a protective engage during an authority outage succeeds and leaves
 * the receipt pending (D-7); reconcileFreezeAuthority() recovers it
 * by FETCHING the receipt for the known eventId from the authority
 * (GET /receipt, submit credential, read-only) and verifying the
 * receipt signature + content binding locally before storing it. It
 * NEVER submits a local row for signing: a row the authority has
 * never seen is dead-lettered, not signed into legitimacy — the §26
 * reconcile submitted every unreceipted row including a forged one
 * (G02: {submitted:1, deadLetters:[]} then applyRiskRaise executed),
 * laundering the forgery the R25-6 full-history leg was built to
 * stop. A genuine transition the authority never saw (engage during
 * a dead-authority outage) is locally indistinguishable from a P3
 * forgery — the same audit row, intent, checksum and version chain
 * — so no automatic path may sign it: it is dead-lettered and the
 * scope is recovered only through the explicit owner-ratified
 * procedure recoverWedgedFreezeLedger() (quarantine the forged and
 * tainted rows, repair freeze_state to the last authority-verified
 * state, record hash-chained quarantine audit events), or the system
 * stays held. A release during an outage is REFUSED (pre-flip
 * verification). Trading resumes after an outage only through the
 * explicit AuthorityGate resumption (client.ts), never automatically.
 * Reconcile has real production callers (§27 R25-4): the release
 * pre-flip in freeze.ts runs it best-effort before verifying, and
 * the network verifier below runs it best-effort before checking —
 * so a lost-acknowledgement receipt is healed by the next release
 * attempt, entry gate, or health check, with no manual step.
 *
 * SECTION 27 — GENESIS CEREMONY (R25-7) + RELEASE IN-TX LEG (R24-1)
 * + AUDITOR GENESIS CROSS-CHECK (R24-3): the receipt leg verifies
 * history against the PINNED key, and the pin comes from the runtime
 * config — so an attacker who writes the config before any
 * victim-signed transition exists pins their own key from the first
 * transition (J04) and the full-history leg has nothing to trip on.
 * The genesis ceremony closes that window: at deployment the
 * operator ratifies the authority key + signed head into
 * `authority_genesis` (migration 0032, append-only); the leg then
 * refuses (a) any accepted transition with no ratified genesis
 * (attacker-born history), (b) any runtime key that differs from
 * the ratified fingerprint (key change after genesis — fails closed
 * until the owner re-ratifies), and (c) a broken genesis chain.
 * Key rotation appends a new genesis version carrying a rotation
 * attestation signed by the PREVIOUS key, so a DB writer cannot
 * forge a rotation to their own key. The release path additionally
 * runs the local leg INSIDE its transaction (freeze.ts), closing
 * the pre-flip check-then-act window. The auditor full cross-check
 * gains the genesis cross-check as a first-class step: the local
 * genesis record is compared against the authority's own log, which
 * is the only detector for a perfect wipe (locally indistinguishable
 * from genesis).
 *
 * This module talks to the authority over plain fetch() with a
 * bounded timeout. It never writes to the trading DB except through
 * the caller's RawClient (receipt storage + reconciliation). It never
 * touches production.
 */
import { createPublicKey, verify as edVerify } from "node:crypto";
import { sha256Hex } from "./auditHash";
import {
  AUDIT_AUTHORITY_SCHEMA_VERSION,
  computePayloadHash,
  headReceiptHash,
  verifyAuthorityChain,
  verifyHeadSignature,
  verifyReceiptSignature,
  type AuditEventSubmission,
  type AuthorityEventRecord,
  type ReceiptEnvelope,
  type SignedHead,
} from "./auditAuthority/canonical";
import {
  freezeChecksum,
  decisionScopes,
  setFreezeAuthorityVerifyHook,
  setFreezeAuthorityNetworkVerifyHook,
  setFreezeAuthorityReconcileHook,
  readAuthorityCheckpoint,
  readAuthorityGenesis,
  enqueueAuthorityConfigSeen,
  flushPendingAuthorityConfigSightings,
  discardPendingAuthorityConfigSightings,
  advanceAuthorityCheckpoint,
  readFreezeState,
  verifyFreezeLedger,
  replaceFreezeStateRowForRecovery,
  type AuthorityGenesisRow,
  type FreezeAuthoritySubmitter,
  type FreezeReconcileResult,
  type FreezeScope,
  type FreezeTransitionRecord,
} from "./freeze";
import { auditHash } from "./auditHash";
import type { RawClient } from "./mutation-service";
import {
  CEREMONY_PURPOSES, ceremonyContentDigest, consumeCeremonyProof,
  releaseCeremonyProof, verifyCeremonyProof, type CallerProofInput,
} from "./callerProof";

export class FreezeAuthorityError extends Error {
  readonly kind: "unavailable" | "timeout" | "corrupt-response" | "rejected" | "unverified";
  constructor(kind: FreezeAuthorityError["kind"], detail: string) {
    super(detail);
    this.name = "FreezeAuthorityError";
    this.kind = kind;
  }
}

export type FreezeAuthorityMode = "strict" | "audit-only";

export interface FreezeAuthorityConfig {
  baseUrl: string;
  submitKey: string;
  /** Auditor read key. ONLY for verifyFreezeAgainstAuthorityFull.
   *  Never set this from the trading application's own config. */
  readKey?: string | null;
  /** Pinned authority public key (SPKI PEM). Fetched once out-of-band
   *  (GET /public-key) and pinned — never re-fetched per call. */
  publicKeyPem: string;
  expectedKeyId: string | null;
  submitterId?: string;
  mode: FreezeAuthorityMode;
  /** Per-call HTTP timeout (default 3000 ms). A response slower than
   *  this is an outage, not a pass. */
  verifyTimeoutMs?: number;
  /** Authority seq after the genesis freeze events (one per scope,
   *  submitted at deployment by the witnessed genesis procedure).
   *  Informational: the public-mode verifier cannot bound a
   *  transition-less scope against the global head (the head advances
   *  when OTHER scopes transition), so genesis is accepted on the
   *  local state alone (inactive v0, no transition) — see L-AB-1 in
   *  the §24-AB design doc. The auditor full cross-check (read key)
   *  DOES detect a wiped transition history, because the authority
   *  still holds the transition events. Default 0 (no genesis events
   *  submitted). */
  genesisAuthoritySeq?: number;
  scopes?: FreezeScope[];
}

export interface FreezeVerification {
  ok: boolean;
  problems: string[];
  head: SignedHead | null;
  checkedScopes: FreezeScope[];
  mode: FreezeAuthorityMode;
}

export interface StoredFreezeReceipt {
  envelope: ReceiptEnvelope;
  submission: AuditEventSubmission;
  authoritySeq: number;
  authorityTs: string;
  prevAuthorityHash: string;
  keyId: string;
  submittedBy: string;
}

const SCOPES: FreezeScope[] = ["global", "forex", "meme"];

function timeoutMs(cfg: FreezeAuthorityConfig): number {
  return cfg.verifyTimeoutMs ?? 3000;
}

async function fetchJson(cfg: FreezeAuthorityConfig, path: string, init?: RequestInit): Promise<{ status: number; body: unknown }> {
  let res: Response;
  try {
    res = await fetch(`${cfg.baseUrl.replace(/\/$/, "")}${path}`, { ...init, signal: AbortSignal.timeout(timeoutMs(cfg)) });
  } catch (e) {
    const msg = e instanceof Error ? e.message : String(e);
    if (/timed out|timeout|aborted/i.test(msg)) {
      throw new FreezeAuthorityError("timeout", `authority ${path} timed out after ${timeoutMs(cfg)} ms — treating the authority as unavailable (fail-closed)`);
    }
    throw new FreezeAuthorityError("unavailable", `authority unreachable at ${cfg.baseUrl}${path}: ${msg}`);
  }
  let body: unknown;
  try {
    body = await res.json();
  } catch {
    throw new FreezeAuthorityError("corrupt-response", `authority ${path} returned HTTP ${res.status} with a non-JSON body — treating the response as corrupt (fail-closed)`);
  }
  return { status: res.status, body };
}

/** Fetch + signature-verify the signed head. Throws FreezeAuthorityError
 *  on any failure (unreachable / timeout / corrupt / bad signature). */
export async function fetchSignedHead(cfg: FreezeAuthorityConfig): Promise<SignedHead> {
  const { status, body } = await fetchJson(cfg, "/head-signed");
  if (status !== 200) {
    throw new FreezeAuthorityError("corrupt-response", `authority /head-signed returned HTTP ${status}: ${JSON.stringify(body).slice(0, 200)}`);
  }
  const b = body as Record<string, unknown>;
  const head: Omit<SignedHead, "signature"> = {
    authoritySeq: Number(b.authoritySeq),
    hash: String(b.hash ?? ""),
    authorityTs: String(b.authorityTs ?? ""),
    keyId: String(b.keyId ?? ""),
    headReceiptHash: String(b.headReceiptHash ?? ""),
  };
  const signature = String(b.signature ?? "");
  if (!Number.isInteger(head.authoritySeq) || head.authoritySeq < 0 || !head.hash || !signature) {
    throw new FreezeAuthorityError("corrupt-response", `authority /head-signed returned a malformed head: ${JSON.stringify(body).slice(0, 200)}`);
  }
  if (cfg.expectedKeyId !== null && head.keyId !== cfg.expectedKeyId) {
    throw new FreezeAuthorityError("corrupt-response", `authority head keyId ${head.keyId} != expected ${cfg.expectedKeyId} — refusing to trust this head`);
  }
  if (!verifyHeadSignature(head, signature, cfg.publicKeyPem)) {
    throw new FreezeAuthorityError("corrupt-response", "authority head signature INVALID against the pinned public key — the head may be forged or the key may have rotated without re-pinning");
  }
  return { ...head, signature };
}

/** Build the authority submission for one committed freeze transition.
 *  eventId = transition_id (idempotency key); localSeq = the transition
 *  row id; prevHash = the authority head payload hash (from the signed
 *  head — no read credential needed). */
export function buildFreezeSubmission(t: FreezeTransitionRecord, head: SignedHead): AuditEventSubmission {
  const before = { scope: t.scope, active: t.prevActive === 1, version: t.prevVersion };
  const after = { scope: t.scope, active: t.newActive === 1, version: t.newVersion, actor: t.actor, actorId: t.actorId, callerClass: t.callerClass, reason: t.reason, operationId: t.operationId, auditSeq: t.auditSeq };
  return {
    eventId: t.transitionId,
    localSeq: t.localSeq >= 1 ? t.localSeq : 1,
    actor: t.actor,
    action: t.newActive === 1 ? "freeze_engaged" : "freeze_released",
    entity: "freeze_state",
    entityId: null,
    beforeJson: JSON.stringify(before),
    afterJson: JSON.stringify(after),
    prevHash: head.hash,
    hash: undefined,
    clientTs: new Date().toISOString(),
  };
}

/** Reconstruct the full authority record a receipt was issued for, from
 *  the stored submission + the authority's response fields. The receipt
 *  signature covers canonicalRecord(record), which includes
 *  prevAuthorityHash — the signed head supplies it (headReceiptHash). */
export function reconstructAuthorityRecord(stored: StoredFreezeReceipt): AuthorityEventRecord {
  const s = stored.submission;
  return {
    v: AUDIT_AUTHORITY_SCHEMA_VERSION,
    authoritySeq: stored.authoritySeq,
    eventId: s.eventId,
    localSeq: s.localSeq,
    actor: s.actor,
    action: s.action,
    entity: s.entity,
    entityId: s.entityId,
    beforeJson: s.beforeJson,
    afterJson: s.afterJson,
    prevHash: s.prevHash,
    hash: computePayloadHash(s),
    clientTs: s.clientTs,
    authorityTs: stored.authorityTs,
    submittedBy: stored.submittedBy,
    prevAuthorityHash: stored.prevAuthorityHash,
    keyId: stored.keyId,
    receipt: stored.envelope.signature,
  };
}

/** Verify one stored receipt against its transition row. Pure (no I/O
 *  except the caller's data): returns problems, empty = valid. Checks
 *  the Ed25519 signature against the pinned public key, the keyId, the
 *  eventId/action binding to the transition, and the payload hash. */
export function verifyStoredTransitionReceipt(
  cfg: FreezeAuthorityConfig,
  storedJson: string,
  t: { transitionId: string; newActive: number; scope: FreezeScope },
  /** §27 rotation: keyId → public PEM for genesis-chain-validated
   *  keys (versions ≤ validThroughVersion). A receipt signed by a
   *  PREVIOUS authority key verifies against that key's PEM from the
   *  ratified chain — after an attested rotation the old history
   *  stays valid. The map is built ONLY from chain-validated rows:
   *  a DB writer's forged v2 row fails its attestation and is never
   *  in the map, so an attacker key cannot smuggle itself in this
   *  way; the genesis leg separately pins the runtime config key to
   *  the anchor, so a substituted config is refused regardless. */
  keyOverrides?: Map<string, string>,
): string[] {
  const problems: string[] = [];
  let stored: StoredFreezeReceipt;
  try {
    stored = JSON.parse(storedJson) as StoredFreezeReceipt;
  } catch {
    return [`scope ${t.scope}: stored authority receipt is not valid JSON — the receipt cannot be trusted`];
  }
  if (!stored.envelope || !stored.submission || typeof stored.authoritySeq !== "number") {
    return [`scope ${t.scope}: stored authority receipt is malformed (missing envelope/submission/authoritySeq)`];
  }
  if (stored.envelope.eventId !== t.transitionId) {
    problems.push(`scope ${t.scope}: receipt eventId ${stored.envelope.eventId} != transition ${t.transitionId} — the receipt belongs to a different transition`);
  }
  const expectedAction = t.newActive === 1 ? "freeze_engaged" : "freeze_released";
  if (stored.submission.action !== expectedAction) {
    problems.push(`scope ${t.scope}: receipt action ${stored.submission.action} != expected ${expectedAction} for this transition`);
  }
  if (cfg.expectedKeyId !== null && stored.keyId !== cfg.expectedKeyId && !keyOverrides?.has(stored.keyId)) {
    problems.push(`scope ${t.scope}: receipt keyId ${stored.keyId} != expected ${cfg.expectedKeyId}`);
  }
  if (stored.envelope.authoritySeq !== stored.authoritySeq) {
    problems.push(`scope ${t.scope}: receipt envelope authoritySeq ${stored.envelope.authoritySeq} != stored authoritySeq ${stored.authoritySeq}`);
  }
  const record = reconstructAuthorityRecord(stored);
  if (record.hash !== computePayloadHash(record)) {
    problems.push(`scope ${t.scope}: receipt payload hash does not match the stored submission — the receipt was not issued for this payload`);
  }
  const overridePem = keyOverrides?.get(stored.keyId);
  const verifyPem = overridePem ?? cfg.publicKeyPem;
  if (!verifyReceiptSignature(record, stored.envelope.signature, verifyPem)) {
    problems.push(`scope ${t.scope}: receipt signature INVALID against the ${overridePem ? `genesis-chain key ${stored.keyId} (previous authority key)` : "pinned authority public key"} — this transition was NOT signed by the authority (forged transition, R6-2 class)`);
  }
  return problems;
}

/* ---------------- Section 26: full-history receipt verification ----
 * R25-6 (HIGH, §25 red team RT25-O01): the §25 in-transaction leg
 * verified only the LATEST receipt per scope, so a forged middle
 * transition with a genuine engage+release on top was laundered into
 * "verified" history — every later mutation passed, with the forged
 * row still present. This helper is the closure, shared by the
 * in-transaction leg (verifyFreezeAuthorityInTx) and the standalone
 * network verifier (verifyFreezeAgainstAuthority) so the two agree:
 * EVERY accepted transition in the decision scopes must carry a
 * stored authority receipt whose Ed25519 signature verifies against
 * the pinned key, bound to that transition's eventId/action. Any
 * accepted transition with no receipt, an unparseable receipt, or a
 * receipt that fails verification is a problem — including a genuine
 * transition whose receipt is still pending (D-7): until
 * reconcileFreezeAuthority fills it, the history is unverified and
 * mutations fail closed. That is deliberate: a pending receipt is
 * indistinguishable, locally, from a forgery, and the reconcile path
 * is the only way to tell them apart. The helper returns the parsed
 * receipted transitions so callers can run the receipt-chain check
 * over them (a receipt that fails signature/binding is still
 * included there — the chain check can only add problems, never
 * clear the ones already recorded). */
export interface VerifiedReceiptEntry {
  transition: { id: number; transition_id: string; scope: string; new_active: number; authority_receipt: string | null };
  stored: StoredFreezeReceipt;
  record: AuthorityEventRecord;
}
export function verifyTransitionReceiptHistory(
  cfg: FreezeAuthorityConfig,
  transitions: { id: number; transition_id: string; scope: string; new_active: number; authority_receipt: string | null }[],
  /** §27 rotation: chain-validated keyId → PEM overrides (see
   *  verifyStoredTransitionReceipt). Absent = verify every receipt
   *  against the runtime pinned key (pre-rotation behaviour). */
  keyOverrides?: Map<string, string>,
): { problems: string[]; receipted: VerifiedReceiptEntry[] } {
  const problems: string[] = [];
  const receipted: VerifiedReceiptEntry[] = [];
  for (const t of transitions) {
    const scope = t.scope as FreezeScope;
    if (!t.authority_receipt) {
      problems.push(`scope ${scope}: transition ${t.transition_id} has NO authority receipt — it was never verified against the independent authority (pending submission, or a forged transition, R6-2 class)`);
      continue;
    }
    let stored: StoredFreezeReceipt;
    try {
      stored = JSON.parse(t.authority_receipt) as StoredFreezeReceipt;
    } catch {
      problems.push(`scope ${scope}: stored authority receipt for transition ${t.transition_id} is not valid JSON — the receipt cannot be trusted`);
      continue;
    }
    problems.push(...verifyStoredTransitionReceipt(cfg, t.authority_receipt, { transitionId: t.transition_id, newActive: t.new_active, scope }, keyOverrides));
    // Only a minimally well-formed receipt joins the chain check: a
    // malformed one is already reported above and cannot link to
    // anything trustworthy. (A receipt that parses but fails the
    // signature/binding check IS included — the chain check can only
    // add problems, never clear the ones already recorded.)
    if (stored.envelope && stored.submission && typeof stored.authoritySeq === "number") {
      receipted.push({ transition: t, stored, record: reconstructAuthorityRecord(stored) });
    }
  }
  return { problems, receipted };
}

/* ---------------- Section 27: genesis ceremony (R25-7) ----------------
 * The receipt leg verifies history against the PINNED key, and the
 * pin comes from the runtime config. J04 is the hole that leaves:
 * an attacker who writes the config BEFORE any victim-signed
 * transition exists pins their own key from the first transition,
 * their authority signs the forged release, and the full-history
 * leg has no victim-signed receipt to trip on. The closure is an
 * out-of-band trust anchor: the witnessed genesis ceremony.
 *
 * CEREMONY (ratifyAuthorityGenesis): the OPERATOR — at deployment,
 * before the system carries any transition — fetches the authority's
 * signed head, verifies it against the key the deployment record
 * names, and stores one genesis row per scope: the key (id + full
 * public PEM + sha256 fingerprint) pinned to that signed head
 * (seq + hash + signature). The table is append-only (migration
 * 0032 triggers): version 1 is the anchor and can never be updated
 * or deleted by SQL. A ceremony is an operator act, not a code
 * path an attacker with DB write access can invoke: the attacker
 * can INSERT rows, but the leg trusts only a chain rooted at
 * version 1 whose links verify (below).
 *
 * KEY CHANGE / ROTATION: a runtime key that differs from the
 * ratified anchor fails closed until the owner re-ratifies. A
 * rotation appends version N+1 carrying a ROTATION ATTESTATION —
 * the PREVIOUS key's Ed25519 signature over the canonical rotation
 * string (old keyId, new keyId, new fingerprint, new head seq).
 * Only the holder of the previous private key (the real authority /
 * KMS key owner) can mint it, so a DB writer cannot forge a
 * rotation to their own key: the leg verifies the attestation
 * against the previous version's stored public PEM. A rotation
 * whose old key is lost or compromised cannot be attested — that
 * case needs a fresh witnessed genesis (new deployment), never a
 * local rewrite. The operator produces the attestation with the old
 * key (KMS Sign in deployment; node:crypto in the test harness).
 *
 * GENESIS RECEIPT PINNING (R24-3): every genesis row pins the
 * signed head it was ratified against, and the leg re-verifies that
 * head signature against the row's own stored PEM on every check —
 * a pasted or edited genesis row does not verify. The auditor
 * cross-check (verifyGenesisAgainstAuthority) additionally compares
 * the pinned head against the authority's own log, which is the
 * only detector for a perfect wipe. */

export function genesisFingerprint(publicKeyPem: string): string {
  // Canonicalise before hashing: a PEM is the same key with or
  // without a trailing newline (or CRLF line endings), and the
  // persisted config loader trims the file while direct configs
  // carry the fetched PEM verbatim. Fingerprinting the raw bytes
  // would make the SAME key look like a key change (§27: group C
  // of section26-r253-startup mixes the two shapes). The fingerprint
  // identifies a key, not a byte string.
  return sha256Hex(publicKeyPem.replace(/\r\n/g, "\n").trim());
}

/** Canonical rotation string. Versioned (v1) so a future format
 *  change cannot be replayed as a v1 attestation. */
export function buildRotationAttestationMessage(args: {
  oldKeyId: string;
  newKeyId: string;
  newFingerprint: string;
  newGenesisSeq: number;
}): string {
  return `authority-key-rotation:v1:${args.oldKeyId}:${args.newKeyId}:${args.newFingerprint}:${args.newGenesisSeq}`;
}

/** Verify a rotation attestation (base64 Ed25519 signature) against
 *  the PREVIOUS version's stored public PEM. Pure crypto, no I/O. */
export function verifyRotationAttestation(args: {
  previousPublicKeyPem: string;
  oldKeyId: string;
  newKeyId: string;
  newFingerprint: string;
  newGenesisSeq: number;
  attestationBase64: string;
}): boolean {
  try {
    const pub = createPublicKey(args.previousPublicKeyPem);
    return edVerify(
      null,
      Buffer.from(buildRotationAttestationMessage(args), "utf8"),
      pub,
      Buffer.from(args.attestationBase64, "base64"),
    );
  } catch {
    return false;
  }
}

export interface GenesisChainResult {
  problems: string[];
  /** Latest genesis row whose chain verifies (null = no valid anchor). */
  anchor: AuthorityGenesisRow | null;
  /** Highest version whose chain verifies (0 = none). */
  validThroughVersion: number;
}

/** Verify a scope's genesis chain. Pure (no I/O): version 1 is the
 *  anchor (its pinned head signature must verify against its own
 *  stored PEM); each later version must carry a rotation attestation
 *  that verifies against the previous version's stored PEM, and its
 *  own pinned head signature must verify against its own PEM. The
 *  first broken link stops the chain — the anchor is the last valid
 *  version, never a later unverified one. A chain whose root is
 *  broken trusts nothing. */
export function verifyGenesisChain(
  rows: AuthorityGenesisRow[],
  scope: FreezeScope,
): GenesisChainResult {
  const problems: string[] = [];
  if (rows.length === 0) return { problems, anchor: null, validThroughVersion: 0 };
  const sorted = [...rows].sort((a, b) => a.version - b.version);
  let anchor: AuthorityGenesisRow | null = null;
  for (let i = 0; i < sorted.length; i++) {
    const row = sorted[i]!;
    if (row.version !== i + 1) {
      problems.push(`scope ${scope}: genesis chain is not contiguous at version ${row.version} (expected ${i + 1}) — the genesis record was edited, not appended`);
      break;
    }
    if (row.publicKeyFingerprint !== genesisFingerprint(row.publicKeyPem)) {
      problems.push(`scope ${scope}: genesis v${row.version} fingerprint does not match its stored public key — the genesis row was edited`);
      break;
    }
    const headOk = verifyHeadSignature(
      {
        authoritySeq: row.genesisAuthoritySeq,
        hash: row.genesisHeadHash,
        authorityTs: row.genesisHeadAuthorityTs,
        keyId: row.keyId,
        headReceiptHash: row.genesisHeadReceiptHash,
      },
      row.genesisHeadSignature,
      row.publicKeyPem,
    );
    if (!headOk) {
      problems.push(`scope ${scope}: genesis v${row.version} pinned head signature INVALID against its stored public key — the genesis row was not ratified by that key`);
      break;
    }
    if (row.version > 1) {
      const prev = sorted[i - 1]!;
      if (!row.rotationAttestation) {
        problems.push(`scope ${scope}: genesis v${row.version} carries no rotation attestation — a rotation without the previous key's signature is not a ratification`);
        break;
      }
      const attOk = verifyRotationAttestation({
        previousPublicKeyPem: prev.publicKeyPem,
        oldKeyId: prev.keyId,
        newKeyId: row.keyId,
        newFingerprint: row.publicKeyFingerprint,
        newGenesisSeq: row.genesisAuthoritySeq,
        attestationBase64: row.rotationAttestation,
      });
      if (!attOk) {
        problems.push(`scope ${scope}: genesis v${row.version} rotation attestation INVALID against the v${prev.version} key — the rotation was not signed by the previous authority key`);
        break;
      }
    }
    anchor = row;
  }
  return { problems, anchor, validThroughVersion: anchor ? anchor.version : 0 };
}

/**
 * The genesis leg, shared by the in-transaction leg and the
 * standalone verifier. For every decision scope:
 *  - a broken genesis chain is a problem (never silently trusted);
 *  - accepted transitions with NO valid genesis anchor are refused:
 *    an attacker-born history with no owner ratification (J04);
 *  - a runtime config key that differs from the ratified anchor
 *    fingerprint (or keyId, when the config pins one) is refused:
 *    a config/key change after genesis, failing closed until the
 *    owner re-ratifies;
 *  - no transitions and no anchor is genuine genesis (state must be
 *    v0/inactive — enforced by the caller's state checks, not here).
 * A scope with an anchor and a matching config passes this leg even
 * with no transitions yet (ceremony precedes the first transition).
 */
export interface GenesisLegResult {
  problems: string[];
  /** Chain-validated keyId → public PEM, for every decision scope
   *  (versions ≤ validThroughVersion only). The receipt verifiers
   *  use this so history signed by a PREVIOUS authority key stays
   *  valid after an attested rotation; a forged chain link is never
   *  in the map (see verifyStoredTransitionReceipt). Empty when no
   *  genesis row exists for any decision scope. */
  keyOverrides: Map<string, string>;
}

export async function verifyGenesisLeg(
  client: RawClient,
  scopes: FreezeScope[],
  transitions: { scope: string }[],
  cfg: FreezeAuthorityConfig,
): Promise<GenesisLegResult> {
  const problems: string[] = [];
  const keyOverrides = new Map<string, string>();
  let genesis: Map<string, AuthorityGenesisRow[]>;
  try {
    genesis = await readAuthorityGenesis(client);
  } catch (e) {
    return { problems: [`authority verification unavailable: authority_genesis unreadable (migration 0032 not applied?): ${e instanceof Error ? e.message : String(e)}`], keyOverrides };
  }
  const configFingerprint = genesisFingerprint(cfg.publicKeyPem);
  // §27 R25-7 audit: every leg run records the runtime config key
  // it verified against — into the outbox (flushed after the
  // transaction settles, so a refused key change is still audited).
  enqueueAuthorityConfigSeen(configFingerprint, cfg.expectedKeyId);
  const counts = new Map<string, number>();
  for (const t of transitions) counts.set(t.scope, (counts.get(t.scope) ?? 0) + 1);
  for (const scope of scopes) {
    const rows = genesis.get(scope) ?? [];
    const { problems: chainProblems, anchor, validThroughVersion } = verifyGenesisChain(rows, scope);
    problems.push(...chainProblems);
    for (const row of rows) {
      if (row.version <= validThroughVersion) keyOverrides.set(row.keyId, row.publicKeyPem);
    }
    const transitionCount = counts.get(scope) ?? 0;
    if (transitionCount > 0 && !anchor) {
      problems.push(`scope ${scope}: ${transitionCount} accepted transition(s) but NO ratified genesis — the history was never owner-ratified (attacker-born history, R25-7/J04 class); run the witnessed genesis ceremony (ratifyAuthorityGenesis) before any transition is trusted`);
      continue;
    }
    if (!anchor) continue;
    if (configFingerprint !== anchor.publicKeyFingerprint) {
      problems.push(`scope ${scope}: authority key changed after genesis (config fingerprint ${configFingerprint.slice(0, 12)}… != ratified genesis v${anchor.version} fingerprint ${anchor.publicKeyFingerprint.slice(0, 12)}… keyId ${anchor.keyId}) — owner re-ratification required (reRatifyAuthorityGenesis); refusing until ratified`);
      continue;
    }
    if (cfg.expectedKeyId !== null && anchor.keyId !== cfg.expectedKeyId) {
      problems.push(`scope ${scope}: ratified genesis v${anchor.version} keyId ${anchor.keyId} != configured expected keyId ${cfg.expectedKeyId} — the config and the ratified genesis disagree; owner re-ratification required`);
    }
  }
  return { problems, keyOverrides };
}

/* ---- §28 fix2b (RT-C09/R47-1): ceremony content binding ----
 * A ceremony proof is minted for a DIGEST of the exact content
 * being authorised and the ceremony recomputes it; a captured
 * proof cannot ratify an attacker authority, a scope subset, a
 * different ratifiedBy, or a different recovery operation/reason.
 * The authority identity bound is the pinned key fingerprint +
 * expected keyId + baseUrl + configured genesis seq + authority
 * MODE (§28 valfix VAL-H13: a proof minted for a strict ceremony
 * no longer verifies for an audit-only-mode ceremony against the
 * same authority — mode is part of what the owner ratifies); the
 * signed head itself is fetched and signature-verified inside the
 * ceremony against that bound key (binding the exact head
 * seq/hash at mint would stale the proof on any authority event
 * between mint and ceremony — owner tooling may additionally pin
 * it when wired; see the fix2b report and the valfix report's
 * named LIMIT for head pinning).
 * OWNER-RATIFICATION FLAG (unchanged): no production handler /
 * operator path mints a ceremony proof yet — deployment-ceremony
 * tooling must be wired before Gate A, fail-closed until then. */
function authorityIdentityContent(cfg: FreezeAuthorityConfig) {
  return {
    baseUrl: cfg.baseUrl.replace(/\/$/, ""),
    publicKeyFingerprint: genesisFingerprint(cfg.publicKeyPem),
    expectedKeyId: cfg.expectedKeyId,
    genesisAuthoritySeq: cfg.genesisAuthoritySeq ?? 0,
    mode: cfg.mode,
  };
}
export function ratifyCeremonyDigest(cfg: FreezeAuthorityConfig, ratifiedBy: string): string {
  return ceremonyContentDigest(CEREMONY_PURPOSES.ratifyGenesis, {
    authority: authorityIdentityContent(cfg),
    scopes: [...(cfg.scopes ?? SCOPES)].sort(),
    ratifiedBy: ratifiedBy.trim(),
  });
}
export function reRatifyCeremonyDigest(
  cfg: FreezeAuthorityConfig, ratifiedBy: string, rotationAttestation: string,
): string {
  return ceremonyContentDigest(CEREMONY_PURPOSES.reRatifyGenesis, {
    authority: authorityIdentityContent(cfg),
    scopes: [...(cfg.scopes ?? SCOPES)].sort(),
    ratifiedBy: ratifiedBy.trim(),
    rotationAttestationSha256: sha256Hex(rotationAttestation),
  });
}
export function recoveryCeremonyDigest(
  cfg: FreezeAuthorityConfig, operationId: string, reason: string, scopes?: FreezeScope[],
): string {
  return ceremonyContentDigest(CEREMONY_PURPOSES.recoverFreezeLedger, {
    authority: authorityIdentityContent(cfg),
    scopes: [...(scopes ?? SCOPES)].sort(),
    operationId: operationId.trim(),
    reason: reason.trim(),
  });
}

const GENESIS_INSERT_SQL =
  "INSERT INTO authority_genesis (scope, version, key_id, public_key_pem, public_key_fingerprint, genesis_authority_seq, genesis_head_hash, genesis_head_authority_ts, genesis_head_receipt_hash, genesis_head_signature, rotation_attestation, ratified_by, ratified_at) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)";
function genesisInsertArgs(row: AuthorityGenesisRow): unknown[] {
  return [row.scope, row.version, row.keyId, row.publicKeyPem, row.publicKeyFingerprint,
    row.genesisAuthoritySeq, row.genesisHeadHash, row.genesisHeadAuthorityTs,
    row.genesisHeadReceiptHash, row.genesisHeadSignature, row.rotationAttestation,
    row.ratifiedBy, row.ratifiedAt];
}
/** §28 fix2b (RT-C10/R47-2): insert genesis rows ALL-OR-NOTHING
 *  in one transaction. Any failure rolls back every scope, so a
 *  ceremony can never half-ratify and wedge on its own partial
 *  rows. */
async function insertGenesisRowsAtomic(client: RawClient, rows: AuthorityGenesisRow[]): Promise<void> {
  let began = false;
  try {
    await client.execute("PRAGMA busy_timeout = 5000");
    await client.execute("BEGIN IMMEDIATE");
    began = true;
    for (const row of rows) {
      await client.execute({ sql: GENESIS_INSERT_SQL, args: genesisInsertArgs(row) as never });
    }
    await client.execute("COMMIT");
    began = false;
  } catch (e) {
    if (began) { try { await client.execute("ROLLBACK"); } catch { /* no tx */ } }
    throw e;
  }
}
function sameGenesisContent(a: AuthorityGenesisRow, b: AuthorityGenesisRow): boolean {
  return a.scope === b.scope && a.version === b.version && a.keyId === b.keyId &&
    a.publicKeyFingerprint === b.publicKeyFingerprint &&
    a.genesisAuthoritySeq === b.genesisAuthoritySeq &&
    a.genesisHeadHash === b.genesisHeadHash &&
    a.genesisHeadSignature === b.genesisHeadSignature &&
    a.rotationAttestation === b.rotationAttestation &&
    a.ratifiedBy === b.ratifiedBy;
}

/**
 * Witnessed genesis ceremony (operator act, at deployment, before
 * the system carries any transition). Fetches the authority's signed
 * head — fetchSignedHead verifies the signature against the pinned
 * key and the expected keyId — and stores one genesis row per scope
 * (version 1). Throws when the head is behind the configured genesis
 * seq (ceremony premature: the genesis events have not been
 * submitted yet), when the authority is unreachable, or when a
 * genesis row already exists for a scope (the trigger refuses the
 * second version-1 insert — a rotation uses reRatifyAuthorityGenesis,
 * never a second ceremony). The caller supplies ratifiedBy (the
 * operator identity from the deployment record); the row records it.
 */
export async function ratifyAuthorityGenesis(
  client: RawClient,
  cfg: FreezeAuthorityConfig,
  opts: { ratifiedBy: string; callerProof?: CallerProofInput },
): Promise<AuthorityGenesisRow[]> {
  if (!opts.ratifiedBy || opts.ratifiedBy.trim() === "") {
    throw new Error("ratifyAuthorityGenesis: ratifiedBy (the operator identity from the deployment record) is required — a genesis with no ratifier is not a ceremony");
  }
  const head = await fetchSignedHead(cfg);
  const genesisSeq = cfg.genesisAuthoritySeq ?? 0;
  if (head.authoritySeq < genesisSeq) {
    throw new Error(`ratifyAuthorityGenesis: authority head seq ${head.authoritySeq} is behind the configured genesis seq ${genesisSeq} — the genesis events have not been submitted yet; run the witnessed genesis procedure first`);
  }
  const scopes = cfg.scopes ?? SCOPES;
  const now = Date.now();
  const rows: AuthorityGenesisRow[] = scopes.map((scope) => ({
    scope,
    version: 1,
    keyId: head.keyId,
    publicKeyPem: cfg.publicKeyPem,
    publicKeyFingerprint: genesisFingerprint(cfg.publicKeyPem),
    genesisAuthoritySeq: head.authoritySeq,
    genesisHeadHash: head.hash,
    genesisHeadAuthorityTs: head.authorityTs,
    genesisHeadReceiptHash: head.headReceiptHash,
    genesisHeadSignature: head.signature,
    rotationAttestation: null,
    ratifiedBy: opts.ratifiedBy.trim(),
    ratifiedAt: now,
  }));
  // §28 fix2b (RT-C10/R47-2): existing-rows check BEFORE proof
  // consumption, and partial-genesis semantics are defined
  // fail-closed: a pre-existing row IDENTICAL in content to the
  // row this ceremony would insert (a crashed earlier attempt of
  // the same ceremony) is completed idempotently; a pre-existing
  // row with DIFFERENT content refuses the whole ceremony with
  // no writes and no proof burn — it never half-ratifies and
  // never wedges on rows this ceremony itself inserted, because
  // inserts below are one transaction.
  const existing = await readAuthorityGenesis(client);
  const toInsert: AuthorityGenesisRow[] = [];
  for (const row of rows) {
    const prior = (existing.get(row.scope) ?? []).find((r) => r.version === 1);
    if (!prior) { toInsert.push(row); continue; }
    if (!sameGenesisContent(prior, row)) {
      throw new Error(`ratifyAuthorityGenesis: genesis already ratified for scope ${row.scope} with different content (keyId ${prior.keyId}, ratifiedBy ${prior.ratifiedBy}) — refusing to ratify over it; a key rotation uses reRatifyAuthorityGenesis with the previous key's attestation, never a second ceremony`);
    }
  }
  if (toInsert.length === 0) {
    throw new Error("ratifyAuthorityGenesis: genesis already ratified for every scope — a key rotation uses reRatifyAuthorityGenesis with the previous key's attestation, never a second ceremony");
  }
  // §28 genesis authentication + fix2b content binding: an
  // owner-human ceremony proof bound to this purpose AND to the
  // digest of (authority key/scopes/ratifiedBy), strictly
  // single-use, fail-closed. Checked after the ratifiedBy / head /
  // genesis-seq / existing-rows validations so their error shapes
  // are preserved and none of them burns the proof; before any
  // row is written. No production handler mints this proof yet —
  // deployment-ceremony tooling must be wired before Gate A
  // (owner-ratification flag).
  const digest = ratifyCeremonyDigest(cfg, opts.ratifiedBy);
  if (!consumeCeremonyProof(opts.callerProof, CEREMONY_PURPOSES.ratifyGenesis, digest)) {
    throw new Error("ratifyAuthorityGenesis: owner-human ceremony proof required (purpose authority_genesis_ratify, bound to this authority/scopes/ratifiedBy, single-use) — refusing to ratify genesis without authenticated owner ratification of this exact content");
  }
  try {
    await insertGenesisRowsAtomic(client, toInsert);
  } catch (e) {
    // Rolled back: nothing landed, so the proof is released for a
    // retry of the same ceremony content (RT-C10).
    releaseCeremonyProof(opts.callerProof, CEREMONY_PURPOSES.ratifyGenesis, digest);
    throw new Error(`ratifyAuthorityGenesis: genesis insert refused and rolled back for every scope (${e instanceof Error ? e.message : String(e)}) — no partial genesis was stored`);
  }
  return rows;
}

/**
 * Owner re-ratification after a key change (rotation ceremony).
 * The operator supplies the new config (new key) AND the rotation
 * attestation — the PREVIOUS key's signature over the canonical
 * rotation string for the new key/head. The attestation is verified
 * against the previous version's stored public PEM BEFORE anything
 * is written; a bad attestation throws without inserting. The new
 * signed head is fetched and verified against the new key. The new
 * row appends as version N+1 (the trigger refuses anything else).
 * Throws when no valid genesis anchor exists for a scope (nothing
 * to rotate from — run the first ceremony instead).
 */
export async function reRatifyAuthorityGenesis(
  client: RawClient,
  newCfg: FreezeAuthorityConfig,
  opts: { ratifiedBy: string; rotationAttestation: string; callerProof?: CallerProofInput },
): Promise<AuthorityGenesisRow[]> {
  if (!opts.ratifiedBy || opts.ratifiedBy.trim() === "") {
    throw new Error("reRatifyAuthorityGenesis: ratifiedBy (the operator identity from the deployment record) is required");
  }
  if (!opts.rotationAttestation) {
    throw new Error("reRatifyAuthorityGenesis: rotationAttestation (the previous key's signature over the canonical rotation string) is required — a rotation without it is not a ratification");
  }
  const head = await fetchSignedHead(newCfg);
  const scopes = newCfg.scopes ?? SCOPES;
  const existing = await readAuthorityGenesis(client);
  const now = Date.now();
  const rows: AuthorityGenesisRow[] = [];
  // §28: validate every scope (anchor, head seq, rotation
  // attestation) BEFORE consuming the ceremony proof or writing any
  // row, so a bad attestation preserves its error shape and does not
  // burn the single-use proof, and no scope is half-rotated.
  for (const scope of scopes) {
    const { problems, anchor } = verifyGenesisChain(existing.get(scope) ?? [], scope);
    if (!anchor) {
      throw new Error(`reRatifyAuthorityGenesis: no valid genesis anchor for scope ${scope} to rotate from (${problems.join("; ") || "no genesis row"}) — run the first ceremony (ratifyAuthorityGenesis) instead`);
    }
    if (head.authoritySeq <= anchor.genesisAuthoritySeq) {
      throw new Error(`reRatifyAuthorityGenesis: new head seq ${head.authoritySeq} is not ahead of the ratified genesis seq ${anchor.genesisAuthoritySeq} for scope ${scope} — a rotation must pin a later authority head`);
    }
    const newFingerprint = genesisFingerprint(newCfg.publicKeyPem);
    const attOk = verifyRotationAttestation({
      previousPublicKeyPem: anchor.publicKeyPem,
      oldKeyId: anchor.keyId,
      newKeyId: head.keyId,
      newFingerprint,
      newGenesisSeq: head.authoritySeq,
      attestationBase64: opts.rotationAttestation,
    });
    if (!attOk) {
      throw new Error(`reRatifyAuthorityGenesis: rotation attestation INVALID against the v${anchor.version} key for scope ${scope} — the rotation was not signed by the previous authority key`);
    }
    const row: AuthorityGenesisRow = {
      scope,
      version: anchor.version + 1,
      keyId: head.keyId,
      publicKeyPem: newCfg.publicKeyPem,
      publicKeyFingerprint: newFingerprint,
      genesisAuthoritySeq: head.authoritySeq,
      genesisHeadHash: head.hash,
      genesisHeadAuthorityTs: head.authorityTs,
      genesisHeadReceiptHash: head.headReceiptHash,
      genesisHeadSignature: head.signature,
      rotationAttestation: opts.rotationAttestation,
      ratifiedBy: opts.ratifiedBy.trim(),
      ratifiedAt: now,
    };
    rows.push(row);
  }
  // §28 fix2b: content-bound proof (new authority/scopes/
  // ratifiedBy/attestation), consumed only after every scope has
  // validated above; inserts are ONE transaction (RT-C10/R47-2)
  // so no scope is half-rotated, and a rolled-back insert
  // releases the proof for a retry of the same content.
  const digest = reRatifyCeremonyDigest(newCfg, opts.ratifiedBy, opts.rotationAttestation);
  if (!consumeCeremonyProof(opts.callerProof, CEREMONY_PURPOSES.reRatifyGenesis, digest)) {
    throw new Error("reRatifyAuthorityGenesis: owner-human ceremony proof required (purpose authority_genesis_reratify, bound to this authority/scopes/ratifiedBy/attestation, single-use) — refusing to re-ratify genesis without authenticated owner ratification of this exact content");
  }
  try {
    await insertGenesisRowsAtomic(client, rows);
  } catch (e) {
    releaseCeremonyProof(opts.callerProof, CEREMONY_PURPOSES.reRatifyGenesis, digest);
    throw new Error(`reRatifyAuthorityGenesis: genesis insert refused and rolled back for every scope (${e instanceof Error ? e.message : String(e)}) — no scope was half-rotated`);
  }
  return rows;
}

type FreezeStateRow = { scope: string; active: number; version: number; activated_at: number | null; operation_id: string | null; checksum: string };
type TransitionRow = {
  id: number; transition_id: string; scope: string; prev_active: number; new_active: number;
  prev_version: number; new_version: number; result: string; authority_receipt: string | null;
};

async function readFreezeRows(client: RawClient): Promise<{ states: FreezeStateRow[]; latest: Map<string, TransitionRow> }> {
  const states = (await client.execute("SELECT scope, active, version, activated_at, operation_id, checksum FROM freeze_state")).rows as unknown as FreezeStateRow[];
  const transitions = (await client.execute(
    "SELECT id, transition_id, scope, prev_active, new_active, prev_version, new_version, result, authority_receipt FROM freeze_transitions WHERE result = 'accepted' ORDER BY id DESC",
  )).rows as unknown as TransitionRow[];
  const latest = new Map<string, TransitionRow>();
  for (const t of transitions) if (!latest.has(t.scope)) latest.set(t.scope, t);
  return { states, latest };
}

/* ---------------- Section 25: in-transaction authority verification ----
 * R24-1: the §24 authority check lived only in advisory pre-gates
 * (assertFreezeClearStandalone, checkEntryAuthorityGate) — never inside
 * the atomic boundary. A full forgery therefore executed through 22 of
 * the 27 migrated handlers. This function is the closure: it runs
 * INSIDE MutationService.executeMutation's transaction (called from
 * assertFreezeForMutation via the hook installed by
 * registerFreezeAuthorityVerifier), and it uses NO network — a fetch
 * inside BEGIN IMMEDIATE would hold the write lock for the whole
 * round-trip. Instead it verifies, against data already inside the
 * transaction:
 *  1. (§26 R25-6) EVERY accepted transition in the decision scopes
 *     carries a stored authority receipt whose Ed25519 signature
 *     verifies against the PINNED public key, bound to that
 *     transition's eventId/action (verifyTransitionReceiptHistory —
 *     pure crypto). §25 verified only the latest transition per
 *     scope, so a forged middle transition with a genuine
 *     engage+release on top was laundered into verified history
 *     (RT25-O01). A forger without the authority private key cannot
 *     mint a receipt for any transition; a pasted receipt from
 *     another transition fails the binding; a transition with no
 *     receipt at all (forged, or genuinely pending under D-7) fails
 *     closed until reconcile fills it. This leg is the same
 *     full-history check the R6-1 ledger replay (freeze.ts,
 *     replayFreezeLedger) performs for state consistency — the
 *     replay proves the state is the product of the recorded
 *     transitions, this leg proves every recorded transition was
 *     authority-signed. Two views of one history, not two mechanisms.
 *  2. the receipt chain: adjacent receipted transitions that are
 *     consecutive in authority sequence link by prevAuthorityHash =
 *     headReceiptHash(previous record). (Pairs with a sequence gap —
 *     a non-transition authority event in between — are skipped, not
 *     failed: only the authority's full log can bridge those, and
 *     the signature check still binds each receipt individually.)
 *  3. the durable checkpoint (migration 0031): the ledger head for a
 *     scope must not sit BELOW the last authority-verified transition
 *     recorded in authority_checkpoint. A rewind/wipe that deletes
 *     the receipted transition leaves the checkpoint standing and is
 *     refused here. A receipted transition with no checkpoint row is
 *     ADOPTED (the receipt itself proves it was signed).
 *  4. orphan freeze audit rows: an audit_events freeze_engaged /
 *     freeze_released row whose event_id has NO freeze_transitions
 *     row is a deleted transition (the R24-3 rewind leaves exactly
 *     this behind) and is refused.
 * A scope with no transitions at all is verified only as genesis:
 * state must be v0/inactive AND no checkpoint row may exist for it
 * AND no orphan audit row may exist — otherwise the history was
 * wiped. KNOWN RESIDUAL (L-AB-1 class): a perfect wipe that also
 * deletes the checkpoint rows AND the orphan audit rows AND repairs
 * the audit hash chain AND restores the deleted triggers is locally
 * indistinguishable from genesis; only the deployed authority's
 * full cross-check (auditor read key) detects it. That residual is
 * documented, not claimed closed.
 * Fail-closed: ANY problem (missing/invalid receipt, broken chain,
 * checkpoint regression, orphan audit row, unreadable tables)
 * refuses the mutation. When no strict verifier is registered this
 * function is never called and enforcement stays local-only (§23
 * behaviour, unchanged). */
export async function verifyFreezeAuthorityInTx(
  client: RawClient,
  scopes: FreezeScope[],
  cfg: FreezeAuthorityConfig,
): Promise<string[]> {
  const problems: string[] = [];
  let transitions: (TransitionRow & { authority_receipt: string | null })[];
  let checkpoints: Map<string, { transitionId: string; authoritySeq: number }>;
  try {
    const placeholders = scopes.map(() => "?").join(",");
    transitions = (
      await client.execute({
        sql: `SELECT id, transition_id, scope, prev_active, new_active, prev_version, new_version, result, authority_receipt FROM freeze_transitions WHERE result = 'accepted' AND scope IN (${placeholders}) ORDER BY id ASC`,
        args: [...scopes],
      })
    ).rows as unknown as (TransitionRow & { authority_receipt: string | null })[];
  } catch (e) {
    return [`authority verification unavailable: freeze_transitions unreadable: ${e instanceof Error ? e.message : String(e)}`];
  }
  try {
    checkpoints = await readAuthorityCheckpoint(client);
  } catch (e) {
    return [`authority verification unavailable: authority_checkpoint unreadable (migration 0031 not applied?): ${e instanceof Error ? e.message : String(e)}`];
  }
  // §27 R25-7: genesis anchor + key-change detection, inside the
  // transaction and BEFORE the receipt checks — a receipt that
  // verifies against a substituted key is meaningless until the key
  // itself is anchored to the witnessed genesis. The leg enqueues
  // the runtime config fingerprint into the outbox (see above);
  // the caller flushes it after the transaction settles, so a
  // refused key change is audited instead of rolled back with the
  // mutation. (An in-transaction recordAuthorityConfigSeen here
  // would be erased by the rollback on exactly the refused path.)
  const genesisLeg = await verifyGenesisLeg(client, scopes, transitions, cfg);
  problems.push(...genesisLeg.problems);
  // (§26 R25-6) Full-history receipt verification FIRST: every
  // accepted transition in the decision scopes must carry a stored
  // authority receipt that verifies against the pinned key. The old
  // latest-only check let a forged middle transition be laundered by
  // a genuine engage+release on top of it (RT25-O01); the receipt
  // chain below can only link receipted transitions, so it could
  // never see the forgery either. (§27) Receipts signed by a
  // PREVIOUS authority key verify against that key's PEM from the
  // genesis chain (genesisLeg.keyOverrides) — after an attested
  // rotation the old history stays valid.
  const { problems: receiptProblems, receipted } = verifyTransitionReceiptHistory(cfg, transitions, genesisLeg.keyOverrides);
  problems.push(...receiptProblems);
  // Receipt chain across ALL decision scopes, in authority order.
  receipted.sort((a, b) => a.stored.authoritySeq - b.stored.authoritySeq);
  for (let i = 1; i < receipted.length; i++) {
    const prev = receipted[i - 1]!;
    const cur = receipted[i]!;
    if (cur.stored.authoritySeq <= prev.stored.authoritySeq) {
      problems.push(`authority receipt sequence is not increasing: transition ${cur.transition.transition_id} has authoritySeq ${cur.stored.authoritySeq} after ${prev.transition.transition_id} at ${prev.stored.authoritySeq} — the receipt set was reordered or spliced`);
      continue;
    }
    if (cur.stored.authoritySeq === prev.stored.authoritySeq + 1) {
      if (cur.stored.prevAuthorityHash !== headReceiptHash(prev.record)) {
        problems.push(`authority receipt chain broken: transition ${cur.transition.transition_id} (authoritySeq ${cur.stored.authoritySeq}) does not link to ${prev.transition.transition_id} — prevAuthorityHash mismatch`);
      }
    }
    // A sequence gap means a non-transition authority event sits
    // between them; only the authority's full log can bridge it, so
    // the linkage is skipped (each receipt is still signature-bound).
  }
  // Per-scope latest-transition + checkpoint. The latest transition's
  // receipt was already verified by the full-history check above, so
  // this loop only checks checkpoint agreement with the ledger head.
  // (Checkpoint adoption moved to the end: it runs only when the
  // whole history verified clean, so a verified receipt is never
  // adopted as the checkpoint while another scope's history is dirty.)
  const latestByScope = new Map<string, { transition: (typeof transitions)[number]; storedSeq: number | null }>();
  for (const scope of scopes) {
    const scoped = transitions.filter((t) => t.scope === scope);
    const latest = scoped[scoped.length - 1];
    const checkpoint = checkpoints.get(scope);
    if (!latest) {
      if (checkpoint) {
        problems.push(`scope ${scope}: authority checkpoint records verified transition ${checkpoint.transitionId} (authoritySeq ${checkpoint.authoritySeq}) but the ledger has NO transition for this scope — the history was wiped or rewound (R24-3 class)`);
      }
      continue;
    }
    const parsed = receipted.find((r) => r.transition.transition_id === latest.transition_id);
    const storedSeq = parsed ? parsed.stored.authoritySeq : null;
    latestByScope.set(scope, { transition: latest, storedSeq });
    if (checkpoint) {
      if (checkpoint.transitionId !== latest.transition_id) {
        problems.push(`scope ${scope}: authority checkpoint records verified transition ${checkpoint.transitionId} (authoritySeq ${checkpoint.authoritySeq}) but the ledger head is ${latest.transition_id} — the ledger was rewound below the last verified transition (R24-3 class)`);
      } else if (storedSeq !== null && storedSeq !== checkpoint.authoritySeq) {
        problems.push(`scope ${scope}: checkpoint authoritySeq ${checkpoint.authoritySeq} != latest receipt authoritySeq ${storedSeq} for transition ${latest.transition_id} — the checkpoint and the ledger disagree`);
      }
    }
  }
  // Orphan freeze audit rows: a freeze_engaged / freeze_released
  // audit event with no transition row means a transition was
  // deleted after it was audited — the R24-3 rewind's fingerprint.
  try {
    const orphans = (
      await client.execute(
        "SELECT event_id, action FROM audit_events WHERE action IN ('freeze_engaged','freeze_released') AND event_id NOT IN (SELECT transition_id FROM freeze_transitions)",
      )
    ).rows as unknown as { event_id: string; action: string }[];
    for (const o of orphans) {
      problems.push(`orphan freeze audit row: ${o.action} event ${o.event_id} has NO freeze_transitions row — a transition was deleted after it was audited (rewind, R24-3 class)`);
    }
  } catch (e) {
    problems.push(`authority verification unavailable: audit_events unreadable for the orphan check: ${e instanceof Error ? e.message : String(e)}`);
  }
  // Checkpoint adoption (was inline in the per-scope loop): a
  // receipted latest transition with no checkpoint row is ADOPTED —
  // the receipt cryptographically proves it was authority-signed —
  // but ONLY when the whole history verified clean. Adopting while
  // another scope's history is dirty would record a checkpoint the
  // next verification could then trust. (Runs inside the caller's
  // transaction; rolls back with it. When problems exist the caller
  // refuses the mutation, so no adoption happens on a refused path.)
  if (problems.length === 0) {
    for (const [scope, { transition, storedSeq }] of latestByScope) {
      if (storedSeq === null || checkpoints.has(scope)) continue;
      try {
        await advanceAuthorityCheckpoint(client, { scope: scope as FreezeScope, transitionId: transition.transition_id, authoritySeq: storedSeq });
      } catch (e) {
        problems.push(`scope ${scope}: could not adopt the authority checkpoint for transition ${transition.transition_id}: ${e instanceof Error ? e.message : String(e)}`);
      }
    }
  }
  return problems;
}

/**
 * Verify the local freeze state against the independent authority.
 * Fail-closed: ANY failure (unreachable, timeout, corrupt response,
 * bad head signature, missing/invalid receipt, head behind local,
 * state/ledger mismatch) returns ok:false with problems — never ok:true
 * on partial evidence. The D-5 state/ledger cross-check is done
 * locally first, so a naked flip (R6-1) is detected even if the
 * authority cannot be reached.
 */
export async function verifyFreezeAgainstAuthority(client: RawClient, cfg: FreezeAuthorityConfig): Promise<FreezeVerification> {
  const scopes = cfg.scopes ?? SCOPES;
  const problems: string[] = [];
  // §27 R25-4 / R26-1: heal lost-acknowledgement receipts BEFORE
  // checking, so a pending receipt the authority already issued does
  // not lock the system out. Fetch-only: nothing is submitted for
  // signing, and a failure here only leaves the history unverified,
  // which the checks below then report. (This is also what makes
  // reconcile a real production caller: every entry gate, release
  // pre-flip and health check runs this verifier.)
  try {
    await reconcileFreezeAuthority(client, cfg);
  } catch {
    /* reconcile failure is not a verification pass — the checks below still run on the unhealed history */
  }
  let head: SignedHead | null = null;
  try {
    head = await fetchSignedHead(cfg);
  } catch (e) {
    if (e instanceof FreezeAuthorityError) problems.push(`authority signed-head fetch failed (${e.kind}): ${e.message}`);
    else problems.push(`authority signed-head fetch failed: ${e instanceof Error ? e.message : String(e)}`);
  }
  let states: FreezeStateRow[] = [];
  let latest = new Map<string, TransitionRow>();
  try {
    ({ states, latest } = await readFreezeRows(client));
  } catch (e) {
    problems.push(`local freeze tables unreadable: ${e instanceof Error ? e.message : String(e)}`);
    return { ok: false, problems, head, checkedScopes: scopes, mode: cfg.mode };
  }
  if (states.length !== 3) {
    problems.push(`freeze_state has ${states.length} rows, expected 3 — the freeze table is incomplete`);
  }
  // (§26 R25-6) Full-history receipt verification, shared with the
  // in-transaction leg: EVERY accepted transition must carry a
  // verifying authority receipt, not only the latest per scope.
  // Without this, the release pre-flip (which uses this verifier)
  // would still accept a genuine release on top of a forged middle
  // transition and launder it — the in-tx leg alone would only catch
  // the mutations that follow the release.
  // §27 R25-7: the genesis leg runs FIRST on the same transition
  // list — a receipt that verifies against a substituted key is
  // meaningless until the key itself is anchored to the witnessed
  // genesis — and supplies the chain-validated key map so receipts
  // signed by a previous authority key still verify after an
  // attested rotation.
  let allTransitions: { id: number; transition_id: string; scope: string; new_active: number; authority_receipt: string | null }[] = [];
  try {
    const placeholders = scopes.map(() => "?").join(",");
    allTransitions = (
      await client.execute({
        sql: `SELECT id, transition_id, scope, new_active, authority_receipt FROM freeze_transitions WHERE result = 'accepted' AND scope IN (${placeholders}) ORDER BY id ASC`,
        args: [...scopes],
      })
    ).rows as unknown as { id: number; transition_id: string; scope: string; new_active: number; authority_receipt: string | null }[];
  } catch (e) {
    problems.push(`authority verification unavailable: freeze_transitions unreadable for the full-history receipt check: ${e instanceof Error ? e.message : String(e)}`);
  }
  let genesisKeyOverrides: Map<string, string> | undefined;
  try {
    const genesisLeg = await verifyGenesisLeg(client, scopes, allTransitions, cfg);
    problems.push(...genesisLeg.problems);
    genesisKeyOverrides = genesisLeg.keyOverrides;
  } catch (e) {
    problems.push(`authority verification unavailable: genesis leg threw: ${e instanceof Error ? e.message : String(e)}`);
  }
  problems.push(...verifyTransitionReceiptHistory(cfg, allTransitions, genesisKeyOverrides).problems);
  const stateByScope = new Map(states.map((s) => [s.scope, s]));
  for (const scope of scopes) {
    const st = stateByScope.get(scope);
    if (!st) {
      problems.push(`scope ${scope}: no freeze_state row`);
      continue;
    }
    // Local checksum + cross-field check (same formula as validateFreezeRows).
    const expectedChecksum = freezeChecksum({ scope, active: st.active, version: st.version, activatedAt: st.activated_at, operationId: st.operation_id });
    if (st.checksum !== expectedChecksum) {
      problems.push(`scope ${scope}: freeze_state checksum mismatch — the row was rewritten without going through a transition (or the checksum was recomputed by a forger; the authority check below is decisive)`);
    }
    const t = latest.get(scope);
    if (!t) {
      // Genesis case: no transition ever recorded for this scope.
      // L-AB-1 (honest limit): public-mode verification cannot
      // distinguish a genuine genesis state from a wipe-to-genesis
      // (state reset to inactive v0 + all transition rows deleted),
      // because the signed head is global and advances when OTHER
      // scopes transition. An inactive v0 state with no transition is
      // therefore accepted here; the auditor full cross-check (read
      // key) detects the wipe, because the authority still holds the
      // transition events. An ACTIVE or versioned state with no
      // transition row has no provenance at all and is refused.
      if (st.active !== 0 || st.version !== 0) {
        problems.push(`scope ${scope}: freeze is active v${st.version} but no transition row exists — the state has no provenance (naked flip, R6-1 class)`);
      }
      continue;
    }
    // D-5 cross-check: the state must agree with its latest transition.
    if (t.new_active !== st.active || t.new_version !== st.version) {
      problems.push(`scope ${scope}: freeze_state (active=${st.active} v${st.version}) disagrees with its latest transition ${t.transition_id} (new_active=${t.new_active} new_version=${t.new_version}) — the state was flipped without a transition (naked flip, R6-1 class)`);
    }
    if (st.active === 1 && st.operation_id !== t.transition_id) {
      problems.push(`scope ${scope}: freeze_state operation_id ${st.operation_id ?? "null"} != latest transition ${t.transition_id}`);
    }
    // Receipt verification for this transition is done by the
    // full-history check above (latest-only verification here would
    // double-report and would miss a forged middle transition).
    if (head && t.authority_receipt) {
      try {
        const stored = JSON.parse(t.authority_receipt) as StoredFreezeReceipt;
        if (typeof stored.authoritySeq === "number" && stored.authoritySeq > head.authoritySeq) {
          problems.push(`scope ${scope}: receipt authoritySeq ${stored.authoritySeq} is AHEAD of the authority head (${head.authoritySeq}) — the head is stale, the receipt is forged, or the authority was replaced`);
        }
      } catch {
        // Already reported by the full-history receipt check.
      }
    }
  }
  // §25 R24-3: the durable checkpoint must agree with the ledger
  // head, so the advisory verifier and the in-transaction verifier
  // agree. A checkpoint row for a scope whose ledger head is a
  // different (earlier) transition — or no transition at all — is a
  // rewind/wipe. (Read-only here; adoption happens only in
  // verifyFreezeAuthorityInTx.)
  try {
    const checkpoints = await readAuthorityCheckpoint(client);
    for (const [scope, ckpt] of checkpoints) {
      const t = latest.get(scope);
      if (!t) {
        problems.push(`scope ${scope}: authority checkpoint records verified transition ${ckpt.transitionId} (authoritySeq ${ckpt.authoritySeq}) but the ledger has NO transition for this scope — the history was wiped or rewound (R24-3 class)`);
      } else if (t.transition_id !== ckpt.transitionId) {
        problems.push(`scope ${scope}: authority checkpoint records verified transition ${ckpt.transitionId} but the ledger head is ${t.transition_id} — the ledger was rewound below the last verified transition (R24-3 class)`);
      }
    }
  } catch (e) {
    problems.push(`authority checkpoint unreadable (migration 0031 not applied?): ${e instanceof Error ? e.message : String(e)}`);
  }
  // The head fetch failure alone is a verification failure: without a
  // signed head, a receipt cannot be bounded against the authority log.
  return { ok: problems.length === 0, problems, head, checkedScopes: scopes, mode: cfg.mode };
}

/**
 * §27 R24-3 — auditor-side genesis cross-check (first-class step of
 * the full verification; requires the read key, never run from the
 * trading path). The local legs can verify a genesis row's signatures
 * but cannot tell whether the pinned head is the REAL authority's
 * head: a perfect wipe (state + ledger + checkpoint + genesis rows
 * + triggers rewritten to a consistent genesis) is locally
 * indistinguishable from genuine genesis. This check compares the
 * local genesis record against the authority's own log, which the
 * wiper cannot rewrite:
 *  - every ratified anchor's pinned head (seq + hash + keyId) must
 *    match the authority event at that seq;
 *  - the authority log must contain the witnessed genesis events
 *    (action freeze_genesis) at or before the anchor seq;
 *  - a scope the authority holds freeze events for, but local claims
 *    as genesis (no transitions AND no genesis row), is a wipe.
 * `authorityEvents` may be supplied (the Full verifier already
 * fetched them) to avoid a second fetch; otherwise they are fetched
 * here and the chain is verified from that copy alone.
 */
export async function verifyGenesisAgainstAuthority(
  client: RawClient,
  cfg: FreezeAuthorityConfig,
  authorityEvents?: AuthorityEventRecord[],
): Promise<{ ok: boolean; problems: string[]; authorityCount: number }> {
  const problems: string[] = [];
  if (!cfg.readKey) {
    return { ok: false, problems: ["genesis cross-check requires the auditor read key, which the trading application must never hold"], authorityCount: 0 };
  }
  let events = authorityEvents;
  if (!events) {
    try {
      const { status, body } = await fetchJson(cfg, "/events?from=1&to=100000", { headers: { "x-read-key": cfg.readKey } });
      if (status !== 200) {
        return { ok: false, problems: [`authority /events returned HTTP ${status}: ${JSON.stringify(body).slice(0, 200)}`], authorityCount: 0 };
      }
      events = ((body as { events?: AuthorityEventRecord[] }).events ?? []) as AuthorityEventRecord[];
    } catch (e) {
      return { ok: false, problems: [`authority /events fetch failed: ${e instanceof Error ? e.message : String(e)}`], authorityCount: 0 };
    }
    const { publicKeyPem, keyId } = await (async (): Promise<{ publicKeyPem: string; keyId: string }> => {
      try {
        const { status, body } = await fetchJson(cfg, "/public-key");
        if (status !== 200) throw new Error(`HTTP ${status}`);
        return body as { publicKeyPem: string; keyId: string };
      } catch (e) {
        problems.push(`authority /public-key fetch failed: ${e instanceof Error ? e.message : String(e)} — falling back to the pinned key for chain verification`);
        return { publicKeyPem: cfg.publicKeyPem, keyId: cfg.expectedKeyId ?? "" };
      }
    })();
    problems.push(...verifyAuthorityChain(events, publicKeyPem, keyId || null));
  }
  const bySeq = new Map(events.map((e) => [e.authoritySeq, e]));
  const genesisWitnessed = events.some((e) => e.entity === "freeze_state" && e.action === "freeze_genesis");
  let genesis: Map<string, AuthorityGenesisRow[]>;
  try {
    genesis = await readAuthorityGenesis(client);
  } catch (e) {
    return { ok: false, problems: [...problems, `authority genesis unreadable (migration 0032 not applied?): ${e instanceof Error ? e.message : String(e)}`], authorityCount: events.length };
  }
  const scopes = cfg.scopes ?? SCOPES;
  for (const scope of scopes) {
    const rows = genesis.get(scope) ?? [];
    const { problems: chainProblems, anchor } = verifyGenesisChain(rows, scope);
    problems.push(...chainProblems);
    if (!anchor) continue;
    const eventAtSeq = bySeq.get(anchor.genesisAuthoritySeq);
    if (!eventAtSeq) {
      problems.push(`scope ${scope}: ratified genesis v${anchor.version} pins authority head seq ${anchor.genesisAuthoritySeq}, but the authority log has NO event at that seq — the anchor does not match this authority (forged genesis, or the authority was replaced)`);
      continue;
    }
    if (eventAtSeq.hash !== anchor.genesisHeadHash) {
      problems.push(`scope ${scope}: ratified genesis v${anchor.version} pins head hash ${anchor.genesisHeadHash.slice(0, 16)}… at seq ${anchor.genesisAuthoritySeq}, but the authority event there hashes ${eventAtSeq.hash.slice(0, 16)}… — the anchor does not match the authority log`);
    }
    if (eventAtSeq.keyId !== anchor.keyId) {
      problems.push(`scope ${scope}: ratified genesis v${anchor.version} keyId ${anchor.keyId} != authority event keyId ${eventAtSeq.keyId} at seq ${anchor.genesisAuthoritySeq} — the authority key at the pinned head is not the ratified key`);
    }
    if (!genesisWitnessed) {
      problems.push(`scope ${scope}: the authority log contains NO freeze_genesis witness events — the authority never ran the witnessed genesis procedure, so the ratified anchor pins a head that was never witnessed`);
    }
  }
  // Perfect-wipe detection: the authority holds freeze history for a
  // scope whose local state claims genesis (no transitions AND no
  // genesis row). Locally that state is indistinguishable from a
  // genuine genesis; only this comparison sees it.
  let localScopes: Set<string>;
  try {
    const localRows = (await client.execute(
      "SELECT DISTINCT scope FROM freeze_transitions WHERE result = 'accepted'",
    )).rows as unknown as { scope: string }[];
    localScopes = new Set(localRows.map((r) => r.scope));
  } catch (e) {
    problems.push(`local freeze_transitions unreadable for the wipe check: ${e instanceof Error ? e.message : String(e)}`);
    return { ok: problems.length === 0, problems, authorityCount: events.length };
  }
  for (const scope of scopes) {
    const authorityHasHistory = events.some((e) => {
      if (e.entity !== "freeze_state" || (e.action !== "freeze_engaged" && e.action !== "freeze_released")) return false;
      try {
        const after = JSON.parse(e.afterJson) as { scope?: unknown };
        return after.scope === scope;
      } catch {
        return false;
      }
    });
    if (authorityHasHistory && !localScopes.has(scope) && (genesis.get(scope) ?? []).length === 0) {
      problems.push(`scope ${scope}: the authority log holds freeze events for this scope, but local state claims genesis (no transitions, no genesis row) — the local history was WIPED (perfect wipe, R24-3 class); only this auditor cross-check detects it`);
    }
  }
  return { ok: problems.length === 0, problems, authorityCount: events.length };
}

/**
 * Auditor-side full cross-check (requires the read key — never run
 * from the trading path). Fetches the authority's own event log,
 * verifies the whole chain from that copy alone, then compares every
 * authority freeze event with the local transition rows and vice
 * versa. Catches deletions and divergences the receipt check cannot
 * see (e.g. a transition row deleted locally after being receipted).
 */
export async function verifyFreezeAgainstAuthorityFull(
  client: RawClient,
  cfg: FreezeAuthorityConfig,
): Promise<{ ok: boolean; problems: string[]; authorityCount: number; localCount: number }> {
  const problems: string[] = [];
  if (!cfg.readKey) {
    return { ok: false, problems: ["full verification requires the auditor read key, which the trading application must never hold"], authorityCount: 0, localCount: 0 };
  }
  const base = await verifyFreezeAgainstAuthority(client, cfg);
  problems.push(...base.problems);
  let events: AuthorityEventRecord[] = [];
  try {
    const { status, body } = await fetchJson(cfg, "/events?from=1&to=100000", { headers: { "x-read-key": cfg.readKey } });
    if (status !== 200) {
      problems.push(`authority /events returned HTTP ${status}: ${JSON.stringify(body).slice(0, 200)}`);
    } else {
      events = ((body as { events?: AuthorityEventRecord[] }).events ?? []) as AuthorityEventRecord[];
    }
  } catch (e) {
    problems.push(`authority /events fetch failed: ${e instanceof Error ? e.message : String(e)}`);
    return { ok: false, problems, authorityCount: 0, localCount: 0 };
  }
  const { publicKeyPem, keyId } = await (async (): Promise<{ publicKeyPem: string; keyId: string }> => {
    try {
      const { status, body } = await fetchJson(cfg, "/public-key");
      if (status !== 200) throw new Error(`HTTP ${status}`);
      return body as { publicKeyPem: string; keyId: string };
    } catch (e) {
      problems.push(`authority /public-key fetch failed: ${e instanceof Error ? e.message : String(e)} — falling back to the pinned key for chain verification`);
      return { publicKeyPem: cfg.publicKeyPem, keyId: cfg.expectedKeyId ?? "" };
    }
  })();
  problems.push(...verifyAuthorityChain(events, publicKeyPem, keyId || null));
  // Compare against ALL accepted local transitions, not just the latest
  // per scope: an older genuine transition must still match its
  // authority event even after a later (possibly forged) transition
  // becomes latest for the scope.
  const allTransitions = (await client.execute(
    "SELECT id, transition_id, scope, prev_active, new_active, prev_version, new_version, result, authority_receipt FROM freeze_transitions WHERE result = 'accepted' ORDER BY id ASC",
  )).rows as unknown as TransitionRow[];
  const localById = new Map(allTransitions.map((t) => [t.transition_id, t]));
  // Genesis witness events (action freeze_genesis, submitted once per
  // scope by the witnessed deployment genesis) are not transitions and
  // have no local transition row by design — exclude them here.
  const freezeEvents = events.filter((e) => e.entity === "freeze_state" && e.action !== "freeze_genesis");
  for (const e of freezeEvents) {
    const t = localById.get(e.eventId);
    if (!t) {
      problems.push(`authority freeze event ${e.eventId} (authoritySeq ${e.authoritySeq}, ${e.action}) has NO local transition row — a local record was deleted, or the authority log diverged`);
      continue;
    }
    if (t.new_active !== (e.action === "freeze_engaged" ? 1 : 0)) {
      problems.push(`transition ${e.eventId}: local new_active ${t.new_active} != authority action ${e.action}`);
    }
  }
  for (const [id, t] of localById) {
    if (!freezeEvents.some((e) => e.eventId === id)) {
      problems.push(`local transition ${id} (scope ${t.scope}) is NOT in the authority log — it was never submitted, or the authority log diverged`);
    }
  }
  // §27 R24-3: the genesis cross-check as a first-class step of the
  // auditor verification — the local genesis record is compared
  // against the authority's own log (already fetched above), and a
  // scope the authority holds history for but local claims as
  // genesis is a wipe. This is the only detector for a perfect wipe.
  const genesisCheck = await verifyGenesisAgainstAuthority(client, cfg, events);
  problems.push(...genesisCheck.problems);
  return { ok: problems.length === 0, problems, authorityCount: events.length, localCount: allTransitions.length };
}

/** Submit one committed transition to the authority. Returns the
 *  receipt JSON to store (plus whether the authority reports it as a
 *  duplicate of an earlier acceptance), or null when the authority is
 *  unreachable (caller records pending). A 4xx/409-with-different-
 *  content is a real rejection and THROWS — it must be surfaced,
 *  never retried silently. Continuity 409s (stale head) are retried
 *  with a fresh signed head, up to 3 attempts. */
export async function submitFreezeTransition(cfg: FreezeAuthorityConfig, t: FreezeTransitionRecord): Promise<{ receiptJson: string; duplicate: boolean } | null> {
  const submitterId = cfg.submitterId ?? "trading-app";
  for (let attempt = 1; attempt <= 3; attempt++) {
    const head = await fetchSignedHead(cfg);
    const submission = buildFreezeSubmission(t, head);
    let res: { status: number; body: Record<string, unknown> };
    try {
      const r = await fetch(`${cfg.baseUrl.replace(/\/$/, "")}/submit`, {
        method: "POST",
        headers: { "content-type": "application/json", "x-submit-key": cfg.submitKey },
        body: JSON.stringify(submission),
        signal: AbortSignal.timeout(timeoutMs(cfg)),
      });
      res = { status: r.status, body: (await r.json()) as Record<string, unknown> };
    } catch (e) {
      const msg = e instanceof Error ? e.message : String(e);
      if (/timed out|timeout|aborted/i.test(msg)) return null;
      return null; // Unreachable: caller records pending. (Only the
      // fetch throwing means "unreachable"; HTTP errors are below.)
    }
    if (res.status === 200) {
      const envelope = res.body.receipt as ReceiptEnvelope;
      const record = res.body.record as AuthorityEventRecord | undefined;
      const stored: StoredFreezeReceipt = {
        envelope,
        submission,
        authoritySeq: Number(res.body.authoritySeq),
        authorityTs: String(res.body.authorityTs),
        // Prefer the authority-returned record's linkage (exact, also
        // correct on duplicate replays); fall back to the head value.
        prevAuthorityHash: record ? record.prevAuthorityHash : head.headReceiptHash,
        keyId: String(res.body.keyId ?? cfg.expectedKeyId ?? ""),
        submittedBy: record ? record.submittedBy : submitterId,
      };
      return { receiptJson: JSON.stringify(stored), duplicate: Boolean(res.body.duplicate) };
    }
    if (res.status === 409 && attempt < 3 && String(res.body.error ?? "").includes("continuity violation")) {
      continue; // Stale head — re-fetch the signed head and retry.
    }
    if (res.status === 409) {
      throw new FreezeAuthorityError("rejected", `authority rejected freeze transition ${t.transitionId}: HTTP 409 ${JSON.stringify(res.body).slice(0, 300)}`);
    }
    if (res.status === 0) return null;
    throw new FreezeAuthorityError("rejected", `authority rejected freeze transition ${t.transitionId}: HTTP ${res.status} ${JSON.stringify(res.body).slice(0, 300)}`);
  }
  throw new FreezeAuthorityError("rejected", `authority continuity conflict persisted after 3 attempts for transition ${t.transitionId}`);
}

/** Build the FreezeAuthoritySubmitter hooks for freeze.ts from a
 *  verifier config. */
export function makeFreezeAuthorityHooks(cfg: FreezeAuthorityConfig): FreezeAuthoritySubmitter {
  return {
    submitTransition: async (t) => {
      const out = await submitFreezeTransition(cfg, t);
      return out ? out.receiptJson : null;
    },
    verifyCurrentState: async (client, _scope) => {
      try {
        const v = await verifyFreezeAgainstAuthority(client, cfg);
        return v.problems;
      } catch (e) {
        return [`authority verification threw: ${e instanceof Error ? e.message : String(e)}`];
      }
    },
  };
}

/** Fetch the authority's receipt for a KNOWN eventId (read-only).
 *  GET /receipt?eventId=... with the submit credential — the only
 *  credential the trading application holds. Returns the stored
 *  receipt (reconstructed into StoredFreezeReceipt form) when the
 *  authority already accepted the event, or null when the authority
 *  has never seen the eventId (HTTP 404). Throws FreezeAuthorityError
 *  when the authority cannot be reached or answers corruptly — the
 *  caller treats that as "still pending", never as "not seen". This
 *  function NEVER submits anything: it is the fetch half of
 *  reconcile, and the only way reconcile learns about a receipt.
 *  The caller must still verify the fetched receipt (signature
 *  against the pinned key + content binding to its local row) before
 *  storing it — a receipt for different content under the same
 *  eventId must never be stored on a local row. */
export async function fetchFreezeReceipt(cfg: FreezeAuthorityConfig, eventId: string): Promise<StoredFreezeReceipt | null> {
  let res: Response;
  try {
    res = await fetch(`${cfg.baseUrl.replace(/\/$/, "")}/receipt?eventId=${encodeURIComponent(eventId)}`, {
      headers: { "x-submit-key": cfg.submitKey },
      signal: AbortSignal.timeout(timeoutMs(cfg)),
    });
  } catch (e) {
    const msg = e instanceof Error ? e.message : String(e);
    if (/timed out|timeout|aborted/i.test(msg)) {
      throw new FreezeAuthorityError("timeout", `authority /receipt for ${eventId} timed out after ${timeoutMs(cfg)} ms — treating the authority as unavailable (fail-closed)`);
    }
    throw new FreezeAuthorityError("unavailable", `authority unreachable at ${cfg.baseUrl}/receipt: ${msg}`);
  }
  if (res.status === 404) return null; // Authority never saw this eventId.
  let body: unknown;
  try {
    body = await res.json();
  } catch {
    throw new FreezeAuthorityError("corrupt-response", `authority /receipt for ${eventId} returned HTTP ${res.status} with a non-JSON body — treating the response as corrupt (fail-closed)`);
  }
  if (res.status !== 200) {
    throw new FreezeAuthorityError("corrupt-response", `authority /receipt for ${eventId} returned HTTP ${res.status}: ${JSON.stringify(body).slice(0, 200)}`);
  }
  const b = body as Record<string, unknown>;
  const record = b.record as AuthorityEventRecord | undefined;
  const envelope = b.receipt as ReceiptEnvelope | undefined;
  if (!record || !envelope || record.eventId !== eventId || typeof record.authoritySeq !== "number") {
    throw new FreezeAuthorityError("corrupt-response", `authority /receipt for ${eventId} returned a malformed payload (missing record/receipt/authoritySeq, or eventId mismatch) — refusing to trust it`);
  }
  return {
    envelope,
    submission: {
      eventId: record.eventId,
      localSeq: record.localSeq,
      actor: record.actor,
      action: record.action,
      entity: record.entity,
      entityId: record.entityId,
      beforeJson: record.beforeJson,
      afterJson: record.afterJson,
      prevHash: record.prevHash,
      hash: record.hash,
      clientTs: record.clientTs,
    },
    authoritySeq: record.authoritySeq,
    authorityTs: record.authorityTs,
    prevAuthorityHash: record.prevAuthorityHash,
    keyId: record.keyId,
    submittedBy: record.submittedBy,
  };
}

/** Bind a fetched receipt's content to its local transition row.
 *  The receipt signature (checked separately by
 *  verifyStoredTransitionReceipt) proves the AUTHORITY signed this
 *  record; this check proves the record is ABOUT this local row.
 *  The submission the genuine path sends is rebuilt from the local
 *  row with buildFreezeSubmission and compared field by field —
 *  eventId, localSeq, actor, action, beforeJson, afterJson. prevHash
 *  is EXCLUDED: it is the authority head hash at submit time, which
 *  is unknowable locally — but the signature covers the record
 *  including prevHash, and the authority chain binds it, so a
 *  receipt whose prevHash was altered fails the signature check.
 *  Any mismatch means the authority's record for this eventId does
 *  not describe this local transition (eventId reuse with different
 *  content): the receipt is NOT stored and the row is dead-lettered. */
function fetchedReceiptMatchesLocalRow(
  stored: StoredFreezeReceipt,
  row: { id: number; transition_id: string; scope: string; prev_active: number; new_active: number; prev_version: number; new_version: number; actor: string; actor_id: string | null; caller_class: string; reason: string; operation_id: string; audit_seq: number | null },
): string[] {
  const problems: string[] = [];
  const expected = buildFreezeSubmission(
    {
      transitionId: row.transition_id, localSeq: row.id, scope: row.scope as FreezeScope,
      prevActive: row.prev_active, newActive: row.new_active, prevVersion: row.prev_version,
      newVersion: row.new_version, actor: row.actor, actorId: row.actor_id,
      callerClass: row.caller_class, reason: row.reason, operationId: row.operation_id,
      auditSeq: row.audit_seq,
    },
    { authoritySeq: 0, hash: "", authorityTs: "", keyId: "", headReceiptHash: "", signature: "" },
  );
  const s = stored.submission;
  if (s.eventId !== expected.eventId) problems.push(`fetched receipt eventId ${s.eventId} != local transition ${expected.eventId}`);
  if (s.localSeq !== expected.localSeq) problems.push(`fetched receipt localSeq ${s.localSeq} != local transition id ${expected.localSeq}`);
  if (s.actor !== expected.actor) problems.push(`fetched receipt actor ${s.actor} != local actor ${expected.actor}`);
  if (s.action !== expected.action) problems.push(`fetched receipt action ${s.action} != expected ${expected.action}`);
  if (s.beforeJson !== expected.beforeJson) problems.push(`fetched receipt beforeJson does not match the local transition's previous state`);
  if (s.afterJson !== expected.afterJson) problems.push(`fetched receipt afterJson does not match the local transition's new state`);
  return problems;
}

/** How many accepted transitions are waiting on an authority receipt.
 *  Health/status callers surface this as "pending receipts: N" — a
 *  non-zero count means the history is unverified and mutations fail
 *  closed until reconcile (fetch-only) or the owner-ratified
 *  recovery resolves it. */
export async function countPendingFreezeReceipts(client: RawClient): Promise<number> {
  const rows = (await client.execute(
    "SELECT COUNT(*) n FROM freeze_transitions WHERE result = 'accepted' AND authority_receipt IS NULL",
  )).rows as unknown as { n: number }[];
  return Number(rows[0]?.n ?? 0);
}

/**
 * Reconcile pending transitions (authority_receipt IS NULL) — FETCH
 * ONLY, §27 R26-1 closure.
 *
 * The §26 implementation SUBMITTED every unreceipted accepted
 * transition to the authority for signing. The authority signs any
 * well-formed submission whose prevHash chains — it cannot know the
 * local transition is forged — so a single reconcile call laundered
 * a P3 forgery into verified history (red-team G02: {submitted:1,
 * deadLetters:[]} then applyRiskRaise executed 1.0%→12.5%). This
 * implementation NEVER submits a local row for signing
 * (submitted is always 0). For each unreceipted row it FETCHES the
 * receipt for the known eventId (GET /receipt):
 * - the authority HAS the event: the fetched receipt is verified
 *   (Ed25519 signature against the pinned key, keyId/binding, and
 *   content binding to the local row) and only then stored, and the
 *   durable checkpoint advances. This recovers exactly the
 *   lost-acknowledgement case: the authority accepted the transition
 *   and the local receipt store failed. `recovered` counts these.
 * - the authority has NEVER seen the eventId (404): the row is
 *   dead-lettered. It is NOT submitted, NOT signed, NOT retried as
 *   a submission. A genuine transition the authority never saw
 *   (engage during a dead-authority outage) and a forged row are
 *   locally indistinguishable, so neither may be signed
 *   automatically — both go through the owner-ratified recovery
 *   (recoverWedgedFreezeLedger) or the system stays held.
 * - the fetched receipt FAILS verification (bad signature, content
 *   mismatch, authoritySeq ahead of the signed head): dead-lettered,
 *   NOT stored.
 * - the authority is unreachable mid-run: the row and the rest stay
 *   queued (`stillPending`), in order.
 * Returns counts; a dead letter is reported for operator review.
 * A transition whose receipt is still pending after reconcile is
 * indistinguishable from a forgery to every verifier, by design.
 */
export interface ReconcileFreezeAuthorityResult extends FreezeReconcileResult {
  /** Rows submitted to the authority for signing. ALWAYS 0 since
   *  §27 — reconcile never submits. Retained so callers and tests
   *  can assert the no-signing invariant directly. */
  submitted: number;
}
export async function reconcileFreezeAuthority(
  client: RawClient,
  cfg: FreezeAuthorityConfig,
): Promise<ReconcileFreezeAuthorityResult> {
  const rows = (await client.execute(
    "SELECT id, transition_id, scope, prev_active, new_active, prev_version, new_version, actor, actor_id, caller_class, reason, operation_id, audit_seq FROM freeze_transitions WHERE result = 'accepted' AND authority_receipt IS NULL ORDER BY id ASC",
  )).rows as unknown as (TransitionRow & { actor: string; actor_id: string | null; caller_class: string; reason: string; operation_id: string; audit_seq: number | null })[];
  let recovered = 0;
  const deadLetters: { transitionId: string; error: string }[] = [];
  let stillPending = 0;
  // Signed-head bound, best-effort: a fetched receipt with an
  // authoritySeq ahead of the signed head is a forgery, a stale head,
  // or a replaced authority — never a recovery. When the head cannot
  // be fetched the receipt's own signature + content binding still
  // decide (the network verifier head-bounds stored receipts before
  // any release, so a bad receipt cannot authorise anything).
  let head: SignedHead | null = null;
  try {
    head = await fetchSignedHead(cfg);
  } catch {
    head = null;
  }
  for (const row of rows) {
    const record: FreezeTransitionRecord = {
      transitionId: row.transition_id, localSeq: row.id, scope: row.scope as FreezeScope,
      prevActive: row.prev_active, newActive: row.new_active, prevVersion: row.prev_version,
      newVersion: row.new_version, actor: row.actor, actorId: row.actor_id,
      callerClass: row.caller_class, reason: row.reason, operationId: row.operation_id,
      auditSeq: row.audit_seq,
    };
    let stored: StoredFreezeReceipt | null;
    try {
      stored = await fetchFreezeReceipt(cfg, record.transitionId);
    } catch {
      stillPending = rows.length - recovered - deadLetters.length;
      break; // Authority unreachable: keep this row and the rest queued, in order.
    }
    if (stored === null) {
      deadLetters.push({
        transitionId: row.transition_id,
        error: "authority has never seen this transition (no receipt exists for its eventId) — it was never submitted through the proper path, or it is a forged local row (R26-1 class). It is NOT submitted for signing; recover via the owner-ratified procedure recoverWedgedFreezeLedger, or hold.",
      });
      continue;
    }
    const receiptJson = JSON.stringify(stored);
    const problems = [
      ...verifyStoredTransitionReceipt(cfg, receiptJson, { transitionId: row.transition_id, newActive: row.new_active, scope: row.scope as FreezeScope }),
      ...fetchedReceiptMatchesLocalRow(stored, row),
    ];
    if (head !== null && stored.authoritySeq > head.authoritySeq) {
      problems.push(`scope ${row.scope}: fetched receipt authoritySeq ${stored.authoritySeq} is AHEAD of the authority head (${head.authoritySeq}) — the head is stale, the receipt is forged, or the authority was replaced`);
    }
    if (problems.length > 0) {
      deadLetters.push({ transitionId: row.transition_id, error: `fetched receipt FAILED verification and was NOT stored: ${problems.join("; ")}` });
      continue;
    }
    await client.execute({ sql: "UPDATE freeze_transitions SET authority_receipt = ? WHERE transition_id = ?", args: [receiptJson, row.transition_id] });
    // §25 R24-3: a receipted transition advances the durable
    // checkpoint — the rewind detector. (Best-effort: a failure here
    // leaves the checkpoint behind; the verifier adopts a verified
    // receipt as the checkpoint on its next run.)
    try {
      await advanceAuthorityCheckpoint(client, { scope: row.scope as FreezeScope, transitionId: row.transition_id, authoritySeq: stored.authoritySeq });
    } catch {
      /* checkpoint advance failed; the receipt itself is stored */
    }
    recovered++;
  }
  return { submitted: 0, recovered, stillPending, deadLetters };
}

export interface FreezeRecoveryOptions {
  /** Fresh, unique operation id for the recovery (also the event_id
   *  of the freeze_recovery_completed audit row). Reuse is refused. */
  operationId: string;
  /** Owner-supplied reason, recorded on every quarantine audit row. */
  reason: string;
  /** MUST be true. The recovery rewrites freeze_state and retires
   *  ledger rows; it runs only on explicit owner ratification.
   *  Anything else throws and writes nothing. */
  ownerConfirmed: boolean;
  /** §28 + fix2b: owner-human ceremony proof bound to
   *  freeze_ledger_recovery AND to the digest of this
   *  operationId/reason/scopes/authority, strictly single-use.
   *  Required in addition to ownerConfirmed. */
  callerProof?: CallerProofInput;
  actor?: string;
  actorId?: string;
  scopes?: FreezeScope[];
}
export interface FreezeRecoveryResult {
  ok: boolean;
  reconciled: ReconcileFreezeAuthorityResult;
  quarantined: { transitionId: string; scope: FreezeScope; hadReceipt: boolean }[];
  repairedState: { scope: FreezeScope; active: number; version: number }[];
  problems: string[];
}

/**
 * Owner-ratified recovery from a wedged/forged freeze ledger (§27
 * R26-1 / R25-4). This is the ONLY path that retires an unreceipted
 * accepted transition, and it NEVER asks the authority to sign one.
 *
 * WHY NO AUTOMATIC SIGNING IS POSSIBLE: a genuine transition the
 * authority never saw (D-7 engage during a dead-authority outage)
 * and a P3 forgery are byte-identical locally — same audit row,
 * committed intent, version chain and recomputed checksum. Any
 * automatic rule that signs one signs the other. So reconcile
 * dead-letters both, and this procedure — explicit owner
 * ratification, explicit reason, fresh operation id — is what tells
 * them apart: the OWNER asserts, on the record, that the rows being
 * retired are not genuine history.
 *
 * PROCEDURE (atomic: one BEGIN IMMEDIATE transaction; any failure
 * rolls everything back and the system stays held):
 *  1. Fetch-reconcile first, so a lost-acknowledgement receipt is
 *     recovered, not quarantined. If the authority is unreachable
 *     (stillPending > 0) the recovery REFUSES and writes nothing.
 *  2. For each scope with a dead letter, every accepted transition
 *     from the FIRST dead letter onward is tainted — later genuine
 *     transitions were built on the forged version chain, so they
 *     cannot stay accepted either. Tainted rows are QUARANTINED:
 *     result='quarantined' (migration 0033), new_* neutralised to
 *     prev_* (so the ledger replay reads them as claiming no state
 *     change), original values preserved in request_evidence_json,
 *     and their operation_intents moved to 'rejected' (so the
 *     operation id cannot be replayed as committed). The rows and
 *     any stored receipts REMAIN in the ledger as evidence — nothing
 *     is deleted.
 *  3. freeze_state for each affected scope is repaired to the last
 *     surviving authority-verified state (the last accepted +
 *     receipted transition before the first dead letter, or genesis
 *     inactive v0 when there is none), with a recomputed checksum.
 *  4. The durable checkpoint is rewound to the last surviving
 *     verified transition (or deleted when there is none) — the
 *     forward-only advance cannot do this, so the rewind is a direct
 *     write inside this same owner-ratified transaction, recorded in
 *     the audit trail.
 *  5. One hash-chained audit row per quarantined transition
 *     (freeze_reconcile_quarantine, naming the original values) plus
 *     one freeze_recovery_completed row for the operation.
 *  6. SELF-VERIFICATION before COMMIT: the ledger replay and the
 *     full-history authority leg must both come back clean inside
 *     the transaction, or everything rolls back.
 * After a successful recovery the ledger is clean and the next
 * genuine transition (engage/release through the live authority)
 * proceeds normally. A failed recovery leaves the system exactly as
 * wedged as before — held, never silently healed.
 */
export async function recoverWedgedFreezeLedger(
  client: RawClient,
  cfg: FreezeAuthorityConfig,
  opts: FreezeRecoveryOptions,
): Promise<FreezeRecoveryResult> {
  if (opts.ownerConfirmed !== true) {
    throw new FreezeAuthorityError(
      "unverified",
      "owner-ratified freeze recovery requires explicit owner confirmation (ownerConfirmed: true) — refusing to quarantine or repair anything",
    );
  }
  const operationId = (opts.operationId ?? "").trim();
  const reason = (opts.reason ?? "").trim();
  if (!operationId) throw new FreezeAuthorityError("unverified", "owner-ratified freeze recovery requires a fresh, non-empty operationId");
  if (!reason) throw new FreezeAuthorityError("unverified", "owner-ratified freeze recovery requires a non-empty reason (recorded on every quarantine audit row)");
  const actor = opts.actor ?? "owner";
  const actorId = opts.actorId ?? null;
  const scopes = opts.scopes ?? SCOPES;
  // Replay protection: the recovery operation id must be fresh.
  const priorAudit = (await client.execute({ sql: "SELECT seq FROM audit_events WHERE event_id = ?", args: [operationId] })).rows;
  if (priorAudit.length > 0) {
    throw new FreezeAuthorityError("unverified", `owner-ratified freeze recovery operationId ${operationId} was already used (audit event exists) — refusing to replay a recovery`);
  }
  const priorIntent = (await client.execute({ sql: "SELECT operation_id FROM operation_intents WHERE operation_id = ?", args: [operationId] })).rows;
  if (priorIntent.length > 0) {
    throw new FreezeAuthorityError("unverified", `owner-ratified freeze recovery operationId ${operationId} was already used (operation intent exists) — refusing to replay a recovery`);
  }
  // §28 recovery authentication + fix2b content binding and
  // RT-C11: the owner-human ceremony proof is VERIFIED (purpose +
  // digest of authority/scopes/operationId/reason, single-use
  // availability) after the ownerConfirmed / operationId / reason /
  // replay validations (error shapes preserved) but NOT consumed
  // yet — a dead-authority reconcile failure must not burn it.
  // Consumption happens below, once reconcile has proven the
  // authority reachable and dead letters actually exist (the
  // point of no return); a no-dead-letter no-op does not consume
  // it either. An invalid/absent/diverted proof still throws here,
  // before reconcile or any write.
  const recoveryDigest = recoveryCeremonyDigest(cfg, operationId, reason, scopes);
  if (!verifyCeremonyProof(opts.callerProof, CEREMONY_PURPOSES.recoverFreezeLedger, recoveryDigest)) {
    throw new FreezeAuthorityError(
      "unverified",
      "owner-ratified freeze recovery requires an owner-human ceremony proof (purpose freeze_ledger_recovery, bound to this operationId/reason/scopes, single-use) — refusing to quarantine or repair anything",
    );
  }
  // 1. Fetch-reconcile first: recover lost acks, never quarantine them.
  const reconciled = await reconcileFreezeAuthority(client, cfg);
  if (reconciled.stillPending > 0) {
    return {
      ok: false, reconciled, quarantined: [], repairedState: [],
      problems: [`authority unreachable: ${reconciled.stillPending} transition(s) still pending — recovery refused; hold until the authority is reachable and reconcile can tell a lost acknowledgement from a forgery`],
    };
  }
  if (reconciled.deadLetters.length === 0) {
    return { ok: true, reconciled, quarantined: [], repairedState: [], problems: [] };
  }
  const deadIds = new Set(reconciled.deadLetters.map((d) => d.transitionId));
  // 2. Load the accepted ledger for the affected scopes.
  type FullRow = TransitionRow & { actor: string; actor_id: string | null; caller_class: string; reason: string; operation_id: string; audit_seq: number | null; request_evidence_json: string; created_at: number };
  const placeholders = scopes.map(() => "?").join(",");
  const allRows = (await client.execute({
    sql: `SELECT id, transition_id, scope, prev_active, new_active, prev_version, new_version, actor, actor_id, caller_class, reason, operation_id, result, refusal_reason, audit_seq, authority_receipt, request_evidence_json, created_at FROM freeze_transitions WHERE result = 'accepted' AND scope IN (${placeholders}) ORDER BY id ASC`,
    args: [...scopes],
  })).rows as unknown as FullRow[];
  const affectedScopes = [...new Set(allRows.filter((r) => deadIds.has(r.transition_id)).map((r) => r.scope as FreezeScope))];
  // A dead letter whose row vanished between reconcile and this read
  // is a concurrent modification — refuse rather than guess.
  if (affectedScopes.length === 0) {
    return {
      ok: false, reconciled, quarantined: [], repairedState: [],
      problems: ["dead-lettered transitions disappeared from the ledger between reconcile and recovery — refusing to guess at a concurrently modified ledger"],
    };
  }
  // Point of no return: consume the ceremony proof exactly once.
  // If the atomic quarantine below fails and rolls back, the
  // proof is released so the same recovery can be retried.
  if (!consumeCeremonyProof(opts.callerProof, CEREMONY_PURPOSES.recoverFreezeLedger, recoveryDigest)) {
    throw new FreezeAuthorityError(
      "unverified",
      "owner-ratified freeze recovery ceremony proof was consumed concurrently — refusing to quarantine or repair anything",
    );
  }
  const quarantined: FreezeRecoveryResult["quarantined"] = [];
  const repairedState: FreezeRecoveryResult["repairedState"] = [];
  const perScope: { scope: FreezeScope; tainted: FullRow[]; verifiedActive: number; verifiedVersion: number; verifiedOperationId: string | null; verifiedActivatedAt: number | null; checkpoint: { transitionId: string; authoritySeq: number } | null }[] = [];
  for (const scope of affectedScopes) {
    const scoped = allRows.filter((r) => r.scope === scope);
    const firstDead = scoped.find((r) => deadIds.has(r.transition_id))!;
    const tainted = scoped.filter((r) => r.id >= firstDead.id);
    const survivors = scoped.filter((r) => r.id < firstDead.id);
    const last = survivors[survivors.length - 1];
    let checkpoint: { transitionId: string; authoritySeq: number } | null = null;
    if (last) {
      const parsed = JSON.parse(last.authority_receipt ?? "null") as { authoritySeq?: unknown } | null;
      if (typeof parsed?.authoritySeq === "number") checkpoint = { transitionId: last.transition_id, authoritySeq: parsed.authoritySeq };
    }
    perScope.push({
      scope,
      tainted,
      verifiedActive: last ? last.new_active : 0,
      verifiedVersion: last ? last.new_version : 0,
      verifiedOperationId: last && last.new_active === 1 ? last.transition_id : null,
      verifiedActivatedAt: last && last.new_active === 1 ? last.created_at : null,
      checkpoint,
    });
    for (const t of tainted) quarantined.push({ transitionId: t.transition_id, scope, hadReceipt: t.authority_receipt !== null });
  }
  // 3–6. Atomic quarantine + repair + audit + self-verification.
  const now = Date.now();
  let began = false;
  try {
    await client.execute("PRAGMA busy_timeout = 5000");
    await client.execute("BEGIN IMMEDIATE");
    began = true;
    // §27 merge C10 (W3 recovery vs W5 checkpoint triggers): the
    // checkpoint repair below REWINDS the durable checkpoint to the
    // last surviving verified transition (or deletes it when there
    // is none) — and W5's 0032 guard triggers forbid exactly that
    // (ckpt_g_upd: forward-only; ckpt_g_del: no deletes). The
    // triggers were written before this recovery existed and have
    // no designated-repair exception; without one the recovery can
    // never heal a wedged ledger (REC-20: SQLITE_CONSTRAINT_TRIGGER,
    // rolled back). The repair IS the legitimate exception — it is
    // owner-ratified, atomic, hash-chained audited, and
    // self-verified before COMMIT — so this procedure drops the
    // three ckpt triggers, performs the repair, and recreates them
    // VERBATIM (SQL captured from sqlite_master before the drop, so
    // no second copy of the trigger bodies exists to drift) BEFORE
    // the completion audit and self-verification. The triggers are
    // therefore absent only inside this transaction: BEGIN
    // IMMEDIATE excludes every other writer, a crash or a failed
    // self-verification ROLLBACKs the drop as well, and the
    // inventory afterwards is identical (same names, same bodies),
    // so verifyFullIntegrity's EXPECTED_TRIGGERS still passes and a
    // dropped trigger anywhere else is still detected. The
    // alternative (a trigger-level exception for "rewind to a
    // receipted transition with all later rows quarantined") was
    // rejected: it changes the J02-tested trigger semantics and
    // would need a new migration; this keeps the triggers exactly
    // as W5 wrote them. Red team: challenge this — a code path that
    // drops guard triggers is itself a bypass shape; the defence is
    // that only this owner-ratified procedure does it, inside one
    // atomic audited transaction, restoring verbatim.
    const ckptTriggers = (
      await client.execute(
        "SELECT name, sql FROM sqlite_master WHERE type = 'trigger' AND name IN ('ckpt_g_ins', 'ckpt_g_upd', 'ckpt_g_del') ORDER BY name",
      )
    ).rows as unknown as { name: string; sql: string }[];
    for (const tr of ckptTriggers) {
      await client.execute(`DROP TRIGGER IF EXISTS \`${tr.name}\``);
    }
    // Hash-chain anchor for the quarantine audit rows.
    const lastAudit = (await client.execute("SELECT seq, hash FROM audit_events ORDER BY seq DESC LIMIT 1")).rows[0] as { seq: number; hash: string } | undefined;
    let auditSeq = Number(lastAudit?.seq ?? 0);
    let prevHash = String(lastAudit?.hash ?? "");
    const appendAudit = async (eventId: string, action: string, beforeJson: string, afterJson: string) => {
      auditSeq += 1;
      const hash = auditHash(prevHash, auditSeq, actor, action, "freeze_state", null, beforeJson, afterJson);
      await client.execute({
        sql: "INSERT INTO audit_events (seq, event_id, actor, action, entity, entity_id, before_json, after_json, prev_hash, hash, created_at) VALUES (?,?,?,?,?,?,?,?,?,?,?)",
        args: [auditSeq, eventId, actor, action, "freeze_state", null, beforeJson, afterJson, prevHash, hash, now],
      });
      prevHash = hash;
    };
    for (const s of perScope) {
      for (const t of s.tainted) {
        let evidence: Record<string, unknown> = {};
        try { evidence = JSON.parse(t.request_evidence_json || "{}") as Record<string, unknown>; } catch { evidence = {}; }
        evidence.quarantine = {
          operationId, reason, at: now, actor, actorId,
          originalNewActive: t.new_active, originalNewVersion: t.new_version,
          originalResult: "accepted", hadReceipt: t.authority_receipt !== null,
        };
        await client.execute({
          sql: "UPDATE freeze_transitions SET result = 'quarantined', new_active = prev_active, new_version = prev_version, refusal_reason = ?, request_evidence_json = ? WHERE transition_id = ?",
          args: [`quarantined by owner-ratified freeze recovery ${operationId}: ${reason}`, JSON.stringify(evidence), t.transition_id],
        });
        await client.execute({
          sql: "UPDATE operation_intents SET state = 'rejected', result_json = ? WHERE operation_id = ? AND state = 'committed'",
          args: [JSON.stringify({ ok: false, reason: `quarantined by owner-ratified freeze recovery ${operationId}: ${reason}` }), t.operation_id],
        });
        await appendAudit(
          `frz_quarantine_${t.transition_id}`,
          "freeze_reconcile_quarantine",
          JSON.stringify({ transitionId: t.transition_id, scope: s.scope, prevActive: t.prev_active, newActive: t.new_active, prevVersion: t.prev_version, newVersion: t.new_version, result: "accepted", authorityReceipt: t.authority_receipt !== null }),
          JSON.stringify({ transitionId: t.transition_id, scope: s.scope, quarantinedBy: operationId, reason, originalNewActive: t.new_active, originalNewVersion: t.new_version }),
        );
      }
      // Repair freeze_state to the last authority-verified state via
      // the sole designated replacement writer (freeze.ts
      // replaceFreezeStateRowForRecovery): the guard trigger permits
      // an UPDATE only for exactly-+1 version steps, so a rewind
      // cannot go through UPDATE. DELETE + INSERT inside this same
      // transaction, trigger left intact, checksum recomputed there.
      const existingState = (await client.execute({ sql: "SELECT created_at FROM freeze_state WHERE scope = ?", args: [s.scope] })).rows[0] as { created_at: number } | undefined;
      await replaceFreezeStateRowForRecovery(client, {
        scope: s.scope, active: s.verifiedActive, version: s.verifiedVersion,
        activatedAt: s.verifiedActivatedAt, operationId: s.verifiedOperationId,
        reason: `owner-ratified freeze recovery ${operationId}`,
        createdAt: existingState ? Number(existingState.created_at) : now,
      });
      repairedState.push({ scope: s.scope, active: s.verifiedActive, version: s.verifiedVersion });
      // Rewind the durable checkpoint to the last surviving verified
      // transition (or delete it when there is none). The forward-only
      // advance cannot rewind; this direct write is inside the same
      // owner-ratified transaction and recorded in the audit trail.
      if (s.checkpoint) {
        await client.execute({
          sql: "INSERT INTO authority_checkpoint (scope, last_transition_id, last_authority_seq, updated_at) VALUES (?,?,?,?) ON CONFLICT(scope) DO UPDATE SET last_transition_id = excluded.last_transition_id, last_authority_seq = excluded.last_authority_seq, updated_at = excluded.updated_at",
          args: [s.scope, s.checkpoint.transitionId, s.checkpoint.authoritySeq, now],
        });
      } else {
        await client.execute({ sql: "DELETE FROM authority_checkpoint WHERE scope = ?", args: [s.scope] });
      }
    }
    // C10 (continued): recreate the checkpoint guard triggers
    // VERBATIM before the completion audit and self-verification,
    // so both run with the guards live. A failure here throws and
    // the catch below ROLLBACKs — the transaction never commits
    // with the triggers missing.
    for (const tr of ckptTriggers) {
      await client.execute(tr.sql);
    }
    await appendAudit(
      operationId,
      "freeze_recovery_completed",
      JSON.stringify({ deadLetters: reconciled.deadLetters.map((d) => d.transitionId), quarantined: quarantined.map((q) => q.transitionId) }),
      JSON.stringify({ operationId, reason, quarantined: quarantined.map((q) => q.transitionId), repairedState }),
    );
    // Self-verification inside the transaction, before COMMIT: the
    // ledger replay and the full-history authority leg must both
    // come back clean, or everything rolls back and the system
    // stays held exactly as wedged as before.
    const snap = await readFreezeState(client, ["global", "forex", "meme"]);
    try {
      await verifyFreezeLedger(client, snap, affectedScopes);
    } catch (e) {
      await client.execute("ROLLBACK");
      began = false;
      releaseCeremonyProof(opts.callerProof, CEREMONY_PURPOSES.recoverFreezeLedger, recoveryDigest);
      return { ok: false, reconciled, quarantined: [], repairedState: [], problems: [`recovery self-verification FAILED (ledger replay): ${e instanceof Error ? e.message : String(e)} — rolled back, system still held`] };
    }
    const legProblems = await verifyFreezeAuthorityInTx(client, affectedScopes, cfg);
    if (legProblems.length > 0) {
      await client.execute("ROLLBACK");
      began = false;
      releaseCeremonyProof(opts.callerProof, CEREMONY_PURPOSES.recoverFreezeLedger, recoveryDigest);
      return { ok: false, reconciled, quarantined: [], repairedState: [], problems: [`recovery self-verification FAILED (authority leg): ${legProblems.join("; ")} — rolled back, system still held`] };
    }
    await client.execute("COMMIT");
    began = false;
    return { ok: true, reconciled, quarantined, repairedState, problems: [] };
  } catch (e) {
    if (began) {
      try { await client.execute("ROLLBACK"); } catch { /* no transaction open */ }
    }
    releaseCeremonyProof(opts.callerProof, CEREMONY_PURPOSES.recoverFreezeLedger, recoveryDigest);
    return { ok: false, reconciled, quarantined: [], repairedState: [], problems: [`recovery failed: ${e instanceof Error ? e.message : String(e)} — rolled back, system still held`] };
  }
}

/* ---------------- Module registry (enforcement wiring) ---------------- */

let registeredVerifier: FreezeAuthorityConfig | null = null;

export function getFreezeAuthorityVerifier(): FreezeAuthorityConfig | null {
  return registeredVerifier;
}

/**
 * Register the authority verifier for the enforcement path. In strict
 * mode this installs TWO hooks (see freeze.ts):
 *  - the LOCAL hook: verifyFreezeAuthorityInTx — pure local
 *    verification (receipt signatures, chain, checkpoint, orphan
 *    audit rows), safe inside a transaction. This is the hook
 *    assertFreezeForMutation calls INSIDE the mutation transaction
 *    (§25 R24-1) and the hook assertFreezeClearStandalone calls.
 *  - the NETWORK hook: verifyFreezeAgainstAuthority — signed-head
 *    freshness from the authority. Advisory only: it must never run
 *    inside BEGIN IMMEDIATE. Used by assertFreezeClearStandalone
 *    and checkEntryAuthorityGate after the local read.
 * In audit-only mode NO hook is installed: verification stays
 * available on demand (verifyFreezeAgainstAuthority / health),
 * enforcement stays local, and callers must report authority:
 * "not-enforced". There is no silent local-only fallback inside
 * strict mode.
 */
export function registerFreezeAuthorityVerifier(cfg: FreezeAuthorityConfig): void {
  registeredVerifier = cfg;
  if (cfg.mode === "strict") {
    // §27 R25-4: the fetch-only reconcile is installed as the
    // production reconcile hook (freeze.ts release pre-flip runs it
    // best-effort before verifying). The network verifier below
    // also runs it, so entry gates and health checks heal too.
    setFreezeAuthorityReconcileHook(async (client) => reconcileFreezeAuthority(client, cfg));
    setFreezeAuthorityVerifyHook(async (client, scope) => {
      try {
        return await verifyFreezeAuthorityInTx(client, decisionScopes(scope), cfg);
      } catch (e) {
        return [`authority verification threw: ${e instanceof Error ? e.message : String(e)}`];
      }
    });
    setFreezeAuthorityNetworkVerifyHook(async (client, _scope) => {
      try {
        const v = await verifyFreezeAgainstAuthority(client, cfg);
        return v.problems;
      } catch (e) {
        return [`authority verification threw: ${e instanceof Error ? e.message : String(e)}`];
      } finally {
        // Advisory path runs outside any transaction: flush the
        // config-seen outbox here (also drains sightings enqueued by
        // the in-transaction leg on paths whose caller has no flush).
        await flushPendingAuthorityConfigSightings(client);
      }
    });
  } else {
    setFreezeAuthorityVerifyHook(null);
    setFreezeAuthorityNetworkVerifyHook(null);
    setFreezeAuthorityReconcileHook(null);
  }
}

export function clearFreezeAuthorityVerifier(): void {
  registeredVerifier = null;
  discardPendingAuthorityConfigSightings();
  setFreezeAuthorityVerifyHook(null);
  setFreezeAuthorityNetworkVerifyHook(null);
  setFreezeAuthorityReconcileHook(null);
}
