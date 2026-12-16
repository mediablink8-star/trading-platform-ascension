/**
 * Section 17 Task D — The real A+B audit authority (deployable service).
 *
 * Run standalone:
 *   AUDIT_AUTH_PORT=18731 AUDIT_AUTH_DIR=/var/lib/audit-authority \
 *   AUDIT_AUTH_SUBMIT_KEY=... AUDIT_AUTH_READ_KEY=... AUDIT_AUTH_ADMIN_KEY=... \
 *   AUDIT_AUTH_BACKEND=local AUDIT_AUTH_ALLOW_LOCAL_STORE=1 AUDIT_AUTH_ALLOW_LOCAL_KEY=1 \
 *   bun server/src/auditAuthority/service.ts
 *
 * Or with the production backend (see DEPLOYMENT-CONTRACT.md):
 *   AUDIT_AUTH_BACKEND=s3 AUDIT_AUTH_S3_BUCKET=... AUDIT_AUTH_S3_REGION=... \
 *   AUDIT_AUTH_S3_PREFIX=audit-log/ AUDIT_AUTH_RETENTION_DAYS=2555 \
 *   AUDIT_AUTH_KEY_PROVIDER=kms AUDIT_AUTH_KMS_KEY_ID=... \
 *   (authority credentials via AUDIT_AUTH_AWS_ACCESS_KEY_ID / _SECRET_ACCESS_KEY,
 *    or the standard AWS_* variables — NEVER the trading application's keys;
 *    §24-AB: when no static keys are present the IAM instance profile is
 *    resolved via IMDSv2 instead — see imdsCredentials.ts, DRIFT-1 fix)
 *
 * Architecture A+B, as conditionally accepted in §16:
 * - A: a separately controlled audit service with continuity enforcement.
 *   Separate process, separate host/account in deployment, separate
 *   credentials. The trading application holds ONLY the submit credential.
 * - B: durable log on S3 Object Lock COMPLIANCE-mode storage under a
 *   separate account. The authority's own administrator cannot silently
 *   rewrite it (Compliance mode cannot be shortened or deleted by anyone,
 *   including root, until retention expires).
 *
 * What this service does NOT have, deliberately:
 * - NO purge / delete / rewind / overwrite endpoint of any kind. The §16
 *   simulation's /admin/purge existed only to prove the administrator
 *   residual (A-15b); this service omits it entirely, so even a holder
 *   of the admin key cannot purge through the API. (A-15b is NOT closed
 *   by this: an administrator with direct S3/console access in the audit
 *   account can still delete the bucket or the KMS key given enough
 *   privilege — Compliance retention blocks object deletion, but bucket
 *   deletion and key deletion are separate account-level powers. That
 *   residual stays OPEN and documented; it is constrained by separate
 *   account ownership, MFA, and admin-action audit, not by this code.)
 * - NO trust in client-supplied hashes: the authority recomputes the
 *   payload hash and rejects mismatches (400).
 * - NO trust in the claimed actor: the receipt records `actor` as
 *   claimed AND `submittedBy` as the authenticated submitter identity.
 *   The authority attests to submission, never to business truth (A-07).
 *
 * Startup is fail-closed: the service refuses to start (exit 3) if the
 * store cannot be listed, the stored chain fails verification, retention
 * cannot be verified (S3 backend), or the signing key cannot be fetched.
 * A corrupt or tampered durable log is an outage, never a silent reset.
 *
 * Concurrency: submissions are serialised through an in-process mutex so
 * authoritySeq is gapless and prevHash checks are atomic. (A multi-
 * replica deployment would need a single-writer or a conditional-write
 * protocol; the deployment contract specifies single-writer.)
 */
import { canonicalRecord, computePayloadHash, sha256Hex, validateSubmission, verifyAuthorityChain, canonicalHeadString, headReceiptHash, AUDIT_AUTHORITY_SCHEMA_VERSION, AUDIT_AUTHORITY_SIGNATURE_ALGORITHM, GENESIS_HASH, MAX_SKEW_MS, type AuthorityEventRecord, type ReceiptEnvelope, type SignedHead } from "./canonical";
import { LocalAppendStore, S3ObjectLockStore, type AuditLogStore } from "./s3Store";
import { KmsSigningKeyProvider, LocalFileKeyProvider, type SigningKeyProvider } from "./kmsKey";
import { fetchImdsCredentials, RefreshingAwsCredentials, resolveAwsCredentials } from "./imdsCredentials";
import type { AwsCredentialProvider } from "./sigv4";

export type AuthorityConfig = {
  port: number;
  submitKey: string;
  readKey: string;
  adminKey: string;
  submitterId: string;
  store: AuditLogStore;
  keys: SigningKeyProvider;
};

function json(status: number, body: unknown): Response {
  return new Response(JSON.stringify(body), { status, headers: { "content-type": "application/json" } });
}

function constantTimeEqual(a: string, b: string): boolean {
  // Keys are bearer tokens compared in a hot path; use a length-checked,
  // character-wise comparison so a wrong key does not short-circuit on
  // the first differing byte in a timing-visible way. (Not a substitute
  // for TLS + short-lived credentials in deployment.)
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  return diff === 0;
}

export class AuditAuthorityService {
  private events: AuthorityEventRecord[] = [];
  private readonly cfg: AuthorityConfig;
  private publicKeyPem: string = "";
  private queue: Promise<unknown> = Promise.resolve();
  private server: ReturnType<typeof Bun.serve> | null = null;

  constructor(cfg: AuthorityConfig) {
    this.cfg = cfg;
  }

  get head(): AuthorityEventRecord | undefined {
    return this.events[this.events.length - 1];
  }
  get count(): number {
    return this.events.length;
  }
  get keyId(): string {
    return this.cfg.keys.keyId;
  }

  /** Startup: load + verify the durable log, verify retention, fetch the
   *  public key. Throws on any failure — the caller must refuse to start. */
  async start(): Promise<void> {
    const retention = await this.cfg.store.verifyRetention();
    if (!retention.ok) throw new Error(`audit authority cannot start: retention verification failed — ${retention.detail}`);
    this.events = await this.cfg.store.list();
    this.publicKeyPem = await this.cfg.keys.getPublicKeyPem();
    const problems = verifyAuthorityChain(this.events, this.publicKeyPem, this.cfg.keys.keyId);
    if (problems.length > 0) {
      throw new Error(`audit authority cannot start: stored log failed verification — ${problems.slice(0, 5).join("; ")}${problems.length > 5 ? ` (+${problems.length - 5} more)` : ""}`);
    }
    // eslint-disable-next-line no-console
    console.log(`[audit-authority] started: backend=${this.cfg.store.backend} keyId=${this.cfg.keys.keyId} events=${this.events.length} retention: ${retention.detail}`);
  }

  private async withLock<T>(fn: () => Promise<T>): Promise<T> {
    const run = this.queue.then(fn, fn);
    this.queue = run.then(() => undefined, () => undefined);
    return run;
  }

  private async handleSubmit(req: Request): Promise<Response> {
    if (req.headers.get("x-submit-key") === null || !constantTimeEqual(req.headers.get("x-submit-key") ?? "", this.cfg.submitKey)) {
      return json(401, { error: "bad submit credential" });
    }
    let body: unknown;
    try {
      body = await req.json();
    } catch {
      return json(400, { error: "invalid JSON" });
    }
    const { problems, event } = validateSubmission(body);
    if (!event) return json(400, { error: "invalid submission", problems });
    return this.withLock(async () => {
      // Idempotency: exact resubmission returns the original receipt.
      // Identity is the event CONTENT (localSeq, actor, action, entity,
      // payload, prevHash) — NOT clientTs: a retry after a lost
      // acknowledgement legitimately carries a fresh clientTs, and
      // treating it as a different event would break exactly the
      // recovery path the outbox exists for (caught by S17E-25).
      const existing = this.events.find((e) => e.eventId === event.eventId);
      if (existing) {
        const same =
          existing.localSeq === event.localSeq && existing.actor === event.actor &&
          existing.action === event.action && existing.entity === event.entity &&
          existing.entityId === event.entityId && existing.beforeJson === event.beforeJson &&
          existing.afterJson === event.afterJson && existing.prevHash === event.prevHash;
        if (!same) {
          return json(409, { error: "duplicate eventId with different content — original retained", authoritySeq: existing.authoritySeq });
        }
        // §24-AB: a duplicate response carries the full original record,
        // so a submitter that lost the first acknowledgement (e.g. an
        // outbox replay after an outage) can reconstruct and store the
        // receipt without holding the auditor read credential.
        return json(200, { accepted: true, duplicate: true, authoritySeq: existing.authoritySeq, authorityTs: existing.authorityTs, receipt: receiptEnvelope(existing), keyId: existing.keyId, record: existing });
      }
      // Authority-computed payload hash — never trust the client's.
      const hash = computePayloadHash(event);
      if (event.hash !== undefined && event.hash !== hash) {
        return json(400, { error: "payload hash mismatch: authority-computed hash does not match client-supplied hash (forged or corrupted event)", authorityHash: hash });
      }
      const last = this.head;
      const expectedPrev = last ? last.hash : GENESIS_HASH;
      if (event.prevHash !== expectedPrev) {
        return json(409, { error: "continuity violation: prevHash does not equal the authority's stored head hash", expectedPrevHash: expectedPrev, headAuthoritySeq: last?.authoritySeq ?? 0 });
      }
      const clientMs = Date.parse(event.clientTs);
      if (Math.abs(Date.now() - clientMs) > MAX_SKEW_MS) {
        return json(422, { error: "timestamp outside the +/-5 minute skew window — authority time governs", authorityNow: new Date().toISOString(), clientTs: event.clientTs });
      }
      const authorityTs = new Date().toISOString();
      const prevAuthorityHash = last ? sha256Hex(canonicalRecord(stripReceipt(last)) + last.receipt) : "";
      const rec: Omit<AuthorityEventRecord, "receipt"> = {
        v: AUDIT_AUTHORITY_SCHEMA_VERSION,
        authoritySeq: this.events.length + 1,
        eventId: event.eventId,
        localSeq: event.localSeq,
        actor: event.actor,
        action: event.action,
        entity: event.entity,
        entityId: event.entityId,
        beforeJson: event.beforeJson,
        afterJson: event.afterJson,
        prevHash: event.prevHash,
        hash,
        clientTs: event.clientTs,
        authorityTs,
        submittedBy: this.cfg.submitterId,
        prevAuthorityHash,
        keyId: this.cfg.keys.keyId,
      };
      const signature = await this.cfg.keys.sign(Buffer.from(canonicalRecord(rec), "utf8"));
      const full: AuthorityEventRecord = { ...rec, receipt: signature.toString("base64") };
      // Durable FIRST, in-memory second: the receipt is only issued once
      // the record is on the WORM store.
      await this.cfg.store.append(full);
      this.events.push(full);
      return json(200, { accepted: true, duplicate: false, authoritySeq: full.authoritySeq, authorityTs, receipt: receiptEnvelope(full), keyId: full.keyId });
    });
  }

  private handleHead(req: Request): Response {
    if (!constantTimeEqual(req.headers.get("x-read-key") ?? "", this.cfg.readKey)) {
      return json(403, { error: "read credential required — submit credential is not sufficient" });
    }
    const last = this.head;
    return json(200, last
      ? { authoritySeq: last.authoritySeq, localSeq: last.localSeq, hash: last.hash, authorityTs: last.authorityTs, keyId: last.keyId, count: this.events.length }
      : { authoritySeq: 0, localSeq: 0, hash: GENESIS_HASH, keyId: this.cfg.keys.keyId, count: 0 });
  }

  /**
   * §24-AB — signed head (PUBLIC, no credential). The trading
   * application holds only the submit credential, so it cannot use
   * /head (auditor read key). This endpoint publishes the head facts a
   * submitter/verifier needs — head seq, head payload hash (the
   * prevHash for the next submission), headReceiptHash (the
   * prevAuthorityHash the next record must carry) — signed with the
   * authority key over canonicalHeadString(). A verifier holding the
   * pinned public key checks the signature; a forged head cannot be
   * signed without the KMS-held private key. Nothing secret is
   * returned: seq/hash/timestamps are already visible to any submitter
   * through its own receipts.
   */
  private async handleHeadSigned(_req: Request): Promise<Response> {
    const last = this.head;
    const head: Omit<SignedHead, "signature"> = last
      ? { authoritySeq: last.authoritySeq, hash: last.hash, authorityTs: last.authorityTs, keyId: last.keyId, headReceiptHash: headReceiptHash(last) }
      : { authoritySeq: 0, hash: GENESIS_HASH, authorityTs: new Date().toISOString(), keyId: this.cfg.keys.keyId, headReceiptHash: "" };
    const signature = await this.cfg.keys.sign(Buffer.from(canonicalHeadString(head), "utf8"));
    return json(200, { ...head, signature: signature.toString("base64") });
  }

  /**
   * §27 (R26-1) — receipt lookup by eventId (READ-ONLY, no signing).
   * The trading application holds only the submit credential, so it
   * cannot use /events (auditor read key). Reconcile MUST fetch a
   * receipt for a known eventId instead of submitting the local row
   * for signing: submitting a local row the authority has never seen
   * asks the authority to sign whatever the local DB claims — which
   * is exactly how a forged transition was laundered in §26 G02.
   * This endpoint returns the ORIGINAL record + receipt envelope for
   * an event the authority already accepted, or 404 when the
   * authority has never seen the eventId. It creates nothing, signs
   * nothing, and reveals nothing a submitter could not already learn
   * (a duplicate /submit for the same eventId returns the same
   * record). The caller must still verify the receipt signature
   * against the pinned public key AND bind the record's content
   * (eventId/action/actor/before/after/localSeq) to its local row
   * before storing it — a receipt for a different event's content
   * must never be stored on a local row. Auth: the submit credential
   * (x-submit-key), the only credential the trading application
   * holds. DEPLOYMENT REQUIREMENT: the deployed authority MUST
   * expose this endpoint; reconcile refuses to submit for signing
   * and has no other way to recover a lost acknowledgement.
   */
  private handleReceipt(req: Request): Response {
    if (!constantTimeEqual(req.headers.get("x-submit-key") ?? "", this.cfg.submitKey)) {
      return json(401, { error: "bad submit credential" });
    }
    const url = new URL(req.url);
    const eventId = url.searchParams.get("eventId");
    if (!eventId) {
      return json(400, { error: "eventId query parameter is required" });
    }
    const existing = this.events.find((e) => e.eventId === eventId);
    if (!existing) {
      return json(404, { error: "no such event — the authority has never accepted this eventId", eventId });
    }
    return json(200, { accepted: true, authoritySeq: existing.authoritySeq, authorityTs: existing.authorityTs, receipt: receiptEnvelope(existing), keyId: existing.keyId, record: existing });
  }

  private handleEvents(req: Request): Response {
    if (!constantTimeEqual(req.headers.get("x-read-key") ?? "", this.cfg.readKey)) {
      return json(403, { error: "read credential required — submit credential is not sufficient" });
    }
    const url = new URL(req.url);
    const from = Number(url.searchParams.get("from") ?? "1");
    const to = Number(url.searchParams.get("to") ?? String(this.events.length));
    return json(200, { events: this.events.filter((e) => e.authoritySeq >= from && e.authoritySeq <= to), count: this.events.length, keyId: this.cfg.keys.keyId });
  }

  private async handleAdminStatus(req: Request): Promise<Response> {
    if (!constantTimeEqual(req.headers.get("x-admin-key") ?? "", this.cfg.adminKey)) {
      return json(403, { error: "admin credential required" });
    }
    const retention = await this.cfg.store.verifyRetention().catch((e) => ({ ok: false, detail: String((e as Error)?.message ?? e) }));
    return json(200, {
      backend: this.cfg.store.backend,
      store: this.cfg.store.describe(),
      keyId: this.cfg.keys.keyId,
      algorithm: AUDIT_AUTHORITY_SIGNATURE_ALGORITHM,
      schemaVersion: AUDIT_AUTHORITY_SCHEMA_VERSION,
      submitterId: this.cfg.submitterId,
      count: this.events.length,
      headAuthoritySeq: this.head?.authoritySeq ?? 0,
      retentionVerified: retention.ok,
      retentionDetail: retention.detail,
      // NOTE: no mutation is offered here. There is no purge, delete,
      // rewind or retention-shortening endpoint anywhere in this service.
    });
  }

  listen(port: number): void {
    const svc = this;
    this.server = Bun.serve({
      port,
      async fetch(req) {
        const url = new URL(req.url);
        const path = url.pathname;
        try {
          if (req.method === "GET" && path === "/health") {
            return json(200, { ok: true, events: svc.events.length, keyId: svc.cfg.keys.keyId });
          }
          if (req.method === "GET" && path === "/public-key") {
            return json(200, { publicKeyPem: svc.publicKeyPem, keyId: svc.cfg.keys.keyId, algorithm: AUDIT_AUTHORITY_SIGNATURE_ALGORITHM });
          }
          if (path === "/submit") {
            if (req.method !== "POST") return json(405, { error: "method not allowed" });
            return svc.handleSubmit(req);
          }
          if (path === "/head") {
            if (req.method !== "GET") return json(405, { error: "method not allowed" });
            return svc.handleHead(req);
          }
          if (path === "/head-signed") {
            if (req.method !== "GET") return json(405, { error: "method not allowed" });
            return svc.handleHeadSigned(req);
          }
          if (path === "/receipt") {
            if (req.method !== "GET") return json(405, { error: "method not allowed" });
            return svc.handleReceipt(req);
          }
          if (path === "/events") {
            if (req.method !== "GET") return json(405, { error: "method not allowed — the authority exposes no update or delete endpoint" });
            return svc.handleEvents(req);
          }
          if (path === "/admin/status") {
            if (req.method !== "GET") return json(405, { error: "method not allowed" });
            return svc.handleAdminStatus(req);
          }
          if (path === "/admin/verify-retention") {
            if (req.method !== "POST") return json(405, { error: "method not allowed" });
            if (!constantTimeEqual(req.headers.get("x-admin-key") ?? "", svc.cfg.adminKey)) return json(403, { error: "admin credential required" });
            const retention = await svc.cfg.store.verifyRetention().catch((e) => ({ ok: false, detail: String((e as Error)?.message ?? e) }));
            return json(retention.ok ? 200 : 503, { retentionVerified: retention.ok, detail: retention.detail });
          }
          return json(404, { error: "not found" });
        } catch (e) {
          return json(500, { error: String((e as Error)?.message ?? e) });
        }
      },
    });
    // eslint-disable-next-line no-console
    console.log(`[audit-authority] listening on ${port}`);
  }

  stop(): void {
    this.server?.stop(true);
    this.server = null;
  }
}

function stripReceipt(e: AuthorityEventRecord): Omit<AuthorityEventRecord, "receipt"> {
  const { receipt: _r, ...rest } = e;
  return rest;
}

export function receiptEnvelope(record: AuthorityEventRecord): ReceiptEnvelope {
  return {
    v: record.v,
    keyId: record.keyId,
    algorithm: AUDIT_AUTHORITY_SIGNATURE_ALGORITHM,
    authoritySeq: record.authoritySeq,
    eventId: record.eventId,
    authorityTs: record.authorityTs,
    signature: record.receipt,
  };
}

/* ------------------------------------------------------------------ */
/* Standalone entry point: env-configured service                      */
/* ------------------------------------------------------------------ */

export function configFromEnv(
  env: NodeJS.ProcessEnv,
  opts?: { credentialProvider?: AwsCredentialProvider },
): AuthorityConfig {
  const required = ["AUDIT_AUTH_SUBMIT_KEY", "AUDIT_AUTH_READ_KEY", "AUDIT_AUTH_ADMIN_KEY"] as const;
  for (const k of required) {
    if (!env[k]) throw new Error(`audit authority: ${k} is required`);
  }
  const backend = env.AUDIT_AUTH_BACKEND ?? "local";
  let store: AuditLogStore;
  if (backend === "s3") {
    const bucket = env.AUDIT_AUTH_S3_BUCKET;
    const region = env.AUDIT_AUTH_S3_REGION;
    const retentionDays = Number(env.AUDIT_AUTH_RETENTION_DAYS);
    if (!bucket || !region) throw new Error("audit authority (s3 backend): AUDIT_AUTH_S3_BUCKET and AUDIT_AUTH_S3_REGION are required");
    if (!Number.isInteger(retentionDays) || retentionDays < 1) {
      throw new Error("audit authority (s3 backend): AUDIT_AUTH_RETENTION_DAYS must be an integer >= 1 — the owner must choose the retention duration; there is no default");
    }
    const accessKeyId = env.AUDIT_AUTH_AWS_ACCESS_KEY_ID ?? env.AWS_ACCESS_KEY_ID;
    const secretAccessKey = env.AUDIT_AUTH_AWS_SECRET_ACCESS_KEY ?? env.AWS_SECRET_ACCESS_KEY;
    if (!accessKeyId || !secretAccessKey) throw new Error("audit authority (s3 backend): authority AWS credentials are required — supply static AUDIT_AUTH_AWS_ACCESS_KEY_ID / AUDIT_AUTH_AWS_SECRET_ACCESS_KEY, or start via configFromEnvAsync so the IAM instance profile (IMDSv2, §24-AB DRIFT-1 fix) is attempted; the service refuses to start without authenticated S3 access");
    store = new S3ObjectLockStore({
      endpoint: env.AUDIT_AUTH_S3_ENDPOINT ?? `https://s3.${region}.amazonaws.com`,
      region,
      bucket,
      prefix: env.AUDIT_AUTH_S3_PREFIX ?? "audit-log/",
      credentials: opts?.credentialProvider ?? { accessKeyId, secretAccessKey, sessionToken: env.AUDIT_AUTH_AWS_SESSION_TOKEN ?? env.AWS_SESSION_TOKEN },
      retentionDays,
    });
  } else if (backend === "local") {
    if (env.AUDIT_AUTH_ALLOW_LOCAL_STORE !== "1") {
      throw new Error("audit authority (local backend): AUDIT_AUTH_ALLOW_LOCAL_STORE=1 is required — the local store is NOT WORM and must never be used in production");
    }
    store = new LocalAppendStore(env.AUDIT_AUTH_DIR ?? "/tmp/s17-audit-authority");
  } else {
    throw new Error(`audit authority: unknown AUDIT_AUTH_BACKEND ${backend} (expected s3 or local)`);
  }

  let keys: SigningKeyProvider;
  const keyProvider = env.AUDIT_AUTH_KEY_PROVIDER ?? "local-file";
  if (keyProvider === "kms") {
    const keyId = env.AUDIT_AUTH_KMS_KEY_ID;
    const region = env.AUDIT_AUTH_S3_REGION ?? env.AUDIT_AUTH_KMS_REGION;
    const accessKeyId = env.AUDIT_AUTH_AWS_ACCESS_KEY_ID ?? env.AWS_ACCESS_KEY_ID;
    const secretAccessKey = env.AUDIT_AUTH_AWS_SECRET_ACCESS_KEY ?? env.AWS_SECRET_ACCESS_KEY;
    if (!keyId || !region || !accessKeyId || !secretAccessKey) {
      throw new Error("audit authority (kms keys): AUDIT_AUTH_KMS_KEY_ID, a KMS region, and authority AWS credentials are required — supply static credentials, or start via configFromEnvAsync so the IAM instance profile (IMDSv2, §24-AB DRIFT-1 fix) is attempted");
    }
    // §27 FIX-2 (F-R45-01): sessionToken must reach KMS too — the
    // S3 branch carried it, the KMS branch dropped it, so the
    // deployed IMDS shape could never sign. Refreshing provider
    // (F-R45-02) preferred when configFromEnvAsync resolved IMDS.
    keys = new KmsSigningKeyProvider({
      keyId, region,
      credentials: opts?.credentialProvider ?? { accessKeyId, secretAccessKey, sessionToken: env.AUDIT_AUTH_AWS_SESSION_TOKEN ?? env.AWS_SESSION_TOKEN },
      endpoint: env.AUDIT_AUTH_KMS_ENDPOINT,
    });
  } else if (keyProvider === "local-file") {
    if (env.AUDIT_AUTH_ALLOW_LOCAL_KEY !== "1") {
      throw new Error("audit authority (local-file keys): AUDIT_AUTH_ALLOW_LOCAL_KEY=1 is required — a file key must never be used in production");
    }
    keys = new LocalFileKeyProvider(env.AUDIT_AUTH_DIR ?? "/tmp/s17-audit-authority");
  } else {
    throw new Error(`audit authority: unknown AUDIT_AUTH_KEY_PROVIDER ${keyProvider} (expected kms or local-file)`);
  }

  return {
    port: Number(env.AUDIT_AUTH_PORT ?? "18731"),
    submitKey: env.AUDIT_AUTH_SUBMIT_KEY!,
    readKey: env.AUDIT_AUTH_READ_KEY!,
    adminKey: env.AUDIT_AUTH_ADMIN_KEY!,
    submitterId: env.AUDIT_AUTH_SUBMITTER_ID ?? "trading-app",
    store,
    keys,
  };
}

/**
 * §24-AB (DRIFT-1 fix): async config resolution. Static env credentials
 * are used when present; otherwise the IAM instance profile is resolved
 * via IMDSv2 (short-lived credentials, no long-lived keys on the host —
 * the §18-B Architecture 2 plan). The resolved credentials are injected
 * into a copy of the environment and the synchronous builder runs
 * unchanged, so the S3/KMS code paths are identical either way. Throws
 * (with both sources named) when neither works — the service refuses
 * to start, fail-closed.
 */
export async function configFromEnvAsync(env: NodeJS.ProcessEnv): Promise<{ config: AuthorityConfig; credentialSource: "static-env" | "imds-instance-profile" }> {
  const needsAws = (env.AUDIT_AUTH_BACKEND ?? "local") === "s3" || (env.AUDIT_AUTH_KEY_PROVIDER ?? "local-file") === "kms";
  if (!needsAws) return { config: configFromEnv(env), credentialSource: "static-env" };
  const { credentials, source } = await resolveAwsCredentials(env, { imdsEndpoint: env.AUDIT_AUTH_AWS_IMDS_ENDPOINT });
  if (source === "imds-instance-profile") {
    // §27 FIX-2 (F-R45-02): IMDS credentials expire (~6h); wire a
    // refreshing provider so S3/KMS re-resolve before Expiration
    // instead of wedging on dead credentials.
    const provider = new RefreshingAwsCredentials(
      () => fetchImdsCredentials({ endpoint: env.AUDIT_AUTH_AWS_IMDS_ENDPOINT }),
      credentials,
    );
    const injected = {
      ...env,
      AUDIT_AUTH_AWS_ACCESS_KEY_ID: credentials.accessKeyId,
      AUDIT_AUTH_AWS_SECRET_ACCESS_KEY: credentials.secretAccessKey,
      ...(credentials.sessionToken ? { AUDIT_AUTH_AWS_SESSION_TOKEN: credentials.sessionToken } : {}),
    };
    return { config: configFromEnv(injected, { credentialProvider: provider }), credentialSource: source };
  }
  const injected = {
    ...env,
    AUDIT_AUTH_AWS_ACCESS_KEY_ID: credentials.accessKeyId,
    AUDIT_AUTH_AWS_SECRET_ACCESS_KEY: credentials.secretAccessKey,
    ...(credentials.sessionToken ? { AUDIT_AUTH_AWS_SESSION_TOKEN: credentials.sessionToken } : {}),
  };
  return { config: configFromEnv(injected), credentialSource: source };
}

export function isMainModule(): boolean {
  // Bun sets import.meta.main for the entry script.
  return Boolean((import.meta as unknown as { main?: boolean }).main);
}

if (isMainModule()) {
  let cfg: AuthorityConfig;
  try {
    // §24-AB: async resolution so the IAM instance profile (IMDSv2) is
    // attempted when no static keys are present (DRIFT-1 fix).
    const resolved = await configFromEnvAsync(process.env);
    cfg = resolved.config;
    // eslint-disable-next-line no-console
    console.log(`[audit-authority] AWS credential source: ${resolved.credentialSource}`);
  } catch (e) {
    // eslint-disable-next-line no-console
    console.error(`[audit-authority] refusing to start — ${(e as Error).message}`);
    process.exit(3);
  }
  const svc = new AuditAuthorityService(cfg);
  try {
    await svc.start();
  } catch (e) {
    // eslint-disable-next-line no-console
    console.error(`[audit-authority] refusing to start — ${(e as Error).message}`);
    process.exit(3);
  }
  svc.listen(cfg.port);
}
