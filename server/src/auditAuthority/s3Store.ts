/**
 * Section 17 Task D — Audit-log storage backends (Option B: S3 Object Lock).
 *
 * Two implementations of one interface:
 *
 * 1. `S3ObjectLockStore` — THE production backend. One S3 object per
 *    accepted event, written with Object Lock RETAIN (COMPLIANCE mode)
 *    until `retainUntil` (authorityTs + retentionDays). The store REFUSES
 *    to start unless it independently verifies, at startup, that:
 *      - the bucket exists and is reachable with the authority's own
 *        credentials (not the trading application's);
 *      - versioning is Enabled;
 *      - Object Lock is Enabled on the bucket;
 *      - the bucket default retention is COMPLIANCE mode (Governance
 *        mode is NOT accepted — a Governance-retained object can be
 *        deleted by a privileged user, which is exactly the A-15b
 *        administrator residual; Compliance mode cannot be shortened or
 *        removed by anyone, including the root user, until it expires);
 *      - the configured retention days are >= 1 and match the bucket
 *        default retention days when a default is set.
 *    Per-object retention is also verified after each write
 *    (GetObjectRetention must report COMPLIANCE with RetainUntilDate >=
 *    the requested date). There is deliberately NO delete, overwrite,
 *    or retention-shortening method on this interface: the authority
 *    cannot delete its own log even if its process is compromised.
 *    Objects are written with `If-None-Match: *` so a replayed write
 *    cannot silently replace an existing object.
 *
 * 2. `LocalAppendStore` — DEV / TEST ONLY. A local JSONL file with
 *    O_APPEND + fsync, exactly like the §16 simulation. It is NOT WORM:
 *    anyone with filesystem write access can rewrite it, and this class
 *    says so in every log line. It exists so the protocol, the client,
 *    and the adversarial suite can run where no S3 bucket exists. The
 *    service refuses to use it unless AUDIT_AUTH_ALLOW_LOCAL_STORE=1
 *    is set explicitly, and the deployment contract forbids it in
 *    production. Do NOT call a versioned bucket or a local file WORM.
 *
 * The authority keeps its own in-memory head and sequence and treats the
 * store as the durable record; `list()` is used at startup (chain +
 * receipt verification) and by auditors via the service's /events endpoint.
 */
import { existsSync, fsyncSync, mkdirSync, openSync, closeSync, readFileSync, writeSync } from "node:fs";
import { join } from "node:path";
import { signRequest, type AwsCredentialProvider, type AwsCredentials } from "./sigv4";
import type { AuthorityEventRecord } from "./canonical";

export interface AuditLogStore {
  readonly backend: string;
  /** Human-readable description of the retention guarantee (or its absence). */
  describe(): string;
  /** Startup self-check. Throws on any failure; the service must refuse to start. */
  verifyRetention(): Promise<{ ok: boolean; detail: string }>;
  append(record: AuthorityEventRecord): Promise<void>;
  list(): Promise<AuthorityEventRecord[]>;
}

export class StoreError extends Error {}

/* ------------------------------------------------------------------ */
/* S3 Object Lock (Compliance mode)                                    */
/* ------------------------------------------------------------------ */

export type S3StoreConfig = {
  endpoint: string; // e.g. https://s3.eu-west-1.amazonaws.com (or a mock endpoint in tests)
  region: string;
  bucket: string;
  prefix: string; // e.g. "audit-log/" — objects live under <prefix>events/
  credentials: AwsCredentials | AwsCredentialProvider;
  retentionDays: number; // REQUIRED, >= 1. No default: the owner must choose.
  fetchTimeoutMs?: number;
};


export class S3ObjectLockStore implements AuditLogStore {
  readonly backend = "s3-object-lock-compliance";
  /** §27 FIX-2: refreshing provider (IMDS path) when supplied. */
  readonly credentialProvider: AwsCredentialProvider | null;
  private readonly cfg: Required<Pick<S3StoreConfig, "endpoint" | "region" | "bucket" | "prefix" | "retentionDays">> & { credentials: AwsCredentials; fetchTimeoutMs: number };

  constructor(cfg: S3StoreConfig) {
    if (!cfg.bucket) throw new StoreError("S3 bucket is required");
    if (!Number.isInteger(cfg.retentionDays) || cfg.retentionDays < 1) {
      throw new StoreError(`retentionDays must be an integer >= 1 (owner decision — no default); got ${cfg.retentionDays}`);
    }
    this.credentialProvider = typeof (cfg.credentials as AwsCredentialProvider).get === "function"
      ? (cfg.credentials as AwsCredentialProvider) : null;
    this.cfg = {
      endpoint: cfg.endpoint.replace(/\/$/, ""),
      region: cfg.region,
      bucket: cfg.bucket,
      prefix: cfg.prefix.endsWith("/") ? cfg.prefix : `${cfg.prefix}/`,
      credentials: this.credentialProvider ? this.credentialProvider.current : (cfg.credentials as AwsCredentials),
      retentionDays: cfg.retentionDays,
      fetchTimeoutMs: cfg.fetchTimeoutMs ?? 15000,
    };
  }

  describe(): string {
    return `S3 Object Lock COMPLIANCE, bucket=${this.cfg.bucket} prefix=${this.cfg.prefix} region=${this.cfg.region} retention=${this.cfg.retentionDays}d (per-object RETAIN, versioning required)`;
  }

  private objectKey(record: AuthorityEventRecord): string {
    return `${this.cfg.prefix}events/${String(record.authoritySeq).padStart(10, "0")}-${record.eventId}.json`;
  }

  private async s3(opts: {
    method: string;
    path: string; // path AFTER the host, starting with /<bucket>/...
    query?: Record<string, string>;
    body?: Buffer | string;
    extraHeaders?: Record<string, string>;
  }): Promise<{ status: number; text: string; headers: Headers }> {
    const url = new URL(this.cfg.endpoint);
    const host = url.host;
    const signed = signRequest({
      credentials: this.credentialProvider ? await this.credentialProvider.get() : this.cfg.credentials,
      region: this.cfg.region,
      service: "s3",
      method: opts.method,
      host,
      path: opts.path,
      query: opts.query,
      body: opts.body,
      extraHeaders: opts.extraHeaders,
    });
    const qs = opts.query && Object.keys(opts.query).length > 0
      ? `?${Object.keys(opts.query).sort().map((k) => `${encodeURIComponent(k)}=${encodeURIComponent(opts.query![k]!)}`).join("&")}`
      : "";
    const res = await fetch(`${this.cfg.endpoint}${opts.path}${qs}`, {
      method: opts.method,
      headers: signed.headers,
      body: opts.body,
      signal: AbortSignal.timeout(this.cfg.fetchTimeoutMs),
    });
    return { status: res.status, text: await res.text(), headers: res.headers };
  }

  private static tag(xml: string, tag: string): string | null {
    const m = xml.match(new RegExp(`<${tag}>([^<]*)</${tag}>`));
    return m ? m[1]! : null;
  }

  /** Independent retention verification. Called at startup and on demand
   *  via /admin/verify-retention. Fails CLOSED on any mismatch. */
  async verifyRetention(): Promise<{ ok: boolean; detail: string }> {
    // 1. Bucket exists + reachable.
    const head = await this.s3({ method: "HEAD", path: `/${this.cfg.bucket}` });
    if (head.status === 404) return { ok: false, detail: `bucket ${this.cfg.bucket} does not exist` };
    if (head.status !== 200) return { ok: false, detail: `HeadBucket failed: HTTP ${head.status} ${head.text.slice(0, 200)}` };
    // 2. Versioning must be Enabled.
    const ver = await this.s3({ method: "GET", path: `/${this.cfg.bucket}`, query: { versioning: "" } });
    if (ver.status !== 200) return { ok: false, detail: `GetBucketVersioning failed: HTTP ${ver.status}` };
    if (S3ObjectLockStore.tag(ver.text, "Status") !== "Enabled") {
      return { ok: false, detail: "bucket versioning is not Enabled — Object Lock requires versioning" };
    }
    // 3. Object Lock must be Enabled, default retention COMPLIANCE.
    const lock = await this.s3({ method: "GET", path: `/${this.cfg.bucket}`, query: { "object-lock": "" } });
    if (lock.status !== 200) return { ok: false, detail: `GetBucketObjectLockConfiguration failed: HTTP ${lock.status} — Object Lock is not enabled on this bucket` };
    if (S3ObjectLockStore.tag(lock.text, "ObjectLockEnabled") !== "Enabled") {
      return { ok: false, detail: "Object Lock is not Enabled on the bucket" };
    }
    const mode = S3ObjectLockStore.tag(lock.text, "Mode");
    if (mode !== "COMPLIANCE") {
      return { ok: false, detail: `bucket default retention mode is ${mode ?? "unset"} — only COMPLIANCE is accepted (Governance mode can be bypassed by a privileged user and is NOT equivalent)` };
    }
    const days = S3ObjectLockStore.tag(lock.text, "Days");
    if (days !== null && Number(days) !== this.cfg.retentionDays) {
      return { ok: false, detail: `bucket default retention ${days}d != configured ${this.cfg.retentionDays}d` };
    }
    return { ok: true, detail: `bucket=${this.cfg.bucket} versioning=Enabled objectLock=Enabled defaultRetention=COMPLIANCE ${days ?? this.cfg.retentionDays}d` };
  }

  async append(record: AuthorityEventRecord): Promise<void> {
    const key = this.objectKey(record);
    const retainUntil = new Date(Date.parse(record.authorityTs) + this.cfg.retentionDays * 24 * 60 * 60 * 1000).toISOString();
    const body = Buffer.from(`${JSON.stringify(record)}\n`, "utf8");
    const put = await this.s3({
      method: "PUT",
      path: `/${this.cfg.bucket}/${key}`,
      body,
      extraHeaders: {
        "content-type": "application/json",
        "x-amz-object-lock-mode": "COMPLIANCE",
        "x-amz-object-lock-retain-until-date": retainUntil,
        "if-none-match": "*",
      },
    });
    if (put.status === 412) throw new StoreError(`S3 object ${key} already exists — refusing to overwrite (idempotency conflict)`);
    if (put.status !== 200) throw new StoreError(`S3 PutObject failed: HTTP ${put.status} ${put.text.slice(0, 300)}`);
    // Verify the retention actually landed on the object (independent check).
    const ret = await this.s3({ method: "GET", path: `/${this.cfg.bucket}/${key}`, query: { retention: "" } });
    if (ret.status !== 200) throw new StoreError(`GetObjectRetention failed after write: HTTP ${ret.status} — retention NOT verified`);
    if (S3ObjectLockStore.tag(ret.text, "Mode") !== "COMPLIANCE") {
      throw new StoreError("object retention mode is not COMPLIANCE after write — retention NOT verified");
    }
    const until = S3ObjectLockStore.tag(ret.text, "RetainUntilDate");
    if (!until || Date.parse(until) < Date.parse(retainUntil) - 1000) {
      throw new StoreError(`object RetainUntilDate ${until} is before requested ${retainUntil}`);
    }
  }

  async list(): Promise<AuthorityEventRecord[]> {
    const out: AuthorityEventRecord[] = [];
    let token: string | undefined;
    for (;;) {
      const query: Record<string, string> = { "list-type": "2", prefix: `${this.cfg.prefix}events/` };
      if (token) query["continuation-token"] = token;
      const res = await this.s3({ method: "GET", path: `/${this.cfg.bucket}`, query });
      if (res.status !== 200) throw new StoreError(`S3 ListObjectsV2 failed: HTTP ${res.status} ${res.text.slice(0, 300)}`);
      const keys = [...res.text.matchAll(/<Key>([^<]+)<\/Key>/g)].map((m) => m[1]!);
      for (const key of keys) {
        const obj = await this.s3({ method: "GET", path: `/${this.cfg.bucket}/${key}` });
        if (obj.status !== 200) throw new StoreError(`S3 GetObject ${key} failed: HTTP ${obj.status}`);
        out.push(JSON.parse(obj.text) as AuthorityEventRecord);
      }
      if (S3ObjectLockStore.tag(res.text, "IsTruncated") !== "true") break;
      token = S3ObjectLockStore.tag(res.text, "NextContinuationToken") ?? undefined;
      if (!token) break;
    }
    out.sort((a, b) => a.authoritySeq - b.authoritySeq);
    return out;
  }
}

/* ------------------------------------------------------------------ */
/* Local JSONL append store — DEV / TEST ONLY, NOT WORM                */
/* ------------------------------------------------------------------ */

export class LocalAppendStore implements AuditLogStore {
  readonly backend = "local-jsonl-NOT-WORM";
  private readonly logPath: string;

  constructor(dir: string) {
    mkdirSync(dir, { recursive: true });
    this.logPath = join(dir, "authority.log.jsonl");
    // eslint-disable-next-line no-console
    console.warn("[audit-authority] WARNING: LocalAppendStore is NOT WORM — anyone with filesystem write access can rewrite this log. Dev/test only; production MUST use S3ObjectLockStore.");
  }

  describe(): string {
    return `local JSONL (NOT WORM, dev/test only) path=${this.logPath}`;
  }

  async verifyRetention(): Promise<{ ok: boolean; detail: string }> {
    return { ok: true, detail: "local store: NO retention enforcement — this is not a WORM guarantee (dev/test only)" };
  }

  async append(record: AuthorityEventRecord): Promise<void> {
    const fd = openSync(this.logPath, "a", 0o600);
    try {
      const buf = Buffer.from(`${JSON.stringify(record)}\n`, "utf8");
      let off = 0;
      while (off < buf.length) off += writeSync(fd, buf, off, buf.length - off);
      fsyncSync(fd);
    } finally {
      closeSync(fd);
    }
  }

  async list(): Promise<AuthorityEventRecord[]> {
    if (!existsSync(this.logPath)) return [];
    const lines = readFileSync(this.logPath, "utf8").split("\n").filter(Boolean);
    return lines.map((l) => JSON.parse(l) as AuthorityEventRecord);
  }
}

