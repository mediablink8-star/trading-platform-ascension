/**
 * Section 17 Task D — AWS Signature Version 4 (SigV4) signing, dependency-free.
 *
 * The audit authority talks to real AWS services (S3 Object Lock storage,
 * KMS signing) over plain HTTPS with SigV4, using only node:crypto — no
 * AWS SDK is installed in this repo and none is required. This module is
 * the only place AWS request signing lives; the S3 store and the KMS key
 * provider both use it, and the §17 mock S3/KMS servers verify signatures
 * with the same canonicalisation (tests/section17-mock-s3-kms.ts), so a
 * signing bug is caught by the mocks before it ever meets real AWS.
 *
 * References: AWS "Signature Version 4 signing process" (docs.aws.amazon.com).
 * SigV4 covers method, URI, sorted query string, signed headers and the
 * SHA-256 of the payload. Unsigned-payload (`UNSIGNED-PAYLOAD`) is NOT
 * used: every request carries the payload hash, so a tampered body fails
 * signature verification server-side.
 */
import { createHash, createHmac } from "node:crypto";

export type AwsCredentials = {
  accessKeyId: string; secretAccessKey: string; sessionToken?: string;
  /** §27 FIX-2 (F-R45-02): IMDS Expiration (epoch ms) when known. */
  expiresAt?: number;
};

/** §27 FIX-2: a credential source that refreshes before expiry.
 * get() returns credentials valid at nowMs, re-resolving when the
 * current set is within the refresh margin of expiry. */
export interface AwsCredentialProvider {
  get(nowMs?: number): Promise<AwsCredentials>;
  readonly current: AwsCredentials;
}

function sha256Hex(input: string | Buffer): string {
  return createHash("sha256").update(input).digest("hex");
}
function hmac(key: Buffer | string, data: string): Buffer {
  return createHmac("sha256", key).update(data, "utf8").digest();
}

export function amzDate(d = new Date()): { amzDate: string; dateStamp: string } {
  const iso = d.toISOString().replace(/[-:]/g, "").replace(/\.\d{3}Z$/, "Z");
  return { amzDate: iso, dateStamp: iso.slice(0, 8) };
}

export function canonicalUri(path: string): string {
  return path
    .split("/")
    .map((seg) => encodeURIComponent(decodeURIComponent(seg)))
    .join("/");
}

export function canonicalQueryString(query: Record<string, string>): string {
  return Object.keys(query)
    .sort()
    .map((k) => `${encodeURIComponent(k)}=${encodeURIComponent(query[k]!)}`)
    .join("&");
}

/** Build the SigV4 canonical request. `headers` keys must be lower-case.
 *  Exported so the mock AWS servers can verify signatures with the exact
 *  same canonicalisation the client uses. */
export function buildCanonicalRequest(opts: {
  method: string;
  uri: string;
  query: Record<string, string>;
  headers: Record<string, string>;
  payloadHash: string;
}): string {
  const sortedHeaderNames = Object.keys(opts.headers).sort();
  const canonicalHeaders = sortedHeaderNames.map((n) => `${n}:${String(opts.headers[n]).trim().replace(/\s+/g, " ")}\n`).join("");
  const signedHeaders = sortedHeaderNames.join(";");
  return [
    opts.method.toUpperCase(),
    canonicalUri(opts.uri),
    canonicalQueryString(opts.query),
    canonicalHeaders,
    signedHeaders,
    opts.payloadHash,
  ].join("\n");
}

export function deriveSigningKey(secret: string, dateStamp: string, region: string, service: string): Buffer {
  const kDate = hmac(`AWS4${secret}`, dateStamp);
  const kRegion = hmac(kDate, region);
  const kService = hmac(kRegion, service);
  return hmac(kService, "aws4_request");
}

/** Sign a request. Returns the headers to send (Authorization + x-amz-date
 *  + x-amz-content-sha256, plus x-amz-security-token when a session token
 *  is present). The caller must send exactly these header values. */
export function signRequest(opts: {
  credentials: AwsCredentials;
  region: string;
  service: string;
  method: string;
  host: string;
  path: string;
  query?: Record<string, string>;
  body?: Buffer | string;
  extraHeaders?: Record<string, string>;
  now?: Date;
}): { headers: Record<string, string>; authorization: string; payloadHash: string } {
  const bodyBuf = opts.body === undefined ? Buffer.alloc(0) : Buffer.isBuffer(opts.body) ? opts.body : Buffer.from(opts.body, "utf8");
  const payloadHash = sha256Hex(bodyBuf);
  const { amzDate: amz, dateStamp } = amzDate(opts.now);
  const headers: Record<string, string> = {
    host: opts.host,
    "x-amz-content-sha256": payloadHash,
    "x-amz-date": amz,
    ...(opts.extraHeaders ?? {}),
  };
  if (opts.credentials.sessionToken) headers["x-amz-security-token"] = opts.credentials.sessionToken;
  const query = opts.query ?? {};
  const canonicalRequest = buildCanonicalRequest({
    method: opts.method,
    uri: opts.path,
    query,
    headers,
    payloadHash,
  });
  const scope = `${dateStamp}/${opts.region}/${opts.service}/aws4_request`;
  const stringToSign = ["AWS4-HMAC-SHA256", amz, scope, sha256Hex(canonicalRequest)].join("\n");
  const signingKey = deriveSigningKey(opts.credentials.secretAccessKey, dateStamp, opts.region, opts.service);
  const signature = createHmac("sha256", signingKey).update(stringToSign, "utf8").digest("hex");
  const signedHeaders = Object.keys(headers).sort().join(";");
  const authorization = `AWS4-HMAC-SHA256 Credential=${opts.credentials.accessKeyId}/${scope}, SignedHeaders=${signedHeaders}, Signature=${signature}`;
  return { headers: { ...headers, authorization }, authorization, payloadHash };
}

/** Verify a SigV4 Authorization header against a shared secret. Used ONLY
 *  by the §17 mock AWS servers (tests/section17-mock-s3-kms.ts) to prove
 *  the client signs correctly. Real AWS does this server-side. */
export function verifySigV4(opts: {
  secretAccessKey: string;
  region: string;
  service: string;
  method: string;
  path: string;
  query: Record<string, string>;
  headers: Record<string, string>; // lower-case names, as received
  body: Buffer;
  authorization: string;
}): { ok: boolean; reason?: string } {
  const m = opts.authorization.match(/^AWS4-HMAC-SHA256 Credential=([^/]+)\/(\d{8})\/([^/]+)\/([^/]+)\/aws4_request, SignedHeaders=([^,]+), Signature=([0-9a-f]{64})$/);
  if (!m) return { ok: false, reason: "malformed Authorization header" };
  const accessKeyId = m[1]!;
  const dateStamp = m[2]!;
  const region = m[3]!;
  const service = m[4]!;
  const signedHeadersStr = m[5]!;
  const signature = m[6]!;
  void accessKeyId;
  if (region !== opts.region || service !== opts.service) return { ok: false, reason: "credential scope region/service mismatch" };
  const signedNames = signedHeadersStr!.split(";");
  const headers: Record<string, string> = {};
  for (const n of signedNames) {
    const v = opts.headers[n];
    if (v === undefined) return { ok: false, reason: `signed header ${n} missing` };
    headers[n] = v;
  }
  const payloadHash = sha256Hex(opts.body);
  if (headers["x-amz-content-sha256"] && headers["x-amz-content-sha256"] !== payloadHash) {
    return { ok: false, reason: "x-amz-content-sha256 does not match body" };
  }
  const canonicalRequest = buildCanonicalRequest({ method: opts.method, uri: opts.path, query: opts.query, headers, payloadHash });
  const amz = headers["x-amz-date"];
  if (!amz) return { ok: false, reason: "x-amz-date missing" };
  const scope = `${dateStamp}/${opts.region}/${opts.service}/aws4_request`;
  const stringToSign = ["AWS4-HMAC-SHA256", amz, scope, sha256Hex(canonicalRequest)].join("\n");
  const signingKey = deriveSigningKey(opts.secretAccessKey, dateStamp, opts.region, opts.service);
  const expected = createHmac("sha256", signingKey).update(stringToSign, "utf8").digest("hex");
  if (expected !== signature) return { ok: false, reason: "signature mismatch" };
  return { ok: true };
}
