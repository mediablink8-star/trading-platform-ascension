/**
 * Section 17 Task E — Faithful mock AWS services (TEST ONLY).
 *
 * A mock S3 (with Object Lock Compliance enforcement) and a mock KMS
 * (Ed25519 Sign/GetPublicKey with per-credential permissions), both
 * verifying AWS SigV4 signatures with the same canonicalisation the
 * real client uses (server/src/auditAuthority/sigv4.ts). These mocks
 * exist so the §17 S3ObjectLockStore and KmsSigningKeyProvider can be
 * exercised end-to-end where no real AWS account exists.
 *
 * LABEL: results obtained through these mocks are LOCAL-IMPLEMENTATION
 * TESTING. They prove the client code signs correctly, enforces
 * retention rules, and handles AWS-shaped errors. They do NOT prove
 * anything about real S3, real KMS, or a real deployment.
 *
 * Run standalone (the §17 suite spawns it):
 *   MOCK_S3_PORT=18931 MOCK_KMS_PORT=18932 MOCK_DIR=/tmp/s17-mock-aws \
 *   MOCK_BUCKET=s17-audit-test MOCK_RETENTION_DAYS=365 \
 *   MOCK_AUTH_ACCESS_KEY=... MOCK_AUTH_SECRET=... \
 *   MOCK_APP_ACCESS_KEY=... MOCK_APP_SECRET=... \
 *   bun tests/section17-mock-s3-kms.ts
 *
 * Mock S3 behaviour (subset, path-style):
 * - HEAD /<bucket>                        200 (404 unknown bucket)
 * - GET  /<bucket>?versioning             VersioningConfiguration, Status Enabled
 * - GET  /<bucket>?object-lock             ObjectLockConfiguration: Enabled, COMPLIANCE, Days
 * - GET  /<bucket>?list-type=2&prefix=     ListObjectsV2 (page size 2, continuation tokens)
 * - PUT  /<bucket>/<key>                   requires x-amz-object-lock-mode=COMPLIANCE
 *                                          and a future retain-until-date; honours
 *                                          If-None-Match: *; refuses to overwrite a
 *                                          retained object (403 ObjectLocked)
 * - GET  /<bucket>/<key>                   object body
 * - GET  /<bucket>/<key>?retention         Retention XML (Mode, RetainUntilDate)
 * - PUT  /<bucket>/<key>?retention         refuses shortening (403); refuses non-COMPLIANCE
 * - DELETE /<bucket>/<key>                 403 while retained, else deletes
 * - HEAD /<bucket>/<key>                   200 + x-amz-object-lock-* headers
 * Liveness: GET /__mock-health returns {ok:true} WITHOUT authentication.
 * This endpoint is harness-only (readiness probing by the test suite)
 * and is NOT part of the emulated AWS surface.
 *
 * State is persisted under MOCK_DIR/s3/ (one file per object + a .meta
 * JSON carrying the body's SHA-256). On startup the mock verifies every
 * stored object against its meta hash and REFUSES TO START (exit 3) on
 * any mismatch — so a storage-level rewrite is DETECTED, not silently
 * served. (A real S3 cannot be rewritten this way at all while retained;
 * the mock's file layer is the stand-in for "the storage substrate".)
 *
 * Mock KMS behaviour (JSON API, X-Amz-Target):
 * - TrentService.GetPublicKey  -> SPKI DER (base64) of the mock Ed25519 key
 * - TrentService.Sign          -> Ed25519 signature; ONLY the authority
 *                                credential may call it. The application
 *                                credential gets AccessDeniedException.
 * The mock key is generated per MOCK_DIR and persisted 0600 (mock only).
 *
 * SigV4: every request must carry a valid AWS4-HMAC-SHA256 Authorization
 * for the presented access key id (authority or application secret).
 * Bad signature -> 403 SignatureDoesNotMatch; unknown key -> 403.
 */
import { createHash, createPublicKey, generateKeyPairSync, sign as edSign, createPrivateKey } from "node:crypto";
import { existsSync, mkdirSync, readFileSync, readdirSync, rmSync, statSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { verifySigV4 } from "../server/src/auditAuthority/sigv4";

const S3_PORT = Number(process.env.MOCK_S3_PORT ?? "18931");
const KMS_PORT = Number(process.env.MOCK_KMS_PORT ?? "18932");
const DIR = process.env.MOCK_DIR ?? "/tmp/s17-mock-aws";
const BUCKET = process.env.MOCK_BUCKET ?? "s17-audit-test";
const RETENTION_DAYS = Number(process.env.MOCK_RETENTION_DAYS ?? "365");
const REGION = process.env.MOCK_REGION ?? "eu-west-1";
const AUTH_KEY = process.env.MOCK_AUTH_ACCESS_KEY ?? "";
const AUTH_SECRET = process.env.MOCK_AUTH_SECRET ?? "";
const APP_KEY = process.env.MOCK_APP_ACCESS_KEY ?? "";
const APP_SECRET = process.env.MOCK_APP_SECRET ?? "";
if (!AUTH_KEY || !AUTH_SECRET || !APP_KEY || !APP_SECRET) {
  console.error("mock-aws: MOCK_AUTH_ACCESS_KEY/SECRET and MOCK_APP_ACCESS_KEY/SECRET are all required");
  process.exit(2);
}

const S3_ROOT = join(DIR, "s3", BUCKET);
const KMS_DIR = join(DIR, "kms");
mkdirSync(S3_ROOT, { recursive: true });
mkdirSync(KMS_DIR, { recursive: true });

const sha256Hex = (b: Buffer) => createHash("sha256").update(b).digest("hex");

/* --- Mock KMS key (generated once per DIR, 0600, mock only) --- */
const KMS_KEY_PATH = join(KMS_DIR, "kms-key.pem");
let kmsPair: { privateKey: ReturnType<typeof createPrivateKey>; publicKey: ReturnType<typeof createPublicKey> };
if (existsSync(KMS_KEY_PATH)) {
  const priv = createPrivateKey(readFileSync(KMS_KEY_PATH, "utf8"));
  kmsPair = { privateKey: priv, publicKey: createPublicKey(priv) };
} else {
  const kp = generateKeyPairSync("ed25519");
  writeFileSync(KMS_KEY_PATH, kp.privateKey.export({ type: "pkcs8", format: "pem" }), { mode: 0o600 });
  kmsPair = kp;
}
const KMS_KEY_ID = "mock-kms-key-ed25519-001";
const KMS_PUB_DER_B64 = kmsPair.publicKey.export({ type: "spki", format: "der" }).toString("base64");

/* --- Mock S3 state: verify stored objects against their meta hashes --- */
type ObjMeta = { key: string; mode: string; retainUntil: string; sha256: string; size: number };
function objFile(key: string): string {
  return join(S3_ROOT, ...key.split("/"));
}
function metaFile(key: string): string {
  return `${objFile(key)}.meta.json`;
}
function listStoredKeys(): string[] {
  const out: string[] = [];
  const walk = (d: string, prefix: string) => {
    if (!existsSync(d)) return;
    for (const e of readdirSync(d)) {
      const p = join(d, e);
      if (statSync(p).isDirectory()) walk(p, `${prefix}${e}/`);
      else if (!e.endsWith(".meta.json")) out.push(`${prefix}${e}`);
    }
  };
  walk(S3_ROOT, "");
  return out.sort();
}
for (const key of listStoredKeys()) {
  try {
    const meta = JSON.parse(readFileSync(metaFile(key), "utf8")) as ObjMeta;
    const body = readFileSync(objFile(key));
    if (sha256Hex(body) !== meta.sha256) {
      console.error(`mock-s3: refusing to start — stored object ${key} fails integrity check (body hash != meta hash; storage-level rewrite detected)`);
      process.exit(3);
    }
  } catch (e) {
    if ((e as Error).message.includes("refusing to start")) throw e;
    console.error(`mock-s3: refusing to start — stored object ${key} unreadable: ${(e as Error).message}`);
    process.exit(3);
  }
}

/* --- Shared SigV4 gate --- */
type Creds = { accessKeyId: string; secret: string; role: "authority" | "application" };
function lookupCreds(accessKeyId: string): Creds | null {
  if (accessKeyId === AUTH_KEY) return { accessKeyId, secret: AUTH_SECRET, role: "authority" };
  if (accessKeyId === APP_KEY) return { accessKeyId, secret: APP_SECRET, role: "application" };
  return null;
}
async function sigv4Gate(req: Request, service: string): Promise<{ ok: true; creds: Creds; body: Buffer } | { ok: false; status: number; code: string; message: string }> {
  const auth = req.headers.get("authorization") ?? "";
  const m = auth.match(/Credential=([^/]+)\//);
  if (!m) return { ok: false, status: 403, code: "AccessDenied", message: "missing Authorization" };
  const creds = lookupCreds(m[1]!);
  if (!creds) return { ok: false, status: 403, code: "InvalidAccessKeyId", message: "unknown access key id" };
  const url = new URL(req.url);
  const query: Record<string, string> = {};
  url.searchParams.forEach((v, k) => { query[k] = v; });
  const headers: Record<string, string> = {};
  req.headers.forEach((v, k) => { headers[k.toLowerCase()] = v; });
  const body = Buffer.from(await req.arrayBuffer());
  const v = verifySigV4({
    secretAccessKey: creds.secret,
    region: REGION,
    service,
    method: req.method,
    path: url.pathname,
    query,
    headers,
    body,
    authorization: auth,
  });
  if (!v.ok) return { ok: false, status: 403, code: "SignatureDoesNotMatch", message: v.reason ?? "bad signature" };
  return { ok: true, creds, body };
}
function xmlError(code: string, message: string): Response {
  return new Response(`<?xml version="1.0" encoding="UTF-8"?><Error><Code>${code}</Code><Message>${message}</Message></Error>`, {
    status: code === "NoSuchKey" ? 404 : code === "AccessDenied" || code === "ObjectLocked" || code === "SignatureDoesNotMatch" || code === "InvalidAccessKeyId" ? 403 : 400,
    headers: { "content-type": "application/xml" },
  });
}

/* --- Mock S3 --- */
const s3 = Bun.serve({
  port: S3_PORT,
  async fetch(req) {
    const url = new URL(req.url);
    if (req.method === "GET" && url.pathname === "/__mock-health") {
      return new Response(JSON.stringify({ ok: true, service: "mock-s3" }), { headers: { "content-type": "application/json" } });
    }
    const gate = await sigv4Gate(req, "s3");
    if (!gate.ok) return xmlError(gate.code, gate.message);
    const path = decodeURIComponent(url.pathname);
    const parts = path.split("/").filter(Boolean);
    const bucket = parts[0];
    if (bucket !== BUCKET) return xmlError("NoSuchBucket", `bucket ${bucket} does not exist`);
    const key = parts.slice(1).join("/");
    const q = url.searchParams;

    // Bucket-level operations (no key).
    if (key === "") {
      if (req.method === "HEAD") return new Response(null, { status: 200 });
      if (req.method === "GET" && q.has("versioning")) {
        return new Response(`<?xml version="1.0" encoding="UTF-8"?><VersioningConfiguration xmlns="http://s3.amazonaws.com/doc/2006-03-01/"><Status>Enabled</Status></VersioningConfiguration>`, { headers: { "content-type": "application/xml" } });
      }
      if (req.method === "GET" && q.has("object-lock")) {
        return new Response(`<?xml version="1.0" encoding="UTF-8"?><ObjectLockConfiguration xmlns="http://s3.amazonaws.com/doc/2006-03-01/"><ObjectLockEnabled>Enabled</ObjectLockEnabled><Rule><DefaultRetention><Mode>COMPLIANCE</Mode><Days>${RETENTION_DAYS}</Days></DefaultRetention></Rule></ObjectLockConfiguration>`, { headers: { "content-type": "application/xml" } });
      }
      if (req.method === "GET" && q.get("list-type") === "2") {
        const prefix = q.get("prefix") ?? "";
        const all = listStoredKeys().filter((k) => k.startsWith(prefix));
        const start = Number(q.get("continuation-token") ?? "0");
        const page = all.slice(start, start + 2);
        const truncated = start + 2 < all.length;
        const contents = page.map((k) => `<Contents><Key>${k}</Key></Contents>`).join("");
        return new Response(`<?xml version="1.0" encoding="UTF-8"?><ListBucketResult xmlns="http://s3.amazonaws.com/doc/2006-03-01/"><IsTruncated>${truncated}</IsTruncated>${truncated ? `<NextContinuationToken>${start + 2}</NextContinuationToken>` : ""}${contents}</ListBucketResult>`, { headers: { "content-type": "application/xml" } });
      }
      return xmlError("InvalidRequest", "unsupported bucket operation in mock");
    }

    // Object-level operations.
    const f = objFile(key);
    const mf = metaFile(key);
    const retained = (): ObjMeta | null => {
      if (!existsSync(mf)) return null;
      return JSON.parse(readFileSync(mf, "utf8")) as ObjMeta;
    };
    if (req.method === "PUT" && q.has("retention")) {
      const body = gate.body.toString("utf8");
      const mode = body.match(/<Mode>([^<]+)<\/Mode>/)?.[1];
      const until = body.match(/<RetainUntilDate>([^<]+)<\/RetainUntilDate>/)?.[1];
      const cur = retained();
      if (!cur) return xmlError("NoSuchKey", "object does not exist");
      if (mode !== "COMPLIANCE") return xmlError("InvalidRequest", "only COMPLIANCE retention accepted by this mock bucket");
      if (until && Date.parse(until) < Date.parse(cur.retainUntil)) {
        return xmlError("AccessDenied", "retention shortening is denied (Compliance mode)");
      }
      const next: ObjMeta = { ...cur, mode: mode!, retainUntil: until ?? cur.retainUntil };
      writeFileSync(mf, JSON.stringify(next));
      return new Response("", { status: 200 });
    }
    if (req.method === "GET" && q.has("retention")) {
      const cur = retained();
      if (!cur) return xmlError("NoSuchKey", "object does not exist");
      return new Response(`<?xml version="1.0" encoding="UTF-8"?><Retention xmlns="http://s3.amazonaws.com/doc/2006-03-01/"><Mode>${cur.mode}</Mode><RetainUntilDate>${cur.retainUntil}</RetainUntilDate></Retention>`, { headers: { "content-type": "application/xml" } });
    }
    if (req.method === "PUT") {
      const mode = req.headers.get("x-amz-object-lock-mode") ?? "";
      const until = req.headers.get("x-amz-object-lock-retain-until-date") ?? "";
      if (mode !== "COMPLIANCE") return xmlError("InvalidRequest", "PutObject without COMPLIANCE retention is rejected by this bucket");
      if (!until || Date.parse(until) <= Date.now()) return xmlError("InvalidRequest", "retain-until-date must be in the future");
      const cur = retained();
      if (cur && Date.parse(cur.retainUntil) > Date.now()) return xmlError("ObjectLocked", "object is retained (Compliance) and cannot be overwritten");
      if (req.headers.get("if-none-match") === "*" && existsSync(f)) {
        return new Response("", { status: 412 });
      }
      const body = gate.body;
      mkdirSync(join(f, ".."), { recursive: true });
      writeFileSync(f, body);
      const meta: ObjMeta = { key, mode, retainUntil: until, sha256: sha256Hex(body), size: body.length };
      writeFileSync(mf, JSON.stringify(meta));
      return new Response("", { status: 200, headers: { etag: `"${sha256Hex(body).slice(0, 32)}"` } });
    }
    if (req.method === "GET") {
      if (!existsSync(f)) return xmlError("NoSuchKey", "object does not exist");
      const cur = retained();
      return new Response(readFileSync(f), {
        status: 200,
        headers: {
          "content-type": "application/json",
          ...(cur ? { "x-amz-object-lock-mode": cur.mode, "x-amz-object-lock-retain-until-date": cur.retainUntil } : {}),
        },
      });
    }
    if (req.method === "HEAD") {
      if (!existsSync(f)) return new Response(null, { status: 404 });
      const cur = retained();
      return new Response(null, {
        status: 200,
        headers: {
          ...(cur ? { "x-amz-object-lock-mode": cur.mode, "x-amz-object-lock-retain-until-date": cur.retainUntil } : {}),
        },
      });
    }
    if (req.method === "DELETE") {
      const cur = retained();
      if (cur && Date.parse(cur.retainUntil) > Date.now()) return xmlError("ObjectLocked", "object is retained (Compliance) and cannot be deleted");
      if (existsSync(f)) rmSync(f);
      if (existsSync(mf)) rmSync(mf);
      return new Response("", { status: 204 });
    }
    return xmlError("InvalidRequest", `unsupported method ${req.method} in mock`);
  },
});

/* --- Mock KMS --- */
const kms = Bun.serve({
  port: KMS_PORT,
  async fetch(req) {
    const url = new URL(req.url);
    if (req.method === "GET" && url.pathname === "/__mock-health") {
      return new Response(JSON.stringify({ ok: true, service: "mock-kms" }), { headers: { "content-type": "application/json" } });
    }
    const gate = await sigv4Gate(req, "kms");
    if (!gate.ok) {
      return new Response(JSON.stringify({ __type: gate.code, message: gate.message }), { status: gate.status, headers: { "content-type": "application/x-amz-json-1.1" } });
    }
    const target = req.headers.get("x-amz-target") ?? "";
    let body: Record<string, unknown> = {};
    try {
      body = JSON.parse(gate.body.toString("utf8")) as Record<string, unknown>;
    } catch { /* ignore */ }
    if (target === "TrentService.GetPublicKey") {
      return new Response(JSON.stringify({ KeyId: KMS_KEY_ID, PublicKey: KMS_PUB_DER_B64, KeySpec: "ED25519", KeyUsage: "SIGN_VERIFY" }), { headers: { "content-type": "application/x-amz-json-1.1" } });
    }
    if (target === "TrentService.Sign") {
      if (gate.creds.role !== "authority") {
        return new Response(JSON.stringify({ __type: "AccessDeniedException", message: "application credentials have no kms:Sign permission" }), { status: 400, headers: { "content-type": "application/x-amz-json-1.1" } });
      }
      if (body.KeyId !== KMS_KEY_ID) {
        return new Response(JSON.stringify({ __type: "NotFoundException", message: "unknown key id" }), { status: 400, headers: { "content-type": "application/x-amz-json-1.1" } });
      }
      const msg = Buffer.from(String(body.Message ?? ""), "base64");
      const sig = edSign(null, msg, kmsPair.privateKey);
      return new Response(JSON.stringify({ KeyId: KMS_KEY_ID, Signature: sig.toString("base64"), SigningAlgorithm: "ED25519" }), { headers: { "content-type": "application/x-amz-json-1.1" } });
    }
    return new Response(JSON.stringify({ __type: "InvalidAction", message: `unsupported target ${target}` }), { status: 400, headers: { "content-type": "application/x-amz-json-1.1" } });
  },
});

console.log(`mock-s3 listening on ${S3_PORT} bucket=${BUCKET} retention=COMPLIANCE ${RETENTION_DAYS}d`);
console.log(`mock-kms listening on ${KMS_PORT} keyId=${KMS_KEY_ID}`);
void s3;
void kms;
