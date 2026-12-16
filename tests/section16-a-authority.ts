/**
 * Section 16 Task A — SIMULATED independent audit authority (test harness only).
 *
 * This is NOT a deployed authority and NOT production code. It is a
 * separate-process service used by tests/section16-a.test.ts to simulate
 * the recommended architecture (Option A: separate audit service with
 * continuity enforcement, independently controlled credentials, signed
 * receipts) so the adversarial attacks in the suite can be run against
 * something other than the trading application's own database and files.
 *
 * What the simulation DOES prove:
 * - The protocol works: continuity-checked append, idempotent submission,
 *   duplicate/replay rejection, timestamp-skew rejection, signed receipts,
 *   independent verification from the authority's copy, fail-closed
 *   behaviour when the authority is down, outbox replay after an outage.
 * - The trading application's runtime identity (submit credential only)
 *   cannot administer, rewrite, delete, rewind or read the authority's
 *   log through the authority's API.
 *
 * What the simulation does NOT prove (documented limits — see the
 * deliverable evidence/section16-a-independent-audit-architecture.md):
 * - The authority process runs on the SAME VM / same UID as the test, in
 *   a temp directory the test user can read. A real attacker with the
 *   trading application's UID on this VM could kill the process or read
 *   its files directly; the simulation's boundary is enforced by the API
 *   and by credential separation only, never by the OS. The test never
 *   gives the simulated application identity the admin/read keys or the
 *   authority directory path, and the application-side code under test
 *   only ever talks HTTP — but that is a harness discipline, not a
 *   kernel-enforced boundary. A deployed authority needs a separate host
 *   / account / UID and a compliance-locked backing store.
 * - The authority's signing key is generated at startup and persisted in
 *   its own directory (0600). A deployed authority needs the key in a
 *   KMS/HSM the application cannot reach.
 * - The authority stores its log as a local JSONL file with O_APPEND +
 *   fsync. A deployed authority needs that file on compliance-locked
 *   object storage (Option B) or an equivalent store the authority's
 *   own administrator cannot silently rewrite.
 *
 * Run standalone (the test suite spawns it):
 *   S16A_PORT=18731 S16A_DIR=/tmp/s16a-auth S16A_SUBMIT_KEY=... \
 *   S16A_READ_KEY=... S16A_ADMIN_KEY=... bun tests/section16-a-authority.ts
 *
 * Endpoints (all JSON):
 *   GET  /health              liveness only, no auth, no data
 *   GET  /public-key          Ed25519 public key (SPKI PEM) for receipt verification
 *   POST /submit              submit key (x-submit-key); appends one event
 *   GET  /head                read key (x-read-key); latest authority head
 *   GET  /events?from=&to=    read key; full accepted events, authority order
 *   POST /admin/purge         admin key (x-admin-key); EMPTIES the log.
 *                             Included ONLY so the suite can prove the
 *                             administrator-power residual on a disposable
 *                             instance. A deployed authority MUST NOT
 *                             expose any purge/rewind/delete endpoint.
 *   Anything else            404. PUT/DELETE on /events: 405.
 *
 * Submission rules (the continuity enforcement that closes the FG-02
 * extension for appends through the authority):
 * - The submit credential is bound to one authenticated submitter id,
 *   "trading-app". Every accepted record stores that submitter
 *   separately from the caller-claimed `actor` — the authority attests
 *   to WHO SUBMITTED, never to whether the claimed actor is truthful.
 * - `eventId` is the idempotency key. An exact resubmission returns the
 *   original receipt with duplicate:true and no new record. The same
 *   eventId with different content is a 409 conflict; the original wins.
 * - `prevHash` MUST equal the authority's stored last event hash
 *   (GENESIS for the first event). Anything else is a 409 continuity
 *   error: no splicing into history, no reordering, no back-dated insert.
 * - `clientTs` MUST be within +/- 5 minutes of the authority clock.
 *   The authority stamps its own `authorityTs`; that, not clientTs, is
 *   the trusted time. A back-dated or future-dated event is rejected.
 * - The authority assigns `authoritySeq` itself (monotonic, gapless)
 *   and signs a receipt over the canonical record with its Ed25519 key.
 */
import { createHash, generateKeyPairSync, sign as edSign, verify as edVerify } from "node:crypto";
import { appendFileSync, existsSync, fsyncSync, mkdirSync, openSync, closeSync, readFileSync, writeFileSync, writeSync } from "node:fs";
import { join } from "node:path";

const PORT = Number(process.env.S16A_PORT ?? "18731");
const DIR = process.env.S16A_DIR ?? "/tmp/s16a-authority";
const SUBMIT_KEY = process.env.S16A_SUBMIT_KEY ?? "";
const READ_KEY = process.env.S16A_READ_KEY ?? "";
const ADMIN_KEY = process.env.S16A_ADMIN_KEY ?? "";
if (!SUBMIT_KEY || !READ_KEY || !ADMIN_KEY) {
  console.error("S16A authority: S16A_SUBMIT_KEY, S16A_READ_KEY and S16A_ADMIN_KEY are all required");
  process.exit(2);
}
const SKEW_MS = 5 * 60 * 1000;
const SUBMITTER = "trading-app";

mkdirSync(DIR, { recursive: true });
const LOG_PATH = join(DIR, "authority.log.jsonl");
const KEY_PATH = join(DIR, "signing-key.pem");

export type AuthorityEvent = {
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
  receipt: string; // base64 Ed25519 signature over the canonical record
};

function sha256Hex(input: string): string {
  return createHash("sha256").update(input, "utf8").digest("hex");
}

function canonicalRecord(e: Omit<AuthorityEvent, "receipt">): string {
  return JSON.stringify({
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
  });
}

// Signing key: generated once per directory, persisted 0600. In a real
// deployment this lives in a KMS/HSM, never on the authority's disk.
let keyPair: ReturnType<typeof generateKeyPairSync>;
if (existsSync(KEY_PATH)) {
  const pem = readFileSync(KEY_PATH, "utf8");
  const { createPrivateKey } = await import("node:crypto");
  const privateKey = createPrivateKey(pem);
  const publicKey = (await import("node:crypto")).createPublicKey(privateKey);
  keyPair = { privateKey, publicKey } as unknown as ReturnType<typeof generateKeyPairSync>;
} else {
  keyPair = generateKeyPairSync("ed25519");
  writeFileSync(KEY_PATH, keyPair.privateKey.export({ type: "pkcs8", format: "pem" }), { mode: 0o600 });
}
const PUBLIC_PEM = keyPair.publicKey.export({ type: "spki", format: "pem" }) as string;

function loadEvents(): AuthorityEvent[] {
  if (!existsSync(LOG_PATH)) return [];
  const lines = readFileSync(LOG_PATH, "utf8").split("\n").filter(Boolean);
  const events: AuthorityEvent[] = [];
  for (let i = 0; i < lines.length; i++) {
    const rec = JSON.parse(lines[i]!) as AuthorityEvent;
    // Validate the stored chain on load: corrupt stored log = refuse to start.
    const { receipt, ...rest } = rec;
    const ok = edVerify(null, Buffer.from(canonicalRecord(rest), "utf8"), keyPair.publicKey, Buffer.from(receipt, "base64"));
    if (!ok) throw new Error(`authority log corrupt at line ${i + 1}: receipt signature invalid`);
    if (i > 0 && rec.prevAuthorityHash !== sha256Hex(canonicalRecord(events[i - 1] as unknown as Omit<AuthorityEvent, "receipt">) + (events[i - 1]!.receipt ?? ""))) {
      // prevAuthorityHash links to the previous record's receipt hash.
      throw new Error(`authority log corrupt at line ${i + 1}: prevAuthorityHash linkage broken`);
    }
    events.push(rec);
  }
  return events;
}

let events: AuthorityEvent[];
try {
  events = loadEvents();
} catch (e) {
  console.error(`S16A authority: refusing to start — ${(e as Error).message}`);
  process.exit(3);
}

function appendEvent(e: AuthorityEvent): void {
  const fd = openSync(LOG_PATH, "a", 0o600);
  try {
    const buf = Buffer.from(`${JSON.stringify(e)}\n`, "utf8");
    // O_APPEND via "a" + fsync: the record is durable before we answer.
    let off = 0;
    while (off < buf.length) off += writeSync(fd, buf, off, buf.length - off);
    fsyncSync(fd);
  } finally {
    closeSync(fd);
  }
  events.push(e);
}

function json(status: number, body: unknown): Response {
  return new Response(JSON.stringify(body), { status, headers: { "content-type": "application/json" } });
}

const server = Bun.serve({
  port: PORT,
  async fetch(req) {
    const url = new URL(req.url);
    const path = url.pathname;
    try {
      if (req.method === "GET" && path === "/health") return json(200, { ok: true, events: events.length });
      if (req.method === "GET" && path === "/public-key") return json(200, { publicKeyPem: PUBLIC_PEM });
      if (path === "/submit") {
        if (req.method !== "POST") return json(405, { error: "method not allowed" });
        if (req.headers.get("x-submit-key") !== SUBMIT_KEY) return json(401, { error: "bad submit credential" });
        let body: Record<string, unknown>;
        try { body = (await req.json()) as Record<string, unknown>; } catch { return json(400, { error: "invalid JSON" }); }
        const required = ["eventId", "localSeq", "actor", "action", "entity", "prevHash", "hash", "clientTs"];
        for (const k of required) if (body[k] === undefined || body[k] === null || body[k] === "") return json(400, { error: `missing field ${k}` });
        const eventId = String(body.eventId);
        const existing = events.find((e) => e.eventId === eventId);
        if (existing) {
          const same =
            existing.localSeq === body.localSeq && existing.actor === body.actor && existing.action === body.action &&
            existing.entity === body.entity && existing.prevHash === body.prevHash && existing.hash === body.hash;
          if (!same) return json(409, { error: "duplicate eventId with different content — original retained", authoritySeq: existing.authoritySeq });
          return json(200, { accepted: true, duplicate: true, authoritySeq: existing.authoritySeq, receipt: existing.receipt, authorityTs: existing.authorityTs });
        }
        const last = events[events.length - 1];
        const expectedPrev = last ? last.hash : "GENESIS";
        if (String(body.prevHash) !== expectedPrev) {
          return json(409, { error: "continuity violation: prevHash does not equal the authority's stored head hash", expectedPrevHash: expectedPrev, headAuthoritySeq: last?.authoritySeq ?? 0 });
        }
        const clientMs = Date.parse(String(body.clientTs));
        if (Number.isNaN(clientMs)) return json(400, { error: "clientTs is not a valid timestamp" });
        if (Math.abs(Date.now() - clientMs) > SKEW_MS) {
          return json(422, { error: "timestamp outside the +/-5 minute skew window — authority time governs", authorityNow: new Date().toISOString(), clientTs: String(body.clientTs) });
        }
        const authorityTs = new Date().toISOString();
        const prevAuthorityHash = last ? sha256Hex(canonicalRecord(last) + last.receipt) : "";
        const rec: Omit<AuthorityEvent, "receipt"> = {
          authoritySeq: events.length + 1,
          eventId,
          localSeq: Number(body.localSeq),
          actor: String(body.actor),
          action: String(body.action),
          entity: String(body.entity),
          entityId: body.entityId === null || body.entityId === undefined ? null : Number(body.entityId),
          beforeJson: String(body.beforeJson ?? ""),
          afterJson: String(body.afterJson ?? ""),
          prevHash: String(body.prevHash),
          hash: String(body.hash),
          clientTs: String(body.clientTs),
          authorityTs,
          submittedBy: SUBMITTER,
          prevAuthorityHash,
        };
        const receipt = edSign(null, Buffer.from(canonicalRecord(rec), "utf8"), keyPair.privateKey).toString("base64");
        const full: AuthorityEvent = { ...rec, receipt };
        appendEvent(full);
        return json(200, { accepted: true, duplicate: false, authoritySeq: full.authoritySeq, receipt, authorityTs });
      }
      if (path === "/head") {
        if (req.method !== "GET") return json(405, { error: "method not allowed" });
        if (req.headers.get("x-read-key") !== READ_KEY) return json(403, { error: "read credential required — submit credential is not sufficient" });
        const last = events[events.length - 1];
        return json(200, last ? { authoritySeq: last.authoritySeq, localSeq: last.localSeq, hash: last.hash, authorityTs: last.authorityTs, count: events.length } : { authoritySeq: 0, localSeq: 0, hash: "GENESIS", count: 0 });
      }
      if (path === "/events") {
        if (req.method !== "GET") return json(405, { error: "method not allowed — the authority exposes no update or delete endpoint" });
        if (req.headers.get("x-read-key") !== READ_KEY) return json(403, { error: "read credential required — submit credential is not sufficient" });
        const from = Number(url.searchParams.get("from") ?? "1");
        const to = Number(url.searchParams.get("to") ?? String(events.length));
        return json(200, { events: events.filter((e) => e.authoritySeq >= from && e.authoritySeq <= to), count: events.length });
      }
      if (path === "/admin/purge") {
        if (req.method !== "POST") return json(405, { error: "method not allowed" });
        if (req.headers.get("x-admin-key") !== ADMIN_KEY) return json(403, { error: "admin credential required" });
        writeFileSync(LOG_PATH, "");
        events = [];
        return json(200, { purged: true });
      }
      return json(404, { error: "not found" });
    } catch (e) {
      return json(500, { error: String((e as Error)?.message ?? e) });
    }
  },
});

console.log(`S16A authority listening on ${PORT} (${events.length} events loaded)`);
