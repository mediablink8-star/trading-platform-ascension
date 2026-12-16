// Section 16 Task C — crash worker (subprocess).
// Run as: bun tests/section16-c-crash-worker.ts --db <path> --anchor <path> --mode <mode>
// Modes (each kills the process at a precise point; the parent suite
// then inspects the DB + anchor state):
//   commit-only     insert one hash-chained audit row in BEGIN IMMEDIATE,
//                   COMMIT, then SIGKILL — crash after DB commit, before
//                   the anchor advance (the O-1 window, state-equivalent
//                   to dying between the two steps of writeAuditEvent).
//   before-commit   BEGIN IMMEDIATE, insert, SIGKILL before COMMIT —
//                   crash before the DB commit (row must roll back).
//   during-puthead  writeAuditEvent with a store whose putHead SIGKILLs
//                   before appending — a REAL crash inside the
//                   commit->advance window (row committed, anchor stale).
//   after-puthead   writeAuditEvent with a store whose putHead appends
//                   and fsyncs, then SIGKILLs — external acceptance
//                   followed by a local crash (caller never learns success).
//   torn-append     append a partial (torn) anchor record directly, then
//                   SIGKILL — crash mid-append (corrupt anchor file).
//   normal          one plain writeAuditEvent, exit 0 (control).
// Disposable temp DB + anchor only; never production. Prints one JSON
// line on the modes that exit cleanly; killed modes print nothing.
import { createHash } from "node:crypto";
import { createClient } from "@libsql/client";
import { drizzle } from "drizzle-orm/libsql";
import { appendFileSync } from "node:fs";
import * as schema from "../server/src/schema";
import { writeAuditEvent, setAuditAnchorGate } from "../server/src/execution";
import { FileAuditAnchorStore } from "../server/src/auditAnchor";

const args = new Map<string, string>();
for (let i = 2; i < process.argv.length; i += 2) args.set(process.argv[i]!, process.argv[i + 1]!);
const DB_PATH = args.get("--db")!;
const ANCHOR = args.get("--anchor")!;
const MODE = args.get("--mode")!;
if (!DB_PATH || !ANCHOR || !MODE) {
  console.error(JSON.stringify({ error: "missing --db/--anchor/--mode" }));
  process.exit(2);
}

const client = createClient({ url: `file:${DB_PATH}` });
const db = drizzle(client, { schema });

function sha256Hex(input: string): string {
  return createHash("sha256").update(input, "utf8").digest("hex");
}

async function directInsert(actor: string, action: string): Promise<number> {
  const last = (await client.execute("SELECT seq, hash FROM audit_events ORDER BY seq DESC LIMIT 1")).rows[0] as { seq: number; hash: string };
  const seq = (last?.seq ?? 0) + 1;
  const prevHash = last?.hash ?? "";
  const hash = sha256Hex(`${prevHash}|${seq}|${actor}|${action}|probe||null|{}`);
  await client.execute({
    sql: "INSERT INTO audit_events (seq, actor, action, entity, entity_id, before_json, after_json, prev_hash, hash, created_at) VALUES (?,?,?,?,?,?,?,?,?,?)",
    args: [seq, actor, action, "probe", null, "null", "{}", prevHash, hash, Date.now()],
  });
  return seq;
}

class KillingStore extends FileAuditAnchorStore {
  constructor(path: string, private readonly when: "before" | "after") {
    super(path);
  }
  override async putHead(head: { seq: number; hash: string }): Promise<void> {
    if (this.when === "before") process.kill(process.pid, "SIGKILL");
    await super.putHead(head);
    if (this.when === "after") process.kill(process.pid, "SIGKILL");
  }
}

if (MODE === "commit-only") {
  await client.execute("BEGIN IMMEDIATE");
  const seq = await directInsert("crasher", "c16_commit_only");
  await client.execute("COMMIT");
  void seq;
  process.kill(process.pid, "SIGKILL");
} else if (MODE === "before-commit") {
  await client.execute("BEGIN IMMEDIATE");
  await directInsert("crasher", "c16_before_commit");
  process.kill(process.pid, "SIGKILL"); // no COMMIT: the row must roll back
} else if (MODE === "during-puthead") {
  setAuditAnchorGate(new KillingStore(ANCHOR, "before"));
  await writeAuditEvent(db as never, "crasher", "c16_during_puthead", "probe", 1, null, {});
  console.log(JSON.stringify({ mode: MODE, wrote: true }));
} else if (MODE === "after-puthead") {
  setAuditAnchorGate(new KillingStore(ANCHOR, "after"));
  await writeAuditEvent(db as never, "crasher", "c16_after_puthead", "probe", 1, null, {});
  console.log(JSON.stringify({ mode: MODE, wrote: true }));
} else if (MODE === "torn-append") {
  // A torn anchor append: one event is committed directly (no anchor
  // advance, so the DB head sits past the anchor), then a partial
  // record is appended to the anchor file and the process is killed
  // mid-append — the anchor file is corrupt and the head unreadable.
  await client.execute("BEGIN IMMEDIATE");
  await directInsert("crasher", "c16_torn_base");
  await client.execute("COMMIT");
  appendFileSync(ANCHOR, '{"v":1,"chain":"trading-platform-audit","seq":99,"hash":"abc');
  process.kill(process.pid, "SIGKILL");
} else if (MODE === "normal") {
  setAuditAnchorGate(new FileAuditAnchorStore(ANCHOR));
  await writeAuditEvent(db as never, "crasher", "c16_normal", "probe", 1, null, {});
  console.log(JSON.stringify({ mode: MODE, wrote: true }));
} else {
  console.error(JSON.stringify({ error: `unknown mode ${MODE}` }));
  process.exit(2);
}
