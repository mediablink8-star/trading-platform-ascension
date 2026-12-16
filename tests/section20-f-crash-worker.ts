// Section 20 Task F — crash worker (subprocess) for the kill-switch release.
// Run as: bun tests/section20-f-crash-worker.ts --db <path> --mode <mode> --server <forex|meme>
// Modes:
//   before-commit   BEGIN IMMEDIATE, insert intent + conditional kill-switch
//                   flip + audit row, SIGKILL before COMMIT — nothing lands.
//   after-commit    same, COMMIT, SIGKILL before the intent status flip —
//                   intent stays `pending` with its effect present; the
//                   REAL reconciler must link it and submit.
//   normal          same as after-commit but flips the intent and exits 0.
// The transaction body mirrors MutationService.executeMutation exactly for
// the release shape (same tables, same hash formula); the parent suite
// recovers with the REAL service code. Disposable temp DBs only; never
// production.
import { createHash } from "node:crypto";
import { createClient } from "@libsql/client";

const args = new Map<string, string>();
for (let i = 2; i < process.argv.length; i += 2) args.set(process.argv[i]!, process.argv[i + 1]!);
const DB_PATH = args.get("--db")!;
const MODE = args.get("--mode")!;
const SERVER = args.get("--server") ?? "forex";
const OP_ID = args.get("--op") ?? "op-s20-crash-1";
if (!DB_PATH || !MODE) {
  console.error(JSON.stringify({ error: "missing --db/--mode" }));
  process.exit(2);
}

const table = SERVER === "forex" ? "account" : "meme_account";
const entity = SERVER === "forex" ? "account" : "meme_account";
const beforeJson = JSON.stringify(SERVER === "forex" ? { enabled: true } : { on: true });
const afterJson = JSON.stringify(SERVER === "forex" ? { enabled: false } : { on: false });

const client = createClient({ url: `file:${DB_PATH}` });
await client.execute("PRAGMA busy_timeout = 5000");

function sha256Hex(input: string): string {
  return createHash("sha256").update(input, "utf8").digest("hex");
}

async function run(): Promise<void> {
  await client.execute("BEGIN IMMEDIATE");
  const now = Date.now();
  await client.execute({
    sql: "INSERT INTO operation_intents (operation_id, actor, action, target, payload_json, state, result_json, audit_event_id, authority_receipt_json, created_at, updated_at) VALUES (?,?,?,?,?,?,?,?,?,?,?)",
    args: [OP_ID, "owner", "kill_switch_released", `${entity}:1`, JSON.stringify({ before: beforeJson, after: afterJson }), "pending", null, OP_ID, null, now, now],
  });
  await client.execute({
    sql: `UPDATE ${table} SET kill_switch = 0, updated_at = ? WHERE id = 1 AND kill_switch = 1`,
    args: [now],
  });
  const last = (await client.execute("SELECT seq, hash FROM audit_events ORDER BY seq DESC LIMIT 1")).rows[0] as
    | { seq: number; hash: string }
    | undefined;
  const seq = (last?.seq ?? 0) + 1;
  const prevHash = last?.hash ?? "";
  const hash = sha256Hex(`${prevHash}|${seq}|owner|kill_switch_released|${entity}|1|${beforeJson}|${afterJson}`);
  await client.execute({
    sql: "INSERT INTO audit_events (seq, event_id, actor, action, entity, entity_id, before_json, after_json, prev_hash, hash, created_at) VALUES (?,?,?,?,?,?,?,?,?,?,?)",
    args: [seq, OP_ID, "owner", "kill_switch_released", entity, 1, beforeJson, afterJson, prevHash, hash, now],
  });
  if (MODE === "before-commit") {
    process.kill(process.pid, "SIGKILL");
  }
  await client.execute("COMMIT");
  if (MODE === "after-commit") {
    process.kill(process.pid, "SIGKILL");
  }
  await client.execute({
    sql: "UPDATE operation_intents SET state = 'committed', result_json = ?, updated_at = ? WHERE operation_id = ?",
    args: [JSON.stringify({ ok: true, auditSeq: seq }), Date.now(), OP_ID],
  });
  console.log(JSON.stringify({ ok: true, mode: MODE, op: OP_ID, server: SERVER }));
  process.exit(0);
}

await run();
