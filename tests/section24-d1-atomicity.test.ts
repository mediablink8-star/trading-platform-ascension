/**
 * Section 24 Task D1 — D1-native atomicity proof (isolated test only).
 *
 * Runs ONLY against disposable databases: miniflare local-D1 emulation
 * (workerd, no Cloudflare account, no credentials) and, as a control,
 * a local libsql file DB running the SAME atomic design through the
 * same D1DatabaseLike interface. Never touches production.
 *
 * Run: bun tests/section24-d1-atomicity.test.ts
 * (never `bun test` — it reports 0 tests with exit 0 on these suites.)
 *
 * What this proves / does NOT prove is in
 * evidence/section24/section24-d1-atomicity.md. In short: the miniflare
 * run proves the design against D1's LOCAL emulation (same workerd
 * SQLite engine, same BEGIN/batch/trigger/PRAGMA enforcement); it does
 * NOT prove real remote D1 (no account/credentials exist here).
 */
import { rmSync, readFileSync, writeFileSync, existsSync } from "node:fs";
import {
  EXPECTED_TRIGGERS,
  EXPECTED_TRIGGER_BODY_HASHES,
  hashTriggerSql,
} from "../server/src/ledgerVerify";
import {
  d1ExecuteAtomicMutation,
  d1ReadFreezeSnapshot,
  d1Reconcile,
  d1TransitionFreeze,
  d1VerifyAuditChain,
  type D1DatabaseLike,
} from "../server/src/d1-atomic";
import { engageFreeze, releaseFreeze, authorizeFreezeTransition, type RawClient } from "../server/src/freeze";
import { executeMutation } from "../server/src/mutation-service";
import { callerProof, requireAuthenticated, requireOwner, requireOwnerHuman, requireOwnerOrSchedule } from "../server/src/auth";
import {
  MIG_DIR,
  applyAllMigrations,
  applyRiskSetting,
  countRows,
  makeD1Backend,
  makeLibsqlBackend,
  migrationFiles,
  probeRiskVersion,
  seedScratch,
  splitMigrationStatements,
  type Backend,
} from "./section24-d1-helpers";

const results: { id: string; pass: boolean; detail: string }[] = [];
function check(id: string, pass: boolean, detail = "") {
  results.push({ id, pass, detail });
  console.log(`${pass ? "PASS" : "FAIL"} ${id} ${detail}`);
}

const TMP = "/tmp/section24-d1";
rmSync(TMP, { recursive: true, force: true });

// §24 merge adaptation (trans token API): the libsql freeze module no
// longer accepts a callerClass label — engage/release require a
// single-use token minted from an owner-human viewer.
const OWNER_HUMAN = { source: "local", authenticated: true, userId: "owner-user", ownerUserId: "owner-user", isOwner: true };
// §28 fixture migration: viewer objects admitted through the real
// auth guards (P07C admission) before minting proofs; assertions unchanged.
requireOwnerHuman({ viewer: OWNER_HUMAN as never });

/** RawClient adapter over a D1DatabaseLike (old BEGIN IMMEDIATE code). */
function d1RawClient(db: D1DatabaseLike): RawClient {
  return {
    async execute(sql: string | { sql: string; args?: unknown[] }, args?: unknown[]) {
      const text = typeof sql === "string" ? sql : sql.sql;
      const bound = typeof sql === "string" ? (args ?? []) : (sql.args ?? []);
      const stmt = db.prepare(text).bind(...bound);
      if (/^\s*SELECT/i.test(text)) {
        const { results } = await stmt.all<Record<string, unknown>>();
        return { rows: results, rowsAffected: 0 };
      }
      const r = await stmt.run();
      return { rows: [], rowsAffected: r.meta.changes };
    },
  };
}

async function fxInsert(
  db: D1DatabaseLike,
  key: string,
  pair = "EUR/USD",
): Promise<{ ok: boolean; error?: string }> {
  try {
    await db
      .prepare(
        "INSERT INTO positions (agent_name, pair, direction, lot_size, entry_price, status, idempotency_key, origin, opened_at) VALUES ('Jarvis',?,'buy',0.1,1.08,'open',?,'council',unixepoch('now')*1000)",
      )
      .bind(pair, key)
      .run();
    return { ok: true };
  } catch (e) {
    return { ok: false, error: e instanceof Error ? e.message : String(e) };
  }
}

/**
 * A position-shaped effect through the D1-native atomic path
 * (d1ExecuteAtomicMutation): the intent INSERT ... SELECT WHERE the
 * freeze is clear AND the position is not already present runs first
 * in the batch, the position INSERT ... SELECT carries the same guard,
 * and the audit INSERT ... SELECT fires only when the effect landed.
 * While frozen the advisory read refuses before any batch runs, so a
 * refused attempt writes no intent, no position and no audit row.
 */
async function guardedPositionInsert(
  db: D1DatabaseLike,
  key: string,
  pair = "EUR/USD",
): Promise<{ ok: boolean; outcome: string; reason?: string }> {
  const freezeClear = "NOT EXISTS (SELECT 1 FROM freeze_state WHERE scope IN ('global','forex') AND active = 1)";
  const r = await d1ExecuteAtomicMutation(db, {
    operationId: key,
    actor: "owner_human",
    action: "position_open",
    entity: "positions",
    entityId: null,
    beforeJson: "{}",
    afterJson: JSON.stringify({ pair, direction: "buy" }),
    mutationClass: "risk_increasing",
    freezeScope: "forex",
    inventoryId: "execute_entry",
    preconditionWhere: `${freezeClear} AND NOT EXISTS (SELECT 1 FROM positions WHERE idempotency_key = ?)`,
    preconditionArgs: [key],
    presentWhere: "EXISTS (SELECT 1 FROM positions WHERE idempotency_key = ?)",
    presentArgs: [key],
    buildEffect: () => [
      {
        sql: `INSERT INTO positions (agent_name, pair, direction, lot_size, entry_price, status, idempotency_key, origin, opened_at) SELECT 'Jarvis',?,'buy',0.1,1.08,'open',?,'council',unixepoch('now')*1000 WHERE ${freezeClear} AND NOT EXISTS (SELECT 1 FROM positions WHERE idempotency_key = ?)`,
        args: [pair, key, key],
      },
    ],
  });
  return { ok: r.ok, outcome: r.outcome, reason: r.reason };
}

async function runSuite(backendName: "d1" | "libsql") {
  const tag = backendName.toUpperCase();
  const persistDir = `${TMP}/${backendName}`;
  const filePath = `${TMP}/${backendName}.db`;
  const backend: Backend =
    backendName === "d1" ? await makeD1Backend(persistDir) : await makeLibsqlBackend(filePath);
  const { db } = backend;
  const B = (id: string) => `D1-${id}[${tag}]`;

  // ---------- D1-A02: schema baseline ----------
  const applied = await applyAllMigrations((stmt) => backend.execOne(stmt));
  await seedScratch(db);
  check(B("A02-migrations"), applied > 0, `${migrationFiles().length} files, ${applied} statements applied`);
  const triggers = (
    await db.prepare("SELECT name FROM sqlite_master WHERE type='trigger' ORDER BY name").bind().all<{ name: string }>()
  ).results.map((r) => r.name);
  check(
    B("A02-trigger-inventory"),
    JSON.stringify(triggers) === JSON.stringify([...EXPECTED_TRIGGERS].sort()),
    `${triggers.length} triggers, expected ${EXPECTED_TRIGGERS.length}`,
  );
  const bodies = (
    await db.prepare("SELECT name, sql FROM sqlite_master WHERE type='trigger' ORDER BY name").bind().all<{ name: string; sql: string }>()
  ).results;
  const hashMismatches = bodies.filter((t) => EXPECTED_TRIGGER_BODY_HASHES[t.name] !== hashTriggerSql(t.sql));
  check(B("A02-trigger-body-hashes"), hashMismatches.length === 0, `${bodies.length - hashMismatches.length}/${bodies.length} bodies match EXPECTED_TRIGGER_BODY_HASHES${hashMismatches.length ? `; mismatch: ${hashMismatches.map((t) => t.name).join(",")}` : ""}`);
  const genesis = await db.prepare("SELECT seq, action FROM audit_events").bind().all<{ seq: number; action: string }>();
  check(B("A02-genesis-row"), genesis.results.length === 1 && genesis.results[0]!.seq === 1, `audit_events rows=${genesis.results.length}`);
  const freezeRows = await db.prepare("SELECT scope, active, version FROM freeze_state ORDER BY scope").bind().all<{ scope: string; active: number; version: number }>();
  check(B("A02-freeze-seed"), freezeRows.results.length === 3 && freezeRows.results.every((r) => r.active === 0 && r.version === 0), JSON.stringify(freezeRows.results));
  const before = Date.now();
  await db.prepare("INSERT INTO bridge_requests (request_id, device_id, action, nonce, epoch, payload_hash, status) VALUES ('probe-u22','dev1','bridgeSync',1,1,'h','received')").bind().run();
  const br = await db.prepare("SELECT created_at, updated_at FROM bridge_requests WHERE request_id='probe-u22'").bind().first<{ created_at: number; updated_at: number }>();
  const after = Date.now();
  check(B("A02-julianday-default"), !!br && br.created_at >= before - 1000 && br.created_at <= after + 1000 && br.updated_at === br.created_at, `created_at=${br?.created_at} wall=${before}..${after}`);
  check(B("A02-operation-intents-empty"), (await countRows(db, "operation_intents")) === 0, "0 intents after migrations");

  // ---------- D1-A01: old BEGIN IMMEDIATE code fails on D1 ----------
  // (On libsql this is the control: the old code is expected to WORK there.)
  const raw = d1RawClient(db);
  const engOld = await engageFreeze(raw, { scope: "forex", caller: authorizeFreezeTransition({ viewer: OWNER_HUMAN }, "engage", "forex"), reason: "D1-A01 probe", operationId: "d1-a01-engage" });
  const relOld = await releaseFreeze(raw, { scope: "forex", caller: authorizeFreezeTransition({ viewer: OWNER_HUMAN }, "release", "forex"), reason: "D1-A01 probe", operationId: "d1-a01-release" });
  let mutOldError = "";
  try {
    await executeMutation(raw, {
      actor: "owner_human", action: "risk_settings_update", entity: "d1_probe_settings", entityId: 1,
      // §27 (R26-3) migration: the libsql control needs a verified signed
      // owner proof, else the call is refused as caller_unverified before
      // the transaction leg under test is reached.
      caller: callerProof({ viewer: OWNER_HUMAN as never }),
      beforeJson: "{}", afterJson: "{}", mutationClass: "risk_increasing", freezeScope: "forex", inventoryId: "risk_settings_update",
      mutate: async (tx) => { await tx.execute({ sql: "UPDATE d1_probe_settings SET risk_pct = 9 WHERE id = 1", args: [] }); },
    });
    mutOldError = "NO ERROR (old code succeeded)";
  } catch (e) {
    mutOldError = e instanceof Error ? e.message : String(e);
  }
  if (backendName === "d1") {
    check(B("A01-old-engageFreeze-fails"), !engOld.ok, `reason: ${(engOld.reason ?? "").slice(0, 160)}`);
    check(B("A01-old-releaseFreeze-fails"), !relOld.ok, `reason: ${(relOld.reason ?? "").slice(0, 160)}`);
    check(B("A01-old-executeMutation-fails"), /BEGIN|transaction|PRAGMA|busy_timeout|SQLITE_AUTH|not authorized/i.test(mutOldError), mutOldError.slice(0, 160));
    console.log(`D1-A01 verbatim errors: engage=${JSON.stringify(engOld.reason)} release=${JSON.stringify(relOld.reason)} mutation=${JSON.stringify(mutOldError)}`);
  } else {
    check(B("A01-control-old-code-works-on-libsql"), engOld.ok && relOld.ok && mutOldError === "NO ERROR (old code succeeded)", `engage ok=${engOld.ok} release ok=${relOld.ok} mutation=${mutOldError.slice(0, 80)}`);
    // Restore: the control engaged then released forex; reset probe row.
    await db.prepare("UPDATE d1_probe_settings SET risk_pct = 1.0 WHERE id = 1").bind().run();
  }

  // ---------- D1-A16: D1 rejections, verbatim ----------
  if (backendName === "d1") {
    for (const [label, sql] of [
      ["BEGIN", "BEGIN IMMEDIATE"],
      ["PRAGMA-busy_timeout", "PRAGMA busy_timeout = 5000"],
      ["CREATE-TEMP-TABLE", "CREATE TEMP TABLE d1_tmp_probe (x INT)"],
    ] as const) {
      let msg = "";
      try {
        await db.exec(sql);
        msg = "NO ERROR";
      } catch (e) {
        msg = e instanceof Error ? e.message : String(e);
      }
      check(B(`A16-reject-${label}`), msg !== "NO ERROR", msg.slice(0, 200));
      console.log(`D1-A16 verbatim ${label}: ${msg}`);
    }
  }

  // ---------- D1-A03/A04: atomic freeze transitions ----------
  const forexVersionBefore = (await d1ReadFreezeSnapshot(db)).forex.version;
  const eng = await d1TransitionFreeze(db, { scope: "forex", actor: "owner_human", actorId: null, callerClass: "owner_human", reason: "D1-A03 engage", operationId: "d1-a03-engage", direction: "engage" });
  check(B("A03-engage-applied"), eng.ok && eng.outcome === "applied" && typeof eng.auditSeq === "number", JSON.stringify(eng));
  const snapAfterEng = await d1ReadFreezeSnapshot(db);
  check(B("A03-freeze-state"), snapAfterEng.forex.active && snapAfterEng.forex.version === forexVersionBefore + 1, `forex active=${snapAfterEng.forex.active} version=${snapAfterEng.forex.version} (was ${forexVersionBefore})`);
  check(B("A03-transition-row"), (await countRows(db, "freeze_transitions", "WHERE transition_id='d1-a03-engage'")) === 1, "1 transition row");
  check(B("A03-intent-row"), (await countRows(db, "operation_intents", "WHERE operation_id='d1-a03-engage' AND state='committed'")) === 1, "1 committed intent");
  check(B("A03-audit-row"), (await countRows(db, "audit_events", "WHERE event_id='d1-a03-engage' AND action='freeze_engaged'")) === 1, "1 audit row");
  const chainA03 = await d1VerifyAuditChain(db);
  check(B("A03-chain"), chainA03.ok, `rows=${chainA03.rows} gaps=${chainA03.gaps.join(",") || "none"} ${chainA03.detail ?? ""}`);

  const engAgain = await d1TransitionFreeze(db, { scope: "forex", actor: "owner_human", actorId: null, callerClass: "owner_human", reason: "D1-A03 again", operationId: "d1-a03-engage-2", direction: "engage" });
  check(B("A03-engage-again-already-active"), engAgain.ok && engAgain.outcome === "already_active", JSON.stringify(engAgain));

  const rel = await d1TransitionFreeze(db, { scope: "forex", actor: "owner_human", actorId: null, callerClass: "owner_human", reason: "D1-A04 release", operationId: "d1-a04-release", direction: "release" });
  check(B("A04-release-applied"), rel.ok && rel.outcome === "applied" && typeof rel.auditSeq === "number", JSON.stringify(rel));
  const snapAfterRel = await d1ReadFreezeSnapshot(db);
  check(B("A04-freeze-state"), !snapAfterRel.forex.active && snapAfterRel.forex.version === forexVersionBefore + 2, `forex active=${snapAfterRel.forex.active} version=${snapAfterRel.forex.version} (was ${forexVersionBefore})`);

  const relAgain = await d1TransitionFreeze(db, { scope: "forex", actor: "owner_human", actorId: null, callerClass: "owner_human", reason: "D1-A04 again", operationId: "d1-a04-release-2", direction: "release" });
  check(B("A04-release-again-audited"), relAgain.ok && relAgain.outcome === "already_inactive" && typeof relAgain.auditSeq === "number", JSON.stringify(relAgain));
  check(B("A04-noop-release-audit-row"), (await countRows(db, "audit_events", "WHERE event_id='d1-a04-release-2:noop' AND action='freeze_released'")) === 1, "already-inactive release audited");

  // Replay of a committed transition returns the stored result, no new rows.
  const auditBefore = await countRows(db, "audit_events");
  const engReplay = await d1TransitionFreeze(db, { scope: "forex", actor: "owner_human", actorId: null, callerClass: "owner_human", reason: "replay", operationId: "d1-a03-engage", direction: "engage" });
  check(B("A04-transition-replay"), engReplay.ok && engReplay.replayed && engReplay.auditSeq === eng.auditSeq, JSON.stringify(engReplay));
  check(B("A04-replay-no-new-audit"), (await countRows(db, "audit_events")) === auditBefore, "audit count unchanged by replay");

  // ---------- D1-A05: failed writes roll back entirely ----------
  {
    const intentsBefore = await countRows(db, "operation_intents");
    const auditsBefore = await countRows(db, "audit_events");
    const riskBefore = await probeRiskVersion(db);
    // (a) batch whose last statement violates UNIQUE → nothing persists.
    let batchErr = "";
    try {
      await db.batch([
        db.prepare("INSERT INTO d1_probe_settings (id, risk_pct, version) VALUES (99, 5.0, 0)").bind(),
        db.prepare("INSERT INTO operation_intents (operation_id, actor, action, target, payload_json, state, result_json, audit_event_id, authority_receipt_json, created_at, updated_at) VALUES ('d1-a05-x','a','act','t','{}','committed','{}','d1-a05-x',NULL,0,0)").bind(),
        db.prepare("INSERT INTO d1_probe_settings (id, risk_pct, version) VALUES (99, 5.0, 0)").bind(),
      ]);
    } catch (e) {
      batchErr = e instanceof Error ? e.message : String(e);
    }
    const rolledBack =
      (await countRows(db, "d1_probe_settings", "WHERE id=99")) === 0 &&
      (await countRows(db, "operation_intents", "WHERE operation_id='d1-a05-x'")) === 0;
    check(B("A05-batch-unique-violation-rolls-back"), batchErr !== "" && rolledBack, `err=${batchErr.slice(0, 100)} rolledBack=${rolledBack}`);
    // (b) stale-version conditional batch is a no-op with zero writes.
    const stale = await applyRiskSetting(db, "d1-a05-stale", riskBefore.version + 5, 7.7);
    check(B("A05-stale-version-noop"), !stale.ok && stale.outcome === "refused_concurrent", JSON.stringify(stale));
    check(B("A05-stale-version-no-writes"), (await countRows(db, "operation_intents", "WHERE operation_id='d1-a05-stale'")) === 0 && (await countRows(db, "audit_events")) === auditsBefore && (await countRows(db, "operation_intents")) === intentsBefore, "no intent/audit rows from the no-op batch");
    const riskAfter = await probeRiskVersion(db);
    check(B("A05-risk-unchanged"), riskAfter.version === riskBefore.version && riskAfter.riskPct === riskBefore.riskPct, `version ${riskBefore.version}->${riskAfter.version}`);
  }

  // ---------- D1-A06: concurrent distinct operations, one winner ----------
  {
    const v0 = (await probeRiskVersion(db)).version;
    const results06 = await Promise.all(
      Array.from({ length: 10 }, (_, i) => applyRiskSetting(db, `d1-a06-${i}`, v0, 2.0 + i * 0.1)),
    );
    const applied = results06.filter((r) => r.outcome === "applied");
    const refused = results06.filter((r) => r.outcome === "refused_concurrent");
    const v1 = (await probeRiskVersion(db)).version;
    check(B("A06-one-winner"), applied.length === 1 && refused.length === 9, `applied=${applied.length} refused_concurrent=${refused.length}`);
    check(B("A06-version-plus-one"), v1 === v0 + 1, `version ${v0}->${v1}`);
    const chain = await d1VerifyAuditChain(db);
    check(B("A06-chain-after-race"), chain.ok, `rows=${chain.rows} gaps=${chain.gaps.join(",") || "none"} ${chain.detail ?? ""}`);
  }

  // ---------- D1-A07: duplicate operation ids ----------
  {
    const v0 = (await probeRiskVersion(db)).version;
    const results07 = await Promise.all(
      Array.from({ length: 10 }, () => applyRiskSetting(db, "d1-a07-dup", v0, 3.3)),
    );
    const applied = results07.filter((r) => r.outcome === "applied");
    const replayed = results07.filter((r) => r.replayed || r.outcome === "already_applied");
    const v1 = (await probeRiskVersion(db)).version;
    check(B("A07-one-effect"), applied.length === 1 && v1 === v0 + 1, `applied=${applied.length} version ${v0}->${v1}`);
    check(B("A07-rest-replayed"), replayed.length === 9 && results07.every((r) => r.ok), `replayed-or-already=${replayed.length} allOk=${results07.every((r) => r.ok)}`);
    check(B("A07-one-intent-one-audit"), (await countRows(db, "operation_intents", "WHERE operation_id='d1-a07-dup'")) === 1 && (await countRows(db, "audit_events", "WHERE event_id='d1-a07-dup'")) === 1, "exactly one intent and one audit row");
    const chain = await d1VerifyAuditChain(db);
    check(B("A07-chain-after-dup"), chain.ok, `rows=${chain.rows} ${chain.detail ?? ""}`);
  }

  // ---------- D1-A08: concurrent freeze engages, one winner ----------
  {
    const results08 = await Promise.all(
      Array.from({ length: 10 }, (_, i) =>
        d1TransitionFreeze(db, { scope: "meme", actor: "owner_human", actorId: null, callerClass: "owner_human", reason: "D1-A08 race", operationId: `d1-a08-${i}`, direction: "engage" }),
      ),
    );
    const applied = results08.filter((r) => r.outcome === "applied");
    const already = results08.filter((r) => r.outcome === "already_active");
    const snap = await d1ReadFreezeSnapshot(db);
    check(B("A08-one-engage"), applied.length === 1 && already.length === 9, `applied=${applied.length} already_active=${already.length}`);
    check(B("A08-meme-version-one"), snap.meme.version === 1 && snap.meme.active, `meme version=${snap.meme.version} active=${snap.meme.active}`);
    check(B("A08-one-transition-row"), (await countRows(db, "freeze_transitions", "WHERE scope='meme' AND new_active=1")) === 1, "exactly one engage transition row");
    // Leave meme frozen for A14, then release it there.
  }

  // ---------- D1-A09: seq allocation — 20 sequential mutations, contiguous ----------
  {
    for (let i = 0; i < 20; i++) {
      const v = (await probeRiskVersion(db)).version;
      const r = await applyRiskSetting(db, `d1-a09-${i}`, v, 4.0 + i * 0.01);
      if (!r.ok || r.outcome !== "applied") {
        check(B(`A09-seq-${i}`), false, JSON.stringify(r));
      }
    }
    const chain = await d1VerifyAuditChain(db);
    check(B("A09-chain-contiguous"), chain.ok, `rows=${chain.rows} gaps=${chain.gaps.join(",") || "none"} ${chain.detail ?? ""}`);
  }

  // ---------- D1-A14: entry enforcement through the D1-native atomic path (REG-S23-1) ----------
  // §24 merge note: migration 0030 deleted the pos_frz/mpos_frz triggers
  // (REG-S23-1 closed — enforcement is in-transaction in the
  // MutationService, not in triggers). The original A14 proved the
  // trigger aborted a raw position insert; that backstop no longer
  // exists on EITHER backend, so A14 now proves the enforcement that
  // replaced it: a position-shaped effect through d1ExecuteAtomicMutation
  // is refused while frozen (no intent, no position, no audit row) and
  // lands once unfrozen. A raw-SQL insert is also shown to BYPASS the
  // gate while frozen on both backends — the D1 design, like libsql
  // post-0030, has no trigger backstop; the gate is the conditional
  // batch, not the table. That bypass is a documented boundary, not a
  // passing trigger test.
  {
    // pos_frz used to fire on global/forex scope only, so engage FOREX
    // here (meme is still frozen from A08; that does not block forex rows).
    const engFx = await d1TransitionFreeze(db, { scope: "forex", actor: "owner_human", actorId: null, callerClass: "owner_human", reason: "D1-A14 engage forex", operationId: "d1-a14-engage", direction: "engage" });
    check(B("A14-engage-forex"), engFx.ok && engFx.outcome === "applied", JSON.stringify(engFx));
    const positionsBefore = await countRows(db, "positions");
    const intentsBefore = await countRows(db, "operation_intents");
    const auditsBefore = await countRows(db, "audit_events");
    const frozenGuarded = await guardedPositionInsert(db, "d1-a14-frozen");
    check(B("A14-frozen-position-rejected"), !frozenGuarded.ok && frozenGuarded.outcome === "refused_frozen" && /freeze_active:forex/.test(frozenGuarded.reason ?? ""), JSON.stringify(frozenGuarded));
    check(B("A14-no-position-while-frozen"), (await countRows(db, "positions")) === positionsBefore && (await countRows(db, "operation_intents")) === intentsBefore && (await countRows(db, "audit_events")) === auditsBefore, "positions/intents/audit unchanged");
    // A guarded batch with a second position effect, attempted while
    // frozen: the whole batch refuses and lands nothing.
    const frozenBatch = await d1ExecuteAtomicMutation(db, {
      operationId: "d1-a14-batch",
      actor: "owner_human",
      action: "position_open",
      entity: "positions",
      entityId: null,
      beforeJson: "{}",
      afterJson: JSON.stringify({ pair: "EUR/USD", direction: "buy" }),
      mutationClass: "risk_increasing",
      freezeScope: "forex",
      inventoryId: "execute_entry",
      preconditionWhere: "NOT EXISTS (SELECT 1 FROM freeze_state WHERE scope IN ('global','forex') AND active = 1) AND NOT EXISTS (SELECT 1 FROM positions WHERE idempotency_key = ?)",
      preconditionArgs: ["d1-a14-batch"],
      presentWhere: "EXISTS (SELECT 1 FROM positions WHERE idempotency_key = ?)",
      presentArgs: ["d1-a14-batch"],
      buildEffect: () => [
        {
          sql: "INSERT INTO positions (agent_name, pair, direction, lot_size, entry_price, status, idempotency_key, origin, opened_at) SELECT 'Jarvis','EUR/USD','buy',0.1,1.08,'open','d1-a14-batch','council',unixepoch('now')*1000 WHERE NOT EXISTS (SELECT 1 FROM freeze_state WHERE scope IN ('global','forex') AND active = 1)",
          args: [],
        },
        {
          sql: "INSERT INTO positions (agent_name, pair, direction, lot_size, entry_price, status, idempotency_key, origin, opened_at) SELECT 'Jarvis','GBP/USD','buy',0.1,1.30,'open','d1-a14-batch-2','council',unixepoch('now')*1000 WHERE NOT EXISTS (SELECT 1 FROM freeze_state WHERE scope IN ('global','forex') AND active = 1)",
          args: [],
        },
      ],
    });
    check(B("A14-frozen-batch-rolls-back"), !frozenBatch.ok && frozenBatch.outcome === "refused_frozen" && (await countRows(db, "operation_intents", "WHERE operation_id='d1-a14-batch'")) === 0 && (await countRows(db, "positions")) === positionsBefore && (await countRows(db, "audit_events")) === auditsBefore, `outcome=${frozenBatch.outcome}`);
    void intentsBefore;
    // Release meme (transition works while frozen — skipFreezeGate) and
    // forex, then the guarded insert succeeds.
    const relMeme = await d1TransitionFreeze(db, { scope: "meme", actor: "owner_human", actorId: null, callerClass: "owner_human", reason: "D1-A14 release", operationId: "d1-a14-release", direction: "release" });
    check(B("A14-release-while-frozen"), relMeme.ok && relMeme.outcome === "applied", JSON.stringify(relMeme));
    const relFx = await d1TransitionFreeze(db, { scope: "forex", actor: "owner_human", actorId: null, callerClass: "owner_human", reason: "D1-A14 release forex", operationId: "d1-a14-release-fx", direction: "release" });
    check(B("A14-release-forex"), relFx.ok && relFx.outcome === "applied", JSON.stringify(relFx));
    const okInsert = await guardedPositionInsert(db, "d1-a14-clear");
    check(B("A14-clear-position-accepted"), okInsert.ok && okInsert.outcome === "applied", JSON.stringify(okInsert));
    check(B("A14-position-landed"), (await countRows(db, "positions", "WHERE idempotency_key='d1-a14-clear'")) === 1, "position present after release");
    const led = await db.prepare("SELECT open_count FROM exposure_ledger WHERE server='forex'").bind().first<{ open_count: number }>();
    check(B("A14-ledger-maintained"), (led?.open_count ?? 0) === 1, `forex open_count=${led?.open_count}`);
    // Raw-SQL bypass (documented boundary): re-engage forex, then a raw
    // insert lands despite the freeze — no trigger backstop exists
    // post-0030 on either backend. The ledger trigger still fires for
    // the raw row (open_count 1 -> 2).
    const engFx2 = await d1TransitionFreeze(db, { scope: "forex", actor: "owner_human", actorId: null, callerClass: "owner_human", reason: "D1-A14 re-engage forex for raw-bypass probe", operationId: "d1-a14-engage-2", direction: "engage" });
    check(B("A14-bypass-re-engage"), engFx2.ok && engFx2.outcome === "applied", JSON.stringify(engFx2));
    const rawBypass = await fxInsert(db, "d1-a14-raw-bypass", "GBP/USD");
    const ledAfterRaw = await db.prepare("SELECT open_count FROM exposure_ledger WHERE server='forex'").bind().first<{ open_count: number }>();
    check(B("A14-raw-insert-bypasses-freeze"), rawBypass.ok === true && (ledAfterRaw?.open_count ?? 0) === 2, `rawOk=${rawBypass.ok} open_count=${ledAfterRaw?.open_count} (no trigger backstop post-0030 — the gate is the conditional batch, not the table)`);
    const relFx2 = await d1TransitionFreeze(db, { scope: "forex", actor: "owner_human", actorId: null, callerClass: "owner_human", reason: "D1-A14 release forex after raw-bypass probe", operationId: "d1-a14-release-fx-2", direction: "release" });
    check(B("A14-bypass-release"), relFx2.ok && relFx2.outcome === "applied", JSON.stringify(relFx2));
  }

  // ---------- D1-A18: transitions work while frozen (global) ----------
  {
    const engG = await d1TransitionFreeze(db, { scope: "global", actor: "owner_human", actorId: null, callerClass: "owner_human", reason: "D1-A18 engage global", operationId: "d1-a18-engage-global", direction: "engage" });
    check(B("A18-engage-global"), engG.ok && engG.outcome === "applied", JSON.stringify(engG));
    // A risk-increasing mutation must now refuse (advisory gate).
    const v = (await probeRiskVersion(db)).version;
    const refused = await applyRiskSetting(db, "d1-a18-refused", v, 9.9);
    check(B("A18-mutation-refused-while-frozen"), !refused.ok && refused.outcome === "refused_frozen", JSON.stringify(refused));
    // ...but releasing the forex freeze still works while global is frozen.
    const relF = await d1TransitionFreeze(db, { scope: "forex", actor: "owner_human", actorId: null, callerClass: "owner_human", reason: "D1-A18 release forex under global", operationId: "d1-a18-release-forex", direction: "release" });
    check(B("A18-release-under-global-freeze"), relF.ok && (relF.outcome === "already_inactive" || relF.outcome === "applied"), JSON.stringify(relF));
    const relG = await d1TransitionFreeze(db, { scope: "global", actor: "owner_human", actorId: null, callerClass: "owner_human", reason: "D1-A18 release global", operationId: "d1-a18-release-global", direction: "release" });
    check(B("A18-release-global"), relG.ok && relG.outcome === "applied", JSON.stringify(relG));
    const snap = await d1ReadFreezeSnapshot(db);
    check(B("A18-all-clear"), !snap.effective.forex && !snap.effective.meme, `forex=${snap.effective.forex} meme=${snap.effective.meme}`);
  }

  // ---------- D1-A11: retry + reconciliation ----------
  {
    const committed = await d1Reconcile(db, "d1-a07-dup");
    check(B("A11-reconcile-committed"), committed.state === "committed" && !committed.safeToRetry && typeof committed.auditSeq === "number", JSON.stringify(committed));
    const absent = await d1Reconcile(db, "d1-a11-never-attempted");
    check(B("A11-reconcile-absent"), absent.state === "absent" && absent.safeToRetry, JSON.stringify(absent));
    const v = (await probeRiskVersion(db)).version;
    const retried = await applyRiskSetting(db, "d1-a11-never-attempted", v, 5.5);
    check(B("A11-retry-absent-applies-once"), retried.ok && retried.outcome === "applied", JSON.stringify(retried));
    const after = await d1Reconcile(db, "d1-a11-never-attempted");
    check(B("A11-reconcile-after-retry"), after.state === "committed" && after.auditSeq === retried.auditSeq, JSON.stringify(after));
    const pending = await db.prepare("SELECT COUNT(*) AS c FROM operation_intents WHERE state='pending'").bind().first<{ c: number }>();
    check(B("A11-no-pending-intents"), (pending?.c ?? -1) === 0, "no pending intents exist in the D1 design");
  }

  // ---------- D1-A12: durable audit sequencing (final) ----------
  {
    const chain = await d1VerifyAuditChain(db);
    check(B("A12-chain-final"), chain.ok, `rows=${chain.rows} gaps=${chain.gaps.join(",") || "none"} ${chain.detail ?? ""}`);
    const seqs = (await db.prepare("SELECT seq FROM audit_events ORDER BY seq").bind().all<{ seq: number }>()).results.map((r) => r.seq);
    const contiguous = seqs.every((s, i) => s === i + 1);
    check(B("A12-seq-contiguous-from-1"), contiguous, `seqs 1..${seqs.length}, max=${seqs[seqs.length - 1]}`);
    const dupEventIds = (await db.prepare("SELECT event_id, COUNT(*) AS c FROM audit_events WHERE event_id IS NOT NULL GROUP BY event_id HAVING c > 1").bind().all<{ event_id: string; c: number }>()).results;
    check(B("A12-no-duplicate-event-ids"), dupEventIds.length === 0, `duplicates: ${JSON.stringify(dupEventIds)}`);
  }

  // ---------- D1-A15: migration replay ----------
  {
    const read0028 = readFileSync(`${MIG_DIR}0028_section19_mutation_service.sql`, "utf8");
    let replayErr = "";
    try {
      for (const stmt of splitMigrationStatements(read0028)) await backend.execOne(stmt);
    } catch (e) {
      replayErr = e instanceof Error ? e.message : String(e);
    }
    check(B("A15-replay-0028-fails"), /duplicate column name: event_id/i.test(replayErr), replayErr.slice(0, 120));
    const read0029 = readFileSync(`${MIG_DIR}0029_section23_freeze.sql`, "utf8");
    let replay0029Err = "";
    try {
      for (const stmt of splitMigrationStatements(read0029)) await backend.execOne(stmt);
    } catch (e) {
      replay0029Err = e instanceof Error ? e.message : String(e);
    }
    check(B("A15-replay-0029-noop"), replay0029Err === "", replay0029Err.slice(0, 120));
    const triggersAfter = await countRows(db, "sqlite_master", "WHERE type='trigger'");
    const triggerNamesAfter = (
      await db.prepare("SELECT name FROM sqlite_master WHERE type='trigger' ORDER BY name").bind().all<{ name: string }>()
    ).results.map((r) => r.name);
    // §24 merge note: 0029 re-creates the two entry triggers that 0030
    // deleted, so its replay resurrects exactly pos_frz/mpos_frz
    // (24, not 22) — the same property the §23 suite documents in
    // F-T-13 (re-applying 0029 is not a repair). Re-applying 0030
    // returns the schema to the 0030 inventory.
    check(B("A15-replay-0029-resurrects-entry-triggers"), triggersAfter === EXPECTED_TRIGGERS.length + 2 && triggerNamesAfter.includes("pos_frz") && triggerNamesAfter.includes("mpos_frz"), `triggers=${triggersAfter} extras=pos_frz,mpos_frz`);
    const read0030 = readFileSync(`${MIG_DIR}0030_section24_drop_entry_triggers.sql`, "utf8");
    for (const stmt of splitMigrationStatements(read0030)) await backend.execOne(stmt);
    const triggersFixed = await countRows(db, "sqlite_master", "WHERE type='trigger'");
    check(B("A15-schema-intact-after-replays"), triggersFixed === EXPECTED_TRIGGERS.length, `triggers=${triggersFixed}`);
  }

  // ---------- D1-A13: freeze-state consistency after restart (D1 only) ----------
  if (backendName === "d1") {
    const snapBefore = await d1ReadFreezeSnapshot(db);
    const chainBefore = await d1VerifyAuditChain(db);
    const intentsBefore = await countRows(db, "operation_intents");
    const riskBefore = await probeRiskVersion(db);
    await backend.close();
    const backend2 = await makeD1Backend(persistDir);
    const db2 = backend2.db;
    const snapAfter = await d1ReadFreezeSnapshot(db2);
    const chainAfter = await d1VerifyAuditChain(db2);
    const intentsAfter = await countRows(db2, "operation_intents");
    const riskAfter = await probeRiskVersion(db2);
    const stripSnap = (s: { global: unknown; forex: unknown; meme: unknown; effective: unknown }) =>
      JSON.stringify({ global: s.global, forex: s.forex, meme: s.meme, effective: s.effective });
    check(B("A13-restart-freeze-identical"), stripSnap(snapAfter) === stripSnap(snapBefore), `before=${stripSnap(snapBefore)} after=${stripSnap(snapAfter)}`);
    check(B("A13-restart-chain-identical"), chainAfter.ok && chainAfter.rows === chainBefore.rows, `rows ${chainBefore.rows}->${chainAfter.rows}`);
    check(B("A13-restart-intents-identical"), intentsAfter === intentsBefore, `${intentsBefore}->${intentsAfter}`);
    check(B("A13-restart-risk-identical"), riskAfter.version === riskBefore.version && riskAfter.riskPct === riskBefore.riskPct, `version ${riskBefore.version}->${riskAfter.version}`);
    await backend2.close();
    return;
  }

  await backend.close();
}

// ---------- D1-A10: process interruption (SIGKILL, D1 only) ----------
async function runCrashTest() {
  const tag = "D1";
  const crashDir = `${TMP}/crash`;
  const logFile = `${TMP}/crash-attempts.log`;
  const readyFile = `${TMP}/crash-ready`;
  rmSync(crashDir, { recursive: true, force: true });
  rmSync(logFile, { force: true });
  rmSync(readyFile, { force: true });
  writeFileSync(logFile, "");
  const child = Bun.spawn(["bun", "tests/section24-d1-crash-child.ts", crashDir, logFile, "500", readyFile], {
    cwd: new URL("..", import.meta.url).pathname,
    stdout: "pipe",
    stderr: "pipe",
  });
  // Wait for the child to finish setup (miniflare startup + 29 migrations)
  // before starting the kill window — otherwise the kill can land
  // mid-migration and the DB is legitimately partial (migrations apply
  // statement-by-statement, not atomically). Poll for the ready file.
  const deadline = Date.now() + 60_000;
  while (!existsSync(readyFile) && Date.now() < deadline) await Bun.sleep(100);
  check(`D1-A10[${tag}]-child-ready`, existsSync(readyFile), "child signalled setup complete");
  if (!existsSync(readyFile)) {
    child.kill(9);
    await child.exited;
    return;
  }
  // Now the child is genuinely mid-flight in its op loop; SIGKILL it.
  await Bun.sleep(1500);
  child.kill(9);
  await child.exited;
  const childOut = await new Response(child.stdout).text();
  const childErr = await new Response(child.stderr).text();
  if (childOut.trim()) console.log(`D1-A10 child stdout: ${childOut.trim().slice(0, 500)}`);
  if (childErr.trim()) console.log(`D1-A10 child stderr: ${childErr.trim().slice(0, 500)}`);
  const attempted = readFileSync(logFile, "utf8").split("\n").filter(Boolean);
  check(`D1-A10[${tag}]-child-was-mid-flight`, attempted.length > 0, `${attempted.length} ops attempted before SIGKILL`);
  // Re-open from a fresh process state and verify invariants.
  const backend = await makeD1Backend(crashDir);
  const { db } = backend;
  const chain = await d1VerifyAuditChain(db);
  check(`D1-A10[${tag}]-chain-after-kill`, chain.ok, `rows=${chain.rows} gaps=${chain.gaps.join(",") || "none"} ${chain.detail ?? ""}`);
  const committed = await countRows(db, "operation_intents", "WHERE state='committed' AND operation_id LIKE 'crash-op-%'");
  const auditRows = await countRows(db, "audit_events", "WHERE event_id LIKE 'crash-op-%'");
  check(`D1-A10[${tag}]-intent-eq-audit`, committed === auditRows, `committed=${committed} audit=${auditRows}`);
  const pending = await countRows(db, "operation_intents", "WHERE state='pending'");
  check(`D1-A10[${tag}]-no-pending`, pending === 0, `pending=${pending}`);
  const risk = await probeRiskVersion(db);
  check(`D1-A10[${tag}]-risk-eq-applied`, risk.version === committed, `risk version=${risk.version} committed=${committed}`);
  // Reconcile every attempted id: committed → stored result; absent → retry applies once.
  let reconciledCommitted = 0;
  let retried = 0;
  for (const opId of attempted) {
    const rec = await d1Reconcile(db, opId);
    if (rec.state === "committed") {
      reconciledCommitted++;
      const auditSeq = await db.prepare("SELECT seq FROM audit_events WHERE event_id = ?").bind(opId).first<{ seq: number }>();
      if (auditSeq?.seq !== rec.auditSeq) {
        check(`D1-A10[${tag}]-reconcile-seq-${opId}`, false, `stored=${rec.auditSeq} actual=${auditSeq?.seq}`);
      }
    } else if (rec.state === "absent") {
      const v = (await probeRiskVersion(db)).version;
      const r = await applyRiskSetting(db, opId, v, 1.0 + retried * 0.001);
      if (r.ok && r.outcome === "applied") retried++;
      else check(`D1-A10[${tag}]-retry-${opId}`, false, JSON.stringify(r));
    } else {
      check(`D1-A10[${tag}]-reconcile-${opId}`, false, `unexpected state ${rec.state}`);
    }
  }
  check(`D1-A10[${tag}]-reconcile-covers-all`, reconciledCommitted + retried === attempted.length, `committed=${reconciledCommitted} retried=${retried} attempted=${attempted.length}`);
  const riskFinal = await probeRiskVersion(db);
  check(`D1-A10[${tag}]-exactly-once-total`, riskFinal.version === attempted.length, `version=${riskFinal.version} attempted=${attempted.length}`);
  const chainFinal = await d1VerifyAuditChain(db);
  check(`D1-A10[${tag}]-chain-after-reconcile`, chainFinal.ok, `rows=${chainFinal.rows} ${chainFinal.detail ?? ""}`);
  await backend.close();
}

// ---------- D1-A15 (disposable DB): 0023 partial replay ----------
async function runReplay0023() {
  const tag = "D1";
  const dispDir = `${TMP}/replay0023`;
  rmSync(dispDir, { recursive: true, force: true });
  const backend = await makeD1Backend(dispDir);
  await applyAllMigrations((stmt) => backend.execOne(stmt));
  let replayErr = "";
  try {
    for (const stmt of splitMigrationStatements(readFileSync(`${MIG_DIR}0023_remediation_db_invariants.sql`, "utf8"))) {
      await backend.execOne(stmt);
    }
  } catch (e) {
    replayErr = e instanceof Error ? e.message : String(e);
  }
  check(`D1-A15[${tag}]-replay-0023-fails-at-aud_g_upd`, /aud_g_upd.*already exists/i.test(replayErr), replayErr.slice(0, 140));
  await backend.close();
}

await runSuite("d1");
await runSuite("libsql");
await runCrashTest();
await runReplay0023();

const failed = results.filter((r) => !r.pass);
console.log(`\n=== section24-d1-atomicity: ${results.length - failed.length}/${results.length} checks passed ===`);
if (failed.length > 0) {
  console.log("FAILURES:");
  for (const f of failed) console.log(`  FAIL ${f.id} ${f.detail}`);
}
process.exit(failed.length > 0 ? 1 : 0);
