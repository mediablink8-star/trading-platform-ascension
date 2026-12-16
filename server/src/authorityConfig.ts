/**
 * Section 25 (R24-2) — persistent authority configuration and startup
 * initialisation.
 *
 * PROBLEM (§24): verifier registration was volatile in-process state
 * (`registerFreezeAuthorityVerifier` sets a module global) and NO
 * production code called it at all. A restart silently dropped
 * enforcement with no log and no health flag, and as shipped the
 * tree behaved exactly like §23 against a full forgery.
 *
 * WHAT THIS MODULE DOES: the verifier configuration is PERSISTENT —
 * it lives in environment variables and/or a JSON config file, which
 * survive a process restart — and registration happens at STARTUP
 * from that persisted configuration:
 *  - `initializeFreezeAuthority()` — the explicit startup call. Loads
 *    the persisted config, validates it, registers the verifier.
 *    THROWS on a malformed strict-mode config (missing URL/key, an
 *    unparsable public key): a process must not start in strict mode
 *    with an unenforceable verifier. An UNREACHABLE authority at
 *    startup does NOT throw (outage ≠ misconfiguration): the process
 *    starts armed, enforcement stays fail-closed via the
 *    in-transaction receipt checks (which need no network), and the
 *    status reports reachable:false.
 *  - `requireFreezeAuthorityAtStartup()` — §26 R25-3 STRICT-OR-FAIL
 *    gate. THROWS unless strict mode is explicitly configured,
 *    valid, and armed: missing config, audit-only (or any
 *    non-strict) config, malformed config, and strict-but-unarmed
 *    all fail the boot. Called from the module-load startup path in
 *    `server/src/actions.ts` when booting as a Hatch worker. An
 *    unreachable authority does NOT throw (see above).
 *  - `ensureFreezeAuthorityInitialized()` — the idempotent best-effort
 *    wrapper called by the enforcement paths (assertFreezeForMutation,
 *    verifyFreezeAtStartup, setFreeze, getFreezeStatus). Never throws;
 *    records misconfiguration in the module status instead, and the
 *    enforcement path refuses mutations when strict mode is
 *    configured but cannot be established. Never clears a verifier
 *    registered directly (e.g. by a test harness) when no persisted
 *    config exists.
 *  - `getFreezeAuthorityInitStatus()` — the current status for
 *    health/status reporting: configured / armed / mode /
 *    reachable / error. `getFreezeStatus` surfaces it, so an
 *    enforcement drop is visible, never silent.
 *
 * §26 R25-3 — THE RULE (STRICT-OR-FAIL). Enforcement is armed
 * unless strict mode is explicitly and validly configured:
 *  - IN-TRANSACTION (`assertFreezeForMutation`,
 *    `assertFreezeClearStandalone`): a MALFORMED config refuses
 *    (any mode — the §25 check `init.mode === "strict"` was
 *    unreachable because a config error yields `mode: null`), and a
 *    CONFIGURED NON-STRICT mode (`audit-only`) refuses. A valid
 *    `audit-only` config therefore can no longer silently drop
 *    enforcement: it refuses every risk-increasing operation, even
 *    on a genuinely released state, and it fails the boot.
 *  - AT STARTUP (worker boot): missing, invalid, incomplete, or
 *    non-strict config fails the process (see
 *    `requireFreezeAuthorityAtStartup`).
 *  - UNCONFIGURED (no mode anywhere) FAILS CLOSED IN-TRANSACTION
 *    (§27: F03/K02 closure — this bullet changed). Before §27 it
 *    stayed local-only (the pre-deployment default pinned by
 *    S25-R242-07, kept because the startup gate was supposed to be
 *    what kept that state out of a real server boot). That left the
 *    mutation path reachable by library import with no config at
 *    all (red-team F03) and let a restart with no persisted config
 *    execute the forgery (K02). Now: a mutation with no persisted
 *    config, no directly-registered verifier, and no explicit
 *    local-only opt-in is REFUSED (`freeze_state_unverified_by_
 *    authority`). The only escape hatch is an explicit, deliberate
 *    declaration, `FREEZE_AUTHORITY_ALLOW_LOCAL_ONLY=1` — for
 *    disposable test harnesses only (see `isLocalOnlyAllowed`).
 *    It is read per-transaction (never cached), it NEVER rescues a
 *    worker boot (`requireFreezeAuthorityAtStartup` still requires
 *    strict mode), and it is never set by any production path.
 *    A directly-registered verifier (e.g. a test harness calling
 *    `registerFreezeAuthorityVerifier`) still arms enforcement and
 *    is not affected: the refusal fires only when NOTHING is
 *    configured, registered, or explicitly allowed.
 *  - WHY audit-only fails instead of warning: audit-only was the
 *    R25-3 downgrade vector (RT25-F01/F03 — a valid config that
 *    silently ran local-only while reporting `armed=false`). A
 *    deployment that "expects strict enforcement and gets
 *    audit-only" must fail loudly, not run. If a future owner
 *    decision ever wants a deliberate audit-only deployment, that is
 *    a separate explicit decision and code change — not a config
 *    value that silently downgrades.
 *
 * CONFIG SOURCES (precedence: environment > JSON file):
 *  - FREEZE_AUTHORITY_MODE: "strict" | "audit-only". Unset = the
 *    authority is not configured (local-only enforcement, §23
 *    behaviour — the real authority is NOT DEPLOYED yet, D-08–D-12
 *    pending, so unset is the honest default today).
 *  - FREEZE_AUTHORITY_URL, FREEZE_AUTHORITY_SUBMIT_KEY,
 *    FREEZE_AUTHORITY_PUBLIC_KEY_PEM (inline PEM, literal \n escapes
 *    accepted) or FREEZE_AUTHORITY_PUBLIC_KEY_PATH (file),
 *    FREEZE_AUTHORITY_EXPECTED_KEY_ID (optional; null = any keyId
 *    the pinned key verifies — the signature is the trust, the keyId
 *    is a label check),
 *    FREEZE_AUTHORITY_VERIFY_TIMEOUT_MS (default 3000),
 *    FREEZE_AUTHORITY_GENESIS_SEQ (default 0),
 *    FREEZE_AUTHORITY_CONFIG_PATH: JSON file with the same fields
 *    in camelCase (mode, baseUrl, submitKey, publicKeyPem,
 *    publicKeyPath, expectedKeyId, verifyTimeoutMs,
 *    genesisAuthoritySeq).
 *  - FREEZE_AUTHORITY_ALLOW_LOCAL_ONLY: "1" = this process
 *    EXPLICITLY declares that unconfigured local-only execution is
 *    allowed (disposable test harness only — see
 *    `isLocalOnlyAllowed`). Any other value, or unset, means
 *    unconfigured mutations are refused. This flag is NEVER read by
 *    `requireFreezeAuthorityAtStartup`: it cannot rescue a boot.
 *
 * No provisioning, deployment, credential rotation or production
 * change happens here: this only READS configuration and registers
 * the verifier in-process. The authority itself remains undeployed
 * until the owner decisions (D-08–D-12, D-23-15) authorise it.
 */
import { createPublicKey } from "node:crypto";
import { readFileSync } from "node:fs";
import { sha256Hex } from "./auditHash";
import {
  fetchSignedHead,
  getFreezeAuthorityVerifier,
  registerFreezeAuthorityVerifier,
  type FreezeAuthorityConfig,
} from "./freezeAuthority";

export class FreezeAuthorityConfigError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "FreezeAuthorityConfigError";
  }
}

export interface FreezeAuthorityInitStatus {
  /** A mode (strict/audit-only) is configured in the persisted config. */
  configured: boolean;
  /** A strict-mode verifier is currently registered. */
  armed: boolean;
  mode: "strict" | "audit-only" | null;
  verifierRegistered: boolean;
  /** Last initialisation error (misconfiguration), if any. */
  error: string | null;
  /** Last signed-head probe result (null = never probed). */
  reachable: boolean | null;
  detail: string;
  initializedAtMs: number | null;
  fingerprint: string | null;
}

type RawConfig = Record<string, unknown>;

function readConfigFile(path: string): RawConfig {
  let text: string;
  try {
    text = readFileSync(path, "utf8");
  } catch (e) {
    throw new FreezeAuthorityConfigError(`FREEZE_AUTHORITY_CONFIG_PATH ${path} is unreadable: ${e instanceof Error ? e.message : String(e)}`);
  }
  try {
    const parsed = JSON.parse(text) as unknown;
    if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
      throw new FreezeAuthorityConfigError(`FREEZE_AUTHORITY_CONFIG_PATH ${path} is not a JSON object`);
    }
    return parsed as RawConfig;
  } catch (e) {
    if (e instanceof FreezeAuthorityConfigError) throw e;
    throw new FreezeAuthorityConfigError(`FREEZE_AUTHORITY_CONFIG_PATH ${path} is not valid JSON: ${e instanceof Error ? e.message : String(e)}`);
  }
}

function asNonEmptyString(v: unknown): string | null {
  return typeof v === "string" && v.trim().length > 0 ? v.trim() : null;
}

/**
 * §27 (F03/K02) — the explicit local-only opt-in.
 *
 * Returns true ONLY when the process environment deliberately
 * declares `FREEZE_AUTHORITY_ALLOW_LOCAL_ONLY=1`. Read fresh on
 * every call (per-transaction), never cached: a harness sets it
 * before mutating, a production process never sets it at all.
 *
 * This is the ONLY way unconfigured local-only execution is still
 * reachable: there is no silent default any more. It does NOT
 * affect the startup gate — `requireFreezeAuthorityAtStartup()`
 * never reads it, so it can never rescue a worker boot — and it
 * does not weaken any configured state (malformed / audit-only /
 * strict-but-unarmed still refuse on their own grounds).
 */
export function isLocalOnlyAllowed(env: NodeJS.ProcessEnv = process.env): boolean {
  return env.FREEZE_AUTHORITY_ALLOW_LOCAL_ONLY === "1";
}

/** Load the persisted config. Returns {config:null,error:null} when
 *  no mode is configured anywhere (authority not deployed). Returns
 *  {config:null,error} when a mode IS configured but the config is
 *  malformed — that is a startup failure, never a silent fallback. */
export function loadFreezeAuthorityConfig(
  env: NodeJS.ProcessEnv = process.env,
): { config: FreezeAuthorityConfig | null; error: string | null } {
  const file = asNonEmptyString(env.FREEZE_AUTHORITY_CONFIG_PATH);
  let fileCfg: RawConfig = {};
  if (file) {
    try {
      fileCfg = readConfigFile(file);
    } catch (e) {
      return { config: null, error: e instanceof Error ? e.message : String(e) };
    }
  }
  const pick = (envKey: string, fileKey: string): unknown => {
    const fromEnv = env[envKey];
    if (fromEnv !== undefined && fromEnv !== "") return fromEnv;
    return fileCfg[fileKey];
  };
  const modeRaw = pick("FREEZE_AUTHORITY_MODE", "mode");
  if (modeRaw === undefined || modeRaw === null || modeRaw === "") {
    return { config: null, error: null };
  }
  if (modeRaw !== "strict" && modeRaw !== "audit-only") {
    return { config: null, error: `FREEZE_AUTHORITY_MODE must be "strict" or "audit-only", got ${JSON.stringify(modeRaw)}` };
  }
  const mode = modeRaw as "strict" | "audit-only";
  const baseUrl = asNonEmptyString(pick("FREEZE_AUTHORITY_URL", "baseUrl"));
  if (!baseUrl) return { config: null, error: `FREEZE_AUTHORITY_MODE=${mode} is configured but FREEZE_AUTHORITY_URL is missing` };
  if (!/^https?:\/\//.test(baseUrl)) {
    return { config: null, error: `FREEZE_AUTHORITY_URL must be an http(s) URL, got ${JSON.stringify(baseUrl)}` };
  }
  const submitKey = asNonEmptyString(pick("FREEZE_AUTHORITY_SUBMIT_KEY", "submitKey"));
  if (!submitKey) return { config: null, error: `FREEZE_AUTHORITY_MODE=${mode} is configured but FREEZE_AUTHORITY_SUBMIT_KEY is missing` };
  let publicKeyPem = asNonEmptyString(pick("FREEZE_AUTHORITY_PUBLIC_KEY_PEM", "publicKeyPem"));
  if (publicKeyPem) publicKeyPem = publicKeyPem.replace(/\\n/g, "\n");
  const publicKeyPath = asNonEmptyString(pick("FREEZE_AUTHORITY_PUBLIC_KEY_PATH", "publicKeyPath"));
  if (!publicKeyPem && publicKeyPath) {
    try {
      publicKeyPem = readFileSync(publicKeyPath, "utf8").trim();
    } catch (e) {
      return { config: null, error: `FREEZE_AUTHORITY_PUBLIC_KEY_PATH ${publicKeyPath} is unreadable: ${e instanceof Error ? e.message : String(e)}` };
    }
  }
  if (!publicKeyPem) {
    return { config: null, error: `FREEZE_AUTHORITY_MODE=${mode} is configured but no authority public key is configured (FREEZE_AUTHORITY_PUBLIC_KEY_PEM or FREEZE_AUTHORITY_PUBLIC_KEY_PATH)` };
  }
  try {
    createPublicKey(publicKeyPem);
  } catch (e) {
    return { config: null, error: `authority public key does not parse as a PEM public key: ${e instanceof Error ? e.message : String(e)}` };
  }
  const expectedKeyIdRaw = pick("FREEZE_AUTHORITY_EXPECTED_KEY_ID", "expectedKeyId");
  const expectedKeyId = typeof expectedKeyIdRaw === "string" && expectedKeyIdRaw.trim() !== "" ? expectedKeyIdRaw.trim() : null;
  const timeoutRaw = pick("FREEZE_AUTHORITY_VERIFY_TIMEOUT_MS", "verifyTimeoutMs");
  const verifyTimeoutMs = timeoutRaw === undefined || timeoutRaw === null || timeoutRaw === ""
    ? 3000
    : Number(timeoutRaw);
  if (!Number.isInteger(verifyTimeoutMs) || verifyTimeoutMs <= 0) {
    return { config: null, error: `FREEZE_AUTHORITY_VERIFY_TIMEOUT_MS must be a positive integer, got ${JSON.stringify(timeoutRaw)}` };
  }
  const genesisRaw = pick("FREEZE_AUTHORITY_GENESIS_SEQ", "genesisAuthoritySeq");
  const genesisAuthoritySeq = genesisRaw === undefined || genesisRaw === null || genesisRaw === ""
    ? 0
    : Number(genesisRaw);
  if (!Number.isInteger(genesisAuthoritySeq) || genesisAuthoritySeq < 0) {
    return { config: null, error: `FREEZE_AUTHORITY_GENESIS_SEQ must be a non-negative integer, got ${JSON.stringify(genesisRaw)}` };
  }
  return {
    config: {
      baseUrl, submitKey, publicKeyPem, expectedKeyId,
      mode, verifyTimeoutMs, genesisAuthoritySeq,
    },
    error: null,
  };
}

function fingerprintOf(cfg: FreezeAuthorityConfig): string {
  return sha256Hex(JSON.stringify({
    mode: cfg.mode,
    baseUrl: cfg.baseUrl,
    publicKeyPem: cfg.publicKeyPem,
    expectedKeyId: cfg.expectedKeyId,
    submitKeyHash: sha256Hex(cfg.submitKey),
  }));
}

let status: FreezeAuthorityInitStatus = {
  configured: false,
  armed: false,
  mode: null,
  verifierRegistered: false,
  error: null,
  reachable: null,
  detail: "authority not configured (FREEZE_AUTHORITY_MODE unset) — mutations are refused until strict mode is configured (or the explicit local-only harness opt-in is set)",
  initializedAtMs: null,
  fingerprint: null,
};
let registeredFingerprint: string | null = null;

/** Synchronous (re-)registration from the persisted config. No
 *  network: the reachability probe is separate (see below), so this
 *  is safe to call inside a mutation transaction. Never throws;
 *  misconfiguration is recorded in the status. Returns true when a
 *  (re-)registration happened in this call. */
function syncEnsure(env: NodeJS.ProcessEnv): boolean {
  const { config, error } = loadFreezeAuthorityConfig(env);
  if (error) {
    status = {
      configured: true, armed: false, mode: null, verifierRegistered: getFreezeAuthorityVerifier() !== null,
      error, reachable: null,
      detail: `authority misconfigured: ${error} — strict-mode enforcement cannot be established`,
      initializedAtMs: Date.now(), fingerprint: null,
    };
    return false;
  }
  if (!config) {
    status = {
      configured: false, armed: false, mode: null, verifierRegistered: getFreezeAuthorityVerifier() !== null,
      error: null, reachable: null,
      detail: "authority not configured (FREEZE_AUTHORITY_MODE unset) — mutations are refused until strict mode is configured (or the explicit local-only harness opt-in is set)",
      initializedAtMs: status.initializedAtMs, fingerprint: null,
    };
    return false;
  }
  const fp = fingerprintOf(config);
  const verifier = getFreezeAuthorityVerifier();
  if (verifier !== null && registeredFingerprint === fp) {
    status = { ...status, configured: true, mode: config.mode, fingerprint: fp, error: null };
    return false;
  }
  registerFreezeAuthorityVerifier(config);
  registeredFingerprint = fp;
  status = {
    configured: true, armed: config.mode === "strict", mode: config.mode,
    verifierRegistered: true, error: null, reachable: status.reachable,
    detail: config.mode === "strict"
      ? "authority strict mode armed (verifier registered from persisted config)"
      // §26 R25-3 (STRICT-OR-FAIL): audit-only is a NON-ENFORCING
      // configuration. It no longer means "verification available on
      // demand, enforcement local-only": the in-transaction leg
      // refuses risk-increasing operations under it, and a worker
      // boot with it fails (see requireFreezeAuthorityAtStartup).
      : "authority audit-only mode: NON-ENFORCING configuration — risk-increasing operations are refused until strict mode is explicitly and validly configured; a worker boot with this config fails",
    initializedAtMs: Date.now(), fingerprint: fp,
  };
  return true;
}

/**
 * Synchronous best-effort (re-)registration, for use inside a
 * mutation transaction (no network, never throws). When a persisted
 * config exists and the registered verifier does not match it (e.g.
 * after a restart cleared the module global), it (re-)registers
 * from the persisted config. When no persisted config exists it
 * leaves any direct registration alone.
 */
export function ensureFreezeAuthorityRegisteredSync(
  env: NodeJS.ProcessEnv = process.env,
): FreezeAuthorityInitStatus {
  syncEnsure(env);
  return currentStatus();
}

async function probeReachability(config: FreezeAuthorityConfig): Promise<boolean> {
  try {
    await fetchSignedHead(config);
    return true;
  } catch {
    return false;
  }
}

function currentStatus(): FreezeAuthorityInitStatus {
  const verifier = getFreezeAuthorityVerifier();
  return {
    ...status,
    armed: verifier !== null && verifier.mode === "strict",
    verifierRegistered: verifier !== null,
  };
}

export function getFreezeAuthorityInitStatus(): FreezeAuthorityInitStatus {
  return currentStatus();
}

/**
 * Explicit startup initialisation. Loads the persisted config and
 * registers the verifier. THROWS FreezeAuthorityConfigError when a
 * mode is configured but malformed — the process must not start in
 * strict mode with an unenforceable verifier. Returns the status
 * when the authority is not configured (nothing to arm) or when it
 * is armed. An unreachable authority does NOT throw: the process
 * starts armed with reachable:false, and enforcement stays
 * fail-closed (in-transaction receipt checks need no network).
 */
export async function initializeFreezeAuthority(
  env: NodeJS.ProcessEnv = process.env,
): Promise<FreezeAuthorityInitStatus> {
  const { config, error } = loadFreezeAuthorityConfig(env);
  if (error) {
    status = {
      configured: true, armed: false, mode: null, verifierRegistered: getFreezeAuthorityVerifier() !== null,
      error, reachable: null,
      detail: `authority misconfigured at startup: ${error} — strict-mode enforcement cannot be established`,
      initializedAtMs: Date.now(), fingerprint: null,
    };
    throw new FreezeAuthorityConfigError(status.detail);
  }
  if (!config) {
    status = {
      configured: false, armed: false, mode: null, verifierRegistered: getFreezeAuthorityVerifier() !== null,
      error: null, reachable: null,
      detail: "authority not configured (FREEZE_AUTHORITY_MODE unset) — mutations are refused until strict mode is configured (or the explicit local-only harness opt-in is set)",
      initializedAtMs: Date.now(), fingerprint: null,
    };
    return currentStatus();
  }
  syncEnsure(env);
  // Reachability probe (best-effort, bounded): a signed-head fetch
  // proves the authority answers; a failure is an outage, not a
  // misconfiguration, and never un-arms enforcement.
  const reachable = await probeReachability(config);
  status = {
    ...status,
    reachable,
    detail: config.mode === "strict"
      ? reachable
        ? `authority strict mode armed (verifier registered from persisted config; authority reachable at ${config.baseUrl})`
        : `authority strict mode armed (verifier registered from persisted config; authority UNREACHABLE at ${config.baseUrl} — risk-increasing operations stay refused until it answers)`
      // §26 R25-3: audit-only is non-enforcing (see syncEnsure).
      : "authority audit-only mode: NON-ENFORCING configuration — risk-increasing operations are refused until strict mode is explicitly and validly configured; a worker boot with this config fails",
  };
  return currentStatus();
}

/**
 * §26 R25-3 — STRICT-OR-FAIL startup gate. The hard-fail wrapper
 * around `initializeFreezeAuthority()` for a real server boot.
 * THROWS `FreezeAuthorityConfigError` unless strict mode is
 * explicitly configured, valid, and armed:
 *  - no mode configured (missing config) → throws;
 *  - `audit-only` (or any non-strict mode) → throws;
 *  - malformed strict config → throws (via initializeFreezeAuthority);
 *  - strict configured but unarmed after init → throws.
 * An UNREACHABLE authority does NOT throw: outage is not
 * misconfiguration, the process starts armed with reachable:false,
 * and enforcement stays fail-closed through the in-transaction
 * receipt checks, which need no network (R25-4 availability lesson:
 * failing the boot on a transient authority outage would brick the
 * platform into a state no owner action can lift).
 *
 * Callers: the module-load startup path in `server/src/actions.ts`
 * (the Hatch worker boot). `initializeFreezeAuthority()` itself
 * keeps its softer contract (returns a status when unconfigured /
 * audit-only) so test harnesses and health reporting can inspect
 * those states without dying; only a real boot must fail on them.
 */
export async function requireFreezeAuthorityAtStartup(
  env: NodeJS.ProcessEnv = process.env,
): Promise<FreezeAuthorityInitStatus> {
  const st = await initializeFreezeAuthority(env);
  if (!st.configured) {
    throw new FreezeAuthorityConfigError(
      "freeze authority startup refused: no freeze authority is configured (FREEZE_AUTHORITY_MODE unset) — strict mode must be explicitly and validly configured for the server to start; enforcement must never silently run local-only",
    );
  }
  if (st.mode !== "strict") {
    throw new FreezeAuthorityConfigError(
      `freeze authority startup refused: freeze authority is configured in non-enforcing mode "${st.mode}" (audit-only) — strict mode must be explicitly and validly configured for the server to start; audit-only silently drops enforcement`,
    );
  }
  if (!st.armed) {
    throw new FreezeAuthorityConfigError(
      "freeze authority startup refused: strict mode is configured but no verifier is armed — enforcement cannot be established",
    );
  }
  return st;
}

/**
 * Idempotent best-effort initialisation for the enforcement paths.
 * Never throws. When a persisted config exists and the registered
 * verifier does not match it (e.g. after a restart cleared the
 * module global), it (re-)registers from the persisted config.
 * When no persisted config exists it leaves any direct registration
 * alone. Misconfiguration is recorded in the status — the
 * enforcement path refuses mutations on it (see
 * assertFreezeForMutation), rather than silently running local-only.
 * The reachability probe runs only when this call (re-)registered
 * and reachability was never probed; it never runs inside a
 * transaction (callers inside a transaction use
 * ensureFreezeAuthorityRegisteredSync instead).
 */
export async function ensureFreezeAuthorityInitialized(
  env: NodeJS.ProcessEnv = process.env,
): Promise<FreezeAuthorityInitStatus> {
  const reRegistered = syncEnsure(env);
  const st = currentStatus();
  if (reRegistered && st.configured && st.mode === "strict" && st.reachable === null) {
    const { config } = loadFreezeAuthorityConfig(env);
    if (config) {
      const reachable = await probeReachability(config);
      status = { ...status, reachable };
      return currentStatus();
    }
  }
  return st;
}
