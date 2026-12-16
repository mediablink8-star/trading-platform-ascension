/**
 * Bridge canonical-JSON / HMAC leaf module (Section 28, P07B).
 *
 * Extracted verbatim from bridgeAuth.ts so callerProof.ts can
 * independently re-verify a bridge envelope HMAC when sealing an
 * authenticated result (sealBridgeAuthentication) without importing
 * bridgeAuth.ts — bridgeAuth imports mintBridgeProof from
 * callerProof, so importing back would be a cycle. This module has
 * no repo dependencies except the auditHash leaf. bridgeAuth.ts
 * re-exports every name here, so existing import sites are
 * unchanged. The protocol itself is documented in bridgeAuth.ts.
 */
import { createHmac } from "node:crypto";
import { sha256Hex } from "./auditHash";

/** Signed envelope carried as `args.auth` on every bridge action. */
export interface BridgeAuthEnvelope {
  requestId: string;
  deviceId: string;
  nonce: number;
  epoch: number;
  /** Unix milliseconds (EA: TimeGMT() * 1000). */
  issuedAt: number;
  /** HMAC-SHA256 hex (64 lowercase hex chars). */
  signature: string;
}

export class BridgeAuthError extends Error {
  readonly code = "bridge_auth_failed";
  constructor(message: string) {
    super(message);
    this.name = "BridgeAuthError";
  }
}

/** Deterministic JSON: sorted keys, canonical numbers. Any deviation
 *  between the EA's emitted payload string and this form fails the
 *  signature — that is the point (test 13). */
export function canonicalJson(value: unknown): string {
  if (value === null) return "null";
  if (typeof value === "number") {
    if (!Number.isFinite(value)) throw new BridgeAuthError("Non-finite number in bridge payload — cannot canonicalise");
    if (Number.isInteger(value)) return String(value);
    const rounded = Math.round(value * 1e6) / 1e6;
    return String(rounded);
  }
  if (typeof value === "string") return JSON.stringify(value);
  if (typeof value === "boolean") return value ? "true" : "false";
  if (Array.isArray(value)) return `[${value.map(canonicalJson).join(",")}]`;
  if (typeof value === "object") {
    const entries = Object.entries(value as Record<string, unknown>)
      .filter(([, v]) => v !== undefined)
      .sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0));
    return `{${entries.map(([k, v]) => `${JSON.stringify(k)}:${canonicalJson(v)}`).join(",")}}`;
  }
  throw new BridgeAuthError(`Unserialisable value in bridge payload: ${typeof value}`);
}

/** HMAC-SHA256 hex. Key may be a string (UTF-8 bytes — the bridge key)
 *  or a Buffer (RFC 4231 test vectors). */
export function hmacSha256Hex(key: string | Buffer, data: string | Buffer): string {
  return createHmac("sha256", key).update(data).digest("hex");
}

export function bridgePayloadHash(payload: unknown): string {
  return sha256Hex(canonicalJson(payload));
}

export function bridgeSigningString(action: string, auth: BridgeAuthEnvelope, payloadHash: string): string {
  return [action, auth.requestId, auth.deviceId, String(auth.nonce), String(auth.epoch), String(auth.issuedAt), payloadHash].join("\n");
}

/** Reference signer — what the EA does in MQL5, and what tests use to
 *  build legitimate requests. Key = the bridge key string. */
export function signBridgeRequest(key: string, action: string, auth: BridgeAuthEnvelope, payload: unknown): string {
  return hmacSha256Hex(key, bridgeSigningString(action, auth, bridgePayloadHash(payload)));
}

/** Build a complete signed envelope for a payload (test helper and the
 *  documented EA-side equivalent). */
export function buildBridgeAuth(
  key: string,
  action: string,
  deviceId: string,
  payload: unknown,
  opts: { requestId: string; nonce: number; epoch?: number; issuedAt?: number },
): BridgeAuthEnvelope {
  const auth: BridgeAuthEnvelope = {
    requestId: opts.requestId,
    deviceId,
    nonce: opts.nonce,
    epoch: opts.epoch ?? 1,
    issuedAt: opts.issuedAt ?? Date.now(),
    signature: "",
  };
  auth.signature = signBridgeRequest(key, action, auth, payload);
  return auth;
}
