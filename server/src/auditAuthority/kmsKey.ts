/**
 * Section 17 Task D — Signing-key providers for the audit authority.
 *
 * The signing key is the one thing that must never be reachable from the
 * trading application. Two providers:
 *
 * 1. `KmsSigningKeyProvider` — THE production provider. The private key
 *    lives in AWS KMS (key spec ED25519) in the SEPARATE audit account,
 *    under a key policy that grants kms:Sign / kms:GetPublicKey ONLY to
 *    the audit service's own IAM role. The trading application's
 *    credentials have no KMS permissions at all. The authority process
 *    never sees the private key bytes: it sends the canonical record to
 *    KMS and receives a signature. Key operations:
 *      - generation: KMS CreateKey (KeySpec ED25519, KeyUsage SIGN_VERIFY),
 *        in the audit account, by the audit-account owner;
 *      - storage: KMS only — no key material on any disk;
 *      - rotation: create a new KMS key, publish its keyId, keep the old
 *        key ENABLED for verification of old receipts (never delete a key
 *        that signed accepted events until its receipts' retention has
 *        expired AND an independent archive copy exists), then disable
 *        the old key for signing;
 *      - revocation: kms:DisableKey / ScheduleKeyDeletion (7–30 day
 *        pending window — deletion is NOT instant, which is a safety
 *        property, not a bug);
 *      - compromise response: disable the key immediately, rotate, and
 *        publish a signed revocation notice; events signed by the
 *        compromised key after the compromise time must be re-verified
 *        against the independent S3 copy (a forged receipt cannot alter
 *        the S3 objects, which are Compliance-locked);
 *      - backup/recovery: KMS keys cannot be exported. Recovery is by
 *        key POLICY and by the audit account's own access, not by a
 *        backup file. There is no "restore the private key from backup"
 *        — plan for that: rotation, not restoration, is the recovery.
 *    Implemented over plain HTTPS + SigV4 (no AWS SDK): KMS JSON API
 *    (X-Amz-Target TrentService.GetPublicKey / TrentService.Sign).
 *
 * 2. `LocalFileKeyProvider` — DEV / TEST ONLY. An Ed25519 key generated
 *    in-process and persisted 0600 in the authority's own directory.
 *    It exists so the protocol and the adversarial suite can run where
 *    no KMS exists. The service refuses to use it unless
 *    AUDIT_AUTH_ALLOW_LOCAL_KEY=1 is set explicitly. A deployed
 *    authority MUST use KMS (or an equivalent HSM); a file key on the
 *    authority's disk is one filesystem compromise away from forged
 *    receipts. Never commit a key file: the service never writes keys
 *    anywhere except the directory given by AUDIT_AUTH_DIR, and that
 *    directory must be excluded from version control.
 */
import { generateKeyPairSync, createPrivateKey, createPublicKey, sign as edSign, type KeyObject } from "node:crypto";
import { existsSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { signRequest, type AwsCredentialProvider, type AwsCredentials } from "./sigv4";
import { publicKeyFingerprint } from "./canonical";

export interface SigningKeyProvider {
  /** Stable identifier verifiers use to pin the key (KMS key id/ARN, or
   *  `local:<fingerprint>` for the dev provider). */
  readonly keyId: string;
  /** Public key (SPKI PEM) for receipt verification. */
  getPublicKeyPem(): Promise<string>;
  /** Sign the exact bytes given. The provider MUST NOT hash or alter them. */
  sign(data: Buffer): Promise<Buffer>;
}

export class KeyProviderError extends Error {}

export class KmsSigningKeyProvider implements SigningKeyProvider {
  readonly keyId: string;
  private readonly endpoint: string;
  private readonly region: string;
  private readonly staticCredentials: AwsCredentials | null;
  /** §27 FIX-2: refreshing provider (IMDS path) when supplied. */
  readonly credentialProvider: AwsCredentialProvider | null;
  /** Current credential snapshot (sessionToken included). */
  get credentials(): AwsCredentials {
    return this.credentialProvider ? this.credentialProvider.current : this.staticCredentials!;
  }
  private cachedPem: string | null = null;

  constructor(opts: { keyId: string; region: string; credentials: AwsCredentials | AwsCredentialProvider; endpoint?: string }) {
    if (!opts.keyId) throw new KeyProviderError("KMS key id is required");
    this.keyId = opts.keyId;
    this.region = opts.region;
    if (typeof (opts.credentials as AwsCredentialProvider).get === "function") {
      this.credentialProvider = opts.credentials as AwsCredentialProvider;
      this.staticCredentials = null;
    } else {
      this.credentialProvider = null;
      this.staticCredentials = opts.credentials as AwsCredentials;
    }
    this.endpoint = (opts.endpoint ?? `https://kms.${opts.region}.amazonaws.com`).replace(/\/$/, "");
  }

  private async kms(target: string, body: Record<string, unknown>): Promise<Record<string, unknown>> {
    const url = new URL(this.endpoint);
    const bodyBuf = Buffer.from(JSON.stringify(body), "utf8");
    const signed = signRequest({
      credentials: this.credentialProvider ? await this.credentialProvider.get() : this.staticCredentials!,
      region: this.region,
      service: "kms",
      method: "POST",
      host: url.host,
      path: "/",
      body: bodyBuf,
      extraHeaders: {
        "content-type": "application/x-amz-json-1.1",
        "x-amz-target": target,
      },
    });
    const res = await fetch(this.endpoint, {
      method: "POST",
      headers: signed.headers,
      body: bodyBuf,
      signal: AbortSignal.timeout(15000),
    });
    const text = await res.text();
    let parsed: Record<string, unknown>;
    try {
      parsed = JSON.parse(text) as Record<string, unknown>;
    } catch {
      throw new KeyProviderError(`KMS ${target} failed: HTTP ${res.status} (non-JSON response)`);
    }
    if (!res.ok) {
      throw new KeyProviderError(`KMS ${target} failed: HTTP ${res.status} ${(parsed.__type as string) ?? ""} ${(parsed.message as string) ?? text.slice(0, 200)}`);
    }
    return parsed;
  }

  async getPublicKeyPem(): Promise<string> {
    if (this.cachedPem) return this.cachedPem;
    const out = await this.kms("TrentService.GetPublicKey", { KeyId: this.keyId });
    const derB64 = out.PublicKey as string | undefined;
    if (!derB64) throw new KeyProviderError("KMS GetPublicKey returned no PublicKey");
    const pub = createPublicKey({ key: Buffer.from(derB64, "base64"), format: "der", type: "spki" });
    this.cachedPem = pub.export({ type: "spki", format: "pem" }) as string;
    return this.cachedPem;
  }

  async sign(data: Buffer): Promise<Buffer> {
    // KMS Ed25519: MessageType RAW, SigningAlgorithm ED25519. KMS hashes
    // nothing itself for Ed25519 — the raw message is signed (PureEdDSA).
    const out = await this.kms("TrentService.Sign", {
      KeyId: this.keyId,
      Message: data.toString("base64"),
      MessageType: "RAW",
      SigningAlgorithm: "ED25519",
    });
    const sig = out.Signature as string | undefined;
    if (!sig) throw new KeyProviderError("KMS Sign returned no Signature");
    return Buffer.from(sig, "base64");
  }
}

export class LocalFileKeyProvider implements SigningKeyProvider {
  readonly keyId: string;
  private readonly keyPair: { privateKey: KeyObject; publicKey: KeyObject };

  constructor(dir: string) {
    mkdirSync(dir, { recursive: true });
    const keyPath = join(dir, "signing-key.pem");
    // eslint-disable-next-line no-console
    console.warn("[audit-authority] WARNING: LocalFileKeyProvider is DEV/TEST ONLY — the signing key lives on disk. Production MUST use KmsSigningKeyProvider.");
    if (existsSync(keyPath)) {
      const privateKey = createPrivateKey(readFileSync(keyPath, "utf8"));
      const publicKey = createPublicKey(privateKey);
      this.keyPair = { privateKey, publicKey };
    } else {
      const kp = generateKeyPairSync("ed25519");
      writeFileSync(keyPath, kp.privateKey.export({ type: "pkcs8", format: "pem" }), { mode: 0o600 });
      this.keyPair = kp;
    }
    this.keyId = `local:${publicKeyFingerprint(this.keyPair.publicKey)}`;
  }

  async getPublicKeyPem(): Promise<string> {
    return this.keyPair.publicKey.export({ type: "spki", format: "pem" }) as string;
  }

  async sign(data: Buffer): Promise<Buffer> {
    return edSign(null, data, this.keyPair.privateKey);
  }
}
