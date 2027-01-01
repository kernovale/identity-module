// EXPERIMENTAL candidate for SP-005. Authenticated encryption and keyed digests.
import { createCipheriv, createDecipheriv, createHash, createHmac, createSecretKey, randomBytes, timingSafeEqual, type KeyObject } from "node:crypto";
import { KeyConfigurationError, Keyring, KeyUnavailableError, type VersionedKey } from "./keyring.ts";

export type CipherPurpose = "totp-secret" | "oidc-verifier" | "outbox-payload";
export type HmacPurpose = "email-otp" | "recovery-code" | "rate-limit-identifier";
export interface Sealed { readonly keyId: string; readonly nonce: Uint8Array; readonly ciphertext: Uint8Array; readonly tag: Uint8Array }
export class DecryptionError extends Error { override readonly name = "DecryptionError"; }

export const secretKey = (bytes: Uint8Array): KeyObject => {
  if (bytes.length !== 32) throw new KeyConfigurationError("a 256-bit key is required");
  return createSecretKey(bytes);
};
const ring = (purpose: string, keys: readonly VersionedKey<KeyObject>[]) => {
  if (keys.some((k) => k.key.type !== "secret" || k.key.symmetricKeySize !== 32)) throw new KeyConfigurationError(`${purpose}: 256-bit secret keys required`);
  return new Keyring(purpose, keys, (key) => key, "UNTIL_MIGRATED");
};
/** Length-prefixed, so no two different well-formed inputs share an encoding. */
const encode = (...parts: readonly string[]): Buffer => Buffer.concat(parts.flatMap((part) => {
  // UTF-8 maps every lone surrogate to the same bytes. HTTP validation must reject
  // such input first; reaching this line is a programming error.
  if (/\p{Surrogate}/u.test(part)) throw new RangeError("malformed string");
  const bytes = Buffer.from(part, "utf8");
  const size = Buffer.alloc(4);
  size.writeUInt32BE(bytes.length);
  return [size, bytes];
}));

export class SecretCipher {
  readonly ring: Keyring<KeyObject>;
  readonly #purpose: CipherPurpose;
  constructor(purpose: CipherPurpose, keys: readonly VersionedKey<KeyObject>[]) {
    this.#purpose = purpose;
    this.ring = ring(purpose, keys);
  }
  #context(keyId: string, recordId: string) { return encode("kernovale-identity", "v1", this.#purpose, keyId, recordId); }

  /** recordId binds the ciphertext to one row, so it cannot be moved to another. */
  seal(plaintext: Uint8Array, recordId: string): Sealed {
    const { id, key } = this.ring.active;
    const nonce = randomBytes(12);
    const cipher = createCipheriv("aes-256-gcm", key, nonce, { authTagLength: 16 });
    cipher.setAAD(this.#context(id, recordId));
    const ciphertext = Buffer.concat([cipher.update(plaintext), cipher.final()]);
    return { keyId: id, nonce, ciphertext, tag: cipher.getAuthTag() };
  }

  open(sealed: Sealed, recordId: string, now: Date): Buffer {
    const key = this.ring.find(sealed.keyId, now);
    if (!key) throw new KeyUnavailableError(`${this.#purpose}: key is not available`);
    if (sealed.nonce.length !== 12 || sealed.tag.length !== 16) throw new DecryptionError("malformed record");
    const decipher = createDecipheriv("aes-256-gcm", key, sealed.nonce, { authTagLength: 16 });
    decipher.setAAD(this.#context(sealed.keyId, recordId));
    decipher.setAuthTag(sealed.tag);
    try {
      return Buffer.concat([decipher.update(sealed.ciphertext), decipher.final()]);
    } catch {
      throw new DecryptionError("authentication failed");
    }
  }

  needsReencryption(sealed: Sealed): boolean { return sealed.keyId !== this.ring.active.id; }
}

export class KeyedDigest {
  readonly ring: Keyring<KeyObject>;
  readonly #purpose: HmacPurpose;
  constructor(purpose: HmacPurpose, keys: readonly VersionedKey<KeyObject>[]) {
    this.#purpose = purpose;
    this.ring = ring(purpose, keys);
  }
  #compute(key: KeyObject, context: string, value: string) {
    return createHmac("sha256", key).update(encode("kernovale-identity", "v1", this.#purpose, context, value)).digest();
  }
  digest(context: string, value: string): { readonly keyId: string; readonly digest: Buffer } {
    const { id, key } = this.ring.active;
    return { keyId: id, digest: this.#compute(key, context, value) };
  }
  matches(stored: { readonly keyId: string; readonly digest: Uint8Array }, context: string, value: string, now: Date): boolean {
    const key = this.ring.find(stored.keyId, now);
    if (!key) throw new KeyUnavailableError(`${this.#purpose}: key is not available`);
    return stored.digest.length === 32 && timingSafeEqual(this.#compute(key, context, value), stored.digest);
  }
}

/** Refresh tokens, challenges, grants: 256 random bits, stored only as SHA-256. */
export const newOpaqueToken = (): string => randomBytes(32).toString("base64url");
export function opaqueTokenDigest(token: string): Buffer | undefined {
  // The last character of 32 bytes in base64url carries 4 data bits: only 16 forms are canonical.
  return /^[A-Za-z0-9_-]{42}[AEIMQUYcgkosw048]$/.test(token) ? createHash("sha256").update(token, "ascii").digest() : undefined;
}
