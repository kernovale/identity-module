// EXPERIMENTAL candidate for SP-004. Argon2id with Node.js built-in crypto.
import { argon2, randomBytes, timingSafeEqual } from "node:crypto";

export interface Argon2Policy {
  readonly memoryKiB: number;
  readonly passes: number;
  readonly parallelism: number;
}
/** PWD-001. Do not weaken without an approved change. */
export const POLICY: Argon2Policy = { memoryKiB: 65_536, passes: 3, parallelism: 4 };
const SALT_BYTES = 16;
const TAG_BYTES = 32;

export type PasswordRejection = "TOO_SHORT" | "TOO_LONG" | "MALFORMED" | "BLOCKLISTED";
declare const prepared: unique symbol;
/** Normalized input. Only preparePassword and normalizeForLogin create it, so NFC cannot be skipped. */
export type NormalizedPassword = string & { readonly [prepared]: true };
export type PreparedPassword = { readonly ok: true; readonly value: NormalizedPassword } | { readonly ok: false; readonly reason: PasswordRejection };

/** NFC, no trimming, 15 to 128 Unicode code points, then the blocklist. */
export function preparePassword(input: string, blocklist: { has(value: string): boolean }): PreparedPassword {
  // Cheap bound before normalizing. 128 NFC code points come from far fewer than
  // 2048 UTF-16 units, so no acceptable password is refused here.
  if (input.length > 2048) return { ok: false, reason: "TOO_LONG" };
  if (/\p{Surrogate}/u.test(input)) return { ok: false, reason: "MALFORMED" };
  const value = input.normalize("NFC");
  const length = [...value].length;
  if (length < 15) return { ok: false, reason: "TOO_SHORT" };
  if (length > 128) return { ok: false, reason: "TOO_LONG" };
  if (blocklist.has(value.toLowerCase())) return { ok: false, reason: "BLOCKLISTED" };
  return { ok: true, value: value as NormalizedPassword };
}

/** Login applies the same normalization but reports nothing about the policy. */
export function normalizeForLogin(input: string): NormalizedPassword | undefined {
  if (input.length > 2048 || /\p{Surrogate}/u.test(input)) return undefined;
  return input.normalize("NFC") as NormalizedPassword;
}

function derive(password: string, salt: Uint8Array, policy: Argon2Policy, tagLength: number): Promise<Buffer> {
  return new Promise((resolve, reject) => {
    argon2("argon2id", {
      message: Buffer.from(password, "utf8"), nonce: salt, parallelism: policy.parallelism,
      tagLength, memory: policy.memoryKiB, passes: policy.passes,
    }, (error, key) => (error ? reject(error) : resolve(key)));
  });
}

const b64 = (bytes: Uint8Array) => Buffer.from(bytes).toString("base64").replace(/=+$/, "");

interface ParsedHash { readonly policy: Argon2Policy; readonly salt: Buffer; readonly tag: Buffer }

/** Accepts only canonical Argon2id v1.3 PHC strings within hard resource limits. */
export function parsePhc(phc: string): ParsedHash {
  const match = /^\$argon2id\$v=19\$m=([1-9]\d{0,6}),t=([1-9]\d?),p=([1-9]\d?)\$([A-Za-z0-9+/]{11,86})\$([A-Za-z0-9+/]{22,86})$/.exec(phc);
  if (!match) throw new Error("unsupported password hash");
  const [, m, t, p, salt, tag] = match as unknown as [string, string, string, string, string, string];
  const policy = { memoryKiB: Number(m), passes: Number(t), parallelism: Number(p) };
  // A stored hash may cost at most twice the policy memory. Raise these with the policy.
  if (policy.memoryKiB > 131_072 || policy.passes > 4 || policy.parallelism > 4 || policy.memoryKiB < 8 * policy.parallelism) {
    throw new Error("password hash parameters out of range");
  }
  const parsed = { policy, salt: Buffer.from(salt, "base64"), tag: Buffer.from(tag, "base64") };
  if (b64(parsed.salt) !== salt || b64(parsed.tag) !== tag) throw new Error("unsupported password hash");
  return parsed;
}

export async function hashPassword(password: NormalizedPassword, policy: Argon2Policy = POLICY): Promise<string> {
  const salt = randomBytes(SALT_BYTES);
  const tag = await derive(password, salt, policy, TAG_BYTES);
  return `$argon2id$v=19$m=${policy.memoryKiB},t=${policy.passes},p=${policy.parallelism}$${b64(salt)}$${b64(tag)}`;
}

export async function verifyPassword(phc: string, password: NormalizedPassword): Promise<boolean> {
  const { policy, salt, tag } = parsePhc(phc);
  return timingSafeEqual(await derive(password, salt, policy, tag.length), tag);
}

/** True when the stored parameters differ from the policy; rehash after a successful login. */
export function needsRehash(phc: string, policy: Argon2Policy = POLICY): boolean {
  const { policy: stored, salt, tag } = parsePhc(phc);
  return stored.memoryKiB !== policy.memoryKiB || stored.passes !== policy.passes || stored.parallelism !== policy.parallelism
    || salt.length !== SALT_BYTES || tag.length !== TAG_BYTES;
}
