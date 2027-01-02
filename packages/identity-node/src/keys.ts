import { createECDH, createHash, createHmac, createSecretKey, timingSafeEqual, type KeyObject } from "node:crypto";
import { IdentityUnavailableError, type ConfigurationProblem } from "@kernovale/identity-core";
import { CONTEXT, encode } from "./encoding.js";

/**
 * ACTIVE: used for everything new. VERIFICATION_ONLY: still reads what it wrote. REVOKED: refused.
 * A key has no end date. It is removed once nothing refers to it, so no clock of a server can switch it off.
 */
export type KeyState = "ACTIVE" | "VERIFICATION_ONLY" | "REVOKED";
export interface KeyDefinition {
  /** 1 to 64 letters, digits, dots, underscores or hyphens. Stored next to the data. Never reused for another key. */
  readonly id: string;
  readonly state: KeyState;
  /** 32 random bytes from the secret store. */
  readonly key: Uint8Array;
  /** `keyCheckValue(key)`, kept with the configuration and not with the secret. Finds wrong key bytes before they are used. */
  readonly check: string;
}
export type KeyPurpose = "outbox-payload" | "rate-limit-identifier" | "email-code";

const STATES: readonly unknown[] = ["ACTIVE", "VERIFICATION_ONLY", "REVOKED"] satisfies KeyState[];
const FIELDS: readonly string[] = ["id", "state", "key", "check"] satisfies (keyof KeyDefinition)[];
export const KEY_ID = /^[A-Za-z0-9._-]{1,64}$/;

/** 64 bits that identify a key and do not help to find it. */
export const keyCheckValue = (key: Uint8Array): string => createHmac("sha256", key).update(encode(...CONTEXT, "key-check")).digest("hex").slice(0, 16);

/** Identifies a P-256 pair by its point (4, x, y), however its file wrote it: the curve by name or by parameters, the point compressed or not. */
export const pointDigest = (point: Uint8Array): string => createHash("sha256").update(point).digest("hex");
/** The pair that has these 32 bytes as its private key. Undefined when there is none. */
function pairDigest(secret: Uint8Array): string | undefined {
  const pair = createECDH("prime256v1");
  try { pair.setPrivateKey(secret); } catch { return undefined; }
  return pointDigest(pair.getPublicKey());
}

/** What the checks across all purposes need. */
export interface KeySource { readonly path: string; readonly problems: readonly ConfigurationProblem[]; readonly names: readonly string[]; readonly fingerprints: readonly string[] }
interface VersionedKey { readonly id: string; readonly state: KeyState; readonly key: KeyObject }

/** The keys of one purpose. With a problem it holds no key at all, so nothing can use half of a configuration. */
export class Keyring implements KeySource {
  readonly #keys = new Map<string, VersionedKey>();
  readonly problems: readonly ConfigurationProblem[];
  /** Purpose, ID and check value of every key. */
  readonly names: readonly string[];
  /** To find key material that serves two purposes. */
  readonly fingerprints: readonly string[];

  /** Definitions come from the configuration of a Host, so their types prove nothing. */
  constructor(readonly purpose: KeyPurpose, readonly path: string, definitions: unknown) {
    const problems: ConfigurationProblem[] = [];
    const fingerprints: string[] = [];
    const names: string[] = [];
    const list: readonly unknown[] = Array.isArray(definitions) ? definitions : [];
    if (list.length === 0) problems.push({ path, reason: definitions === undefined || Array.isArray(definitions) ? "MISSING" : "INVALID" });
    for (const [index, item] of list.entries()) {
      const given = (typeof item === "object" && item !== null ? item : {}) as Partial<Record<keyof KeyDefinition, unknown>>;
      const { id, state, key, check } = given;
      // By position, because a secret can end up in any field by mistake.
      const report = (field: string, reason: ConfigurationProblem["reason"]) => { problems.push({ path: `${path}[${String(index)}].${field}`, reason }); };
      for (const field of Object.keys(given)) if (!FIELDS.includes(field)) report(field, "UNKNOWN_FIELD");
      const validId = typeof id === "string" && KEY_ID.test(id) && !this.#keys.has(id);
      if (!validId) report("id", typeof id === "string" && this.#keys.has(id) ? "DUPLICATE" : "INVALID");
      if (!STATES.includes(state)) report("state", "INVALID");
      // Equal bytes are never random: an empty buffer, or a placeholder.
      if (!(key instanceof Uint8Array) || key.length !== 32 || key.every((byte) => byte === key[0])) { report("key", "INVALID"); continue; }
      const expected = keyCheckValue(key);
      if (check !== expected) report("check", "INVALID");
      const fingerprint = createHash("sha256").update(key).digest("hex");
      if (fingerprints.includes(fingerprint)) report("key", "DUPLICATE");
      fingerprints.push(fingerprint);
      // So that a signing key cannot be the same secret, also when only its public half is left.
      const pair = pairDigest(key);
      if (pair !== undefined) fingerprints.push(pair);
      if (!validId) continue;
      names.push(`${purpose}:${id}:${expected}`);
      this.#keys.set(id, { id, state: state as KeyState, key: createSecretKey(key) });
    }
    if (list.length > 0 && [...this.#keys.values()].filter(({ state }) => state === "ACTIVE").length !== 1) problems.push({ path, reason: "INVALID" });
    this.problems = problems;
    this.names = names;
    this.fingerprints = fingerprints;
    if (problems.length > 0) this.#keys.clear();
  }

  /** Throws KEY_UNAVAILABLE. */
  get active(): VersionedKey {
    for (const key of this.#keys.values()) if (key.state === "ACTIVE") return key;
    throw new IdentityUnavailableError("KEY_UNAVAILABLE");
  }

  /** Undefined for an unknown or revoked key, without saying which. */
  find(id: string): KeyObject | undefined {
    const found = this.#keys.get(id);
    return found?.state === "REVOKED" ? undefined : found?.key;
  }

  /** HMAC-SHA-256 bound to purpose and context. */
  digest(key: KeyObject, context: string, value: string): Buffer {
    return createHmac("sha256", key).update(encode(...CONTEXT, this.purpose, context, value)).digest();
  }
  matches(digest: Uint8Array, key: KeyObject, context: string, value: string): boolean {
    return digest.length === 32 && timingSafeEqual(this.digest(key, context, value), digest);
  }
}

/** Problems of each ring, and key material that serves two purposes. */
export function keyProblems(rings: readonly KeySource[]): readonly ConfigurationProblem[] {
  const seen = new Set<string>();
  return rings.flatMap((ring) => {
    const shared = ring.fingerprints.some((print) => seen.has(print));
    for (const print of ring.fingerprints) seen.add(print);
    return [...ring.problems, ...(shared ? [{ path: ring.path, reason: "DUPLICATE" } as const] : [])];
  });
}
