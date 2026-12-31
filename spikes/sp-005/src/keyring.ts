// EXPERIMENTAL candidate for SP-005. Versioned keys, one purpose per key.
import { createHash, type KeyObject } from "node:crypto";

export type KeyState = "ACTIVE" | "VERIFICATION_ONLY" | "REVOKED";
export class KeyUnavailableError extends Error { override readonly name = "KeyUnavailableError"; }
export class KeyConfigurationError extends Error { override readonly name = "KeyConfigurationError"; }

export interface VersionedKey<K> {
  readonly id: string;
  readonly state: KeyState;
  readonly key: K;
  /** End of the overlap. Only for VERIFICATION_ONLY keys. */
  readonly usableUntil?: Date;
}

/**
 * BOUNDED: verification-only keys need an end date (short-lived tokens).
 * UNTIL_MIGRATED: durable data may outlive any date, so a key is removed only
 * after no record refers to it.
 */
export type OverlapRule = "BOUNDED" | "UNTIL_MIGRATED";

const STATES: readonly string[] = ["ACTIVE", "VERIFICATION_ONLY", "REVOKED"] satisfies KeyState[];
const material = (key: KeyObject): string => createHash("sha256")
  .update(key.type === "secret" ? key.export() : key.export({ type: "spki", format: "der" })).digest("hex");

export class Keyring<K> {
  readonly #keys: ReadonlyMap<string, VersionedKey<K>>;
  readonly #active: VersionedKey<K>;
  readonly fingerprints: readonly string[];

  constructor(readonly purpose: string, keys: readonly VersionedKey<K>[], publicPart: (key: K) => KeyObject, overlap: OverlapRule) {
    // Keys come from Host configuration, so types alone prove nothing.
    for (const { id, state, usableUntil } of keys) {
      if (!STATES.includes(state)) throw new KeyConfigurationError(`${purpose}: unknown key state`);
      if (usableUntil !== undefined && !(usableUntil instanceof Date && Number.isFinite(usableUntil.getTime()))) throw new KeyConfigurationError(`${purpose}: invalid end date for ${id}`);
      if (usableUntil && state !== "VERIFICATION_ONLY") throw new KeyConfigurationError(`${purpose}: only a verification-only key has an end date`);
    }
    const active = keys.filter((k) => k.state === "ACTIVE");
    if (active.length !== 1 || !active[0]) throw new KeyConfigurationError(`${purpose}: exactly one active key is required`);
    if (keys.some((k) => !/^[A-Za-z0-9._-]{1,64}$/.test(k.id))) throw new KeyConfigurationError(`${purpose}: invalid key id`);
    if (new Set(keys.map((k) => k.id)).size !== keys.length) throw new KeyConfigurationError(`${purpose}: duplicate key id`);
    if (overlap === "BOUNDED" && keys.some((k) => k.state === "VERIFICATION_ONLY" && !k.usableUntil)) throw new KeyConfigurationError(`${purpose}: overlap needs an end`);
    this.#keys = new Map(keys.map((k) => [k.id, k]));
    this.#active = active[0];
    this.fingerprints = keys.map((k) => material(publicPart(k.key)));
    if (new Set(this.fingerprints).size !== keys.length) throw new KeyConfigurationError(`${purpose}: key material reused`);
  }

  get active(): VersionedKey<K> { return this.#active; }

  /** Undefined for unknown, revoked or expired keys, without saying which. */
  find(id: string, now: Date): K | undefined {
    const found = this.#keys.get(id);
    if (!found || found.state === "REVOKED" || (found.usableUntil && found.usableUntil <= now)) return undefined;
    return found.key;
  }
}

/** Startup check: no key material may serve two purposes. */
export function assertPurposeSeparation(rings: readonly { readonly purpose: string; readonly fingerprints: readonly string[] }[]): void {
  const owner = new Map<string, string>();
  for (const ring of rings) {
    for (const print of ring.fingerprints) {
      if (owner.has(print)) throw new KeyConfigurationError(`${ring.purpose} and ${owner.get(print)} share key material`);
      owner.set(print, ring.purpose);
    }
  }
}
