import { createPrivateKey, createPublicKey, sign, verify, type KeyObject } from "node:crypto";
import { IdentityUnavailableError, type ConfigurationProblem } from "@kernovale/identity-core";
import { KEY_ID, pointDigest, type KeySource, type KeyState } from "./keys.js";

/** One key pair for access tokens: ES256, so an EC key on the curve P-256. */
export interface SigningKeyDefinition {
  /** 1 to 64 letters, digits, dots, underscores or hyphens. Written into every token. Never reused for another key. */
  readonly id: string;
  /** ACTIVE signs. VERIFICATION_ONLY still accepts what it signed. REVOKED is refused at once. */
  readonly state: KeyState;
  /** PEM. The private key (PKCS #8, not encrypted) for ACTIVE, and only the public key (SPKI) for the others, so that a retired key cannot sign by mistake. */
  readonly key: string;
  /** `signingKeyCheckValue(key)`, the same for both halves of a pair. Kept with the configuration and not with the secret. */
  readonly check: string;
  /** Needed for VERIFICATION_ONLY and allowed only there. The end of the rollout of the switch, plus `accessTokens.lifetimeSeconds`, `sessions.idleTimeoutSeconds` and 5 seconds. */
  readonly usableUntil?: Date;
}

const STATES: readonly unknown[] = ["ACTIVE", "VERIFICATION_ONLY", "REVOKED"] satisfies KeyState[];
const FIELDS: readonly string[] = ["id", "state", "key", "check", "usableUntil"] satisfies (keyof SigningKeyDefinition)[];
/** Exactly one block. Node.js would silently read only the first of several, and take a private key where a public one is meant. */
const pem = (label: string) => new RegExp(`^\\s*-----BEGIN ${label}-----[A-Za-z0-9+/=\\s]+-----END ${label}-----\\s*$`);
const PRIVATE = pem("PRIVATE KEY");
const PUBLIC = pem("PUBLIC KEY");
function publicDigest(key: KeyObject): string {
  const { x = "", y = "" } = key.export({ format: "jwk" });
  return pointDigest(Buffer.concat([Buffer.from([4]), Buffer.from(x, "base64url"), Buffer.from(y, "base64url")]));
}

interface Pair { readonly publicKey: KeyObject; readonly privateKey: KeyObject | undefined; readonly print: string }

/** Undefined for anything but a P-256 key of the expected half. Never says why, because the reason could quote the key. */
function parse(text: unknown, isPrivate: boolean): Pair | undefined {
  if (typeof text !== "string" || !(isPrivate ? PRIVATE : PUBLIC).test(text)) return undefined;
  try {
    const privateKey = isPrivate ? createPrivateKey(text) : undefined;
    const publicKey = createPublicKey(text);
    if (publicKey.asymmetricKeyType !== "ec" || publicKey.asymmetricKeyDetails?.namedCurve !== "prime256v1") return undefined;
    // The file of a private key repeats the public key, and nothing but a signature shows whether the two belong together.
    const probe = Buffer.from("kernovale-identity startup check");
    if (privateKey && !verify("sha256", probe, publicKey, sign("sha256", probe, privateKey))) return undefined;
    // In here, because Node.js reads the point at infinity but cannot export it.
    return { publicKey, privateKey, print: publicDigest(publicKey) };
  } catch {
    return undefined;
  }
}

/** 64 bits that identify a pair. Takes either half. */
export function signingKeyCheckValue(key: string): string {
  const pair = parse(key, PRIVATE.test(key));
  if (!pair) throw new TypeError("expected one P-256 key in PEM: PKCS #8 or SPKI");
  return pair.print.slice(0, 16);
}

interface SigningKey extends Pair { readonly id: string; readonly state: KeyState; readonly usableUntil: Date | null }

/** With a problem it holds no key at all, so nothing can use half of a configuration. */
export class SigningKeyring implements KeySource {
  readonly path = "keys.accessToken";
  readonly #keys = new Map<string, SigningKey>();
  readonly problems: readonly ConfigurationProblem[];
  readonly names: readonly string[];
  readonly fingerprints: readonly string[];

  constructor(definitions: unknown) {
    const problems: ConfigurationProblem[] = [];
    const names: string[] = [];
    const fingerprints: string[] = [];
    const { path } = this;
    const list: readonly unknown[] = Array.isArray(definitions) ? definitions : [];
    if (list.length === 0) problems.push({ path, reason: definitions === undefined || Array.isArray(definitions) ? "MISSING" : "INVALID" });
    for (const [index, item] of list.entries()) {
      const given = (typeof item === "object" && item !== null ? item : {}) as Partial<Record<keyof SigningKeyDefinition, unknown>>;
      const { id, state, key, check, usableUntil } = given;
      const report = (field: string, reason: ConfigurationProblem["reason"]) => { problems.push({ path: `${path}[${String(index)}].${field}`, reason }); };
      for (const field of Object.keys(given)) if (!FIELDS.includes(field)) report(field, "UNKNOWN_FIELD");
      const duplicate = typeof id === "string" && this.#keys.has(id);
      const validId = typeof id === "string" && KEY_ID.test(id) && !duplicate;
      if (!validId) report("id", duplicate ? "DUPLICATE" : "INVALID");
      if (!STATES.includes(state)) report("state", "INVALID");
      if (state === "VERIFICATION_ONLY" ? !(usableUntil instanceof Date) || Number.isNaN(usableUntil.getTime()) : usableUntil !== undefined) report("usableUntil", usableUntil === undefined ? "MISSING" : "INVALID");
      const pair = parse(key, state === "ACTIVE");
      if (!pair) { report("key", "INVALID"); continue; }
      const { print } = pair;
      if (check !== print.slice(0, 16)) report("check", "INVALID");
      if (fingerprints.includes(print)) report("key", "DUPLICATE");
      fingerprints.push(print);
      if (!validId) continue;
      names.push(`access-token:${id}:${print.slice(0, 16)}`);
      this.#keys.set(id, { ...pair, id, state: state as KeyState, usableUntil: usableUntil instanceof Date ? new Date(usableUntil) : null });
    }
    if (list.length > 0 && [...this.#keys.values()].filter(({ state }) => state === "ACTIVE").length !== 1) problems.push({ path, reason: "INVALID" });
    this.problems = problems;
    this.names = names;
    this.fingerprints = fingerprints;
    if (problems.length > 0) this.#keys.clear();
  }

  /** Throws KEY_UNAVAILABLE. */
  get active(): { readonly id: string; readonly privateKey: KeyObject } {
    for (const { id, privateKey } of this.#keys.values()) if (privateKey) return { id, privateKey };
    throw new IdentityUnavailableError("KEY_UNAVAILABLE");
  }

  /** Undefined for an unknown or revoked key, without saying which. Whoever uses it judges `usableUntil`. */
  find(id: string): Pick<SigningKey, "publicKey" | "usableUntil"> | undefined {
    const found = this.#keys.get(id);
    return found?.state === "REVOKED" ? undefined : found;
  }
}
