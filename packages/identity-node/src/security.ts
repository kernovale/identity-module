import { hash, randomUUID } from "node:crypto";
import { canonicalText, type ConfigurationProblem, type IdentityConfiguration, type IdentityPorts, type PasswordBlocklist, type StartupCheck } from "@kernovale/identity-core";
import { createAccessTokens } from "./access-tokens.js";
import { addresses } from "./addresses.js";
import { createPasswordBlocklist } from "./blocklist.js";
import { createPasswordHasher } from "./hashing.js";
import { keyProblems, Keyring, type KeyDefinition } from "./keys.js";
import { createPseudonyms, createVerificationProofs, opaqueTokens } from "./proofs.js";
import { createMessageSealer, fitsInMessage } from "./sealer.js";
import { SigningKeyring, type SigningKeyDefinition } from "./signing-keys.js";

export interface IdentityKeys {
  /** Encrypts waiting emails. The worker needs the same keys. */
  readonly outbox: readonly KeyDefinition[];
  /** Turns IP and email addresses into pseudonyms for rate limits. */
  readonly rateLimit: readonly KeyDefinition[];
  /** Signs access tokens. Only the API needs it. */
  readonly accessToken: readonly SigningKeyDefinition[];
  /** Only for `OTP` mode, and required there. */
  readonly emailCode?: readonly KeyDefinition[];
}
export interface NodeSecurityOptions {
  readonly keys: IdentityKeys;
  /** Replaces the built-in list. */
  readonly blocklist?: PasswordBlocklist & StartupCheck;
}
export type NodeSecurity = Pick<IdentityPorts, "runtime" | "addresses" | "hasher" | "blocklist" | "proofs" | "tokens" | "accessTokens" | "pseudonyms" | "sealer" | "checks" | "keyIds"> & {
  /** Equal to `fingerprint` of a worker with the same policy and `outbox` keys. */
  readonly workerFingerprint: string;
};

const PURPOSES: readonly string[] = ["outbox", "rateLimit", "accessToken", "emailCode"] satisfies (keyof IdentityKeys)[];
const sha256 = (text: string) => hash("sha256", text, "hex");
/** Timers of Node.js can end a fraction of a millisecond early. */
const delay = (milliseconds: number) => new Promise<void>((done) => { setTimeout(done, milliseconds + 1); });
export const workerFingerprint = (configuration: IdentityConfiguration, outbox: Keyring): string => sha256(canonicalText(configuration, outbox.names));

/** Everything that identity-core needs from Node.js. Call it inside the port factory of `createIdentity`. */
export function createNodeSecurity(configuration: IdentityConfiguration, { keys, blocklist = createPasswordBlocklist() }: NodeSecurityOptions): NodeSecurity {
  const { mode, confirmationPage } = configuration.verification;
  const given = keys as Partial<Record<keyof IdentityKeys, unknown>> | undefined;
  const outbox = new Keyring("outbox-payload", "keys.outbox", given?.outbox);
  const rateLimit = new Keyring("rate-limit-identifier", "keys.rateLimit", given?.rateLimit);
  const emailCode = mode === "OTP" || given?.emailCode !== undefined ? new Keyring("email-code", "keys.emailCode", given?.emailCode) : undefined;
  const accessToken = new SigningKeyring(given?.accessToken);
  const rings = [outbox, rateLimit, accessToken, ...(emailCode ? [emailCode] : [])];
  const problems: readonly ConfigurationProblem[] = [
    ...Object.keys(given ?? {}).filter((name) => !PURPOSES.includes(name)).map((name) => ({ path: `keys.${name}`, reason: "UNKNOWN_FIELD" }) as const),
    ...keyProblems(rings),
    ...(confirmationPage !== null && !fitsInMessage(confirmationPage) ? [{ path: "verification.confirmationPage", reason: "OUT_OF_RANGE" } as const] : []),
  ];
  return {
    runtime: { uuid: () => randomUUID(), sha256, delay },
    addresses,
    hasher: createPasswordHasher(configuration.hashing),
    blocklist,
    proofs: createVerificationProofs(emailCode),
    tokens: opaqueTokens,
    accessTokens: createAccessTokens(accessToken, configuration.accessTokens),
    pseudonyms: createPseudonyms(rateLimit),
    sealer: createMessageSealer(outbox),
    checks: [{ check: () => Promise.resolve(problems) }, blocklist],
    keyIds: rings.flatMap((ring) => ring.names),
    workerFingerprint: workerFingerprint(configuration, outbox),
  };
}
