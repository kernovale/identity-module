import { hash, randomUUID } from "node:crypto";
import type { ConfigurationProblem, IdentityConfiguration, IdentityPorts, PasswordBlocklist, StartupCheck } from "@kernovale/identity-core";
import { addresses } from "./addresses.js";
import { createPasswordBlocklist } from "./blocklist.js";
import { createPasswordHasher } from "./hashing.js";
import { keyProblems, Keyring, type KeyDefinition } from "./keys.js";
import { createPseudonyms, createVerificationProofs } from "./proofs.js";
import { createMessageSealer, LONGEST_CONFIRMATION_PAGE } from "./sealer.js";

export interface IdentityKeys {
  /** Encrypts waiting emails. The worker needs the same keys. */
  readonly outbox: readonly KeyDefinition[];
  /** Turns IP and email addresses into pseudonyms for rate limits. */
  readonly rateLimit: readonly KeyDefinition[];
  /** Only for `OTP` mode, and required there. */
  readonly emailCode?: readonly KeyDefinition[];
}
export interface NodeSecurityOptions {
  readonly keys: IdentityKeys;
  /** Replaces the built-in list. */
  readonly blocklist?: PasswordBlocklist & StartupCheck;
}
export type NodeSecurity = Pick<IdentityPorts, "runtime" | "addresses" | "hasher" | "blocklist" | "proofs" | "pseudonyms" | "sealer" | "checks" | "keyIds">;

/** Everything that identity-core needs from Node.js. Call it inside the port factory of `createIdentity`. */
export function createNodeSecurity(configuration: IdentityConfiguration, { keys, blocklist = createPasswordBlocklist() }: NodeSecurityOptions): NodeSecurity {
  const { mode, confirmationPage } = configuration.verification;
  const given = keys as Partial<Record<keyof IdentityKeys, unknown>> | undefined;
  const outbox = new Keyring("outbox-payload", "keys.outbox", given?.outbox);
  const rateLimit = new Keyring("rate-limit-identifier", "keys.rateLimit", given?.rateLimit);
  const emailCode = mode === "OTP" || given?.emailCode !== undefined ? new Keyring("email-code", "keys.emailCode", given?.emailCode) : undefined;
  const rings = [outbox, rateLimit, ...(emailCode ? [emailCode] : [])];
  const problems: readonly ConfigurationProblem[] = [
    ...keyProblems(rings),
    ...(confirmationPage !== null && Buffer.byteLength(confirmationPage) > LONGEST_CONFIRMATION_PAGE ? [{ path: "verification.confirmationPage", reason: "OUT_OF_RANGE" } as const] : []),
  ];
  return {
    runtime: { uuid: () => randomUUID(), sha256: (text) => hash("sha256", text, "hex") },
    addresses,
    hasher: createPasswordHasher(configuration.hashing),
    blocklist,
    proofs: createVerificationProofs(emailCode),
    pseudonyms: createPseudonyms(rateLimit),
    sealer: createMessageSealer(outbox),
    checks: [{ check: () => Promise.resolve(problems) }, blocklist],
    keyIds: rings.flatMap((ring) => ring.names),
  };
}
