import { createHash, randomBytes, randomInt } from "node:crypto";
import { IdentityUnavailableError, type OpaqueTokens, type Pseudonyms, type VerificationProofs } from "@kernovale/identity-core";
import type { Keyring } from "./keys.js";

const sha256 = (text: string) => createHash("sha256").update(text, "ascii").digest();
// 32 bytes in base64url. The last character carries only four bits, so each secret has exactly one form.
const SECRET = /^[A-Za-z0-9_-]{42}[AEIMQUYcgkosw048]$/;

export const opaqueTokens: OpaqueTokens = {
  issue() {
    const secret = randomBytes(32).toString("base64url");
    return { secret, digest: sha256(secret) };
  },
  digest: (secret) => (SECRET.test(secret) ? sha256(secret) : undefined),
};

/** `codes` is undefined when the deployment uses links. */
export function createVerificationProofs(codes: Keyring | undefined): VerificationProofs {
  return {
    issueLink: () => ({ ...opaqueTokens.issue(), keyId: null }),
    issueCode(proofId) {
      if (!codes) throw new IdentityUnavailableError("KEY_UNAVAILABLE");
      const secret = String(randomInt(1_000_000)).padStart(6, "0");
      const { id, key } = codes.active;
      return { secret, digest: codes.digest(key, proofId, secret), keyId: id };
    },
    linkDigest: (secret) => opaqueTokens.digest(secret),
    codeMatches({ digest, keyId }, proofId, code) {
      const key = keyId === null ? undefined : codes?.find(keyId);
      // Our outage, not a wrong code: it must not use up an attempt.
      if (!codes || !key) throw new IdentityUnavailableError("KEY_UNAVAILABLE");
      return codes.matches(digest, key, proofId, code);
    },
  };
}

/** The key ID is not stored: after a rotation every limit starts once from zero (SP-005). */
export const createPseudonyms = (ring: Keyring): Pseudonyms => ({ digest: (scope, identifier) => ring.digest(ring.active.key, scope, identifier) });
