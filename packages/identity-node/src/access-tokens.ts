import { randomUUID } from "node:crypto";
import { IdentityUnavailableError, type AccessTokens, type IdentityConfiguration } from "@kernovale/identity-core";
import { errors, jwtVerify, SignJWT } from "jose";
import type { SigningKeyring } from "./signing-keys.js";

const TYPE = "identity-access+jwt";
const LONGEST_TOKEN = 4096;
/** Decoders skip spaces and line breaks. This does not make the text unique: ECDSA allows a second signature, so never use a token or its hash as an identifier. */
const FORM = /^[\w-]+\.[\w-]+\.[\w-]{86}$/;
/** The longest that a Host may choose. Not its current choice, or shortening it would refuse tokens that were issued a moment ago. */
const LONGEST_LIFETIME = 600;
const UUID_V4 = /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/;
const CLAIMS = ["aud", "exp", "iat", "iss", "jti", "sid", "sub"].join();
const HEADERS = ["alg", "kid", "typ"].join();
const isId = (value: unknown): value is string => typeof value === "string" && UUID_V4.test(value);
const isTime = (value: unknown): value is number => typeof value === "number" && Number.isSafeInteger(value) && value > 0;
class UnknownKeyError extends Error { override readonly name = "UnknownKeyError"; }

/** SES-001: ES256 and nothing else. The algorithm comes from here and never from the token. */
export function createAccessTokens(ring: SigningKeyring, { issuer, audience }: IdentityConfiguration["accessTokens"]): AccessTokens {
  return {
    async issue({ accountId, sessionId }, issuedAt, expiresAt) {
      const { id, privateKey } = ring.active;
      try {
        return await new SignJWT({ sid: sessionId })
          .setProtectedHeader({ alg: "ES256", typ: TYPE, kid: id })
          .setSubject(accountId).setIssuer(issuer).setAudience(audience).setJti(randomUUID())
          .setIssuedAt(issuedAt.getTime() / 1000).setExpirationTime(expiresAt.getTime() / 1000).sign(privateKey);
      } catch (cause) {
        throw new IdentityUnavailableError("KEY_UNAVAILABLE", { cause });
      }
    },

    async verify(token) {
      if (token.length > LONGEST_TOKEN || !FORM.test(token)) return undefined;
      let keyUsableUntil: Date | null = null;
      try {
        const { payload, protectedHeader } = await jwtVerify(token, ({ kid }) => {
          const key = typeof kid === "string" ? ring.find(kid) : undefined;
          if (!key) throw new UnknownKeyError();
          keyUsableUntil = key.usableUntil;
          return key.publicKey;
        }, {
          algorithms: ["ES256"], typ: TYPE, issuer, audience, requiredClaims: ["sub", "sid", "jti", "iat", "exp", "iss", "aud"],
          // Switches the time checks of the library off. This server has no right to judge them, its clock can be wrong.
          currentDate: new Date(0),
        });
        // Anything more than the exact form means that it is not ours.
        if (Object.keys(payload).sort().join() !== CLAIMS || Object.keys(protectedHeader).sort().join() !== HEADERS) return undefined;
        const { sub, sid, jti, iat, exp, aud } = payload;
        if (typeof aud !== "string" || !isId(sub) || !isId(sid) || !isId(jti) || !isTime(iat) || !isTime(exp) || exp <= iat || exp - iat > LONGEST_LIFETIME) return undefined;
        return { accountId: sub, sessionId: sid, issuedAt: new Date(iat * 1000), expiresAt: new Date(exp * 1000), keyUsableUntil };
      } catch (cause) {
        if (cause instanceof errors.JOSEError || cause instanceof UnknownKeyError) return undefined;
        // Our fault and not that of the token: 503, or every user would be signed out.
        throw new IdentityUnavailableError("KEY_UNAVAILABLE", { cause });
      }
    },
  };
}
