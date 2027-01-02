// EXPERIMENTAL candidate for SP-005. A valid token is necessary, never sufficient:
// SES-001 also requires the PostgreSQL session check.
import { createPrivateKey, createPublicKey, randomUUID, sign, verify, type KeyObject } from "node:crypto";
import { errors, jwtVerify, SignJWT } from "jose";
import { KeyConfigurationError, Keyring, type VersionedKey } from "./keyring.ts";

export const TOKEN_TYPE = "identity-access+jwt";
export interface SigningKey { readonly privateKey?: KeyObject; readonly publicKey: KeyObject }
export interface AccessTokenPolicy { readonly issuer: string; readonly audience: string; readonly lifetimeSeconds: number; readonly clockToleranceSeconds: number }
export interface AccessClaims { readonly accountId: string; readonly sessionId: string; readonly tokenId: string; readonly expiresAt: Date }
export type VerifyResult = { readonly ok: true; readonly claims: AccessClaims } | { readonly ok: false; readonly error: "EXPIRED" | "INVALID" };

export function signingKeyFromPem(pem: string): SigningKey {
  const privateKey = createPrivateKey(pem);
  return { privateKey, publicKey: createPublicKey(privateKey) };
}

const isP256 = (key: KeyObject): boolean => key.asymmetricKeyType === "ec" && key.asymmetricKeyDetails?.namedCurve === "prime256v1";

export function createSigningKeyring(keys: readonly VersionedKey<SigningKey>[]): Keyring<SigningKey> {
  for (const { id, key } of keys) {
    if (key.publicKey.type !== "public" || !isP256(key.publicKey) || (key.privateKey && (key.privateKey.type !== "private" || !isP256(key.privateKey)))) {
      throw new KeyConfigurationError(`${id}: ES256 needs an EC key on the curve P-256`);
    }
  }
  const ring = new Keyring("jwt-signing", keys, (key) => key.publicKey, "BOUNDED");
  const { privateKey, publicKey } = ring.active.key;
  if (!privateKey) throw new KeyConfigurationError("the active signing key has no private part");
  const probe = Buffer.from("startup check");
  if (!verify("sha256", probe, publicKey, sign("sha256", probe, privateKey))) throw new KeyConfigurationError("the active signing key pair does not match");
  // The Host gives only the active key a private part, so that a retired one cannot sign by mistake.
  if (keys.some(({ state, key }) => state !== "ACTIVE" && key.privateKey)) throw new KeyConfigurationError("only the active signing key may have a private part");
  return ring;
}

const UUID_V4 = /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/;
const CLAIMS = ["aud", "exp", "iat", "iss", "jti", "sid", "sub"].join();
const HEADERS = ["alg", "kid", "typ"].join();
class UnknownKey extends Error {}
/** A5: an HTTPS URL without query or fragment. */
const isIssuer = (text: string): boolean => { const url = URL.parse(text); return url?.protocol === "https:" && !/[?#]/.test(text) && !url.username && !url.password; };

export class AccessTokens {
  readonly #ring: Keyring<SigningKey>;
  readonly #policy: AccessTokenPolicy;
  constructor(ring: Keyring<SigningKey>, policy: AccessTokenPolicy) {
    const { issuer, audience, lifetimeSeconds: life, clockToleranceSeconds: skew } = policy;
    if (!isIssuer(issuer) || !audience || !Number.isInteger(life) || life < 60 || life > 600 || !Number.isInteger(skew) || skew < 0 || skew > 60) {
      throw new KeyConfigurationError("invalid access token policy");
    }
    this.#ring = ring;
    this.#policy = policy;
  }

  /** Never outlives the session's absolute deadline. */
  async sign(accountId: string, sessionId: string, absoluteExpiry: Date, now: Date): Promise<string> {
    const issued = Math.floor(+now / 1000);
    const expires = Math.min(issued + this.#policy.lifetimeSeconds, Math.floor(+absoluteExpiry / 1000));
    if (expires <= issued) throw new Error("session already expired");
    const { id, key } = this.#ring.active;
    return new SignJWT({ sid: sessionId })
      .setProtectedHeader({ alg: "ES256", typ: TOKEN_TYPE, kid: id })
      .setSubject(accountId).setIssuer(this.#policy.issuer).setAudience(this.#policy.audience)
      .setJti(randomUUID()).setIssuedAt(issued).setExpirationTime(expires).sign(key.privateKey!);
  }

  async verify(token: string, now: Date): Promise<VerifyResult> {
    const invalid = { ok: false, error: "INVALID" } as const;
    if (token.length > 4096) return invalid;
    try {
      const { payload, protectedHeader } = await jwtVerify(token, ({ kid }) => {
        const key = typeof kid === "string" ? this.#ring.find(kid, now) : undefined;
        if (!key) throw new UnknownKey();
        return key.publicKey;
      }, {
        algorithms: ["ES256"], typ: TOKEN_TYPE, issuer: this.#policy.issuer, audience: this.#policy.audience, currentDate: now,
        clockTolerance: this.#policy.clockToleranceSeconds, requiredClaims: ["sub", "sid", "jti", "iat", "exp", "iss", "aud"],
      });
      // Exact shape: extra claims or headers mean the token is not one of ours.
      if (Object.keys(payload).sort().join() !== CLAIMS || Object.keys(protectedHeader).sort().join() !== HEADERS) return invalid;
      const { sub, sid, jti, iat, exp, aud } = payload;
      if (typeof aud !== "string" || typeof iat !== "number" || typeof exp !== "number") return invalid;
      if (![sub, sid, jti].every((v) => typeof v === "string" && UUID_V4.test(v))) return invalid;
      if (iat > +now / 1000 + this.#policy.clockToleranceSeconds || exp <= iat || exp - iat > this.#policy.lifetimeSeconds) return invalid;
      return { ok: true, claims: { accountId: sub as string, sessionId: sid as string, tokenId: jti as string, expiresAt: new Date(exp * 1000) } };
    } catch (error) {
      // jose checks the signature before the claims, so EXPIRED implies authentic.
      if (error instanceof errors.JWTExpired) return { ok: false, error: "EXPIRED" };
      if (error instanceof errors.JOSEError || error instanceof UnknownKey) return invalid;
      throw error; // infrastructure failure: the caller answers 503, not 401
    }
  }
}
