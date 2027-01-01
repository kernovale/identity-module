import { constants, createHmac, createPublicKey, createSign, createVerify, generateKeyPairSync, randomUUID, sign as signRaw, type KeyObject } from "node:crypto";
import { compactVerify, importJWK, jwtVerify } from "jose";
import { beforeAll, describe, expect, it } from "vitest";
import { AccessTokens, createSigningKeyring, signingKeyFromPem, TOKEN_TYPE, type SigningKey } from "../src/access-token.ts";
import { KeyConfigurationError, type VersionedKey } from "../src/keyring.ts";

const NOW = new Date("2027-01-01T00:00:00Z");
const sec = Math.floor(+NOW / 1000);
const at = (s: number) => new Date(+NOW + s * 1000);
const POLICY = { issuer: "https://a.example.test", audience: "product-a", lifetimeSeconds: 300, clockToleranceSeconds: 5 };
const rsa = (bits = 2048): SigningKey => generateKeyPairSync("rsa", { modulusLength: bits });
const key = (id: string, k: SigningKey, extra: Partial<VersionedKey<SigningKey>> = {}): VersionedKey<SigningKey> => ({ id, state: "ACTIVE", key: k, ...extra });
const b64 = (v: unknown) => Buffer.from(typeof v === "string" ? v : JSON.stringify(v)).toString("base64url");

let k1: SigningKey; let k2: SigningKey; let foreign: SigningKey;
let tokens: AccessTokens;
beforeAll(() => {
  [k1, k2, foreign] = [rsa(), rsa(), rsa()];
  tokens = new AccessTokens(createSigningKeyring([key("k1", k1)]), POLICY);
});

const goodHeader = { alg: "RS256", typ: TOKEN_TYPE, kid: "k1" };
const goodClaims = () => ({ sub: randomUUID(), sid: randomUUID(), jti: randomUUID(), iss: POLICY.issuer, aud: POLICY.audience, iat: sec, exp: sec + 300 });
/** A correctly signed token for another algorithm, so only the allowlist can reject it. */
function forgeAs(alg: "PS256" | "RS384" | "RS512"): string {
  const input = `${b64({ ...goodHeader, alg })}.${b64(goodClaims())}`;
  const bits = alg.slice(2);
  const padding = alg === "PS256" ? { padding: constants.RSA_PKCS1_PSS_PADDING, saltLength: 32 } : {};
  return `${input}.${signRaw(`sha${bits}`, Buffer.from(input), { key: k1.privateKey!, ...padding }).toString("base64url")}`;
}
/** Signs arbitrary content with node:crypto, independent of the library under test. */
function forge(header: object, claims: object, signer: KeyObject = k1.privateKey!, hash = "RSA-SHA256"): string {
  const input = `${b64(header)}.${b64(claims)}`;
  return `${input}.${createSign(hash).update(input).sign(signer).toString("base64url")}`;
}
const outcome = async (token: string, now = NOW) => {
  const result = await tokens.verify(token, now);
  return result.ok ? "OK" : result.error;
};

describe("known vector", () => {
  it("verifies the RS256 example in RFC 7515, appendix A.2", async () => {
    const jwk = { kty: "RSA", e: "AQAB", n: "ofgWCuLjybRlzo0tZWJjNiuSfb4p4fAkd_wWJcyQoTbji9k0l8W26mPddxHmfHQp-Vaw-4qPCJrcS2mJPMEzP1Pt0Bm4d4QlL-yRT-SFd2lZS-pCgNMsD1W_YpRPEwOWvG6b32690r2jZ47soMZo9wGzjb_7OMg0LOL-bSf63kpaSHSXndS5z5rexMdbBYUsLA9e-KXBdQOS-UTo7WTBEMa2R2CapHg665xsmtdVMTBQY4uDZlxvb3qCo5ZwKh9kG4LT6_I5IhlJH7aGhyxXFvUK-DWNmoudF8NAco9_h9iaGNj8q2ethFkMLs91kzk2PAcDTW9gb54h4FRWyuXpoQ" };
    const jws = "eyJhbGciOiJSUzI1NiJ9.eyJpc3MiOiJqb2UiLA0KICJleHAiOjEzMDA4MTkzODAsDQogImh0dHA6Ly9leGFtcGxlLmNvbS9pc19yb290Ijp0cnVlfQ.cC4hiUPoj9Eetdgtv3hF80EGrhuB__dzERat0XF9g2VtQgr9PJbu3XOiZj5RZmh7AAuHIm4Bh-0Qc_lF5YKt_O8W2Fp5jujGbds9uJdbF9CUAr7t1dnZcAcQjbKBYNX4BAynRFdiuB--f_nZLgrnbyTyWzO75vRK5h6xBArLIARNPvkSjtQBMHlb1L07Qe7K0GarZRmB_eSN9383LcOLn6_dO--xi12jzDwusC-eOkHWEsqtFZESc6BfI7noOPqvhJ1phCnvWh6IeYI2w9QOYEUipUTI8np6LbgGY9Fs98rqVt5AXLIhWkWywlVmtVrBp0igcN_IoypGlUPQGe77Rw";
    const { protectedHeader } = await compactVerify(jws, await importJWK(jwk, "RS256"), { algorithms: ["RS256"] });
    expect(protectedHeader).toEqual({ alg: "RS256" });
  });
});

describe("signing", () => {
  it("issues exactly the specified header and claims, verifiable without jose", async () => {
    const [account, session] = [randomUUID(), randomUUID()];
    const token = await tokens.sign(account, session, at(86_400), NOW);
    const [h, p, s] = token.split(".") as [string, string, string];
    expect(JSON.parse(Buffer.from(h, "base64url").toString())).toEqual(goodHeader);
    expect(JSON.parse(Buffer.from(p, "base64url").toString())).toEqual({ sub: account, sid: session, iss: POLICY.issuer, aud: POLICY.audience, iat: sec, exp: sec + 300, jti: expect.any(String) });
    expect(createVerify("RSA-SHA256").update(`${h}.${p}`).verify(k1.publicKey, Buffer.from(s, "base64url"))).toBe(true);
    expect(await tokens.verify(token, NOW)).toMatchObject({ ok: true, claims: { accountId: account, sessionId: session } });
  });
  it("never outlives the absolute session deadline", async () => {
    const result = await tokens.verify(await tokens.sign(randomUUID(), randomUUID(), at(60), NOW), NOW);
    expect(result.ok && result.claims.expiresAt).toEqual(at(60));
    await expect(tokens.sign(randomUUID(), randomUUID(), NOW, NOW)).rejects.toThrow();
  });
});

describe("rejection", () => {
  it("accepts the unmodified baseline, so every rejection below has one cause", async () => {
    expect(await outcome(forge(goodHeader, goodClaims()))).toBe("OK");
  });

  it.each<[string, object]>([
    ["typ JWT", { ...goodHeader, typ: "JWT" }], ["typ at+jwt", { ...goodHeader, typ: "at+jwt" }], ["no typ", { alg: "RS256", kid: "k1" }],
    ["no kid", { alg: "RS256", typ: TOKEN_TYPE }], ["unknown kid", { ...goodHeader, kid: "k9" }], ["numeric kid", { ...goodHeader, kid: 1 }],
    ["prototype kid", { ...goodHeader, kid: "__proto__" }], ["crit", { ...goodHeader, crit: ["x"], x: 1 }],
    ["jku", { ...goodHeader, jku: "https://evil.example.test/jwks" }],
  ])("header: %s", async (_name, header) => {
    expect(await outcome(forge(header, goodClaims()))).toBe("INVALID");
  });

  it.each(["PS256", "RS384", "RS512"] as const)("alg %s, correctly signed with our key", async (alg) => {
    const token = forgeAs(alg);
    await expect(jwtVerify(token, k1.publicKey, { algorithms: [alg], currentDate: NOW })).resolves.toBeDefined();
    expect(await outcome(token)).toBe("INVALID");
  });

  it("refuses an oversized token even when it is authentic", async () => {
    // A long configured audience, so that only the size limit can object.
    const audience = "x".repeat(4096);
    const wide = new AccessTokens(createSigningKeyring([key("k1", k1)]), { ...POLICY, audience });
    expect((await wide.verify(forge(goodHeader, { ...goodClaims(), aud: audience }), NOW)).ok).toBe(false);
  });

  it("header: embedded jwk is never used as the key", async () => {
    const jwk = foreign.publicKey.export({ format: "jwk" });
    expect(await outcome(forge({ ...goodHeader, jwk }, goodClaims(), foreign.privateKey!))).toBe("INVALID");
  });

  it("alg none and HS256 keyed with the public key", async () => {
    const claims = b64(goodClaims());
    expect(await outcome(`${b64({ ...goodHeader, alg: "none" })}.${claims}.`)).toBe("INVALID");
    const input = `${b64({ ...goodHeader, alg: "HS256" })}.${claims}`;
    const pem = k1.publicKey.export({ type: "spki", format: "pem" });
    expect(await outcome(`${input}.${createHmac("sha256", pem).update(input).digest("base64url")}`)).toBe("INVALID");
  });

  it.each<[string, (c: ReturnType<typeof goodClaims>) => object]>([
    ["issuer", (c) => ({ ...c, iss: "https://b.example.test" })], ["audience", (c) => ({ ...c, aud: "product-b" })],
    ["audience list", (c) => ({ ...c, aud: [POLICY.audience, "product-b"] })],
    ...["sub", "sid", "jti", "iat", "exp", "iss", "aud"].map((name): [string, (c: object) => object] =>
      [`missing ${name}`, (c) => Object.fromEntries(Object.entries(c).filter(([k]) => k !== name))]),
    ["extra role claim", (c) => ({ ...c, roles: ["ADMIN"] })], ["non-UUID subject", (c) => ({ ...c, sub: "1" })],
    ["issued in the future", (c) => ({ ...c, iat: sec + 60, exp: sec + 200 })], ["lifetime above policy", (c) => ({ ...c, exp: sec + 301 })],
    ["string exp", (c) => ({ ...c, exp: String(sec + 300) })],
  ])("claims: %s", async (_name, change) => {
    expect(await outcome(forge(goodHeader, change(goodClaims())))).toBe("INVALID");
  });

  it("wrong key, changed payload, changed signature, garbage and oversize", async () => {
    const good = forge(goodHeader, goodClaims());
    const [h, , s] = good.split(".") as [string, string, string];
    expect(await outcome(forge(goodHeader, goodClaims(), foreign.privateKey!))).toBe("INVALID");
    expect(await outcome(`${h}.${b64(goodClaims())}.${s}`)).toBe("INVALID");
    expect(await outcome(`${good.slice(0, -8)}AAAAAAAA`)).toBe("INVALID");
    for (const junk of ["", "a.b.c", "..", `${good}.x`, "x".repeat(10_000)]) expect(await outcome(junk)).toBe("INVALID");
  });

  it("reports EXPIRED only for an authentic token, at the exact boundary", async () => {
    const good = forge(goodHeader, goodClaims());
    expect(await outcome(good, at(304))).toBe("OK"); // 5 s tolerance
    expect(await outcome(good, at(305))).toBe("EXPIRED");
    expect(await outcome(forge(goodHeader, goodClaims(), foreign.privateKey!), at(9999))).toBe("INVALID");
  });
});

describe("key rotation", () => {
  const ring = (...keys: VersionedKey<SigningKey>[]) => new AccessTokens(createSigningKeyring(keys), POLICY);
  const sign = (t: AccessTokens) => t.sign(randomUUID(), randomUUID(), at(86_400), NOW);
  const publicOnly = (k: SigningKey): SigningKey => ({ publicKey: createPublicKey(k.publicKey.export({ type: "spki", format: "pem" })) });

  it("distribute, switch, overlap, retire: no valid token is rejected on any replica", async () => {
    const end = at(400);
    const before = ring(key("k1", k1));
    const distributed = ring(key("k1", k1), key("k2", publicOnly(k2), { state: "VERIFICATION_ONLY", usableUntil: at(9999) }));
    const switched = ring(key("k2", k2), key("k1", publicOnly(k1), { state: "VERIFICATION_ONLY", usableUntil: end }));
    const old = await sign(before);
    const fresh = await sign(switched);
    for (const replica of [distributed, switched]) {
      for (const token of [old, fresh]) expect((await replica.verify(token, NOW)).ok).toBe(true);
    }
    expect((await before.verify(fresh, NOW)).ok).toBe(false); // why distribution must come first
    expect((await switched.verify(old, at(299))).ok).toBe(true);
    expect((await ring(key("k2", k2)).verify(old, NOW)).ok).toBe(false); // retired
  });

  it("ends the overlap at its deadline even for an unexpired token", async () => {
    const old = await sign(tokens);
    const switched = ring(key("k2", k2), key("k1", publicOnly(k1), { state: "VERIFICATION_ONLY", usableUntil: at(100) }));
    expect((await switched.verify(old, at(99))).ok).toBe(true);
    expect((await switched.verify(old, at(100))).ok).toBe(false);
  });

  it("rejects a revoked key at once", async () => {
    const old = await sign(tokens);
    expect(await ring(key("k2", k2), key("k1", publicOnly(k1), { state: "REVOKED" })).verify(old, NOW)).toEqual({ ok: false, error: "INVALID" });
  });

  it.each<[string, () => VersionedKey<SigningKey>[]]>([
    ["no active key", () => [key("k1", k1, { state: "REVOKED" })]], ["two active keys", () => [key("k1", k1), key("k2", k2)]],
    ["duplicate id", () => [key("k1", k1), key("k1", k2, { state: "REVOKED" })]], ["same material twice", () => [key("k1", k1), key("k2", k1, { state: "REVOKED" })]],
    ["overlap without end", () => [key("k1", k1), key("k2", k2, { state: "VERIFICATION_ONLY" })]], ["active key without private part", () => [key("k1", publicOnly(k1))]],
    ["unknown state", () => [key("k1", k1), key("k2", k2, { state: "RETIRED" as "REVOKED" })]],
    ["invalid end date", () => [key("k1", k1), key("k2", k2, { state: "VERIFICATION_ONLY", usableUntil: new Date(NaN) })]],
    ["end date on the active key", () => [key("k1", k1, { usableUntil: at(1) })]],
    ["mismatched pair", () => [key("k1", { privateKey: k1.privateKey!, publicKey: k2.publicKey })]],
    ["malformed key id", () => [key("k 1", k1)]],
    ["exponent 3", () => [key("k1", generateKeyPairSync("rsa", { modulusLength: 2048, publicExponent: 3 }))]],
    ["1024-bit RSA", () => [key("k1", rsa(1024))]], ["EC key", () => [key("k1", generateKeyPairSync("ec", { namedCurve: "P-256" }))]],
    ["RSA-PSS key", () => [key("k1", generateKeyPairSync("rsa-pss", { modulusLength: 2048 }))]],
  ])("refuses to start with %s", (_name, keys) => {
    expect(() => createSigningKeyring(keys())).toThrow(KeyConfigurationError);
  });

  it.each([{ lifetimeSeconds: NaN }, { lifetimeSeconds: 0 }, { lifetimeSeconds: 86_400 }, { clockToleranceSeconds: NaN }, { clockToleranceSeconds: 600 }, { issuer: "" }, { audience: "" }])(
    "refuses to start with policy %j", (bad) => {
      expect(() => new AccessTokens(createSigningKeyring([key("k1", k1)]), { ...POLICY, ...bad })).toThrow(KeyConfigurationError);
    });

  it("loads a PEM key and surfaces provider failures instead of calling them invalid tokens", async () => {
    const pem = k1.privateKey!.export({ type: "pkcs8", format: "pem" }) as string;
    expect((await ring(key("k1", signingKeyFromPem(pem))).verify(await sign(tokens), NOW)).ok).toBe(true);
    const broken = createSigningKeyring([key("k1", k1)]);
    broken.find = () => { throw new Error("key provider down"); };
    await expect(new AccessTokens(broken, POLICY).verify(await sign(tokens), NOW)).rejects.toThrow("key provider down");
  });
});
