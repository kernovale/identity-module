import { constants, createECDH, createHmac, createPrivateKey, createPublicKey, generateKeyPairSync, randomUUID, sign as signRaw, verify as verifyRaw, type KeyObject } from "node:crypto";
import { inspect } from "node:util";
import { compactVerify, importJWK, jwtVerify } from "jose";
import { describe, expect, it } from "vitest";
import { createAccessTokens } from "../src/access-tokens.js";
import { keyProblems, Keyring } from "../src/keys.js";
import { signingKeyCheckValue, SigningKeyring, type SigningKeyDefinition } from "../src/signing-keys.js";
import { newKey, newPair, newSigningKey } from "./support.js";

const ISSUED = Date.parse("2027-01-01T00:00:00Z") / 1000;
const time = (seconds: number) => new Date((ISSUED + seconds) * 1000);
const POLICY = { issuer: "https://a.example.test", audience: "product-a", lifetimeSeconds: 300 };
const unavailable = { name: "IdentityUnavailableError", reason: "KEY_UNAVAILABLE" };
const [one, two, foreign] = [newPair(), newPair(), newPair()];
const ring = (...keys: unknown[]) => new SigningKeyring(keys);
const older = (id: string, pair: { publicKey: string }, more: object = {}): SigningKeyDefinition =>
  ({ id, state: "VERIFICATION_ONLY", key: pair.publicKey, check: signingKeyCheckValue(pair.publicKey), usableUntil: time(9999), ...more });
const revoked = (id: string, { publicKey }: { publicKey: string }) => ({ id, state: "REVOKED", key: publicKey, check: signingKeyCheckValue(publicKey) });
const first = newSigningKey("k1", one);
const tokensOf = (...keys: unknown[]) => createAccessTokens(ring(...keys), POLICY);
const tokens = tokensOf(first);
const issue = (from = tokens, subject = { accountId: randomUUID(), sessionId: randomUUID() }) => from.issue(subject, time(0), time(300));

const b64 = (value: unknown) => Buffer.from(JSON.stringify(value)).toString("base64url");
const HEADER = { alg: "ES256", typ: "identity-access+jwt", kid: "k1" };
const claims = () => ({ sub: randomUUID(), sid: randomUUID(), jti: randomUUID(), iss: POLICY.issuer, aud: POLICY.audience, iat: ISSUED, exp: ISSUED + 300 });
/** Signs anything with node:crypto and without the library under test. */
function forge(header: object, body: object, signer: KeyObject = createPrivateKey(one.privateKey), dsaEncoding: "ieee-p1363" | "der" = "ieee-p1363"): string {
  const input = `${b64(header)}.${b64(body)}`;
  return `${input}.${signRaw("sha256", Buffer.from(input), { key: signer, dsaEncoding }).toString("base64url")}`;
}
/** A ring that returns a key which the real one refuses. Shows that the token check stops it as well. */
function tokensWith(publicKey: KeyObject) {
  const broken = ring(first);
  broken.find = () => ({ publicKey, usableUntil: null });
  return createAccessTokens(broken, POLICY);
}

it("verifies the ES256 example of RFC 7515, appendix A.3, and refuses it after a change", async () => {
  const jwk = { kty: "EC", crv: "P-256", x: "f83OJ3D2xF1Bg8vub9tLe1gHMzV76e8Tus9uPHvRVEU", y: "x_FEzRu9m36HLN_tue659LNpXW6pCyStikYjKIWI5a0" };
  const jws = "eyJhbGciOiJFUzI1NiJ9.eyJpc3MiOiJqb2UiLA0KICJleHAiOjEzMDA4MTkzODAsDQogImh0dHA6Ly9leGFtcGxlLmNvbS9pc19yb290Ijp0cnVlfQ.DtEhU3ljbEg8L38VWAfUAqOyKAM6-Xx-F4GawxaepmXFCgfTjDxw5djxLa8ISlSApmWQxfKTUJqPP3-Kg6NU1Q";
  const check = async (text: string) => compactVerify(text, await importJWK(jwk, "ES256"), { algorithms: ["ES256"] });
  expect((await check(jws)).protectedHeader).toEqual({ alg: "ES256" });
  await expect(check(jws.replace(".DtEh", ".DtEi"))).rejects.toThrow();
});

describe("issuing", () => {
  it("writes exactly the specified header and claims, which node:crypto can verify", async () => {
    const subject = { accountId: randomUUID(), sessionId: randomUUID() };
    const token = await issue(tokens, subject);
    const [header = "", body = "", signature = ""] = token.split(".");
    const read = (part: string) => JSON.parse(Buffer.from(part, "base64url").toString()) as unknown;
    expect(read(header)).toEqual(HEADER);
    expect(read(body)).toEqual({ sub: subject.accountId, sid: subject.sessionId, iss: POLICY.issuer, aud: POLICY.audience, iat: ISSUED, exp: ISSUED + 300, jti: expect.any(String) as string });
    expect(verifyRaw("sha256", Buffer.from(`${header}.${body}`), { key: one.publicKey, dsaEncoding: "ieee-p1363" }, Buffer.from(signature, "base64url"))).toBe(true);
    expect(await tokens.verify(token)).toEqual({ ...subject, issuedAt: time(0), expiresAt: time(300), keyUsableUntil: null });
  });
  it("gives each token its own ID", async () => {
    const subject = { accountId: randomUUID(), sessionId: randomUUID() };
    // Not the texts, which always differ because of their signature.
    const ids = await Promise.all([1, 2, 3].map(async () => (JSON.parse(Buffer.from((await issue(tokens, subject)).split(".")[1] ?? "", "base64url").toString()) as { jti: string }).jti));
    expect(new Set(ids).size).toBe(3);
  });
  it("fails as an outage when the key cannot sign", async () => {
    const broken = ring(first);
    Object.defineProperty(broken, "active", { value: { id: "k1", privateKey: createPublicKey(one.publicKey) } });
    await expect(issue(createAccessTokens(broken, POLICY))).rejects.toMatchObject(unavailable);
  });
  it("fails as an outage without a key", async () => { await expect(issue(tokensOf())).rejects.toMatchObject(unavailable); });
});

describe("refusing", () => {
  const refused = async (token: string) => { expect(await tokens.verify(token)).toBeUndefined(); };
  it("accepts the unchanged form, so each refusal below has one cause", async () => { expect(await tokens.verify(forge(HEADER, claims()))).toBeDefined(); });

  it.each<[string, object]>([
    ["typ JWT", { ...HEADER, typ: "JWT" }], ["typ at+jwt", { ...HEADER, typ: "at+jwt" }], ["no typ", { alg: "ES256", kid: "k1" }],
    ["no kid", { alg: "ES256", typ: HEADER.typ }], ["an unknown kid", { ...HEADER, kid: "k9" }], ["a number as kid", { ...HEADER, kid: 1 }], ["__proto__ as kid", { ...HEADER, kid: "__proto__" }],
    ["crit", { ...HEADER, crit: ["x"], x: 1 }], ["jku", { ...HEADER, jku: "https://evil.example.test/jwks" }], ["typ with a prefix", { ...HEADER, typ: "application/identity-access+jwt+x" }],
  ])("header: %s", (_name, header) => refused(forge(header, claims())));

  it("a key inside the token", () => refused(forge({ ...HEADER, jwk: createPublicKey(foreign.publicKey).export({ format: "jwk" }) }, claims(), createPrivateKey(foreign.privateKey))));

  it.each(["RS256", "PS256", "ES384", "ES512", "EdDSA"])("%s, correctly signed with a key of that type", async (alg) => {
    const pair = alg === "EdDSA" ? generateKeyPairSync("ed25519") : alg.startsWith("ES") ? generateKeyPairSync("ec", { namedCurve: alg === "ES384" ? "P-384" : "P-521" }) : generateKeyPairSync("rsa", { modulusLength: 2048 });
    const input = `${b64({ ...HEADER, alg })}.${b64(claims())}`;
    const padding = alg === "PS256" ? { padding: constants.RSA_PKCS1_PSS_PADDING, saltLength: 32 } : {};
    const token = `${input}.${signRaw(alg === "EdDSA" ? null : `sha${alg.slice(2)}`, Buffer.from(input), { key: pair.privateKey, dsaEncoding: "ieee-p1363", ...padding }).toString("base64url")}`;
    await expect(jwtVerify(token, pair.publicKey, { algorithms: [alg], currentDate: time(0) })).resolves.toBeDefined();
    await refused(token);
    expect(await tokensWith(pair.publicKey).verify(token)).toBeUndefined();
  });
  it("ES256 on another curve, also if a broken ring held such a key", async () => {
    const pair = generateKeyPairSync("ec", { namedCurve: "P-384" });
    await expect(tokensWith(pair.publicKey).verify(forge(HEADER, claims(), pair.privateKey)).catch(() => undefined)).resolves.toBeUndefined();
  });
  it("no algorithm, and HS256 with the public key as secret", async () => {
    await refused(`${b64({ ...HEADER, alg: "none" })}.${b64(claims())}.`);
    const input = `${b64({ ...HEADER, alg: "HS256" })}.${b64(claims())}`;
    await refused(`${input}.${createHmac("sha256", one.publicKey).update(input).digest("base64url")}`);
  });
  it("signatures in DER form, of zeros and of a wrong length", async () => {
    await refused(forge(HEADER, claims(), undefined, "der"));
    for (const size of [0, 63, 64, 65, 128]) await refused(`${b64(HEADER)}.${b64(claims())}.${Buffer.alloc(size).toString("base64url")}`);
  });

  it.each<[string, (given: ReturnType<typeof claims>) => object]>([
    ["another issuer", (c) => ({ ...c, iss: "https://b.example.test" })], ["another audience", (c) => ({ ...c, aud: "product-b" })],
    ["a list of audiences", (c) => ({ ...c, aud: [POLICY.audience, "product-b"] })], ["our audience in a list", (c) => ({ ...c, aud: [POLICY.audience] })],
    ...["sub", "sid", "jti", "iat", "exp", "iss", "aud"].map((name): [string, (c: object) => object] => [`no ${name}`, (c) => Object.fromEntries(Object.entries(c).filter(([key]) => key !== name))]),
    ["a role", (c) => ({ ...c, roles: ["ADMIN"] })], ["nbf", (c) => ({ ...c, nbf: ISSUED })],
    ["an account that is no UUID", (c) => ({ ...c, sub: "1" })], ["a session that is no UUID", (c) => ({ ...c, sid: "1" })], ["an ID that is no UUID", (c) => ({ ...c, jti: "1" })], ["a UUID of version 7", (c) => ({ ...c, sid: c.sid.replace(/^(.{14})4/, "$17") })],
    ["a lifetime over ten minutes", (c) => ({ ...c, exp: ISSUED + 601 })], ["an end at its start", (c) => ({ ...c, exp: ISSUED })],
    ["a text as exp", (c) => ({ ...c, exp: String(ISSUED + 300) })], ["half a second as exp", (c) => ({ ...c, exp: ISSUED + 1.5 })], ["a negative iat", (c) => ({ ...c, iat: -10, exp: 10 })],
  ])("claims: %s", (_name, change) => refused(forge(HEADER, change(claims()))));

  it("the key of somebody else, a changed body, a changed signature, and garbage", async () => {
    const good = forge(HEADER, claims());
    const [header = "", , signature = ""] = good.split(".");
    await refused(forge(HEADER, claims(), createPrivateKey(foreign.privateKey)));
    await refused(`${header}.${b64(claims())}.${signature}`);
    await refused(`${good.slice(0, -8)}AAAAAAAA`);
    for (const junk of ["", "a.b.c", "..", `${good}.x`, `${good} `, "x".repeat(10_000)]) await refused(junk);
  });
  it("an authentic token that is too long", async () => {
    const audience = "x".repeat(4096);
    expect(await createAccessTokens(ring(first), { ...POLICY, audience }).verify(forge(HEADER, { ...claims(), aud: audience }))).toBeUndefined();
  });
  it("a token of another deployment with the same key", async () => {
    for (const other of [{ ...POLICY, issuer: "https://b.example.test" }, { ...POLICY, audience: "product-b" }]) expect(await createAccessTokens(ring(first), other).verify(await issue())).toBeUndefined();
  });
});

it("leaves every time to the caller, because only the database may judge it", async () => {
  for (const shift of [-1_000_000_000, 1_000_000_000]) expect(await tokens.verify(forge(HEADER, { ...claims(), iat: ISSUED + shift, exp: ISSUED + shift + 300 }))).toMatchObject({ expiresAt: time(shift + 300) });
});
it("accepts the longest lifetime that any setting allows, so that a shorter setting refuses no token that is out", async () => {
  expect(await tokens.verify(forge(HEADER, { ...claims(), exp: ISSUED + 600 }))).toBeDefined();
});
it("reports a broken key as an outage and never as a wrong token", async () => {
  const broken = ring(first);
  broken.find = () => { throw new Error("key provider down"); };
  await expect(createAccessTokens(broken, POLICY).verify(await issue())).rejects.toMatchObject(unavailable);
});

describe("rotation", () => {
  it("distribute, switch, overlap, retire: no valid token is refused on any replica", async () => {
    const before = tokensOf(first);
    const distributed = tokensOf(first, older("k2", two));
    const switched = tokensOf(newSigningKey("k2", two), older("k1", one));
    const [old, fresh] = [await issue(before), await issue(switched)];
    for (const replica of [distributed, switched]) for (const token of [old, fresh]) expect(await replica.verify(token)).toBeDefined();
    expect(await before.verify(fresh)).toBeUndefined(); // why the new key must be distributed first
    expect(await tokensOf(newSigningKey("k2", two)).verify(old)).toBeUndefined(); // retired
  });
  it("passes on when the old key ends, and refuses a revoked key at once", async () => {
    const old = await issue();
    expect(await tokensOf(newSigningKey("k2", two), older("k1", one, { usableUntil: time(100) })).verify(old)).toMatchObject({ keyUsableUntil: time(100) });
    expect(await tokensOf(newSigningKey("k2", two), revoked("k1", one)).verify(old)).toBeUndefined();
  });
});

describe("signing keys", () => {
  const at = (index: number, field: string, reason: string) => ({ path: `keys.accessToken[${String(index)}].${field}`, reason });
  const none = { path: "keys.accessToken", reason: "INVALID" };
  const pkcs8 = (type: "ed25519" | "rsa") => (type === "rsa" ? generateKeyPairSync("rsa", { modulusLength: 2048 }) : generateKeyPairSync("ed25519")).privateKey.export({ type: "pkcs8", format: "pem" });
  /** The private key of one pair with the public key of another, which Node.js accepts without a word. */
  const mismatched = () => {
    const mixed = Buffer.from(createPrivateKey(one.privateKey).export({ type: "pkcs8", format: "der" }));
    const point = createPublicKey(two.publicKey).export({ type: "spki", format: "der" }).subarray(-64);
    point.copy(mixed, mixed.length - 64);
    return `-----BEGIN PRIVATE KEY-----\n${mixed.toString("base64")}\n-----END PRIVATE KEY-----\n`;
  };
  it.each<[string, unknown, object[]]>([
    ["no ring", undefined, [{ path: "keys.accessToken", reason: "MISSING" }]], ["an empty ring", [], [{ path: "keys.accessToken", reason: "MISSING" }]], ["a text", "secret", [none]],
    ["null instead of a key", [null], [at(0, "id", "INVALID"), at(0, "state", "INVALID"), at(0, "key", "INVALID"), none]],
    ["no active key", [older("k1", one)], [none]], ["two active keys", [first, newSigningKey("k2", two)], [none]],
    ["an ID twice", [first, older("k1", two)], [at(1, "id", "DUPLICATE")]], ["a pair twice", [first, revoked("k2", one)], [at(1, "key", "DUPLICATE")]],
    ["an invalid ID", [{ ...first, id: "k 1" }], [at(0, "id", "INVALID"), none]], ["an unknown state", [{ ...first, state: "RETIRED" }], [at(0, "state", "INVALID"), at(0, "key", "INVALID"), none]],
    ["an unknown field", [{ ...first, alg: "ES256" }], [at(0, "alg", "UNKNOWN_FIELD")]],
    ["an overlap without an end", [first, older("k2", two, { usableUntil: undefined })], [at(1, "usableUntil", "MISSING")]], ["an end that is no date", [first, older("k2", two, { usableUntil: new Date(NaN) })], [at(1, "usableUntil", "INVALID")]],
    ["an end as text", [first, older("k2", two, { usableUntil: "2027-01-01" })], [at(1, "usableUntil", "INVALID")]], ["an end on the active key", [{ ...first, usableUntil: time(1) }], [at(0, "usableUntil", "INVALID")]], ["an end on a revoked key", [first, { ...revoked("k2", two), usableUntil: time(1) }], [at(1, "usableUntil", "INVALID")]],
    ["an active key without its private half", [{ ...first, key: one.publicKey }], [at(0, "key", "INVALID"), none]], ["a private half on an older key", [first, older("k2", two, { key: two.privateKey })], [at(1, "key", "INVALID")]], ["a private half on a revoked key", [first, { ...revoked("k2", two), key: two.privateKey }], [at(1, "key", "INVALID")]],
    ["a pair that does not match", [{ ...first, key: mismatched() }], [at(0, "key", "INVALID"), none]], ["another key than expected", [{ ...first, key: two.privateKey }], [at(0, "check", "INVALID")]], ["no check value", [{ id: "k1", state: "ACTIVE", key: one.privateKey }], [at(0, "check", "INVALID")]],
    ["RSA", [{ ...first, key: pkcs8("rsa") }], [at(0, "key", "INVALID"), none]], ["Ed25519", [{ ...first, key: pkcs8("ed25519") }], [at(0, "key", "INVALID"), none]],
    ["P-384", [{ ...first, key: newPair("P-384").privateKey }], [at(0, "key", "INVALID"), none]], ["secp256k1", [{ ...first, key: newPair("secp256k1").privateKey }], [at(0, "key", "INVALID"), none]],
    ["two keys in one text", [{ ...first, key: one.privateKey + two.privateKey }], [at(0, "key", "INVALID"), none]], ["a broken text", [{ ...first, key: one.privateKey.replace(/\n./, "\n!") }], [at(0, "key", "INVALID"), none]],
  ])("refuse %s, and then hold no key", (_name, definitions, problems) => {
    const refused = new SigningKeyring(definitions);
    expect(refused.problems).toEqual(problems);
    expect(() => refused.active).toThrow(expect.objectContaining(unavailable) as Error);
    expect(refused.find("k1")).toBeUndefined();
  });
  it("refuse a secret that another purpose uses, in either order", () => {
    const secret = Buffer.from(createPrivateKey(one.privateKey).export({ format: "jwk" }).d ?? "", "base64url");
    const other = new Keyring("outbox-payload", "keys.outbox", [newKey("o1", "ACTIVE", secret)]);
    expect(keyProblems([other, ring(first)])).toEqual([{ path: "keys.accessToken", reason: "DUPLICATE" }]);
    expect(keyProblems([ring(first), other])).toEqual([{ path: "keys.outbox", reason: "DUPLICATE" }]);
    // Also when only the public half is left.
    expect(keyProblems([ring(newSigningKey("k2", two), revoked("k1", one)), other])).toEqual([{ path: "keys.outbox", reason: "DUPLICATE" }]);
    expect(keyProblems([new Keyring("outbox-payload", "keys.outbox", [newKey("o1")]), ring(first)])).toEqual([]);
    // No private key of any pair, because it is above the order of the group. Still a good secret.
    expect(keyProblems([new Keyring("outbox-payload", "keys.outbox", [newKey("o1", "ACTIVE", Buffer.alloc(32, 255).fill(254, 31))]), ring(first)])).toEqual([]);
  });
  it("have one check value for both halves", () => {
    expect(signingKeyCheckValue(one.privateKey)).toBe(signingKeyCheckValue(one.publicKey));
    expect(signingKeyCheckValue(one.privateKey)).not.toBe(signingKeyCheckValue(two.privateKey));
    const infinity = "-----BEGIN PUBLIC KEY-----\nMBkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDAgAA\n-----END PUBLIC KEY-----";
    expect(ring(first, { ...older("k2", two), key: infinity }).problems).toEqual([{ path: "keys.accessToken[1].key", reason: "INVALID" }]);
    for (const wrong of ["", "secret", infinity, newPair("P-384").privateKey]) expect(() => signingKeyCheckValue(wrong)).toThrow(TypeError);
  });
  it("recognise one pair in every spelling of its file", () => {
    // LibreSSL, which is the openssl of macOS, writes the parameters of the curve and not its name.
    const spki = (algorithm: string, point: Buffer) => {
      const wrap = (tag: number, ...parts: Buffer[]) => { const body = Buffer.concat(parts); return Buffer.concat([Buffer.from(body.length < 128 ? [tag, body.length] : body.length < 256 ? [tag, 0x81, body.length] : [tag, 0x82, body.length >> 8, body.length & 255]), body]); };
      return `-----BEGIN PUBLIC KEY-----\n${wrap(0x30, wrap(0x30, Buffer.from("06072a8648ce3d0201", "hex"), Buffer.from(algorithm, "hex")), wrap(0x03, Buffer.from([0]), point)).toString("base64")}\n-----END PUBLIC KEY-----\n`;
    };
    const ecdh = createECDH("prime256v1");
    ecdh.setPrivateKey(Buffer.from(createPrivateKey(one.privateKey).export({ format: "jwk" }).d ?? "", "base64url"));
    const named = "06082a8648ce3d030107";
    const p = "ffffffff00000001000000000000000000000000ffffffffffffffffffffffff";
    const explicit = `3081e0020101302c06072a8648ce3d0101022100${p}30440420${p.slice(0, -1)}c04205ac635d8aa3a93e7b3ebbd55769886bc651d06b0cc53b0f63bce3c3e27d2604b0441046b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c2964fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5022100ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551020101`;
    for (const twin of [spki(named, ecdh.getPublicKey(null, "compressed")), spki(explicit, ecdh.getPublicKey())]) {
      expect(twin).not.toBe(one.publicKey);
      expect(signingKeyCheckValue(twin)).toBe(signingKeyCheckValue(one.publicKey));
      expect(ring(newSigningKey("k2", one), revoked("k1", { publicKey: twin })).problems).toEqual([at(1, "key", "DUPLICATE")]);
    }
  });
  it("keep their end when the caller changes the date", () => {
    const end = time(100);
    const held = ring(first, older("k2", two, { usableUntil: end }));
    end.setTime(0);
    expect(held.find("k2")?.usableUntil).toEqual(time(100));
  });
  it("never show a secret when printed", () => {
    const secret = createPrivateKey(one.privateKey).export({ format: "jwk" }).d ?? "-";
    const held = ring(first);
    const printed = inspect(held, { depth: 9, showHidden: true }) + JSON.stringify(held) + inspect(ring({ ...first, id: "k 1" }).problems);
    for (const form of [secret, Buffer.from(secret, "base64url").toString("hex"), one.privateKey.split("\n")[1] ?? "-"]) expect(printed).not.toContain(form);
  });
});
