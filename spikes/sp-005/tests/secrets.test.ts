import { createCipheriv, createHash, createHmac, randomBytes, randomUUID, type KeyObject } from "node:crypto";
import { describe, expect, it } from "vitest";
import { assertPurposeSeparation, KeyConfigurationError, KeyUnavailableError, type VersionedKey } from "../src/keyring.ts";
import { DecryptionError, KeyedDigest, newOpaqueToken, opaqueTokenDigest, SecretCipher, secretKey } from "../src/secrets.ts";

const NOW = new Date("2027-01-01T00:00:00Z");
const hex = (s: string) => Buffer.from(s, "hex");
const key = (id: string, bytes: Uint8Array = randomBytes(32), extra: Partial<VersionedKey<KeyObject>> = {}): VersionedKey<KeyObject> => ({ id, state: "ACTIVE", key: secretKey(bytes), ...extra });
const text = Buffer.from("JBSWY3DPEHPK3PXP");

describe("known vectors", () => {
  it("AES-256-GCM: test case 16 of the GCM specification", () => {
    const cipher = createCipheriv("aes-256-gcm", hex("feffe9928665731c6d6a8f9467308308feffe9928665731c6d6a8f9467308308"), hex("cafebabefacedbaddecaf888"), { authTagLength: 16 });
    cipher.setAAD(hex("feedfacedeadbeeffeedfacedeadbeefabaddad2"));
    const out = Buffer.concat([cipher.update(hex("d9313225f88406e5a55909c5aff5269a86a7a9531534f7da2e4c303d8a318a721c3c0c95956809532fcf0e2449a6b525b16aedf5aa0de657ba637b39")), cipher.final()]);
    expect(out.toString("hex")).toBe("522dc1f099567d07f47f37a32a84427d643a8cdcbfe5c0c97598a2bd2555d1aa8cb08e48590dbb3da7b08b1056828838c5f61e6393ba7a0abcc9f662");
    expect(cipher.getAuthTag().toString("hex")).toBe("76fc6ece0f4e1768cddf8853bb2d551b");
  });
  it("HMAC-SHA-256: RFC 4231 test case 2", () => {
    expect(createHmac("sha256", "Jefe").update("what do ya want for nothing?").digest("hex")).toBe("5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843");
  });
  it("SHA-256: FIPS 180 example", () => {
    expect(createHash("sha256").update("abc").digest("hex")).toBe("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
  });
});

describe("secret cipher", () => {
  it("round-trips, uses fresh nonces and hides the plaintext", () => {
    const cipher = new SecretCipher("totp-secret", [key("e1")]);
    const id = randomUUID();
    const sealed = Array.from({ length: 1000 }, () => cipher.seal(text, id));
    expect(new Set(sealed.map((s) => Buffer.from(s.nonce).toString("hex"))).size).toBe(1000);
    expect(cipher.open(sealed[0]!, id, NOW)).toEqual(text);
    expect([sealed[0]!.nonce.length, sealed[0]!.tag.length]).toEqual([12, 16]);
    expect(Buffer.from(sealed[0]!.ciphertext).includes(text)).toBe(false);
  });

  it("fails when anything is changed or moved to another record, key id or purpose", () => {
    const bytes = randomBytes(32);
    const cipher = new SecretCipher("totp-secret", [key("e1", bytes)]);
    const id = randomUUID();
    const sealed = cipher.seal(text, id);
    const flip = (b: Uint8Array) => { const c = Buffer.from(b); c[0]! ^= 1; return c; };
    for (const bad of [{ ...sealed, ciphertext: flip(sealed.ciphertext) }, { ...sealed, tag: flip(sealed.tag) }, { ...sealed, nonce: flip(sealed.nonce) },
      { ...sealed, tag: sealed.tag.subarray(0, 4) }, { ...sealed, nonce: Buffer.alloc(0) }]) {
      expect(() => cipher.open(bad, id, NOW)).toThrow(DecryptionError);
    }
    expect(() => cipher.open(sealed, randomUUID(), NOW)).toThrow(DecryptionError);
    // Same key bytes under another purpose or id: the context alone must stop it.
    expect(() => new SecretCipher("outbox-payload", [key("e1", bytes)]).open(sealed, id, NOW)).toThrow(DecryptionError);
    expect(() => new SecretCipher("totp-secret", [key("e2", bytes)]).open({ ...sealed, keyId: "e2" }, id, NOW)).toThrow(DecryptionError);
  });

  it("rotates: old readable, new written, re-encrypted, then old key removed", () => {
    const [b1, b2] = [randomBytes(32), randomBytes(32)];
    const id = randomUUID();
    const old = new SecretCipher("totp-secret", [key("e1", b1)]).seal(text, id);
    const both = new SecretCipher("totp-secret", [key("e2", b2), key("e1", b1, { state: "VERIFICATION_ONLY", usableUntil: new Date(+NOW + 1000) })]);
    expect(both.needsReencryption(old)).toBe(true);
    const moved = both.seal(both.open(old, id, NOW), id);
    expect(both.needsReencryption(moved)).toBe(false);
    const only = new SecretCipher("totp-secret", [key("e2", b2)]);
    expect(only.open(moved, id, NOW)).toEqual(text);
    expect(() => only.open(old, id, NOW)).toThrow(KeyUnavailableError); // 503, not "wrong code"
    expect(() => new SecretCipher("totp-secret", [key("e2", b2), key("e1", b1, { state: "REVOKED" })]).open(old, id, NOW)).toThrow(KeyUnavailableError);
  });
});

describe("durable data", () => {
  it("keeps an old key usable without a date, until it is removed", () => {
    const [b1, b2] = [randomBytes(32), randomBytes(32)];
    const old = new SecretCipher("totp-secret", [key("e1", b1)]).seal(text, "r");
    const both = new SecretCipher("totp-secret", [key("e2", b2), key("e1", b1, { state: "VERIFICATION_ONLY" })]);
    expect(both.open(old, "r", new Date("2099-01-01"))).toEqual(text);
  });
  it("rejects malformed strings instead of merging them", () => {
    expect(() => new KeyedDigest("email-otp", [key("h1")]).digest("c", "\ud800")).toThrow(RangeError);
  });
  it("draws all 12 nonce bytes at random", () => {
    const cipher = new SecretCipher("totp-secret", [key("e1")]);
    const nonces = Array.from({ length: 300 }, () => cipher.seal(text, "r").nonce);
    for (let i = 0; i < 12; i++) expect(new Set(nonces.map((n) => n[i])).size).toBeGreaterThan(50);
  });
});

describe("keyed digests", () => {
  it("matches only the same purpose, context and value", () => {
    const bytes = randomBytes(32);
    const otp = new KeyedDigest("email-otp", [key("h1", bytes)]);
    const stored = otp.digest("challenge-1", "123456");
    expect(otp.matches(stored, "challenge-1", "123456", NOW)).toBe(true);
    expect(otp.matches(stored, "challenge-1", "123457", NOW)).toBe(false);
    expect(otp.matches(stored, "challenge-2", "123456", NOW)).toBe(false);
    expect(new KeyedDigest("recovery-code", [key("h1", bytes)]).matches(stored, "challenge-1", "123456", NOW)).toBe(false);
    expect(otp.matches({ ...stored, digest: stored.digest.subarray(0, 8) }, "challenge-1", "123456", NOW)).toBe(false);
    expect(otp.digest("a", "bc").digest).not.toEqual(otp.digest("ab", "c").digest);
  });
  it("keeps old digests usable during overlap and fails closed after", () => {
    const [b1, b2] = [randomBytes(32), randomBytes(32)];
    const stored = new KeyedDigest("recovery-code", [key("h1", b1)]).digest("batch", "code");
    const both = new KeyedDigest("recovery-code", [key("h2", b2), key("h1", b1, { state: "VERIFICATION_ONLY", usableUntil: new Date(+NOW + 1000) })]);
    expect(both.matches(stored, "batch", "code", NOW)).toBe(true);
    expect(() => both.matches(stored, "batch", "code", new Date(+NOW + 1000))).toThrow(KeyUnavailableError);
  });
});

describe("key separation and opaque tokens", () => {
  it("refuses one key serving two purposes, and short keys", () => {
    const bytes = randomBytes(32);
    const totp = new SecretCipher("totp-secret", [key("a", bytes)]);
    expect(() => assertPurposeSeparation([totp.ring, new KeyedDigest("email-otp", [key("b", bytes)]).ring])).toThrow(KeyConfigurationError);
    expect(() => assertPurposeSeparation([totp.ring, new KeyedDigest("email-otp", [key("b")]).ring])).not.toThrow();
    expect(() => secretKey(randomBytes(16))).toThrow(KeyConfigurationError);
  });
  it("issues 256-bit tokens and digests only canonical ones", () => {
    const issued = Array.from({ length: 1000 }, newOpaqueToken);
    expect(new Set(issued).size).toBe(1000);
    for (const token of issued) {
      expect(Buffer.from(token, "base64url")).toHaveLength(32);
      expect(opaqueTokenDigest(token)).toHaveLength(32);
    }
    for (const bad of ["", "a", `${issued[0]}=`, `${issued[0]!.slice(0, 42)}B`, ` ${issued[0]!.slice(1)}`]) expect(opaqueTokenDigest(bad)).toBeUndefined();
  });
  it("never puts key material in errors or serialized rings", () => {
    const bytes = randomBytes(32);
    const cipher = new SecretCipher("totp-secret", [key("e1", bytes)]);
    let message = "";
    try { cipher.open({ ...cipher.seal(text, "x"), keyId: "gone" }, "x", NOW); } catch (error) { message = String(error); }
    const dump = JSON.stringify(cipher) + message;
    for (const encoding of ["hex", "base64", "base64url"] as const) expect(dump).not.toContain(bytes.toString(encoding));
  });
});
