import { createHmac, randomBytes, randomUUID } from "node:crypto";
import type { MailContent } from "@kernovale/identity-core";
import { describe, expect, it } from "vitest";
import { encode } from "../src/encoding.js";
import { keyCheckValue, keyProblems, Keyring } from "../src/keys.js";
import { createPseudonyms, createVerificationProofs } from "../src/proofs.js";
import { createMessageSealer, openMessage, PAYLOAD_BYTES, PayloadKeyMissingError, PayloadMismatchError, PayloadUnreadableError } from "../src/sealer.js";
import { newKey } from "./support.js";

const unavailable = { name: "IdentityUnavailableError", reason: "KEY_UNAVAILABLE" };
const ring = (...keys: unknown[]) => new Keyring("email-code", "keys.test", keys);

describe("key rings", () => {
  const good = newKey("k1");
  it.each<[string, unknown, { path: string; reason: string }[]]>([
    ["no ring", undefined, [{ path: "keys.test", reason: "MISSING" }]],
    ["an empty ring", [], [{ path: "keys.test", reason: "MISSING" }]],
    ["something else than a list", "secret", [{ path: "keys.test", reason: "INVALID" }]],
    ["null instead of a key", [null], [{ path: "keys.test[0].id", reason: "INVALID" }, { path: "keys.test[0].state", reason: "INVALID" }, { path: "keys.test[0].key", reason: "INVALID" }, { path: "keys.test", reason: "INVALID" }]],
    ["a short key", [{ ...good, key: randomBytes(31) }], [{ path: "keys.test[0].key", reason: "INVALID" }, { path: "keys.test", reason: "INVALID" }]],
    ["a key of zeros", [newKey("k1", "ACTIVE", new Uint8Array(32))], [{ path: "keys.test[0].key", reason: "INVALID" }, { path: "keys.test", reason: "INVALID" }]],
    ["a key as text", [{ ...good, key: "x".repeat(32) }], [{ path: "keys.test[0].key", reason: "INVALID" }, { path: "keys.test", reason: "INVALID" }]],
    ["other key bytes than expected", [{ ...good, key: randomBytes(32) }], [{ path: "keys.test[0].check", reason: "INVALID" }]],
    ["no check value", [{ id: "k1", state: "ACTIVE", key: good.key }], [{ path: "keys.test[0].check", reason: "INVALID" }]],
    ["an unknown field", [{ ...good, usableUntil: 1 }], [{ path: "keys.test[0].usableUntil", reason: "UNKNOWN_FIELD" }]],
    ["an invalid ID", [newKey("k 1")], [{ path: "keys.test[0].id", reason: "INVALID" }, { path: "keys.test", reason: "INVALID" }]],
    ["an unknown state", [{ ...good, state: "active" }], [{ path: "keys.test[0].state", reason: "INVALID" }, { path: "keys.test", reason: "INVALID" }]],
    ["no active key", [newKey("k1", "VERIFICATION_ONLY")], [{ path: "keys.test", reason: "INVALID" }]],
    ["two active keys", [good, newKey("k2")], [{ path: "keys.test", reason: "INVALID" }]],
    ["an ID twice", [good, newKey("k1", "VERIFICATION_ONLY")], [{ path: "keys.test[1].id", reason: "DUPLICATE" }]],
    ["the same key under two IDs", [good, newKey("k2", "REVOKED", good.key)], [{ path: "keys.test[1].key", reason: "DUPLICATE" }]],
  ])("refuses %s, and then holds no key", (_, definitions, problems) => {
    const refused = new Keyring("email-code", "keys.test", definitions);
    expect(refused.problems).toEqual(problems);
    expect(() => refused.active).toThrow(expect.objectContaining(unavailable) as Error);
    expect(refused.find("k1")).toBeUndefined();
  });
  it("accepts one active key with older ones", () => {
    const rotated = ring(newKey("k3", "REVOKED"), newKey("k2", "VERIFICATION_ONLY"), good);
    expect(rotated.problems).toEqual([]);
    expect(rotated.active.id).toBe("k1");
    expect([rotated.find("k2") !== undefined, rotated.find("k3"), rotated.find("k4")]).toEqual([true, undefined, undefined]);
  });
  it("finds a key that serves two purposes, also a revoked one", () => {
    const other = new Keyring("outbox-payload", "keys.outbox", [newKey("other"), newKey("old", "REVOKED", good.key)]);
    expect(keyProblems([ring(good), other])).toEqual([{ path: "keys.outbox", reason: "DUPLICATE" }]);
    expect(keyProblems([ring(good), new Keyring("outbox-payload", "keys.outbox", [newKey("k1")])])).toEqual([]);
  });
  it("copies the key, so that the caller can erase its own bytes", () => {
    const key = randomBytes(32);
    const copy = ring(newKey("k1", "ACTIVE", key));
    const before = copy.digest(copy.active.key, "c", "v");
    key.fill(0);
    expect(copy.digest(copy.active.key, "c", "v")).toEqual(before);
  });
  it("names keys without any part of the key", () => {
    const key = randomBytes(32);
    const names = new Keyring("outbox-payload", "p", [newKey("k1", "ACTIVE", key)]).names;
    expect(names).toEqual([`outbox-payload:k1:${keyCheckValue(key)}`]);
    for (const form of [key.toString("hex"), key.toString("base64")]) expect(form).not.toContain(keyCheckValue(key));
    expect(keyCheckValue(key)).toMatch(/^[0-9a-f]{16}$/);
  });
  it("never shows the key when it is printed", async () => {
    const { inspect } = await import("node:util");
    const key = Buffer.alloc(32, "secret-key-bytes");
    const printed = inspect(ring(newKey("k1", "ACTIVE", key)), { depth: 9, showHidden: true }) + JSON.stringify(ring(newKey("k1", "ACTIVE", key)));
    for (const form of ["secret-key-bytes", key.toString("hex").slice(0, 16), "73 65 63 72"]) expect(printed).not.toContain(form);
  });
});

describe("the encoding", () => {
  it("separates lists that would look the same when joined", () => {
    const lists = [["ab", "c"], ["a", "bc"], ["abc"], ["abc", ""], ["", "abc"]];
    expect(new Set(lists.map((list) => encode(...list).toString("hex"))).size).toBe(lists.length);
  });
  it("refuses malformed text", () => { expect(() => encode("a\ud800")).toThrow(RangeError); });
});

describe("proofs", () => {
  const proofs = createVerificationProofs(undefined);
  const key = newKey("c1");
  const codes = createVerificationProofs(ring(key));

  it("issues links with 256 random bits and stores only their digest", () => {
    const issued = Array.from({ length: 500 }, () => proofs.issueLink());
    expect(new Set(issued.map(({ secret }) => secret)).size).toBe(500);
    for (const { secret, digest, keyId } of issued) {
      expect(Buffer.from(secret, "base64url")).toHaveLength(32);
      expect(encodeURIComponent(secret)).toBe(secret);
      expect(proofs.linkDigest(secret)).toEqual(digest);
      expect(keyId).toBeNull();
    }
  });
  it("stores the SHA-256 digest of the secret as text", () => {
    expect(Buffer.from(proofs.linkDigest("A".repeat(43)) ?? []).toString("hex")).toBe("0f007385b6f9d4b7eeb2748605afe1a984a0a3bfa3f014d09e2a784ce9e5cd1a");
  });
  it.each(["", "A".repeat(42), "A".repeat(44), `${"A".repeat(42)}B`, `${"A".repeat(42)}=`, `${"A".repeat(42)}A\n`, `${"A".repeat(41)}+A`])("refuses %j as a link proof", (secret) => {
    expect(proofs.linkDigest(secret)).toBeUndefined();
  });
  it("issues six digits over the whole range", () => {
    const secrets = Array.from({ length: 5000 }, () => codes.issueCode("p").secret);
    for (const secret of secrets) expect(secret).toMatch(/^\d{6}$/);
    // Each of the 60 cases is missed with a chance below 10^-200.
    for (let place = 0; place < 6; place++) expect(new Set(secrets.map((secret) => secret[place])).size).toBe(10);
  });
  it("binds the digest of a code to the proof, the purpose and the key", () => {
    const { secret, digest, keyId } = codes.issueCode("proof-1");
    const other = secret === "000000" ? "000001" : "000000";
    expect(keyId).toBe("c1");
    expect(codes.codeMatches({ digest, keyId }, "proof-1", secret)).toBe(true);
    expect(codes.codeMatches({ digest, keyId }, "proof-1", other)).toBe(false);
    expect(codes.codeMatches({ digest, keyId }, "proof-2", secret)).toBe(false);
    expect(codes.codeMatches({ digest: digest.slice(1), keyId }, "proof-1", secret)).toBe(false);
    expect(createVerificationProofs(ring(newKey("c1"))).codeMatches({ digest, keyId }, "proof-1", secret)).toBe(false);
    expect(createVerificationProofs(new Keyring("outbox-payload", "p", [key])).codeMatches({ digest, keyId }, "proof-1", secret)).toBe(false);
    const parts = ["kernovale-identity", "v1", "email-code", "proof-1", secret];
    const input = Buffer.concat(parts.flatMap((part) => [Buffer.from([0, 0, 0, part.length]), Buffer.from(part)]));
    expect(Buffer.from(digest)).toEqual(createHmac("sha256", key.key).update(input).digest());
  });
  it("still reads a code of the previous key", () => {
    const { secret, digest, keyId } = codes.issueCode("p");
    const rotated = createVerificationProofs(ring({ ...key, state: "VERIFICATION_ONLY" }, newKey("c2")));
    expect(rotated.codeMatches({ digest, keyId }, "p", secret)).toBe(true);
    expect(rotated.issueCode("p").keyId).toBe("c2");
  });
  it("treats a missing or revoked key as an outage and not as a wrong code", () => {
    const { secret, digest, keyId } = codes.issueCode("p");
    for (const keys of [ring(newKey("c2")), ring(newKey("c2"), { ...key, state: "REVOKED" }), undefined]) {
      expect(() => createVerificationProofs(keys).codeMatches({ digest, keyId }, "p", secret)).toThrow(expect.objectContaining(unavailable) as Error);
    }
    expect(() => codes.codeMatches({ digest, keyId: null }, "p", secret)).toThrow(expect.objectContaining(unavailable) as Error);
    expect(() => proofs.issueCode("p")).toThrow(expect.objectContaining(unavailable) as Error);
  });
  it("turns identifiers into digests that depend on scope and key", () => {
    const pseudonyms = createPseudonyms(ring(key));
    const digests = [pseudonyms.digest("ip", "192.0.2.1"), pseudonyms.digest("email", "192.0.2.1"), pseudonyms.digest("ip", "192.0.2.2"), createPseudonyms(ring(newKey("c1"))).digest("ip", "192.0.2.1")];
    expect(new Set(digests.map((digest) => Buffer.from(digest).toString("hex"))).size).toBe(4);
    expect(pseudonyms.digest("ip", "192.0.2.1")).toEqual(digests[0]);
    expect(() => createPseudonyms(ring()).digest("ip", "x")).toThrow(expect.objectContaining(unavailable) as Error);
  });
});

describe("message encryption", () => {
  const key = newKey("o1");
  const outbox = (...keys: unknown[]) => new Keyring("outbox-payload", "keys.outbox", keys);
  const sealer = createMessageSealer(outbox(key));
  const expiresAt = new Date("2027-01-01T01:00:00Z");
  const message = () => ({ messageId: randomUUID(), correlationId: randomUUID() as string | null, expiresAt });
  const contents: MailContent[] = [
    { type: "EMAIL_VERIFICATION", to: `${"a".repeat(64)}@${"b".repeat(185)}.com`, link: `https://app.example.test/${"p".repeat(1375)}#proof=${"A".repeat(43)}` },
    { type: "EMAIL_VERIFICATION", to: "a@example.test", code: "123456" },
    { type: "ACCOUNT_EXISTS_NOTICE", to: "a@example.test" },
    { type: "REFRESH_TOKEN_REUSE_NOTICE", to: `${"a".repeat(64)}@${"b".repeat(185)}.com` },
    { type: "DISCARDED" },
  ];

  it("returns every content, in payloads of one size", () => {
    for (const content of contents) {
      const sealed = sealer.seal(message(), content);
      expect(sealed.ciphertext).toHaveLength(PAYLOAD_BYTES);
      expect([sealed.nonce.length, sealed.tag.length, sealed.keyId, sealed.type]).toEqual([12, 16, "o1", content.type]);
      expect(openMessage(outbox(key), sealed)).toEqual(content);
    }
  });
  it("uses a new nonce each time", () => {
    const nonces = Array.from({ length: 1000 }, () => Buffer.from(sealer.seal(message(), { type: "DISCARDED" }).nonce).toString("hex"));
    expect(new Set(nonces).size).toBe(1000);
  });
  it("refuses a payload that would not fit", () => {
    expect(() => sealer.seal(message(), { type: "ACCOUNT_EXISTS_NOTICE", to: "x".repeat(PAYLOAD_BYTES) })).toThrow("the message is too long");
  });
  it("cannot be read after any change, with another key or for another purpose", () => {
    const sealed = sealer.seal(message(), { type: "ACCOUNT_EXISTS_NOTICE", to: "a@example.test" });
    const flip = (bytes: Uint8Array, index: number) => bytes.map((byte, i) => (i === index ? byte ^ 1 : byte));
    const changed = [{ ciphertext: flip(sealed.ciphertext, 0) }, { ciphertext: flip(sealed.ciphertext, PAYLOAD_BYTES - 1) }, { nonce: flip(sealed.nonce, 0) }, { tag: flip(sealed.tag, 15) },
      { tag: sealed.tag.slice(0, 12) }, { tag: new Uint8Array(0) }, { nonce: new Uint8Array(0) }, { messageId: randomUUID() }, { ciphertext: new Uint8Array(0) }];
    for (const change of changed) expect(() => openMessage(outbox(key), { ...sealed, ...change })).toThrow(PayloadUnreadableError);
    expect(() => openMessage(outbox(newKey("o1")), sealed)).toThrow(PayloadUnreadableError);
    expect(() => openMessage(new Keyring("email-code", "p", [key]), sealed)).toThrow(PayloadUnreadableError);
    // The same key under another ID.
    expect(() => openMessage(outbox(newKey("o2", "ACTIVE", key.key)), { ...sealed, keyId: "o2" })).toThrow(PayloadUnreadableError);
  });
  it("finds a row that says something else than the payload", () => {
    const sealed = sealer.seal(message(), { type: "ACCOUNT_EXISTS_NOTICE", to: "a@example.test" });
    for (const change of [{ type: "EMAIL_VERIFICATION" } as const, { expiresAt: new Date(expiresAt.getTime() + 1) }, { correlationId: null }, { correlationId: randomUUID() }]) {
      expect(() => openMessage(outbox(key), { ...sealed, ...change })).toThrow(PayloadMismatchError);
    }
  });
  it("does not open a message of a missing or revoked key", () => {
    const sealed = sealer.seal(message(), { type: "DISCARDED" });
    for (const keys of [outbox(newKey("o2")), outbox(newKey("o2"), { ...key, state: "REVOKED" })]) expect(() => openMessage(keys, sealed)).toThrow(PayloadKeyMissingError);
    expect(openMessage(outbox(newKey("o2"), { ...key, state: "VERIFICATION_ONLY" }), sealed)).toEqual({ type: "DISCARDED" });
  });
  it("needs a key to seal", () => {
    expect(() => createMessageSealer(outbox()).seal(message(), { type: "DISCARDED" })).toThrow(expect.objectContaining(unavailable) as Error);
  });
});
