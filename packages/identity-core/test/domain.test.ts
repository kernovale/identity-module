import { domainToASCII } from "node:url";
import { describe, expect, it } from "vitest";
import { checkPassword, emailTerms, normalizePassword, type NormalizedPassword } from "../src/domain/credential/password-policy.js";
import { deliverableFrom, parseEmailAddress } from "../src/domain/email/email-address.js";

const standards = { domainToAscii: (domain: string) => domainToASCII(domain) || undefined };
const parse = (input: string) => parseEmailAddress(input, standards);
const password = (input: string): NormalizedPassword => {
  const value = normalizePassword(input);
  if (value === undefined) throw new Error("malformed");
  return value;
};

describe("ACC-001 email addresses", () => {
  it("keeps the original and compares without case", () => {
    expect(parse("Jo.Doe+tag@Example.TEST")).toEqual({ original: "Jo.Doe+tag@Example.TEST", normalized: "JO.DOE+TAG@EXAMPLE.TEST", deliverable: "Jo.Doe+tag@example.test" });
  });

  it("does not fold dots or plus tags", () => {
    expect(new Set(["jodoe@x.test", "jo.doe@x.test", "jodoe+a@x.test"].map((a) => parse(a)?.normalized)).size).toBe(3);
  });

  it("gives the Unicode and the ASCII form of a domain the same key", () => {
    expect(parse("a@bücher.test")?.normalized).toBe("A@XN--BCHER-KVA.TEST");
    expect(parse("a@BÜCHER.test")?.normalized).toBe(parse("a@xn--bcher-kva.test")?.normalized);
  });

  it("rebuilds the delivery address from the stored forms", () => {
    const address = parse("Jo@Bücher.test");
    expect(address && deliverableFrom(address)).toBe("Jo@xn--bcher-kva.test");
  });

  it.each(["", "a", "@x.test", "a@", "a@x", "a b@x.test", " a@x.test", "a@x.test ", "a@x.test.", ".a@x.test", "a.@x.test", "a..b@x.test", "a@b@x.test", '"a b"@x.test',
    "ä@x.test", "a@-x.test", "a@x-.test", "a@x..test", "a@127.0.0.1", "a@1.2", "a@[::1]", "a@ex%61mple.test", "a@x.test/path", "a@x.test:25", "a@x.test\r\nBcc: b@x.test",
    "a@x\u0000.test", "a@\ud800.test", `${"a".repeat(65)}@x.test`, `a@${"b".repeat(64)}.test`, `a@${"b.".repeat(130)}test`])("refuses %j", (input) => {
    expect(parse(input)).toBeUndefined();
  });

  it("accepts a local part of 64 characters", () => {
    expect(parse(`${"a".repeat(64)}@x.test`)).toBeDefined();
  });
});

describe("PWD-001 password policy", () => {
  // "é" is one character after NFC and two when typed with a combining accent.
  it.each([[14, "TOO_SHORT"], [15, undefined], [128, undefined], [129, "TOO_LONG"]])("%i characters after NFC: %s", (length, expected) => {
    for (const character of ["x", "é", "e\u0301", "😀"]) expect(checkPassword(password(character.repeat(length)), [])).toBe(expected);
  });

  it("does not trim", () => {
    expect(password(`  ${"x".repeat(13)}`)).toHaveLength(15);
    expect(checkPassword(password(`  ${"x".repeat(13)}`), [])).toBeUndefined();
  });

  it("turns equal text into equal passwords", () => {
    expect(password("e\u0301")).toBe(password("é"));
  });

  it("limits the raw input before any work", () => {
    expect(normalizePassword("x".repeat(2048))).toBeDefined();
    expect(normalizePassword("x".repeat(2049))).toBeUndefined();
    expect(normalizePassword("")).toBeUndefined();
    expect(normalizePassword("x".repeat(20) + "\ud800")).toBeUndefined();
  });

  it.each([
    ["product word and 7 characters", "kernovale1234567", ["Kernovale"], "TOO_PREDICTABLE"],
    ["product word and 8 characters", "kernovale12345678", ["Kernovale"], undefined],
    ["repeated word in mixed case", "KERNOVALEkernovale!", ["Kernovale"], "TOO_PREDICTABLE"],
    ["overlapping words, short one first", "kernovalesuite12345", ["valesuite", "kernovale"], "TOO_PREDICTABLE"],
    ["word with an accent typed in two parts", "cafe\u0301cafe\u0301cafe\u0301cafe\u0301", ["CAFÉ"], "TOO_PREDICTABLE"],
    ["good passphrase that contains the word", "my kernovale login is purple", ["Kernovale"], undefined],
  ])("%s", (_name, input, words, expected) => {
    expect(checkPassword(password(input), words)).toBe(expected);
  });

  it("treats the address and a local part of four characters or more as forbidden", () => {
    const terms = (email: string) => emailTerms(parse(email) ?? { original: "", normalized: "" });
    expect(checkPassword(password("jodoe@example.test"), terms("JoDoe@example.test"))).toBe("TOO_PREDICTABLE");
    expect(checkPassword(password("jodoejodoejodoe1234567"), terms("jodoe@example.test"))).toBe("TOO_PREDICTABLE");
    expect(checkPassword(password("jodjodjodjodjod"), terms("jod@example.test"))).toBeUndefined();
  });
});
