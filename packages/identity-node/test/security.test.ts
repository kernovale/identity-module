import { mkdtemp, readFile, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { pathToFileURL } from "node:url";
import { createIdentity, type IdentityConfigurationInput, type IdentityPorts } from "@kernovale/identity-core";
import { describe, expect, it } from "vitest";
import { addresses } from "../src/addresses.js";
import { createNodeSecurity, createPasswordBlocklist, type IdentityKeys, type NodeSecurityOptions } from "../src/index.js";
import { codeMode, linkMode, newKey, newSigningKey, settings } from "./support.js";

const keys = (): IdentityKeys => ({ outbox: [newKey("o1")], rateLimit: [newKey("r1")], accessToken: [newSigningKey("a1")], emailCode: [newKey("c1")] });
const never = () => { throw new Error("no database here"); };
/** Core with the real adapters of this package. Persistence is never reached. */
const start = (input: IdentityConfigurationInput, options: NodeSecurityOptions) => createIdentity(input, (configuration) => ({
  ...createNodeSecurity(configuration, options), unitOfWork: { run: never }, rateLimits: { takeFixed: never, peekFixed: never, takeSliding: never, giveBackSliding: never }, sessionAccess: { find: never }, refusals: { add: never }, observe: never,
} satisfies IdentityPorts));

it("waits at least as long as asked", async () => {
  const { runtime } = createNodeSecurity(settings(), { keys: keys() });
  for (const milliseconds of [1, 10, 100]) {
    const started = performance.now();
    await runtime.delay(milliseconds);
    expect(performance.now() - started).toBeGreaterThanOrEqual(milliseconds);
  }
});

describe("startup", () => {
  it("accepts complete settings", async () => {
    await expect(start(codeMode, { keys: keys() })).resolves.toBeDefined();
    await expect(start(linkMode, { keys: { outbox: [newKey("o1")], rateLimit: [newKey("r1")], accessToken: [newSigningKey("a1")] } })).resolves.toBeDefined();
  });
  it.each<[string, IdentityConfigurationInput, () => unknown, { path: string; reason: string }[]]>([
    ["no keys", linkMode, () => undefined, [{ path: "keys.outbox", reason: "MISSING" }, { path: "keys.rateLimit", reason: "MISSING" }, { path: "keys.accessToken", reason: "MISSING" }]],
    ["no key for codes in OTP mode", codeMode, () => ({ ...keys(), emailCode: undefined }), [{ path: "keys.emailCode", reason: "MISSING" }]],
    ["a key for two purposes", linkMode, () => { const shared = newKey("same"); return { outbox: [shared], rateLimit: [shared], accessToken: [newSigningKey("a1")] }; }, [{ path: "keys.rateLimit", reason: "DUPLICATE" }]],
    ["an unknown purpose", linkMode, () => ({ ...keys(), emailCodes: [] }), [{ path: "keys.emailCodes", reason: "UNKNOWN_FIELD" }]],
    ["a page that is too long once stored", { ...linkMode, verification: { confirmationPage: `https://app.example.test/${"\"".repeat(1300)}` } }, keys, [{ path: "verification.confirmationPage", reason: "OUT_OF_RANGE" }]],
    ["a wrong key", linkMode, () => ({ ...keys(), outbox: [{ ...newKey("o1"), check: "0000000000000000" }] }), [{ path: "keys.outbox[0].check", reason: "INVALID" }]],
    ["a page that leaves no room in the message", { ...linkMode, verification: { confirmationPage: `https://app.example.test/${"a".repeat(1400)}` } }, keys, [{ path: "verification.confirmationPage", reason: "OUT_OF_RANGE" }]],
  ])("refuses %s", async (_, input, given, problems) => {
    await expect(start(input, { keys: given() as IdentityKeys })).rejects.toMatchObject({ name: "IdentityConfigurationError", problems });
  });
  it("refuses a blocklist that is not ready", async () => {
    const blocklist = createPasswordBlocklist(new URL("file:///missing/blocklist.txt"));
    await expect(start(linkMode, { keys: keys(), blocklist })).rejects.toMatchObject({ problems: [{ path: "blocklist", reason: "NOT_READY" }] });
  });
  it("does not repeat a secret in the error", async () => {
    const secret = "my-secret-value-that-was-misplaced";
    const error = await start(linkMode, { keys: { outbox: [{ ...newKey("o1"), id: `${secret} ` }], rateLimit: [newKey("r1")], accessToken: [newSigningKey("a1")] } }).catch((reason: unknown) => reason);
    expect(JSON.stringify(error) + String(error) + String((error as Error).stack)).not.toContain(secret);
  });
  it("gives each key a name for the fingerprint", () => {
    const given = keys();
    const [outbox, limit, access, code] = [given.outbox[0], given.rateLimit[0], given.accessToken[0], given.emailCode?.[0]];
    expect(createNodeSecurity(settings(codeMode), { keys: given }).keyIds).toEqual([`outbox-payload:o1:${outbox?.check ?? ""}`, `rate-limit-identifier:r1:${limit?.check ?? ""}`, `access-token:a1:${access?.check ?? ""}`, `email-code:c1:${code?.check ?? ""}`]);
  });
});

describe("the blocklist", () => {
  const blocklist = createPasswordBlocklist();
  it("knows common long passwords", async () => {
    expect(await blocklist.check()).toEqual([]);
    for (const password of ["1qaz2wsx3edc4rfv", "qwertyuiopasdfgh", "passwordpassword", "123456789012345"]) expect(await blocklist.contains(password), password).toBe(true);
    for (const password of ["correct horse battery", "", "-----", "mit license", "source: https://github.com/ignis-sec/pwdb-public, wordlists/ignis-10m.txt"]) expect(await blocklist.contains(password), password).toBe(false);
  });
  it("names source, version, hash and license", async () => {
    const text = await readFile(new URL("../data/blocklist.txt", import.meta.url), "utf8");
    const [header = "", body = ""] = text.split("\n-----\n");
    expect(header).toMatch(/Source: https:\/\/github\.com\/ignis-sec\/Pwdb-Public, .+\nVersion: commit [0-9a-f]{40}\nSHA-256 of the source: [0-9a-f]{64}\n/);
    expect(header).toContain("Permission is hereby granted, free of charge");
    const entries = body.trimEnd().split("\n");
    expect(header).toContain(`Entries: ${String(entries.length)}\n`);
    expect(entries.length).toBeGreaterThan(100_000);
    // Each entry has the form that Core asks for, or it could never match.
    const wrong = entries.filter((entry) => entry !== entry.normalize("NFC").toLowerCase() || Array.from(entry).length < 15 || Array.from(entry).length > 128);
    expect(wrong).toEqual([]);
    expect(entries.filter((entry) => /[^\s@]@[^\s@]+\.[^\s@]/.test(entry))).toEqual([]);
  });
  it("refuses a changed file, and recovers when the file is right again", async () => {
    const original = await readFile(new URL("../data/blocklist.txt", import.meta.url));
    const path = join(await mkdtemp(join(tmpdir(), "blocklist-")), "blocklist.txt");
    await writeFile(path, original.subarray(0, -10));
    const changed = createPasswordBlocklist(pathToFileURL(path));
    await expect(changed.contains("passwordpassword")).rejects.toMatchObject({ name: "IdentityUnavailableError", reason: "BLOCKLIST_UNAVAILABLE" });
    expect(await changed.check()).toEqual([{ path: "blocklist", reason: "NOT_READY" }]);
    await writeFile(path, original);
    expect(await changed.contains("passwordpassword")).toBe(true);
  });
});

describe("addresses", () => {
  it.each([
    ["192.0.2.1", "192.0.2.1"],
    ["::ffff:192.0.2.1", "192.0.2.1"],
    ["::FFFF:c000:201", "192.0.2.1"],
    ["0:0:0:0:0:ffff:192.0.2.1", "192.0.2.1"],
    ["2001:db8:1:2:3:4:5:6", "2001:db8:1:2::/64"],
    ["2001:0DB8:0001:0002::1", "2001:db8:1:2::/64"],
    ["2001:db8::1", "2001:db8:0:0::/64"],
    ["2001:db8:0:0:1::", "2001:db8:0:0::/64"],
    ["64:ff9b::192.0.2.1", "64:ff9b:0:0::/64"],
    ["fe80::1%en0", "fe80:0:0:0::/64"],
    ["::1", "0:0:0:0::/64"],
    ["::", "0:0:0:0::/64"],
  ])("maps %s to %s", (ip, network) => { expect(addresses.clientNetwork(ip)).toBe(network); });
  it.each(["", "unknown", "192.0.2.01", "192.0.2.1:80", "[::1]", "1:2:3", "192.0.2.1, 192.0.2.2", "::1]/@evil"])("refuses %j", (ip) => { expect(addresses.clientNetwork(ip)).toBeUndefined(); });
  it("converts international domains", () => {
    expect(addresses.domainToAscii("bücher.example")).toBe("xn--bcher-kva.example");
    expect(addresses.domainToAscii("xn--iñvalid.example")).toBeUndefined();
  });
});
