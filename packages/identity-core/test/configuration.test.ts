import { describe, expect, it } from "vitest";
import { IdentityConfigurationError, IdentityUnavailableError, type IdentityConfigurationInput } from "../src/index.js";
import { codeMode, linkMode, World } from "./fakes.js";

const problems = async (input: unknown, world = new World()) => {
  const error: unknown = await world.start(input as IdentityConfigurationInput).then(() => undefined, (e: unknown) => e);
  if (error === undefined) return [];
  expect(error).toBeInstanceOf(IdentityConfigurationError);
  return (error as IdentityConfigurationError).problems.map((p) => `${p.path} ${p.reason}`);
};

describe("A3 host configuration", () => {
  it("applies the accepted defaults", async () => {
    const { configuration } = await new World().start();
    expect(configuration).toMatchObject({
      verification: { mode: "LINK", linkLifetimeSeconds: 3600, codeLifetimeSeconds: 600, pendingLifetimeSeconds: 86_400, maxAttempts: 5 },
      limits: { codeAttemptsPer15Minutes: 10, emailIntervalSeconds: 60, emailsPerHour: 5, registrationsPerIpPer15Minutes: 10, resendsPerIpPer15Minutes: 10, confirmationsPerIpPerMinute: 30, minimumAnswerMs: 500, loginsPerIpPerMinute: 30, minimumDatabaseMs: 100, refreshesPerIpPerMinute: 300, refreshesPerSessionPerMinute: 10 },
      hashing: { concurrency: 1, queueLength: 8, queueWaitMs: 2000 },
      sessions: { idleTimeoutSeconds: 1800, absoluteLifetimeSeconds: 86_400, familiarDeviceSeconds: 7_776_000 },
      mfa: { mode: "DISABLED" }, accessTokens: { lifetimeSeconds: 300, issuer: "https://identity.example.test", audience: "product" },
      outbox: { concurrency: 5, leaseMs: 60_000, deliveryTimeoutMs: 20_000, maxAttempts: 10, backoffBaseMs: 30_000, backoffCapMs: 900_000, pollMs: 2000 },
      defaultRole: null,
    });
  });

  const ranges: [string, number, number][] = [
    ["verification.linkLifetimeSeconds", 300, 3600], ["verification.codeLifetimeSeconds", 60, 600], ["verification.pendingLifetimeSeconds", 3600, 86_400], ["verification.maxAttempts", 1, 5],
    ["limits.codeAttemptsPer15Minutes", 1, 10], ["limits.emailIntervalSeconds", 60, 3600], ["limits.emailsPerHour", 1, 5],
    ["limits.registrationsPerIpPer15Minutes", 1, 30], ["limits.resendsPerIpPer15Minutes", 1, 30], ["limits.confirmationsPerIpPerMinute", 1, 60], ["limits.minimumAnswerMs", 100, 2000], ["limits.loginsPerIpPerMinute", 1, 30], ["limits.minimumDatabaseMs", 100, 1000],
    ["limits.refreshesPerIpPerMinute", 30, 600], ["limits.refreshesPerSessionPerMinute", 1, 10], ["accessTokens.lifetimeSeconds", 60, 600],
    ["sessions.idleTimeoutSeconds", 300, 3600], ["sessions.absoluteLifetimeSeconds", 3600, 86_400], ["sessions.familiarDeviceSeconds", 86_400, 7_776_000],
    ["hashing.concurrency", 1, 2], ["hashing.queueLength", 0, 8], ["hashing.queueWaitMs", 100, 2000],
    ["outbox.concurrency", 1, 50], ["outbox.maxAttempts", 1, 100], ["outbox.pollMs", 100, 60_000],
  ];
  const at = (path: string, value: unknown): unknown => {
    const [section = "", field = ""] = path.split(".");
    return { ...linkMode, [section]: { ...(section === "verification" ? linkMode.verification : section === "accessTokens" ? linkMode.accessTokens : {}), [field]: value } };
  };
  it.each(ranges)("%s accepts %i to %i and nothing else", async (path, lowest, highest) => {
    expect(await problems(at(path, lowest))).toEqual([]);
    expect(await problems(at(path, highest))).toEqual([]);
    for (const value of [lowest - 1, highest + 1]) expect(await problems(at(path, value))).toEqual([`${path} OUT_OF_RANGE`]);
    for (const value of [lowest + 0.5, NaN, Infinity, String(lowest), true]) expect(await problems(at(path, value))).toEqual([`${path} INVALID`]);
  });

  it.each<[string, unknown, string[]]>([
    ["a lease shorter than two timeouts", { ...linkMode, outbox: { deliveryTimeoutMs: 30_001 } }, ["outbox.leaseMs OUT_OF_RANGE"]],
    ["a timeout over its limit", { ...linkMode, outbox: { deliveryTimeoutMs: 60_001, leaseMs: 600_000 } }, ["outbox.deliveryTimeoutMs OUT_OF_RANGE"]],
    ["a lease over its limit", { ...linkMode, outbox: { leaseMs: 600_001 } }, ["outbox.leaseMs OUT_OF_RANGE"]],
    ["a backoff that shrinks", { ...linkMode, outbox: { backoffCapMs: 29_999 } }, ["outbox.backoffCapMs OUT_OF_RANGE"]],
    ["an unknown mode", at("verification.mode", "BOTH"), ["verification.mode INVALID"]],
    ["link mode without a page", { mfa: { mode: "DISABLED" }, accessTokens: { issuer: "https://identity.example.test", audience: "product" }, productWords: ["Kernovale"], trustedProxies: "none" }, ["verification.confirmationPage MISSING"]],
    ["no choice about MFA", { ...linkMode, mfa: undefined }, ["mfa.mode MISSING"]],
    ["an empty choice about MFA", { ...linkMode, mfa: {} }, ["mfa.mode MISSING"]],
    ["optional MFA before M4", { ...linkMode, mfa: { mode: "OPTIONAL" } }, ["mfa.mode NOT_AVAILABLE"]],
    ["required MFA before M4", { ...linkMode, mfa: { mode: "REQUIRED" } }, ["mfa.mode NOT_AVAILABLE"]],
    ["an unknown MFA mode", { ...linkMode, mfa: { mode: "disabled" } }, ["mfa.mode INVALID"]],
    ["MFA as text", { ...linkMode, mfa: "DISABLED" }, ["mfa INVALID"]],
    ["an unknown MFA setting", { ...linkMode, mfa: { mode: "DISABLED", issuer: "x" } }, ["mfa.issuer UNKNOWN_FIELD"]],
    ["no access token settings", { ...linkMode, accessTokens: undefined }, ["accessTokens.issuer MISSING", "accessTokens.audience MISSING"]],
    ["an unknown access token setting", at("accessTokens.algorithm", "none"), ["accessTokens.algorithm UNKNOWN_FIELD"]],
    ["unknown fields", { ...linkMode, extra: 1, limits: { emailPerHour: 1 } }, ["extra UNKNOWN_FIELD", "limits.emailPerHour UNKNOWN_FIELD"]],
    ["a section that is no object", { ...linkMode, limits: 5 }, ["limits INVALID"]],
    ["no product words", { ...linkMode, productWords: undefined }, ["productWords MISSING"]],
    ["empty product words", { ...linkMode, productWords: [] }, ["productWords MISSING"]],
    ["a short product word", { ...linkMode, productWords: ["Kernovale", "abc"] }, ["productWords INVALID"]],
    ["product words as text", { ...linkMode, productWords: "Kernovale" }, ["productWords INVALID"]],
    ["product words with a hole", { ...linkMode, productWords: Object.assign(["Kernovale"], { 2: "Other" }) }, ["productWords INVALID"]],
    ["no proxy choice", { ...linkMode, trustedProxies: undefined }, ["trustedProxies MISSING"]],
    ["an empty proxy list", { ...linkMode, trustedProxies: [] }, ["trustedProxies INVALID"]],
    ["an empty role", { ...linkMode, defaultRole: "" }, ["defaultRole INVALID"]],
    ["no object", null, [" INVALID"]],
  ])("refuses %s", async (_name, input, expected) => {
    expect(await problems(input)).toEqual(expected);
  });

  it.each(["http://app.example.test/verify", "https://app.example.test/verify?a=1", "https://app.example.test/verify#x", "https://user@app.example.test/", "https://app.example.test\\@evil.test",
    "javascript:alert(1)", "//app.example.test", "https://", "http://localhost.evil.test/", "https://app.example.test/a b", "https://app.example.test:65536/", "https://app.example.test:0/", 5])("refuses the confirmation page %j", async (page) => {
    expect(await problems(at("verification.confirmationPage", page))).toEqual(["verification.confirmationPage INVALID"]);
  });
  it.each(["https://app.example.test", "https://app.example.test:8443/a/b", "http://localhost:3000/verify"])("accepts the confirmation page %s", async (page) => {
    expect(await problems(at("verification.confirmationPage", page))).toEqual([]);
  });

  it.each(["a.example.test", "http://a.example.test", "http://localhost:3000", "https://a.example.test?x=1", "https://a.example.test#x", "https://user@a.example.test", `https://a.example.test/${"x".repeat(178)}`, "", 5])("refuses the issuer %j", async (issuer) => {
    expect(await problems(at("accessTokens.issuer", issuer))).toEqual(["accessTokens.issuer INVALID"]);
  });
  it("accepts an issuer of 200 characters", async () => { expect(await problems(at("accessTokens.issuer", `https://a.example.test/${"x".repeat(177)}`))).toEqual([]); });
  it.each(["", "two words", "line\nbreak", "x".repeat(201), "ä", 5])("refuses the audience %j", async (audience) => {
    expect(await problems(at("accessTokens.audience", audience))).toEqual(["accessTokens.audience INVALID"]);
  });
  it("changes the fingerprint with issuer and audience, so that replicas with different ones are noticed", async () => {
    const prints = await Promise.all([linkMode, at("accessTokens.issuer", "https://other.example.test"), at("accessTokens.audience", "other")].map(async (input) => (await new World().start(input as typeof linkMode)).fingerprint));
    expect(new Set(prints).size).toBe(3);
  });

  it("reports every problem at once and never repeats a value", async () => {
    const input = { ...linkMode, productWords: [], limits: { emailsPerHour: 99 }, smtpPassword: "hunter2-secret" };
    const error = await new World().start(input).catch((e: unknown) => e) as IdentityConfigurationError;
    expect(error.problems).toHaveLength(3);
    expect(JSON.stringify(error.problems) + error.message).not.toContain("hunter2");
  });

  it("keeps its own frozen copy", async () => {
    const words = ["Kernovale"];
    const limits = { emailsPerHour: 3 };
    const identity = await new World().start({ ...linkMode, productWords: words, limits });
    words.push("Changed");
    limits.emailsPerHour = 5;
    expect(identity.configuration).toMatchObject({ productWords: ["Kernovale"], limits: { emailsPerHour: 3 } });
    const parts: unknown[] = [identity, identity.configuration, ...Object.values(identity.configuration) as unknown[]];
    for (const part of parts) expect(Object.isFrozen(part)).toBe(true);
  });

  it("collects what the adapters report", async () => {
    const world = new World();
    world.checks.push({ check: () => Promise.resolve([{ path: "keys.outbox", reason: "MISSING" }]) }, { check: () => Promise.resolve([{ path: "blocklist", reason: "NOT_READY" }]) });
    expect(await problems(linkMode, world)).toEqual(["keys.outbox MISSING", "blocklist NOT_READY"]);
  });

  it.each<[string, Partial<NonNullable<World["state"]["role"]>> | undefined, string[]]>([
    ["missing", undefined, ["defaultRole NOT_FOUND"]],
    ["not marked", { markedAsDefault: false }, ["defaultRole NOT_MARKED_AS_DEFAULT"]],
    ["retired", { retired: true }, ["defaultRole RETIRED"]],
    ["administrative", { hasIdentityPermission: true }, ["defaultRole HAS_IDENTITY_PERMISSION"]],
    ["fine", {}, []],
  ])("default role: %s", async (_name, change, expected) => {
    const world = new World();
    world.state.role = change && world.state.role ? { ...world.state.role, ...change } : undefined;
    expect(await problems({ ...linkMode, defaultRole: "MEMBER" }, world)).toEqual(expected);
  });

  it("does not hide an outage behind a configuration error", async () => {
    const world = new World();
    world.before = { 1: () => { throw new IdentityUnavailableError("DATABASE_UNAVAILABLE"); } };
    await expect(world.start({ ...linkMode, defaultRole: "MEMBER" })).rejects.toBeInstanceOf(IdentityUnavailableError);
  });
});

describe("fingerprint", () => {
  const print = async (input: IdentityConfigurationInput, keyIds?: string[]) => {
    const world = new World();
    if (keyIds) world.keyIds = keyIds;
    return (await world.start(input)).fingerprint;
  };
  it("is the same for the same policy in another order", async () => {
    expect(await print({ ...linkMode, productWords: ["Alpha", "Beta"] }, ["a", "b"])).toBe(await print({ productWords: ["Beta", "Alpha"], mfa: { mode: "DISABLED" }, accessTokens: { issuer: "https://identity.example.test", audience: "product" }, verification: { ...linkMode.verification }, trustedProxies: "none" }, ["b", "a"]));
  });
  it("differs for another policy, mode or key", async () => {
    const prints = [await print(linkMode), await print(codeMode), await print({ ...linkMode, limits: { emailsPerHour: 4 } }), await print({ ...linkMode, trustedProxies: ["10.0.0.0/8"] }), await print(linkMode, ["other"])];
    expect(new Set(prints).size).toBe(5);
  });
});
