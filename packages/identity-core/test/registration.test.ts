import { beforeEach, describe, expect, it } from "vitest";
import { IdentityUnavailableError, type ConfirmEmailCommand, type IdentityConfigurationInput, type IdentityModule } from "../src/index.js";
import { codeMode, context, linkMode, OTHER, PASSWORD, World } from "./fakes.js";

const EMAIL = "Owner@Example.test";
const KEY = "OWNER@EXAMPLE.TEST";
const DONE = { ok: true, value: undefined };
const INVALID = { ok: false, error: { code: "INVALID_CHALLENGE" } };
const WRONG_PASSWORD = { ok: false, error: { code: "AUTHENTICATION_FAILED" } };
const issue = (field: string, reason: string) => ({ ok: false, error: { code: "VALIDATION_FAILED", issues: [{ field, reason }] } });

let world: World;
let identity: IdentityModule;
const start = async (input: IdentityConfigurationInput = linkMode) => { identity = await world.start(input); world.interrupt({}); };
beforeEach(async () => { world = new World(); await start(); });

const register = (email = EMAIL, password = PASSWORD) => identity.authentication.register({ email, password }, context);
const resend = (email = EMAIL) => identity.emails.resendVerification({ email }, context);
const send = (command: ConfirmEmailCommand) => identity.emails.confirmVerification(command, context);
const confirm = (password = PASSWORD, proofToken = world.proofToken) => send({ action: "CONFIRM_EXISTING_CREDENTIAL", proofToken, password });
const restart = (newPassword = OTHER, proofToken = world.proofToken) => send({ action: "RESTART_REGISTRATION", proofToken, newPassword });
const confirmCode = (code = world.code, password = PASSWORD, email = EMAIL) => send({ action: "CONFIRM_EXISTING_CREDENTIAL", email, code, password });
const restartCode = (code: string, newPassword: string, email = EMAIL) => send({ action: "RESTART_REGISTRATION", email, code, newPassword });
const attempts = () => world.state.proofs.at(-1)?.attempts;
const stored = () => world.state.credentials.get(world.only().accountId)?.slice(37);
const events = () => world.state.events.map((e) => [e.type, e.outcome, e.reason].filter(Boolean).join(" "));
const unavailable = (reason: string) => expect.objectContaining({ name: "IdentityUnavailableError", reason }) as Error;

describe("AUTH-001 registration", () => {
  it("creates a pending account with credential, proof, message and events", async () => {
    expect(await register()).toEqual(DONE);
    expect(world.only()).toMatchObject({ status: "PENDING_VERIFICATION", email: { original: EMAIL, normalized: KEY }, pendingUntil: new Date("2027-01-02T00:00:00Z") });
    expect(stored()).toBe(PASSWORD);
    expect(world.state.proofs).toMatchObject([{ mode: "LINK", attempts: 0, maxAttempts: 5, expiresAt: new Date("2027-01-01T01:00:00Z"), normalizedEmail: KEY }]);
    expect(world.state.messages.map((m) => m.sealed)).toMatchObject([{ correlationId: world.state.proofs[0]?.proofId, expiresAt: new Date("2027-01-01T01:00:00Z") }]);
    expect(events()).toEqual(["ACCOUNT_REGISTERED SUCCESS", "EMAIL_VERIFICATION_REQUESTED SUCCESS"]);
  });

  it("puts the proof only into the fragment, and the secret into nothing that is stored", async () => {
    await register();
    const mail = world.lastMail;
    const url = new URL("link" in mail ? mail.link : "");
    expect([url.origin + url.pathname, url.search]).toEqual(["https://app.example.test/verify", ""]);
    expect(url.hash).toMatch(/^#proof=[\w-]{43}$/);
    expect(JSON.stringify([world.state.proofs, world.state.events, world.state.accounts])).not.toContain(world.proofToken);
    expect(JSON.stringify(world.state.events).toUpperCase()).not.toContain("OWNER");
  });

  it("delivers to the spelling of the local part that was registered first", async () => {
    await register();
    world.advance(60);
    await register("OWNER@example.test");
    expect(world.lastMail).toMatchObject({ to: "Owner@example.test" });
    expect(world.mail).toHaveLength(1);
  });

  it.each<[string, string, string, object]>([
    ["address", "nobody", PASSWORD, issue("email", "MALFORMED")],
    ["short password", EMAIL, "x".repeat(14), issue("password", "TOO_SHORT")],
    ["long password", EMAIL, "x".repeat(129), issue("password", "TOO_LONG")],
    ["password over the raw limit", EMAIL, "x".repeat(2049), issue("password", "MALFORMED")],
    ["password made of the address", EMAIL, "owner@example.test", issue("password", "TOO_PREDICTABLE")],
    ["password made of product words", EMAIL, "KernovaleKernovale", issue("password", "TOO_PREDICTABLE")],
    ["both", "nobody", "short", { ok: false, error: { code: "VALIDATION_FAILED", issues: [{ field: "email", reason: "MALFORMED" }, { field: "password", reason: "TOO_SHORT" }] } }],
  ])("refuses a bad %s before any limit or write", async (_name, email, password, expected) => {
    expect(await register(email, password)).toEqual(expected);
    expect([world.limitCalls, world.transactions, world.hashed]).toEqual([[], 0, []]);
  });

  it("looks up the normalized lower-case password in the blocklist", async () => {
    world.blocked.add("éxtremely common password");
    expect(await register(EMAIL, "E\u0301xtremely Common Password")).toEqual(issue("password", "BLOCKLISTED"));
  });

  it("limits each IP address before hashing", async () => {
    for (let i = 0; i < 10; i++) expect(await register(`user${String(i)}@example.test`)).toEqual(DONE);
    expect(await register("user10@example.test")).toEqual({ ok: false, error: { code: "RATE_LIMIT_EXCEEDED", retryAfterSeconds: 30 } });
    expect(world.hashed).toHaveLength(10);
  });

  it("hashes but sends nothing once the address has had five emails in an hour", async () => {
    for (let i = 0; i < 7; i++) { expect(await register()).toEqual(DONE); world.advance(60); }
    expect(world.hashed).toHaveLength(7);
    expect(world.state.messages.map((m) => m.content.type)).toEqual([...Array<string>(5).fill("EMAIL_VERIFICATION"), "DISCARDED", "DISCARDED"]);
    expect(world.state.proofs).toHaveLength(5);
  });

  it("counts a whole client network as one", async () => {
    const from = (host: string) => identity.authentication.register({ email: EMAIL, password: PASSWORD }, { ipAddress: `2001:db8:0:${host}` });
    for (let i = 0; i < 10; i++) await from(`1:0:0:0:${String(i)}`);
    expect(await from("1:9:9:9:9")).toMatchObject({ error: { code: "RATE_LIMIT_EXCEEDED" } });
    expect(await from("2:0:0:0:1")).toEqual(DONE);
  });

  it("still registers when the user repeats the request after a full queue", async () => {
    world.hashing = () => { throw new IdentityUnavailableError("HASHING_BUSY"); };
    await expect(register()).rejects.toThrow(unavailable("HASHING_BUSY"));
    world.hashing = () => undefined;
    await register();
    expect(world.mail).toHaveLength(1);
  });

  it.each([["LINK", linkMode], ["OTP", codeMode]] as const)("creates the account without an email when the limit is used up, and a resend sends one later, in %s mode", async (_mode, input) => {
    await start(input);
    // The limit commits, then the database fails: the email is counted, but nothing exists.
    world.interrupt({ 1: () => { throw new IdentityUnavailableError("DATABASE_UNAVAILABLE"); } });
    await expect(register()).rejects.toThrow(unavailable("DATABASE_UNAVAILABLE"));
    world.advance(10);
    expect(await register()).toEqual(DONE);
    expect(world.only().status).toBe("PENDING_VERIFICATION");
    expect([world.mail, world.state.proofs, events()]).toEqual([[], [], ["ACCOUNT_REGISTERED SUCCESS"]]);
    expect(world.state.messages.map((m) => m.content.type)).toEqual(["DISCARDED"]);
    expect(await (input === linkMode ? confirm(PASSWORD, "A".repeat(43)) : confirmCode("123456"))).toEqual(INVALID);

    world.advance(50);
    await resend();
    expect(world.mail).toHaveLength(1);
    expect(await (input === linkMode ? confirm() : confirmCode())).toEqual(DONE);
  });

  it("replaces an expired registration even when its resends used up the limit", async () => {
    await register(EMAIL, "chosen by a stranger");
    world.advance(86_400 - 300);
    for (let i = 0; i < 5; i++) { await resend(); world.advance(60); }
    expect(await register()).toEqual(DONE);
    expect(world.mail).toEqual([]);
    expect(world.state.accounts.map((a) => a.status)).toEqual(["DELETED", "PENDING_VERIFICATION"]);
    world.advance(3600);
    await resend();
    expect(await confirm()).toEqual(DONE);
    expect(world.state.credentials.size).toBe(1);
  });

  it("refuses to run without the client address", async () => {
    await expect(identity.authentication.register({ email: EMAIL, password: PASSWORD }, { ipAddress: "" })).rejects.toThrow(TypeError);
  });

  it.each([["open", false], ["used up", true]])("starts again when another request takes the address first, with the email limit %s", async (_name, usedUp) => {
    if (usedUp) {
      world.interrupt({ 1: () => { throw new IdentityUnavailableError("DATABASE_UNAVAILABLE"); } });
      await expect(register()).rejects.toThrow(unavailable("DATABASE_UNAVAILABLE"));
    }
    const original = world.ports.unitOfWork.run.bind(world.ports.unitOfWork);
    let calls = 0;
    world.ports.unitOfWork.run = async (work) => original(async (tx) => {
      // The first lookup misses an account that is committed a moment later.
      if (++calls === 1) return work({ ...tx, accounts: { ...tx.accounts, lockByEmail: () => Promise.resolve(undefined) } });
      return work(tx);
    });
    world.state.claims.set(KEY, "other");
    world.state.accounts.push({ accountId: "other", status: "ACTIVE", securityVersion: 1, email: { original: EMAIL, normalized: KEY }, pendingUntil: null });
    expect(await register()).toEqual(DONE);
    expect(calls).toBe(2);
    expect(world.mail).toEqual(usedUp ? [] : [{ type: "ACCOUNT_EXISTS_NOTICE", to: "Owner@example.test" }]);
    expect(world.state.messages).toHaveLength(1);
    expect(world.state.accounts.map((a) => a.accountId)).toEqual(["other"]);
    expect(world.state.credentials.size).toBe(0);
  });

  it.each(["hashing", "sealing"] as const)("leaves nothing behind when %s fails", async (step) => {
    world[step] = () => { throw new IdentityUnavailableError(step === "hashing" ? "HASHING_BUSY" : "KEY_UNAVAILABLE"); };
    await expect(register()).rejects.toThrow(unavailable(step === "hashing" ? "HASHING_BUSY" : "KEY_UNAVAILABLE"));
    expect([world.state.accounts, world.state.claims.size, world.state.messages, world.state.events]).toEqual([[], 0, [], []]);
  });
});

describe("activation with a link", () => {
  beforeEach(() => register());

  it("needs the proof and the original password, once", async () => {
    const token = world.proofToken;
    expect(await confirm()).toEqual(DONE);
    expect(world.only()).toMatchObject({ status: "ACTIVE", pendingUntil: null });
    expect(world.mail).toEqual([]);
    expect(world.state.proofs[0]?.consumedAt).toEqual(world.now);
    expect(events().slice(2)).toEqual(["EMAIL_VERIFICATION_COMPLETED SUCCESS", "ACCOUNT_ACTIVATED SUCCESS"]);
    expect(await confirm(PASSWORD, token)).toEqual(INVALID);
    expect(await restart(OTHER, token)).toEqual(INVALID);
    expect(stored()).toBe(PASSWORD);
  });

  it("returns no session, token or account data", async () => {
    expect(await confirm()).toStrictEqual(DONE);
  });

  it("accepts the same password typed with combining accents", async () => {
    await register("accent@example.test", "é".repeat(15));
    expect(await confirm("e\u0301".repeat(15))).toEqual(DONE);
  });

  it("never activates on a wrong password, and ends the proof after five", async () => {
    for (let i = 1; i <= 5; i++) {
      expect(await confirm("wrong password here")).toEqual(WRONG_PASSWORD);
      expect(attempts()).toBe(i);
    }
    expect(await confirm()).toEqual(INVALID);
    expect(await restart()).toEqual(INVALID);
    expect(world.only().status).toBe("PENDING_VERIFICATION");
    expect(events().filter((e) => e.endsWith("FAILURE WRONG_PASSWORD"))).toHaveLength(5);
  });

  it("counts attempts that run at the same moment before it hashes", async () => {
    const results = await Promise.all(Array.from({ length: 12 }, () => confirm("wrong password here")));
    expect(results.filter((r) => !r.ok && r.error.code === "AUTHENTICATION_FAILED")).toHaveLength(5);
  });

  it("gives every unusable proof the same answer", async () => {
    const token = world.proofToken;
    expect(await confirm(PASSWORD, "A".repeat(43))).toEqual(INVALID);
    expect(await confirm(PASSWORD, "")).toEqual(INVALID);
    world.advance(3599);
    expect(await confirm("wrong password here", token)).toEqual(WRONG_PASSWORD);
    world.advance(1);
    expect(await confirm(PASSWORD, token)).toEqual(INVALID);
    expect(await restart(OTHER, token)).toEqual(INVALID);
  });

  it.each<[string, () => void]>([
    ["the registration has ended", () => { Object.assign(world.only(), { pendingUntil: world.now }); }],
    ["the security version has changed", () => { Object.assign(world.only(), { securityVersion: 2 }); }],
    ["the account holds another address", () => { Object.assign(world.only(), { email: { original: "x@y.test", normalized: "X@Y.TEST" } }); }],
    ["the deployment has changed the mode", () => { Object.assign(world.state.proofs[0] ?? {}, { mode: "OTP" }); }],
    ["the account is suspended", () => { Object.assign(world.only(), { status: "SUSPENDED" }); }],
  ])("refuses an open proof when %s", async (_name, change) => {
    change();
    expect(await confirm()).toEqual(INVALID);
    expect(await restart()).toEqual(INVALID);
  });

  it("refuses a code in link mode", async () => {
    expect(await confirmCode("123456")).toEqual(issue("proof", "WRONG_MODE"));
  });

  it("limits each IP address", async () => {
    for (let i = 0; i < 30; i++) await confirm(PASSWORD, "A".repeat(43));
    expect(await confirm()).toMatchObject({ error: { code: "RATE_LIMIT_EXCEEDED" } });
  });
});

describe("pre-hijacking: a stranger registers the address first", () => {
  const STRANGER = "chosen by a stranger";

  it("never activates the stranger's password with the owner's proof", async () => {
    await register(EMAIL, STRANGER);
    world.advance(60);
    await register(EMAIL, PASSWORD);
    expect(stored()).toBe(STRANGER);
    expect(await confirm(PASSWORD)).toEqual(WRONG_PASSWORD);
    expect(world.only().status).toBe("PENDING_VERIFICATION");
  });

  it("lets the owner restart with a fresh password, which removes the stranger's", async () => {
    await register(EMAIL, STRANGER);
    expect(await restart(OTHER)).toEqual(DONE);
    expect(stored()).toBe(OTHER);
    expect(events()).toContain("EMAIL_VERIFICATION_COMPLETED SUCCESS REGISTRATION_RESTARTED");
  });

  it("ends every older proof, so a stranger's link is worthless", async () => {
    await register(EMAIL, STRANGER);
    const first = world.proofToken;
    world.advance(60);
    await resend();
    expect(world.mail).toHaveLength(1);
    expect(await confirm(STRANGER, first)).toEqual(INVALID);
    expect(await restart()).toEqual(DONE);
  });

  it("does not activate when the credential changed while the password was checked", async () => {
    await register(EMAIL, STRANGER);
    world.interrupt({ 2: () => { world.state.credentials.set(world.only().accountId, "changed"); } });
    expect(await confirm(STRANGER)).toEqual(INVALID);
    expect(world.only().status).toBe("PENDING_VERIFICATION");
  });

  it("does not activate when the proof was replaced while the password was checked", async () => {
    await register(EMAIL, STRANGER);
    const token = world.proofToken;
    world.interrupt({ 2: async () => { world.interrupt({}); world.advance(60); await resend(); } });
    expect(await restart(OTHER, token)).toEqual(INVALID);
    expect(stored()).toBe(STRANGER);
  });

  it("does not activate after the proof or the registration ran out during hashing", async () => {
    await register(EMAIL);
    world.hashing = () => { world.advance(3600); };
    expect(await confirm()).toEqual(INVALID);
    expect(world.only().status).toBe("PENDING_VERIFICATION");
  });
});

describe("restart", () => {
  beforeEach(() => register());

  it.each([["x".repeat(14), "TOO_SHORT"], ["KernovaleKernovale", "TOO_PREDICTABLE"]])("refuses %s without looking at the proof", async (password, reason) => {
    expect(await restart(password, "A".repeat(43))).toEqual(issue("newPassword", reason));
    expect(await restart(password)).toEqual(issue("newPassword", reason));
    expect(attempts()).toBe(0);
  });

  it("compares the new password with the address only after a valid proof, without using it up", async () => {
    const password = "owner@example.test";
    expect(await restart(password, "A".repeat(43))).toEqual(INVALID);
    expect(await restart(password)).toEqual(issue("newPassword", "TOO_PREDICTABLE"));
    expect(attempts()).toBe(0);
    expect(await restart()).toEqual(DONE);
  });
});

describe("resend", () => {
  it("replaces the proof after 60 seconds and keeps it before", async () => {
    await register();
    const first = world.proofToken;
    world.advance(59);
    expect(await resend()).toEqual(DONE);
    expect(world.proofToken).toBe(first);
    world.advance(1);
    expect(await resend()).toEqual(DONE);
    expect(world.proofToken).not.toBe(first);
    expect(world.mail).toHaveLength(1);
    expect(await confirm(PASSWORD, first)).toEqual(INVALID);
    expect(await confirm()).toEqual(DONE);
  });

  it("sends at most five emails in any hour and keeps the last proof usable", async () => {
    await register();
    for (let i = 0; i < 6; i++) { world.advance(60); await resend(); }
    expect(world.state.proofs).toHaveLength(5);
    expect(await confirm()).toEqual(DONE);
  });

  it("does not let a proof outlive the registration", async () => {
    await register();
    world.advance(86_400 - 600);
    await resend();
    expect(world.state.proofs.at(-1)?.expiresAt).toEqual(world.only().pendingUntil);
  });

  it("answers the same for every kind of address, and always writes one message", async () => {
    await register();
    const answers = [];
    const kinds: string[] = [];
    for (const [change, expected] of [[{}, "EMAIL_VERIFICATION"], [{ status: "ACTIVE", pendingUntil: null }, "ACCOUNT_EXISTS_NOTICE"], [{ status: "SUSPENDED", pendingUntil: null }, "ACCOUNT_EXISTS_NOTICE"]] as const) {
      Object.assign(world.only(), change);
      world.advance(3600);
      for (const act of [register, resend]) {
        world.advance(60);
        const before = world.state.messages.length;
        answers.push(await act());
        expect(world.state.messages).toHaveLength(before + 1);
        kinds.push(world.state.messages.at(-1)?.content.type ?? "");
        expect(kinds.at(-1)).toBe(expected);
      }
    }
    const before = world.state.messages.length;
    answers.push(await resend("unknown@example.test"), await resend("unknown@example.test"));
    expect(world.state.messages.slice(before).map((m) => m.content.type)).toEqual(["DISCARDED", "DISCARDED"]);
    expect(new Set(answers.map((a) => JSON.stringify(a))).size).toBe(1);
  });

  it("gives a notice no proof and 24 hours", async () => {
    await register();
    await confirm();
    world.advance(60);
    await register();
    expect(world.lastMail).toEqual({ type: "ACCOUNT_EXISTS_NOTICE", to: "Owner@example.test" });
    expect(world.state.messages.at(-1)?.sealed).toMatchObject({ correlationId: null, expiresAt: new Date(world.now.getTime() + 86_400_000) });
    expect(stored()).toBe(PASSWORD);
  });

  it("does not let resends for an unknown address use up the emails of a later registration", async () => {
    for (let i = 0; i < 5; i++) { await resend(); world.advance(60); }
    expect(world.mail).toEqual([]);
    await register();
    expect(world.mail).toHaveLength(1);
  });

  it("sends nothing when the address registers between the limit and the resend", async () => {
    // Transaction 1 looks, 2 acts.
    world.interrupt({ 2: async () => { world.interrupt({}); await register(); } });
    await resend();
    expect(world.mail).toHaveLength(1);
    expect(world.state.proofs).toHaveLength(1);
    expect(world.state.messages.at(-1)?.content.type).toBe("DISCARDED");
  });

  it("limits each IP address separately from registration", async () => {
    for (let i = 0; i < 10; i++) expect(await resend()).toEqual(DONE);
    expect(await resend()).toMatchObject({ error: { code: "RATE_LIMIT_EXCEEDED" } });
    expect(await register()).toEqual(DONE);
  });
});

describe("ACC-002 expired registrations", () => {
  it.each([["LINK", linkMode], ["OTP", codeMode]] as const)("frees the address without any cleanup, in %s mode", async (_mode, input) => {
    await start(input);
    await register(EMAIL, "chosen by a stranger");
    const old = world.only().accountId;
    const secret = input === linkMode ? world.proofToken : "";
    world.advance(86_400);
    await resend();
    expect(world.state.messages.at(-1)?.content.type).toBe("DISCARDED");
    if (secret) expect(await confirm("chosen by a stranger", secret)).toEqual(INVALID);

    await register();
    const [first, second] = world.state.accounts;
    expect([first?.accountId, first?.status, world.state.credentials.has(old)]).toEqual([old, "DELETED", false]);
    expect(second?.accountId).not.toBe(old);
    expect(world.mail).toHaveLength(1);
    expect(events()).toContain("ACCOUNT_DELETED SUCCESS REGISTRATION_EXPIRED");
    expect(await (input === linkMode ? confirm() : confirmCode())).toEqual(DONE);
    expect(second?.status).toBe("ACTIVE");
  });

  it("is still alive one second before the end", async () => {
    await register();
    world.advance(86_399);
    await register();
    expect(world.only().status).toBe("PENDING_VERIFICATION");
  });
});

describe("EMAIL-002 codes", () => {
  beforeEach(async () => { await start(codeMode); await register(); });

  it("sends six digits for ten minutes and activates with address, code and password", async () => {
    expect(world.code).toMatch(/^\d{6}$/);
    expect(world.state.proofs[0]).toMatchObject({ mode: "OTP", keyId: "code-1", expiresAt: new Date("2027-01-01T00:10:00Z") });
    expect(await confirmCode(world.code, PASSWORD, "owner@EXAMPLE.test")).toEqual(DONE);
    expect(world.only().status).toBe("ACTIVE");
  });

  it("ignores a link field without a value", async () => {
    const command = { action: "CONFIRM_EXISTING_CREDENTIAL", email: EMAIL, code: world.code, password: PASSWORD, proofToken: undefined } as const;
    expect(await send(command)).toEqual(DONE);
  });

  it("refuses a link in code mode", async () => {
    expect(await confirm(PASSWORD, "A".repeat(43))).toEqual(issue("proof", "WRONG_MODE"));
  });

  it("ends the code after five wrong tries", async () => {
    const { code, wrongCode } = world;
    for (let i = 0; i < 5; i++) expect(await confirmCode(wrongCode)).toEqual(INVALID);
    expect(await confirmCode(code)).toEqual(INVALID);
    expect(attempts()).toBe(5);
  });

  it("expires after ten minutes", async () => {
    const { code } = world;
    world.advance(600);
    expect(await confirmCode(code)).toEqual(INVALID);
  });

  it("does not accept the code of another registration", async () => {
    const { code } = world;
    await register("second@example.test");
    if (world.code !== code) expect(await confirmCode(code, PASSWORD, "second@example.test")).toEqual(INVALID);
    expect(await confirmCode(code)).toEqual(DONE);
  });

  it("allows ten tries per address in 15 minutes over several codes, and never answers 429", async () => {
    for (let i = 0; i < 5; i++) await confirmCode(world.wrongCode);
    world.advance(60);
    await resend();
    for (let i = 0; i < 5; i++) await confirmCode(world.wrongCode);
    world.advance(60);
    await resend();
    expect(await confirmCode()).toEqual(INVALID);
    expect(attempts()).toBe(0);
    world.advance(900 - 60);
    expect(world.limitCalls.filter((c) => c.scope === "CODE_RECIPIENT" && !c.allowed)).toHaveLength(1);
    world.advance(60);
    await resend();
    expect(await confirmCode()).toEqual(DONE);
  });

  it("answers the same for a real and an unknown address", async () => {
    const password = "owner@example.test";
    expect(await restartCode(world.wrongCode, password)).toEqual(INVALID);
    expect(await restartCode(world.wrongCode, password, "unknown@example.test")).toEqual(INVALID);
    expect(await confirmCode(world.wrongCode)).toEqual(await confirmCode(world.wrongCode, PASSWORD, "unknown@example.test"));
  });

  it("uses up no try of any kind for a new password that resembles the address", async () => {
    const { code } = world;
    for (let i = 0; i < 12; i++) expect(await restartCode(code, "owner@example.test")).toEqual(issue("newPassword", "TOO_PREDICTABLE"));
    expect(attempts()).toBe(0);
    expect(await restartCode(code, OTHER)).toEqual(DONE);
  });

  it.each(["12345", "1234567", "12345a", "１２３４５６", " 123456", ""])("refuses the malformed code %j before any limit", async (code) => {
    const before = world.limitCalls.length;
    expect(await confirmCode(code)).toEqual(issue("proof", "MALFORMED"));
    expect(world.limitCalls).toHaveLength(before);
  });
});

describe("failures of ours cost no attempt", () => {
  it.each([["LINK", linkMode], ["OTP", codeMode]] as const)("when hashing is busy, in %s mode", async (_mode, input) => {
    await start(input);
    await register();
    const act = input === linkMode ? () => confirm() : () => confirmCode();
    world.hashing = () => { throw new IdentityUnavailableError("HASHING_BUSY"); };
    for (let i = 0; i < 12; i++) await expect(act()).rejects.toThrow(unavailable("HASHING_BUSY"));
    expect(attempts()).toBe(0);
    world.hashing = () => undefined;
    expect(await act()).toEqual(DONE);
  });

  it("when the key for codes is missing", async () => {
    await start(codeMode);
    await register();
    const matches = world.ports.proofs.codeMatches.bind(world.ports.proofs);
    world.ports.proofs.codeMatches = () => { throw new IdentityUnavailableError("KEY_UNAVAILABLE"); };
    for (let i = 0; i < 12; i++) await expect(confirmCode()).rejects.toThrow(unavailable("KEY_UNAVAILABLE"));
    world.ports.proofs.codeMatches = matches;
    expect(await confirmCode()).toEqual(DONE);
  });

  it.each([["an outage", new IdentityUnavailableError("DATABASE_UNAVAILABLE")], ["an unknown outcome", new IdentityUnavailableError("OUTCOME_UNKNOWN")], ["a bug", new Error("bug")]])(
    "but a wrong code does, even when recording it fails with %s", async (_name, failure) => {
      await start(codeMode);
      await register();
      const { code, wrongCode } = world;
      world.recording = (event) => { if (event.reason === "WRONG_CODE") throw failure; };
      for (let i = 0; i < 10; i++) await expect(restartCode(wrongCode, "owner@example.test")).rejects.toThrow(failure);
      // The recipient limit has to hold, because the attempt on the proof was rolled back.
      expect(await restartCode(code, "owner@example.test")).toEqual(INVALID);
    });

  it("but a bug of ours does", async () => {
    await register();
    world.hashing = () => { throw new Error("bug"); };
    await expect(confirm()).rejects.toThrow("bug");
    expect(attempts()).toBe(1);
  });

  it.each(["a\u0000b", "x".repeat(65), "a b", "", "ä"])("and the trace ID %j never reaches the database", async (traceId) => {
    await identity.authentication.register({ email: EMAIL, password: PASSWORD }, { ipAddress: "192.0.2.1", traceId });
    expect(world.state.events.map((e) => e.traceId)).toEqual([null, null]);
  });
  it("and a normal trace ID does", async () => {
    await register();
    expect(world.state.events.map((e) => e.traceId)).toEqual(["trace", "trace"]);
  });

  it("but a wrong password does, even when recording it fails", async () => {
    await register();
    world.interrupt({ 2: () => { throw new IdentityUnavailableError("DATABASE_UNAVAILABLE"); } });
    await expect(confirm("wrong password here")).rejects.toThrow(unavailable("DATABASE_UNAVAILABLE"));
    expect(attempts()).toBe(1);
  });

  it("keeps the attempt when giving it back fails as well, and reports the first failure", async () => {
    await register();
    world.hashing = () => { throw new IdentityUnavailableError("HASHING_BUSY"); };
    world.interrupt({ 2: () => { throw new IdentityUnavailableError("DATABASE_UNAVAILABLE"); } });
    await expect(confirm()).rejects.toThrow(unavailable("HASHING_BUSY"));
    expect(attempts()).toBe(1);
  });
});

describe("A1 default role at activation", () => {
  beforeEach(async () => { await start({ ...linkMode, defaultRole: "MEMBER" }); await register(); });

  it("assigns it together with the activation", async () => {
    expect(await confirm()).toEqual(DONE);
    expect(world.state.assigned).toEqual(new Map([[world.only().accountId, "role-1"]]));
  });

  it("refuses while the role has an identity permission, no mark or is missing, then works with the same proof", async () => {
    const role = world.state.role;
    if (!role) throw new Error("no role");
    for (const bad of [{ ...role, hasIdentityPermission: true }, { ...role, markedAsDefault: false }, undefined]) {
      world.state.role = bad;
      await expect(confirm()).rejects.toThrow(unavailable("DEFAULT_ROLE_UNSAFE"));
      expect([world.only().status, attempts(), world.state.assigned.size]).toEqual(["PENDING_VERIFICATION", 0, 0]);
    }
    expect(world.observed).toEqual(Array(3).fill({ code: "DEFAULT_ROLE_UNSAFE" }));
    world.state.role = role;
    expect(await confirm()).toEqual(DONE);
  });

  it("does not stop for a role that was retired meanwhile", async () => {
    if (world.state.role) world.state.role = { ...world.state.role, retired: true };
    expect(await confirm()).toEqual(DONE);
  });
});

describe("minimum answer time", () => {
  /** Holds every answer back until `end` is called. */
  const hold = () => {
    const asked: number[] = [];
    let end = (): void => undefined;
    const ended = new Promise<void>((done) => { end = done; });
    // What had happened when the wait began.
    let before: unknown;
    world.delay = (milliseconds) => { asked.push(milliseconds); before ??= { limits: world.limitCalls.length, transactions: world.transactions, hashed: world.hashed.length }; return ended; };
    return { asked, end, before: () => before };
  };
  const settled = async (answer: Promise<unknown>) => {
    let done = false;
    void answer.catch(() => undefined).then(() => { done = true; });
    for (let i = 0; i < 20; i++) await new Promise(setImmediate);
    return done;
  };
  const outage = () => { world.interrupt({ 1: () => { throw new IdentityUnavailableError("DATABASE_UNAVAILABLE"); } }); };

  it.each<[string, IdentityConfigurationInput, () => Promise<unknown>]>([
    ["registering a new address", linkMode, () => register("new@example.test")], ["registering a pending address", linkMode, () => register()],
    ["a resend for an unknown address", linkMode, () => resend("new@example.test")], ["a resend for a pending address", linkMode, () => resend()],
    ["an unknown link", linkMode, () => confirm(PASSWORD, "A".repeat(43))], ["a wrong password", linkMode, () => confirm(OTHER)], ["an activation", linkMode, () => confirm()], ["a restart", linkMode, () => restart()],
    ["a new password that resembles the address", linkMode, () => restart("owner@example.test")],
    ["a wrong code", codeMode, () => confirmCode(world.code === "000000" ? "000001" : "000000")], ["a code for an unknown address", codeMode, () => confirmCode("000000", PASSWORD, "new@example.test")],
    ["a code after too many tries", codeMode, async () => { world.delay = () => Promise.resolve(); for (let i = 0; i < 10; i++) await confirmCode("000000", PASSWORD, "new@example.test"); hold(); return confirmCode("000000", PASSWORD, "new@example.test"); }],
    ["an outage while registering", linkMode, () => { outage(); return register(); }], ["an outage during a resend", linkMode, () => { outage(); return resend(); }], ["an outage while confirming", linkMode, () => { outage(); return confirm(); }],
  ])("holds back %s", async (_name, input, act) => {
    await start({ ...input, limits: { minimumAnswerMs: 700 } });
    await register();
    world.interrupt({});
    hold();
    expect(await settled(act())).toBe(false);
  });
  it("starts after the limit per client and before any work that depends on the address, and then answers", async () => {
    await start({ ...linkMode, limits: { minimumAnswerMs: 700 } });
    const held = hold();
    const answer = register();
    expect(await settled(answer)).toBe(false);
    // The second one is for the database work alone, see login.test.ts.
    expect(held.asked).toEqual([700, 100]);
    expect(held.before()).toEqual({ limits: 1, transactions: 0, hashed: 0 });
    // The work itself does not wait.
    expect(world.state.accounts).toHaveLength(1);
    held.end();
    expect(await answer).toEqual(DONE);
  });
  it("passes an outage on afterwards", async () => {
    outage();
    await expect(register()).rejects.toEqual(unavailable("DATABASE_UNAVAILABLE"));
  });
  it("does not hold back what depends on the input or the client only", async () => {
    const held = hold();
    expect(await register("nobody")).toEqual(issue("email", "MALFORMED"));
    expect(await resend("nobody")).toEqual(issue("email", "MALFORMED"));
    expect(await send({ action: "CONFIRM_EXISTING_CREDENTIAL", email: EMAIL, code: "000000", password: PASSWORD })).toEqual(issue("proof", "WRONG_MODE"));
    world.delay = () => Promise.resolve();
    for (let i = 0; i < 10; i++) await resend(`a${String(i)}@example.test`);
    world.delay = () => new Promise(() => undefined);
    expect(await resend()).toMatchObject({ ok: false, error: { code: "RATE_LIMIT_EXCEEDED" } });
    expect(held.asked).toEqual([]);
  });
});
