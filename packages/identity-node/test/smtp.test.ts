import { randomUUID } from "node:crypto";
import { afterEach, beforeAll, describe, expect, it } from "vitest";
import { createSmtpSender, MailRefusedError, type OutgoingMail, type SmtpOptions } from "../src/index.js";
import { createCertificate, createSmtpServer, readMail, type Certificate, type TestSmtpOptions, type TestSmtpServer } from "./smtp-server.js";
import { at } from "./support.js";

let certificate: Certificate;
let otherName: Certificate;
beforeAll(async () => { [certificate, otherName] = await Promise.all([createCertificate("localhost"), createCertificate("mail.example.test")]); });
const servers: TestSmtpServer[] = [];
afterEach(async () => { for (const server of servers.splice(0)) await server.close(); });
const serve = async (options?: TestSmtpOptions) => { const server = await createSmtpServer(options); servers.push(server); return server; };

const LINK = `https://app.example.test/verify#proof=${"Ab-_".repeat(10)}AbA`;
const sender = { name: "Kernovale", address: "no-reply@kernovale.test" };
const credentials = { user: "mailer", password: "smtp password" };
const mail = (content: Partial<Record<"to" | "link", string>> = {}): OutgoingMail => ({ messageId: randomUUID(), expiresAt: new Date("2027-01-01T13:05:00Z"), content: { type: "EMAIL_VERIFICATION", to: "Owner@example.test", link: LINK, ...content } });
const plain = (server: TestSmtpServer, more: Partial<SmtpOptions> = {}) => createSmtpSender({ host: "localhost", port: server.port, security: "NONE", sender, ...more });
const encrypted = (server: TestSmtpServer, security: "STARTTLS" | "IMPLICIT", ca: string | undefined) =>
  createSmtpSender({ host: "localhost", port: server.port, security, credentials, sender, ...(ca === undefined ? {} : { certificateAuthority: ca }) });
const soon = () => AbortSignal.timeout(5000);

describe("a delivered mail", () => {
  it("has the address, the link in one piece, and a message ID that stays", async () => {
    const server = await serve();
    const message = mail();
    await plain(server).send(message, soon());
    await plain(server).send(message, soon());
    const [first, second] = [at(server.mails, 0), at(server.mails, 1)];
    expect([first.from, first.to]).toEqual(["<no-reply@kernovale.test>", ["<Owner@example.test>"]]);
    const { headers, text } = readMail(first.data);
    expect(text.split("\n")).toContain(LINK);
    expect(text).toContain("until 2027-01-01 13:05 UTC");
    expect(headers.get("message-id")).toBe(`<${message.messageId}@kernovale.test>`);
    expect(readMail(second.data).headers.get("message-id")).toBe(headers.get("message-id"));
    expect(headers.get("from")).toBe("Kernovale <no-reply@kernovale.test>");
    expect(headers.get("auto-submitted")).toBe("auto-generated");
    expect(headers.get("subject")).toBe("Confirm your email address for Kernovale");
  });
  it("keeps the longest link in one piece", async () => {
    const server = await serve();
    const link = `https://app.example.test/${"p".repeat(1375)}#proof=${"A".repeat(43)}`;
    await plain(server).send(mail({ link }), soon());
    expect(readMail(at(server.mails, 0).data).text.split("\n")).toContain(link);
  });
  it("has the code, or for a notice neither code nor link", async () => {
    const server = await serve();
    await plain(server).send({ ...mail(), content: { type: "EMAIL_VERIFICATION", to: "a@example.test", code: "012345" } }, soon());
    await plain(server).send({ ...mail(), content: { type: "ACCOUNT_EXISTS_NOTICE", to: "a@example.test" } }, soon());
    expect(readMail(at(server.mails, 0).data).text.split("\n")).toContain("012345");
    expect(readMail(at(server.mails, 1).data).text).not.toMatch(/https?:|\d{6}/);
  });
  it("uses the texts of the Host", async () => {
    const server = await serve();
    await plain(server, { template: ({ content }, product) => ({ subject: `Grüße von ${product}`, text: `.\n..\n${"link" in content ? content.link : ""}\n` }) }).send(mail(), soon());
    const { headers, text } = readMail(at(server.mails, 0).data);
    expect(headers.get("subject")).toMatch(/^=\?UTF-8\?/i);
    expect(text.split("\n").slice(0, 3)).toEqual([".", "..", LINK]);
  });
});

describe("TLS", () => {
  it.each(["STARTTLS", "IMPLICIT"] as const)("encrypts and logs in with %s", async (security) => {
    const server = await serve({ certificate, startTls: true, implicitTls: security === "IMPLICIT" });
    await encrypted(server, security, certificate.cert).send(mail(), soon());
    expect(at(server.mails, 0)).toMatchObject({ encrypted: true, user: "mailer" });
  });
  it.each(["STARTTLS", "IMPLICIT"] as const)("refuses an unknown or wrong certificate with %s, whatever the environment says", async (security) => {
    const before = process.env["NODE_TLS_REJECT_UNAUTHORIZED"];
    process.env["NODE_TLS_REJECT_UNAUTHORIZED"] = "0";
    try {
      for (const [shown, trusted] of [[certificate, undefined], [otherName, otherName.cert]] as const) {
        const server = await serve({ certificate: shown, startTls: true, implicitTls: security === "IMPLICIT" });
        const error = await encrypted(server, security, trusted).send(mail(), soon()).catch((reason: unknown) => reason);
        expect(String(error)).toMatch(/self-signed certificate|does not match certificate/);
        expect(error).not.toBeInstanceOf(MailRefusedError);
        expect(server.commands.filter((command) => !/^(EHLO|STARTTLS)/.test(command))).toEqual([]);
      }
    } finally {
      if (before === undefined) delete process.env["NODE_TLS_REJECT_UNAUTHORIZED"]; else process.env["NODE_TLS_REJECT_UNAUTHORIZED"] = before;
    }
  });
  it("refuses TLS 1.1", async () => {
    const server = await serve({ certificate, implicitTls: true, maxTls: "TLSv1.1" });
    await expect(encrypted(server, "IMPLICIT", certificate.cert).send(mail(), soon())).rejects.toThrow();
    expect(server.commands).toEqual([]);
  });
  it.each([["does not offer", false, "502 unknown"], ["refuses", true, "454 not now"]])("sends nothing when the server %s STARTTLS", async (_, startTls, STARTTLS) => {
    const server = await serve({ certificate, startTls, replies: { STARTTLS } });
    await expect(encrypted(server, "STARTTLS", certificate.cert).send(mail(), soon())).rejects.toThrow("STARTTLS");
    expect(server.commands.filter((command) => !/^(EHLO|STARTTLS)/.test(command))).toEqual([]);
  });
});

describe("answers of the server", () => {
  const outcome = async (options: TestSmtpOptions, more?: Partial<SmtpOptions>) => {
    const server = await serve(options);
    return plain(server, more).send(mail(), soon()).then(() => "sent", (error: unknown) => (error instanceof MailRefusedError ? "refused" : "retry"));
  };
  it.each([
    ["RCPT", "550 5.1.1 unknown user", "refused"], ["RCPT", "550-5.1.1 no such\r\n550 5.1.1 user", "refused"], ["RCPT", "550 5.1.10 null MX", "refused"],
    ["RCPT", "550 no such user", "retry"], ["RCPT", "550 5.1.0 sender rejected", "retry"], ["RCPT", "550 5.1.7 bad sender syntax", "retry"], ["RCPT", "553 5.1.8 sender domain not found", "retry"], ["RCPT", "554 5.5.1 no valid sender", "retry"],
    ["RCPT", "450 5.1.1 odd", "retry"], ["RCPT", "552 5.2.2 mailbox full", "refused"],
    ["RCPT", "550 5.7.1 relaying denied", "retry"], ["RCPT", "554 5.7.1 blocked", "retry"], ["RCPT", "450 4.2.1 greylisted", "retry"], ["RCPT", "452 too many", "retry"], ["RCPT", "421 closing", "retry"],
    ["RCPT", "530 authentication required", "retry"], ["RCPT", "503 bad sequence", "retry"], ["RCPT", "CLOSE", "retry"],
    ["CONTENT", "550 5.1.1 no such user", "refused"], ["CONTENT", "554 5.2.252 SendAsDenied", "retry"], ["CONTENT", "554 5.2.0 SubmissionQuotaExceededException", "retry"], ["CONTENT", "554 5.2.2 quota", "retry"], ["CONTENT", "552 5.2.3 too long", "retry"],
    ["RCPT", "550 5.2.1 disabled", "refused"], ["RCPT", "550 5.2.252 throttled", "retry"], ["RCPT", "550 5.2.0 other", "retry"], ["CONTENT", "554 Email address is not verified", "retry"], ["CONTENT", "550 5.4.5 quota exceeded", "retry"], ["CONTENT", "554 5.7.1 spam", "retry"], ["CONTENT", "451 later", "retry"], ["CONTENT", "CLOSE", "retry"],
    ["DATA", "554 no", "retry"], ["DATA", "451 later", "retry"],
    ["MAIL", "550 sender unknown", "retry"], ["MAIL", "553 5.1.8 bad sender", "retry"], ["GREETING", "554 go away", "retry"], ["GREETING", "CLOSE", "retry"], ["EHLO", "550 no", "retry"],
  ] as const)("%s %s: %s", async (command, reply, expected) => {
    for (const pipelining of [false, true]) expect(await outcome({ pipelining, replies: { [command]: reply } })).toBe(expected);
  });
  it("retries when the login fails or nobody listens", async () => {
    expect(await outcome({ replies: { AUTH: "535 5.7.8 wrong password" } }, { credentials })).toBe("retry");
    const server = await serve();
    await server.close();
    await expect(plain(server).send(mail(), soon())).rejects.not.toBeInstanceOf(MailRefusedError);
  });
  it("counts a mail as sent when only the goodbye fails", async () => {
    for (const QUIT of ["CLOSE", "500 no"]) expect(await outcome({ replies: { QUIT } })).toBe("sent");
  });
  it("lets go of a server that never answers the goodbye", async () => {
    const server = await serve({ replies: { QUIT: "HANG" } });
    await plain(server).send(mail(), soon());
    expect(server.mails).toHaveLength(1);
    await expect.poll(server.open, { timeout: 3000 }).toBe(0);
  });
  it.each(["GREETING", "EHLO", "RCPT", "CONTENT"] as const)("stops and closes the connection when %s hangs", async (command) => {
    const server = await serve({ replies: { [command]: "HANG" } });
    const abort = new AbortController();
    const sending = plain(server).send(mail(), abort.signal);
    setTimeout(() => { abort.abort(); }, 100);
    await expect(sending).rejects.toThrow("aborted");
    await expect.poll(server.open).toBe(0);
    expect(server.mails).toEqual([]);
  });
  it("does not connect after the signal has aborted", async () => {
    const server = await serve();
    await expect(plain(server).send(mail(), AbortSignal.abort())).rejects.toThrow();
    expect(server.commands).toEqual([]);
  });
});

describe("injection (ASVS V1.3.11)", () => {
  it.each(["a@example.test\r\nBcc: b@example.test", "a@example.test\nX: y", "a@example.test>\r\nRCPT TO:<b@example.test", "a@example.test,b@example.test", "a@example.test b@example.test",
    "<a@example.test>", "Name <a@example.test>", "a@example.test\0", "a", "", "ä@example.test", "a@b@example.test"])("refuses %j as the recipient", async (to) => {
    const server = await serve();
    await expect(plain(server).send(mail({ to }), soon())).rejects.toBeInstanceOf(MailRefusedError);
    expect(server.commands).toEqual([]);
  });
  it("sends to one address with every character that Core accepts", async () => {
    const server = await serve();
    const to = "!#$%&'*+/=?^_`{|}~-@example.test";
    await plain(server).send(mail({ to }), soon());
    expect(at(server.mails, 0).to).toEqual([`<${to}>`]);
  });
  it("refuses a subject with a line break", async () => {
    const server = await serve();
    await expect(plain(server, { template: () => ({ subject: "Hi\r\nBcc: b@example.test", text: "x" }) }).send(mail(), soon())).rejects.toThrow("control characters");
    expect(server.commands).toEqual([]);
  });
  it("keeps commands and headers inside the text", async () => {
    const server = await serve();
    const text = "one\r\n.\r\nMAIL FROM:<evil@example.test>\r\n\r\nBcc: b@example.test\r\n";
    await plain(server, { template: () => ({ subject: "Hi", text }) }).send(mail(), soon());
    expect(server.mails).toHaveLength(1);
    expect(server.commands.filter((command) => command.startsWith("MAIL"))).toHaveLength(1);
    const received = readMail(at(server.mails, 0).data);
    expect(received.headers.has("bcc")).toBe(false);
    expect(received.text.trimEnd()).toBe(text.replaceAll("\r\n", "\n").trimEnd());
  });
});

describe("settings", () => {
  const good: SmtpOptions = { host: "smtp.example.test", port: 587, security: "STARTTLS", credentials, sender };
  it("accepts complete ones", async () => {
    for (const options of [good, { ...good, security: "IMPLICIT", port: 465 }, { host: "127.0.0.1", port: 1025, security: "NONE", sender }] as const) expect(await createSmtpSender(options).check()).toEqual([]);
  });
  it("ignores later changes of the options", async () => {
    const server = await serve({ certificate, startTls: true });
    const options = { host: "localhost", port: server.port, security: "STARTTLS" as SmtpOptions["security"], credentials: { ...credentials }, sender: { ...sender }, certificateAuthority: certificate.cert };
    const smtp = createSmtpSender(options);
    Object.assign(options, { security: "NONE", port: 1 });
    options.credentials.user = "other";
    options.sender.address = "other@example.test";
    await smtp.send(mail(), soon());
    expect(at(server.mails, 0)).toMatchObject({ encrypted: true, user: "mailer", from: "<no-reply@kernovale.test>" });
  });
  it.each<[string, unknown, { path: string; reason: string }[]]>([
    ["nothing", undefined, ["host", "port", "security", "credentials.user", "credentials.password", "sender.name", "sender.address"].map((path) => ({ path: `mail.${path}`, reason: "MISSING" }))],
    ["no TLS to another host", { ...good, security: "NONE" }, [{ path: "mail.security", reason: "INVALID" }]],
    ["no TLS to a name that only looks local", { ...good, host: "localhost.example.test", security: "NONE" }, [{ path: "mail.security", reason: "INVALID" }]],
    ["optional TLS", { ...good, security: "OPPORTUNISTIC" }, [{ path: "mail.security", reason: "INVALID" }]],
    ["no credentials", { ...good, credentials: undefined }, [{ path: "mail.credentials.user", reason: "MISSING" }, { path: "mail.credentials.password", reason: "MISSING" }]],
    ["a port out of range", { ...good, port: 65_536 }, [{ path: "mail.port", reason: "INVALID" }]],
    ["a line break in the name", { ...good, sender: { ...sender, name: "A\r\nBcc: b@example.test" } }, [{ path: "mail.sender.name", reason: "INVALID" }]],
    ["a name inside the address", { ...good, sender: { ...sender, address: "A <a@example.test>" } }, [{ path: "mail.sender.address", reason: "INVALID" }]],
    ["unknown fields", { ...good, tls: {}, credentials: { ...credentials, pass: "x" }, sender: { ...sender, replyTo: "x" } }, [{ path: "mail.tls", reason: "UNKNOWN_FIELD" }, { path: "mail.credentials.pass", reason: "UNKNOWN_FIELD" }, { path: "mail.sender.replyTo", reason: "UNKNOWN_FIELD" }]],
    ["a file name as authority", { ...good, certificateAuthority: "/etc/ca.pem" }, [{ path: "mail.certificateAuthority", reason: "INVALID" }]],
  ])("refuses %s and then sends nothing", async (_, options, problems) => {
    const refused = createSmtpSender(options as SmtpOptions);
    expect(await refused.check()).toEqual(problems);
    await expect(refused.send(mail(), soon())).rejects.toThrow("the mail settings are invalid");
  });
});
