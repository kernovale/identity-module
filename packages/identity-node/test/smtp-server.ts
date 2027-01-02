import { execFile } from "node:child_process";
import { mkdtemp, readFile, rm } from "node:fs/promises";
import { createServer, type Server, type Socket } from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { createSecureContext, TLSSocket } from "node:tls";
import { promisify } from "node:util";

export interface Certificate { readonly cert: string; readonly key: string }
/** A self-signed certificate. Node.js cannot create one. */
export async function createCertificate(name: string): Promise<Certificate> {
  const folder = await mkdtemp(join(tmpdir(), "smtp-"));
  try {
    const [cert, key] = [join(folder, "cert.pem"), join(folder, "key.pem")];
    await promisify(execFile)("openssl", ["req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes", "-days", "2",
      "-subj", `/CN=${name}`, "-addext", `subjectAltName=DNS:${name}`, "-keyout", key, "-out", cert]);
    return { cert: await readFile(cert, "utf8"), key: await readFile(key, "utf8") };
  } finally {
    await rm(folder, { recursive: true });
  }
}

export interface ReceivedMail { readonly from: string; readonly to: readonly string[]; readonly data: string; readonly encrypted: boolean; readonly user: string | undefined }
export interface TestSmtpOptions {
  readonly certificate?: Certificate;
  readonly implicitTls?: boolean;
  readonly startTls?: boolean;
  /** Replies to a command instead of the normal answer. "HANG" never answers, "CLOSE" ends the connection. */
  readonly replies?: Partial<Record<"GREETING" | "EHLO" | "STARTTLS" | "AUTH" | "MAIL" | "RCPT" | "DATA" | "CONTENT" | "QUIT", string>>;
  readonly pipelining?: boolean;
  readonly maxTls?: "TLSv1.1";
}
export interface TestSmtpServer { readonly port: number; readonly mails: ReceivedMail[]; readonly commands: string[]; readonly open: () => number; replies: TestSmtpOptions["replies"]; beforeAccept: () => Promise<void>; close(): Promise<void> }

/** A small SMTP server on localhost that keeps what it gets. */
export async function createSmtpServer(options: TestSmtpOptions = {}): Promise<TestSmtpServer> {
  const mails: ReceivedMail[] = [];
  const commands: string[] = [];
  const sockets = new Set<Socket>();
  const secure = (socket: Socket) => {
    const secured = new TLSSocket(socket, { isServer: true, secureContext: createSecureContext({ ...options.certificate, ...(options.maxTls ? { minVersion: options.maxTls, maxVersion: options.maxTls, ciphers: "DEFAULT@SECLEVEL=0" } : {}) }) });
    secured.on("error", () => undefined);
    return secured;
  };
  const serve = (socket: Socket, encrypted: boolean, greet: boolean) => {
    let buffer = "";
    let content = false;
    let [from, user]: (string | undefined)[] = [];
    let to: string[] = [];
    const reply = (command: keyof NonNullable<TestSmtpOptions["replies"]>, normal: string, then: () => void = () => undefined) => {
      const answer = api.replies?.[command];
      if (answer === "HANG") return;
      if (answer === "CLOSE") { socket.destroy(); return; }
      socket.write(`${answer ?? normal}\r\n`);
      if (answer === undefined || /^[23]/.test(answer)) then();
    };
    const line = (text: string) => {
      commands.push(text);
      const verb = text.slice(0, 4).toUpperCase();
      if (verb === "EHLO") reply("EHLO", ["250-test", ...(options.startTls && !encrypted ? ["250-STARTTLS"] : []), ...(options.pipelining ? ["250-PIPELINING"] : []), "250 AUTH PLAIN"].join("\r\n"));
      else if (verb === "STAR") reply("STARTTLS", "220 go", () => { socket.removeAllListeners("data"); serve(secure(socket), true, false); });
      else if (verb === "AUTH") reply("AUTH", "235 ok", () => { user = Buffer.from(text.split(" ")[2] ?? "", "base64").toString().split("\0")[1]; });
      else if (verb === "MAIL") reply("MAIL", "250 ok", () => { from = text.slice(10); to = []; });
      else if (verb === "RCPT") reply("RCPT", "250 ok", () => { to.push(text.slice(8)); });
      else if (verb === "DATA") { if (to.length === 0) socket.write("554 no valid recipients\r\n"); else reply("DATA", "354 go", () => { content = true; }); }
      else if (verb === "QUIT") reply("QUIT", "221 bye", () => { socket.end(); });
      else socket.write("500 unknown\r\n");
    };
    socket.on("data", (chunk: Buffer) => {
      buffer += chunk.toString("latin1");
      for (;;) {
        const end = buffer.indexOf(content ? "\r\n.\r\n" : "\r\n");
        if (end < 0) return;
        const text = buffer.slice(0, end);
        buffer = buffer.slice(end + (content ? 5 : 2));
        if (!content) { line(text); continue; }
        content = false;
        const mail = { from: from ?? "", to, data: text.replaceAll("\r\n..", "\r\n."), encrypted, user };
        void api.beforeAccept().then(() => { reply("CONTENT", "250 accepted", () => { mails.push(mail); }); });
      }
    });
    if (greet) reply("GREETING", "220 test");
  };
  const server: Server = createServer((socket) => {
    sockets.add(socket);
    socket.on("error", () => undefined).on("close", () => sockets.delete(socket));
    if (options.implicitTls) serve(secure(socket), true, true); else serve(socket, false, true);
  });
  await new Promise<void>((done) => { server.listen(0, "127.0.0.1", done); });
  const address = server.address();
  const api: TestSmtpServer = {
    port: typeof address === "object" && address ? address.port : 0, mails, commands, open: () => sockets.size, replies: options.replies, beforeAccept: () => Promise.resolve(),
    close: () => new Promise((done) => { for (const socket of sockets) socket.destroy(); server.close(() => { done(); }); }),
  };
  return api;
}

/** Headers and decoded text of a received mail. */
export function readMail(data: string): { readonly headers: ReadonlyMap<string, string>; readonly text: string } {
  const split = data.indexOf("\r\n\r\n");
  const headers = new Map(data.slice(0, split).replace(/\r\n[ \t]+/g, " ").split("\r\n").map((line) => {
    const colon = line.indexOf(":");
    return [line.slice(0, colon).toLowerCase(), line.slice(colon + 1).trim()] as const;
  }));
  const body = data.slice(split + 4);
  const encoding = headers.get("content-transfer-encoding");
  const text = encoding === "quoted-printable" ? Buffer.from(body.replace(/=\r\n/g, "").replace(/=([0-9A-F]{2})/g, (_, hex: string) => String.fromCharCode(Number.parseInt(hex, 16))), "latin1").toString("utf8")
    : encoding === "base64" ? Buffer.from(body, "base64").toString("utf8") : body;
  return { headers, text: text.replaceAll("\r\n", "\n") };
}
