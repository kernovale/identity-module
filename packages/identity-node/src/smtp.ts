import type { ConfigurationProblem, StartupCheck } from "@kernovale/identity-core";
import MailComposer from "nodemailer/lib/mail-composer";
import SMTPConnection from "nodemailer/lib/smtp-connection";
import { defaultTemplate, MailRefusedError, type MailSender, type MailTemplate } from "./mail.js";

export interface SmtpOptions {
  readonly host: string;
  readonly port: number;
  /** IMPLICIT: TLS from the first byte, usually port 465. STARTTLS: required upgrade, usually port 587. NONE: only for localhost. */
  readonly security: "IMPLICIT" | "STARTTLS" | "NONE";
  /** Required, except with NONE. */
  readonly credentials?: { readonly user: string; readonly password: string };
  /** PEM certificates of a private authority. Replaces the built-in authorities. */
  readonly certificateAuthority?: string;
  /** The name is also how the default texts call the product. */
  readonly sender: { readonly name: string; readonly address: string };
  readonly template?: MailTemplate;
}

const LOCAL: readonly unknown[] = ["localhost", "127.0.0.1", "::1"];
const ADDRESS = /^[^\s@<>"(),:;\\[\]\p{Cc}]+@[A-Za-z0-9.-]+$/u;
const text = (value: unknown): value is string => typeof value === "string" && value.trim() !== "" && !/\p{Cc}/u.test(value);

/** Values come from the configuration of a Host, so their types prove nothing. */
function problemsOf(options: unknown): readonly ConfigurationProblem[] {
  const problems: ConfigurationProblem[] = [];
  const record = (value: unknown, fields: readonly string[], prefix = "mail.") => {
    const found = (typeof value === "object" && value !== null ? value : {}) as Record<string, unknown>;
    for (const field of Object.keys(found)) if (!fields.includes(field)) problems.push({ path: prefix + field, reason: "UNKNOWN_FIELD" });
    return found;
  };
  const { host, port, security, credentials, certificateAuthority, sender, template } = record(options, ["host", "port", "security", "credentials", "certificateAuthority", "sender", "template"]);
  const need = (path: string, value: unknown, valid: boolean) => {
    if (!valid) problems.push({ path: `mail.${path}`, reason: value === undefined ? "MISSING" : "INVALID" });
  };
  need("host", host, text(host));
  need("port", port, Number.isInteger(port) && Number(port) >= 1 && Number(port) <= 65_535);
  // Without TLS, anyone on the way could read proofs and the SMTP password.
  need("security", security, security === "IMPLICIT" || security === "STARTTLS" || (security === "NONE" && LOCAL.includes(host)));
  const { user, password } = record(credentials, ["user", "password"], "mail.credentials.");
  if (security !== "NONE" || credentials !== undefined) {
    need("credentials.user", user, text(user));
    need("credentials.password", password, typeof password === "string" && password !== "");
  }
  if (certificateAuthority !== undefined) need("certificateAuthority", certificateAuthority, typeof certificateAuthority === "string" && certificateAuthority.includes("-----BEGIN CERTIFICATE-----"));
  const { name, address } = record(sender, ["name", "address"], "mail.sender.");
  need("sender.name", name, text(name));
  need("sender.address", address, typeof address === "string" && ADDRESS.test(address));
  if (template !== undefined) need("template", template, typeof template === "function");
  return problems;
}

interface SmtpFailure { readonly command?: string | undefined; readonly response?: string | undefined }
/** RFC 3463: no such mailbox, system or syntax, mailbox moved, or no mail accepted there. */
const NO_SUCH_RECIPIENT = /^5\d\d[ -]5\.1\.(?:1|2|3|6|10)(?!\d)/;
/** Mailbox disabled or full. After the content, Exchange Online uses 5.2.x for faults of the sending mailbox. */
const MAILBOX_CLOSED = /^5\d\d[ -]5\.2\.[12](?!\d)/;
/**
 * Only an answer that names the recipient as the reason is final. Everything else can be our own fault, such as a refused
 * sender, which many servers report at RCPT, or a used up quota. It must not cost the user the mail.
 */
const isRefusal = ({ command, response = "" }: SmtpFailure): boolean => 
  ((command === "RCPT TO" || command === "DATA") && NO_SUCH_RECIPIENT.test(response)) || (command === "RCPT TO" && MAILBOX_CLOSED.test(response));

/** How long a server may take to answer QUIT, and then to close its side. */
const GOODBYE_MILLISECONDS = 1000;

/** One connection for each mail. Later changes of the options have no effect. */
export function createSmtpSender(given: SmtpOptions): MailSender & StartupCheck {
  const source = given as SmtpOptions | undefined;
  const options = { ...given, ...(source?.credentials && { credentials: { ...source.credentials } }), ...(source?.sender && { sender: { ...source.sender } }) };
  const problems = problemsOf(options);
  return {
    check: () => Promise.resolve(problems),
    async send(mail, signal) {
      if (problems.length > 0) throw new Error("the mail settings are invalid");
      const { host, port, security, credentials, certificateAuthority, sender, template = defaultTemplate } = options;
      const { to } = mail.content;
      // Core accepts only ASCII addresses without separators. Checked again, because here a line break would be a command.
      if (!ADDRESS.test(to) || /[^\x21-\x7e]/.test(to)) throw new MailRefusedError("invalid recipient");
      const { subject, text: body } = template(mail, sender.name);
      if (/\p{Cc}/u.test(subject)) throw new Error("the subject contains control characters");
      const message = await new MailComposer({
        from: { name: sender.name, address: sender.address }, to: { name: "", address: to }, subject, text: body,
        messageId: `<${mail.messageId}@${sender.address.slice(sender.address.lastIndexOf("@") + 1)}>`,
        // Keeps out-of-office replies away (RFC 3834).
        headers: { "Auto-Submitted": "auto-generated" },
        disableFileAccess: true, disableUrlAccess: true,
      }).compile().build();
      signal.throwIfAborted();

      const connection = new SMTPConnection({
        host, port, secure: security === "IMPLICIT", requireTLS: security === "STARTTLS", ignoreTLS: security === "NONE",
        // Explicit, so that NODE_TLS_REJECT_UNAUTHORIZED cannot switch the check off.
        tls: { rejectUnauthorized: true, minVersion: "TLSv1.2", ...(certificateAuthority === undefined ? {} : { ca: certificateAuthority }) },
        socketCloseTimeout: GOODBYE_MILLISECONDS, logger: false,
      });
      await new Promise<void>((resolve, reject) => {
        const end = (error?: Error | null) => {
          signal.removeEventListener("abort", abort);
          if (error) { connection.close(); reject(isRefusal(error as SmtpFailure) ? new MailRefusedError("refused by the server") : error); } else {
            connection.quit();
            // The mail is out. A server that ignores QUIT must not keep the process alive.
            setTimeout(() => { connection.close(); }, GOODBYE_MILLISECONDS).unref();
            resolve();
          }
        };
        const abort = () => { end(new Error("aborted")); };
        signal.addEventListener("abort", abort, { once: true });
        // Stays attached: an error after the end must not stop the process.
        connection.on("error", end);
        const deliver = (error?: Error | null) => {
          if (error) { end(error); return; }
          connection.send({ from: sender.address, to: [to] }, message, end);
        };
        connection.connect((error) => {
          if (error || !credentials) deliver(error);
          else connection.login({ user: credentials.user, credentials: { user: credentials.user, pass: credentials.password } }, deliver);
        });
      });
    },
  };
}
