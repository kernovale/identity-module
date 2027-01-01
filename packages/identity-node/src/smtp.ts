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
  const record = (value: unknown) => (typeof value === "object" && value !== null ? value : {}) as Record<string, unknown>;
  const { host, port, security, credentials, certificateAuthority, sender, template } = record(options);
  const problems: ConfigurationProblem[] = [];
  const need = (path: string, value: unknown, valid: boolean) => {
    if (!valid) problems.push({ path: `mail.${path}`, reason: value === undefined ? "MISSING" : "INVALID" });
  };
  need("host", host, text(host));
  need("port", port, Number.isInteger(port) && Number(port) >= 1 && Number(port) <= 65_535);
  // Without TLS, anyone on the way could read proofs and the SMTP password.
  need("security", security, security === "IMPLICIT" || security === "STARTTLS" || (security === "NONE" && LOCAL.includes(host)));
  const { user, password } = record(credentials);
  if (security !== "NONE" || credentials !== undefined) {
    need("credentials.user", user, text(user));
    need("credentials.password", password, typeof password === "string" && password !== "");
  }
  if (certificateAuthority !== undefined) need("certificateAuthority", certificateAuthority, typeof certificateAuthority === "string" && certificateAuthority.includes("-----BEGIN CERTIFICATE-----"));
  const { name, address } = record(sender);
  need("sender.name", name, text(name));
  need("sender.address", address, typeof address === "string" && ADDRESS.test(address));
  if (template !== undefined) need("template", template, typeof template === "function");
  return problems;
}

interface SmtpFailure { readonly command?: string | undefined; readonly response?: string | undefined; readonly responseCode?: number | undefined }
/**
 * Only an answer about this recipient or this mail is final. Everything else can be our own fault, such as a wrong password,
 * a refused sender or a blocked server (5.7.x), and must not cost the user the mail.
 */
const isRefusal = ({ command, response = "", responseCode = 0 }: SmtpFailure): boolean =>
  (command === "RCPT TO" || command === "DATA") && responseCode >= 550 && responseCode <= 559 && !/^\d{3}[ -]5\.7\./.test(response);

/** One connection for each mail. */
export function createSmtpSender(options: SmtpOptions): MailSender & StartupCheck {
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
        logger: false,
      });
      await new Promise<void>((resolve, reject) => {
        const end = (error?: Error | null) => {
          signal.removeEventListener("abort", abort);
          if (error) { connection.close(); reject(isRefusal(error as SmtpFailure) ? new MailRefusedError("refused by the server") : error); } else { connection.quit(); resolve(); }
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
