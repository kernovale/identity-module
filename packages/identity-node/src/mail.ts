import type { MailContent } from "@kernovale/identity-core";

export type SendableContent = Exclude<MailContent, { readonly type: "DISCARDED" }>;
export interface OutgoingMail {
  /** Stable over retries, so a provider or mailbox can recognize a duplicate. */
  readonly messageId: string;
  /** When the link or code inside ends. */
  readonly expiresAt: Date;
  readonly content: SendableContent;
}
/** Hands one mail to a provider. Any error except MailRefusedError means: try again later. */
export interface MailSender {
  /** Must stop when the signal aborts. The worker stops waiting then in any case. */
  send(mail: OutgoingMail, signal: AbortSignal): Promise<void>;
}
/** The provider refused this recipient or mail for good. */
export class MailRefusedError extends Error { override readonly name = "MailRefusedError"; }

export interface MailText { readonly subject: string; readonly text: string }
/** Writes the mail. A Host replaces it for other words or languages. It gets the link or code, so it must not log. */
export type MailTemplate = (mail: OutgoingMail, product: string) => MailText;

export const defaultTemplate: MailTemplate = ({ content, expiresAt }, product) => {
  if (content.type === "ACCOUNT_EXISTS_NOTICE") {
    return {
      subject: `You already have an account at ${product}`,
      text: `Someone asked to register this email address at ${product}, or to confirm it again.\n\nThe address already belongs to an account, so nothing was changed. If this was you, sign in as usual. If not, you can ignore this email.\n`,
    };
  }
  if (content.type === "REFRESH_TOKEN_REUSE_NOTICE") {
    return {
      subject: `One of your sessions at ${product} was ended`,
      text: `We ended one of your sessions at ${product}, because its sign-in data was used twice. Somebody may have copied it, or a connection failed at the wrong moment.\n\nYour other sessions still work. Sign in again on the device that was signed out. If that happens again or you notice something unusual, change your password.\n`,
    };
  }
  const until = `${expiresAt.toISOString().slice(0, 16).replace("T", " ")} UTC`;
  const proof = "link" in content ? `Open this link to confirm your email address:\n\n${content.link}` : `Enter this code to confirm your email address:\n\n${content.code}`;
  return {
    subject: `Confirm your email address for ${product}`,
    text: `${proof}\n\nIt works once, until ${until}. You also need the password you chose.\n\nIf you did not register at ${product}, ignore this email and do not pass it on.\n`,
  };
};
