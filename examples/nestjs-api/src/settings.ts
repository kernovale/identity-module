// The packages never read the environment. This file is the only place that does.
import { Buffer } from "node:buffer";
import process from "node:process";
import { IdentityConfigurationError, type IdentityConfigurationInput } from "@kernovale/identity-core";
import type { KeyDefinition, SigningKeyDefinition, SmtpOptions } from "@kernovale/identity-node";

const optional = (name: string): string | undefined => process.env[name] || undefined;
export function required(name: string): string {
  const value = optional(name);
  if (value === undefined) throw new IdentityConfigurationError([{ path: name, reason: "MISSING" }]);
  return value;
}
const list = (text: string) => text.split(",").map((item) => item.trim());

/** The same for API and worker. Their fingerprints show a difference. */
export function identitySettings(): IdentityConfigurationInput {
  const confirmationPage = optional("IDENTITY_CONFIRMATION_PAGE");
  const proxies = required("IDENTITY_TRUSTED_PROXIES");
  const defaultRole = optional("IDENTITY_DEFAULT_ROLE");
  return {
    // createIdentity checks every value, so a wrong mode stops the start.
    verification: { mode: (optional("IDENTITY_VERIFICATION_MODE") ?? "LINK") as "LINK" | "OTP", ...(confirmationPage && { confirmationPage }) },
    // No second factor before M4. Administrators cannot sign in until then.
    mfa: { mode: "DISABLED" },
    accessTokens: { issuer: required("IDENTITY_TOKEN_ISSUER"), audience: required("IDENTITY_TOKEN_AUDIENCE") },
    productWords: list(required("IDENTITY_PRODUCT_WORDS")),
    trustedProxies: proxies === "none" ? "none" : list(proxies),
    ...(defaultRole && { defaultRole }),
  };
}

/** Lines from `pnpm keys`. Several keys in one list allow a rotation. */
export function keys(name: string): readonly KeyDefinition[] {
  const text = required(name);
  try {
    return (JSON.parse(text) as (Omit<KeyDefinition, "key"> & { key: string })[]).map((item) => ({ ...item, key: Buffer.from(item.key, "base64") }));
  } catch {
    // Without the cause: its message repeats the text, which holds a key.
    throw new IdentityConfigurationError([{ path: name, reason: "INVALID" }]);
  }
}

/** The same for the keys of access tokens, which are PEM texts. A key that only verifies also has an end. */
export function signingKeys(name: string): readonly SigningKeyDefinition[] {
  const text = required(name);
  try {
    return (JSON.parse(text) as (Omit<SigningKeyDefinition, "usableUntil"> & { usableUntil?: unknown })[]).map(({ usableUntil, ...item }) => {
      if (usableUntil === undefined) return item;
      // With a zone, or every server would read its own local time.
      if (typeof usableUntil !== "string" || !/^\d{4}-\d\d-\d\dT[\d:.]+(?:Z|[+-]\d\d:\d\d)$/.test(usableUntil)) throw new TypeError("no time with a zone");
      // JavaScript takes 30 February for 2 March.
      const day = usableUntil.slice(0, 10);
      if (!new Date(day).toISOString().startsWith(day)) throw new TypeError("no such day");
      return { ...item, usableUntil: new Date(usableUntil) };
    });
  } catch {
    throw new IdentityConfigurationError([{ path: name, reason: "INVALID" }]);
  }
}

export interface WebClient { readonly profile: "BROWSER_COOKIE" | "WEB_BFF"; readonly allowedOrigins: readonly string[] }
/** Undefined when only native clients use this API, without either variable. The module checks the origin. */
export function webClient(): WebClient | undefined {
  const origin = optional("WEB_ORIGIN");
  const given = optional("WEB_PROFILE");
  const profile = given ?? "BROWSER_COOKIE";
  if (profile !== "BROWSER_COOKIE" && profile !== "WEB_BFF") throw new IdentityConfigurationError([{ path: "WEB_PROFILE", reason: "INVALID" }]);
  if (given !== undefined) required("WEB_ORIGIN");
  return origin === undefined ? undefined : { profile, allowedOrigins: [origin] };
}

export function smtpSettings(): SmtpOptions {
  const [user, password] = [optional("SMTP_USER"), optional("SMTP_PASSWORD")];
  return {
    host: required("SMTP_HOST"),
    port: Number(required("SMTP_PORT")),
    security: required("SMTP_SECURITY") as SmtpOptions["security"],
    ...(user && password && { credentials: { user, password } }),
    sender: { name: required("MAIL_FROM_NAME"), address: required("MAIL_FROM_ADDRESS") },
  };
}

/** One line of JSON. The events of the packages hold no addresses, passwords or proofs. */
export const log = (event: object): void => { console.log(JSON.stringify({ time: new Date().toISOString(), ...event })); };

/** Configuration problems name only the setting. Other messages could repeat a value, so only their name is printed. */
export function refuseStart(error: unknown): void {
  console.error(error instanceof IdentityConfigurationError ? error.message : `start failed: ${error instanceof Error ? error.name : "unknown"}`);
  process.exitCode = 1;
}
