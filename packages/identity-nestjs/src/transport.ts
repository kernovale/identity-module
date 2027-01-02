import type { IncomingMessage, ServerResponse } from "node:http";
import { IdentityConfigurationError, IdentityUnavailableError, type ConfigurationProblem, type CsrfProtectedOperation, type RefreshedCredentials, type RequestContext } from "@kernovale/identity-core";

export type TransportProfile = "WEB_BFF" | "BROWSER_COOKIE" | "NATIVE_TOKEN";

/**
 * The server side sessions of a product whose browsers never see a token. The Host stores the credentials, encrypted,
 * and gives the browser a secret of its own with `setBffCookie`. What a method throws is answered with 503.
 */
export interface BffSessions {
  /**
   * The access token stored for the browser of this request. Undefined without a cookie, or when nothing is stored for it.
   * Refreshes it first when it ends soon, with `identity.sessions.refresh` and this context. **Only one refresh of a session may run
   * at a time, over all processes**, and the new credentials are stored before anyone uses them: a second use of a refresh token ends the session.
   * After SESSION_INVALID delete the credentials and return undefined. After an error with the reason OUTCOME_UNKNOWN, or one that is no
   * `IdentityUnavailableError`, delete them and throw. `MemoryBffSessions` of the example shows all of it.
   */
  accessToken(request: IncomingMessage, context: RequestContext): Promise<string | undefined>;
  /** Stores the credentials of a new login under a new secret and sets the cookie. Ignores what the browser had before. */
  store(response: ServerResponse, credentials: RefreshedCredentials): Promise<void>;
  /**
   * Waits for a running refresh, calls `revoke` with the refresh token stored for the browser of this request, and then deletes the credentials.
   * Keeps them and rejects when `revoke` rejects. Does nothing when nothing is stored. Leaves the cookie alone.
   */
  forget(request: IncomingMessage, revoke: (refreshToken: string) => Promise<void>): Promise<void>;
}

/** How a mount hands over credentials. Set in the code of the Host; no request can choose. */
export type IdentityTransport =
  /** `allowedOrigins`: the pages that may call this API, compared exactly. HTTPS, or HTTP on localhost. */
  | { readonly profile: "WEB_BFF"; readonly allowedOrigins: readonly string[]; readonly sessions: BffSessions }
  /** Page and API must share one site, such as app.example.com and api.example.com. */
  | { readonly profile: "BROWSER_COOKIE"; readonly allowedOrigins: readonly string[] }
  | { readonly profile: "NATIVE_TOKEN" };

const FIELDS: Readonly<Record<string, readonly string[]>> = { WEB_BFF: ["profile", "allowedOrigins", "sessions"], BROWSER_COOKIE: ["profile", "allowedOrigins"], NATIVE_TOKEN: ["profile"] };
const isOrigin = (text: unknown) => typeof text === "string" && !text.includes("*") && URL.parse(text)?.origin === text && (text.startsWith("https://") || /^http:\/\/localhost(?::\d+)?$/.test(text));

/** Types are not trusted, because a wrong value here would open the CSRF check. */
export function checkTransport(transport: unknown): void {
  const given = (transport ?? {}) as Readonly<Record<string, unknown>>;
  const { profile, allowedOrigins, sessions } = given;
  const fields = typeof profile === "string" && Object.hasOwn(FIELDS, profile) ? FIELDS[profile] : undefined;
  if (!fields) throw new IdentityConfigurationError([{ path: "transport.profile", reason: profile === undefined ? "MISSING" : "INVALID" }]);
  const problems: ConfigurationProblem[] = Object.keys(given).filter((name) => !fields.includes(name)).map((name) => ({ path: `transport.${name}`, reason: "UNKNOWN_FIELD" }));
  if (fields.includes("allowedOrigins") && !(Array.isArray(allowedOrigins) && allowedOrigins.length > 0 && Array.from<unknown>(allowedOrigins).every(isOrigin))) {
    problems.push({ path: "transport.allowedOrigins", reason: allowedOrigins === undefined ? "MISSING" : "INVALID" });
  }
  if (fields.includes("sessions") && !["accessToken", "store", "forget"].every((name) => typeof (sessions as Record<string, unknown> | undefined)?.[name] === "function")) {
    problems.push({ path: "transport.sessions", reason: sessions === undefined ? "MISSING" : "INVALID" });
  }
  if (problems.length > 0) throw new IdentityConfigurationError(problems);
}

export interface Route {
  readonly method: "GET" | "POST";
  readonly path: string;
  /** OPTIONAL: nothing, or JSON. NONE: not read. */
  readonly body: "REQUIRED" | "OPTIONAL" | "NONE";
  /** Uses or sets a cookie, so it needs a listed origin and our header. */
  readonly csrf?: CsrfProtectedOperation;
  /** Its 503 says whether the same refresh token may be used again. */
  readonly tellsRetry?: true;
}
/** Everything else under the path is denied before its body is read. */
export function routesOf(profile: TransportProfile): readonly Route[] {
  const inBrowser = profile !== "NATIVE_TOKEN";
  const refresh: Route = { method: "POST", path: "/sessions/refresh", body: inBrowser ? "OPTIONAL" : "REQUIRED", tellsRetry: true, ...(inBrowser && { csrf: "REFRESH" }) };
  return [
    { method: "POST", path: "/auth/register", body: "REQUIRED" },
    { method: "POST", path: "/auth/email-verification/resend", body: "REQUIRED" },
    { method: "POST", path: "/auth/email-verification/confirm", body: "REQUIRED" },
    { method: "POST", path: "/auth/login", body: "REQUIRED", ...(inBrowser && { csrf: "LOGIN" }) },
    // A BFF refreshes in TypeScript, and its browser has nothing to refresh.
    ...(profile === "WEB_BFF" ? [] : [refresh]),
    { method: "POST", path: "/sessions/logout", body: "OPTIONAL", ...(inBrowser && { csrf: "LOGOUT" }) },
    { method: "GET", path: "/sessions/current", body: "NONE" },
    { method: "GET", path: "/sessions", body: "NONE" },
  ];
}

/** SEC-004. Does not depend on how the Host set up CORS. `SameSite` alone would let a sibling application through. */
export const passesCsrf = ({ headers }: IncomingMessage, allowedOrigins: readonly string[]): boolean =>
  headers.origin !== undefined && allowedOrigins.includes(headers.origin) && headers["x-identity-csrf"] === "1";

/** Undefined without the header. An empty text, which is never valid, for anything that is no bearer token. */
export const bearerOf = ({ headers }: IncomingMessage): string | undefined =>
  headers.authorization === undefined ? undefined : /^Bearer +([^\s]+)$/i.exec(headers.authorization)?.[1] ?? "";

/** The `BffSessions` of the Host failed. */
export class HostSessionsError extends Error { override readonly name = "HostSessionsError"; }
export async function askHost<T>(work: () => Promise<T>): Promise<T> {
  try {
    return await work();
  } catch (cause) {
    throw cause instanceof IdentityUnavailableError ? cause : new HostSessionsError("the BffSessions of the Host failed", { cause });
  }
}
