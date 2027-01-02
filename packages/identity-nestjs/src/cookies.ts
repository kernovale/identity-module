import type { IncomingMessage, ServerResponse } from "node:http";

type CookieName = "__Host-identity_refresh" | "__Host-identity_device" | "__Host-identity_bff";

export const readCookie = (request: IncomingMessage, name: CookieName): string | undefined =>
  (request.headers.cookie ?? "").split(";").map((part) => part.trim()).find((part) => part.startsWith(`${name}=`))?.slice(name.length + 1) || undefined;

/** No option weakens it. `__Host-` makes the browser insist on Secure, Path=/ and no Domain, so a sibling application cannot plant one. */
export function setCookie(response: ServerResponse, name: CookieName, value: string, seconds: number): void {
  if (!/^[\w.~-]*$/.test(value) || !Number.isSafeInteger(seconds) || seconds < 0) throw new TypeError(`no value or lifetime for ${name}`);
  const others = [response.getHeader("Set-Cookie") ?? []].flat().map(String).filter((cookie) => !cookie.startsWith(`${name}=`));
  response.setHeader("Set-Cookie", [...others, `${name}=${value}; Path=/; Max-Age=${String(seconds)}; Secure; HttpOnly; SameSite=Strict`]);
}
export const clearCookie = (response: ServerResponse, name: CookieName): void => { setCookie(response, name, "", 0); };

/** The secret that `setBffCookie` gave this browser. Look it up by its hash. */
export const readBffCookie = (request: IncomingMessage): string | undefined => readCookie(request, "__Host-identity_bff");
/** `secret` holds at least 256 random bits in base64url and is new for every login. Never a token of this module. */
export const setBffCookie = (response: ServerResponse, secret: string, seconds: number): void => { setCookie(response, "__Host-identity_bff", secret, seconds); };
export const clearBffCookie = (response: ServerResponse): void => { clearCookie(response, "__Host-identity_bff"); };
