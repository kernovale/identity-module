import type { ConfirmEmailCommand, LoginCommand, RegisterCommand, ResendCommand, VerificationMode } from "@kernovale/identity-core";
import { Refusal, type FieldError } from "./problems.js";
import type { TransportProfile } from "./transport.js";

// The closed schemas of the OpenAPI file. What a value must look like is decided by Core, for every caller.

type Field = Exclude<FieldError["field"], "body">;
const refuse = (...errors: FieldError[]) => new Refusal("VALIDATION_FAILED", { errors });

function object(body: unknown): Record<string, unknown> {
  if (typeof body !== "object" || body === null || Array.isArray(body)) throw refuse({ field: "body", reason: "MALFORMED" });
  return body as Record<string, unknown>;
}

/** These fields, each a text that is not empty, and nothing else. */
function read<F extends Field, O extends Field = never>(body: Record<string, unknown>, names: readonly F[], optional: readonly O[] = []): Record<F, string> & Partial<Record<O, string>> {
  const errors: FieldError[] = Object.keys(body).some((name) => !([...names, ...optional] as readonly string[]).includes(name)) ? [{ field: "body", reason: "UNKNOWN_FIELD" }] : [];
  for (const field of [...names, ...optional]) {
    const value = body[field];
    if (value === undefined) { if (!(optional as readonly Field[]).includes(field)) errors.push({ field, reason: "REQUIRED" }); }
    else if (typeof value !== "string" || value === "") errors.push({ field, reason: "MALFORMED" });
  }
  if (errors.length > 0) throw refuse(...errors);
  return body as Record<F, string> & Partial<Record<O, string>>;
}

export const readRegister = (body: unknown): RegisterCommand => read(object(body), ["email", "password"]);
export const readResend = (body: unknown): ResendCommand => read(object(body), ["email"]);

/** Browsers keep their device secret in a cookie, so only native clients may send one here. */
export const readLogin = (body: unknown, profile: TransportProfile): LoginCommand =>
  read(object(body), ["email", "password"], profile === "NATIVE_TOKEN" ? ["deviceName", "deviceToken"] : ["deviceName"]);
export const readRefresh = (body: unknown) => read(object(body), ["refreshToken"]);
export const readLogout = (body: unknown) => read(object(body), [], ["refreshToken"]);
/** A browser sends no token in a body. Accepting one silently would hide a dangerous client. */
export const readNothing = (body: unknown): void => { read(object(body), []); };

/** Other parameters are ignored, as on every route. What is not one plain value becomes one that Core refuses. */
export function readPage(url: string | undefined): { limit?: number; cursor?: string } {
  const query = new URLSearchParams(/\?(.*)$/s.exec(url ?? "")?.[1]);
  const [limits, cursors] = [query.getAll("limit"), query.getAll("cursor")];
  return {
    ...(limits.length > 0 && { limit: limits.length === 1 && /^\d{1,3}$/.test(limits[0] ?? "") ? Number(limits[0]) : NaN }),
    ...(cursors.length > 0 && { cursor: cursors.length === 1 ? cursors[0] ?? "" : "" }),
  };
}

/** One of four variants. `mode` only decides which fields are reported as missing; Core refuses a proof of the wrong mode. */
export function readConfirmation(input: unknown, mode: VerificationMode): ConfirmEmailCommand {
  const body = object(input);
  const action = body["verificationAction"];
  if (action !== "CONFIRM_EXISTING_CREDENTIAL" && action !== "RESTART_REGISTRATION") {
    throw refuse({ field: "verificationAction", reason: action === undefined ? "REQUIRED" : "MALFORMED" });
  }
  const has = (name: Field) => Object.hasOwn(body, name);
  const byLink = has("proofToken") || (mode === "LINK" && !has("email") && !has("code"));
  const proof = byLink ? read(body, ["verificationAction", "proofToken", action === "RESTART_REGISTRATION" ? "newPassword" : "password"])
    : read(body, ["verificationAction", "email", "code", action === "RESTART_REGISTRATION" ? "newPassword" : "password"]);
  const owner = "proofToken" in proof ? { proofToken: proof.proofToken } : { email: proof.email, code: proof.code };
  return action === "RESTART_REGISTRATION" ? { ...owner, action, newPassword: proof.newPassword } : { ...owner, action, password: proof.password };
}
