import type { ConfirmEmailCommand, RegisterCommand, ResendCommand, VerificationMode } from "@kernovale/identity-core";
import { Refusal, type FieldError } from "./problems.js";

// The closed schemas of the OpenAPI file. What a value must look like is decided by Core, for every caller.

type Field = Exclude<FieldError["field"], "body">;
const refuse = (...errors: FieldError[]) => new Refusal("VALIDATION_FAILED", { errors });

function object(body: unknown): Record<string, unknown> {
  if (typeof body !== "object" || body === null || Array.isArray(body)) throw refuse({ field: "body", reason: "MALFORMED" });
  return body as Record<string, unknown>;
}

/** Exactly these fields, each a text that is not empty. */
function read<F extends Field>(body: Record<string, unknown>, names: readonly F[]): Record<F, string> {
  const errors: FieldError[] = Object.keys(body).some((name) => !(names as readonly string[]).includes(name)) ? [{ field: "body", reason: "UNKNOWN_FIELD" }] : [];
  for (const field of names) {
    const value = body[field];
    if (value === undefined) errors.push({ field, reason: "REQUIRED" });
    else if (typeof value !== "string" || value === "") errors.push({ field, reason: "MALFORMED" });
  }
  if (errors.length > 0) throw refuse(...errors);
  return body as Record<F, string>;
}

export const readRegister = (body: unknown): RegisterCommand => read(object(body), ["email", "password"]);
export const readResend = (body: unknown): ResendCommand => read(object(body), ["email"]);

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
