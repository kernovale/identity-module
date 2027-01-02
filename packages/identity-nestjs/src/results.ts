import type { AccessError, ConfirmationError, LoginError, RefreshError, Result, SessionListError } from "@kernovale/identity-core";
import { Refusal } from "./problems.js";

/** The value, or the refusal as the client sees it. `proof` is the name that the client used for it. */
export function succeed<T>(result: Result<T, ConfirmationError | LoginError | AccessError | RefreshError | SessionListError>, proof: "proofToken" | "code" = "proofToken"): T {
  if (result.ok) return result.value;
  const { error } = result;
  if (error.code === "VALIDATION_FAILED") {
    throw new Refusal(error.code, { errors: error.issues.map(({ field, reason }) => ({ field: field === "proof" ? proof : field, reason })) });
  }
  throw new Refusal(error.code, error.code === "RATE_LIMIT_EXCEEDED" ? { retryAfterSeconds: error.retryAfterSeconds } : {});
}
