import type { IdentityModule, UnavailableReason } from "@kernovale/identity-core";

/** For logs and alerts. Holds no message text, because that could repeat input. */
export type IdentityHttpEvent =
  | { readonly code: "IDENTITY_UNAVAILABLE"; readonly traceId: string; readonly reason: UnavailableReason | "HOST" }
  /** A bug or a wrong setup. `frames` are the lines of the stack. */
  | { readonly code: "INTERNAL_ERROR"; readonly traceId: string; readonly error: string; readonly frames: readonly string[] };

export interface IdentityHttpOptions {
  /** From `createIdentity`. */
  readonly identity: IdentityModule;
  /** Gets every 500 and 503. Must not throw and must not wait. */
  readonly observe: (event: IdentityHttpEvent) => void;
}
export const OPTIONS = Symbol("identity http options");
export const PATH = Symbol("identity http path");
/** Injects the `IdentityModule` into services of the product. */
export const IDENTITY = Symbol("identity");
