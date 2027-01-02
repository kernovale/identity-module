import type { IdentityModule, UnavailableReason } from "@kernovale/identity-core";

/** For logs and alerts. Holds no message text, because that could repeat input. */
export type IdentityHttpEvent =
  | { readonly code: "IDENTITY_UNAVAILABLE"; readonly traceId: string; readonly reason: UnavailableReason | "HOST" }
  /** A bug or a wrong setup. `frames` are the lines of the stack, `errorCode` is a SQLSTATE or a code of Node.js. */
  | { readonly code: "INTERNAL_ERROR"; readonly traceId: string; readonly error: string; readonly errorCode?: string; readonly frames: readonly string[] };

export interface IdentityHttpOptions {
  /** From `createIdentity`. */
  readonly identity: IdentityModule;
  /** Gets every 500 and 503 that this module answers. Must not wait. Its errors are ignored. */
  readonly observe: (event: IdentityHttpEvent) => void | Promise<void>;
}
export const OPTIONS = Symbol("identity http options");
export const PATH = Symbol("identity http path");
/** Injects the `IdentityModule` into services of the product. */
export const IDENTITY = Symbol("identity");
