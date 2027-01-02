import type { IdentityModule, UnavailableReason } from "@kernovale/identity-core";
import type { IdentityTransport } from "./transport.js";

/** `frames` are the lines of the stack, `errorCode` is a SQLSTATE or a code of Node.js. */
export interface ErrorTrace { readonly error: string; readonly errorCode?: string; readonly frames: readonly string[] }

/** For logs and alerts. Holds no message text, because that could repeat input. */
export type IdentityHttpEvent =
  /** HOST: from a guard or the `BffSessions` of the Host. The latter also say where the error comes from. */
  | { readonly code: "IDENTITY_UNAVAILABLE"; readonly traceId: string; readonly reason: UnavailableReason | "HOST" } & Partial<ErrorTrace>
  /** A bug or a wrong setup. */
  | { readonly code: "INTERNAL_ERROR"; readonly traceId: string } & ErrorTrace
  /** The answer of the product was sent all the same. ACTIVITY: the session may end too early. SESSION: the one before a new login still lives. */
  | { readonly code: "ACTIVITY_NOT_RECORDED" | "SESSION_NOT_REPLACED"; readonly traceId: string } & ErrorTrace;

export interface IdentityHttpOptions {
  /** From `createIdentity`. The same object for every mount. */
  readonly identity: IdentityModule;
  readonly transport: IdentityTransport;
  /** Gets every 500 and 503 that this module answers. Must not wait. Its errors are ignored. */
  readonly observe: (event: IdentityHttpEvent) => void | Promise<void>;
}
export const OPTIONS = Symbol("identity http options");
export const PATH = Symbol("identity http path");
/** Injects the `IdentityModule` into services of the product. */
export const IDENTITY = Symbol("identity");
