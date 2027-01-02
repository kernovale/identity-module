import { randomUUID } from "node:crypto";
import type { IncomingMessage } from "node:http";
import type { RequestContext } from "@kernovale/identity-core";

const contexts = new WeakMap<IncomingMessage, RequestContext & { readonly traceId: string }>();

export function setContext(request: IncomingMessage, ipAddress: string): void {
  // Ours, not the one of the client, who could reuse one to confuse an investigation.
  contexts.set(request, { ipAddress, traceId: randomUUID() });
}
/** Without it the request did not pass the checks of `useIdentityHttp`. */
export function contextOf(request: IncomingMessage): RequestContext {
  const context = contexts.get(request);
  if (!context) throw new Error("the request did not pass useIdentityHttp");
  return context;
}
export const traceIdOf = (request: IncomingMessage): string => contexts.get(request)?.traceId ?? randomUUID();
