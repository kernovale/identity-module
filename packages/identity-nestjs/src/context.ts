import { randomUUID } from "node:crypto";
import type { IncomingMessage } from "node:http";
import type { RequestContext } from "@kernovale/identity-core";
import type { Route } from "./transport.js";

const contexts = new WeakMap<IncomingMessage, RequestContext & { readonly traceId: string; route?: Route }>();

export function setContext(request: IncomingMessage, ipAddress: string): void {
  // Ours, not the one of the client, who could reuse one to confuse an investigation.
  contexts.set(request, { ipAddress, traceId: randomUUID() });
}
export function setRoute(request: IncomingMessage, route: Route): void {
  const context = contexts.get(request);
  if (context) context.route = route;
}
export const hasContext = (request: IncomingMessage): boolean => contexts.has(request);
/** Undefined outside the identity routes. */
export const routeOf = (request: IncomingMessage): Route | undefined => contexts.get(request)?.route;
/** Without it the request did not pass the checks of `useIdentityHttp`. */
export function contextOf(request: IncomingMessage): RequestContext {
  const context = contexts.get(request);
  if (!context) throw new Error("the request did not pass useIdentityHttp");
  return { ipAddress: context.ipAddress, traceId: context.traceId };
}
export const traceIdOf = (request: IncomingMessage): string => contexts.get(request)?.traceId ?? randomUUID();
