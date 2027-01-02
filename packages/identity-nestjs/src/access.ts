import type { IncomingMessage, ServerResponse } from "node:http";
import { applyDecorators, createParamDecorator, Inject, UseGuards, UseInterceptors, type CallHandler, type CanActivate, type ExecutionContext, type NestInterceptor } from "@nestjs/common";
import { ModuleRef, Reflector } from "@nestjs/core";
import type { VerifiedPrincipal } from "@kernovale/identity-core";
import { concat, defer, ignoreElements, tap, type Observable } from "rxjs";
import { IdentityHttp } from "./http.js";
import { IdentityAccessException } from "./problems.js";
import type { TransportProfile } from "./transport.js";

/** Anyone may call this route, or every route of this controller, without an account. */
export const Public = Reflector.createDecorator<undefined, true>({ transform: () => true });
const NeedsSession = Reflector.createDecorator<TransportProfile | undefined, { readonly profile: TransportProfile | undefined }>({ transform: (profile) => ({ profile }) });
/**
 * Only with a live session, which is read from the database for every request. Says nothing about what the caller may do.
 * The caller proves the session as the mount of this application wants it. Name the profile when one mount is a BFF and another is not.
 * Brings the guard along, so that it also protects in an application that forgot `APP_GUARD`.
 */
export const Authenticated = (profile?: TransportProfile) => applyDecorators(UseGuards(AccessGuard), NeedsSession(profile));

const accesses = new WeakMap<IncomingMessage, { readonly mount: IdentityHttp; readonly principal: VerifiedPrincipal }>();
function accessOf(request: IncomingMessage) {
  const access = accesses.get(request);
  if (!access) throw new Error("the route needs @Authenticated() and the AccessGuard");
  return access;
}
/** Who sends this request. Throws on a route without `@Authenticated()`. */
export const principalOf = (request: IncomingMessage): VerifiedPrincipal => accessOf(request).principal;
/** The same as a parameter of a handler. */
export const CurrentPrincipal = createParamDecorator((_: undefined, context) => principalOf(context.switchToHttp().getRequest<IncomingMessage>()));

/** Refuses every route that does not say who may call it. Hosts use it for the whole application with `APP_GUARD`. */
export class AccessGuard implements CanActivate {
  readonly #reflector: Reflector;
  readonly #modules: ModuleRef;
  constructor(@Inject(Reflector) reflector: Reflector, @Inject(ModuleRef) modules: ModuleRef) {
    this.#reflector = reflector;
    this.#modules = modules;
  }

  async canActivate(context: ExecutionContext): Promise<boolean> {
    // The nearest declaration counts, so @Authenticated() on a method wins over @Public() on its controller. Both at one place refuse more.
    for (const target of [context.getHandler(), context.getClass()]) {
      // Undefined without the decorator, which the types do not say.
      const authenticated = this.#reflector.get(NeedsSession, target) as { readonly profile: TransportProfile | undefined } | undefined;
      if (authenticated) return context.getType() === "http" && this.#authenticate(context, authenticated.profile);
      if (this.#reflector.get<unknown>(Public, target) === true) return true;
    }
    return false;
  }

  async #authenticate(context: ExecutionContext, profile: TransportProfile | undefined): Promise<boolean> {
    const http = context.switchToHttp();
    const [request, response] = [http.getRequest<IncomingMessage>(), http.getResponse<ServerResponse>()];
    // This guard runs twice when the Host also uses it for everything.
    if (accesses.has(request)) return true;
    const mounts = this.#modules.get<IdentityHttp, IdentityHttp>(IdentityHttp, { strict: false, each: true });
    const own = mounts.find((mount) => mount.received(request));
    const mount = own ?? mountFor(mounts, profile);
    try {
      accesses.set(request, { mount, principal: await mount.authenticate(request) });
      return true;
    } catch (error) {
      // The identity routes have their own filter.
      throw own ? error : new IdentityAccessException(mount.refuse(error, request, response));
    }
  }
}

/** Never guesses from the request, or a client could choose how it is checked. */
function mountFor(mounts: readonly IdentityHttp[], profile: TransportProfile | undefined): IdentityHttp {
  const fitting = mounts.filter((mount) => profile === undefined || mount.profile === profile);
  const [first] = fitting;
  // Two mounts with bearer tokens check a request in the same way.
  if (!first || (fitting.length > 1 && fitting.some((mount) => mount.profile === "WEB_BFF"))) throw new Error("no single mount fits this route. Name its profile: @Authenticated(\"WEB_BFF\")");
  return first;
}

class ActivityInterceptor implements NestInterceptor {
  intercept(context: ExecutionContext, next: CallHandler): Observable<unknown> {
    const http = context.switchToHttp();
    const [request, response] = [http.getRequest<IncomingMessage>(), http.getResponse<ServerResponse>()];
    // Before the handler, so that a forgotten @Authenticated() shows at the first request.
    const { mount, principal } = accessOf(request);
    // The server sends those events, and not the user.
    if (Reflect.getMetadata("__sse__", context.getHandler()) === true) throw new Error("@MeaningfulActivity() does not work with @Sse()");
    // Once, after the last value, and not at all after an error or without a value, which Nest answers with 500.
    let succeeded = false;
    return concat(next.handle().pipe(tap(() => { succeeded = true; })), defer(async () => { if (succeeded && response.statusCode < 400) await mount.recordActivity(principal, request); }).pipe(ignoreElements()));
  }
}
/**
 * SES-002: keeps the session alive when the handler succeeds. Only for something the user did on purpose, never for polling or loading a list.
 * Not for `@Sse()`, nor for a handler that takes `@Res()` and answers later: its refusal would count as a success.
 * Other routes do not extend a session. Writes at most once a minute.
 */
export const MeaningfulActivity = () => applyDecorators(UseInterceptors(ActivityInterceptor));
