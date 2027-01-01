import { Inject, type CanActivate, type ExecutionContext } from "@nestjs/common";
import { Reflector } from "@nestjs/core";

/** Anyone may call this route, or every route of this controller, without an account. */
export const Public = Reflector.createDecorator<undefined, true>({ transform: () => true });

/** Refuses every route that does not say who may call it. Hosts can use it for the whole application with `APP_GUARD`. */
export class AccessGuard implements CanActivate {
  readonly #reflector: Reflector;
  constructor(@Inject(Reflector) reflector: Reflector) { this.#reflector = reflector; }
  canActivate(context: ExecutionContext): boolean {
    // Undefined without the decorator, which the type does not say.
    const isPublic: unknown = this.#reflector.getAllAndOverride(Public, [context.getHandler(), context.getClass()]);
    return isPublic === true;
  }
}
