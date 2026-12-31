import { type CanActivate, type ExecutionContext, Injectable } from "@nestjs/common";
import { Reflector } from "@nestjs/core";
import { PUBLIC_ROUTE } from "./public.decorator.js";

@Injectable()
export class DefaultDenyGuard implements CanActivate {
  // Injected purely from emitted design:paramtypes metadata.
  constructor(private readonly reflector: Reflector) {}

  canActivate(context: ExecutionContext): boolean {
    return this.reflector.get<boolean | undefined>(PUBLIC_ROUTE, context.getHandler()) === true;
  }
}
