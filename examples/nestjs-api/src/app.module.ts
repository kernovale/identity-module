import { Controller, Get, Module, type DynamicModule } from "@nestjs/common";
import { APP_GUARD } from "@nestjs/core";
import type { IdentityModule } from "@kernovale/identity-core";
import { AccessGuard, IdentityNestModule, Public } from "@kernovale/identity-nestjs";
import { log } from "./settings.js";

/** A route of the product. Without `@Public()` the guard below would refuse it. */
@Controller()
class HealthController {
  /** Tells only that the process answers. Details such as the fingerprint belong to a route that only operations can reach. */
  @Public()
  @Get("health")
  health() { return { status: "ok" }; }
}

@Module({})
export class AppModule {
  static create(identity: IdentityModule): DynamicModule {
    return {
      module: AppModule,
      imports: [IdentityNestModule.register({ identity, observe: log })],
      controllers: [HealthController],
      providers: [{ provide: APP_GUARD, useClass: AccessGuard }],
    };
  }
}
