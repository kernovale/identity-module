import { type DynamicModule, Module } from "@nestjs/common";
import { APP_GUARD } from "@nestjs/core";
import type { IdentityRuntime } from "@spike/identity-core";
import { AccountController } from "./account.controller.js";
import { AccountService, IDENTITY_RUNTIME } from "./account.service.js";
import { DefaultDenyGuard } from "./default-deny.guard.js";

@Module({})
export class IdentityNestModule {
  /** Registers an already composed runtime, as docs/ARCHITECTURE.md requires. */
  static register(runtime: IdentityRuntime): DynamicModule {
    return {
      module: IdentityNestModule,
      controllers: [AccountController],
      providers: [
        AccountService,
        { provide: IDENTITY_RUNTIME, useValue: runtime },
        { provide: APP_GUARD, useClass: DefaultDenyGuard },
      ],
    };
  }
}
