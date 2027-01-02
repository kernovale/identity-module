import { Module, type DynamicModule, type FactoryProvider, type ModuleMetadata, type Provider } from "@nestjs/common";
import { RouterModule } from "@nestjs/core";
import { IdentityHttp } from "./http.js";
import { IDENTITY, OPTIONS, PATH, type IdentityHttpOptions } from "./options.js";
import { LoginController } from "./login.controller.js";
import { RegistrationController } from "./registration.controller.js";
import { SessionsController } from "./sessions.controller.js";

export interface IdentityModulePath {
  /** Where the routes live, complete and without a slash at the end. Default: `/api/v1/identity`. */
  readonly path?: string;
}
export type IdentityModuleAsyncOptions = IdentityModulePath & Pick<ModuleMetadata, "imports"> & Pick<FactoryProvider<IdentityHttpOptions>, "inject" | "useFactory">;

/**
 * Serves an identity that the Host composed with `createIdentity`. Creates no adapters itself.
 * A product with web and native clients registers it twice, with two paths and two profiles.
 */
@Module({})
export class IdentityNestModule {
  static register(options: IdentityHttpOptions & IdentityModulePath): DynamicModule {
    return build(options.path, [], { provide: OPTIONS, useValue: options });
  }
  static registerAsync({ path, imports = [], inject = [], useFactory }: IdentityModuleAsyncOptions): DynamicModule {
    return build(path, imports, { provide: OPTIONS, inject, useFactory });
  }
}

function build(path = "/api/v1/identity", imports: NonNullable<ModuleMetadata["imports"]>, options: Provider): DynamicModule {
  // Anything else could mean something in an Express route.
  if (!/^(?:\/[\w.~-]+)+$/.test(path)) throw new TypeError("the identity path must look like /api/v1/identity");
  // NestJS keeps the path for each class, so two mounts need two of them.
  class Mount extends IdentityNestModule {}
  return {
    module: Mount,
    global: true,
    imports: [...imports, RouterModule.register([{ path, module: Mount }])],
    controllers: [RegistrationController, LoginController, SessionsController],
    providers: [options, IdentityHttp, { provide: PATH, useValue: path }, { provide: IDENTITY, inject: [OPTIONS], useFactory: ({ identity }: IdentityHttpOptions) => identity }],
    exports: [IDENTITY],
  };
}
