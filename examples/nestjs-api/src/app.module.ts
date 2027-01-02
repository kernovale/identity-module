import { BadRequestException, Body, Controller, Get, Module, Post, type DynamicModule } from "@nestjs/common";
import { APP_GUARD } from "@nestjs/core";
import type { IdentityModule, VerifiedPrincipal } from "@kernovale/identity-core";
import { AccessGuard, Authenticated, CurrentPrincipal, IdentityNestModule, MeaningfulActivity, Public } from "@kernovale/identity-nestjs";
import { MemoryBffSessions } from "./bff-sessions.js";
import { log, type WebClient } from "./settings.js";

/** A route of the product. Without `@Public()` the guard below would refuse it. */
@Controller()
class HealthController {
  /** Tells only that the process answers. Details such as the fingerprint belong to a route that only operations can reach. */
  @Public()
  @Get("health")
  health() { return { status: "ok" }; }
}

/** Routes of the product for signed-in users. Each user sees only their own notes, because the account comes from the session and never from the request. */
@Controller("notes")
@Authenticated()
class NotesController {
  /** In memory. A product stores them with the account ID. */
  readonly #notes = new Map<string, string[]>();

  /** Loading a list does not keep the session alive. */
  @Get()
  list(@CurrentPrincipal() { accountId }: VerifiedPrincipal) { return { items: this.#notes.get(accountId) ?? [] }; }

  @Post()
  @MeaningfulActivity()
  add(@CurrentPrincipal() { accountId }: VerifiedPrincipal, @Body() body: unknown) {
    const text = (body as { text?: unknown } | undefined)?.text;
    if (typeof text !== "string" || text === "" || text.length > 200) throw new BadRequestException();
    this.#notes.set(accountId, [...this.#notes.get(accountId) ?? [], text].slice(-100));
    return { text };
  }
}

@Module({})
export class AppModule {
  static create(identity: IdentityModule, web: WebClient | undefined): DynamicModule {
    const mount = { identity, observe: log };
    return {
      module: AppModule,
      imports: web?.profile === "WEB_BFF"
        // This process serves the pages too, so their origin is its own.
        ? [IdentityNestModule.register({ ...mount, transport: { profile: "WEB_BFF", allowedOrigins: web.allowedOrigins, sessions: new MemoryBffSessions(identity) } })]
        : [
          ...(web ? [IdentityNestModule.register({ ...mount, transport: { profile: "BROWSER_COOKIE", allowedOrigins: web.allowedOrigins } })] : []),
          IdentityNestModule.register({ ...mount, path: "/native/v1/identity", transport: { profile: "NATIVE_TOKEN" } }),
        ],
      controllers: [HealthController, NotesController],
      providers: [{ provide: APP_GUARD, useClass: AccessGuard }],
    };
  }
}
