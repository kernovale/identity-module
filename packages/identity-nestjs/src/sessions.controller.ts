import type { IncomingMessage, ServerResponse } from "node:http";
import { Body, Controller, Get, HttpCode, Inject, Post, Req, Res, UseFilters, UseGuards, VERSION_NEUTRAL } from "@nestjs/common";
import type { RequestContext } from "@kernovale/identity-core";
import { AccessGuard, Authenticated, principalOf, Public } from "./access.js";
import { contextOf } from "./context.js";
import { clearBffCookie, clearCookie, readCookie, setCookie } from "./cookies.js";
import { OPTIONS, type IdentityHttpOptions } from "./options.js";
import { markRetry, ProblemFilter, Refusal } from "./problems.js";
import { readLogout, readNothing, readPage, readRefresh } from "./requests.js";
import { succeed } from "./results.js";
import { askHost, bearerOf, type BffSessions } from "./transport.js";

const REFRESH = "__Host-identity_refresh";

/** SES-003 and SES-004 over HTTP. None of these routes extends a session. */
@Controller({ path: "sessions", version: VERSION_NEUTRAL })
@UseGuards(AccessGuard)
@UseFilters(ProblemFilter)
export class SessionsController {
  readonly #options: IdentityHttpOptions;
  constructor(@Inject(OPTIONS) options: IdentityHttpOptions) { this.#options = options; }

  /** Public: the refresh token is the proof, and the access token may have expired. */
  @Public()
  @Post("refresh")
  @HttpCode(200)
  async refresh(@Req() request: IncomingMessage, @Res({ passthrough: true }) response: ServerResponse, @Body() body: unknown) {
    const { profile } = this.#options.transport;
    const context = contextOf(request);
    if (profile === "WEB_BFF") throw new Refusal("RESOURCE_NOT_FOUND");
    if (profile === "NATIVE_TOKEN") {
      const { accessToken, refreshToken, accessTokenExpiresInSeconds: expiresIn } = succeed(await this.#rotate(readRefresh(body).refreshToken, context));
      return { transport: profile, accessToken, refreshToken, expiresIn };
    }
    readNothing(body);
    const given = readCookie(request, REFRESH);
    // Every visitor who is not signed in can get here. That costs no limit and no query.
    if (given === undefined) throw new Refusal("SESSION_INVALID");
    const result = await this.#rotate(given, context);
    if (!result.ok && result.error.code === "SESSION_INVALID") clearCookie(response, REFRESH);
    const { accessToken, refreshToken, accessTokenExpiresInSeconds: expiresIn, absoluteExpiresInSeconds } = succeed(result);
    setCookie(response, REFRESH, refreshToken, absoluteExpiresInSeconds);
    return { transport: profile, accessToken, expiresIn };
  }

  async #rotate(refreshToken: string, context: RequestContext) {
    try {
      return await this.#options.identity.sessions.refresh({ refreshToken }, context);
    } catch (error) {
      markRetry(error);
      throw error;
    }
  }

  /** Public, because it also works with an expired access token. */
  @Public()
  @Post("logout")
  @HttpCode(204)
  async logout(@Req() request: IncomingMessage, @Res({ passthrough: true }) response: ServerResponse, @Body() body: unknown): Promise<void> {
    const { identity, transport } = this.#options;
    const context = contextOf(request);
    const inBrowser = transport.profile !== "NATIVE_TOKEN";
    if (inBrowser) readNothing(body);
    if (transport.profile === "WEB_BFF") {
      await this.#logoutStored(transport.sessions, request, context);
      clearBffCookie(response);
      return;
    }
    const accessToken = bearerOf(request);
    const refreshToken = inBrowser ? readCookie(request, REFRESH) : readLogout(body).refreshToken;
    // A browser without anything is signed out already.
    if (!inBrowser || accessToken !== undefined || refreshToken !== undefined) {
      succeed(await identity.sessions.logout({ ...(accessToken !== undefined && { accessToken }), ...(refreshToken !== undefined && { refreshToken }) }, context));
    }
    if (inBrowser) clearCookie(response, REFRESH);
  }

  async #logoutStored(sessions: BffSessions, request: IncomingMessage, context: RequestContext): Promise<void> {
    let failure: { readonly error: unknown } | undefined;
    await askHost(() => sessions.forget(request, async (refreshToken) => {
      try {
        succeed(await this.#options.identity.sessions.logout({ refreshToken }, context));
        // The Host tried again after an error.
        failure = undefined;
      } catch (error) {
        failure = { error };
        throw error;
      }
    }));
    // Also when the Host swallowed it: 204 would say that the session has ended.
    if (failure) throw failure.error;
  }

  @Authenticated()
  @Get("current")
  async current(@Req() request: IncomingMessage) {
    return succeed(await this.#options.identity.sessions.current(principalOf(request)));
  }

  @Authenticated()
  @Get()
  async list(@Req() request: IncomingMessage) {
    const page = succeed(await this.#options.identity.sessions.list(principalOf(request), readPage(request.url)));
    return { ...page, hasMore: page.nextCursor !== null };
  }
}
