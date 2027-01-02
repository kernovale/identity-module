import type { IncomingMessage, ServerResponse } from "node:http";
import { Body, Controller, HttpCode, Inject, Post, Req, Res, UseFilters, UseGuards, VERSION_NEUTRAL } from "@nestjs/common";
import type { RefreshedCredentials, RequestContext, SessionCredentials } from "@kernovale/identity-core";
import { AccessGuard, Public } from "./access.js";
import { contextOf, traceIdOf } from "./context.js";
import { readCookie, setCookie } from "./cookies.js";
import { OPTIONS, type IdentityHttpOptions } from "./options.js";
import { ProblemFilter, report, traceOf } from "./problems.js";
import { readLogin } from "./requests.js";
import { succeed } from "./results.js";
import { askHost, type BffSessions } from "./transport.js";

/** AUTH-002 over HTTP. */
@Controller({ path: "auth", version: VERSION_NEUTRAL })
@UseGuards(AccessGuard)
@UseFilters(ProblemFilter)
export class LoginController {
  readonly #options: IdentityHttpOptions;
  constructor(@Inject(OPTIONS) options: IdentityHttpOptions) { this.#options = options; }

  @Public()
  @Post("login")
  @HttpCode(200)
  async login(@Req() request: IncomingMessage, @Res({ passthrough: true }) response: ServerResponse, @Body() body: unknown) {
    const { identity, transport } = this.#options;
    const context = contextOf(request);
    const command = readLogin(body, transport.profile);
    const device = transport.profile === "NATIVE_TOKEN" ? undefined : readCookie(request, "__Host-identity_device");
    const result = succeed(await identity.authentication.login(device === undefined ? command : { ...command, deviceToken: device }, context));
    // Not before M4. Its token has no agreed way to a browser yet.
    if (result.kind !== "AUTHENTICATED") throw new Error("a login challenge has no transport yet");
    return { kind: result.kind, session: await this.#deliver(result.session, request, response, context) };
  }

  /** Names every field. The credentials must never be sent as they are. */
  async #deliver({ deviceToken, ...credentials }: SessionCredentials, request: IncomingMessage, response: ServerResponse, context: RequestContext) {
    const { identity, transport } = this.#options;
    const { accessToken, refreshToken, accessTokenExpiresInSeconds: expiresIn, absoluteExpiresInSeconds } = credentials;
    const { profile } = transport;
    if (profile === "NATIVE_TOKEN") return { transport: profile, accessToken, refreshToken, deviceToken, expiresIn };

    if (profile === "WEB_BFF") await this.#store(transport.sessions, credentials, response, context);
    else setCookie(response, "__Host-identity_refresh", refreshToken, absoluteExpiresInSeconds);
    setCookie(response, "__Host-identity_device", deviceToken, identity.configuration.sessions.familiarDeviceSeconds);

    // The session that this browser had before. Nobody could reach it any more.
    if (profile === "WEB_BFF") await this.#endStored(transport.sessions, request, context);
    else {
      const old = readCookie(request, "__Host-identity_refresh");
      if (old !== undefined) await identity.sessions.endReplaced({ refreshToken: old }, context);
    }
    return profile === "WEB_BFF" ? { transport: profile } : { transport: profile, accessToken, expiresIn };
  }

  async #store(sessions: BffSessions, credentials: RefreshedCredentials, response: ServerResponse, context: RequestContext): Promise<void> {
    // A copy, because appendHeader of Node.js changes the list in place.
    const before = response.getHeader("Set-Cookie") === undefined ? undefined : [response.getHeader("Set-Cookie") ?? []].flat().map(String);
    try {
      await askHost(() => sessions.store(response, credentials));
    } catch (error) {
      // Perhaps it had set its cookie already.
      if (before === undefined) response.removeHeader("Set-Cookie"); else response.setHeader("Set-Cookie", before);
      await this.#options.identity.sessions.endUndelivered({ refreshToken: credentials.refreshToken }, context);
      throw error;
    }
  }

  /** Never throws, because the login has succeeded. */
  async #endStored(sessions: BffSessions, request: IncomingMessage, context: RequestContext): Promise<void> {
    try {
      await sessions.forget(request, (refreshToken) => this.#options.identity.sessions.endReplaced({ refreshToken }, context));
    } catch (error) {
      report(this.#options.observe, { code: "SESSION_NOT_REPLACED", traceId: traceIdOf(request), ...traceOf(error) });
    }
  }
}
