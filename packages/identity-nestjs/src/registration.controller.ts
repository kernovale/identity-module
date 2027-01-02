import type { IncomingMessage } from "node:http";
import { Body, Controller, HttpCode, Inject, Post, Req, UseFilters, UseGuards, VERSION_NEUTRAL } from "@nestjs/common";
import { AccessGuard, Public } from "./access.js";
import { contextOf } from "./context.js";
import { OPTIONS, type IdentityHttpOptions } from "./options.js";
import { ProblemFilter } from "./problems.js";
import { readConfirmation, readRegister, readResend } from "./requests.js";
import { succeed } from "./results.js";

/** The same for every address (AUTH-001). */
const ACCEPTED = { message: "If eligible, further instructions will be sent." };

/** AUTH-001, EMAIL-001 and EMAIL-002 over HTTP. Every path here must also be in `routesOf`. */
@Controller({ path: "auth", version: VERSION_NEUTRAL })
@UseGuards(AccessGuard)
@UseFilters(ProblemFilter)
export class RegistrationController {
  readonly #identity: IdentityHttpOptions["identity"];
  constructor(@Inject(OPTIONS) options: IdentityHttpOptions) { this.#identity = options.identity; }

  @Public()
  @Post("register")
  @HttpCode(202)
  async register(@Req() request: IncomingMessage, @Body() body: unknown) {
    const context = contextOf(request);
    succeed(await this.#identity.authentication.register(readRegister(body), context));
    return ACCEPTED;
  }

  @Public()
  @Post("email-verification/resend")
  @HttpCode(202)
  async resend(@Req() request: IncomingMessage, @Body() body: unknown) {
    const context = contextOf(request);
    succeed(await this.#identity.emails.resendVerification(readResend(body), context));
    return ACCEPTED;
  }

  /** Activates the account and logs nobody in. */
  @Public()
  @Post("email-verification/confirm")
  @HttpCode(204)
  async confirm(@Req() request: IncomingMessage, @Body() body: unknown): Promise<void> {
    const context = contextOf(request);
    const command = readConfirmation(body, this.#identity.configuration.verification.mode);
    succeed(await this.#identity.emails.confirmVerification(command, context), command.proofToken === undefined ? "code" : "proofToken");
  }
}
