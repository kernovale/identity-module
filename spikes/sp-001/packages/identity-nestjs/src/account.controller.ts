import { Controller, Get, NotFoundException, Param } from "@nestjs/common";
import { AccountService } from "./account.service.js";
import { Public } from "./public.decorator.js";

@Controller("accounts")
export class AccountController {
  // Injected purely from emitted design:paramtypes metadata.
  constructor(private readonly accounts: AccountService) {}

  @Public()
  @Get(":id")
  async describe(@Param("id") id: string): Promise<{ emailDigest: string }> {
    const result = await this.accounts.describe(id);
    if (!result.ok) throw new NotFoundException(result.code);
    return { emailDigest: result.emailDigest };
  }

  @Get(":id/unmarked")
  unmarked(): string {
    return "must never be reachable";
  }
}
