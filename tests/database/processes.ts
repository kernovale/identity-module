// Starts the reference application from built files, in this repository or where packed packages are installed.
import { execFile, spawn, type ChildProcess } from "node:child_process";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { promisify } from "node:util";
import { expect, vi } from "vitest";

export function exampleIn(directory = fileURLToPath(new URL("../../examples/nestjs-api", import.meta.url))) {
  const file = (name: string) => join(directory, "dist", `${name}.js`);
  const children: ChildProcess[] = [];
  return {
    async environment(databaseUrl: string, smtpPort: number): Promise<Record<string, string>> {
      const { stdout } = await promisify(execFile)(process.execPath, [file("create-keys")]);
      return {
        ...Object.fromEntries(stdout.trim().split("\n").map((line) => { const [, name = "", value = ""] = /^(\w+)='(.+)'$/.exec(line) ?? []; return [name, value]; })),
        IDENTITY_DATABASE_URL: databaseUrl, IDENTITY_CONFIRMATION_PAGE: "http://localhost:3001/verify", IDENTITY_TOKEN_ISSUER: "https://identity.example.test", IDENTITY_TOKEN_AUDIENCE: "example-api", IDENTITY_PRODUCT_WORDS: "Kernovale", IDENTITY_TRUSTED_PROXIES: "none",
        WEB_ORIGIN: "http://localhost:3001", HOST: "127.0.0.1", PORT: "0", SMTP_HOST: "127.0.0.1", SMTP_PORT: String(smtpPort), SMTP_SECURITY: "NONE", MAIL_FROM_NAME: "Kernovale", MAIL_FROM_ADDRESS: "no-reply@kernovale.test",
      };
    },
    run: (name: string, env: Record<string, string>) => {
      const child = spawn(process.execPath, [file(name)], { stdio: ["ignore", "pipe", "pipe"], env });
      children.push(child);
      const output = { text: "" };
      for (const stream of [child.stdout, child.stderr]) stream.on("data", (data: Buffer) => { output.text += data.toString(); });
      const ended = new Promise<number | null>((done) => { child.on("close", done); });
      const event = async (code: string): Promise<Record<string, unknown>> => {
        const find = () => output.text.split("\n").find((line) => line.includes(`"code":"${code}"`));
        // Also works in `beforeAll`, where `expect.poll` does not.
        await vi.waitFor(() => { expect(find()).toBeDefined(); }, { timeout: 15_000 });
        return JSON.parse(find() ?? "") as Record<string, unknown>;
      };
      return { child, output, ended, event };
    },
    kill() { for (const child of children.splice(0)) child.kill("SIGKILL"); },
  };
}
