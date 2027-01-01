import { type AddressInfo, createServer } from "node:net";
import { createPrismaAccountLookup } from "@spike/identity-prisma";
import { expect, it } from "vitest";

async function closedPort(): Promise<number> {
  const server = createServer();
  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
  const { port } = server.address() as AddressInfo;
  await new Promise((resolve) => server.close(resolve));
  return port;
}

// Loads the generated client and its query compiler and reaches the driver.
// It does NOT prove a successful query: that needs PostgreSQL (SP-002).
it("runs the generated client up to the driver connection attempt", async () => {
  const lookup = createPrismaAccountLookup(
    `postgresql://spike@127.0.0.1:${await closedPort()}/none`,
  );
  try {
    await expect(lookup.findEmail("6f1c1c1e-7a52-4d0e-9d1b-0d9a4c2f5b11")).rejects.toMatchObject({
      name: "PrismaClientKnownRequestError",
      code: "P1001", // "Can't reach database server",
    });
  } finally {
    await lookup.close();
  }
});
