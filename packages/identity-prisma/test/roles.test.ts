import { randomUUID } from "node:crypto";
import { afterAll, afterEach, beforeAll, beforeEach, describe, expect, it } from "vitest";
import { deployRoles, type RoleCatalog, type RoleDefinition } from "../src/index.js";
import { clear, createApi, createDatabase, DONE, linkMode, type TestDatabase } from "./support.js";

let db: TestDatabase;
beforeAll(async () => { db = await createDatabase(); });
beforeEach(() => clear(db));
afterEach(async () => { await db.endSessions(); await db.closeReplicas(); });
afterAll(() => db.close());

const permissions = [{ code: "shop.order.read" }, { code: "shop.order.write", description: "Change orders" }];
const member: RoleDefinition = { code: "MEMBER", name: "Member", isDefault: true, permissions: ["shop.order.read"] };
const deploy = (catalog: Partial<RoleCatalog>) => deployRoles({ connectionString: db.url("migrator") }, { permissions: [], roles: [], ...catalog });
const refused = (reason: string, code: string) => ({ name: "RoleCatalogError", reason, code });
const roles = () => db.query(`SELECT r.code, r.is_default, r.status, coalesce(array_agg(p.code ORDER BY p.code) FILTER (WHERE p.code IS NOT NULL), '{}') AS permissions
  FROM identity.roles r LEFT JOIN identity.role_permissions USING (role_id) LEFT JOIN identity.permissions p USING (permission_id) GROUP BY r.role_id ORDER BY 1`);
const events = async () => (await db.query<{ e: string }>("SELECT concat_ws(' ', event_type, metadata->>'role', metadata->>'source') AS e FROM identity.security_events WHERE event_type LIKE 'ROLE%' ORDER BY occurred_at, event_type")).map((row) => row.e);
/** M6 brings these permissions. */
const addIdentityPermission = () => db.query("INSERT INTO identity.permissions VALUES (gen_random_uuid(), 'identity.account.suspend', 'ACTIVE', NULL, now(), now())");
const grantIdentity = (role: string) => db.query("INSERT INTO identity.role_permissions SELECT role_id, permission_id, now() FROM identity.roles, identity.permissions WHERE roles.code = $1 AND permissions.code = 'identity.account.suspend'", [role]);
const withRole = { ...linkMode, defaultRole: "MEMBER" };

describe("deployment of roles", () => {
  it("creates, repeats without a change, and sets the listed permissions exactly", async () => {
    await deploy({ permissions, roles: [member] });
    await deploy({ permissions, roles: [member] });
    expect(await roles()).toEqual([{ code: "MEMBER", is_default: true, status: "ACTIVE", permissions: ["shop.order.read"] }]);
    expect(await events()).toEqual(["ROLE_CREATED MEMBER DEPLOYMENT", "ROLE_PERMISSIONS_CHANGED MEMBER DEPLOYMENT"]);
    await deploy({ roles: [{ ...member, name: "Customer", permissions: ["shop.order.write"] }] });
    expect(await roles()).toMatchObject([{ permissions: ["shop.order.write"] }]);
    expect(await events()).toHaveLength(4);
  });
  it("leaves roles alone that it does not list", async () => {
    await deploy({ permissions, roles: [member] });
    await deploy({ roles: [{ code: "SELLER", name: "Seller", permissions: [] }] });
    expect(await roles()).toHaveLength(2);
  });
  it.each<[string, Partial<RoleCatalog>, string, string]>([
    ["a malformed role code", { roles: [{ ...member, code: "member" }] }, "MALFORMED", "member"],
    ["a short permission code", { permissions: [{ code: "shop.read" }] }, "MALFORMED", "shop.read"],
    ["a duplicate", { roles: [member, member] }, "DUPLICATE", "MEMBER"],
    ["a permission of this module", { permissions: [{ code: "identity.account.read" }] }, "RESERVED_PERMISSION", "identity.account.read"],
    ["an unknown permission", { roles: [{ ...member, permissions: ["shop.order.delete"] }] }, "UNKNOWN_PERMISSION", "shop.order.delete"],
  ])("refuses %s and changes nothing", async (_name, catalog, reason, code) => {
    await expect(deploy({ permissions, ...catalog })).rejects.toMatchObject(refused(reason, code));
    expect(await roles()).toEqual([]);
    expect(await db.query("SELECT 1 FROM identity.permissions")).toEqual([]);
  });
  it("refuses protected roles", async () => {
    await db.query("INSERT INTO identity.roles VALUES (gen_random_uuid(), 'OWNER', 'SYSTEM', true, false, 'ACTIVE', 'Owner', NULL, now(), now())");
    await expect(deploy({ roles: [{ ...member, code: "OWNER" }] })).rejects.toMatchObject(refused("PROTECTED_ROLE", "OWNER"));
  });
  it("retires a role for good", async () => {
    await deploy({ permissions, roles: [member] });
    await deploy({ roles: [{ ...member, retired: true }] });
    expect(await events()).toContain("ROLE_RETIRED MEMBER DEPLOYMENT");
    await expect(deploy({ roles: [member] })).rejects.toMatchObject(refused("RETIRED_ROLE", "MEMBER"));
  });
  it("waits for the gate and fails without it", async () => {
    const session = await db.session();
    await session.query("SELECT 1 FROM identity.authorization_gate FOR UPDATE");
    const deployment = deploy({ permissions, roles: [member] });
    await db.waiting(1);
    expect(await roles()).toEqual([]);
    await session.query("DELETE FROM identity.authorization_gate");
    await session.query("COMMIT");
    await expect(deployment).rejects.toThrow("gate row is missing");
    await db.query("INSERT INTO identity.authorization_gate VALUES (true)");
  });
  it("is not possible with the runtime role", async () => {
    await expect(deployRoles({ connectionString: db.url("runtime") }, { permissions, roles: [member] })).rejects.toMatchObject({ code: "42501" });
  });
});

describe("default role (A2)", () => {
  beforeEach(async () => { await addIdentityPermission(); await deploy({ permissions, roles: [member] }); });
  const identity = { ...member, permissions: ["identity.account.suspend"] };
  const holder = async () => {
    const id = randomUUID();
    await db.query("INSERT INTO identity.accounts (account_id, status, created_at, updated_at, activated_at) VALUES ($1, 'ACTIVE', now(), now(), now())", [id]);
    await db.query("INSERT INTO identity.account_roles SELECT $1, role_id, now() FROM identity.roles WHERE code = 'MEMBER'", [id]);
  };

  it("never gets an identity permission", async () => {
    await expect(deploy({ roles: [identity] })).rejects.toMatchObject(refused("DEFAULT_ROLE_WITH_IDENTITY_PERMISSION", "MEMBER"));
    await expect(deploy({ roles: [{ ...identity, isDefault: false }] })).rejects.toMatchObject(refused("DEFAULT_MARK_JUST_REMOVED", "MEMBER"));
    await expect(deploy({ roles: [{ ...member, code: "ADMIN", isDefault: false, permissions: ["identity.account.suspend"] }] })).resolves.toBeUndefined();
  });
  it("keeps its mark while accounts hold it", async () => {
    await holder();
    await expect(deploy({ roles: [{ ...member, isDefault: false }] })).rejects.toMatchObject(refused("DEFAULT_ROLE_HELD", "MEMBER"));
    await expect(deploy({ roles: [{ ...identity, isDefault: false }] })).rejects.toMatchObject(refused("DEFAULT_ROLE_HELD", "MEMBER"));
    await db.query("DELETE FROM identity.account_roles");
    await expect(deploy({ roles: [{ ...member, isDefault: false }] })).resolves.toBeUndefined();
  });
  it("keeps its mark when an activation is just assigning it", async () => {
    const session = await db.session();
    const id = randomUUID();
    await session.query("INSERT INTO identity.accounts (account_id, status, created_at, updated_at, activated_at) VALUES ($1, 'ACTIVE', now(), now(), now())", [id]);
    await session.query("INSERT INTO identity.account_roles SELECT $1, role_id, now() FROM identity.roles WHERE code = 'MEMBER'", [id]);
    const change = expect(deploy({ roles: [{ ...member, isDefault: false }] })).rejects.toMatchObject(refused("DEFAULT_ROLE_HELD", "MEMBER"));
    await db.waiting(1);
    await session.query("COMMIT");
    await change;
  });
});

describe("default role at activation (A1)", () => {
  it("is assigned together with the activation", async () => {
    await deploy({ permissions, roles: [member] });
    const api = await createApi(db.replica(), withRole);
    await api.register();
    expect(await db.query("SELECT 1 FROM identity.account_roles")).toEqual([]);
    expect(await api.confirm()).toEqual(DONE);
    expect(await db.query("SELECT r.code FROM identity.account_roles JOIN identity.roles r USING (role_id)")).toEqual([{ code: "MEMBER" }]);
  });
  it("stops the activation when it got an identity permission after the start, and the same proof works once that is fixed", async () => {
    await addIdentityPermission();
    await deploy({ permissions, roles: [member] });
    const api = await createApi(db.replica(), withRole);
    await api.register();
    await grantIdentity("MEMBER");
    await expect(api.confirm()).rejects.toMatchObject({ reason: "DEFAULT_ROLE_UNSAFE" });
    expect(api.observed).toEqual(["DEFAULT_ROLE_UNSAFE"]);
    expect(await db.query("SELECT status FROM identity.accounts")).toEqual([{ status: "PENDING_VERIFICATION" }]);
    expect(await db.query("SELECT attempt_count FROM identity.security_action_tokens")).toEqual([{ attempt_count: 0 }]);
    await deploy({ roles: [member] });
    expect(await api.confirm()).toEqual(DONE);
  });
  it("stops the activation once the role lost its mark, so that no later deployment can make the account an administrator", async () => {
    await deploy({ permissions, roles: [member] });
    const api = await createApi(db.replica(), withRole);
    await api.register();
    await deploy({ roles: [{ ...member, isDefault: false }] });
    await expect(api.confirm()).rejects.toMatchObject({ reason: "DEFAULT_ROLE_UNSAFE" });
    expect(await db.query("SELECT 1 FROM identity.account_roles")).toEqual([]);
    await deploy({ roles: [member] });
    expect(await api.confirm()).toEqual(DONE);
  });
  it.each(["is_default = false", "updated_at = now()"])("judges what the role is after waiting for a deployment (%s)", async (change) => {
    await addIdentityPermission();
    await deploy({ permissions, roles: [member] });
    const api = await createApi(db.replica(), withRole);
    await api.register();
    const session = await db.session();
    await session.query("SELECT 1 FROM identity.roles FOR UPDATE");
    const confirmation = expect(api.confirm()).rejects.toMatchObject({ reason: "DEFAULT_ROLE_UNSAFE" });
    await db.waiting(1);
    await session.query(`UPDATE identity.roles SET ${change}`);
    if (change.startsWith("updated")) await session.query("INSERT INTO identity.role_permissions SELECT role_id, permission_id, now() FROM identity.roles, identity.permissions WHERE permissions.code LIKE 'identity.%'");
    await session.query("COMMIT");
    await confirmation;
    expect(await db.query("SELECT 1 FROM identity.account_roles")).toEqual([]);
  });
  it("stops the start when it is missing, not marked, retired or has an identity permission, even a retired one", async () => {
    const problems = async () => createApi(db.replica(), withRole).then(() => [], (error: unknown) => (error as { problems: { reason: string }[] }).problems.map((p) => p.reason));
    expect(await problems()).toEqual(["NOT_FOUND"]);
    await deploy({ permissions, roles: [{ ...member, isDefault: false }] });
    expect(await problems()).toEqual(["NOT_MARKED_AS_DEFAULT"]);
    await deploy({ roles: [member] });
    expect(await problems()).toEqual([]);
    await addIdentityPermission();
    await grantIdentity("MEMBER");
    await db.query("UPDATE identity.permissions SET status = 'RETIRED' WHERE code LIKE 'identity.%'");
    expect(await problems()).toEqual(["HAS_IDENTITY_PERMISSION"]);
    await deploy({ roles: [{ ...member, retired: true }] });
    expect(await problems()).toEqual(["RETIRED"]);
  });
});
