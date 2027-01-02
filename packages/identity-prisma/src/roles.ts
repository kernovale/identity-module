import { randomUUID } from "node:crypto";
import { connect, type DatabaseOptions } from "./client.js";
import { inTransaction, type Tx } from "./transaction.js";

export interface PermissionDefinition { readonly code: string; readonly description?: string }
export interface RoleDefinition {
  readonly code: string;
  readonly name: string;
  readonly description?: string;
  /** May be given to every new account. Such a role never gets an `identity.*` permission. */
  readonly isDefault?: boolean;
  /** Grants nothing any more. Cannot be undone. */
  readonly retired?: boolean;
  /** The complete set: permissions that are not listed are removed from the role. */
  readonly permissions: readonly string[];
}
export interface RoleCatalog { readonly permissions: readonly PermissionDefinition[]; readonly roles: readonly RoleDefinition[] }

export type RoleCatalogProblem =
  | "MALFORMED"
  | "DUPLICATE"
  /** Permissions below `identity.` belong to this module. */
  | "RESERVED_PERMISSION"
  | "UNKNOWN_PERMISSION"
  | "DEFAULT_ROLE_WITH_IDENTITY_PERMISSION"
  /** Accounts still hold this former default role, so it must keep its mark. */
  | "DEFAULT_ROLE_HELD"
  /** Removing the mark and adding `identity.*` need two deployments. */
  | "DEFAULT_MARK_JUST_REMOVED"
  | "PROTECTED_ROLE"
  | "RETIRED_ROLE";
export class RoleCatalogError extends Error {
  override readonly name = "RoleCatalogError";
  constructor(readonly reason: RoleCatalogProblem, readonly code: string) { super(`role catalog refused: ${code} ${reason}`); }
}

const ROLE = /^[A-Z][A-Z0-9_]*$/;
const PERMISSION = /^[a-z][a-z0-9_]*(\.[a-z][a-z0-9_]*){2,}$/;
const isIdentity = (code: string): boolean => code.startsWith("identity.");

/**
 * The deployment step for product roles, with the migration role (A2). All or nothing, and repeatable.
 * Roles and permissions that the catalog does not list stay as they are.
 *
 * Before a default role loses its mark, no replica may use it any more. The database cannot check that.
 */
export async function deployRoles(options: DatabaseOptions, catalog: RoleCatalog): Promise<void> {
  const byCode = <T extends { readonly code: string }>(items: readonly T[], form: RegExp): readonly T[] => {
    for (const { code } of items) {
      if (!form.test(code)) throw new RoleCatalogError("MALFORMED", code);
      if (items.filter((item) => item.code === code).length > 1) throw new RoleCatalogError("DUPLICATE", code);
    }
    return [...items].sort((a, b) => (a.code < b.code ? -1 : 1));
  };
  const permissions = byCode(catalog.permissions, PERMISSION);
  const roles = byCode(catalog.roles, ROLE);
  for (const { code } of permissions) if (isIdentity(code)) throw new RoleCatalogError("RESERVED_PERMISSION", code);

  const db = connect({ maxConnections: 1, ...options });
  try {
    await inTransaction(db, async (tx) => {
      // First of all locks. Without the row there is no protection, so it must exist.
      const gate = await tx.$queryRaw<unknown[]>`SELECT 1 FROM identity.authorization_gate FOR UPDATE`;
      if (gate.length !== 1) throw new Error("the authorization gate row is missing");
      for (const permission of permissions) await deployPermission(tx, permission);
      for (const role of roles) await deployRole(tx, role);
    });
  } finally {
    await db.$disconnect();
  }
}

const clock = async (tx: Tx): Promise<Date> => {
  const [row] = await tx.$queryRaw<{ now: Date }[]>`SELECT clock_timestamp() AS now`;
  if (!row) throw new Error("no time");
  return row.now;
};

async function deployPermission(tx: Tx, { code, ...rest }: PermissionDefinition): Promise<void> {
  const description = rest.description ?? null;
  const now = await clock(tx);
  const existing = await tx.permissions.findFirst({ where: { code } });
  if (!existing) await tx.permissions.createMany({ data: { permission_id: randomUUID(), code, status: "ACTIVE", description, created_at: now, updated_at: now } });
  else if (existing.description !== description) await tx.permissions.updateMany({ where: { code }, data: { description, updated_at: now } });
}

async function deployRole(tx: Tx, role: RoleDefinition): Promise<void> {
  const { code, name, isDefault = false, retired = false } = role;
  const description = role.description ?? null;
  // Waits for activations that are just assigning this role, and holds back new ones.
  await tx.$queryRaw`SELECT 1 FROM identity.roles WHERE code = ${code} FOR UPDATE`;
  const current = await tx.roles.findFirst({ where: { code }, include: { role_permissions: { include: { permissions: true } } } });
  const wanted = [...new Set(role.permissions)].sort();
  const withIdentity = wanted.some(isIdentity);

  if (current?.protected || current?.type === "SYSTEM") throw new RoleCatalogError("PROTECTED_ROLE", code);
  if (current?.status === "RETIRED" && !retired) throw new RoleCatalogError("RETIRED_ROLE", code);
  if (isDefault && withIdentity) throw new RoleCatalogError("DEFAULT_ROLE_WITH_IDENTITY_PERMISSION", code);
  if (current?.is_default && !isDefault) {
    if (await tx.account_roles.count({ where: { role_id: current.role_id } }) > 0) throw new RoleCatalogError("DEFAULT_ROLE_HELD", code);
    if (withIdentity) throw new RoleCatalogError("DEFAULT_MARK_JUST_REMOVED", code);
  }
  const found = await tx.permissions.findMany({ where: { code: { in: wanted }, status: "ACTIVE" } });
  const missing = wanted.find((permission) => !found.some((p) => p.code === permission));
  if (missing !== undefined) throw new RoleCatalogError("UNKNOWN_PERMISSION", missing);

  const now = await clock(tx);
  const event = async (type: string): Promise<void> => {
    await tx.security_events.createMany({ data: { event_id: randomUUID(), event_type: type, outcome: "SUCCESS", occurred_at: now, metadata: { role: code, source: "DEPLOYMENT" } } });
  };
  const roleId = current?.role_id ?? randomUUID();
  const status = retired ? "RETIRED" : "ACTIVE";
  if (!current) {
    await tx.roles.createMany({ data: { role_id: roleId, code, name, description, is_default: isDefault, status, created_at: now, updated_at: now } });
    await event("ROLE_CREATED");
  } else if (current.name !== name || current.description !== description || current.is_default !== isDefault || current.status !== status) {
    await tx.roles.updateMany({ where: { role_id: roleId }, data: { name, description, is_default: isDefault, status, updated_at: now } });
    await event(current.status === status ? "ROLE_CHANGED" : "ROLE_RETIRED");
  }

  const held = current?.role_permissions.map((edge) => edge.permissions) ?? [];
  const added = found.filter((p) => !held.some((h) => h.permission_id === p.permission_id));
  const removed = held.filter((h) => !found.some((p) => p.permission_id === h.permission_id));
  if (added.length + removed.length === 0) return;
  await tx.role_permissions.deleteMany({ where: { role_id: roleId, permission_id: { in: removed.map((p) => p.permission_id) } } });
  await tx.role_permissions.createMany({ data: added.map((p) => ({ role_id: roleId, permission_id: p.permission_id, granted_at: now })) });
  await event("ROLE_PERMISSIONS_CHANGED");
}
