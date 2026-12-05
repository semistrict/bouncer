import type { BouncerAccessTokenClaims, BouncerIdTokenClaims, BouncerUser } from "./types.js";

function nonEmptyString(value: unknown): string | undefined {
  return typeof value === "string" && value ? value : undefined;
}

function stringList(value: unknown): string[] | undefined {
  return Array.isArray(value) ? value.filter((v): v is string => typeof v === "string") : undefined;
}

/**
 * Maps verified ID-token or `at+jwt` access-token claims to a `BouncerUser`
 * (role defaults to `"member"`, `roles` to `[role]`; `isAdmin` comes only from `app_role`, never
 * from an org role). Only pass claims you have verified.
 */
export function claimsToUser(claims: BouncerIdTokenClaims | BouncerAccessTokenClaims): BouncerUser {
  const fields = claims as Partial<BouncerIdTokenClaims> & Partial<BouncerAccessTokenClaims>;
  const role = nonEmptyString(fields.role) ?? "member";
  const roles = stringList(fields.roles) ?? [role];
  const appRole = fields.app_role === "admin" ? "admin" : "member";
  const orgId = nonEmptyString(fields.org_id);
  const orgName = nonEmptyString(fields.org_name);
  const firstName = nonEmptyString(fields.given_name);
  const lastName = nonEmptyString(fields.family_name);
  const name = nonEmptyString(fields.name);
  const username = nonEmptyString(fields.preferred_username);
  const ageVerified = fields.age_verified === true ? true : undefined;
  const minAgeVerified =
    typeof fields.min_age_verified === "number" ? fields.min_age_verified : undefined;

  return {
    sub: claims.sub,
    role,
    roles,
    permissions: stringList(fields.permissions) ?? [],
    appRole,
    isAdmin: appRole === "admin",
    waitlisted: Boolean(fields.waitlisted),
    ...(orgId ? { orgId } : {}),
    ...(orgName ? { orgName } : {}),
    ...(firstName ? { firstName } : {}),
    ...(lastName ? { lastName } : {}),
    ...(name ? { name } : {}),
    ...(username ? { username } : {}),
    ...(ageVerified !== undefined ? { ageVerified } : {}),
    ...(minAgeVerified !== undefined ? { minAgeVerified } : {}),
  };
}
