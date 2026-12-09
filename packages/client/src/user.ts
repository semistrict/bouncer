import { type BouncerAvatar, avatarColor, parseAvatarSpec } from "./avatar.js";
import type { BouncerAccessTokenClaims, BouncerActor, BouncerIdTokenClaims, BouncerUser } from "./types.js";

function nonEmptyString(value: unknown): string | undefined {
  return typeof value === "string" && value ? value : undefined;
}

function stringList(value: unknown): string[] | undefined {
  return Array.isArray(value) ? value.filter((v): v is string => typeof v === "string") : undefined;
}

/** The admin acting through Bouncer, from a verified `act` claim (only `app_role: "admin"` is one). */
function actorOf(value: unknown): BouncerActor | null {
  if (!value || typeof value !== "object") return null;
  const act = value as { sub?: unknown; app_role?: unknown };
  const sub = nonEmptyString(act.sub);
  return sub && act.app_role === "admin" ? { sub, appRole: "admin" } : null;
}

/**
 * The user's avatar from verified `avatar` and `picture` claims: only a `v: 1` spec this SDK can
 * draw, so a newer renderer's avatar is never redrawn (or its URL rebuilt) with the v1 renderer.
 */
function avatarOf(avatar: unknown, picture: unknown): BouncerAvatar | undefined {
  if (!avatar || typeof avatar !== "object" || (avatar as { v?: unknown }).v !== 1) return undefined;
  const url = nonEmptyString(picture);
  const spec = parseAvatarSpec(avatar);
  if (!spec || !url) return undefined;
  return { ...spec, url, color: avatarColor(spec) };
}

/**
 * Maps verified ID-token or `at+jwt` access-token claims to a `BouncerUser`
 * (role defaults to `"member"`, `roles` to `[role]`; `isAdmin` comes only from `app_role`, never
 * from an org role, and never while an admin acts through `act`). Only pass claims you have verified.
 */
export function claimsToUser(claims: BouncerIdTokenClaims | BouncerAccessTokenClaims): BouncerUser {
  const fields = claims as Partial<BouncerIdTokenClaims> & Partial<BouncerAccessTokenClaims>;
  const role = nonEmptyString(fields.role) ?? "member";
  const roles = stringList(fields.roles) ?? [role];
  const act = actorOf(fields.act);
  const temporary = fields.temporary === true;
  const temporaryExpiresAt =
    temporary && typeof fields.temporary_expires_at === "number"
      ? fields.temporary_expires_at
      : undefined;
  // An impersonated or temporary token never carries app-wide admin rights as its subject.
  const appRole = fields.app_role === "admin" && !act && !temporary ? "admin" : "member";
  const orgId = nonEmptyString(fields.org_id);
  const orgName = nonEmptyString(fields.org_name);
  const firstName = nonEmptyString(fields.given_name);
  const lastName = nonEmptyString(fields.family_name);
  const name = nonEmptyString(fields.name);
  const username = nonEmptyString(fields.preferred_username);
  const ageVerified = fields.age_verified === true ? true : undefined;
  const minAgeVerified =
    typeof fields.min_age_verified === "number" ? fields.min_age_verified : undefined;
  const avatar = avatarOf(fields.avatar, fields.picture);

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
    act,
    ...(temporary ? { temporary: true } : {}),
    ...(temporaryExpiresAt !== undefined ? { temporaryExpiresAt } : {}),
    ...(avatar ? { avatar } : {}),
  };
}
