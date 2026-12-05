import { createFileRoute } from "@tanstack/react-router";
import type { StoredAppConfigPayload } from "@/do";
import { validateMinAge } from "@/lib/age";
import { isValidEmail, normalizeEmail } from "@/lib/auth";
import { cacheAppConfig, findCachedAppConfigByHash } from "@/lib/config-store";
import { sha256Base64Url } from "@/lib/crypto";
import { getRegistryStub } from "@/lib/db";
import { isBarePublicSuffix } from "@/lib/host-display";
import { CORS_HEADERS, jsonResponse, parseOriginClientId } from "@/lib/oidc";
import {
  canonicalizeRolesMap,
  normalizeAllowedDomain,
  normalizeRoleSlug,
} from "@/lib/policy";
import {
  RATE_LIMITS,
  RateLimitError,
  enforceIpRateLimit,
  enforceOriginRateLimit,
  rateLimitJsonResponse,
} from "@/lib/rate-limit";

function normalizeConfigPayload(body: Record<string, unknown>): StoredAppConfigPayload {
  const waitlist = Boolean(body.waitlist);
  const waitlistMode = body.waitlist_mode === "app" ? "app" : "bouncer";

  const rawAdmins = Array.isArray(body.admins) ? body.admins : [];
  if (rawAdmins.length > 50) {
    throw new Error("At most 50 admins may be configured");
  }
  const adminSet = new Set<string>();
  for (const item of rawAdmins) {
    if (typeof item !== "string") continue;
    const email = normalizeEmail(item);
    if (!email) continue;
    if (!isValidEmail(email)) {
      throw new Error(`Invalid admin email: "${item}"`);
    }
    adminSet.add(email);
  }

  const rawDomains = Array.isArray(body.allowed_domains) ? body.allowed_domains : [];
  if (rawDomains.length > 50) {
    throw new Error("At most 50 allowed_domains may be configured");
  }
  const domainSet = new Set<string>();
  for (const item of rawDomains) {
    if (typeof item !== "string") continue;
    const dom = normalizeAllowedDomain(item);
    if (!dom) continue;
    if (
      !/^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$/.test(dom) ||
      isBarePublicSuffix(dom)
    ) {
      throw new Error(`Invalid allowed domain: "${item}"`);
    }
    domainSet.add(dom);
  }

  const orgs = Boolean(body.orgs);
  const defaultRole =
    typeof body.default_role === "string" && body.default_role.trim()
      ? normalizeRoleSlug(body.default_role)
      : "member";
  const multipleRoles = Boolean(body.multiple_roles);

  let rawRoles: Record<string, string[]> | undefined;
  if (body.roles !== undefined && body.roles !== null) {
    if (typeof body.roles !== "object" || Array.isArray(body.roles)) {
      throw new Error("roles must be an object mapping role slugs to permission arrays");
    }
    rawRoles = {};
    for (const [k, v] of Object.entries(body.roles as Record<string, unknown>)) {
      if (!Array.isArray(v) || !v.every((p) => typeof p === "string")) {
        throw new Error(`Invalid permissions list for role "${k}"`);
      }
      rawRoles[k] = v;
    }
  }
  const roles = canonicalizeRolesMap(rawRoles) ?? {};
  const requestName = Boolean(body.request_name);
  const requestUsername = Boolean(body.request_username);
  const minAge = validateMinAge(body.min_age);

  const normalized: StoredAppConfigPayload = {
    waitlist,
    waitlistMode,
    admins: Array.from(adminSet).sort(),
    allowedDomains: Array.from(domainSet).sort(),
    orgs,
    defaultRole,
    multipleRoles,
    roles,
  };
  // Only include optional profile/age requirements when set so existing config contentHashes stay stable
  if (requestName) {
    normalized.requestName = true;
  }
  if (requestUsername) {
    normalized.requestUsername = true;
  }
  if (minAge !== null) {
    normalized.minAge = minAge;
  }
  return normalized;
}

export const Route = createFileRoute("/oauth/config")({
  server: {
    handlers: {
      OPTIONS: async () => new Response(null, { status: 204, headers: CORS_HEADERS }),
      POST: async ({ request }) => {
        try {
          const body = (await request.json().catch(() => null)) as Record<string, unknown> | null;
          if (!body || typeof body !== "object" || Array.isArray(body)) {
            return jsonResponse(
              { error: "invalid_request", error_description: "Expected JSON object body" },
              { status: 400, headers: CORS_HEADERS },
            );
          }

          const rawOrigin =
            typeof body.origin === "string"
              ? body.origin
              : typeof body.client_id === "string"
                ? body.client_id
                : "";
          const originInfo = parseOriginClientId(rawOrigin);
          if (!originInfo) {
            return jsonResponse(
              {
                error: "invalid_client",
                error_description:
                  "origin must be a valid https:// origin or http://localhost / http://127.0.0.1 origin",
              },
              { status: 400, headers: CORS_HEADERS },
            );
          }

          let config: StoredAppConfigPayload;
          try {
            config = normalizeConfigPayload(body);
          } catch (err) {
            return jsonResponse(
              {
                error: "invalid_request",
                error_description: err instanceof Error ? err.message : "Invalid configuration",
              },
              { status: 400, headers: CORS_HEADERS },
            );
          }

          const contentHash = await sha256Base64Url(
            JSON.stringify({ v: 1, origin: originInfo.origin, config }),
          );

          // Fast path: Worker isolate memory -> KV edge cache (ZERO Durable Object hits!)
          const cached = await findCachedAppConfigByHash(contentHash);
          if (cached) {
            return jsonResponse(
              { config_id: cached.id, created: false },
              { status: 200, headers: CORS_HEADERS },
            );
          }

          // Cold KV miss: check canonical RegistryDO before charging creation quota
          const registry = getRegistryStub();
          const existing = await registry.findAppConfigByHash(contentHash);
          if (existing) {
            await cacheAppConfig(existing);
            return jsonResponse(
              { config_id: existing.id, created: false },
              { status: 200, headers: CORS_HEADERS },
            );
          }

          // Severe rate limiting applies strictly to NEW configuration creations
          await enforceIpRateLimit(
            request,
            "config-create",
            RATE_LIMITS.configCreateIp,
            "Too many new configurations created from this IP. Cache your config_id in memory and try again later.",
          );
          await enforceOriginRateLimit(
            request,
            originInfo.origin,
            "config-create",
            RATE_LIMITS.configCreateOrigin,
          );

          const { record, created } = await registry.createAppConfig({
            origin: originInfo.origin,
            contentHash,
            config,
          });
          await cacheAppConfig(record);

          return jsonResponse(
            { config_id: record.id, created },
            { status: created ? 201 : 200, headers: CORS_HEADERS },
          );
        } catch (err) {
          if (err instanceof RateLimitError) {
            return rateLimitJsonResponse(err, CORS_HEADERS);
          }
          return jsonResponse(
            {
              error: "server_error",
              error_description: err instanceof Error ? err.message : "Failed to save configuration",
            },
            { status: 500, headers: CORS_HEADERS },
          );
        }
      },
    },
  },
});
