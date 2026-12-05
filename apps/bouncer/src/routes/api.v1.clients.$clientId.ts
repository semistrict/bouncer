import { createFileRoute } from "@tanstack/react-router";
import { getRegistryStub } from "@/lib/db";
import {
  OAuthClientError,
  serializeOAuthClient,
  updateStaticOAuthClient,
} from "@/lib/oauth-clients";
import { CORS_HEADERS, jsonResponse } from "@/lib/oidc";
import {
  ApiError,
  authenticateApiRequest,
  handleApiError,
  requireOrgAccess,
} from "@/lib/orgs";

function toApiError(err: unknown): unknown {
  if (err instanceof OAuthClientError) {
    return new ApiError(err.errorCode, err.errorDescription, err.status);
  }
  return err;
}

export const Route = createFileRoute("/api/v1/clients/$clientId")({
  server: {
    handlers: {
      OPTIONS: async () => new Response(null, { status: 204, headers: CORS_HEADERS }),

      GET: async ({ request, params }) => {
        try {
          const ctx = await authenticateApiRequest(request);
          const client = await getRegistryStub().getOAuthClient(params.clientId);
          if (!client || client.registrationType !== "static" || client.appId !== ctx.app.id) {
            throw new ApiError("not_found", "OAuth client not found", 404);
          }

          if (client.orgId) {
            await requireOrgAccess(ctx, client.orgId, "org:manage");
          } else if (!ctx.isAppAdmin) {
            throw new ApiError("forbidden", "Only app admins can inspect app-wide OAuth clients", 403);
          }

          return jsonResponse(serializeOAuthClient(client), { headers: CORS_HEADERS });
        } catch (err) {
          return handleApiError(toApiError(err), CORS_HEADERS);
        }
      },

      PATCH: async ({ request, params }) => {
        try {
          const ctx = await authenticateApiRequest(request);
          const existing = await getRegistryStub().getOAuthClient(params.clientId);
          if (!existing || existing.registrationType !== "static" || existing.appId !== ctx.app.id) {
            throw new ApiError("not_found", "OAuth client not found", 404);
          }

          if (existing.orgId) {
            await requireOrgAccess(ctx, existing.orgId, "org:manage");
          } else if (!ctx.isAppAdmin) {
            throw new ApiError("forbidden", "Only app admins can update app-wide OAuth clients", 403);
          }

          const body = (await request.json().catch(() => ({}))) as Record<string, unknown>;
          let nextOrgId: string | null | undefined;
          if (body.org_id !== undefined) {
            nextOrgId =
              typeof body.org_id === "string" && body.org_id.trim()
                ? body.org_id.trim()
                : null;
            if (nextOrgId) {
              await requireOrgAccess(ctx, nextOrgId, "org:manage");
            } else if (!ctx.isAppAdmin) {
              throw new ApiError("forbidden", "Only app admins can unscope a client from an org", 403);
            }
          }

          const { client, clientSecret } = await updateStaticOAuthClient(existing, {
            clientName: typeof body.client_name === "string" ? body.client_name : undefined,
            orgId: nextOrgId,
            redirectUris: Array.isArray(body.redirect_uris)
              ? body.redirect_uris.filter((u): u is string => typeof u === "string")
              : undefined,
            grantTypes: Array.isArray(body.grant_types)
              ? body.grant_types.filter((g): g is string => typeof g === "string")
              : undefined,
            scopes: Array.isArray(body.scopes)
              ? body.scopes.filter((s): s is string => typeof s === "string")
              : typeof body.scope === "string"
                ? body.scope
                : undefined,
            allowedResources: Array.isArray(body.allowed_resources)
              ? body.allowed_resources.filter((r): r is string => typeof r === "string")
              : undefined,
            role: typeof body.role === "string" ? body.role : undefined,
            roles: Array.isArray(body.roles)
              ? body.roles.filter((r): r is string => typeof r === "string")
              : undefined,
            permissions: Array.isArray(body.permissions)
              ? body.permissions.filter((p): p is string => typeof p === "string")
              : undefined,
            agentName:
              body.agent_name === null
                ? null
                : typeof body.agent_name === "string"
                  ? body.agent_name
                  : undefined,
            agentKind:
              body.agent_kind === null
                ? null
                : typeof body.agent_kind === "string"
                  ? body.agent_kind
                  : undefined,
            metadata:
              body.metadata && typeof body.metadata === "object" && !Array.isArray(body.metadata)
                ? (body.metadata as Record<string, unknown>)
                : undefined,
            rotateSecret: Boolean(body.rotate_secret),
          });

          return jsonResponse(serializeOAuthClient(client, clientSecret), { headers: CORS_HEADERS });
        } catch (err) {
          return handleApiError(toApiError(err), CORS_HEADERS);
        }
      },

      DELETE: async ({ request, params }) => {
        try {
          const ctx = await authenticateApiRequest(request);
          const existing = await getRegistryStub().getOAuthClient(params.clientId);
          if (!existing || existing.registrationType !== "static" || existing.appId !== ctx.app.id) {
            throw new ApiError("not_found", "OAuth client not found", 404);
          }

          if (existing.orgId) {
            await requireOrgAccess(ctx, existing.orgId, "org:manage");
          } else if (!ctx.isAppAdmin) {
            throw new ApiError("forbidden", "Only app admins can delete app-wide OAuth clients", 403);
          }

          await getRegistryStub().deleteOAuthClient(existing.clientId);
          return jsonResponse(
            { deleted: true, client_id: existing.clientId },
            { headers: CORS_HEADERS },
          );
        } catch (err) {
          return handleApiError(toApiError(err), CORS_HEADERS);
        }
      },
    },
  },
});
