import { createFileRoute } from "@tanstack/react-router";
import type { OAuthClientType, TokenEndpointAuthMethod } from "@/do";
import { auditActorFromApiContext, recordAuditLog } from "@/lib/audit";
import { getRegistryStub } from "@/lib/db";
import {
  OAuthClientError,
  createStaticOAuthClient,
  serializeOAuthClient,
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

export const Route = createFileRoute("/api/v1/clients")({
  server: {
    handlers: {
      OPTIONS: async () => new Response(null, { status: 204, headers: CORS_HEADERS }),

      GET: async ({ request }) => {
        try {
          const ctx = await authenticateApiRequest(request);
          const url = new URL(request.url);
          const orgId = url.searchParams.get("org_id")?.trim() || undefined;

          if (orgId) {
            await requireOrgAccess(ctx, orgId, "org:manage");
          } else if (!ctx.isAppAdmin) {
            throw new ApiError(
              "forbidden",
              "Only app admins can list app-wide OAuth clients (pass ?org_id=... for org-scoped clients)",
              403,
            );
          }

          const clients = await getRegistryStub().listOAuthClients({
            appId: ctx.app.id,
            orgId,
            registrationType: "static",
          });

          return jsonResponse(
            {
              object: "list",
              data: clients.map((c) => serializeOAuthClient(c)),
            },
            { headers: CORS_HEADERS },
          );
        } catch (err) {
          return handleApiError(toApiError(err), CORS_HEADERS);
        }
      },

      POST: async ({ request }) => {
        try {
          const ctx = await authenticateApiRequest(request);
          const body = (await request.json().catch(() => ({}))) as Record<string, unknown>;

          const orgId =
            typeof body.org_id === "string" && body.org_id.trim()
              ? body.org_id.trim()
              : null;

          if (orgId) {
            await requireOrgAccess(ctx, orgId, "org:manage");
          } else if (!ctx.isAppAdmin) {
            throw new ApiError(
              "forbidden",
              "Only app admins can create app-wide static OAuth clients (pass org_id for an org-scoped client)",
              403,
            );
          }

          const clientName = typeof body.client_name === "string" ? body.client_name : "";
          const { client, clientSecret } = await createStaticOAuthClient({
            appId: ctx.app.id,
            orgId,
            createdByUserId: ctx.user?.id ?? null,
            clientId: typeof body.client_id === "string" ? body.client_id : undefined,
            clientName,
            clientType:
              body.client_type === "public" || body.client_type === "confidential"
                ? (body.client_type as OAuthClientType)
                : undefined,
            tokenEndpointAuthMethod:
              body.token_endpoint_auth_method === "none" ||
              body.token_endpoint_auth_method === "client_secret_basic" ||
              body.token_endpoint_auth_method === "client_secret_post"
                ? (body.token_endpoint_auth_method as TokenEndpointAuthMethod)
                : undefined,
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
            agentName: typeof body.agent_name === "string" ? body.agent_name : null,
            agentKind: typeof body.agent_kind === "string" ? body.agent_kind : null,
            metadata:
              body.metadata && typeof body.metadata === "object" && !Array.isArray(body.metadata)
                ? (body.metadata as Record<string, unknown>)
                : undefined,
          });

          await recordAuditLog({
            action: "client.created",
            category: "client",
            app: { id: ctx.app.id, name: ctx.app.name, origin: ctx.app.origin },
            actor: auditActorFromApiContext(ctx),
            target: { type: "client", id: client.clientId, label: client.clientName },
            orgId: client.orgId,
            request,
            metadata: {
              clientType: client.clientType,
              grantTypes: client.grantTypes.join(","),
              via: "api",
            },
          });

          return jsonResponse(serializeOAuthClient(client, clientSecret), {
            status: 201,
            headers: CORS_HEADERS,
          });
        } catch (err) {
          return handleApiError(toApiError(err), CORS_HEADERS);
        }
      },
    },
  },
});
