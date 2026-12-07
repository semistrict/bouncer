import { createFileRoute } from "@tanstack/react-router";
import { auditActorFromApiContext, recordAuditLog } from "@/lib/audit";
import { getOrgStub } from "@/lib/db";
import { CORS_HEADERS, jsonResponse } from "@/lib/oidc";
import {
  ApiError,
  authenticateApiRequest,
  buildAllOrgRolesList,
  handleApiError,
  requireOrgAccess,
} from "@/lib/orgs";
import { normalizePermissions, normalizeRoleSlug } from "@/lib/policy";

export const Route = createFileRoute("/api/v1/orgs/$orgId/roles")({
  server: {
    handlers: {
      OPTIONS: async () => new Response(null, { status: 204, headers: CORS_HEADERS }),

      GET: async ({ request, params }) => {
        try {
          const ctx = await authenticateApiRequest(request);
          const { org } = await requireOrgAccess(ctx, params.orgId);
          const customRoles = await getOrgStub(org.id).listCustomRoles();
          return jsonResponse(buildAllOrgRolesList(ctx.policy, customRoles), {
            headers: CORS_HEADERS,
          });
        } catch (err) {
          return handleApiError(err, CORS_HEADERS);
        }
      },

      POST: async ({ request, params }) => {
        try {
          const ctx = await authenticateApiRequest(request);
          const { org } = await requireOrgAccess(ctx, params.orgId, "org:roles:manage");

          const body = (await request.json().catch(() => ({}))) as {
            slug?: unknown;
            name?: unknown;
            description?: unknown;
            permissions?: unknown;
          };

          const rawSlug = typeof body.slug === "string" ? body.slug.trim().toLowerCase() : "";
          if (!rawSlug) {
            throw new ApiError("invalid_request", "slug is required", 400);
          }
          // Enforce WorkOS-style `org-` prefix for organization-scoped custom roles
          const normalized = normalizeRoleSlug(
            rawSlug.startsWith("org-") ? rawSlug : `org-${rawSlug}`,
          );
          const name =
            typeof body.name === "string" && body.name.trim()
              ? body.name.trim().slice(0, 80)
              : normalized;
          const description =
            typeof body.description === "string" && body.description.trim()
              ? body.description.trim().slice(0, 240)
              : null;
          if (!Array.isArray(body.permissions)) {
            throw new ApiError("invalid_request", "permissions must be an array of strings", 400);
          }
          const permissions = normalizePermissions(
            body.permissions.filter((p): p is string => typeof p === "string"),
          );

          const role = await getOrgStub(org.id).upsertCustomRole({
            slug: normalized,
            name,
            description,
            permissions,
          });

          await recordAuditLog({
            action: "org.role_upserted",
            category: "org",
            app: { id: ctx.app.id, name: ctx.app.name, origin: ctx.app.origin },
            actor: auditActorFromApiContext(ctx),
            target: { type: "org_role", id: role.slug, label: role.name },
            orgId: org.id,
            request,
            metadata: {
              orgName: org.name,
              permissions: role.permissions.join(","),
            },
          });

          return jsonResponse(
            {
              object: "role",
              slug: role.slug,
              name: role.name,
              description: role.description,
              type: "organization",
              permissions: role.permissions,
              created_at: role.createdAt,
              updated_at: role.updatedAt,
            },
            { status: 201, headers: CORS_HEADERS },
          );
        } catch (err) {
          return handleApiError(err, CORS_HEADERS);
        }
      },
    },
  },
});
