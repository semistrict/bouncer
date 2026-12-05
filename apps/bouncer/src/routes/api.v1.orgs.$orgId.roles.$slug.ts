import { createFileRoute } from "@tanstack/react-router";
import { getOrgStub } from "@/lib/db";
import { CORS_HEADERS, jsonResponse } from "@/lib/oidc";
import {
  ApiError,
  authenticateApiRequest,
  handleApiError,
  requireOrgAccess,
} from "@/lib/orgs";

export const Route = createFileRoute("/api/v1/orgs/$orgId/roles/$slug")({
  server: {
    handlers: {
      OPTIONS: async () => new Response(null, { status: 204, headers: CORS_HEADERS }),

      DELETE: async ({ request, params }) => {
        try {
          const ctx = await authenticateApiRequest(request);
          const { org } = await requireOrgAccess(ctx, params.orgId, "org:roles:manage");
          const slug = params.slug.trim().toLowerCase();
          if (!slug.startsWith("org-")) {
            throw new ApiError(
              "invalid_request",
              "Only organization-scoped custom roles (org-*) can be deleted via API",
              400,
            );
          }
          const fallbackRole = ctx.app.policyConfig.defaultRole || "member";
          const deleted = await getOrgStub(org.id).deleteCustomRole(slug, fallbackRole);
          if (!deleted) {
            throw new ApiError("not_found", "Custom role not found", 404);
          }
          return jsonResponse({ deleted: true, slug }, { headers: CORS_HEADERS });
        } catch (err) {
          return handleApiError(err, CORS_HEADERS);
        }
      },
    },
  },
});
