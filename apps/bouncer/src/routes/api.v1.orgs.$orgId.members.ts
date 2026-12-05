import { createFileRoute } from "@tanstack/react-router";
import type { OrgMembershipStatus } from "@/do";
import { isValidEmail, normalizeEmail } from "@/lib/auth";
import { getOrgMembershipStub, getOrgStub, getRegistryStub } from "@/lib/db";
import { CORS_HEADERS, jsonResponse } from "@/lib/oidc";
import {
  ApiError,
  authenticateApiRequest,
  handleApiError,
  requireOrgAccess,
  sanitizeMetadataMap,
  serializeOrgMember,
  validateAndResolveRoleSlugs,
} from "@/lib/orgs";

export const Route = createFileRoute("/api/v1/orgs/$orgId/members")({
  server: {
    handlers: {
      OPTIONS: async () => new Response(null, { status: 204, headers: CORS_HEADERS }),

      GET: async ({ request, params }) => {
        try {
          const ctx = await authenticateApiRequest(request);
          const { org, customRoles } = await requireOrgAccess(ctx, params.orgId);
          const members = await getOrgStub(org.id).listMembers();
          const data = await Promise.all(
            members.map((m) =>
              serializeOrgMember(
                ctx.signingKey,
                ctx.app.origin,
                m,
                ctx.app.policyConfig.roles,
                customRoles,
              ),
            ),
          );
          return jsonResponse({ object: "list", data }, { headers: CORS_HEADERS });
        } catch (err) {
          return handleApiError(err, CORS_HEADERS);
        }
      },

      POST: async ({ request, params }) => {
        try {
          const ctx = await authenticateApiRequest(request);
          const { org, customRoles } = await requireOrgAccess(
            ctx,
            params.orgId,
            "org:members:manage",
          );

          const body = (await request.json().catch(() => ({}))) as {
            email?: unknown;
            role_slug?: unknown;
            role_slugs?: unknown;
            status?: unknown;
            custom_attributes?: unknown;
          };

          const rawEmail = typeof body.email === "string" ? normalizeEmail(body.email) : "";
          if (!rawEmail || !isValidEmail(rawEmail)) {
            throw new ApiError("invalid_request", "A valid email address is required", 400);
          }

          const roles = validateAndResolveRoleSlugs({
            app: ctx.app,
            customRoles,
            roleSlug: typeof body.role_slug === "string" ? body.role_slug : undefined,
            roleSlugs: Array.isArray(body.role_slugs)
              ? body.role_slugs.filter((s): s is string => typeof s === "string")
              : undefined,
          });

          const status: OrgMembershipStatus =
            body.status === "inactive" || body.status === "pending" || body.status === "active"
              ? body.status
              : "active";

          const customAttributes =
            body.custom_attributes &&
            typeof body.custom_attributes === "object" &&
            !Array.isArray(body.custom_attributes)
              ? sanitizeMetadataMap(body.custom_attributes)
              : undefined;

          const existingUser = await getRegistryStub().findUserByEmail(rawEmail);
          const membership = await getOrgMembershipStub(
            ctx.app.id,
            org.id,
            rawEmail,
          ).upsertOrgMembership({
            appId: ctx.app.id,
            orgId: org.id,
            email: rawEmail,
            userId: existingUser?.id ?? null,
            status,
            roles,
            customAttributes,
          });

          const serialized = await serializeOrgMember(
            ctx.signingKey,
            ctx.app.origin,
            membership,
            ctx.app.policyConfig.roles,
            customRoles,
          );
          return jsonResponse(serialized, { status: 201, headers: CORS_HEADERS });
        } catch (err) {
          return handleApiError(err, CORS_HEADERS);
        }
      },
    },
  },
});
