import { createFileRoute } from "@tanstack/react-router";
import type { OrgMembershipStatus } from "@/do";
import { auditActorFromApiContext, recordAuditLog } from "@/lib/audit";
import { getOrgMembershipStub, getOrgStub } from "@/lib/db";
import { CORS_HEADERS, jsonResponse } from "@/lib/oidc";
import {
  ApiError,
  authenticateApiRequest,
  handleApiError,
  requireOrgAccess,
  sanitizeMetadataMap,
  serializeOrgMembers,
  validateAndResolveRoleSlugs,
} from "@/lib/orgs";

export const Route = createFileRoute("/api/v1/orgs/$orgId/members/$memberId")({
  server: {
    handlers: {
      OPTIONS: async () => new Response(null, { status: 204, headers: CORS_HEADERS }),

      PATCH: async ({ request, params }) => {
        try {
          const ctx = await authenticateApiRequest(request);
          const { org, customRoles } = await requireOrgAccess(
            ctx,
            params.orgId,
            "org:members:manage",
          );

          const member = await getOrgStub(org.id).findMemberById(params.memberId);
          if (!member) {
            throw new ApiError("not_found", "Organization membership not found", 404);
          }

          const body = (await request.json().catch(() => ({}))) as {
            role_slug?: unknown;
            role_slugs?: unknown;
            status?: unknown;
            custom_attributes?: unknown;
          };

          let nextRoles: string[] | undefined;
          if (body.role_slug !== undefined || body.role_slugs !== undefined) {
            nextRoles = validateAndResolveRoleSlugs({
              policy: ctx.policy,
              customRoles,
              roleSlug: typeof body.role_slug === "string" ? body.role_slug : undefined,
              roleSlugs: Array.isArray(body.role_slugs)
                ? body.role_slugs.filter((s): s is string => typeof s === "string")
                : undefined,
            });
          }

          let nextStatus: OrgMembershipStatus | undefined;
          if (body.status !== undefined) {
            if (body.status !== "active" && body.status !== "inactive" && body.status !== "pending") {
              throw new ApiError(
                "invalid_request",
                'status must be "active", "inactive", or "pending"',
                400,
              );
            }
            nextStatus = body.status;
          }

          let nextAttrs: Record<string, string | number | boolean | null> | undefined;
          if (body.custom_attributes !== undefined) {
            if (
              !body.custom_attributes ||
              typeof body.custom_attributes !== "object" ||
              Array.isArray(body.custom_attributes)
            ) {
              throw new ApiError("invalid_request", "custom_attributes must be an object", 400);
            }
            nextAttrs = sanitizeMetadataMap(body.custom_attributes);
          }

          const updated = await getOrgMembershipStub(
            ctx.app.id,
            org.id,
            member.email,
          ).updateOrgMembership({
            status: nextStatus,
            roles: nextRoles,
            customAttributes: nextAttrs,
          });
          if (!updated) {
            throw new ApiError("not_found", "Organization membership not found", 404);
          }

          await recordAuditLog({
            action: "org.member_updated",
            category: "org",
            app: { id: ctx.app.id, name: ctx.app.name, origin: ctx.app.origin },
            actor: auditActorFromApiContext(ctx),
            target: { type: "org_member", id: updated.id, label: updated.email },
            orgId: org.id,
            request,
            metadata: {
              orgName: org.name,
              status: updated.status,
              roles: updated.roles.join(","),
            },
          });

          const [serialized] = await serializeOrgMembers(ctx, [updated], customRoles);
          return jsonResponse(serialized, { headers: CORS_HEADERS });
        } catch (err) {
          return handleApiError(err, CORS_HEADERS);
        }
      },

      DELETE: async ({ request, params }) => {
        try {
          const ctx = await authenticateApiRequest(request);
          const { org } = await requireOrgAccess(ctx, params.orgId, "org:members:manage");
          const member = await getOrgStub(org.id).findMemberById(params.memberId);
          if (!member) {
            throw new ApiError("not_found", "Organization membership not found", 404);
          }
          await getOrgMembershipStub(ctx.app.id, org.id, member.email).removeOrgMembership();
          await recordAuditLog({
            action: "org.member_removed",
            category: "org",
            app: { id: ctx.app.id, name: ctx.app.name, origin: ctx.app.origin },
            actor: auditActorFromApiContext(ctx),
            target: { type: "org_member", id: member.id, label: member.email },
            orgId: org.id,
            request,
            metadata: { orgName: org.name },
          });
          return jsonResponse({ deleted: true, id: member.id }, { headers: CORS_HEADERS });
        } catch (err) {
          return handleApiError(err, CORS_HEADERS);
        }
      },
    },
  },
});
