import { createFileRoute } from "@tanstack/react-router";
import { auditActorFromApiContext, recordAuditLog } from "@/lib/audit";
import { getOrgStub } from "@/lib/db";
import { CORS_HEADERS, jsonResponse } from "@/lib/oidc";
import {
  ApiError,
  authenticateApiRequest,
  handleApiError,
  requireOrgAccess,
} from "@/lib/orgs";

export const Route = createFileRoute("/api/v1/orgs/$orgId/invitations/$invitationId")({
  server: {
    handlers: {
      OPTIONS: async () => new Response(null, { status: 204, headers: CORS_HEADERS }),

      DELETE: async ({ request, params }) => {
        try {
          const ctx = await authenticateApiRequest(request);
          const { org } = await requireOrgAccess(ctx, params.orgId, "org:members:manage");
          const revoked = await getOrgStub(org.id).revokeInvitation(params.invitationId);
          if (!revoked) {
            throw new ApiError("not_found", "Pending invitation not found", 404);
          }
          await recordAuditLog({
            action: "org.invitation_revoked",
            category: "org",
            app: { id: ctx.app.id, name: ctx.app.name, origin: ctx.app.origin },
            actor: auditActorFromApiContext(ctx),
            target: { type: "org_invitation", id: params.invitationId, label: org.name },
            orgId: org.id,
            request,
          });
          return jsonResponse(
            { revoked: true, id: params.invitationId },
            { headers: CORS_HEADERS },
          );
        } catch (err) {
          return handleApiError(err, CORS_HEADERS);
        }
      },
    },
  },
});
