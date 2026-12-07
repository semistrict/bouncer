import { createFileRoute } from "@tanstack/react-router";
import { auditActorFromApiContext } from "@/lib/audit";
import { getIssuer, getOrgStub } from "@/lib/db";
import { CORS_HEADERS, jsonResponse } from "@/lib/oidc";
import {
  authenticateApiRequest,
  createOrgInvitation,
  handleApiError,
  requireOrgAccess,
  serializeOrgInvitation,
} from "@/lib/orgs";

export const Route = createFileRoute("/api/v1/orgs/$orgId/invitations")({
  server: {
    handlers: {
      OPTIONS: async () => new Response(null, { status: 204, headers: CORS_HEADERS }),

      GET: async ({ request, params }) => {
        try {
          const ctx = await authenticateApiRequest(request);
          const { org } = await requireOrgAccess(ctx, params.orgId, "org:members:manage");
          const invitations = await getOrgStub(org.id).listInvitations();
          return jsonResponse(
            {
              object: "list",
              data: invitations.map((inv) => serializeOrgInvitation(inv)),
            },
            { headers: CORS_HEADERS },
          );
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
            expires_in_days?: unknown;
            send_email?: unknown;
          };

          const { invitation, acceptUrl, emailSent } = await createOrgInvitation({
            app: ctx.app,
            policy: ctx.policy,
            org,
            customRoles,
            issuer: getIssuer(request),
            request,
            actor: auditActorFromApiContext(ctx),
            email: typeof body.email === "string" ? body.email : "",
            roleSlug: typeof body.role_slug === "string" ? body.role_slug : undefined,
            roleSlugs: Array.isArray(body.role_slugs)
              ? body.role_slugs.filter((s): s is string => typeof s === "string")
              : undefined,
            expiresInDays:
              typeof body.expires_in_days === "number" ? body.expires_in_days : undefined,
            sendEmail: body.send_email !== false,
            invitedByUserId: ctx.user?.id ?? null,
          });

          return jsonResponse({ ...serializeOrgInvitation(invitation, acceptUrl), email_sent: emailSent }, {
            status: 201,
            headers: CORS_HEADERS,
          });
        } catch (err) {
          return handleApiError(err, CORS_HEADERS);
        }
      },
    },
  },
});
