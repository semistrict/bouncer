import { createFileRoute } from "@tanstack/react-router";
import { auditActorFromApiContext, recordAuditLog } from "@/lib/audit";
import { isValidEmail, normalizeEmail } from "@/lib/auth";
import { randomId, randomToken, sha256Base64Url } from "@/lib/crypto";
import { getIssuer, getOrgStub } from "@/lib/db";
import { appDisplayName } from "@/lib/apps";
import { sendOrgInvitationEmail } from "@/lib/email";
import { enforcePrivateAppEmailBudget } from "@/lib/rate-limit";
import { CORS_HEADERS, jsonResponse } from "@/lib/oidc";
import {
  ApiError,
  authenticateApiRequest,
  handleApiError,
  requireOrgAccess,
  serializeOrgInvitation,
  validateAndResolveRoleSlugs,
} from "@/lib/orgs";

const DEFAULT_INVITE_TTL_DAYS = 7;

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

          const email = typeof body.email === "string" ? normalizeEmail(body.email) : "";
          if (!email || !isValidEmail(email)) {
            throw new ApiError("invalid_request", "A valid email address is required", 400);
          }

          const roleSlugs = validateAndResolveRoleSlugs({
            policy: ctx.policy,
            customRoles,
            roleSlug: typeof body.role_slug === "string" ? body.role_slug : undefined,
            roleSlugs: Array.isArray(body.role_slugs)
              ? body.role_slugs.filter((s): s is string => typeof s === "string")
              : undefined,
          });

          const days =
            typeof body.expires_in_days === "number" &&
            body.expires_in_days >= 1 &&
            body.expires_in_days <= 30
              ? body.expires_in_days
              : DEFAULT_INVITE_TTL_DAYS;
          const expiresAt = Date.now() + days * 24 * 60 * 60 * 1000;

          if (body.send_email !== false) await enforcePrivateAppEmailBudget(request, ctx.app);

          const invitationId = randomId("inv_", 12);
          const rawToken = randomToken(32);
          const tokenHash = await sha256Base64Url(rawToken);

          const inv = await getOrgStub(org.id).createInvitation({
            id: invitationId,
            tokenHash,
            email,
            roleSlugs,
            invitedByUserId: ctx.user?.id ?? null,
            expiresAt,
          });

          const issuer = getIssuer(request);
          const acceptUrl = `${issuer}/invite?token=${encodeURIComponent(rawToken)}`;

          await recordAuditLog({
            action: "org.invitation_created",
            category: "org",
            app: { id: ctx.app.id, name: ctx.app.name, origin: ctx.app.origin },
            actor: auditActorFromApiContext(ctx),
            target: { type: "org_invitation", id: inv.id, label: email },
            orgId: org.id,
            request,
            metadata: {
              orgName: org.name,
              roles: roleSlugs.join(","),
            },
          });

          if (body.send_email !== false) {
            await sendOrgInvitationEmail({
              to: email,
              orgName: org.name,
              appName: appDisplayName(ctx.app, ctx.policy),
              roleSlugs,
              acceptUrl,
            });
          }

          return jsonResponse(serializeOrgInvitation(inv, acceptUrl), {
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
