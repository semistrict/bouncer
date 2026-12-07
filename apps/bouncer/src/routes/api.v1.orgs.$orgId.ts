import { createFileRoute } from "@tanstack/react-router";
import { auditActorFromApiContext, extractRequestAuditMeta, recordAuditLog } from "@/lib/audit";
import { getOrgStub } from "@/lib/db";
import { CORS_HEADERS, jsonResponse } from "@/lib/oidc";
import {
  ApiError,
  authenticateApiRequest,
  handleApiError,
  normalizeDomains,
  requireOrgAccess,
  sanitizeMetadataMap,
  serializeOrg,
  slugifyOrgName,
} from "@/lib/orgs";

export const Route = createFileRoute("/api/v1/orgs/$orgId")({
  server: {
    handlers: {
      OPTIONS: async () => new Response(null, { status: 204, headers: CORS_HEADERS }),

      GET: async ({ request, params }) => {
        try {
          const ctx = await authenticateApiRequest(request);
          const { org, callerMembership, callerPermissions } = await requireOrgAccess(
            ctx,
            params.orgId,
          );
          return jsonResponse(
            {
              ...serializeOrg(org),
              membership: callerMembership
                ? {
                    object: "organization_membership",
                    id: callerMembership.id,
                    organization_id: org.id,
                    status: callerMembership.status,
                    role: { slug: callerMembership.role },
                    roles: callerMembership.roles.map((slug) => ({ slug })),
                    permissions: callerPermissions,
                    custom_attributes: callerMembership.customAttributes,
                  }
                : null,
            },
            { headers: CORS_HEADERS },
          );
        } catch (err) {
          return handleApiError(err, CORS_HEADERS);
        }
      },

      PATCH: async ({ request, params }) => {
        try {
          const ctx = await authenticateApiRequest(request);
          await requireOrgAccess(ctx, params.orgId, "org:manage");

          const body = (await request.json().catch(() => ({}))) as {
            name?: unknown;
            slug?: unknown;
            domains?: unknown;
            auto_join_domains?: unknown;
            metadata?: unknown;
          };

          const patch: {
            name?: string;
            slug?: string;
            domains?: string[];
            autoJoinDomains?: boolean;
            metadata?: Record<string, string | number | boolean | null>;
          } = {};

          if (body.name !== undefined) {
            if (typeof body.name !== "string" || !body.name.trim() || body.name.trim().length > 80) {
              throw new ApiError("invalid_request", "name must be 1-80 characters", 400);
            }
            patch.name = body.name.trim();
          }
          if (body.slug !== undefined) {
            if (typeof body.slug !== "string" || !body.slug.trim()) {
              throw new ApiError("invalid_request", "Invalid slug", 400);
            }
            patch.slug = slugifyOrgName(body.slug);
          }
          if (body.domains !== undefined) {
            if (!ctx.isAppAdmin) {
              throw new ApiError(
                "forbidden",
                "Only the app itself or app admins can modify organization domains",
                403,
              );
            }
            if (!Array.isArray(body.domains)) {
              throw new ApiError("invalid_request", "domains must be an array of strings", 400);
            }
            patch.domains = normalizeDomains(
              body.domains.filter((d): d is string => typeof d === "string"),
            );
          }
          if (body.auto_join_domains !== undefined) {
            if (!ctx.isAppAdmin) {
              throw new ApiError(
                "forbidden",
                "Only the app itself or app admins can modify auto_join_domains",
                403,
              );
            }
            patch.autoJoinDomains = Boolean(body.auto_join_domains);
          }
          if (body.metadata !== undefined) {
            if (!body.metadata || typeof body.metadata !== "object" || Array.isArray(body.metadata)) {
              throw new ApiError("invalid_request", "metadata must be an object", 400);
            }
            patch.metadata = sanitizeMetadataMap(body.metadata);
          }

          const updated = await getOrgStub(params.orgId).updateConfig(patch);
          if (!updated) {
            throw new ApiError("not_found", "Organization not found", 404);
          }
          await recordAuditLog({
            action: "org.updated",
            category: "org",
            app: { id: ctx.app.id, name: ctx.app.name, origin: ctx.app.origin },
            actor: auditActorFromApiContext(ctx),
            target: { type: "org", id: updated.id, label: updated.name },
            orgId: updated.id,
            request,
            metadata: {
              fields: Object.keys(patch).join(","),
            },
          });
          return jsonResponse(serializeOrg(updated), { headers: CORS_HEADERS });
        } catch (err) {
          return handleApiError(err, CORS_HEADERS);
        }
      },

      DELETE: async ({ request, params }) => {
        try {
          const ctx = await authenticateApiRequest(request);
          const orgStub = getOrgStub(params.orgId);
          // A deletion whose cleanup was interrupted (the org is already gone): the app, or an app
          // admin, deletes it again to finish the cleanup.
          const deleted = ctx.isAppAdmin ? await orgStub.deletedOrg() : null;
          let orgForAudit: { id: string; name: string; slug: string } | null = null;
          if (deleted?.appId !== ctx.app.id) {
            const { org } = await requireOrgAccess(ctx, params.orgId, "org:manage");
            orgForAudit = org;
          }
          const actor = auditActorFromApiContext(ctx);
          const reqMeta = extractRequestAuditMeta(request);
          const deletion = await orgStub.destroy({
            actorType: actor.type,
            actorId: actor.id ?? null,
            actorEmail: actor.email ?? null,
            actorLabel: actor.label ?? actor.email ?? null,
            ipCountry: reqMeta.ipCountry,
            userAgent: reqMeta.userAgent,
          });
          const deletedOrgMeta = deletion.org ?? orgForAudit;
          const deletedAudit = deletion.audit;
          // Legacy pre-rollout tombstones carry no original actor/request attribution; skip
          // fabricating an audit record rather than attributing historical deletion to the retrier.
          if (deletedAudit) {
            await recordAuditLog({
              id: `aud_org_del_${params.orgId}`,
              createdAt: deletion.at,
              action: "org.deleted",
              category: "org",
              app: { id: ctx.app.id, name: ctx.app.name, origin: ctx.app.origin },
              actor: {
                type: deletedAudit.actorType,
                id: deletedAudit.actorId,
                email: deletedAudit.actorEmail,
                label: deletedAudit.actorLabel,
              },
              target: {
                type: "org",
                id: deletedOrgMeta?.id ?? params.orgId,
                label: deletedOrgMeta?.name ?? params.orgId,
              },
              orgId: deletedOrgMeta?.id ?? params.orgId,
              ipCountry: deletedAudit.ipCountry,
              userAgent: deletedAudit.userAgent,
              metadata: deletedOrgMeta?.slug ? { slug: deletedOrgMeta.slug } : {},
            });
          }
          return jsonResponse({ deleted: true, id: params.orgId }, { headers: CORS_HEADERS });
        } catch (err) {
          return handleApiError(err, CORS_HEADERS);
        }
      },
    },
  },
});
