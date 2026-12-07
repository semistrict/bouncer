import { createFileRoute } from "@tanstack/react-router";
import { auditActorFromApiContext, recordAuditLog } from "@/lib/audit";
import { isValidEmail, normalizeEmail } from "@/lib/auth";
import { randomId } from "@/lib/crypto";
import { getAppStub, getOrgMembershipStub, getOrgStub, getRegistryStub } from "@/lib/db";
import { CORS_HEADERS, jsonResponse } from "@/lib/oidc";
import {
  ApiError,
  authenticateApiRequest,
  handleApiError,
  isExpiredTemporaryOrg,
  listUserOrgsInApp,
  normalizeDomains,
  sanitizeMetadataMap,
  serializeOrg,
  slugifyOrgName,
} from "@/lib/orgs";

export const Route = createFileRoute("/api/v1/orgs")({
  server: {
    handlers: {
      OPTIONS: async () => new Response(null, { status: 204, headers: CORS_HEADERS }),

      GET: async ({ request }) => {
        try {
          const ctx = await authenticateApiRequest(request);
          if (!ctx.user) {
            const refs = await getAppStub(ctx.app.id).listOrgRefs();
            const orgs = (
              await Promise.all(refs.map((r) => getOrgStub(r.orgId).getConfig()))
            ).filter((o): o is NonNullable<typeof o> => o !== null && !isExpiredTemporaryOrg(o));
            return jsonResponse(
              {
                object: "list",
                data: orgs.map((org) => ({
                  organization: serializeOrg(org),
                  membership: null,
                })),
              },
              { headers: CORS_HEADERS },
            );
          }

          const summaries = await listUserOrgsInApp(ctx.app, ctx.policy, ctx.user.id, false);
          return jsonResponse(
            {
              object: "list",
              data: summaries.map((s) => ({
                organization: serializeOrg(s.org),
                membership: {
                  object: "organization_membership",
                  id: s.membership.id,
                  organization_id: s.org.id,
                  status: s.membership.status,
                  role: { slug: s.membership.role },
                  roles: s.membership.roles.map((slug) => ({ slug })),
                  permissions: s.permissions,
                  custom_attributes: s.membership.customAttributes,
                },
              })),
            },
            { headers: CORS_HEADERS },
          );
        } catch (err) {
          return handleApiError(err, CORS_HEADERS);
        }
      },

      POST: async ({ request }) => {
        try {
          const ctx = await authenticateApiRequest(request);
          const body = (await request.json().catch(() => ({}))) as {
            name?: unknown;
            slug?: unknown;
            domains?: unknown;
            auto_join_domains?: unknown;
            metadata?: unknown;
            admin_email?: unknown;
          };

          const name = typeof body.name === "string" ? body.name.trim() : "";
          if (!name || name.length > 80) {
            throw new ApiError("invalid_request", "name is required (1-80 characters)", 400);
          }

          const slug =
            typeof body.slug === "string" && body.slug.trim()
              ? slugifyOrgName(body.slug)
              : slugifyOrgName(name);
          const domains = Array.isArray(body.domains)
            ? normalizeDomains(body.domains.filter((d): d is string => typeof d === "string"))
            : [];
          const autoJoinDomains = Boolean(body.auto_join_domains);
          if ((domains.length > 0 || autoJoinDomains) && !ctx.isAppAdmin) {
            throw new ApiError(
              "forbidden",
              "Only the app itself or app admins can configure organization domains or auto_join_domains",
              403,
            );
          }
          const metadata = sanitizeMetadataMap(body.metadata);

          const orgId = randomId("org_", 12);
          const now = Date.now();
          const org = await getOrgStub(orgId).init({
            id: orgId,
            appId: ctx.app.id,
            name,
            slug,
            domains,
            autoJoinDomains,
            metadata,
            createdAt: now,
          });
          // A fresh random id is never a deleted org's.
          if (!org) throw new Error("Organization could not be created");

          // Acting for a user (Bouncer-Act-Sub): the creator becomes the org's admin.
          // As the app itself: optionally seed an initial admin by email.
          let membershipSummary: Record<string, unknown> | null = null;
          if (ctx.user) {
            const membership = await getOrgMembershipStub(
              ctx.app.id,
              org.id,
              ctx.user.email,
            ).upsertOrgMembership({
              appId: ctx.app.id,
              orgId: org.id,
              email: ctx.user.email,
              userId: ctx.user.id,
              status: "active",
              roles: ["admin"],
            });
            membershipSummary = {
              object: "organization_membership",
              id: membership.id,
              organization_id: org.id,
              status: membership.status,
              role: { slug: membership.role },
              roles: membership.roles.map((r) => ({ slug: r })),
            };
          } else if (typeof body.admin_email === "string" && body.admin_email.trim()) {
            const adminEmail = normalizeEmail(body.admin_email);
            if (!isValidEmail(adminEmail)) {
              throw new ApiError("invalid_request", "Invalid admin_email", 400);
            }
            const existingUser = await getRegistryStub().findUserByEmail(adminEmail);
            const membership = await getOrgMembershipStub(
              ctx.app.id,
              org.id,
              adminEmail,
            ).upsertOrgMembership({
              appId: ctx.app.id,
              orgId: org.id,
              email: adminEmail,
              userId: existingUser?.id ?? null,
              status: "active",
              roles: ["admin"],
            });
            membershipSummary = {
              object: "organization_membership",
              id: membership.id,
              organization_id: org.id,
              status: membership.status,
              role: { slug: membership.role },
              roles: membership.roles.map((r) => ({ slug: r })),
            };
          }

          await recordAuditLog({
            action: "org.created",
            category: "org",
            app: { id: ctx.app.id, name: ctx.app.name, origin: ctx.app.origin },
            actor: auditActorFromApiContext(ctx),
            target: { type: "org", id: org.id, label: org.name },
            orgId: org.id,
            request,
            metadata: {
              slug: org.slug,
              autoJoinDomains: org.autoJoinDomains,
              domainsCount: org.domains.length,
            },
          });

          return jsonResponse(
            {
              ...serializeOrg(org),
              membership: membershipSummary,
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
