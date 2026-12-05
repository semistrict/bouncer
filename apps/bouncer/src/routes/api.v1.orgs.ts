import { createFileRoute } from "@tanstack/react-router";
import { randomId } from "@/lib/crypto";
import { getOrgMembershipStub, getOrgStub } from "@/lib/db";
import { CORS_HEADERS, jsonResponse } from "@/lib/oidc";
import {
  ApiError,
  authenticateApiRequest,
  handleApiError,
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
          const summaries = await listUserOrgsInApp(ctx.app, ctx.user.id, false);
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

          // Creator automatically becomes an active admin of the new organization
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

          return jsonResponse(
            {
              ...serializeOrg(org),
              membership: {
                object: "organization_membership",
                id: membership.id,
                organization_id: org.id,
                status: membership.status,
                role: { slug: membership.role },
                roles: membership.roles.map((r) => ({ slug: r })),
              },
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
