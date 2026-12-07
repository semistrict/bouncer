import { createFileRoute } from "@tanstack/react-router";
import type { AuditLogCategory } from "@/do";
import { AUDIT_LOG_CATEGORIES, queryAppAuditLogs, serializeAppApiAuditLog } from "@/lib/audit";
import { CORS_HEADERS, jsonResponse } from "@/lib/oidc";
import { ApiError, authenticateApiRequest, handleApiError } from "@/lib/orgs";

const CATEGORY_SET = new Set<string>(AUDIT_LOG_CATEGORIES);

export const Route = createFileRoute("/api/v1/audit-logs")({
  server: {
    handlers: {
      OPTIONS: async () => new Response(null, { status: 204, headers: CORS_HEADERS }),

      GET: async ({ request }) => {
        try {
          const ctx = await authenticateApiRequest(request);
          if (!ctx.isAppAdmin) {
            throw new ApiError(
              "forbidden",
              "Only the app itself or app admins can view app audit logs",
              403,
            );
          }

          const url = new URL(request.url);
          const rawLimit = url.searchParams.get("limit");
          let limit: number | undefined;
          if (rawLimit !== null && rawLimit.trim() !== "") {
            const trimmedLimit = rawLimit.trim();
            const parsed = /^\d+$/.test(trimmedLimit) ? Number(trimmedLimit) : Number.NaN;
            if (!Number.isSafeInteger(parsed) || parsed < 1 || parsed > 200) {
              throw new ApiError("invalid_request", "limit must be an integer between 1 and 200", 400);
            }
            limit = parsed;
          }

          const rawCategory = url.searchParams.get("category")?.trim() || undefined;
          if (rawCategory && !CATEGORY_SET.has(rawCategory)) {
            throw new ApiError(
              "invalid_request",
              `Invalid category "${rawCategory}". Expected one of: ${AUDIT_LOG_CATEGORIES.join(", ")}`,
              400,
            );
          }

          const action = url.searchParams.get("action")?.trim() || undefined;
          const search = url.searchParams.get("search")?.trim() || undefined;

          const hasBeforeCreatedAt = url.searchParams.has("before_created_at");
          const hasBeforeId = url.searchParams.has("before_id");
          let before: { createdAt: number; id: string } | null = null;
          if (hasBeforeCreatedAt || hasBeforeId) {
            const rawBeforeCreatedAt = url.searchParams.get("before_created_at")?.trim() ?? "";
            const beforeId = url.searchParams.get("before_id")?.trim() ?? "";
            const createdAt = /^-?\d+$/.test(rawBeforeCreatedAt)
              ? Number(rawBeforeCreatedAt)
              : Number.NaN;
            if (!Number.isSafeInteger(createdAt) || !beforeId) {
              throw new ApiError(
                "invalid_request",
                "Both before_created_at (integer ms) and before_id are required for pagination",
                400,
              );
            }
            before = { createdAt, id: beforeId };
          }

          const page = await queryAppAuditLogs(ctx.app.id, {
            limit,
            before,
            category: rawCategory as AuditLogCategory | undefined,
            action,
            search,
            publicSearchOnly: true,
          });

          const data = await Promise.all(
            page.items.map((entry) =>
              serializeAppApiAuditLog(entry, {
                pairwiseSecret: ctx.signingKey.pairwiseSecret,
                appClientId: ctx.app.clientId,
                appId: ctx.app.id,
              }),
            ),
          );

          return jsonResponse(
            {
              object: "list",
              data,
              next_cursor: page.nextCursor
                ? {
                    created_at: page.nextCursor.createdAt,
                    id: page.nextCursor.id,
                  }
                : null,
            },
            { headers: CORS_HEADERS },
          );
        } catch (err) {
          return handleApiError(err, CORS_HEADERS);
        }
      },
    },
  },
});
