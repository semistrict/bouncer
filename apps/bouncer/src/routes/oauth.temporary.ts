import { createFileRoute } from "@tanstack/react-router";
import { readBodyWithLimit } from "@/lib/app-manifest-core";
import { OAuthClientError } from "@/lib/oauth-clients";
import { CORS_HEADERS, OAuthError, jsonResponse } from "@/lib/oidc";
import {
  RATE_LIMITS,
  RateLimitError,
  enforceIpRateLimit,
  enforceOriginRateLimit,
  rateLimitJsonResponse,
} from "@/lib/rate-limit";
import { provisionTemporaryAccount } from "@/lib/temporary-accounts";

const MAX_CREATE_BODY_BYTES = 16 * 1024;

async function parseCreateBody(request: Request): Promise<Record<string, unknown>> {
  const bytes = await readBodyWithLimit(request, MAX_CREATE_BODY_BYTES);
  if (!bytes) {
    throw new OAuthError(
      "invalid_request",
      `Request body is larger than ${MAX_CREATE_BODY_BYTES} bytes`,
      413,
    );
  }
  const text = new TextDecoder().decode(bytes);
  const ct = request.headers.get("content-type") || "";
  if (ct.includes("application/json")) {
    let parsed: unknown;
    try {
      parsed = JSON.parse(text);
    } catch {
      throw new OAuthError("invalid_request", "Invalid JSON body");
    }
    if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
      throw new OAuthError("invalid_request", "JSON body must be an object");
    }
    return parsed as Record<string, unknown>;
  }
  const out: Record<string, string> = {};
  for (const [k, v] of new URLSearchParams(text).entries()) out[k] = v;
  return out;
}

function optionalStringField(body: Record<string, unknown>, key: string): string | null {
  const value = body[key];
  if (value === undefined || value === null) return null;
  if (typeof value !== "string") {
    throw new OAuthError("invalid_request", `${key} must be a string`);
  }
  return value;
}

export const Route = createFileRoute("/oauth/temporary")({
  server: {
    handlers: {
      OPTIONS: async () => new Response(null, { status: 204, headers: CORS_HEADERS }),
      POST: async ({ request }) => {
        try {
          await enforceIpRateLimit(request, RATE_LIMITS.tempCreateIp);
          const body = await parseCreateBody(request);
          const clientId = typeof body.client_id === "string" ? body.client_id.trim() : "";
          if (!clientId) {
            throw new OAuthError("invalid_request", "Missing client_id");
          }
          await enforceOriginRateLimit(request, RATE_LIMITS.tempCreateOrigin, clientId);

          const challenge = typeof body.challenge === "string" ? body.challenge.trim() : "";
          const solution = typeof body.solution === "string" ? body.solution.trim() : "";
          if (!challenge || !solution) {
            throw new OAuthError(
              "invalid_request",
              "challenge and solution are required (obtain a challenge from POST /oauth/temporary/challenge)",
            );
          }

          const result = await provisionTemporaryAccount({
            request,
            clientId,
            challenge,
            solution,
            scope: optionalStringField(body, "scope"),
            resource: optionalStringField(body, "resource"),
            workspaceName: body.workspace_name,
            agentName: body.agent_name,
            returnUri: optionalStringField(body, "return_uri"),
          });
          return jsonResponse(result, { headers: CORS_HEADERS });
        } catch (err) {
          if (err instanceof RateLimitError) {
            return rateLimitJsonResponse(err, CORS_HEADERS);
          }
          if (err instanceof OAuthError) {
            return jsonResponse(err.body(), { status: err.status, headers: CORS_HEADERS });
          }
          if (err instanceof OAuthClientError) {
            return jsonResponse(
              { error: err.errorCode, error_description: err.errorDescription },
              { status: err.status, headers: CORS_HEADERS },
            );
          }
          return jsonResponse(
            {
              error: "server_error",
              error_description: err instanceof Error ? err.message : "Unexpected error",
            },
            { status: 500, headers: CORS_HEADERS },
          );
        }
      },
    },
  },
});
