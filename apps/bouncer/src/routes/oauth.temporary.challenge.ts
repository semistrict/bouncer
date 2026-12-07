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
import { issueTemporaryChallenge } from "@/lib/temporary-accounts";

const MAX_CHALLENGE_BODY_BYTES = 4 * 1024;

async function parseChallengeBody(request: Request): Promise<Record<string, unknown>> {
  const bytes = await readBodyWithLimit(request, MAX_CHALLENGE_BODY_BYTES);
  if (!bytes) {
    throw new OAuthError(
      "invalid_request",
      `Request body is larger than ${MAX_CHALLENGE_BODY_BYTES} bytes`,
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

export const Route = createFileRoute("/oauth/temporary/challenge")({
  server: {
    handlers: {
      OPTIONS: async () => new Response(null, { status: 204, headers: CORS_HEADERS }),
      POST: async ({ request }) => {
        try {
          await enforceIpRateLimit(request, RATE_LIMITS.tempChallengeIp);
          const body = await parseChallengeBody(request);
          const clientId = typeof body.client_id === "string" ? body.client_id.trim() : "";
          if (!clientId) {
            throw new OAuthError("invalid_request", "Missing client_id");
          }
          await enforceOriginRateLimit(request, RATE_LIMITS.tempChallengeOrigin, clientId);
          const challenge = await issueTemporaryChallenge(request, clientId);
          return jsonResponse(challenge, { headers: CORS_HEADERS });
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
