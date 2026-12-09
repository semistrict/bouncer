import { createFileRoute } from "@tanstack/react-router";
import { CORS_HEADERS, jsonResponse, resolveUserInfoFromAccessToken } from "@/lib/oidc";
import {
  RATE_LIMITS,
  RateLimitError,
  enforceIpRateLimit,
  rateLimitJsonResponse,
} from "@/lib/rate-limit";

async function handleUserInfo(request: Request): Promise<Response> {
  try {
    await enforceIpRateLimit(request, RATE_LIMITS.oauthUserInfoIp);
  } catch (err) {
    if (err instanceof RateLimitError) {
      return rateLimitJsonResponse(err, CORS_HEADERS);
    }
    throw err;
  }

  const auth = request.headers.get("authorization");
  if (!auth || !auth.startsWith("Bearer ")) {
    return jsonResponse(
      { error: "invalid_token", error_description: "Missing Bearer access token" },
      {
        status: 401,
        headers: {
          ...CORS_HEADERS,
          "WWW-Authenticate": 'Bearer error="invalid_token"',
        },
      },
    );
  }

  const rawToken = auth.slice(7).trim();
  let info: Awaited<ReturnType<typeof resolveUserInfoFromAccessToken>>;
  try {
    info = await resolveUserInfoFromAccessToken(rawToken, request);
  } catch (err) {
    if (err instanceof RateLimitError) {
      return rateLimitJsonResponse(err, CORS_HEADERS);
    }
    throw err;
  }
  if (!info) {
    return jsonResponse(
      { error: "invalid_token", error_description: "Access token is invalid or expired" },
      {
        status: 401,
        headers: {
          ...CORS_HEADERS,
          "WWW-Authenticate": 'Bearer error="invalid_token"',
        },
      },
    );
  }

  return jsonResponse(info, { headers: CORS_HEADERS });
}

export const Route = createFileRoute("/oauth/userinfo")({
  server: {
    handlers: {
      OPTIONS: async () => new Response(null, { status: 204, headers: CORS_HEADERS }),
      GET: async ({ request }) => handleUserInfo(request),
      POST: async ({ request }) => handleUserInfo(request),
    },
  },
});
