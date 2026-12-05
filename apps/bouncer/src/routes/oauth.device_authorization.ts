import { createFileRoute } from "@tanstack/react-router";
import {
  CORS_HEADERS,
  OAuthError,
  jsonResponse,
  startDeviceAuthorization,
} from "@/lib/oidc";
import {
  RATE_LIMITS,
  RateLimitError,
  enforceIpRateLimit,
  enforceOriginRateLimit,
  rateLimitJsonResponse,
} from "@/lib/rate-limit";

async function parseBody(request: Request): Promise<Record<string, string>> {
  const ct = request.headers.get("content-type") || "";
  if (ct.includes("application/json")) {
    const json = (await request.json().catch(() => ({}))) as Record<string, unknown>;
    const out: Record<string, string> = {};
    for (const [k, v] of Object.entries(json)) {
      if (typeof v === "string") out[k] = v;
    }
    return out;
  }
  const params = new URLSearchParams(await request.text());
  const out: Record<string, string> = {};
  for (const [k, v] of params.entries()) out[k] = v;
  return out;
}

export const Route = createFileRoute("/oauth/device_authorization")({
  server: {
    handlers: {
      OPTIONS: async () => new Response(null, { status: 204, headers: CORS_HEADERS }),
      POST: async ({ request }) => {
        try {
          await enforceIpRateLimit(request, "oauth-device", RATE_LIMITS.oauthDeviceIp);
          const body = await parseBody(request);
          if (!body.client_id) {
            throw new OAuthError("invalid_request", "Missing client_id");
          }
          await enforceOriginRateLimit(
            request,
            body.client_id,
            "device",
            RATE_LIMITS.originDevice,
          );
          const result = await startDeviceAuthorization({
            request,
            clientId: body.client_id,
            scope: body.scope ?? "openid offline_access",
            encodedPolicy: body.bouncer_policy ?? null,
            configId: body.config_id ?? null,
            resource: body.resource ?? null,
          });
          return jsonResponse(result, { headers: CORS_HEADERS });
        } catch (err) {
          if (err instanceof RateLimitError) {
            return rateLimitJsonResponse(err, CORS_HEADERS);
          }
          if (err instanceof OAuthError) {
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
