import { createFileRoute } from "@tanstack/react-router";
import { readBodyWithLimit } from "@/lib/app-manifest-core";
import { OAuthClientError, extractClientAuth } from "@/lib/oauth-clients";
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

/** Room for device keys (12 KiB canonical), their proof and the rest of the request. */
const MAX_BODY_BYTES = 32 * 1024;

/**
 * Parameters that, given in a JSON body as anything but a string, are refused rather than dropped:
 * dropping one would silently make it optional (no certificate, no link back to the app).
 */
const STRING_ONLY_PARAMS: Record<string, string> = {
  device_keys: "device_keys must be JSON text",
  device_name: "device_name must be a string",
  return_uri: "return_uri must be a string",
};

/** The form or JSON body's string parameters. `device_keys` is JSON text in both. */
async function parseBody(request: Request): Promise<Record<string, string>> {
  const bytes = await readBodyWithLimit(request, MAX_BODY_BYTES);
  if (!bytes) {
    throw new OAuthError("invalid_request", `Request body is larger than ${MAX_BODY_BYTES} bytes`, 413);
  }
  const text = new TextDecoder().decode(bytes);
  const ct = request.headers.get("content-type") || "";
  if (ct.includes("application/json")) {
    let json: unknown;
    try {
      json = JSON.parse(text);
    } catch {
      json = {};
    }
    const out: Record<string, string> = {};
    for (const [k, v] of Object.entries(json && typeof json === "object" ? json : {})) {
      if (typeof v === "string") {
        out[k] = v;
      } else if (k === "additional_resources") {
        if (Array.isArray(v) && v.every((item) => typeof item === "string")) {
          out[k] = v.join(" ");
        } else if (v !== undefined && v !== null) {
          throw new OAuthError(
            "invalid_request",
            "additional_resources must be a string or an array of strings",
          );
        }
      } else if (Object.hasOwn(STRING_ONLY_PARAMS, k)) {
        throw new OAuthError("invalid_request", STRING_ONLY_PARAMS[k]);
      }
    }
    return out;
  }
  const out: Record<string, string> = {};
  const additionalResources: string[] = [];
  for (const [k, v] of new URLSearchParams(text).entries()) {
    if (k === "additional_resources") {
      additionalResources.push(v);
    } else {
      out[k] = v;
    }
  }
  if (additionalResources.length > 0) {
    out.additional_resources = additionalResources.join(" ");
  }
  return out;
}

export const Route = createFileRoute("/oauth/device_authorization")({
  server: {
    handlers: {
      OPTIONS: async () => new Response(null, { status: 204, headers: CORS_HEADERS }),
      POST: async ({ request }) => {
        try {
          await enforceIpRateLimit(request, RATE_LIMITS.oauthDeviceIp);
          const body = await parseBody(request);
          const clientAuth = extractClientAuth(request, body);
          if (!clientAuth.clientId) {
            throw new OAuthError("invalid_request", "Missing client_id");
          }
          await enforceOriginRateLimit(request, RATE_LIMITS.originDevice, clientAuth.clientId);
          const result = await startDeviceAuthorization({
            request,
            clientAuth,
            scope: body.scope ?? "openid offline_access",
            resource: body.resource ?? null,
            additionalResources: body.additional_resources ?? null,
            organizationId: body.organization_id ?? null,
            deviceName: body.device_name ?? null,
            deviceKeys: body.device_keys ?? null,
            deviceProof: body.device_proof ?? null,
            returnUri: body.return_uri ?? null,
          });
          return jsonResponse(result, { headers: CORS_HEADERS });
        } catch (err) {
          if (err instanceof RateLimitError) {
            return rateLimitJsonResponse(err, CORS_HEADERS);
          }
          if (err instanceof OAuthError) {
            return jsonResponse(err.body(), { status: err.status, headers: CORS_HEADERS },
            );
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
