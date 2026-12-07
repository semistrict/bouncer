import { createFileRoute } from "@tanstack/react-router";
import { recordAuditLog } from "@/lib/audit";
import {
  type DynamicClientRegistrationInput,
  OAuthClientError,
  registerDynamicClient,
} from "@/lib/oauth-clients";
import { CORS_HEADERS, jsonResponse } from "@/lib/oidc";
import {
  RATE_LIMITS,
  RateLimitError,
  enforceIpRateLimit,
  rateLimitJsonResponse,
} from "@/lib/rate-limit";

export const Route = createFileRoute("/oauth/register")({
  server: {
    handlers: {
      OPTIONS: async () => new Response(null, { status: 204, headers: CORS_HEADERS }),
      POST: async ({ request }) => {
        try {
          await enforceIpRateLimit(request, RATE_LIMITS.oauthRegisterIp);

          const ct = (request.headers.get("content-type") || "").toLowerCase();
          if (ct && !ct.includes("application/json")) {
            return jsonResponse(
              {
                error: "invalid_client_metadata",
                error_description: "Content-Type must be application/json",
              },
              { status: 400, headers: CORS_HEADERS },
            );
          }

          let body: DynamicClientRegistrationInput;
          try {
            const parsed = await request.json();
            if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
              throw new Error("Expected JSON object");
            }
            body = parsed as DynamicClientRegistrationInput;
          } catch {
            return jsonResponse(
              {
                error: "invalid_client_metadata",
                error_description: "Request body must be a valid JSON object",
              },
              { status: 400, headers: CORS_HEADERS },
            );
          }

          const registered = await registerDynamicClient(body);
          await recordAuditLog({
            action: "client.registered",
            category: "client",
            actor: {
              type: "system",
              id: registered.client_id,
              label: registered.client_name,
            },
            target: {
              type: "client",
              id: registered.client_id,
              label: registered.client_name,
            },
            request,
            metadata: {
              registrationType: "dynamic",
              tokenEndpointAuthMethod: registered.token_endpoint_auth_method,
            },
          });
          return jsonResponse(registered, { status: 201, headers: CORS_HEADERS });
        } catch (err) {
          if (err instanceof RateLimitError) {
            return rateLimitJsonResponse(err, CORS_HEADERS);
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
