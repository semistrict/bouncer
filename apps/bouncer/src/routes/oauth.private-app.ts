import { createFileRoute } from "@tanstack/react-router";
import { readBodyWithLimit } from "@/lib/app-manifest-core";
import { CLIENT_ASSERTION_TYPE } from "@/lib/client-assertion-core";
import { getIssuer } from "@/lib/db";
import { CORS_HEADERS, OAuthError, jsonResponse } from "@/lib/oidc";
import { PRIVATE_APP_MAX_BODY_BYTES, registerPrivateApp } from "@/lib/private-app";
import {
  RATE_LIMITS,
  RateLimitError,
  enforceIpRateLimit,
  rateLimitJsonResponse,
} from "@/lib/rate-limit";

/** The form fields of a registration, read under a hard size cap before any decoding. */
async function readForm(request: Request): Promise<URLSearchParams> {
  const body = await readBodyWithLimit(request, PRIVATE_APP_MAX_BODY_BYTES);
  if (!body) {
    throw new OAuthError(
      "invalid_request",
      `Registration body exceeds ${PRIVATE_APP_MAX_BODY_BYTES} bytes`,
      413,
    );
  }
  return new URLSearchParams(new TextDecoder().decode(body));
}

/**
 * `POST /oauth/private-app`: a private app (an origin Bouncer cannot reach) registers its
 * `bouncer.json`, carried in a client assertion signed by the document's own key
 * (`docs/app-protocol.md`, "Private apps").
 */
export const Route = createFileRoute("/oauth/private-app")({
  server: {
    handlers: {
      OPTIONS: async () => new Response(null, { status: 204, headers: CORS_HEADERS }),
      POST: async ({ request }) => {
        try {
          // Limited before any cryptography: registrations are free to attempt.
          await enforceIpRateLimit(request, RATE_LIMITS.privateAppIp);
          const form = await readForm(request);
          const assertionType = form.get("client_assertion_type")?.trim() || null;
          if (assertionType !== CLIENT_ASSERTION_TYPE) {
            throw new OAuthError(
              "invalid_client",
              `client_assertion_type must be ${CLIENT_ASSERTION_TYPE}`,
              401,
            );
          }
          const registered = await registerPrivateApp({
            issuer: getIssuer(request),
            clientId: form.get("client_id")?.trim() || null,
            clientAssertion: form.get("client_assertion")?.trim() || null,
            onlyIfAbsent: form.get("recover") === "1",
          });
          return jsonResponse(registered, { headers: CORS_HEADERS });
        } catch (err) {
          if (err instanceof RateLimitError) {
            return rateLimitJsonResponse(err, CORS_HEADERS);
          }
          if (err instanceof OAuthError) {
            return jsonResponse(err.body(), { status: err.status, headers: CORS_HEADERS });
          }
          throw err;
        }
      },
    },
  },
});
