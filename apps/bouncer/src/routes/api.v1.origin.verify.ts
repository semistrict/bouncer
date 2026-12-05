import { createFileRoute } from "@tanstack/react-router";
import { getAppStub } from "@/lib/db";
import { CORS_HEADERS, jsonResponse } from "@/lib/oidc";
import { ApiError, handleApiError } from "@/lib/orgs";
import { PQ_AUTH_SCHEME, verifyPqAppAuthRequest } from "@/lib/pq-origin";
import { RATE_LIMITS, enforceIpRateLimit } from "@/lib/rate-limit";

function extractPqToken(request: Request): string | null {
  const auth = request.headers.get("authorization");
  const prefix = `${PQ_AUTH_SCHEME} `;
  if (auth && auth.startsWith(prefix)) {
    return auth.slice(prefix.length).trim();
  }
  const alt = request.headers.get("x-bouncer-app-auth")?.trim();
  return alt || null;
}

export const Route = createFileRoute("/api/v1/origin/verify")({
  server: {
    handlers: {
      OPTIONS: async () => new Response(null, { status: 204, headers: CORS_HEADERS }),

      POST: async ({ request }) => {
        try {
          await enforceIpRateLimit(request, "oauth-userinfo", RATE_LIMITS.oauthUserInfoIp);
          const rawToken = extractPqToken(request);
          if (!rawToken) {
            throw new ApiError(
              "unauthorized",
              `Missing Post-Quantum origin proof (Authorization: ${PQ_AUTH_SCHEME} <ml-dsa-65-jws>)`,
              401,
            );
          }

          // Force fresh live verification against https://<origin>/.well-known/bouncer.json or _bouncer DNS TXT
          const verified = await verifyPqAppAuthRequest(request, rawToken, {
            forceLiveDiscovery: true,
          });

          const body = verified.rawBody
            ? ((() => {
                try {
                  return JSON.parse(verified.rawBody) as Record<string, unknown>;
                } catch {
                  return {};
                }
              })())
            : {};

          if (typeof body.name === "string" && body.name.trim() && body.name.trim().length <= 80) {
            await getAppStub(verified.app.id).updateConfig({
              name: body.name.trim(),
              allowRememberMe: verified.app.allowRememberMe,
            });
          }

          return jsonResponse(
            {
              verified: true,
              algorithm: "ML-DSA-65",
              origin: verified.origin,
              app_id: verified.app.id,
              kid: verified.kid,
              verification_method: verified.verificationMethod,
              source_url: verified.sourceUrl,
              require_pq_app_auth: verified.verificationRecord.requirePqAppAuth,
              keys: verified.verificationRecord.keys.map((k) => ({
                kid: k.kid,
                alg: k.alg,
                pk_sha256: k.pk_sha256,
              })),
              verified_at: verified.verificationRecord.verifiedAt,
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
