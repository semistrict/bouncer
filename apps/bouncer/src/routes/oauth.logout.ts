import { createFileRoute } from "@tanstack/react-router";
import { recordAuditLog } from "@/lib/audit";
import {
  buildClearSessionCookieHeader,
  getSessionFromRequest,
  revokeSessionById,
} from "@/lib/auth";
import { tryLoadAppManifest } from "@/lib/app-manifest";
import { getIssuer } from "@/lib/db";
import { getSigningJwks } from "@/lib/issuer-keys";
import {
  LogoutValidationError,
  buildLogoutCorsHeaders,
  collectTokensToRevoke,
  parseLogoutRequestParams,
  shouldReturnJsonLogoutResponse,
  validatePostLogoutRedirect,
  verifyIdTokenHint,
} from "@/lib/logout";
import { jsonResponse, revokeToken } from "@/lib/oidc";
import { isPrivateClientId } from "@/lib/private-app-core";
import {
  RATE_LIMITS,
  RateLimitError,
  enforceIpRateLimit,
  rateLimitJsonResponse,
} from "@/lib/rate-limit";

/** The registered origins of the private apps among `clientIds` (an unknown one is left out). */
async function resolvePrivateAppOrigins(
  clientIds: Array<string | null>,
): Promise<Map<string, string>> {
  const origins = new Map<string, string>();
  for (const clientId of new Set(clientIds)) {
    if (!clientId || !isPrivateClientId(clientId)) continue;
    const manifest = await tryLoadAppManifest(clientId);
    if (manifest) origins.set(clientId, manifest.origin);
  }
  return origins;
}

async function handleLogout(request: Request): Promise<Response> {
  const corsHeaders = buildLogoutCorsHeaders(request);

  try {
    await enforceIpRateLimit(request, RATE_LIMITS.oauthLogoutIp);

    const issuer = getIssuer(request);
    const params = await parseLogoutRequestParams(request);

    let idTokenHintAud: string | null = null;
    if (params.idTokenHint) {
      const jwks = await getSigningJwks();
      const verified = await verifyIdTokenHint(params.idTokenHint, jwks, issuer);
      idTokenHintAud = verified.aud;
    }

    const { redirectUrl } = validatePostLogoutRedirect({
      postLogoutRedirectUri: params.postLogoutRedirectUri,
      clientId: params.clientId,
      idTokenHintAud,
      issuer,
      state: params.state,
      privateAppOrigins: await resolvePrivateAppOrigins([params.clientId, idTokenHintAud]),
    });

    const current = await getSessionFromRequest(request);
    const tokensToRevoke = collectTokensToRevoke(params);

    const sideEffects: Promise<unknown>[] = [];
    if (current) {
      sideEffects.push(revokeSessionById(current.user.id, current.session.id));
    }
    for (const tok of tokensToRevoke) {
      sideEffects.push(revokeToken(tok));
    }
    if (sideEffects.length > 0) {
      await Promise.all(sideEffects);
    }
    if (current) {
      await recordAuditLog({
        action: "session.logout",
        category: "session",
        actor: {
          type: "user",
          id: current.user.id,
          email: current.user.email,
          label: current.user.email,
        },
        target: { type: "session", id: current.session.id, label: current.user.email },
        request,
        metadata: {
          via: "oauth_logout",
          tokensSubmitted: tokensToRevoke.length,
        },
      });
    }

    const baseHeaders: Record<string, string> = {
      ...corsHeaders,
      "Set-Cookie": buildClearSessionCookieHeader(request),
      "Cache-Control": "no-store",
      Pragma: "no-cache",
    };

    if (redirectUrl) {
      return new Response(null, {
        status: request.method === "POST" ? 303 : 302,
        headers: {
          ...baseHeaders,
          Location: redirectUrl,
        },
      });
    }

    if (shouldReturnJsonLogoutResponse(request, false)) {
      return jsonResponse(
        {
          logged_out: true,
          session_cleared: true,
          session_revoked: Boolean(current),
          tokens_revoked: tokensToRevoke.length,
        },
        { status: 200, headers: baseHeaders },
      );
    }

    const defaultDest = new URL("/login?logged_out=1", issuer).toString();
    return new Response(null, {
      status: request.method === "POST" ? 303 : 302,
      headers: {
        ...baseHeaders,
        Location: defaultDest,
      },
    });
  } catch (err) {
    if (err instanceof RateLimitError) {
      return rateLimitJsonResponse(err, corsHeaders);
    }
    if (err instanceof LogoutValidationError) {
      return jsonResponse(
        { error: err.errorCode, error_description: err.errorDescription },
        { status: err.status, headers: corsHeaders },
      );
    }
    return jsonResponse(
      {
        error: "server_error",
        error_description: err instanceof Error ? err.message : "Unexpected error",
      },
      { status: 500, headers: corsHeaders },
    );
  }
}

export const Route = createFileRoute("/oauth/logout")({
  server: {
    handlers: {
      OPTIONS: async ({ request }) =>
        new Response(null, { status: 204, headers: buildLogoutCorsHeaders(request) }),
      GET: async ({ request }) => handleLogout(request),
      POST: async ({ request }) => handleLogout(request),
    },
  },
});
