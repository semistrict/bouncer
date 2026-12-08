import { createFileRoute } from "@tanstack/react-router";
import { clientContext } from "@/lib/accounts-core";
import { BrowserAccounts, recordSignOut } from "@/lib/accounts";
import { tryLoadAppManifest } from "@/lib/app-manifest";
import { getIssuer } from "@/lib/db";
import { getSigningJwks } from "@/lib/issuer-keys";
import {
  LogoutValidationError,
  buildLogoutCorsHeaders,
  collectTokensToRevoke,
  logoutByGetUrl,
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

    const browser = BrowserAccounts.fromRequest(request);
    const tokensToRevoke = collectTokensToRevoke(params);

    // An app's sign-out form posted from its own site carries none of Bouncer's SameSite=Lax
    // cookies: revoke its tokens, then have the browser come back by GET, which carries them.
    if (
      request.method === "POST" &&
      request.headers.get("sec-fetch-mode")?.toLowerCase() === "navigate" &&
      !browser.sentSessionCookies
    ) {
      await Promise.all(tokensToRevoke.map((tok) => revokeToken(tok)));
      return new Response(null, {
        status: 303,
        headers: {
          ...corsHeaders,
          "Cache-Control": "no-store",
          Location: logoutByGetUrl(issuer, params),
        },
      });
    }

    // An app's logout only ends that app's session (revokes its tokens and forgets the account
    // chosen for it), leaving the user's Bouncer browser sessions intact; a logout naming no app
    // signs every account out of Bouncer.
    const logoutClientId = params.clientId?.trim() || idTokenHintAud;
    let signedOutCount = 0;
    let setCookies: string[] = [];
    if (logoutClientId) {
      const [choiceCookies] = await Promise.all([
        browser.forget(clientContext(logoutClientId)),
        ...tokensToRevoke.map((tok) => revokeToken(tok)),
      ]);
      setCookies = choiceCookies;
    } else {
      const leaving = await browser.all();
      const [{ signedOut, setCookies: sessionCookies }] = await Promise.all([
        browser.signOut(leaving.map((a) => a.user.id)),
        ...tokensToRevoke.map((tok) => revokeToken(tok)),
      ]);
      signedOutCount = signedOut.length;
      setCookies = sessionCookies;
      await recordSignOut(signedOut, request, {
        via: "oauth_logout",
        tokensSubmitted: tokensToRevoke.length,
      });
    }

    const baseHeaders = new Headers({
      ...corsHeaders,
      "Cache-Control": "no-store",
      Pragma: "no-cache",
    });
    for (const value of setCookies) baseHeaders.append("Set-Cookie", value);

    if (redirectUrl) {
      baseHeaders.set("Location", redirectUrl);
      return new Response(null, {
        status: request.method === "POST" ? 303 : 302,
        headers: baseHeaders,
      });
    }

    if (shouldReturnJsonLogoutResponse(request, false)) {
      return jsonResponse(
        {
          logged_out: true,
          session_cleared: !logoutClientId,
          session_revoked: signedOutCount > 0,
          tokens_revoked: tokensToRevoke.length,
        },
        { status: 200, headers: baseHeaders },
      );
    }

    baseHeaders.set("Location", new URL("/login?logged_out=1", issuer).toString());
    return new Response(null, {
      status: request.method === "POST" ? 303 : 302,
      headers: baseHeaders,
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
