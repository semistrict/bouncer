/** A Workers Rate Limiting binding on `Env` (wrangler.jsonc `ratelimits`). */
export type RateLimitBinding = {
  [K in keyof Env]: Env[K] extends RateLimit ? K : never;
}[keyof Env];

/**
 * The window of every limit (the binding counts per 10 or 60 seconds only). Budgets live in
 * wrangler.jsonc next to their bindings: browser-originated limits are per client IP and sized
 * for many users behind one NAT; server-to-server limits (token, userinfo, management API) are
 * wide per IP because app backends share Cloudflare's egress IPs, and are bounded per app.
 */
export const RATE_LIMIT_PERIOD_SEC = 60;

/**
 * Every rate limit, by the binding that counts it. Bindings are approximate: each Cloudflare
 * location counts on its own and shares counts with others eventually, so a client spread over
 * locations, or racing one, can exceed a budget. They bound abuse cheaply; nothing relies on
 * them being exact.
 */
export const RATE_LIMITS = {
  // Per client IP
  magicSendIp: "RL_MAGIC_SEND_IP",
  magicNewUserIp: "RL_MAGIC_NEW_USER_IP",
  magicVerifyIp: "RL_MAGIC_VERIFY_IP",
  transferCreateIp: "RL_TRANSFER_CREATE_IP",
  transferActionIp: "RL_TRANSFER_ACTION_IP",
  oauthAuthorizeIp: "RL_OAUTH_AUTHORIZE_IP",
  oauthTokenIp: "RL_OAUTH_TOKEN_IP",
  oauthDeviceIp: "RL_OAUTH_DEVICE_IP",
  oauthUserInfoIp: "RL_OAUTH_USERINFO_IP",
  oauthRevokeIp: "RL_OAUTH_REVOKE_IP",
  // Introspection KV misses (unknown or not-yet-propagated tokens) fall through to RegistryDO
  oauthIntrospectMissIp: "RL_OAUTH_INTROSPECT_MISS_IP",
  // Unknown 12-char Crockford Base32 short-token lookups: per IP on /oauth/userinfo, per app on /oauth/introspect
  shortTokenMissIp: "RL_SHORT_TOKEN_MISS_IP",
  shortTokenMissApp: "RL_SHORT_TOKEN_MISS_APP",
  oauthLogoutIp: "RL_OAUTH_LOGOUT_IP",
  oauthRegisterIp: "RL_OAUTH_REGISTER_IP",
  managementApiIp: "RL_MANAGEMENT_API_IP",
  // Private apps can be minted at will: their registrations, and the emails they make Bouncer send
  privateAppIp: "RL_PRIVATE_APP_IP",
  privateAppEmailIp: "RL_PRIVATE_APP_EMAIL_IP",
  // The /device page: looking up a user code and deciding on it (guessing live codes)
  deviceCodeIp: "RL_DEVICE_CODE_IP",
  // Temporary ("burner") accounts: PoW challenge, provisioning, and /claim lookups/submissions
  tempChallengeIp: "RL_TEMP_CHALLENGE_IP",
  tempChallengeOrigin: "RL_TEMP_CHALLENGE_ORIGIN",
  tempCreateIp: "RL_TEMP_CREATE_IP",
  tempCreateOrigin: "RL_TEMP_CREATE_ORIGIN",
  tempCreateProxyIp: "RL_TEMP_CREATE_PROXY_IP",
  tempClaimIp: "RL_TEMP_CLAIM_IP",

  // Per email address
  magicSendEmail: "RL_MAGIC_SEND_EMAIL",

  // High but bounded, per normalized redirect URL and per client (`client_id`)
  redirectUriAuthorize: "RL_REDIRECT_URI_AUTHORIZE",
  redirectUriToken: "RL_REDIRECT_URI_TOKEN",
  originAuthorize: "RL_ORIGIN_AUTHORIZE",
  originToken: "RL_ORIGIN_TOKEN",
  originDevice: "RL_ORIGIN_DEVICE",
} as const satisfies Record<string, RateLimitBinding>;

export class RateLimitError extends Error {
  constructor(
    public readonly retryAfterSec: number,
    message?: string,
  ) {
    super(message ?? `Rate limit exceeded. Try again in ${retryAfterSec}s.`);
    this.name = "RateLimitError";
  }
}

export function rateLimitJsonResponse(
  err: RateLimitError,
  extraHeaders: Record<string, string> = {},
): Response {
  return new Response(
    JSON.stringify({
      error: "rate_limit_exceeded",
      error_description: err.message,
      retry_after: err.retryAfterSec,
    }),
    {
      status: 429,
      headers: {
        "Content-Type": "application/json; charset=utf-8",
        "Cache-Control": "no-store",
        "Retry-After": String(err.retryAfterSec),
        ...extraHeaders,
      },
    },
  );
}

export function getClientIp(request?: Request): string {
  if (!request) return "unknown";
  const cfIp = request.headers.get("cf-connecting-ip")?.trim();
  if (cfIp) return cfIp;
  const xff = request.headers.get("x-forwarded-for");
  if (xff) {
    const first = xff.split(",")[0]?.trim();
    if (first) return first;
  }
  return "unknown";
}

/**
 * Normalizes a redirect_uri to `origin + pathname` (lowercased origin, no query
 * string or fragment, bounded length) so varying query params cannot bypass
 * per-redirect-URL rate limits.
 */
export function normalizeRedirectUrlKey(redirectUri: string): string | null {
  try {
    const url = new URL(redirectUri.trim());
    const normalizedPath = url.pathname.replace(/\/+$/, "") || "/";
    return `${url.origin.toLowerCase()}${normalizedPath}`.slice(0, 220);
  } catch {
    return null;
  }
}
