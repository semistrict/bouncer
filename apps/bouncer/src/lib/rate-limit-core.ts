export const RATE_LIMIT_WINDOW_MS = 15 * 60 * 1000; // 15 minutes
export const CONFIG_CREATE_WINDOW_MS = 60 * 60 * 1000; // 1 hour

export const RATE_LIMITS = {
  // Per-IP limits (15-minute windows)
  magicSendIp: { max: 30, windowMs: RATE_LIMIT_WINDOW_MS },
  magicSendEmail: { max: 8, windowMs: RATE_LIMIT_WINDOW_MS },
  magicVerifyIp: { max: 40, windowMs: RATE_LIMIT_WINDOW_MS },
  transferCreateIp: { max: 30, windowMs: RATE_LIMIT_WINDOW_MS },
  transferActionIp: { max: 60, windowMs: RATE_LIMIT_WINDOW_MS },
  oauthAuthorizeIp: { max: 120, windowMs: RATE_LIMIT_WINDOW_MS },
  oauthTokenIp: { max: 180, windowMs: RATE_LIMIT_WINDOW_MS },
  oauthDeviceIp: { max: 60, windowMs: RATE_LIMIT_WINDOW_MS },
  oauthUserInfoIp: { max: 300, windowMs: RATE_LIMIT_WINDOW_MS },
  oauthRevokeIp: { max: 120, windowMs: RATE_LIMIT_WINDOW_MS },
  // Introspection KV misses (unknown or not-yet-propagated tokens) fall through to RegistryDO
  oauthIntrospectMissIp: { max: 600, windowMs: RATE_LIMIT_WINDOW_MS },
  oauthLogoutIp: { max: 120, windowMs: RATE_LIMIT_WINDOW_MS },
  oauthRegisterIp: { max: 40, windowMs: CONFIG_CREATE_WINDOW_MS },

  // Severe limits on creating NEW server-side configurations (1-hour windows)
  configCreateIp: { max: 10, windowMs: CONFIG_CREATE_WINDOW_MS },
  configCreateOrigin: { max: 20, windowMs: CONFIG_CREATE_WINDOW_MS },

  // High but bounded per-redirect-URL and per-origin limits (15-minute windows)
  redirectUriAuthorize: { max: 600, windowMs: RATE_LIMIT_WINDOW_MS },
  redirectUriToken: { max: 600, windowMs: RATE_LIMIT_WINDOW_MS },
  originAuthorize: { max: 1200, windowMs: RATE_LIMIT_WINDOW_MS },
  originToken: { max: 1200, windowMs: RATE_LIMIT_WINDOW_MS },
  originDevice: { max: 300, windowMs: RATE_LIMIT_WINDOW_MS },
} as const;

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
