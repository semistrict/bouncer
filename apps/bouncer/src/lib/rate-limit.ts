import { getEnv, isDevMode } from "./db";
import { isPrivateClientId } from "./private-app-core";
import {
  RATE_LIMITS,
  RATE_LIMIT_PERIOD_SEC,
  type RateLimitBinding,
  RateLimitError,
  getClientIp,
  normalizeRedirectUrlKey,
  rateLimitJsonResponse,
} from "./rate-limit-core";

export { RATE_LIMITS, RateLimitError, getClientIp, normalizeRedirectUrlKey, rateLimitJsonResponse };

/** In development, limits apply only to requests that ask for them (the e2e rate-limit tests). */
function shouldEnforce(request?: Request): boolean {
  if (!isDevMode()) return true;
  return request?.headers.get("x-bouncer-enforce-ratelimit") === "1";
}

/**
 * Counts one request against `binding` for `key`; throws {@link RateLimitError} once the budget
 * is spent. The binding does not say when its window resets, so Retry-After is a whole period.
 */
export async function enforceRateLimit(params: {
  request?: Request;
  binding: RateLimitBinding;
  key: string;
  message?: string;
}): Promise<void> {
  if (!shouldEnforce(params.request)) return;
  const { success } = await getEnv()[params.binding].limit({ key: params.key });
  if (!success) {
    throw new RateLimitError(
      RATE_LIMIT_PERIOD_SEC,
      params.message ?? `Too many requests. Try again in ${RATE_LIMIT_PERIOD_SEC}s.`,
    );
  }
}

export async function enforceIpRateLimit(
  request: Request | undefined,
  binding: RateLimitBinding,
  message?: string,
): Promise<void> {
  await enforceRateLimit({ request, binding, key: getClientIp(request), message });
}

export async function enforceRedirectUrlRateLimit(
  request: Request | undefined,
  binding: RateLimitBinding,
  redirectUri: string,
): Promise<void> {
  const normalized = normalizeRedirectUrlKey(redirectUri);
  if (!normalized) return;
  await enforceRateLimit({
    request,
    binding,
    key: normalized,
    message: "Too many requests for this redirect URL. Try again shortly.",
  });
}

export async function enforceOriginRateLimit(
  request: Request | undefined,
  binding: RateLimitBinding,
  origin: string,
): Promise<void> {
  const clean = origin.trim().toLowerCase().slice(0, 160);
  if (!clean) return;
  await enforceRateLimit({
    request,
    binding,
    key: clean,
    message: "Too many requests for this app origin. Try again shortly.",
  });
}

/**
 * Private apps can be minted at will, so every email one makes Bouncer send (invitations,
 * approvals) counts against a per-IP budget. Call it before the side effect the email reports.
 */
export async function enforcePrivateAppEmailBudget(
  request: Request | undefined,
  app: { clientId: string },
): Promise<void> {
  if (!isPrivateClientId(app.clientId)) return;
  await enforceIpRateLimit(
    request,
    RATE_LIMITS.privateAppEmailIp,
    "Too many emails sent for unverified apps from this address. Try again shortly.",
  );
}

/** The limits of an authorization request: per IP, per redirect URL and per client origin. */
export async function enforceAuthorizeRateLimits(
  request: Request,
  params: { clientId: string | null; redirectUri: string | null },
): Promise<void> {
  await enforceIpRateLimit(request, RATE_LIMITS.oauthAuthorizeIp);
  if (params.redirectUri) {
    await enforceRedirectUrlRateLimit(request, RATE_LIMITS.redirectUriAuthorize, params.redirectUri);
  }
  if (params.clientId) {
    await enforceOriginRateLimit(request, RATE_LIMITS.originAuthorize, params.clientId);
  }
}
