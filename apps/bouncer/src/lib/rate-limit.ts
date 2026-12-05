import { getRegistryStub, isDevMode } from "./db";
import {
  RATE_LIMITS,
  RATE_LIMIT_WINDOW_MS,
  RateLimitError,
  getClientIp,
  normalizeRedirectUrlKey,
  rateLimitJsonResponse,
} from "./rate-limit-core";

export {
  RATE_LIMITS,
  RATE_LIMIT_WINDOW_MS,
  RateLimitError,
  getClientIp,
  normalizeRedirectUrlKey,
  rateLimitJsonResponse,
};

function shouldEnforceInDev(request?: Request): boolean {
  if (!isDevMode()) return true;
  return request?.headers.get("x-bouncer-enforce-ratelimit") === "1";
}

function getTestLimitOverride(request?: Request): number | null {
  if (!isDevMode() || !request) return null;
  const raw = request.headers.get("x-bouncer-test-limit");
  if (!raw) return null;
  const parsed = Number.parseInt(raw, 10);
  return Number.isFinite(parsed) && parsed > 0 && parsed <= 100 ? parsed : null;
}

export async function enforceRateLimit(params: {
  request?: Request;
  key: string;
  maxCount: number;
  windowMs: number;
  message?: string;
  allowTestOverride?: boolean;
}): Promise<void> {
  if (!shouldEnforceInDev(params.request)) {
    return;
  }
  const effectiveMax =
    params.allowTestOverride === false
      ? params.maxCount
      : (getTestLimitOverride(params.request) ?? params.maxCount);
  const result = await getRegistryStub().checkRateLimit(
    params.key,
    effectiveMax,
    params.windowMs,
  );
  if (!result.allowed) {
    throw new RateLimitError(
      result.retryAfterSec,
      params.message ?? `Too many requests. Try again in ${result.retryAfterSec}s.`,
    );
  }
}

export async function enforceIpRateLimit(
  request: Request | undefined,
  bucket: string,
  limit: { max: number; windowMs: number },
  message?: string,
  allowTestOverride = true,
): Promise<void> {
  const ip = getClientIp(request);
  await enforceRateLimit({
    request,
    key: `rl:ip:${bucket}:${ip}`,
    maxCount: limit.max,
    windowMs: limit.windowMs,
    message,
    allowTestOverride,
  });
}

export async function enforceRedirectUrlRateLimit(
  request: Request | undefined,
  redirectUri: string,
  bucket: string,
  limit: { max: number; windowMs: number },
): Promise<void> {
  const normalized = normalizeRedirectUrlKey(redirectUri);
  if (!normalized) return;
  await enforceRateLimit({
    request,
    key: `rl:redir:${bucket}:${normalized}`,
    maxCount: limit.max,
    windowMs: limit.windowMs,
    message: `Too many requests for this redirect URL. Try again shortly.`,
  });
}

export async function enforceOriginRateLimit(
  request: Request | undefined,
  origin: string,
  bucket: string,
  limit: { max: number; windowMs: number },
): Promise<void> {
  const clean = origin.trim().toLowerCase().slice(0, 160);
  if (!clean) return;
  await enforceRateLimit({
    request,
    key: `rl:origin:${bucket}:${clean}`,
    maxCount: limit.max,
    windowMs: limit.windowMs,
    message: `Too many requests for this app origin. Try again shortly.`,
  });
}
