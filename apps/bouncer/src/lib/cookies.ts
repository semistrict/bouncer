/** Bouncer's own cookies: reading a request's, and writing `Set-Cookie` values. */

export function parseCookieHeader(cookieHeader: string | null): Record<string, string> {
  const map: Record<string, string> = {};
  if (!cookieHeader) return map;
  for (const part of cookieHeader.split(";")) {
    const idx = part.indexOf("=");
    if (idx <= 0) continue;
    const key = part.slice(0, idx).trim();
    const val = part.slice(idx + 1).trim();
    try {
      map[key] = decodeURIComponent(val);
    } catch {
      map[key] = val;
    }
  }
  return map;
}

/** Whether cookies for `request` should be `Secure` (any https request, or none known). */
export function isSecureRequest(request?: Request): boolean {
  if (!request) return true;
  try {
    return new URL(request.url).protocol === "https:";
  } catch {
    return true;
  }
}

export interface CookieOptions {
  secure: boolean;
  /** Seconds the browser keeps it; absent for a cookie that ends with the browser session. */
  maxAgeSec?: number;
}

/** An HttpOnly, SameSite=Lax cookie for the whole site. */
export function serializeCookie(name: string, value: string, options: CookieOptions): string {
  const parts = [`${name}=${encodeURIComponent(value)}`, "Path=/", "HttpOnly", "SameSite=Lax"];
  if (options.secure) parts.push("Secure");
  if (options.maxAgeSec !== undefined) parts.push(`Max-Age=${Math.max(0, Math.floor(options.maxAgeSec))}`);
  return parts.join("; ");
}

/** Removes the cookie `serializeCookie` set under `name`. */
export function serializeClearedCookie(name: string, options: { secure: boolean }): string {
  return `${serializeCookie(name, "", { ...options, maxAgeSec: 0 })}; Expires=Thu, 01 Jan 1970 00:00:00 GMT`;
}
