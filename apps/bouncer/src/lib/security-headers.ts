const SENSITIVE_AUTH_PATH_PREFIXES = [
  "/magic",
  "/login",
  "/authorize",
  "/device",
  "/invite",
  "/claim",
  "/scan",
  "/impersonate",
  "/oauth/",
];

function isSensitiveAuthPath(pathname: string): boolean {
  return SENSITIVE_AUTH_PATH_PREFIXES.some(
    (prefix) => pathname === prefix || pathname.startsWith(prefix.endsWith("/") ? prefix : `${prefix}/`),
  );
}

/**
 * Applies baseline HTTP security headers across Bouncer responses without breaking redirects,
 * CORS API endpoints, or immutable static assets.
 */
export function withSecurityHeaders(request: Request, response: Response): Response {
  let url: URL | null = null;
  try {
    url = new URL(request.url);
  } catch {
    url = null;
  }

  const headers = new Headers(response.headers);

  if (!headers.has("X-Content-Type-Options")) {
    headers.set("X-Content-Type-Options", "nosniff");
  }
  if (!headers.has("X-Frame-Options")) {
    headers.set("X-Frame-Options", "DENY");
  }
  if (!headers.has("Permissions-Policy")) {
    // Same-origin pages may use the rear camera for the in-page QR sign-in scanner.
    headers.set("Permissions-Policy", "camera=(self), microphone=(), geolocation=()");
  }

  const sensitive = url ? isSensitiveAuthPath(url.pathname) : false;
  if (!headers.has("Referrer-Policy")) {
    headers.set("Referrer-Policy", sensitive ? "no-referrer" : "strict-origin-when-cross-origin");
  }
  if (sensitive && !headers.has("Cache-Control")) {
    headers.set("Cache-Control", "no-store");
  }
  if (url?.protocol === "https:" && !headers.has("Strict-Transport-Security")) {
    headers.set("Strict-Transport-Security", "max-age=31536000; includeSubDomains");
  }

  return new Response(response.body, {
    status: response.status,
    statusText: response.statusText,
    headers,
  });
}
