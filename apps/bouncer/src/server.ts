import handler from "@tanstack/react-start/server-entry";
import { withSecurityHeaders } from "./lib/security-headers";

export { AppDO, AuditLogDO, MembershipDO, OrgDO, RegistryDO, UserDO } from "./do";

/**
 * Pages whose one click grants something consequential, and so must never render inside another
 * page (clickjacking): an admin confirming an impersonation (docs/impersonation-design.md).
 */
const UNFRAMEABLE_PAGES = new Set(["/impersonate"]);

/**
 * A path as the router matches it: static routes match case-insensitively and with or without a
 * trailing slash, so `/Impersonate/` must be caught like `/impersonate`.
 */
function routeKey(pathname: string): string {
  return pathname.toLowerCase().replace(/\/+$/, "") || "/";
}

function forbidFraming(response: Response): Response {
  const framed = new Response(response.body, response);
  framed.headers.set("Content-Security-Policy", "frame-ancestors 'none'");
  framed.headers.set("X-Frame-Options", "DENY");
  return framed;
}

export default {
  async fetch(request: Request) {
    const response = await handler.fetch(request);
    const secured = withSecurityHeaders(request, response);
    return UNFRAMEABLE_PAGES.has(routeKey(new URL(request.url).pathname))
      ? forbidFraming(secured)
      : secured;
  },
};
