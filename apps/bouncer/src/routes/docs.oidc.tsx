import { useQuery } from "@tanstack/react-query";
import { createFileRoute } from "@tanstack/react-router";
import { CopyCodeButton } from "@/components/DocsContent";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { getMeFn } from "@/lib/server-fns";

export const Route = createFileRoute("/docs/oidc")({
  component: DocsOidcPage,
});

function DocsOidcPage() {
  const meQuery = useQuery({
    queryKey: ["me"],
    queryFn: () => getMeFn(),
  });
  const base = meQuery.data?.issuer || "https://bouncer.semistrict.com";

  return (
    <div className="space-y-6">
      <div className="space-y-2">
        <h1 className="font-display text-3xl tracking-tight">OpenID Connect &amp; Policy Math</h1>
        <p className="text-sm text-muted-foreground leading-relaxed">
          Standard OpenID Connect 1.0 + PKCE S256 + RFC 8252 loopback + RFC 8628 Device Code Flow.
          Works with any OIDC library.
        </p>
      </div>

      <Card>
        <CardHeader>
          <CardTitle className="text-base">Endpoints</CardTitle>
          <CardDescription>All token endpoints support CORS and PKCE S256.</CardDescription>
        </CardHeader>
        <CardContent className="space-y-2 font-mono text-xs">
          {[
            ["Discovery", `${base}/.well-known/openid-configuration`],
            ["JWKS (ML-DSA-65)", `${base}/.well-known/jwks.json`],
            ["Config Store", `${base}/oauth/config`],
            ["Authorize", `${base}/oauth/authorize`],
            ["Token", `${base}/oauth/token`],
            ["Device Auth", `${base}/oauth/device_authorization`],
            ["Device Verify UI", `${base}/device`],
            ["UserInfo", `${base}/oauth/userinfo`],
            ["Introspect (RFC 7662)", `${base}/oauth/introspect`],
            ["Revoke", `${base}/oauth/revoke`],
            ["End Session (Logout)", `${base}/oauth/logout`],
            ["Organizations API", `${base}/api/v1/orgs`],
            ["Invitation Accept UI", `${base}/invite?token=...`],
          ].map(([label, url]) => (
            <div
              key={label}
              className="flex items-start justify-between gap-2 rounded-md border-2 border-border bg-muted px-3 py-2"
            >
              <div className="min-w-0 flex-1 space-y-0.5">
                <div className="text-muted-foreground text-[11px]">{label}</div>
                <div className="text-foreground break-all">{url}</div>
              </div>
              <div className="shrink-0">
                <CopyCodeButton value={url} />
              </div>
            </div>
          ))}
        </CardContent>
      </Card>

      <Card>
        <CardHeader>
          <CardTitle className="text-base">Server-Side Configuration IDs (Zero Shared Secrets)</CardTitle>
        </CardHeader>
        <CardContent className="space-y-2 text-xs font-mono leading-relaxed text-muted-foreground">
          <div className="rounded-md border-2 border-border bg-neutral-950 p-4 text-neutral-100 overflow-x-auto whitespace-pre">
{`// 1. Register config once and cache config_id in memory (idempotent; identical configs reuse the same ID):
POST ${base}/oauth/config
{
  "origin": "https://myapp.com",
  "waitlist": true,
  "waitlist_mode": "app",
  "admins": ["alice@acme.com"],
  "allowed_domains": ["acme.com"],
  "orgs": true,
  "roles": { "editor": ["posts:read", "posts:write"] }
}
// -> 201 { "config_id": "cfg_...", "created": true }   (or 200 created: false on cache hit)

// 2. Pass config_id on /oauth/authorize, /oauth/device_authorization, and refresh_token grants.
// 3. On exchangeCode/refresh, assert ML-DSA-65 id_token claims.config_id === your cached config_id.`}
          </div>
          <p className="font-sans text-xs pt-1">
            Creating <em>new</em> configurations is strictly rate-limited (10/hr per IP, 20/hr per
            origin), while identical configs deduplicate with zero creation quota. Updating{" "}
            <code className="font-mono text-foreground">admins</code>,{" "}
            <code className="font-mono text-foreground">allowed_domains</code>, or{" "}
            <code className="font-mono text-foreground">roles</code> never splits your app bucket or
            breaks existing tokens — refresh tokens automatically re-evaluate against your new{" "}
            <code className="font-mono text-foreground">config_id</code>.
          </p>
        </CardContent>
      </Card>

      <Card>
        <CardHeader>
          <CardTitle className="text-base">Access Tokens &amp; Introspection</CardTitle>
          <CardDescription>
            Access tokens are opaque by default: ~47-character{" "}
            <code className="font-mono text-foreground">bat_...</code> strings instead of ~4.6KB
            ML-DSA-65 JWTs, so they fit in cookies and headers. Check them with the SDK&apos;s{" "}
            <code className="font-mono text-foreground">verifyAccessToken</code> (TypeScript, Go,
            Rust), which does everything below; the wire protocol is for languages without one.
          </CardDescription>
        </CardHeader>
        <CardContent className="space-y-2 text-xs font-mono leading-relaxed text-muted-foreground">
          <div className="rounded-md border-2 border-border bg-neutral-950 p-4 text-neutral-100 overflow-x-auto whitespace-pre">
{`// A resource server (e.g. an MCP server) checks an incoming token:
POST ${base}/oauth/introspect
Content-Type: application/x-www-form-urlencoded

token=bat_...&resource=https%3A%2F%2Fmyapp.com%2Fmcp

// -> 200 { "active": true, "token_type": "Bearer", "iss": "${base}",
//          "sub": "usr_...", "aud": "https://myapp.com/mcp", "client_id": "...",
//          "scope": "mcp:read", "exp": 1767225600, "iat": 1767222000, "jti": "at_...",
//          "actor_type": "user", "role": "admin", "roles": ["admin"],
//          "permissions": ["mcp:read"], "org_id"?: "org_...", "org_name"?: "...",
//          "config_id"?: "cfg_...", "admin_hash"?: "..." }
// -> 200 { "active": false }   unknown, expired, revoked, or issued for another resource

// Opt out to ML-DSA-65 at+jwt tokens: new BouncerClient({ ..., accessTokenFormat: "jwt" })
// makes getProtectedResourceMetadata() publish, in /.well-known/oauth-protected-resource:
{ "resource": "https://myapp.com/mcp", "authorization_servers": ["${base}"],
  "bouncer": { "access_token_format": "jwt" } }`}
          </div>
          <ul className="font-sans text-xs pt-1 space-y-1 list-disc pl-4">
            <li>
              <code className="font-mono text-foreground">resource</code> is your own audience:
              your RFC 8707 resource URI, or your origin (<code className="font-mono text-foreground">client_id</code>)
              for web tokens issued without a resource. A token is active only for the exact
              audience it was minted for, which is all the endpoint checks: there is no caller
              credential, so anyone holding a token who knows its audience can read its claims
              (as <code className="font-mono text-foreground">/oauth/userinfo</code> already
              allows). Never accept a token another party could have obtained for your audience
              without checking the claims below.
            </li>
            <li>
              Tokens issued to your own origin as the client (
              <code className="font-mono text-foreground">client_id</code> equal to your origin)
              carry roles from the <code className="font-mono text-foreground">config_id</code> in
              the authorization request, which anyone can choose. Accept them only when{" "}
              <code className="font-mono text-foreground">config_id</code> is your own, as for ID
              tokens. <code className="font-mono text-foreground">BouncerClient.verifyAccessToken</code>{" "}
              and the Go and Rust clients do this for you; the standalone TypeScript{" "}
              <code className="font-mono text-foreground">verifyAccessToken</code> refuses such
              tokens unless you pass{" "}
              <code className="font-mono text-foreground">expectedConfigId</code>.
            </li>
            <li>
              Claims are fixed when the token is minted, like a JWT. Role and org changes apply at
              the next refresh.
            </li>
            <li>
              Results are served from a globally replicated edge cache. After{" "}
              <code className="font-mono text-foreground">POST /oauth/revoke</code>, a token stops
              introspecting as active within about a minute everywhere: 30 seconds of edge
              caching plus the cache&apos;s global propagation (immediately for{" "}
              <code className="font-mono text-foreground">/oauth/userinfo</code> and{" "}
              <code className="font-mono text-foreground">/api/v1/*</code>). JWT access tokens
              introspect too, but offline JWT verification cannot see revocation.
            </li>
            <li>
              The resource server picks the format through{" "}
              <code className="font-mono text-foreground">bouncer.access_token_format</code> in its
              RFC 9728 metadata; it applies to MCP and{" "}
              <code className="font-mono text-foreground">client_credentials</code> tokens. Tokens
              for Bouncer&apos;s own APIs are always opaque. ID tokens are always ML-DSA-65 JWTs:
              verify them once at sign-in and don&apos;t store them in cookies.
            </li>
          </ul>
        </CardContent>
      </Card>

      <Card>
        <CardHeader>
          <CardTitle className="text-base">RP-Initiated Logout (End Session)</CardTitle>
          <CardDescription>
            Advertised as <code className="font-mono text-foreground">end_session_endpoint</code>{" "}
            in <code className="font-mono text-foreground">/.well-known/openid-configuration</code>.
          </CardDescription>
        </CardHeader>
        <CardContent className="space-y-2 text-xs font-mono leading-relaxed text-muted-foreground">
          <div className="rounded-md border-2 border-border bg-neutral-950 p-4 text-neutral-100 overflow-x-auto whitespace-pre">
{`// Recommended web app signout flow:
// 1. Clear your app's own session cookie and revoke tokens via POST ${base}/oauth/revoke.
// 2. Redirect the browser to ${base}/oauth/logout (GET or POST) so Bouncer clears its
//    remembered bouncer_session cookie and returns to your app:
GET ${base}/oauth/logout
  ?client_id=https%3A%2F%2Fmyapp.com
  &post_logout_redirect_uri=https%3A%2F%2Fmyapp.com%2F
  &id_token_hint=<optional ML-DSA-65 id_token>
  &state=<optional state>

// POST ${base}/oauth/logout also accepts application/x-www-form-urlencoded, multipart/form-data,
// or application/json (including optional refresh_token / token to revoke in one step) and works
// cleanly even when browsers send Origin: null (e.g. Referrer-Policy: no-referrer).`}
          </div>
          <p className="font-sans text-xs pt-1">
            To prevent open redirects,{" "}
            <code className="font-mono text-foreground">post_logout_redirect_uri</code> must match
            the exact origin of <code className="font-mono text-foreground">client_id</code> and/or
            the cryptographically verified{" "}
            <code className="font-mono text-foreground">id_token_hint</code> audience (expired ID
            tokens are accepted as hints). When{" "}
            <code className="font-mono text-foreground">post_logout_redirect_uri</code> is omitted,
            browser navigations redirect to{" "}
            <code className="font-mono text-foreground">/login?logged_out=1</code> and JSON API
            calls receive{" "}
            <code className="font-mono text-foreground">{`{ "logged_out": true }`}</code>.
          </p>
        </CardContent>
      </Card>
    </div>
  );
}
