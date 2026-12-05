import { npmInstallSnippet } from "@/npm/install";
import { CORS_HEADERS } from "./oidc";

export function markdownTextResponse(body: string): Response {
  return new Response(body, {
    status: 200,
    headers: {
      "Content-Type": "text/plain; charset=utf-8",
      "Cache-Control": "public, max-age=300",
      ...CORS_HEADERS,
    },
  });
}

export function buildLlmsTxt(issuer: string): string {
  const base = issuer.replace(/\/+$/, "");
  return `# Bouncer

> Passwordless email magic-link and OpenID Connect 1.0 identity provider at ${base}. Zero app registration, zero client secrets, anonymous pairwise user IDs, cryptographic waitlist and RBAC policies, multi-tenant Organizations, memberships, custom roles, invitations, rotating refresh tokens, and CLI login.

## Setup Steps

Follow these steps to add Bouncer authentication to a project:

1. **Choose \`origin\` (your OIDC \`client_id\`)**:
   - Web app: exact origin with no path or trailing slash (e.g. \`https://myapp.com\`, or \`http://localhost:3000\` in local dev).
   - Desktop CLI (RFC 8252 loopback): \`http://127.0.0.1\` (or \`http://localhost\`) — allows any ephemeral port callback like \`http://127.0.0.1:54321/callback\`.
   - Headless / SSH CLI (RFC 8628 Device Code Flow): any HTTPS origin identifying your CLI (e.g. \`https://mycli.example.com\`).
   - Done when: \`origin\` is fixed in server/CLI configuration and matches the callback origin.
2. **Choose access policy, organizations, RBAC, and offline access**:
   - Open access: \`waitlist: false\`, \`admins: []\`.
   - Invite-only / waitlisted app: \`waitlist: true\`, \`admins: ["owner@example.com"]\`, optional \`allowedDomains: ["acme.com"]\` (sent in the \`POST /oauth/config\` body, never in URLs; matching email domains automatically skip the waitlist queue as \`"member"\`), and optional \`waitlistMode: "bouncer" | "app"\` (\`"bouncer"\` default shows Bouncer's waitlist page; \`"app"\` returns the queued user authenticated to your app with \`user.waitlisted === true\` so you can render your own queued UI).
   - Multi-tenant Organizations & RBAC (optional): set \`orgs: true\`, \`roles: { admin: [...], editor: ["posts:write"], member: ["posts:read"] }\`, \`defaultRole: "member"\`, \`multipleRoles: true\`. All committed inside \`config_id\`.
   - Name, Username & Age verification (optional): set \`requestName: true\` for first & last name (\`given_name\`, \`family_name\`, \`name\`), \`requestUsername: true\` for a per-app unique username (\`preferred_username\`), and/or \`minAge: 18\` (integer 1–120) to trigger a private date-of-birth check on Bouncer (blocks underage users and returns \`age_verified: true\` & \`min_age_verified\` without ever sharing raw DOB).
   - Persistent / CLI sessions & org switching: set \`offlineAccess: true\` to receive a single-use rotating 30-day \`refresh_token\`.
   - Done when: policy options are declared in code (no dashboard registration required).
3. **Wire login and callback**:
   - Web server: call \`createAuthorizationUrl()\` -> store \`state\` and \`codeVerifier\` in an \`HttpOnly; SameSite=Lax\` cookie -> redirect to \`url\` -> on callback verify \`state\` and call \`exchangeCode({ code, codeVerifier })\`.
   - Desktop CLI: bind \`127.0.0.1:0\`, open browser to \`createAuthorizationUrl({ redirectUri })\`, exchange code on callback (or call \`LoginCLI\` in Go / \`login_cli\` in Rust).
   - Headless CLI: call \`startDeviceLogin()\` -> print \`verification_uri\` and \`user_code\` -> call \`pollDeviceLogin()\`.
   - Done when: \`exchangeCode\`, \`refresh\`, or \`pollDeviceLogin\` returns a verified \`{ user: { sub, role, roles, permissions, isAdmin, waitlisted, orgId?, orgName? }, accessToken, refreshToken? }\`.
4. **Persist your app's own session & wire signout**:
   - Key users by \`user.sub\` (\`usr_...\`) — deterministic per \`origin\`, never an email address.
   - Store \`refreshToken\` securely if using \`offlineAccess: true\`, and always overwrite it with the newly rotated \`refreshToken\` returned by \`refresh()\`.
   - For signout (RP-Initiated Logout): clear your app's own session cookie, revoke tokens server-side (or call \`bouncer.logout({ refreshToken, accessToken, idTokenHint, postLogoutRedirectUri })\`), and redirect the browser to the returned \`${base}/oauth/logout?...\` URL so Bouncer's remembered browser session cookie is also cleared before returning to your app.
   - Done when: protected routes read your app session (and rotate refresh tokens on expiry) and signout clears both your app's session and Bouncer's session cookie.

## Full Self-Contained Reference

- [Full Guide (${base}/llms-full.txt)](${base}/llms-full.txt): Complete copy-pasteable setup code for TypeScript servers, TypeScript/Go/Rust CLIs, raw OIDC/HTTP integration, the \`POST /oauth/config\` / \`config_id\` flow, and Post-Quantum ML-DSA-65 JWKS verification checklist.

## Branch Guides (HTML Docs)

- [Quickstart & TS Server](${base}/docs): When adding login to a web backend with \`@bouncer/client\`.
- [Organizations, Roles & Permissions](${base}/docs/orgs): When building multi-tenant B2B apps with orgs, memberships, custom \`org-*\` roles, JIT domain auto-join, invitations, and refresh-token org switching.
- [TypeScript SDK Reference](${base}/docs/typescript): When checking constructor options, methods, or return types in \`@bouncer/client\`.
- [CLI & Refresh Tokens](${base}/docs/cli): When adding localhost loopback, Device Code Flow, or rotating refresh tokens to a CLI.
- [Go Client](${base}/docs/go): When integrating from Go (\`packages/client-go\`, zero external dependencies).
- [Rust Client](${base}/docs/rust): When integrating from Rust (\`packages/client-rust\`, \`bouncer-client\`).
- [OpenID Connect & Policy Math](${base}/docs/oidc): When implementing Bouncer in another language without an SDK.

## Protocol Endpoints

- Discovery: \`GET ${base}/.well-known/openid-configuration\`
- JWKS (Post-Quantum ML-DSA-65 / IETF JOSE \`AKP\`): \`GET ${base}/.well-known/jwks.json\`
- Config Store (idempotent; caches opaque \`config_id\` in memory): \`POST ${base}/oauth/config\`
- Authorize (PKCE S256 required): \`GET ${base}/oauth/authorize\`
- Token (authorization_code, refresh_token, device_code): \`POST ${base}/oauth/token\`
- Device Authorization: \`POST ${base}/oauth/device_authorization\`
- Device Verification UI: \`${base}/device\`
- UserInfo: \`GET ${base}/oauth/userinfo\`
- Token Introspection (RFC 7662, for resource servers): \`POST ${base}/oauth/introspect\`
- Revocation: \`POST ${base}/oauth/revoke\`
- End Session / Logout (RP-Initiated Logout): \`GET / POST ${base}/oauth/logout\`
- Organizations & RBAC REST API (Bearer \`access_token\`): \`${base}/api/v1/orgs\` (\`/:orgId\`, \`/members\`, \`/roles\`, \`/invitations\`)
- Invitation Accept UI: \`${base}/invite?token=...\`

## Core Invariants

- \`client_id\` is always an exact origin URL; there are no client secrets and no pre-registration step.
- SDKs push their config once via \`POST ${base}/oauth/config\` and cache the returned opaque \`config_id\` (\`cfg_...\`) in memory. Identical configs deduplicate without consuming creation quota; creating new configs is strictly rate-limited (10/hr per IP, 20/hr per origin).
- Updating \`admins\`, \`allowedDomains\`, or \`roles\` never splits your app bucket or breaks existing tokens — \`refresh()\` sends your new \`config_id\` and seamlessly re-evaluates access.
- Bouncer never sends user email addresses to apps; \`sub\` is pairwise per \`origin\` (\`usr_...\`), member listings return pairwise \`user_sub\`, and invitation listings return masked \`invited_hint\` (e.g. \`a***@acme.com\`).
- SDK methods (\`exchangeCode\`, \`refresh\`, \`pollDeviceLogin\`) verify the Post-Quantum ML-DSA-65 JWKS signature, \`iss\`, \`aud\`, \`exp\`, and \`config_id\` automatically before returning.
- Access tokens are opaque by default (~47-character \`bat_...\` strings, not ~4.6KB ML-DSA JWTs). Resource servers check them with \`bouncer.verifyAccessToken()\` (TypeScript, Go and Rust SDKs), which introspects opaque tokens, verifies JWTs offline, and enforces the audience, scope and config binding; don't hand-roll this. A resource server can opt out to \`at+jwt\` with \`accessTokenFormat: "jwt"\` in \`BouncerClient\`, which publishes \`bouncer.access_token_format: "jwt"\` in its RFC 9728 metadata. ID tokens are always ML-DSA-65 JWTs: verify once at sign-in, never store them in cookies.
- Refresh tokens are single-use and rotate on every \`refresh\` call; pass \`organization_id\` to switch active org context; revoking, denying, or deactivating (\`status: "inactive"\`) a user immediately fails subsequent refreshes with \`access_denied\`.
`;
}

export function buildLlmsFullTxt(issuer: string): string {
  const base = issuer.replace(/\/+$/, "");
  return `${buildLlmsTxt(base)}
---

## Installing \`@bouncer/client\`

\`@bouncer/client\` is served from Bouncer's own npm registry, not npmjs.org:

\`\`\`sh
${npmInstallSnippet(base)}
\`\`\`

## TypeScript Web Server Quickstart (\`@bouncer/client\`)

\`\`\`ts
import { BouncerClient } from "@bouncer/client";

const bouncer = new BouncerClient({
  origin: "https://myapp.com",
  redirectUri: "https://myapp.com/auth/callback",
  waitlist: true,                   // optional: require admin approval
  admins: ["alice@example.com"],    // optional: sent once in the POST /oauth/config body, never in URLs
  allowedDomains: ["acme.com"],     // optional: email domains that auto-skip the waitlist as "member"
  waitlistMode: "bouncer",          // optional: "bouncer" (hosted queue UI) or "app" (returns user.waitlisted: true)
  requestName: true,                // optional: ask user for first & last name (email is still never shared)
  requestUsername: true,            // optional: per-app unique username (preferred_username)
  minAge: 18,                       // optional: private DOB check (1-120); raw DOB is never shared
  offlineAccess: true,              // optional: issue rotating 30-day refresh_token
});

// 1. GET /auth/login
export async function loginHandler() {
  const { url, state, codeVerifier } = await bouncer.createAuthorizationUrl();
  // Store state + codeVerifier in a short-lived HttpOnly; SameSite=Lax cookie
  return redirect(url, { setCookie: serializeStateCookie({ state, codeVerifier }) });
}

// 2. GET /auth/callback
export async function callbackHandler(req: Request) {
  const params = new URL(req.url).searchParams;
  const saved = readStateCookie(req);
  if (!saved || params.get("state") !== saved.state) {
    return new Response("Invalid state", { status: 400 });
  }
  const code = params.get("code");
  if (!code) {
    return new Response(params.get("error_description") || "Sign-in cancelled", { status: 400 });
  }

  // Exchanges code AND automatically verifies the ML-DSA-65 id_token: signature, typ, iss, aud, sub, exp, config_id.
  // Throws BouncerError("config_mismatch") if the token was issued for a different config.
  const auth = await bouncer.exchangeCode({
    code,
    codeVerifier: saved.codeVerifier,
  });

  // auth.user => { sub: "usr_...", role, roles, permissions, isAdmin, orgId?, orgName? }
  // auth.refreshToken => present when offlineAccess: true
  return createAppSession(auth.user, auth.refreshToken);
}

// 3. Rotating a refresh token (and optionally switching organizations)
export async function refreshHandler(savedRefreshToken: string, organizationId?: string) {
  const next = await bouncer.refresh({ refreshToken: savedRefreshToken, organizationId });
  // Always persist next.refreshToken (old token is immediately invalidated)
  return { user: next.user, accessToken: next.accessToken, refreshToken: next.refreshToken };
}

// 4. POST /auth/logout (or GET /auth/logout) — RP-Initiated Logout
export async function logoutHandler(session: {
  refreshToken?: string;
  accessToken?: string;
  idToken?: string;
}) {
  // Revokes tokens server-side and returns the /oauth/logout URL that clears Bouncer's
  // remembered browser session cookie before redirecting back to your app origin.
  const { url } = await bouncer.logout({
    refreshToken: session.refreshToken,
    accessToken: session.accessToken,
    idTokenHint: session.idToken,
    postLogoutRedirectUri: "https://myapp.com/",
  });
  return redirect(url, { setCookie: clearAppSessionCookie() });
}
\`\`\`

---

## Multi-Tenant Organizations, Roles & Permissions

Enable \`orgs: true\` and declare environment roles in \`BouncerClient\`. No separate API keys or client secrets are needed — all management API calls authenticate with the user's \`Authorization: Bearer <access_token>\` and enforce org permissions (\`org:manage\`, \`org:members:manage\`, \`org:roles:manage\`, granted automatically to \`admin\` unless overridden).

\`\`\`ts
const bouncer = new BouncerClient({
  origin: "https://saas.example.com",
  redirectUri: "https://saas.example.com/auth/callback",
  orgs: true,
  defaultRole: "member",
  multipleRoles: true,
  offlineAccess: true,
  roles: {
    admin: ["org:manage", "org:members:manage", "org:roles:manage", "posts:write", "posts:read"],
    editor: ["posts:write", "posts:read"],
    member: ["posts:read"],
  },
});

// Create an organization (caller becomes active admin; supports JIT domain auto-join)
const org = await bouncer.createOrg(accessToken, {
  name: "Acme Corp",
  domains: ["acme.com"],
  auto_join_domains: true,
});

// Upsert an org-scoped custom role ("org-*" prefix)
await bouncer.upsertOrgRole(accessToken, org.id, {
  slug: "org-billing-auditor",
  name: "Billing Auditor",
  permissions: ["billing:read"],
});

// Invite a user by email (Bouncer emails a link to ${base}/invite?token=...)
const inv = await bouncer.createOrgInvitation(accessToken, org.id, {
  email: "bob@partner.com",
  role_slugs: ["editor", "org-billing-auditor"],
});

// List members (returns pairwise user_sub, never emails) / deactivate a member
const members = await bouncer.listOrgMembers(accessToken, org.id);
await bouncer.updateOrgMember(accessToken, org.id, members[0].id, { status: "inactive" });

// Switch active organization without re-authenticating (remembers org on future refreshes)
const switched = await bouncer.refresh({ refreshToken, organizationId: org.id });
\`\`\`

### Organizations REST API (\`Authorization: Bearer <access_token>\`)

- \`GET ${base}/api/v1/orgs\` — List caller's organizations & memberships.
- \`POST ${base}/api/v1/orgs\` — Create org (\`{ name, slug?, domains?, auto_join_domains?, metadata? }\`).
- \`GET / PATCH / DELETE ${base}/api/v1/orgs/:orgId\` — Read, update (\`org:manage\`), or delete org (\`org:manage\`).
- \`GET / POST ${base}/api/v1/orgs/:orgId/members\` — List members (pairwise \`user_sub\`) or add/upsert member by \`email\` (\`org:members:manage\`).
- \`PATCH / DELETE ${base}/api/v1/orgs/:orgId/members/:memberId\` — Update \`role_slug\` / \`role_slugs\` / \`status\` / \`custom_attributes\` or remove member (\`org:members:manage\`).
- \`GET / POST ${base}/api/v1/orgs/:orgId/roles\` — List environment + org custom roles, or upsert \`org-*\` custom role (\`org:roles:manage\`).
- \`DELETE ${base}/api/v1/orgs/:orgId/roles/:slug\` — Delete \`org-*\` custom role; strips from members with \`defaultRole\` fallback (\`org:roles:manage\`).
- \`GET / POST ${base}/api/v1/orgs/:orgId/invitations\` — List invitations (masked \`invited_hint\`) or create/email invitation (\`org:members:manage\`).
- \`DELETE ${base}/api/v1/orgs/:orgId/invitations/:invitationId\` — Revoke pending invitation (\`org:members:manage\`).

---

## TypeScript CLI Quickstart (Loopback & Headless Device Flow)

\`\`\`ts
import { createServer } from "node:http";
import { BouncerClient } from "@bouncer/client";

// A) Desktop CLI — RFC 8252 localhost loopback with any ephemeral port
const cli = new BouncerClient({
  origin: "http://127.0.0.1",
  offlineAccess: true,
});

const server = createServer();
await new Promise<void>((r) => server.listen(0, "127.0.0.1", r));
const port = (server.address() as { port: number }).port;
const redirectUri = \`http://127.0.0.1:\${port}/callback\`;

const { url, state, codeVerifier } = await cli.createAuthorizationUrl({ redirectUri });
console.log("Open in browser:", url);
// Handle GET /callback, verify state, then:
// const auth = await cli.exchangeCode({ code, codeVerifier, redirectUri });

// B) Headless / SSH CLI — RFC 8628 Device Code Flow (works with any origin)
const deviceClient = new BouncerClient({
  origin: "https://mycli.example.com",
  offlineAccess: true,
});
const device = await deviceClient.startDeviceLogin();
console.log(\`Visit \${device.verification_uri} and enter code: \${device.user_code}\`);
const auth = await deviceClient.pollDeviceLogin({
  deviceCode: device.device_code,
  intervalSec: device.interval,
});
console.log(auth.user.sub, auth.user.role, auth.refreshToken);
\`\`\`

---

## Go Client (\`packages/client-go\`, pure stdlib)

\`\`\`go
package main

import (
	"context"
	"fmt"
	"log"

	bouncer "github.com/semistrict/bouncer/packages/client-go"
)

func main() {
	client, err := bouncer.New(bouncer.Options{
		Origin:        "http://127.0.0.1",
		Waitlist:      true,
		Admins:        []string{"alice@example.com"},
		OfflineAccess: true,
	})
	if err != nil {
		log.Fatal(err)
	}

	// Desktop loopback (or use client.LoginDevice for headless/SSH)
	auth, err := client.LoginCLI(context.Background(), func(url string) {
		fmt.Println("Open in browser:", url)
	})
	if err != nil {
		log.Fatal(err)
	}
	fmt.Printf("sub=%s role=%s\\n", auth.User.Sub, auth.User.Role)

	// Rotate refresh token later:
	next, err := client.Refresh(context.Background(), auth.RefreshToken)
	if err != nil {
		log.Fatal(err)
	}
	fmt.Println("refreshed sub:", next.User.Sub)
}
\`\`\`

---

## Rust Client (\`packages/client-rust\`, \`bouncer-client\`)

\`\`\`rust
use bouncer_client::{BouncerClient, BouncerOptions};

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let client = BouncerClient::new(BouncerOptions {
        origin: "http://127.0.0.1".into(),
        waitlist: true,
        admins: vec!["alice@example.com".into()],
        offline_access: true,
        ..Default::default()
    })?;

    // Desktop loopback (or client.login_device(...) for headless/SSH)
    let auth = client.login_cli(|url| {
        println!("Open in browser: {url}");
    }).await?;
    println!("sub={} role={}", auth.user.sub, auth.user.role);

    if let Some(rt) = auth.refresh_token.as_deref() {
        let next = client.refresh(rt).await?;
        println!("refreshed sub={}", next.user.sub);
    }
    Ok(())
}
\`\`\`

---

## Raw OpenID Connect & Policy Commitment Spec (Any Language)

Use this section when integrating without one of the SDKs above.

### 1. Registering Your Configuration (\`POST ${base}/oauth/config\`)

Send your configuration JSON once (cache the returned \`config_id\` in memory):

\`\`\`json
POST ${base}/oauth/config
{
  "origin": "https://myapp.com",
  "waitlist": true,
  "waitlist_mode": "app",
  "admins": ["alice@acme.com"],
  "allowed_domains": ["acme.com"],
  "orgs": true,
  "default_role": "member",
  "multiple_roles": true,
  "roles": { "editor": ["posts:read", "posts:write"] }
}
\`\`\`

Response: \`{ "config_id": "cfg_...", "created": true | false }\`. Identical payloads reuse the existing \`config_id\` without consuming creation rate limits.

### 2. Authorization Request (PKCE S256 Required)

\`\`\`
GET ${base}/oauth/authorize
  ?response_type=code
  &client_id=<origin>
  &redirect_uri=<same-origin callback URL>
  &scope=openid               # or "openid offline_access"
  &state=<random csrf token>
  &code_challenge=<base64url(SHA-256(code_verifier))>
  &code_challenge_method=S256
  &config_id=<cfg_...>
\`\`\`

### 3. Token Exchange (\`POST ${base}/oauth/token\`, \`application/x-www-form-urlencoded\`)

- **Authorization code**: \`grant_type=authorization_code&code=...&redirect_uri=...&client_id=<origin>&code_verifier=...\`
- **Refresh token**: \`grant_type=refresh_token&refresh_token=...&client_id=<origin>&config_id=<cfg_...>[&organization_id=org_...]\`
- **Device code**: \`grant_type=urn:ietf:params:oauth:grant-type:device_code&device_code=...&client_id=<origin>\`

Response (200 JSON):
\`\`\`json
{
  "access_token": "...",
  "token_type": "Bearer",
  "expires_in": 3600,
  "scope": "openid offline_access",
  "id_token": "<ML-DSA-65 JWT>",
  "refresh_token": "..."
}
\`\`\`

### 4. Device Authorization (\`POST ${base}/oauth/device_authorization\`, \`application/x-www-form-urlencoded\`)

Body: \`client_id=<origin>&scope=openid+offline_access&config_id=<cfg_...>\`

Response (200 JSON):
\`\`\`json
{
  "device_code": "...",
  "user_code": "ABCD-2345",
  "verification_uri": "${base}/device",
  "verification_uri_complete": "${base}/device?code=ABCD-2345",
  "expires_in": 600,
  "interval": 2
}
\`\`\`

Poll \`POST ${base}/oauth/token\` every \`interval\` seconds while error is \`authorization_pending\` (back off +2s on \`slow_down\`; stop on \`waitlist_pending\`, \`access_denied\`, or \`expired_token\`).

### 5. Mandatory ID Token Verification Checklist

When verifying \`id_token\` manually:
1. Check JWT header \`alg === "ML-DSA-65"\` and find matching \`kid\` in \`GET ${base}/.well-known/jwks.json\` (\`kty: "AKP"\`, \`alg: "ML-DSA-65"\`, \`pub\`: 1952-byte base64url public key; refresh JWKS once on unknown \`kid\`).
2. Verify NIST FIPS 204 ML-DSA-65 signature (3309-byte raw signature over ASCII \`header.payload\` with empty context).
3. Assert \`claims.iss === "${base}"\`.
4. Assert \`claims.aud === <your origin>\`.
5. On \`exchangeCode\`, \`refresh\`, and \`pollDeviceLogin\`, assert \`claims.config_id === <your cached config_id>\` (prevents waitlist/admin/RBAC tampering). Stored \`id_token\`s remain valid across config updates.
6. Assert \`claims.exp\` is in the future (60s clock skew allowed).
7. Read \`claims.sub\` (\`usr_...\`), \`claims.role\`, \`claims.roles\`, \`claims.permissions\`, \`claims.waitlisted\` (\`true\` when queued under \`waitlistMode: "app"\`), and (when \`orgs: true\`) \`claims.org_id\` and \`claims.org_name\`. When the user is one of the token's config \`admins\`, \`claims.admin_hash\` is \`base64url(SHA-256("bouncer:admin:v1:<origin>:<lowercased email>"))\`; the same claim is in RFC 8707 \`at+jwt\` access tokens and \`/oauth/userinfo\`.
8. Bind before you authorize on \`role\` or \`admin_hash\`: anyone can start a login (notably a device grant) for your \`client_id\` with a config or policy of their own that lists themselves as admin. Before trusting \`role\` or \`permissions\`, check \`claims.config_id === <your config_id>\`. To treat a user as one of your listed admins, you may instead require \`claims.admin_hash\` to be present and one of your own admins' hashes. \`policy_hash\` deliberately excludes \`admins\` and \`allowedDomains\`, so it binds neither. RFC 8707 \`at+jwt\` access tokens carry the same \`config_id\` / \`policy_hash\` / \`admin_hash\`; with \`@bouncer/client\` pass \`verifyAccessToken(token, { resource, expectedConfigId: await client.getConfigId() })\`.

### 6. UserInfo, Revocation & RP-Initiated Logout (End Session)

- \`GET ${base}/oauth/userinfo\` with \`Authorization: Bearer <access_token>\` -> \`{ "sub": "usr_...", "role": "...", "roles": [...], "permissions": [...], "waitlisted": boolean, "org_id"?: "org_...", "org_name"?: "...", "policy_hash": "..." }\`
- \`POST ${base}/oauth/revoke\` with \`token=<access_token or refresh_token>\` -> \`200 OK\`. A revoked access token stops introspecting as active within about a minute.
- \`GET\` or \`POST ${base}/oauth/logout\` (advertised as \`end_session_endpoint\` in \`/.well-known/openid-configuration\`):
  - Revokes Bouncer's browser session (\`bouncer_session\` cookie) and clears the cookie (\`Max-Age=0\`).
  - Optionally revokes any \`refresh_token\`, \`access_token\`, or \`token\` passed in the request (prefer revoking tokens server-side via \`POST /oauth/revoke\` or passing them in a \`POST /oauth/logout\` body rather than query strings).
  - Validates \`post_logout_redirect_uri\` against the exact origin of \`client_id\` and/or the cryptographically verified \`aud\` claim of \`id_token_hint\` (expired ID tokens are accepted as hints; if both are supplied, \`client_id\` must match \`id_token_hint\`'s \`aud\`). External \`post_logout_redirect_uri\` values without a matching \`client_id\` / \`id_token_hint\` are rejected with \`400 invalid_request\` to prevent open redirects.
  - Echoes optional \`state\` back as a query parameter on \`post_logout_redirect_uri\` and redirects with \`302\` (\`GET\`) or \`303\` (\`POST\`).
  - Works cleanly for both cross-origin \`GET\` redirects and \`POST\` form/fetch requests, including browsers sending \`Origin: null\` from pages with \`Referrer-Policy: no-referrer\`.
  - When \`post_logout_redirect_uri\` is omitted, browser navigations redirect to \`${base}/login?logged_out=1\`, and JSON/CORS API requests receive \`200 { "logged_out": true, "session_cleared": true, "session_revoked": boolean, "tokens_revoked": number }\`.

### 7. Access Tokens for Resource Servers (MCP) & Introspection

Access tokens are opaque (\`bat_\` + 43 base64url characters) unless the resource server opts out. Check them with the SDK's \`verifyAccessToken\` (\`BouncerClient.verifyAccessToken\` in TypeScript, \`Client.VerifyAccessToken\` in Go, \`verify_access_token\` in Rust): it applies every check below. The wire protocol, for languages without an SDK:

\`\`\`
POST ${base}/oauth/introspect
Content-Type: application/x-www-form-urlencoded

token=<access_token>&resource=<your RFC 8707 resource URI, or your origin for tokens issued without a resource>
\`\`\`

- Active: \`200 { "active": true, "token_type": "Bearer", "iss", "sub", "aud", "client_id", "scope", "exp", "iat", "jti", "actor_type": "user" | "agent", "role", "roles", "permissions", "org_id"?, "org_name"?, "config_id"?, "admin_hash"?, "waitlisted"?, "name"?, "preferred_username"?, "agent_name"?, "agent_kind"? }\`
- Anything else (unknown, expired, revoked, or minted for a different \`resource\`): \`200 { "active": false }\`. Missing \`token\` or \`resource\`: \`400 invalid_request\`.
- No caller credential is required: a token is active only for the exact audience it was minted for (string equality, as for a JWT \`aud\`). Anyone holding a token who knows its audience can read its claims, as with \`/oauth/userinfo\`.
- Tokens issued to your own origin as the client (\`client_id\` equal to your origin) carry roles from the \`config_id\` in the authorization request, which anyone can choose: accept them only when \`config_id\` equals your own (as for ID tokens). \`BouncerClient.verifyAccessToken\` and the Go and Rust clients enforce this; the standalone TypeScript \`verifyAccessToken\` refuses such tokens unless you pass \`expectedConfigId\`.
- Claims are fixed at mint time (like a JWT); role and org changes apply on the next refresh.
- Results are served from a globally replicated edge cache. Revocation (\`POST /oauth/revoke\`) takes effect for introspection within about a minute.
- Opt out to ML-DSA-65 \`at+jwt\` tokens with \`new BouncerClient({ ..., accessTokenFormat: "jwt" })\`, whose \`getProtectedResourceMetadata()\` publishes \`"bouncer": { "access_token_format": "jwt" }\` in \`/.well-known/oauth-protected-resource\`. JWT access tokens can also be introspected, but offline JWT verification cannot see revocation.
`;
}
