/**
 * Code samples and reference tables shared by the HTML docs (`/docs/*`) and the agent-facing
 * text docs (`/llms.txt`, `/llms-full.txt`), so both describe the app protocol
 * (docs/app-protocol.md) identically.
 */

export const DEFAULT_DOCS_ISSUER = "https://bouncer.semistrict.com";

// ---------------------------------------------------------------------------
// Policy (the plaintext an app seals into /.well-known/bouncer.json)
// ---------------------------------------------------------------------------

export interface PolicyField {
  /** JSON field in the policy plaintext. */
  field: string;
  /** `BouncerClient` option (TypeScript); Go and Rust use the same name in their casing. */
  option: string;
  type: string;
  defaultValue?: string;
  description: string;
}

export const POLICY_FIELDS: PolicyField[] = [
  {
    field: "name",
    option: "name",
    type: "string",
    defaultValue: "hostname",
    description: "Display name on Bouncer's sign-in screens (at most 80 characters).",
  },
  {
    field: "waitlist",
    option: "waitlist",
    type: "boolean",
    defaultValue: "false",
    description: "Invite-only access: new users wait for an admin to approve them.",
  },
  {
    field: "waitlist_mode",
    option: "waitlistMode",
    type: '"bouncer" | "app"',
    defaultValue: '"bouncer"',
    description:
      '"bouncer" shows Bouncer\'s waitlist page and issues no tokens; "app" returns the queued user to your app with waitlisted: true so you can render your own queue screen.',
  },
  {
    field: "admins",
    option: "admins",
    type: "string[]",
    defaultValue: "[]",
    description:
      "Emails (at most 50) that get role admin, skip the waitlist, and manage it on Bouncer. Private: only Bouncer can decrypt the sealed policy.",
  },
  {
    field: "allowed_domains",
    option: "allowedDomains",
    type: "string[]",
    defaultValue: "[]",
    description:
      'Email domains (at most 50, e.g. "acme.com") whose users skip the waitlist as member. An explicit denial still wins.',
  },
  {
    field: "orgs",
    option: "orgs",
    type: "boolean",
    defaultValue: "false",
    description:
      "Organizations: org picker on sign-in, JIT domain auto-join, and org_id / org_name claims.",
  },
  {
    field: "default_role",
    option: "defaultRole",
    type: "string",
    defaultValue: '"member"',
    description: "Role given on invitation, domain auto-join, and when a custom role is deleted.",
  },
  {
    field: "multiple_roles",
    option: "multipleRoles",
    type: "boolean",
    defaultValue: "false",
    description: "Allow several roles per org membership (permissions are their union).",
  },
  {
    field: "roles",
    option: "roles",
    type: "Record<string, string[]>",
    defaultValue: "{}",
    description: 'Role → permissions map, e.g. { "editor": ["docs:write"] }.',
  },
  {
    field: "request_name",
    option: "requestName",
    type: "boolean",
    defaultValue: "false",
    description:
      "Ask the user to share a first and last name (given_name, family_name, name). The email is still never shared.",
  },
  {
    field: "request_username",
    option: "requestUsername",
    type: "boolean",
    defaultValue: "false",
    description: "Ask the user to pick a username unique within your app (preferred_username).",
  },
  {
    field: "min_age",
    option: "minAge",
    type: "integer 1–120",
    description:
      "Minimum age. Bouncer asks for the date of birth privately; tokens carry only age_verified and min_age_verified.",
  },
  {
    field: "native_clients",
    option: "nativeClients",
    type: "boolean",
    defaultValue: "false",
    description:
      "Allow public native clients of this origin (CLIs, desktop apps): loopback redirects and device login, with no client secret.",
  },
  {
    field: "access_token_format",
    option: "accessTokenFormat",
    type: '"opaque" | "jwt"',
    defaultValue: '"opaque"',
    description:
      'Format of access tokens minted for this origin\'s resources (RFC 8707, e.g. an MCP server) and its agents. "opaque": ~47-character bat_ strings that verifyAccessToken introspects with your app token; "jwt": ~4.6KB ML-DSA-65 at+jwt verified offline. Tokens without a resource are always opaque.',
  },
];

// ---------------------------------------------------------------------------
// TypeScript (@bouncer/client)
// ---------------------------------------------------------------------------

export const TS_GENERATE_KEY = `# Once: generate the app's ML-DSA-65 origin key and keep only its seed, as a secret
node -e 'import("@bouncer/client").then(async (m) => console.log((await m.generateOriginKeyPair()).seed))'
# bqs_...  -> store as BOUNCER_ORIGIN_SEED in your secret store (never commit it)`;

export const TS_SERVE_WELL_KNOWN = `// Serves /.well-known/bouncer.json and the sign-in routes; null for every other request
const handled = await bouncer.handleRequest(request);
if (handled) return handled;`;

export const TS_SERVER_QUICKSTART = `import { BouncerClient } from "@bouncer/client";

const bouncer = new BouncerClient({
  origin: "https://myapp.com",                       // your app = its https origin = client_id
  originKey: { seed: env.BOUNCER_ORIGIN_SEED },      // ML-DSA-65 seed (bqs_...), the only secret
  // Policy: sealed into /.well-known/bouncer.json so only Bouncer can read it
  name: "My App",
  waitlist: true,
  admins: ["alice@example.com"],
});

export default {
  async fetch(request: Request): Promise<Response> {
    // /.well-known/bouncer.json, /auth/login, /auth/callback, /auth/logout, /auth/session, ...
    const handled = await bouncer.handleRequest(request);
    if (handled) return handled;

    // The signed-in user from the sealed session cookie, refreshed with Bouncer every 5 minutes
    const { user, setCookie } = await bouncer.getSession(request);
    if (!user) return Response.redirect(new URL("/auth/login?return_to=/", request.url), 302);
    // user -> { sub: "usr_...", appRole: "admin" | "member", isAdmin, role, orgId?, waitlisted, ... }
    // isAdmin = app admin (appRole); role is the org role whenever orgId is set.

    const response = new Response(\`Hello \${user.sub}\`);
    for (const cookie of setCookie) response.headers.append("Set-Cookie", cookie);
    return response;
  },
};`;

export const TS_TOKEN_MODE = `// Clients without cookies (browser extensions, native apps calling your backend):
// enable the device-login proxy and use the sealed session as a bearer token.
const bouncer = new BouncerClient({ origin, originKey, nativeClients: true, web: { deviceLogin: true } });

// Client side:
// POST /auth/device/start                 -> { user_code, verification_uri_complete, interval, device_token }
// POST /auth/device/poll { device_token, mode: "token" }
//   -> { status: "pending", interval, slow_down } | { status: "approved", user, session, refresh_at }
// Authorization: Bearer <session>         -> your routes (getSession accepts it)
// POST /auth/refresh  (Bearer <session>)  -> { user, session, refresh_at }  (401 session_ended)
// POST /auth/logout   (Bearer <session>)  -> { logged_out: true, logout_url }

// Server side, e.g. a WebSocket that cannot set headers (?session_token=...):
const { user } = await bouncer.getSession(request, { allowQueryToken: true });

// Client side, fetch-only (browser, extension): no hand-rolled calls
import { BouncerTokenClient } from "@bouncer/client/token";
const auth = new BouncerTokenClient({ appOrigin: "https://myapp.com" });
const device = await auth.startDeviceLogin(); // show device.userCode
const session = await auth.pollDeviceLogin({ deviceToken: device.deviceToken, interval: device.interval });
// Authorization: Bearer session.token; auth.refresh(session.token) before session.refreshAt`;

export const TS_LOW_LEVEL_SIGN_IN = `// handleRequest is built from these; use them for a flow it does not cover.
const { url, state, codeVerifier } = await bouncer.createAuthorizationUrl({ redirectUri });
// ...keep state + codeVerifier somewhere only this browser can present, redirect to url, then:
const auth = await bouncer.exchangeCode({ code, codeVerifier, redirectUri }); // PKCE + client assertion
const next = await bouncer.refresh({ refreshToken: auth.refreshToken! });     // single use: keep next
const { url: logoutUrl } = await bouncer.logout({ refreshToken: next.refreshToken });`;

export const TS_MANAGEMENT = `// The SDK gets an app token (client_credentials + client assertion), caches it until a
// minute before it expires, and replaces it once if Bouncer answers 401.

// As the app: full control of your app's organizations
const org = await bouncer.createOrg({ name: "Acme Corp", domains: ["acme.com"], auto_join_domains: true });

// Acting for a signed-in user (Bouncer-Act-Sub): their org roles and permissions apply,
// and an org they create makes them its admin
const mine = await bouncer.listOrgs({ actSub: user.sub });
await bouncer.createOrgInvitation(org.id, { email: "bob@partner.com", role_slug: "editor" }, { actSub: user.sub });

// The raw token, if you call /api/v1 yourself
const appToken = await bouncer.getAppToken(); // "bapp_...", valid 10 minutes`;

export const TS_NATIVE_CLIENT = `import { createServer } from "node:http";
import { BouncerClient } from "@bouncer/client";

// A native client of https://myapp.com: same origin, no originKey, nothing secret in the binary.
// The web app's policy must set nativeClients: true.
const cli = new BouncerClient({ origin: "https://myapp.com", offlineAccess: true });

// A) Desktop: RFC 8252 loopback redirect on any free port
const server = createServer();
await new Promise<void>((r) => server.listen(0, "127.0.0.1", r));
const redirectUri = \`http://127.0.0.1:\${(server.address() as { port: number }).port}/callback\`;
const { url, state, codeVerifier } = await cli.createAuthorizationUrl({ redirectUri });
console.log("Open in browser:", url);
// On GET /callback: check state, then
// const auth = await cli.exchangeCode({ code, codeVerifier, redirectUri });

// B) Headless / SSH: RFC 8628 device flow
const device = await cli.startDeviceLogin();
console.log(\`Visit \${device.verification_uri} and enter \${device.user_code}\`);
const auth = await cli.pollDeviceLogin({ deviceCode: device.device_code, intervalSec: device.interval });
console.log(auth.user.sub, auth.claims.client_auth); // client_auth: "none"`;

// ---------------------------------------------------------------------------
// Go (packages/client-go)
// ---------------------------------------------------------------------------

export const GO_GENERATE_KEY = `pair, err := bouncer.GenerateOriginKeyPair("") // kid derived from the public key
if err != nil {
	log.Fatal(err)
}
fmt.Println(pair.Key.Seed) // bqs_... -> store as BOUNCER_ORIGIN_SEED (a secret)`;

export const GO_SERVE_WELL_KNOWN = `mux.Handle(bouncer.WellKnownPath, client.WellKnownHandler())`;

export const GO_WEB_APP = `package main

import (
	"log"
	"net/http"
	"os"

	bouncer "github.com/semistrict/bouncer/packages/client-go"
)

func main() {
	client, err := bouncer.New(bouncer.Options{
		Origin:      "https://myapp.com",
		OriginKey:   &bouncer.OriginKey{Seed: os.Getenv("BOUNCER_ORIGIN_SEED")},
		RedirectURI: "https://myapp.com/auth/callback",
		// Policy, sealed into /.well-known/bouncer.json
		Name:          "My App",
		Waitlist:      true,
		Admins:        []string{"alice@example.com"},
		OfflineAccess: true,
	})
	if err != nil {
		log.Fatal(err)
	}

	mux := http.NewServeMux()
	mux.Handle(bouncer.WellKnownPath, client.WellKnownHandler())

	mux.HandleFunc("/auth/login", func(w http.ResponseWriter, r *http.Request) {
		login, err := client.AuthorizationURL(bouncer.AuthURLOptions{})
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		setLoginCookie(w, login.State, login.CodeVerifier) // HttpOnly, SameSite=Lax
		http.Redirect(w, r, login.URL, http.StatusFound)
	})

	mux.HandleFunc("/auth/callback", func(w http.ResponseWriter, r *http.Request) {
		state, verifier := readLoginCookie(r)
		if r.FormValue("state") != state {
			http.Error(w, "invalid state", http.StatusBadRequest)
			return
		}
		// PKCE + signed client assertion; verifies the ML-DSA-65 id_token
		auth, err := client.ExchangeCode(r.Context(), bouncer.ExchangeCodeParams{
			Code:         r.FormValue("code"),
			CodeVerifier: verifier,
		})
		if err != nil {
			http.Error(w, err.Error(), http.StatusUnauthorized)
			return
		}
		startSession(w, auth.User.Sub, auth.User.Role, auth.RefreshToken)
		http.Redirect(w, r, "/", http.StatusFound)
	})

	log.Fatal(http.ListenAndServe(":8080", mux))
}`;

export const GO_MANAGEMENT = `// App token (client_credentials + client assertion) is fetched and cached for you.
org, err := client.CreateOrg(ctx, bouncer.CreateOrgParams{Name: "Acme Corp"},
	bouncer.ActingUser(auth.User.Sub)) // acting for the user: they become the org's admin
if err != nil {
	log.Fatal(err)
}
members, err := client.ListOrgMembers(ctx, org.ID) // as the app itself
token, err := client.AppToken(ctx)                   // "bapp_...", if you call /api/v1 yourself`;

export const GO_NATIVE_CLI = `package main

import (
	"context"
	"fmt"
	"log"

	bouncer "github.com/semistrict/bouncer/packages/client-go"
)

func main() {
	// A native client of https://myapp.com (its policy sets NativeClients: true). No OriginKey.
	client, err := bouncer.New(bouncer.Options{
		Origin:        "https://myapp.com",
		OfflineAccess: true,
	})
	if err != nil {
		log.Fatal(err)
	}
	ctx := context.Background()

	// Loopback redirect on an ephemeral 127.0.0.1 port, PKCE only:
	auth, err := client.LoginCLI(ctx, func(url string) {
		fmt.Println("Open in browser:", url)
	})
	// Or the device flow for SSH / headless terminals:
	// auth, err := client.LoginDevice(ctx, func(d bouncer.DeviceAuth) {
	// 	fmt.Printf("Visit %s and enter %s\\n", d.VerificationURI, d.UserCode)
	// })
	if err != nil {
		log.Fatal(err)
	}
	fmt.Printf("sub=%s role=%s client_auth=%s\\n", auth.User.Sub, auth.User.Role, auth.Claims.ClientAuth)

	// Rotate the refresh token later (always store the new one):
	next, err := client.Refresh(ctx, auth.RefreshToken)
	if err != nil {
		log.Fatal(err)
	}
	fmt.Println("refreshed:", next.User.Sub)
}`;

// ---------------------------------------------------------------------------
// Rust (packages/client-rust, crate bouncer-client)
// ---------------------------------------------------------------------------

export const RUST_GENERATE_KEY = `let key = bouncer_client::OriginKeyConfig::generate();
println!("{}", key.seed); // bqs_... -> store as BOUNCER_ORIGIN_SEED (a secret)`;

export const RUST_SERVE_WELL_KNOWN = `// axum: Router::new().route(WELL_KNOWN_PATH, get(bouncer_json)).with_state(bouncer)
async fn bouncer_json(State(bouncer): State<Arc<BouncerClient>>) -> Result<impl IntoResponse, (StatusCode, String)> {
    let doc = bouncer.well_known_bouncer_json().await.map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    Ok((WELL_KNOWN_RESPONSE_HEADERS, Json(doc)))
}`;

export const RUST_WEB_APP = `use bouncer_client::{
    AuthUrlOptions, BouncerClient, BouncerOptions, CreateOrgParams, ExchangeCodeOptions, OriginKeyConfig,
};

let bouncer = BouncerClient::new(BouncerOptions {
    origin: "https://myapp.com".into(),
    origin_key: Some(OriginKeyConfig { seed: std::env::var("BOUNCER_ORIGIN_SEED")?, kid: None }),
    redirect_uri: Some("https://myapp.com/auth/callback".into()),
    // Policy, sealed into /.well-known/bouncer.json
    name: Some("My App".into()),
    waitlist: true,
    admins: vec!["alice@example.com".into()],
    offline_access: true,
    ..Default::default()
})?;

// Login: keep state + code_verifier in an HttpOnly cookie, redirect to login.url
let login = bouncer.authorization_url(AuthUrlOptions::default())?;

// Callback: PKCE + signed client assertion; verifies the ML-DSA-65 id_token
let auth = bouncer.exchange_code(&code, &login.code_verifier, ExchangeCodeOptions::default()).await?;
println!("sub={} app_role={} admin={}", auth.user.sub, auth.user.app_role, auth.user.is_admin);

// Management API with the cached app token, acting for the signed-in user
let org = bouncer
    .management(Some(&auth.user.sub))
    .create_org(&CreateOrgParams { name: "Acme Corp".into(), ..Default::default() })
    .await?;
let members = bouncer.management(None).list_org_members(&org.organization.id).await?; // as the app`;

export const RUST_NATIVE_CLI = `use bouncer_client::{BouncerClient, BouncerOptions};

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    // A native client of https://myapp.com (its policy sets native_clients: true). No origin_key.
    let client = BouncerClient::new(BouncerOptions {
        origin: "https://myapp.com".into(),
        offline_access: true,
        ..Default::default()
    })?;

    // Loopback redirect on an ephemeral 127.0.0.1 port, PKCE only:
    let auth = client.login_cli(|url| println!("Open in browser: {url}")).await?;
    // Or the device flow for SSH / headless terminals:
    // let auth = client.login_device(|d| println!("Visit {} and enter {}", d.verification_uri, d.user_code)).await?;
    println!("sub={} role={}", auth.user.sub, auth.user.role);

    if let Some(rt) = auth.refresh_token.as_deref() {
        let next = client.refresh(rt).await?; // always store next.refresh_token
        println!("refreshed sub={}", next.user.sub);
    }
    Ok(())
}`;

// ---------------------------------------------------------------------------
// Raw protocol (no SDK)
// ---------------------------------------------------------------------------

export const WELL_KNOWN_EXAMPLE = `GET https://myapp.com/.well-known/bouncer.json
200 OK
Content-Type: application/json
Cache-Control: public, max-age=300

{
  "origin": "https://myapp.com",
  "keys": [
    { "kid": "pq_AbCdEf123456", "alg": "ML-DSA-65", "use": "sig", "public_key": "<base64url, 1952 bytes>" }
  ],
  "policy": {
    "alg": "ML-KEM-768+A256GCM",
    "kid": "<kid of Bouncer's ML-KEM-768 key>",
    "ek": "<base64url ML-KEM-768 ciphertext, 1088 bytes>",
    "iv": "<base64url, 12 bytes>",
    "ct": "<base64url AES-256-GCM ciphertext + 16-byte tag>"
  }
}`;

export const POLICY_PLAINTEXT_EXAMPLE = `{
  "v": 1,
  "name": "My App",
  "waitlist": true,
  "waitlist_mode": "bouncer",
  "admins": ["owner@example.com"],
  "allowed_domains": ["example.com"],
  "orgs": true,
  "default_role": "member",
  "multiple_roles": false,
  "roles": { "editor": ["docs:write"] },
  "request_name": false,
  "request_username": false,
  "min_age": 18,
  "native_clients": true,
  "access_token_format": "opaque"
}`;

export function sealSteps(issuer: string): string {
  const base = issuer.replace(/\/+$/, "");
  return `# Bouncer's encryption key: the "use": "enc" entry of GET ${base}/.well-known/jwks.json
{ "kty": "AKP", "alg": "ML-KEM-768", "use": "enc", "kid": "kem_...", "pub": "<base64url, 1184 bytes>" }

# Seal policy JSON P for origin O (e.g. "https://myapp.com"):
1. (ek, ss) = ML-KEM-768.Encaps(pub)                                      # FIPS 203
2. key = HKDF-SHA256(ikm = ss, salt = "" (empty), info = "bouncer-policy-v1:" || O, L = 32)
3. iv  = 12 random bytes
   ct  = AES-256-GCM.Seal(key, iv, plaintext = UTF-8(P), aad = UTF-8(O))  # ct includes the tag
4. policy = { "alg": "ML-KEM-768+A256GCM", "kid": <enc key kid>, "ek", "iv", "ct" }  # base64url, no padding

# Re-seal whenever the JWKS "enc" kid changes (Bouncer keeps retired keys, so old seals keep working meanwhile).`;
}

export function clientAssertionSpec(issuer: string): string {
  const base = issuer.replace(/\/+$/, "");
  return `# RFC 7523 client assertion: a fresh one per token request, signed with a key from bouncer.json
header  = { "alg": "ML-DSA-65", "typ": "JWT", "kid": "pq_AbCdEf123456" }
payload = {
  "iss": "https://myapp.com",
  "sub": "https://myapp.com",
  "aud": "${base}/oauth/token",
  "iat": <now>,
  "exp": <now + 60>,             # at most 120 s after iat
  "jti": "<random>"
}
client_assertion = b64url(header) + "." + b64url(payload) + "." + b64url(ML-DSA-65.Sign(sk, ascii(b64url(header) + "." + b64url(payload))))
# FIPS 204 ML-DSA-65, empty context, 3309-byte signature`;
}

export function tokenRequests(issuer: string): string {
  const base = issuer.replace(/\/+$/, "");
  return `# Every web-app token request carries these three parameters:
client_id=https://myapp.com
client_assertion_type=urn:ietf:params:oauth:client-assertion-type:jwt-bearer
client_assertion=<compact JWS above>

# 1. Authorize (browser redirect; PKCE S256 required)
GET ${base}/oauth/authorize?response_type=code
  &client_id=https://myapp.com
  &redirect_uri=https://myapp.com/auth/callback       # same origin as client_id
  &scope=openid offline_access                        # or just openid
  &state=<random>
  &code_challenge=<b64url(SHA-256(code_verifier))>&code_challenge_method=S256
  [&organization_id=org_...] [&prompt=login] [&login_hint=...] [&max_age=...]

# 2. Code exchange (application/x-www-form-urlencoded)
POST ${base}/oauth/token
grant_type=authorization_code&code=...&redirect_uri=...&code_verifier=...
  &client_id=...&client_assertion_type=...&client_assertion=...

# 3. Refresh (single-use, rotating; same client authentication as the original exchange)
POST ${base}/oauth/token
grant_type=refresh_token&refresh_token=...[&organization_id=org_...]
  &client_id=...&client_assertion_type=...&client_assertion=...

# 4. App token for the management API
POST ${base}/oauth/token
grant_type=client_credentials&client_id=...&client_assertion_type=...&client_assertion=...
-> { "access_token": "bapp_...", "token_type": "Bearer", "expires_in": 600 }`;
}

export function nativeClientRequests(issuer: string): string {
  const base = issuer.replace(/\/+$/, "");
  return `# Native clients (policy native_clients: true): client_id is still the app's https origin,
# there is no client assertion, and tokens carry "client_auth": "none".

# Loopback (RFC 8252): any port on 127.0.0.1 or localhost
GET ${base}/oauth/authorize?response_type=code&client_id=https://myapp.com
  &redirect_uri=http://127.0.0.1:54321/callback&scope=openid offline_access
  &state=...&code_challenge=...&code_challenge_method=S256
POST ${base}/oauth/token
grant_type=authorization_code&code=...&redirect_uri=http://127.0.0.1:54321/callback
  &code_verifier=...&client_id=https://myapp.com

# Device flow (RFC 8628)
POST ${base}/oauth/device_authorization
client_id=https://myapp.com&scope=openid offline_access   # optional: &organization_id=org_...
-> { "device_code", "user_code": "ABCD-2345", "verification_uri": "${base}/device",
     "verification_uri_complete", "expires_in": 600, "interval": 2 }
POST ${base}/oauth/token     # every interval seconds
grant_type=urn:ietf:params:oauth:grant-type:device_code&device_code=...&client_id=https://myapp.com
# keep polling on authorization_pending; stop on waitlist_pending, access_denied, expired_token`;
}

export function managementRequests(issuer: string): string {
  const base = issuer.replace(/\/+$/, "");
  return `# As the app (full control of its organizations)
GET ${base}/api/v1/orgs
Authorization: Bearer bapp_...

# Acting for one user: their org roles and permissions apply
POST ${base}/api/v1/orgs
Authorization: Bearer bapp_...
Bouncer-Act-Sub: usr_...            # the user's sub as issued to your app
Content-Type: application/json

{ "name": "Acme Corp" }             # the acting user becomes the org's admin

# Errors: { "error": "<code>", "error_description": "..." }`;
}

export const MANAGEMENT_ERRORS: { code: string; status: string; description: string }[] = [
  {
    code: "unauthorized",
    status: "401",
    description:
      "Missing, expired or invalid app token, or the key that signed its assertion is no longer in bouncer.json. Get a new app token (the SDKs retry once).",
  },
  {
    code: "invalid_act_sub",
    status: "403",
    description: "Bouncer-Act-Sub names a sub Bouncer never issued to this app.",
  },
  {
    code: "forbidden",
    status: "403",
    description:
      "The acting user lacks the permission (e.g. org:members:manage), is waitlisted or denied, or the change needs the app itself or an app admin.",
  },
  { code: "not_found", status: "404", description: "No such org, member, role, invitation or client in this app." },
  {
    code: "invalid_request",
    status: "400",
    description: "Malformed body or parameter (see error_description).",
  },
  {
    code: "invalid_role",
    status: "400",
    description: "Role slug is neither in the policy's roles nor an org custom role.",
  },
  {
    code: "multiple_roles_disabled",
    status: "400",
    description: "More than one role given while the policy has multiple_roles: false.",
  },
  { code: "rate_limit_exceeded", status: "429", description: "Too many requests; honor Retry-After." },
];
