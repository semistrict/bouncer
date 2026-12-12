# Bouncer

Passwordless email magic-link & OpenID Connect 1.0 identity provider deployed at **`https://bouncer.semistrict.com`**.

- **Zero registration, zero client secrets**: An app is its https origin (`https://myapp.com`), which is also its `client_id`. It publishes `/.well-known/bouncer.json`: its NIST FIPS 204 `ML-DSA-65` public key and its policy sealed to Bouncer's FIPS 203 `ML-KEM-768` key, so only Bouncer can read it (admin emails stay private). The SDKs build and serve the document; the app's only secret is its origin key's seed. The full contract is [`docs/app-protocol.md`](docs/app-protocol.md).
- **Anonymous pairwise IDs**: Apps never receive user email addresses — only a deterministic, app-isolated `sub` (`usr_...`), `app_role`, `role`, `roles`, `permissions`, and optional `org_id` / `org_name`.
- **Post-Quantum by default**: Every `id_token`, RFC 8707 `at+jwt` access token and JWKS key (`kty: "AKP"`) is `ML-DSA-65`, and web apps authenticate each token request with an RFC 7523 client assertion signed with their `ML-DSA-65` origin key.
- **Small opaque access tokens**: Access tokens are ~47-character `bat_...` strings by default, not ~4.6KB ML-DSA JWTs, so they fit in cookies and headers. Resource servers check them with the SDKs' `verifyAccessToken`, which calls RFC 7662 introspection (`POST /oauth/introspect`) as the resource's own app (its app token), answered from Cloudflare KV; revocation takes effect within about a minute. A resource server can opt out to `at+jwt` with `access_token_format: "jwt"` in its policy (`accessTokenFormat` in the SDKs).
- **Private waitlist, admins & RBAC**: Declare `privacyPolicyUri` (linked on the consent screens), `waitlist`, `admins`, `orgs`, `defaultRole`, `multipleRoles`, `roles`, `requestName`, `requestUsername`, `minAge` and `nativeClients` in client code; the SDK seals them into `bouncer.json`, and Bouncer reads them only from there. In Superadmin, Rules can admit an exact verified email domain to one app and assign a role in an existing organization. The separate global bypass skips every app's waitlist for listed emails and domains.
- **Management API**: The app trades a client assertion for a 10-minute app token (`client_credentials`) and manages organizations, members, custom roles (`org-*`), invitations and static OAuth clients under `/api/v1`, as itself or acting for one of its users (`Bouncer-Act-Sub`). Plus an organization per work email domain (its first user is its admin; the domain stays private), JIT domain auto-join, a built-in Organization Picker (on `/authorize` and `/device`), and refresh-token org switching.
- **Offline access & CLIs**: Rotating 30-day refresh tokens (`offline_access`). CLIs and desktop apps are public native clients of their web app (same origin as `client_id`, `native_clients: true`, no secret in the binary) using an RFC 8252 loopback redirect or the RFC 8628 Device Code Flow.
- **TypeScript SDK**: `@bouncer/client` (`packages/client`) and a runnable CLI example (`examples/cli-ts`). Other languages use the raw protocol in `docs/app-protocol.md`.

## Using `@bouncer/client` from another project

The TypeScript SDK is published to Bouncer's own read-only npm registry at `https://bouncer.semistrict.com/npm/` (not npmjs.org, where the `@bouncer` scope belongs to someone else). Commit an `.npmrc` that maps the scope, then depend on a normal semver range:

```sh
# commit .npmrc so every checkout and CI resolves @bouncer/* here
printf '\n@bouncer:registry=https://bouncer.semistrict.com/npm/\n' >> .npmrc &&
  pnpm add @bouncer/client
```

No credentials are needed, so it installs the same way from any checkout, worktree or CI. Its one runtime dependency, `@noble/post-quantum`, still comes from npmjs.org. pnpm lockfiles record only the tarball integrity, so they keep resolving through the `.npmrc` mapping. If your project sets pnpm's `minimumReleaseAge`, new versions wait that long like any other package (or add `@bouncer/client` to `minimumReleaseAgeExclude`).

Never depend on `@bouncer/client` without the `.npmrc` line: npm would then look the name up on npmjs.org.

### Releasing a new version

1. Bump `version` in `packages/client/package.json` (published versions are immutable).
2. `pnpm --filter @bouncer/web npm:publish`: packs the client (its `prepack` builds `dist/`), writes the tarball to `apps/bouncer/public/npm/` and its metadata to `apps/bouncer/src/npm/published.json`.
3. Commit both, then `pnpm run deploy`. The version is live once the site is deployed.

`e2e/npm-registry.spec.ts` installs the published package into a stand-alone project (`e2e/fixtures/npm-consumer`) and typechecks and runs it against the dev server.

## Architecture

`apps/bouncer` runs on TanStack Start + SQLite-backed Durable Objects managed with **Drizzle ORM** (`drizzle-orm/durable-sqlite`) and **`drizzle-kit`** migrations, communicating exclusively via **Workers RPC**:

- **`RegistryDO`** (`global`): Post-Quantum `ML-DSA-65` signing and `ML-KEM-768` policy-encryption keys, app & user directories, signup rules, the global waitlist bypass list, pending pre-invites, OAuth clients, access tokens, the session routing index, and short-lived records looked up before a user is known (magic links, device codes, login transfers). Rate limiting uses Workers Rate Limiting bindings (`ratelimits` in `apps/bouncer/wrangler.jsonc`), not a Durable Object.
- **`AppDO`** (per `appId`): App record (origin, display name, owner) and `memberRefs` pointers referencing each member's shared `MembershipDO`.
- **`UserDO`** (per `userId`): Global user profile, sessions, authorization codes and rotating refresh tokens (both name their UserDO in a sealed segment, so redeeming them needs no global lookup), and `appRefs` pointers referencing each app's shared `MembershipDO`.
- **`OrgDO`** (per `orgId`): Organization settings, JIT auto-join domains, org-scoped custom roles (`org-*`), email invitations, and `memberRefs` pointers to each member's shared `MembershipDO`.
- **`MembershipDO`** (per `${appId}:${email}` and `${appId}:org:${orgId}:${email}`): Atomic single source of truth for app waitlist status and org memberships (roles, active/inactive status, custom attributes).

## Monorepo Layout

- `apps/bouncer` — Web app, OIDC endpoints, multi-page `/docs/*`, the `/npm/` package registry, and Durable Objects (`@bouncer/web`)
- `packages/client` — TypeScript SDK (`@bouncer/client`) with `ML-DSA-65` token verification and the well-known app protocol
- `examples/cli-ts` — Runnable TypeScript CLI example (loopback + `--device` + `--refresh`)
- `e2e/` — Playwright end-to-end test suite

## Development & Verification

The dev server and the e2e suite read `apps/bouncer/.dev.vars` (gitignored), which must set:

```bash
DEV_MODE=true
SUPERADMIN_EMAIL=you@example.com   # Bouncer's administrator; the e2e suite signs in as it
```

Production takes `SUPERADMIN_EMAIL` as a secret (`wrangler secret put SUPERADMIN_EMAIL`).

```bash
pnpm install
pnpm typecheck
pnpm test
pnpm test:e2e
pnpm run deploy
```

## License

BSD 3-Clause. See [LICENSE](LICENSE).
