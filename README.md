# Bouncer

Passwordless email magic-link & OpenID Connect 1.0 identity provider deployed at **`https://bouncer.semistrict.com`**.

- **Zero registration, zero client secrets**: Identify your app or CLI by its origin URL (`https://myapp.com` or `http://127.0.0.1`).
- **Anonymous pairwise IDs**: Apps never receive user email addresses — only a deterministic, app-isolated `sub` (`usr_...`), `role`, `roles`, `permissions`, and optional `org_id` / `org_name`.
- **Post-Quantum by default (NIST FIPS 204 `ML-DSA-65`)**: Every `id_token`, RFC 8707 `at+jwt` access token, JWKS (`kty: "AKP"`), and headless `Bouncer-PQ` origin proof uses NIST FIPS 204 `ML-DSA-65` across the server and TypeScript, Go, and Rust SDKs.
- **Small opaque access tokens**: Access tokens are ~47-character `bat_...` strings by default, not ~4.6KB ML-DSA JWTs, so they fit in cookies and headers. Resource servers check them with RFC 7662 introspection (`POST /oauth/introspect`), answered from Cloudflare KV; revocation takes effect within about a minute. A resource server can opt out to `at+jwt` with `bouncer.access_token_format: "jwt"` in its RFC 9728 metadata.
- **Cryptographic waitlist, admins & RBAC**: Declare `waitlist`, `admins`, `orgs`, `defaultRole`, `multipleRoles`, and `roles` in client code. The client registers this config once with `POST /oauth/config` (admin emails travel only in that HTTPS body, never in URLs) and gets an opaque `config_id`; Bouncer signs `config_id` into every `ML-DSA-65` `id_token`, and clients verify it automatically during exchange/refresh.
- **Multi-tenant Organizations**: Bearer-authenticated REST API (`/api/v1/orgs`, `/members`, `/roles`, `/invitations`) with org-scoped custom roles (`org-*`), email invitations (`/invite`), JIT domain auto-join, built-in `/authorize` Organization Picker, and refresh-token org switching.
- **Offline access & CLIs**: Rotating 30-day refresh tokens (`offline_access`), RFC 8252 localhost loopback (`http://127.0.0.1` with any ephemeral port), and RFC 8628 Device Code Flow (`/oauth/device_authorization` + `/device`).
- **Multi-language SDKs**: TypeScript (`packages/client`), Go (`packages/client-go`), Rust (`packages/client-rust`), and runnable CLI examples (`examples/cli-ts`, `packages/client-go/examples/cli`, `packages/client-rust/examples/cli.rs`).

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

- **`RegistryDO`** (`global`): Post-Quantum `ML-DSA-65` signing keys, verified origin claims & replay nonces, app & user directories, pending pre-invites, token routing indexes, and short-lived OAuth/magic-link records.
- **`AppDO`** (per `appId`): App configuration and `memberRefs` pointers referencing each member's shared `MembershipDO`.
- **`UserDO`** (per `userId`): Global user profile, sessions, rotating refresh tokens, and `appRefs` pointers referencing each app's shared `MembershipDO`.
- **`OrgDO`** (per `orgId`): Organization settings, JIT auto-join domains, org-scoped custom roles (`org-*`), email invitations, and `memberRefs` pointers to each member's shared `MembershipDO`.
- **`MembershipDO`** (per `${appId}:${email}` and `${appId}:org:${orgId}:${email}`): Atomic single source of truth for app waitlist status and org memberships (roles, active/inactive status, custom attributes).

## Monorepo Layout

- `apps/bouncer` — Web app, OIDC endpoints, multi-page `/docs/*`, the `/npm/` package registry, and Durable Objects (`@bouncer/web`)
- `packages/client` — TypeScript SDK (`@bouncer/client`) with `ML-DSA-65` token verification & `Bouncer-PQ` origin auth
- `packages/client-go` — Zero-dependency Go 1.27 stdlib (`crypto/mldsa`) client & CLI example
- `packages/client-rust` — Pure-Rust `bouncer-client` crate (`fips204` `ML-DSA-65`) & CLI example
- `examples/cli-ts` — Runnable TypeScript CLI example (loopback + `--device` + `--refresh`)
- `e2e/` — Playwright end-to-end test suite

## Development & Verification

```bash
pnpm install
pnpm typecheck
pnpm test
pnpm test:e2e
pnpm run deploy

# Go client tests
cd packages/client-go && go test ./...

# Rust client tests
cd packages/client-rust && cargo test
```

## License

BSD 3-Clause. See [LICENSE](LICENSE).
