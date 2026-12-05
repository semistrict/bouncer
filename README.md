# Bouncer

Passwordless email magic-link & OpenID Connect 1.0 identity provider deployed at **`https://bouncer.semistrict.com`**.

- **Zero registration, zero client secrets**: Identify your app or CLI by its origin URL (`https://myapp.com` or `http://127.0.0.1`).
- **Anonymous pairwise IDs**: Apps never receive user email addresses — only a deterministic, app-isolated `sub` (`usr_...`), `role`, `roles`, `permissions`, and optional `org_id` / `org_name`.
- **Post-Quantum by default (NIST FIPS 204 `ML-DSA-65`)**: Every `id_token`, RFC 8707 `at+jwt` access token, JWKS (`kty: "AKP"`), and headless `Bouncer-PQ` origin proof uses NIST FIPS 204 `ML-DSA-65` across the server and TypeScript, Go, and Rust SDKs.
- **Cryptographic waitlist, admins & RBAC**: Declare `waitlist`, `admins`, `orgs`, `defaultRole`, `multipleRoles`, and `roles` in client code. Admin emails are sent as origin-salted SHA-256 hashes inside `bouncer_policy`, and Bouncer signs the resulting `policy_hash` into every `ML-DSA-65` `id_token`. Clients verify `policy_hash` automatically during exchange/refresh.
- **Multi-tenant Organizations**: Bearer-authenticated REST API (`/api/v1/orgs`, `/members`, `/roles`, `/invitations`) with org-scoped custom roles (`org-*`), email invitations (`/invite`), JIT domain auto-join, built-in `/authorize` Organization Picker, and refresh-token org switching.
- **Offline access & CLIs**: Rotating 30-day refresh tokens (`offline_access`), RFC 8252 localhost loopback (`http://127.0.0.1` with any ephemeral port), and RFC 8628 Device Code Flow (`/oauth/device_authorization` + `/device`).
- **Multi-language SDKs**: TypeScript (`packages/client`), Go (`packages/client-go`), Rust (`packages/client-rust`), and runnable CLI examples (`examples/cli-ts`, `packages/client-go/examples/cli`, `packages/client-rust/examples/cli.rs`).

## Architecture

`apps/bouncer` runs on TanStack Start + SQLite-backed Durable Objects managed with **Drizzle ORM** (`drizzle-orm/durable-sqlite`) and **`drizzle-kit`** migrations, communicating exclusively via **Workers RPC**:

- **`RegistryDO`** (`global`): Post-Quantum `ML-DSA-65` signing keys, verified origin claims & replay nonces, app & user directories, pending pre-invites, token routing indexes, and short-lived OAuth/magic-link records.
- **`AppDO`** (per `appId`): App configuration and `memberRefs` pointers referencing each member's shared `MembershipDO`.
- **`UserDO`** (per `userId`): Global user profile, sessions, rotating refresh tokens, and `appRefs` pointers referencing each app's shared `MembershipDO`.
- **`OrgDO`** (per `orgId`): Organization settings, JIT auto-join domains, org-scoped custom roles (`org-*`), email invitations, and `memberRefs` pointers to each member's shared `MembershipDO`.
- **`MembershipDO`** (per `${appId}:${email}` and `${appId}:org:${orgId}:${email}`): Atomic single source of truth for app waitlist status and org memberships (roles, active/inactive status, custom attributes).

## Monorepo Layout

- `apps/bouncer` — Web app, OIDC endpoints, multi-page `/docs/*`, and Durable Objects (`@bouncer/web`)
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
