# Procedural avatars

Bouncer gives every user a cute, deterministic, procedurally generated avatar in each app.
No third-party avatar service, no uploads. Apps can tune the generator, but only through a few
structured fields. The avatar reaches the app as claims and as `user.avatar` in `@bouncer/client`.

## Privacy model

- An app only ever sees a pairwise `sub`. The avatar must not let two apps link one user.
- The seed is the base64url encoding of the first 16 bytes of
  `HMAC-SHA256(pairwiseSecret, "avatar:v1:" + sub + ":" + variant)`. That is 22 characters, and
  the last one carries 4 zero pad bits, so it is always one of `A`, `Q`, `g` or `w`. Parsers
  reject a non-canonical seed, so each renderer input has exactly one URL.
  - `sub` is the pairwise sub of the app the grant is for (`ensureAppPairwiseSub`, or the
    temporary account's), so the seed differs for every app.
  - The key means a seed cannot be computed from a `sub`, and a `sub` cannot be recovered from
    a seed or a URL. Other users of the app see the avatar URL without learning the sub.
- `variant` is the user's per-app pick (0 by default). It lives on the user's app-level
  membership row, beside the per-app username, so a choice in one app reveals nothing to
  another.
- The rendered SVG is a pure function of `(style, shape, palette, seed)`. The served URL holds
  only those values: no sub, email, user id or app id.

## App configuration (sealed policy)

There is a new top-level policy field `avatar`. It is separate from `appearance`, which
reskins the consent screen and so applies only to verified public apps. Avatar config carries
no phishing risk, so every app may set it.

```jsonc
"avatar": {
  "style": "critter",              // default style: "critter" | "pixel" | "bubbles" (default "critter")
  "styles": ["critter", "pixel"],  // styles users may pick from; must include style (default [style])
  "palette": ["#ff8fab", "#ffd166", "#06d6a0"], // 2..8 distinct #rrggbb (default: Bouncer pastels)
  "shape": "circle"                // "circle" | "squircle" | "square" | "none" (none = transparent)
}
```

- The server parses it in `lib/avatar.ts`, called from `parseAppPolicy`. Colors are lowercased
  before the distinctness check. Errors name the field and the rule, never the rejected value.
- The SDK takes camelCase `avatar: { style, styles, palette, shape }` in `BouncerConfig` and
  normalizes it into the policy plaintext with the same rules.

## Generator (shared code)

`packages/client/src/avatar.ts` is pure, synchronous and dependency-free:

- `renderAvatarSvg(spec, { size?, title? }): string` (default size 64; `title` is XML-escaped)
- `avatarColor(spec): string`, the main color
- `avatarUrl(issuer, spec)` / `avatarPath` / `parseAvatarPath`, to build and strictly parse the
  URL form
- `parseAvatarSpec`, the constants, and their validation

A palette must hold 2–8 distinct lowercase colors everywhere: in the policy, in URLs and in
specs. The figure and the plate therefore always come from two different palette entries, by
index, with no retry loop.

PRNG: sfc32 seeded from the seed's 16 bytes. Each style draws from it in a fixed order. Every
attribute in the output is a number, a validated `#rrggbb` color, an escaped title or a literal
from the code, so nothing can be injected. The output contains no scripts, no external
references and no `style` elements. Clip ids include the shape and the seed, so several avatars
inlined in one page never collide.

Styles:
- `critter`: a round blob creature. Body and plate (a tint) come from different palette
  entries. It varies eyes, mouth, blush, a top feature (ears, antenna, sprout, horns) and the
  body's proportions.
- `pixel`: an 8×8 horizontally mirrored sprite with eyes.
- `bubbles`: one big bubble with smaller ones clustered around its rim.

`apps/bouncer` imports `@bouncer/client/avatar`. It resolves to `packages/client/src/avatar.ts`
through a Vite and Vitest alias plus a tsconfig `paths` entry, the same mechanism as the
existing `@` alias. That works on a clean checkout, in dev, in e2e and in CI without building
the SDK first, and edits are picked up live. The SDK's published `./avatar` export points at
`dist` as usual.

## Claims

The avatar is on every user token and userinfo response. Agents (client_credentials) never
get it.

- `picture` (standard OIDC): `${issuer}/avatar/v1/{style}/{shape}/{palette}/{seed}.svg`, where
  `palette` is the hex colors without `#`, joined by `.`.
- `avatar`: `{ "v": 1, "style", "shape", "palette": ["#rrggbb", ...], "seed", "color" }`

One server helper, `avatarClaims({ policy, sub, choice, pairwiseSecret, issuer })`, builds the
pair. Every writer of user claims calls it:
- `mintTokens`: the id_token and access-token claims, which become JWT access tokens and the
  stored claims that opaque-token introspection returns. This covers code exchange, refresh
  and device grants.
- `mintTemporaryGrantTokens`: provisioning and refresh of temporary accounts, with the default
  choice. Temporary accounts never see the consent picker.
- `mintImpersonatedTokens` and live impersonation evaluation (`ImpersonatedClaims`): the
  target's sub and the target's choice. The user path already reads the target's membership.
  The org path reads it once more, and only when impersonating, which is rare.
- `resolveUserInfoFromAccessToken`: regular, temporary and impersonated users, as above.
- `claims_supported` gains `picture` and `avatar`.

Resolving the choice:
- `MembershipRecord` gains `avatarStyle` and `avatarVariant`.
- `evaluateAccess` returns `avatarChoice` from the membership record that the MembershipDO
  decision already carries, so mint and userinfo add no Durable Object call.
- The style is the user's pick if the app still allows it, else the app's default style. The
  variant is the user's pick, or 0.

Org member listings do not carry avatars in v1. App and org memberships live in different
objects, and the roster would need the choice mirrored into AppDO under the existing
disclosure rule. This is tracked as follow-up work. Multiplayer apps get each peer's avatar
from that peer's own session.

## Serving `/avatar/v1/...svg`

A GET route parses the path with `parseAvatarPath` (enum style and shape, 2–8 distinct
lowercase hex colors, a canonical seed) and returns 404 for anything else. It answers with:
- `Content-Type: image/svg+xml`
- `Content-Security-Policy: default-src 'none'; sandbox`
- `X-Content-Type-Options: nosniff`
- `Cache-Control: public, max-age=31536000, immutable`
- `Access-Control-Allow-Origin: *`
- `Cross-Origin-Resource-Policy: cross-origin`

It sets no cookies and never reads any. Rendering is a pure, cheap string build, so there is no
storage and no lookup.

## User choice (on the consent screen)

Bouncer shows its consent screen on every web sign-in, so that screen is where the user picks:
- It shows "Your avatar in <App>" with the current avatar and a few candidates (variants and
  the allowed styles), plus a "Shuffle" button that loads more.
- The first candidates are built inside `getAuthorizeContextFn` from its own `activeUser` and
  resolved client, with none while no account is active (signed out, the account picker, or a
  forced reauth). "Shuffle" (`getAvatarCandidatesFn`) and approval require the explicit account
  id the page shows. They resolve it with `requireAppAccount` and the target app with
  `resolveOidcClient` (with the resource), exactly as approval already does.
- Previews compute the sub read-only (`getAppPairwiseSub`) and write nothing.
- The pick (`avatar_style`, `avatar_variant`) is posted with the consent form. After access is
  established, `approveAuthorizeFn` validates it (an allowed style; an integer variant in
  `[0, 2^31)`) and stores it on that account's membership in the target app, as it does for the
  username. The code it then issues mints tokens that already carry the new avatar.
- To offer "Change avatar", an app sends the user through sign-in again. There is no separate
  page, no stale tokens, and no second place to bind account and app.
- Device consent shows no picker in v1. Device grants carry the saved choice.

## SDK surface (`@bouncer/client` minor bump)

- Raw types:
  - `BouncerIdTokenClaims`, `BouncerAccessTokenClaims` and `UserInfoResponse` gain optional
    `picture?: string` and `avatar?: BouncerAvatarClaim`, where
    `BouncerAvatarClaim = { v: 1, style, shape, palette, seed, color }`.
  - Introspection's active type inherits them.
- `BouncerUser.avatar?: BouncerAvatar = { url, color, style, shape, palette, seed }` is plain
  JSON. `claimsToUser` builds it only from an `avatar` claim with `v === 1` and a valid v1 spec
  (`parseAvatarSpec`), taking `url` from `picture`. An unknown version leaves `avatar` unset, so
  this SDK version never rebuilds or redraws a future-version avatar with the v1 renderer.
- Session cookies (4096-byte limit): the web SDK seals the avatar's spec only (style, shape,
  palette, seed) and rebuilds `url` and `color` from the issuer when it reads a session.
  - If the compact avatar would still push the regular or impersonation cookie over the limit,
    the SDK seals the session without it (`user.avatar` is then unset in that session).
  - A session that is oversized on its own keeps today's `session_too_large` error.
  - Tests cover a session just under the limit and an 8-color palette.
- `renderAvatarSvg`, `avatarColor`, `avatarUrl`, `parseAvatarSpec` and the types are exported
  from `@bouncer/client` and from the new subpath `@bouncer/client/avatar` (browser-light, no
  post-quantum dependency).
- Config `avatar`, as above.
- Docs: the TypeScript and OIDC docs pages, `docs-snippets.ts` and `docs/app-protocol.md`.

## Tests

- Generator:
  - golden hashes for fixed specs
  - every style and shape renders with no injection surface
  - a 2-color palette still separates figure and plate
  - the title is escaped
  - invalid specs (duplicate colors, non-canonical seeds) are rejected
- Seed: a frozen test vector, different subs and variants give different seeds, and the output
  is canonical.
- Config parsing on both server and SDK: defaults, rejections, and the
  `styles`-includes-`style` rule.
- Claims: present in the id_token, JWT access token, introspection and userinfo for regular,
  temporary and impersonated users, and absent for agents.
- Route: the `picture` URL serves the same SVG as `renderAvatarSvg`, strict 404s, and the
  headers.
- Consent: a pick is stored on approval for the chosen account and target app, and the minted
  tokens carry it.
- e2e: sign in to the example app, the avatar claim is present, and picking another avatar on
  consent changes it.
