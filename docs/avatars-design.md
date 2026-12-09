# Procedural avatars

Bouncer gives every user a cute, deterministic, procedurally generated avatar in each app.
No third-party avatar service, no uploads. Apps can tune the generator, but only through a few
structured fields. The avatar reaches the app as claims and as `user.avatar` in `@bouncer/client`.

## Privacy model

- An app only ever sees a pairwise `sub`. The avatar must not let two apps link one user.
- `seed = base64url(HMAC-SHA256(pairwiseSecret, "avatar:v1:" + sub + ":" + variant))[0..22]`
  (128 bits). `sub` is the app's pairwise sub (`ensureAppPairwiseSub`, or the temporary
  account's), so the seed differs for every app. The key means a seed cannot be computed from a
  `sub`, and a `sub` cannot be recovered from a seed or a URL. Other users of the app see the
  avatar URL without learning the sub.
- `variant` is the user's per-app pick (0 by default). It lives on the user's app membership
  row, beside the per-app username, so choosing an avatar in one app reveals nothing to another.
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
  "palette": ["#ff8fab", "#ffd166", "#06d6a0", "#4cc9f0", "#b388eb"], // 2..8 #rrggbb (default: Bouncer pastels)
  "shape": "circle"                // "circle" | "squircle" | "square" | "none" (none = transparent)
}
```

- The server parses it in `lib/avatar-config.ts`, called from `parseAppPolicy`. Errors name the
  field and the rule, never the rejected value, as `appearance` errors do.
- The SDK takes camelCase `avatar: { style, styles, palette, shape }` in `BouncerConfig` and
  normalizes it into the policy plaintext.
- Unknown keys are ignored, as elsewhere in v1 policies.

## Generator (shared code)

`packages/client/src/avatar.ts` is pure, synchronous and dependency-free:

- `renderAvatarSvg(spec, { size?, title? }): string` (default size 64; `title` is XML-escaped)
- `avatarColor(spec): string`, the main (body) color
- `avatarUrl(issuer, spec)` / `parseAvatarPath(path)`, to build and strictly parse the URL form
- the style, shape and palette constants, and their validation

PRNG: sfc32 seeded from the 16 bytes of the seed. Each style draws from it in a fixed order.
Every attribute in the output is a number, a validated `#rrggbb` color or a literal from the
code, so nothing can be injected. The output is `<svg xmlns viewBox="0 0 64 64">` and contains
no scripts, no external references and no `style` elements.

Styles:
- `critter`: a round blob creature. Body color and plate color come from the palette (never
  the same color). It varies eyes (dots, shiny ovals, happy arcs, sleepy, winks), mouth (smile,
  open, cat "w", "o", tongue), blush on or off, a top feature (none, cat ears, bunny ears,
  antenna, sprout, tiny horns) and a slight wobble of the body shape.
- `pixel`: an 8×8 horizontally mirrored sprite with two eye pixels guaranteed, in body and
  plate colors.
- `bubbles`: 3–5 overlapping soft circles in palette colors, clipped to the plate.

Shapes clip the plate to a circle, a squircle or a square. `none` drops the plate and leaves the
background transparent (cursors, pins).

`apps/bouncer` takes `@bouncer/client` as a `workspace:*` dependency and imports
`@bouncer/client/avatar`. The server, the URL endpoint and the SDK then render byte-identical
SVGs from one source. `pnpm run build` already builds the client first, and so does CI.

## Claims

The avatar is on every user token and userinfo response. Agents (client_credentials) never
get it.

- `picture` (standard OIDC): `${issuer}/avatar/v1/{style}/{shape}/{palette}/{seed}.svg`, where
  `palette` is the hex colors without `#`, joined by `.`.
- `avatar`: `{ "v": 1, "style", "shape", "palette": ["#rrggbb", ...], "seed", "color" }`

Where they are issued:
- `mintTokens`: id_token and access-token claims (JWT access tokens and the stored claims that
  opaque-token introspection returns).
- `resolveUserInfoFromAccessToken`: regular, temporary and impersonated users. An impersonated
  user gets the target's avatar, built from the target's sub and membership.
- Org member listings (`BouncerOrgMember.avatar`, null until the member has a sub).
- `claims_supported` gains `picture` and `avatar`.

Resolution (`lib/avatar.ts`, server):
`resolveAvatar({ policy, sub, membership }) -> AvatarClaim`. The style is the user's pick if
the app still allows it, else the app's default style. The variant is the user's pick or 0. The
palette and shape come from the app config, or Bouncer's defaults. Membership is already loaded
by `evaluateAccess`, whose decision carries the membership record, so this costs no extra
Durable Object call. Temporary accounts use variant 0 and the default style.

Size: about 230 bytes in each token, on top of ML-DSA signatures of about 4.4 KB.

## Serving `/avatar/v1/...svg`

A GET route parses the path strictly (enum style and shape, 2–8 hex colors, a 22-char base64url
seed) and returns 404 for anything else. It answers with:
- `Content-Type: image/svg+xml`
- `Content-Security-Policy: default-src 'none'; sandbox`
- `X-Content-Type-Options: nosniff`
- `Cache-Control: public, max-age=31536000, immutable`
- `Access-Control-Allow-Origin: *`
- `Cross-Origin-Resource-Policy: cross-origin`

It sets no cookies and never reads any. Rendering is a pure, cheap string build, so there is no
storage and no lookup.

## User choice

Membership gets two nullable columns, added by a MembershipDO migration: `avatar_style` and
`avatar_variant`.

- Page `/avatar?client_id=<client id>&return_to=<url>` needs a Bouncer session. It resolves the
  app the way authorize does and requires the user to already have an app membership (they have
  signed in to it). It shows the current avatar and a grid of candidates: the allowed styles ×
  random variants, plus a "Shuffle" button. Saving writes the membership.
- `return_to` must be on the app's own origin (or a registered redirect URI). Otherwise there is
  no return link.
- The consent screen shows "Your avatar in <App>" next to what the app receives. A "Change"
  link opens the picker in a dialog, so the authorize flow stays intact.
- New tokens carry the choice. Apps see it after their next refresh, or on the next userinfo
  call.
- SDK: `bouncer.avatarSettingsUrl({ returnTo })`.

## SDK surface (`@bouncer/client` minor bump)

- `BouncerUser.avatar?: BouncerAvatar`, where `BouncerAvatar = { url, color, style, shape,
  palette, seed }`. It is plain JSON, safe to broadcast in presence payloads. `claimsToUser`
  reads `avatar` and `picture` and drops malformed values.
- `renderAvatarSvg`, `avatarColor` and the types, from `@bouncer/client` and the new subpath
  `@bouncer/client/avatar` (browser-light, without the post-quantum dependency).
- Config `avatar`, as above. `avatarSettingsUrl`.
- Docs: the TypeScript and OIDC docs pages, `docs-snippets.ts` and `docs/app-protocol.md`.

## Tests

- Generator: deterministic output for fixed seeds (snapshot), every style and shape renders,
  a palette of exactly 2 colors still separates body from plate, and a `title` with `<&"` is
  escaped.
- Seed: different subs give different seeds, the same sub and variant are stable, and the
  variant changes the seed.
- Config parsing on both server and SDK: defaults, rejections and the `styles`-includes-`style`
  rule.
- Claims: present in id_token and userinfo, absent for agents. The `picture` URL round-trips
  through the route to the same SVG as `renderAvatarSvg`.
- Route: strict 404s and the headers.
- e2e: sign in to the example app, the avatar claim is present, and the picker changes it.
