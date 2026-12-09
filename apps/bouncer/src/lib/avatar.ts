/**
 * Per-app procedural avatars (docs/avatars-design.md): the `avatar` policy field, the user's
 * per-app pick, and the `picture` + `avatar` claims every user token and userinfo response carries.
 *
 * The drawing itself is the SDK's (`@bouncer/client/avatar`, shared from source), so the SVG Bouncer
 * serves at `picture` is byte-identical to what an app renders locally from `avatar`.
 */
import {
  AVATAR_SHAPES,
  AVATAR_STYLES,
  type AvatarShape,
  type AvatarSpec,
  type AvatarStyle,
  DEFAULT_AVATAR_PALETTE,
  MAX_AVATAR_PALETTE,
  MIN_AVATAR_PALETTE,
  avatarColor,
  avatarUrl,
  isAvatarPalette,
  parseAvatarPath,
  renderAvatarSvg,
  isAvatarShape,
  isAvatarStyle,
} from "@bouncer/client/avatar";
import { computeAvatarSeed } from "./crypto";

/** An app's avatar generator settings (the policy's `avatar`, normalized). */
export interface AppAvatarConfig {
  /** The style a user gets until they pick another. */
  style: AvatarStyle;
  /** The styles a user may pick from; always includes `style`. */
  styles: AvatarStyle[];
  palette: string[];
  shape: AvatarShape;
}

export const DEFAULT_APP_AVATAR_CONFIG: AppAvatarConfig = Object.freeze({
  style: "critter",
  styles: Object.freeze(["critter"]) as AvatarStyle[],
  palette: DEFAULT_AVATAR_PALETTE as string[],
  shape: "circle",
}) as AppAvatarConfig;

/** A user's pick in one app (their app membership's `avatar_style` / `avatar_variant`). */
export interface AvatarChoice {
  style: AvatarStyle | null;
  variant: number | null;
}

export const NO_AVATAR_CHOICE: AvatarChoice = Object.freeze({ style: null, variant: null });

/** The pick stored on an app membership (`MembershipRecord`); anything malformed counts as none. */
export function avatarChoiceOf(
  membership: { avatarStyle?: string | null; avatarVariant?: number | null } | null,
): AvatarChoice {
  if (!membership) return NO_AVATAR_CHOICE;
  return {
    style: isAvatarStyle(membership.avatarStyle) ? membership.avatarStyle : null,
    variant: isAvatarVariant(membership.avatarVariant) ? membership.avatarVariant : null,
  };
}

/** Variants are non-negative 31-bit integers; 0 is everyone's first avatar. */
export const MAX_AVATAR_VARIANT = 2 ** 31 - 1;

export function isAvatarVariant(value: unknown): value is number {
  return Number.isInteger(value) && (value as number) >= 0 && (value as number) <= MAX_AVATAR_VARIANT;
}

export class AvatarConfigError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "AvatarConfigError";
  }
}

const HEX_COLOR = /^#[0-9a-fA-F]{6}$/;
const quoted = (values: readonly string[]) => values.map((v) => `"${v}"`).join(", ");

/**
 * Validates and normalizes a policy's `avatar` object. Error messages name the field and the
 * rule, never the rejected value (they reach whoever signs in to the app).
 */
export function parseAppAvatarConfig(raw: unknown): AppAvatarConfig {
  if (!raw || typeof raw !== "object" || Array.isArray(raw)) {
    throw new AvatarConfigError('"avatar" must be a JSON object');
  }
  const obj = raw as Record<string, unknown>;

  let styles: AvatarStyle[] | null = null;
  if (obj.styles !== undefined && obj.styles !== null) {
    if (!Array.isArray(obj.styles) || obj.styles.length === 0 || !obj.styles.every(isAvatarStyle)) {
      throw new AvatarConfigError(
        `"avatar.styles" must be a non-empty array of ${quoted(AVATAR_STYLES)}`,
      );
    }
    // In the policy's order, without duplicates.
    styles = [...new Set(obj.styles as AvatarStyle[])];
  }

  // Unset: the first of `styles`, else Bouncer's default.
  let style = styles?.[0] ?? DEFAULT_APP_AVATAR_CONFIG.style;
  if (obj.style !== undefined && obj.style !== null) {
    if (!isAvatarStyle(obj.style)) {
      throw new AvatarConfigError(`"avatar.style" must be one of ${quoted(AVATAR_STYLES)}`);
    }
    if (styles && !styles.includes(obj.style)) {
      throw new AvatarConfigError('"avatar.styles" must include "avatar.style"');
    }
    style = obj.style;
  }

  let palette = DEFAULT_APP_AVATAR_CONFIG.palette;
  if (obj.palette !== undefined && obj.palette !== null) {
    const rule = `be an array of ${MIN_AVATAR_PALETTE} to ${MAX_AVATAR_PALETTE} distinct 6-digit hex colors like "#ff8fab"`;
    if (!Array.isArray(obj.palette) || !obj.palette.every((c) => typeof c === "string" && HEX_COLOR.test(c))) {
      throw new AvatarConfigError(`"avatar.palette" must ${rule}`);
    }
    const lowered = (obj.palette as string[]).map((c) => c.toLowerCase());
    if (!isAvatarPalette(lowered)) throw new AvatarConfigError(`"avatar.palette" must ${rule}`);
    palette = lowered;
  }

  let shape = DEFAULT_APP_AVATAR_CONFIG.shape;
  if (obj.shape !== undefined && obj.shape !== null) {
    if (!isAvatarShape(obj.shape)) {
      throw new AvatarConfigError(`"avatar.shape" must be one of ${quoted(AVATAR_SHAPES)}`);
    }
    shape = obj.shape;
  }

  return { style, styles: styles ?? [style], palette, shape };
}

/** The user's pick as it applies now: a style the app no longer allows falls back to its default. */
export function effectiveAvatarChoice(
  config: AppAvatarConfig,
  choice: AvatarChoice,
): { style: AvatarStyle; variant: number } {
  return {
    style: choice.style && config.styles.includes(choice.style) ? choice.style : config.style,
    variant: choice.variant ?? 0,
  };
}

/**
 * The spec of a user's avatar in an app, keyed on `subject`: the pairwise `sub` that app sees (for
 * a grant, {@link grantAvatarSubject}).
 */
export async function avatarSpecFor(params: {
  config: AppAvatarConfig;
  subject: string;
  style: AvatarStyle;
  variant: number;
  pairwiseSecret: string;
}): Promise<AvatarSpec> {
  return {
    style: params.style,
    shape: params.config.shape,
    palette: [...params.config.palette],
    seed: await computeAvatarSeed(params.pairwiseSecret, params.subject, params.variant),
  };
}

/**
 * What a grant's avatar is keyed on: the user's pairwise `sub`, and, for the placeholder app that
 * unrelated dynamic clients without a resource share (`sharedByClients`), also the grant's client.
 * Those clients share the `sub`, which stays with each app; an avatar is shown to other users, so
 * two of them must never show the same one.
 */
export function grantAvatarSubject(sub: string, clientId: string, sharedByClients: boolean): string {
  return sharedByClients ? `${sub}:${clientId}` : sub;
}

/** The `avatar` claim: the spec, versioned, with its main color. */
export interface AvatarClaim extends AvatarSpec {
  v: 1;
  color: string;
}

export interface AvatarClaims {
  /** The standard OIDC claim: the avatar's immutable SVG URL. */
  picture: string;
  avatar: AvatarClaim;
}

/**
 * The `avatar` claim of the user whose avatar is keyed on `subject` (see {@link avatarSpecFor}),
 * with their pick there (`choice`; temporary accounts have none).
 */
export async function avatarClaim(params: {
  config: AppAvatarConfig;
  subject: string;
  choice: AvatarChoice;
  pairwiseSecret: string;
}): Promise<AvatarClaim> {
  const { style, variant } = effectiveAvatarChoice(params.config, params.choice);
  const spec = await avatarSpecFor({ ...params, style, variant });
  return { v: 1, ...spec, color: avatarColor(spec) };
}

/** The `picture` and `avatar` claims of an avatar, served by the Bouncer at `issuer`. */
export function avatarClaims(issuer: string, avatar: AvatarClaim): AvatarClaims {
  const { v: _v, color: _color, ...spec } = avatar;
  return { picture: avatarUrl(issuer, spec), avatar };
}

/**
 * The response to `GET /avatar/v1/{style}/{shape}/{palette}/{seed}.svg`: the SVG, immutable and
 * cookie-free, loadable from any origin, and inert if opened directly. 404 for any other path.
 */
export function avatarSvgResponse(pathname: string): Response {
  const spec = parseAvatarPath(pathname);
  if (!spec) {
    return new Response("Not found", {
      status: 404,
      headers: { "Content-Type": "text/plain; charset=utf-8", "Access-Control-Allow-Origin": "*" },
    });
  }
  return new Response(renderAvatarSvg(spec), {
    headers: {
      "Content-Type": "image/svg+xml; charset=utf-8",
      "Content-Security-Policy": "default-src 'none'; sandbox",
      "X-Content-Type-Options": "nosniff",
      "Cache-Control": "public, max-age=31536000, immutable",
      "Access-Control-Allow-Origin": "*",
      "Cross-Origin-Resource-Policy": "cross-origin",
    },
  });
}
