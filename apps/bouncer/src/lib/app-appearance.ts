/**
 * Safe per-app login & consent UI appearance configuration (`appearance` in `bouncer.json`).
 *
 * Pure module (no Worker or DOM bindings) so validation, contrast derivation, and Google Fonts
 * URL construction are shared and unit-testable.
 *
 * Security invariants:
 * - No arbitrary CSS: only strict `#rrggbb` hex colors, closed enums, and allowlisted Google Fonts.
 * - Foreground and muted text colors are always derived with WCAG AA contrast (>= 4.5:1) so an
 *   app cannot hide permissions, scopes, or origin warnings by making text match its background.
 * - Security-critical tokens (`--destructive`, `--destructive-foreground`, `--scan-ink`,
 *   `--scan-paper`) are never overridden.
 * - Image URLs (`icon_url`, `background_image_url`) must live on the app's own origin and are
 *   proxied, raster-validated, and blurred before display so images cannot track users or smuggle
 *   readable text.
 */

export const APPEARANCE_STYLES = ["brutal", "clean", "flat"] as const;
export type AppearanceStyle = (typeof APPEARANCE_STYLES)[number];

export const APPEARANCE_RADII = ["none", "sm", "md", "lg", "full"] as const;
export type AppearanceRadius = (typeof APPEARANCE_RADII)[number];

export const APPEARANCE_COLOR_SCHEMES = ["auto", "light", "dark"] as const;
export type AppearanceColorScheme = (typeof APPEARANCE_COLOR_SCHEMES)[number];

export const APPEARANCE_BACKGROUND_STYLES = ["solid", "gradient", "mesh"] as const;
export type AppearanceBackgroundStyle = (typeof APPEARANCE_BACKGROUND_STYLES)[number];

/**
 * Curated allowlist of legible Google Fonts for display and body text.
 * Excludes symbol, icon, barcode, emoji, and redacted fonts so consent screens stay readable.
 * Values are the exact Google Fonts CSS2 `family` query parameter fragments.
 */
export const ALLOWED_SANS_FONTS: Readonly<Record<string, string>> = Object.freeze({
  "Albert Sans": "Albert+Sans:wght@400;500;600;700",
  "Archivo Black": "Archivo+Black",
  "Bricolage Grotesque": "Bricolage+Grotesque:wght@400;500;600;700",
  Cabin: "Cabin:wght@400;500;600;700",
  "DM Sans": "DM+Sans:wght@400;500;600;700",
  "DM Serif Display": "DM+Serif+Display",
  Figtree: "Figtree:wght@400;500;600;700",
  Fraunces: "Fraunces:wght@400;500;600;700",
  Geist: "Geist:wght@400;500;600;700",
  "IBM Plex Sans": "IBM+Plex+Sans:wght@400;500;600;700",
  "Instrument Sans": "Instrument+Sans:wght@400;500;600;700",
  "Instrument Serif": "Instrument+Serif",
  Inter: "Inter:wght@400;500;600;700",
  Karla: "Karla:wght@400;500;600;700",
  Lato: "Lato:wght@400;700",
  Lexend: "Lexend:wght@400;500;600;700",
  "Libre Baskerville": "Libre+Baskerville:wght@400;700",
  Lora: "Lora:wght@400;500;600;700",
  Manrope: "Manrope:wght@400;500;600;700",
  Merriweather: "Merriweather:wght@400;700",
  Montserrat: "Montserrat:wght@400;500;600;700",
  Newsreader: "Newsreader:wght@400;500;600;700",
  Nunito: "Nunito:wght@400;500;600;700",
  Onest: "Onest:wght@400;500;600;700",
  "Open Sans": "Open+Sans:wght@400;500;600;700",
  Outfit: "Outfit:wght@400;500;600;700",
  "Playfair Display": "Playfair+Display:wght@400;500;600;700",
  "Plus Jakarta Sans": "Plus+Jakarta+Sans:wght@400;500;600;700",
  Poppins: "Poppins:wght@400;500;600;700",
  Raleway: "Raleway:wght@400;500;600;700",
  Roboto: "Roboto:wght@400;500;700",
  "Roboto Slab": "Roboto+Slab:wght@400;500;600;700",
  Rubik: "Rubik:wght@400;500;600;700",
  Sora: "Sora:wght@400;500;600;700",
  "Source Sans 3": "Source+Sans+3:wght@400;500;600;700",
  "Source Serif 4": "Source+Serif+4:wght@400;500;600;700",
  "Space Grotesk": "Space+Grotesk:wght@400;500;600;700",
  Syne: "Syne:wght@400;500;600;700",
  Urbanist: "Urbanist:wght@400;500;600;700",
  "Work Sans": "Work+Sans:wght@400;500;600;700",
});

/** Curated allowlist of legible Google Fonts for monospace text (origins, codes, fingerprints). */
export const ALLOWED_MONO_FONTS: Readonly<Record<string, string>> = Object.freeze({
  "Fira Code": "Fira+Code:wght@400;500;600;700",
  "Geist Mono": "Geist+Mono:wght@400;500;600;700",
  "IBM Plex Mono": "IBM+Plex+Mono:wght@400;500;600;700",
  Inconsolata: "Inconsolata:wght@400;500;600;700",
  "JetBrains Mono": "JetBrains+Mono:wght@400;500;600;700",
  "Roboto Mono": "Roboto+Mono:wght@400;500;600;700",
  "Source Code Pro": "Source+Code+Pro:wght@400;500;600;700",
  "Space Mono": "Space+Mono:wght@400;700",
});

/** Fonts already loaded by `__root.tsx`, so no extra Google Fonts request is needed. */
const DEFAULT_LOADED_FONTS = new Set(["Archivo Black", "Outfit", "JetBrains Mono"]);

export interface AppearancePalette {
  background?: string;
  card?: string;
  primary?: string;
  accent?: string;
  border?: string;
}

export interface AppearanceFonts {
  display?: string;
  sans?: string;
  mono?: string;
}

export interface AppAppearance {
  style: AppearanceStyle;
  radius: AppearanceRadius;
  colorScheme: AppearanceColorScheme;
  backgroundStyle: AppearanceBackgroundStyle;
  fonts: AppearanceFonts;
  light: AppearancePalette;
  dark: AppearancePalette;
  iconUrl: string | null;
  backgroundImageUrl: string | null;
}

export const DEFAULT_APP_APPEARANCE: AppAppearance = Object.freeze({
  style: "brutal",
  radius: "md",
  colorScheme: "auto",
  backgroundStyle: "solid",
  fonts: Object.freeze({}),
  light: Object.freeze({}),
  dark: Object.freeze({}),
  iconUrl: null,
  backgroundImageUrl: null,
}) as AppAppearance;

export const MAX_APPEARANCE_URL_LENGTH = 2048;

const HEX_COLOR_RE = /^#[0-9a-fA-F]{6}$/;
const WHITESPACE_OR_CONTROL = /[\s\\\u0000-\u001f\u007f-\u009f]/;
const HTTP_URL_PREFIX = /^https?:\/\/[^/?#]/i;

const PALETTE_KEYS = ["background", "card", "primary", "accent", "border"] as const;

export class AppAppearanceError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "AppAppearanceError";
  }
}

function parseEnum<T extends string>(
  raw: unknown,
  allowed: readonly T[],
  fallback: T,
  field: string,
): T {
  if (raw === undefined || raw === null) return fallback;
  if (typeof raw !== "string" || !(allowed as readonly string[]).includes(raw)) {
    throw new AppAppearanceError(
      `"${field}" must be one of ${allowed.map((v) => `"${v}"`).join(", ")}`,
    );
  }
  return raw as T;
}

function parseHexColor(raw: unknown, field: string): string {
  if (typeof raw !== "string" || !HEX_COLOR_RE.test(raw)) {
    throw new AppAppearanceError(`"${field}" must be a 6-digit hex color like "#2563eb"`);
  }
  return raw.toLowerCase();
}

function parsePalette(raw: unknown, field: string): AppearancePalette {
  if (raw === undefined || raw === null) return {};
  if (typeof raw !== "object" || Array.isArray(raw)) {
    throw new AppAppearanceError(`"${field}" must be a JSON object`);
  }
  const obj = raw as Record<string, unknown>;
  const out: AppearancePalette = {};
  for (const key of PALETTE_KEYS) {
    const value = obj[key];
    if (value === undefined || value === null) continue;
    out[key] = parseHexColor(value, `${field}.${key}`);
  }
  return out;
}

function parseFont(
  raw: unknown,
  allowlist: Readonly<Record<string, string>>,
  field: string,
): string | undefined {
  if (raw === undefined || raw === null) return undefined;
  if (typeof raw !== "string") {
    throw new AppAppearanceError(`"${field}" must be a string`);
  }
  const trimmed = raw.trim();
  if (!trimmed) return undefined;
  if (!Object.prototype.hasOwnProperty.call(allowlist, trimmed)) {
    throw new AppAppearanceError(`"${field}" must be an allowlisted Google Font name`);
  }
  return trimmed;
}

function parseFonts(raw: unknown): AppearanceFonts {
  if (raw === undefined || raw === null) return {};
  if (typeof raw !== "object" || Array.isArray(raw)) {
    throw new AppAppearanceError('"appearance.fonts" must be a JSON object');
  }
  const obj = raw as Record<string, unknown>;
  const out: AppearanceFonts = {};
  const display = parseFont(obj.display, ALLOWED_SANS_FONTS, "appearance.fonts.display");
  const sans = parseFont(obj.sans, ALLOWED_SANS_FONTS, "appearance.fonts.sans");
  const mono = parseFont(obj.mono, ALLOWED_MONO_FONTS, "appearance.fonts.mono");
  if (display) out.display = display;
  if (sans) out.sans = sans;
  if (mono) out.mono = mono;
  return out;
}

/**
 * Validates an appearance asset URL (`icon_url` or `background_image_url`): must be an absolute
 * URL on the app's own origin (matching scheme, host, and port), never with credentials,
 * whitespace, backslashes, or control characters, and at most 2048 characters.
 */
export function parseAppearanceAssetUrl(raw: unknown, appOrigin: string, field: string): string {
  const invalid = (rule: string) => new AppAppearanceError(`"${field}" must ${rule}`);
  if (typeof raw !== "string") throw invalid("be a string");
  if (raw.length > MAX_APPEARANCE_URL_LENGTH) {
    throw invalid(`be at most ${MAX_APPEARANCE_URL_LENGTH} characters`);
  }
  if (WHITESPACE_OR_CONTROL.test(raw)) {
    throw invalid("not contain whitespace, backslashes or control characters");
  }
  let url: URL;
  try {
    if (!HTTP_URL_PREFIX.test(raw)) throw new TypeError("no http(s):// prefix");
    url = new URL(raw);
  } catch {
    throw invalid("be an absolute https:// URL on the app's own origin");
  }
  if (url.origin !== appOrigin) {
    throw invalid("be on the app's own origin");
  }
  if (url.username || url.password) {
    throw invalid("not contain credentials");
  }
  if (url.href.length > MAX_APPEARANCE_URL_LENGTH) {
    throw invalid(`be at most ${MAX_APPEARANCE_URL_LENGTH} characters once normalized`);
  }
  return url.href;
}

/**
 * Validates and normalizes an `appearance` object from a v1 app policy.
 * Error messages name the field and rule, never echoing the rejected value.
 */
export function parseAppAppearance(raw: unknown, appOrigin: string): AppAppearance | null {
  if (raw === undefined || raw === null) return null;
  if (typeof raw !== "object" || Array.isArray(raw)) {
    throw new AppAppearanceError('"appearance" must be a JSON object');
  }
  const obj = raw as Record<string, unknown>;

  const style = parseEnum(obj.style, APPEARANCE_STYLES, "brutal", "appearance.style");
  const radius = parseEnum(obj.radius, APPEARANCE_RADII, "md", "appearance.radius");
  const colorScheme = parseEnum(
    obj.color_scheme,
    APPEARANCE_COLOR_SCHEMES,
    "auto",
    "appearance.color_scheme",
  );
  const backgroundStyle = parseEnum(
    obj.background_style,
    APPEARANCE_BACKGROUND_STYLES,
    "solid",
    "appearance.background_style",
  );
  const fonts = parseFonts(obj.fonts);
  const light = parsePalette(obj.light, "appearance.light");
  const dark = parsePalette(obj.dark, "appearance.dark");
  const iconUrl =
    obj.icon_url === undefined || obj.icon_url === null
      ? null
      : parseAppearanceAssetUrl(obj.icon_url, appOrigin, "appearance.icon_url");
  const backgroundImageUrl =
    obj.background_image_url === undefined || obj.background_image_url === null
      ? null
      : parseAppearanceAssetUrl(
          obj.background_image_url,
          appOrigin,
          "appearance.background_image_url",
        );

  return {
    style,
    radius,
    colorScheme,
    backgroundStyle,
    fonts,
    light,
    dark,
    iconUrl,
    backgroundImageUrl,
  };
}

/**
 * Builds a deterministic Google Fonts CSS2 stylesheet URL for any allowlisted custom fonts not
 * already loaded by Bouncer's root layout, or `null` when no extra stylesheet is needed.
 */
export function googleFontsStylesheetUrl(fonts: AppearanceFonts): string | null {
  const families: string[] = [];
  const seen = new Set<string>();
  const add = (name: string | undefined, table: Readonly<Record<string, string>>) => {
    if (!name || DEFAULT_LOADED_FONTS.has(name) || seen.has(name)) return;
    const spec = table[name];
    if (!spec) return;
    seen.add(name);
    families.push(`family=${spec}`);
  };
  add(fonts.display, ALLOWED_SANS_FONTS);
  add(fonts.sans, ALLOWED_SANS_FONTS);
  add(fonts.mono, ALLOWED_MONO_FONTS);
  if (families.length === 0) return null;
  return `https://fonts.googleapis.com/css2?${families.join("&")}&display=swap`;
}

// ---------------------------------------------------------------------------
// Color & WCAG 2.1 contrast math (ensures readable text on any app palette)
// ---------------------------------------------------------------------------

function hexToRgb(hex: string): [number, number, number] {
  const clean = hex.startsWith("#") ? hex.slice(1) : hex;
  return [
    Number.parseInt(clean.slice(0, 2), 16),
    Number.parseInt(clean.slice(2, 4), 16),
    Number.parseInt(clean.slice(4, 6), 16),
  ];
}

function rgbToHex(r: number, g: number, b: number): string {
  const clamp = (n: number) => Math.max(0, Math.min(255, Math.round(n)));
  return (
    "#" +
    [clamp(r), clamp(g), clamp(b)].map((v) => v.toString(16).padStart(2, "0")).join("")
  );
}

/** WCAG 2.1 relative luminance in [0, 1]. */
export function relativeLuminance(hex: string): number {
  const [r, g, b] = hexToRgb(hex).map((v) => {
    const s = v / 255;
    return s <= 0.03928 ? s / 12.92 : ((s + 0.055) / 1.055) ** 2.4;
  });
  return 0.2126 * r + 0.7152 * g + 0.0722 * b;
}

/** WCAG 2.1 contrast ratio in [1, 21]. */
export function contrastRatio(hexA: string, hexB: string): number {
  const l1 = relativeLuminance(hexA);
  const l2 = relativeLuminance(hexB);
  const lighter = Math.max(l1, l2);
  const darker = Math.min(l1, l2);
  return (lighter + 0.05) / (darker + 0.05);
}

/** Linearly mixes two `#rrggbb` colors; `t = 0` returns `hexA`, `t = 1` returns `hexB`. */
function mixHex(hexA: string, hexB: string, t: number): string {
  const [r1, g1, b1] = hexToRgb(hexA);
  const [r2, g2, b2] = hexToRgb(hexB);
  return rgbToHex(r1 + (r2 - r1) * t, g1 + (g2 - g1) * t, b1 + (b2 - b1) * t);
}

/**
 * Picks a foreground color guaranteed to achieve at least WCAG AA (4.5:1) contrast against `bgHex`.
 * Uses a soft ink (`#0d0d0d`) or white (`#ffffff`) when possible, falling back to pure black if
 * needed for mid-tone backgrounds.
 */
export function contrastingForeground(bgHex: string): string {
  const blackContrast = contrastRatio(bgHex, "#000000");
  const whiteContrast = contrastRatio(bgHex, "#ffffff");
  if (blackContrast >= whiteContrast) {
    return contrastRatio(bgHex, "#0d0d0d") >= 4.5 ? "#0d0d0d" : "#000000";
  }
  return "#ffffff";
}

/**
 * Derives a muted foreground color that is still guaranteed >= 4.5:1 contrast against `bgHex`.
 */
export function contrastingMutedForeground(bgHex: string): string {
  const fg = contrastingForeground(bgHex);
  // Step toward bgHex as long as contrast stays >= 4.6:1 (leaving slight rounding margin).
  let best = fg;
  for (const t of [0.32, 0.24, 0.16, 0.08]) {
    const candidate = mixHex(fg, bgHex, t);
    if (contrastRatio(bgHex, candidate) >= 4.6) {
      best = candidate;
      break;
    }
  }
  return best;
}

const DEFAULT_TOKENS = {
  light: {
    background: "#fffdf5",
    card: "#ffffff",
    primary: "#2563eb",
    accent: "#fef08a",
    border: "#0d0d0d",
    highlight: "#facc15",
  },
  dark: {
    background: "#111113",
    card: "#1a1a1f",
    primary: "#3b82f6",
    accent: "#2d2d36",
    border: "#f6f5ef",
    highlight: "#facc15",
  },
} as const;

/**
 * Resolves an `AppAppearance` into scoped CSS custom properties for `mode` ("light" | "dark").
 * Never overrides security-critical tokens (`--destructive`, `--destructive-foreground`,
 * `--scan-ink`, `--scan-paper`).
 */
export function computeThemeCssVars(
  appearance: AppAppearance,
  mode: "light" | "dark",
): Record<string, string> {
  const defaults = DEFAULT_TOKENS[mode];
  const palette = mode === "dark" ? appearance.dark : appearance.light;

  const background = palette.background ?? defaults.background;
  const card = palette.card ?? defaults.card;
  const primary = palette.primary ?? defaults.primary;
  const accent = palette.accent ?? defaults.accent;
  const border = palette.border ?? defaults.border;

  const foreground = contrastingForeground(background);
  const cardForeground = contrastingForeground(card);
  const primaryForeground = contrastingForeground(primary);
  const accentForeground = contrastingForeground(accent);

  const isDarkCard = relativeLuminance(card) < 0.25;
  const secondary = mixHex(card, isDarkCard ? "#ffffff" : "#000000", isDarkCard ? 0.08 : 0.05);
  const muted = mixHex(card, isDarkCard ? "#ffffff" : "#000000", isDarkCard ? 0.06 : 0.04);
  const secondaryForeground = contrastingForeground(secondary);
  const mutedForeground = contrastingMutedForeground(card);

  // Subtle shadow tint for brutal mode; clean/flat modes override shadow via data-app-style.
  const brutalShadow = border;
  const brutalShadowAccent = mode === "dark" ? primary : border;

  const vars: Record<string, string> = {
    "--background": background,
    "--foreground": foreground,
    "--card": card,
    "--card-foreground": cardForeground,
    "--popover": card,
    "--popover-foreground": cardForeground,
    "--primary": primary,
    "--primary-foreground": primaryForeground,
    "--secondary": secondary,
    "--secondary-foreground": secondaryForeground,
    "--muted": muted,
    "--muted-foreground": mutedForeground,
    "--accent": accent,
    "--accent-foreground": accentForeground,
    "--border": border,
    "--input": border,
    "--ring": primary,
    "--highlight": accent,
    "--highlight-foreground": accentForeground,
    "--brutal-shadow": brutalShadow,
    "--brutal-shadow-accent": brutalShadowAccent,
  };

  if (appearance.fonts.display) {
    vars["--font-display"] = `"${appearance.fonts.display}", "Outfit", sans-serif`;
  }
  if (appearance.fonts.sans) {
    vars["--font-sans"] =
      `"${appearance.fonts.sans}", -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif`;
  }
  if (appearance.fonts.mono) {
    vars["--font-mono"] = `"${appearance.fonts.mono}", ui-monospace, SFMono-Regular, Menlo, monospace`;
  }

  return vars;
}
