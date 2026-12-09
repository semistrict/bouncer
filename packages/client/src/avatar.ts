/**
 * Bouncer's procedural avatars (`@bouncer/client/avatar`): the one renderer that Bouncer serves at
 * an avatar's `url` and apps run locally, so both draw byte-identical SVGs.
 *
 * Pure, synchronous and dependency-free (Node, browsers, workers). An avatar is a function of its
 * spec alone: `style`, `shape`, `palette` and `seed`. Bouncer derives the seed per app from the
 * user's pairwise subject, so the same person looks different, and unlinkable, in every app.
 *
 * Every attribute written into the SVG is a number, a validated `#rrggbb` color, an escaped title or
 * a literal from this module: no markup can reach the output from a spec.
 */

/** Generator styles: a round creature, a mirrored pixel sprite, or soft overlapping bubbles. */
export const AVATAR_STYLES = ["critter", "pixel", "bubbles"] as const;
export type AvatarStyle = (typeof AVATAR_STYLES)[number];

/** The plate behind the figure; `"none"` leaves the background transparent (cursors, pins). */
export const AVATAR_SHAPES = ["circle", "squircle", "square", "none"] as const;
export type AvatarShape = (typeof AVATAR_SHAPES)[number];

/** Bouncer's pastel palette, used when an app configures none. */
export const DEFAULT_AVATAR_PALETTE: readonly string[] = Object.freeze([
  "#ff8fab",
  "#ffb26b",
  "#ffd166",
  "#7fdc9b",
  "#5ccfe6",
  "#8fa8ff",
  "#c39bff",
  "#ff9ecf",
]);

export const MIN_AVATAR_PALETTE = 2;
export const MAX_AVATAR_PALETTE = 8;

/** Everything an avatar is drawn from. */
export interface AvatarSpec {
  style: AvatarStyle;
  shape: AvatarShape;
  /** 2..8 distinct lowercase `#rrggbb` colors. */
  palette: string[];
  /** 16 bytes as canonical unpadded base64url: 22 characters, the last one of `A`, `Q`, `g`, `w`. */
  seed: string;
}

/** A user's avatar as an app receives it (`BouncerUser.avatar`): plain JSON, safe to broadcast. */
export interface BouncerAvatar extends AvatarSpec {
  /** Bouncer's immutable, cookie-free URL of this exact SVG (the `picture` claim). */
  url: string;
  /** The avatar's main color, for tinting cursors, pins and name tags. */
  color: string;
}

export interface RenderAvatarOptions {
  /** Width and height in CSS pixels (default 64). */
  size?: number;
  /** Accessible name, written as the SVG's `<title>` (escaped). */
  title?: string;
}

const HEX_COLOR = /^#[0-9a-f]{6}$/;
/** 16 bytes in canonical base64url: the last character's 4 low (padding) bits are zero. */
const SEED = /^[A-Za-z0-9_-]{21}[AQgw]$/;
const PATH_COLOR = /^[0-9a-f]{6}$/;

export function isAvatarStyle(value: unknown): value is AvatarStyle {
  return typeof value === "string" && (AVATAR_STYLES as readonly string[]).includes(value);
}

export function isAvatarShape(value: unknown): value is AvatarShape {
  return typeof value === "string" && (AVATAR_SHAPES as readonly string[]).includes(value);
}

export function isAvatarSeed(value: unknown): value is string {
  return typeof value === "string" && SEED.test(value);
}

/** A palette of 2..8 distinct lowercase `#rrggbb` colors. */
export function isAvatarPalette(value: unknown): value is string[] {
  return (
    Array.isArray(value) &&
    value.length >= MIN_AVATAR_PALETTE &&
    value.length <= MAX_AVATAR_PALETTE &&
    value.every((c) => typeof c === "string" && HEX_COLOR.test(c)) &&
    new Set(value).size === value.length
  );
}

/** The spec in `value` (extra fields dropped), or null unless every field is valid. */
export function parseAvatarSpec(value: unknown): AvatarSpec | null {
  if (!value || typeof value !== "object") return null;
  const v = value as Record<string, unknown>;
  if (!isAvatarStyle(v.style) || !isAvatarShape(v.shape)) return null;
  if (!isAvatarPalette(v.palette) || !isAvatarSeed(v.seed)) return null;
  return { style: v.style, shape: v.shape, palette: [...v.palette], seed: v.seed };
}

/**
 * The path Bouncer serves a spec's SVG at, relative to its issuer:
 * `/avatar/v1/{style}/{shape}/{palette colors without "#", joined by "."}/{seed}.svg`.
 */
export function avatarPath(spec: AvatarSpec): string {
  const palette = spec.palette.map((c) => c.slice(1)).join(".");
  return `/avatar/v1/${spec.style}/${spec.shape}/${palette}/${spec.seed}.svg`;
}

/** The absolute URL of a spec's SVG on the Bouncer at `issuer`. */
export function avatarUrl(issuer: string, spec: AvatarSpec): string {
  return `${issuer.replace(/\/+$/, "")}${avatarPath(spec)}`;
}

/** The spec an {@link avatarPath} names, or null for any other path. */
export function parseAvatarPath(pathname: string): AvatarSpec | null {
  const parts = pathname.split("/");
  if (parts.length !== 7 || parts[0] !== "" || parts[1] !== "avatar" || parts[2] !== "v1") {
    return null;
  }
  const [, , , style, shape, paletteRaw, file] = parts;
  if (!file.endsWith(".svg")) return null;
  const colors = paletteRaw.split(".");
  if (!colors.every((c) => PATH_COLOR.test(c))) return null;
  return parseAvatarSpec({
    style,
    shape,
    palette: colors.map((c) => `#${c}`),
    seed: file.slice(0, -".svg".length),
  });
}

// ---------------------------------------------------------------------------
// Deterministic randomness
// ---------------------------------------------------------------------------

const B64URL = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

/** The first 16 bytes a base64url seed encodes, as four 32-bit words. */
function seedWords(seed: string): [number, number, number, number] {
  let bits = 0;
  let acc = 0;
  const bytes: number[] = [];
  for (const ch of seed) {
    acc = (acc << 6) | B64URL.indexOf(ch);
    bits += 6;
    if (bits >= 8) {
      bits -= 8;
      bytes.push((acc >>> bits) & 0xff);
    }
  }
  const word = (i: number) =>
    ((bytes[i] << 24) | (bytes[i + 1] << 16) | (bytes[i + 2] << 8) | bytes[i + 3]) >>> 0;
  return [word(0), word(4), word(8), word(12)];
}

interface Rng {
  /** Uniform in [0, 1). */
  next(): number;
  /** Uniform in [min, max). */
  range(min: number, max: number): number;
  /** A uniform integer in [0, n). */
  int(n: number): number;
  pick<T>(items: readonly T[]): T;
  chance(p: number): boolean;
}

/** sfc32, seeded from the seed's 128 bits and warmed up. */
function createRng(seed: string): Rng {
  let [a, b, c, d] = seedWords(seed);
  const next = () => {
    a >>>= 0;
    b >>>= 0;
    c >>>= 0;
    d >>>= 0;
    const t = (((a + b) | 0) + d) | 0;
    d = (d + 1) | 0;
    a = b ^ (b >>> 9);
    b = (c + (c << 3)) | 0;
    c = (c << 21) | (c >>> 11);
    c = (c + t) | 0;
    return (t >>> 0) / 4294967296;
  };
  for (let i = 0; i < 15; i++) next();
  const rng: Rng = {
    next,
    range: (min, max) => min + next() * (max - min),
    int: (n) => Math.floor(next() * n),
    pick: (items) => items[rng.int(items.length)],
    chance: (p) => next() < p,
  };
  return rng;
}

// ---------------------------------------------------------------------------
// Color and number helpers
// ---------------------------------------------------------------------------

/** Rounds to two decimals; JS number formatting is identical in every engine. */
function n(value: number): string {
  return String(Math.round(value * 100) / 100);
}

function rgb(hex: string): [number, number, number] {
  return [
    Number.parseInt(hex.slice(1, 3), 16),
    Number.parseInt(hex.slice(3, 5), 16),
    Number.parseInt(hex.slice(5, 7), 16),
  ];
}

/** Mixes `hex` toward `toward` by `t` (0 = `hex`). */
function mix(hex: string, toward: string, t: number): string {
  const [r1, g1, b1] = rgb(hex);
  const [r2, g2, b2] = rgb(toward);
  const ch = (x: number, y: number) =>
    Math.round(x + (y - x) * t)
      .toString(16)
      .padStart(2, "0");
  return `#${ch(r1, r2)}${ch(g1, g2)}${ch(b1, b2)}`;
}

function luminance(hex: string): number {
  const [r, g, b] = rgb(hex).map((v) => {
    const s = v / 255;
    return s <= 0.03928 ? s / 12.92 : ((s + 0.055) / 1.055) ** 2.4;
  });
  return 0.2126 * r + 0.7152 * g + 0.0722 * b;
}

const INK_DARK = "#2a2238";
const INK_LIGHT = "#fffaf2";
const BLUSH = "#ff5c8a";
const WHITE = "#ffffff";

/** Eye and mouth ink readable on `bg`. */
function inkOn(bg: string): string {
  return luminance(bg) > 0.22 ? INK_DARK : INK_LIGHT;
}

/** Two distinct palette indexes: the figure's and the plate's. */
function pickPair(rng: Rng, palette: readonly string[]): [string, string] {
  const body = rng.int(palette.length);
  const plate = (body + 1 + rng.int(palette.length - 1)) % palette.length;
  return [palette[body], palette[plate]];
}

// ---------------------------------------------------------------------------
// Styles: each draws in a 64×64 box and names its main color
// ---------------------------------------------------------------------------

interface Drawing {
  color: string;
  plate: string;
  content: string;
}

function stroke(ink: string, width: number): string {
  return `fill="none" stroke="${ink}" stroke-width="${n(width)}" stroke-linecap="round" stroke-linejoin="round"`;
}

const EYES = ["dots", "shiny", "happy", "sleepy", "wink", "ovals"] as const;
const MOUTHS = ["smile", "open", "cat", "o", "tongue", "tiny"] as const;
const TOPS = ["none", "cat", "bunny", "bear", "antenna", "sprout", "horns"] as const;

function drawEye(kind: (typeof EYES)[number], x: number, y: number, ink: string, right: boolean): string {
  switch (kind) {
    case "dots":
      return `<circle cx="${n(x)}" cy="${n(y)}" r="2.4" fill="${ink}"/>`;
    case "ovals":
      return `<ellipse cx="${n(x)}" cy="${n(y)}" rx="2" ry="3" fill="${ink}"/>`;
    case "happy":
      return `<path d="M${n(x - 3)} ${n(y + 1)}Q${n(x)} ${n(y - 3)} ${n(x + 3)} ${n(y + 1)}" ${stroke(ink, 1.8)}/>`;
    case "sleepy":
      return `<path d="M${n(x - 3)} ${n(y)}Q${n(x)} ${n(y + 2.6)} ${n(x + 3)} ${n(y)}" ${stroke(ink, 1.8)}/>`;
    case "wink":
      return right
        ? drawEye("happy", x, y, ink, right)
        : drawEye("shiny", x, y, ink, right);
    case "shiny":
      return (
        `<circle cx="${n(x)}" cy="${n(y)}" r="3.2" fill="${ink}"/>` +
        `<circle cx="${n(x + 1)}" cy="${n(y - 1.1)}" r="1.1" fill="${ink === INK_DARK ? WHITE : INK_DARK}"/>`
      );
  }
}

function drawMouth(kind: (typeof MOUTHS)[number], x: number, y: number, ink: string): string {
  switch (kind) {
    case "smile":
      return `<path d="M${n(x - 3.5)} ${n(y)}Q${n(x)} ${n(y + 3.5)} ${n(x + 3.5)} ${n(y)}" ${stroke(ink, 1.8)}/>`;
    case "tiny":
      return `<path d="M${n(x - 1.6)} ${n(y)}Q${n(x)} ${n(y + 1.4)} ${n(x + 1.6)} ${n(y)}" ${stroke(ink, 1.6)}/>`;
    case "cat":
      return `<path d="M${n(x - 4)} ${n(y)}Q${n(x - 2)} ${n(y + 2.6)} ${n(x)} ${n(y)}Q${n(x + 2)} ${n(y + 2.6)} ${n(x + 4)} ${n(y)}" ${stroke(ink, 1.6)}/>`;
    case "o":
      return `<ellipse cx="${n(x)}" cy="${n(y + 1)}" rx="1.7" ry="2.1" fill="${ink}"/>`;
    case "open":
      return (
        `<path d="M${n(x - 4)} ${n(y)}Q${n(x)} ${n(y + 7)} ${n(x + 4)} ${n(y)}Z" fill="${ink}"/>` +
        `<ellipse cx="${n(x)}" cy="${n(y + 3)}" rx="2" ry="1.2" fill="${BLUSH}"/>`
      );
    case "tongue":
      return (
        `<ellipse cx="${n(x + 1)}" cy="${n(y + 2.4)}" rx="1.6" ry="2" fill="${BLUSH}"/>` +
        drawMouth("smile", x, y, ink)
      );
  }
}

function drawTop(
  kind: (typeof TOPS)[number],
  cx: number,
  top: number,
  rx: number,
  body: string,
  accent: string,
  rng: Rng,
): string {
  const inner = mix(body, BLUSH, 0.35);
  const ex = rx * 0.55;
  switch (kind) {
    case "none":
      return "";
    case "cat":
      return [-1, 1]
        .map((s) => {
          const x = cx + s * ex;
          return (
            `<path d="M${n(x - 6)} ${n(top + 6)}L${n(x + s * 1.5)} ${n(top - 7)}L${n(x + 6)} ${n(top + 6)}Z" fill="${body}" stroke="${body}" stroke-width="2" stroke-linejoin="round"/>` +
            `<path d="M${n(x - 3)} ${n(top + 4)}L${n(x + s * 1)} ${n(top - 3)}L${n(x + 3)} ${n(top + 4)}Z" fill="${inner}"/>`
          );
        })
        .join("");
    case "bunny":
      return [-1, 1]
        .map((s) => {
          const x = cx + s * (ex - 1);
          const rot = `rotate(${s * 12} ${n(x)} ${n(top)})`;
          return (
            `<ellipse cx="${n(x)}" cy="${n(top - 7)}" rx="4.2" ry="10" fill="${body}" transform="${rot}"/>` +
            `<ellipse cx="${n(x)}" cy="${n(top - 6)}" rx="2" ry="7" fill="${inner}" transform="${rot}"/>`
          );
        })
        .join("");
    case "bear":
      return [-1, 1]
        .map((s) => {
          const x = cx + s * (ex + 1.5);
          return (
            `<circle cx="${n(x)}" cy="${n(top + 2)}" r="5.5" fill="${body}"/>` +
            `<circle cx="${n(x)}" cy="${n(top + 2)}" r="2.8" fill="${inner}"/>`
          );
        })
        .join("");
    case "antenna": {
      const dx = rng.range(-5, 5);
      return (
        `<path d="M${n(cx)} ${n(top + 2)}Q${n(cx + dx * 0.2)} ${n(top - 5)} ${n(cx + dx)} ${n(top - 9)}" ${stroke(mix(body, INK_DARK, 0.35), 1.8)}/>` +
        `<circle cx="${n(cx + dx)}" cy="${n(top - 9)}" r="3" fill="${accent}"/>`
      );
    }
    case "sprout": {
      const leaf = "#5cc77a";
      return (
        `<path d="M${n(cx)} ${n(top + 2)}L${n(cx)} ${n(top - 6)}" ${stroke(leaf, 1.8)}/>` +
        `<ellipse cx="${n(cx - 3.6)}" cy="${n(top - 7)}" rx="4" ry="2.2" fill="${leaf}" transform="rotate(-25 ${n(cx - 3.6)} ${n(top - 7)})"/>` +
        `<ellipse cx="${n(cx + 3.6)}" cy="${n(top - 8)}" rx="4" ry="2.2" fill="${leaf}" transform="rotate(25 ${n(cx + 3.6)} ${n(top - 8)})"/>`
      );
    }
    case "horns":
      return [-1, 1]
        .map((s) => {
          const x = cx + s * (ex - 1);
          return `<path d="M${n(x - 3)} ${n(top + 4)}Q${n(x + s * 2)} ${n(top - 2)} ${n(x + s * 3)} ${n(top - 6)}Q${n(x + s * 3.5)} ${n(top + 1)} ${n(x + 3)} ${n(top + 4)}Z" fill="#fff1d0" stroke="${mix(body, INK_DARK, 0.25)}" stroke-width="0.8" stroke-linejoin="round"/>`;
        })
        .join("");
  }
}

function drawCritter(rng: Rng, palette: readonly string[]): Drawing {
  const [body, plateBase] = pickPair(rng, palette);
  const accent = rng.pick(palette);
  const rx = rng.range(16.5, 20);
  const ry = rng.range(15.5, 18.5);
  const cx = 32;
  const cy = 58 - ry - rng.range(2, 4);
  const top = cy - ry;
  const ink = inkOn(body);

  const eyes = rng.pick(EYES);
  const mouth = rng.pick(MOUTHS);
  const topKind = rng.pick(TOPS);
  const blush = rng.chance(0.7);
  const belly = rng.chance(0.4);
  const eyeDx = rng.range(6.2, 8.2);
  const eyeY = cy - ry * rng.range(0.05, 0.25);
  const mouthY = eyeY + rng.range(5.5, 7.5);

  const parts = [
    drawTop(topKind, cx, top, rx, body, accent, rng),
    `<ellipse cx="${n(cx)}" cy="${n(cy)}" rx="${n(rx)}" ry="${n(ry)}" fill="${body}"/>`,
  ];
  if (belly) {
    parts.push(
      `<ellipse cx="${n(cx)}" cy="${n(cy + ry * 0.45)}" rx="${n(rx * 0.55)}" ry="${n(ry * 0.4)}" fill="${mix(body, WHITE, 0.4)}"/>`,
    );
  }
  if (blush) {
    for (const s of [-1, 1]) {
      parts.push(
        `<ellipse cx="${n(cx + s * (eyeDx + 3.6))}" cy="${n(eyeY + 4.4)}" rx="3" ry="1.8" fill="${BLUSH}" fill-opacity="0.35"/>`,
      );
    }
  }
  parts.push(drawEye(eyes, cx - eyeDx, eyeY, ink, false), drawEye(eyes, cx + eyeDx, eyeY, ink, true));
  parts.push(drawMouth(mouth, cx, mouthY, ink));
  return { color: body, plate: mix(plateBase, WHITE, 0.55), content: parts.join("") };
}

function drawPixel(rng: Rng, palette: readonly string[]): Drawing {
  const [body, plateBase] = pickPair(rng, palette);
  const ink = inkOn(body);
  const grid = 8;
  const cell = 5;
  const offset = (64 - grid * cell) / 2;
  // Left half (columns 0..3), mirrored; the middle columns always form a body.
  const filled: boolean[][] = [];
  for (let row = 0; row < grid; row++) {
    const cols: boolean[] = [];
    for (let col = 0; col < grid / 2; col++) {
      const core = col >= 2 && row >= 1 && row <= 6;
      cols.push(core || rng.chance(row === 0 || row === grid - 1 ? 0.35 : 0.55));
    }
    filled.push(cols);
  }
  const eyeRow = 2 + rng.int(2);
  const eyeCol = 1 + rng.int(2);
  for (let row = eyeRow - 1; row <= eyeRow + 1; row++) {
    for (let col = eyeCol - 1; col < grid / 2; col++) filled[row][col] = true;
  }
  const rects: string[] = [];
  for (let row = 0; row < grid; row++) {
    for (let col = 0; col < grid; col++) {
      const half = col < grid / 2 ? col : grid - 1 - col;
      if (!filled[row][half]) continue;
      const eye = row === eyeRow && half === eyeCol;
      rects.push(
        `<rect x="${offset + col * cell}" y="${offset + row * cell}" width="${cell}" height="${cell}" fill="${eye ? ink : body}"/>`,
      );
    }
  }
  return {
    color: body,
    plate: mix(plateBase, WHITE, 0.55),
    content: `<g shape-rendering="crispEdges">${rects.join("")}</g>`,
  };
}

function drawBubbles(rng: Rng, palette: readonly string[]): Drawing {
  const [main, plateBase] = pickPair(rng, palette);
  const bubble = (x: number, y: number, r: number, color: string) =>
    `<circle cx="${n(x)}" cy="${n(y)}" r="${n(r)}" fill="${color}" fill-opacity="0.9"/>` +
    `<circle cx="${n(x - r * 0.38)}" cy="${n(y - r * 0.38)}" r="${n(r * 0.2)}" fill="${WHITE}" fill-opacity="0.5"/>`;
  // One big bubble near the middle, with smaller ones clustered around its rim.
  const r0 = rng.range(15, 19);
  const parts = [bubble(32 + rng.range(-3, 3), 32 + rng.range(-3, 3), r0, main)];
  const count = 2 + rng.int(3);
  const start = rng.next() * Math.PI * 2;
  for (let i = 0; i < count; i++) {
    const angle = start + (i * Math.PI * 2) / count + rng.range(-0.4, 0.4);
    const dist = rng.range(r0 * 0.75, r0 * 1.05);
    const r = rng.range(6, 11);
    const others = palette.filter((c) => c !== main);
    parts.push(bubble(32 + Math.cos(angle) * dist, 32 + Math.sin(angle) * dist, r, rng.pick(others)));
  }
  return { color: main, plate: mix(plateBase, WHITE, 0.55), content: parts.join("") };
}

const STYLES: Record<AvatarStyle, (rng: Rng, palette: readonly string[]) => Drawing> = {
  critter: drawCritter,
  pixel: drawPixel,
  bubbles: drawBubbles,
};

function draw(spec: AvatarSpec): Drawing {
  return STYLES[spec.style](createRng(spec.seed), spec.palette);
}

const PLATES: Record<Exclude<AvatarShape, "none">, (fill: string) => string> = {
  circle: (fill) => `<circle cx="32" cy="32" r="32"${fill}/>`,
  square: (fill) => `<rect width="64" height="64"${fill}/>`,
  squircle: (fill) =>
    `<path d="M32 0C55 0 64 9 64 32S55 64 32 64 0 55 0 32 9 0 32 0Z"${fill}/>`,
};

function escapeXml(text: string): string {
  return text
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&apos;");
}

function assertSpec(spec: AvatarSpec): AvatarSpec {
  const valid = parseAvatarSpec(spec);
  if (!valid) throw new TypeError("Invalid avatar spec");
  return valid;
}

/** The avatar's main color (its creature, sprite or largest bubble). */
export function avatarColor(spec: AvatarSpec): string {
  return draw(assertSpec(spec)).color;
}

/**
 * The avatar as a standalone SVG document: exactly what Bouncer serves at its `url` for the default
 * options. Throws a `TypeError` for an invalid spec.
 */
export function renderAvatarSvg(spec: AvatarSpec, options: RenderAvatarOptions = {}): string {
  const valid = assertSpec(spec);
  const size = options.size ?? 64;
  if (!Number.isFinite(size) || size <= 0) throw new TypeError("Invalid avatar size");
  const { plate, content } = draw(valid);
  const title = options.title ? `<title>${escapeXml(options.title)}</title>` : "";
  const open = `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 64" width="${n(size)}" height="${n(size)}" role="img">${title}`;
  if (valid.shape === "none") return `${open}${content}</svg>`;
  // Unique per spec, so several avatars inlined in one page never borrow each other's clip.
  const clipId = `bav-${valid.shape}-${valid.seed}`;
  const plateFn = PLATES[valid.shape];
  return (
    `${open}<defs><clipPath id="${clipId}">${plateFn("")}</clipPath></defs>` +
    `<g clip-path="url(#${clipId})">${plateFn(` fill="${plate}"`)}${content}</g></svg>`
  );
}
