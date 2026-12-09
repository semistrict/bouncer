import { createHash } from "node:crypto";
import { describe, expect, it } from "vitest";
import {
  AVATAR_SHAPES,
  AVATAR_STYLES,
  type AvatarSpec,
  avatarColor,
  avatarPath,
  avatarUrl,
  parseAvatarPath,
  parseAvatarSpec,
  renderAvatarSvg,
} from "../src/avatar.js";
import { BouncerError, type BouncerIdTokenClaims, claimsToUser } from "../src/index.js";
import { policyFromConfig } from "../src/policy.js";

const palette = ["#ff8fab", "#ffd166", "#5ccfe6", "#c39bff"];
const seed = "AAECAwQFBgcICQoLDA0ODw";
const spec = (overrides: Partial<AvatarSpec> = {}): AvatarSpec => ({
  style: "critter",
  shape: "circle",
  palette,
  seed,
  ...overrides,
});
const sha = (s: string) => createHash("sha256").update(s).digest("hex").slice(0, 16);

describe("renderAvatarSvg", () => {
  // Golden output: Bouncer serves exactly these bytes at the avatar's URL and apps render them
  // locally, so any change to the drawing is a visible change for every user. Change deliberately.
  it.each([
    ["critter", "circle", "033c3f9768749ea2"],
    ["critter", "none", "c5791a99ec1b7752"],
    ["pixel", "circle", "9068c27d557b9d41"],
    ["pixel", "none", "b6348c790d502e2b"],
    ["bubbles", "circle", "de1ffa41897fac77"],
    ["bubbles", "none", "0fe8f9f7ab6ded46"],
  ] as const)("draws %s/%s exactly as before", (style, shape, hash) => {
    expect(sha(renderAvatarSvg(spec({ style, shape })))).toBe(hash);
  });

  it("draws every style and shape as a self-contained SVG with only palette-derived colors", () => {
    for (const style of AVATAR_STYLES) {
      for (const shape of AVATAR_SHAPES) {
        for (const s of ["Zm9vYmFyYmF6cXV4MTIzNA", "_-_-_-_-_-_-_-_-_-_-_w", seed]) {
          const svg = renderAvatarSvg(spec({ style, shape, seed: s }));
          expect(svg.startsWith('<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 64"')).toBe(true);
          expect(svg).not.toMatch(/<script|href=|<style|url\((?!#bav-)/i);
          expect(svg).not.toMatch(/NaN|undefined|Infinity/);
        }
      }
    }
  });

  it("differs by seed and stays the same for the same spec", () => {
    const a = renderAvatarSvg(spec());
    expect(renderAvatarSvg(spec())).toBe(a);
    expect(renderAvatarSvg(spec({ seed: "BAECAwQFBgcICQoLDA0ODw" }))).not.toBe(a);
  });

  it("keeps the figure and the plate apart with a two-color palette", () => {
    for (const s of ["AAAAAAAAAAAAAAAAAAAAAA", "zzzzzzzzzzzzzzzzzzzzzQ", seed]) {
      const two = spec({ palette: ["#112233", "#ddeeff"], seed: s });
      const color = avatarColor(two);
      expect(["#112233", "#ddeeff"]).toContain(color);
      const plateFill = /<circle cx="32" cy="32" r="32" fill="(#[0-9a-f]{6})"/.exec(renderAvatarSvg(two))?.[1];
      // The plate is a tint of the other palette color, never of the figure's.
      expect(plateFill).toBeDefined();
      expect(plateFill).not.toBe(color);
    }
  });

  it("escapes the title and sizes the document", () => {
    const svg = renderAvatarSvg(spec(), { size: 24, title: `<b a="1">&'` });
    expect(svg).toContain('width="24" height="24"');
    expect(svg).toContain("<title>&lt;b a=&quot;1&quot;&gt;&amp;&apos;</title>");
  });

  it("rejects an invalid spec or size", () => {
    expect(() => renderAvatarSvg(spec({ seed: "short" }))).toThrow(TypeError);
    // Non-canonical: the last character's padding bits are set.
    expect(() => renderAvatarSvg(spec({ seed: "AAECAwQFBgcICQoLDA0ODx" }))).toThrow(TypeError);
    expect(() => renderAvatarSvg(spec({ palette: ["#ff0000"] }))).toThrow(TypeError);
    expect(() => renderAvatarSvg(spec({ palette: ['#ff0000"/><script>'] as string[] }))).toThrow(TypeError);
    expect(() => renderAvatarSvg({ ...spec(), style: "evil" as never })).toThrow(TypeError);
    expect(() => renderAvatarSvg(spec(), { size: Number.NaN })).toThrow(TypeError);
  });
});

describe("avatar URLs", () => {
  it("round-trips a spec through its path", () => {
    const s = spec({ style: "pixel", shape: "squircle" });
    expect(avatarPath(s)).toBe(`/avatar/v1/pixel/squircle/ff8fab.ffd166.5ccfe6.c39bff/${seed}.svg`);
    expect(parseAvatarPath(avatarPath(s))).toEqual(s);
    expect(avatarUrl("https://bouncer.example/", s)).toBe(`https://bouncer.example${avatarPath(s)}`);
  });

  it.each([
    "/avatar/v1/critter/circle/ff8fab.ffd166/AAECAwQFBgcICQoLDA0OD.svg",
    "/avatar/v1/critter/circle/ff8fab/AAECAwQFBgcICQoLDA0ODw.svg",
    "/avatar/v1/critter/circle/FF8FAB.ffd166/AAECAwQFBgcICQoLDA0ODw.svg",
    "/avatar/v1/critter/oval/ff8fab.ffd166/AAECAwQFBgcICQoLDA0ODw.svg",
    "/avatar/v2/critter/circle/ff8fab.ffd166/AAECAwQFBgcICQoLDA0ODw.svg",
    "/avatar/v1/critter/circle/ff8fab.ffd166/AAECAwQFBgcICQoLDA0ODw.png",
    "/avatar/v1/critter/circle/ff8fab.ffd166/AAECAwQFBgcICQoLDA0ODw.svg/x",
    "/avatar/v1/critter/circle/ff8fab..ffd166/AAECAwQFBgcICQoLDA0ODw.svg",
  ])("rejects %s", (path) => {
    expect(parseAvatarPath(path)).toBeNull();
  });

  it("parses only complete, valid specs", () => {
    expect(parseAvatarSpec({ ...spec(), extra: 1 })).toEqual(spec());
    expect(parseAvatarSpec({ ...spec(), palette: Array(9).fill("#000000") })).toBeNull();
    expect(parseAvatarSpec({ ...spec(), palette: ["#ff8fab", "#ff8fab"] })).toBeNull();
    expect(parseAvatarSpec(null)).toBeNull();
  });
});

describe("avatar policy config", () => {
  const ORIGIN = "https://myapp.example.com";
  const policy = (avatar: unknown) => policyFromConfig({ origin: ORIGIN, avatar: avatar as never }, ORIGIN);

  it("serializes only what differs from Bouncer's defaults, normalized", () => {
    expect(policy({}).avatar).toBeUndefined();
    expect(policy({ shape: "circle" }).avatar).toBeUndefined();
    expect(
      policy({ style: "pixel", styles: ["critter", "pixel", "critter"], palette: ["#FF8FAB", "#112233"], shape: "none" })
        .avatar,
    ).toEqual({ style: "pixel", styles: ["critter", "pixel"], palette: ["#ff8fab", "#112233"], shape: "none" });
  });

  it.each([
    ["critter", "avatar must be an object"],
    [{ style: "dragon" }, "avatar.style must be one of"],
    [{ styles: [] }, "avatar.styles must be a non-empty array"],
    [{ style: "pixel", styles: ["critter"] }, "avatar.styles must include avatar.style"],
    [{ palette: ["#ff8fab"] }, "avatar.palette must be an array of 2 to 8 distinct"],
    [{ palette: ["#ff8fab", "#FF8FAB"] }, "avatar.palette must be an array of 2 to 8 distinct"],
    [{ shape: "hexagon" }, "avatar.shape must be one of"],
  ])("rejects %j", (avatar, message) => {
    expect(() => policy(avatar)).toThrow(BouncerError);
    expect(() => policy(avatar)).toThrow(message);
  });
});

describe("claimsToUser avatar", () => {
  const claim = { v: 1, ...spec(), color: "#ffd166" };
  const picture = `https://bouncer.example${avatarPath(spec())}`;
  const user = (extra: Record<string, unknown>) =>
    claimsToUser({ sub: "usr_1", iss: "https://bouncer.example", aud: "x", iat: 1, exp: 2, ...extra } as BouncerIdTokenClaims);

  it("takes a v1 avatar with its picture, recomputing the color", () => {
    expect(user({ avatar: { ...claim, color: "#000000" }, picture }).avatar).toEqual({
      ...spec(),
      url: picture,
      color: avatarColor(spec()),
    });
  });

  it("leaves it unset for another version, a malformed spec, or no picture", () => {
    expect(user({ avatar: { ...claim, v: 2 }, picture }).avatar).toBeUndefined();
    expect(user({ avatar: { ...claim, seed: "nope" }, picture }).avatar).toBeUndefined();
    expect(user({ avatar: claim }).avatar).toBeUndefined();
    expect(user({}).avatar).toBeUndefined();
  });
});
