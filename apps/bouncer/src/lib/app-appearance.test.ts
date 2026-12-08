import { describe, expect, it } from "vitest";
import {
  ALLOWED_MONO_FONTS,
  ALLOWED_SANS_FONTS,
  AppAppearanceError,
  computeThemeCssVars,
  contrastRatio,
  contrastingForeground,
  contrastingMutedForeground,
  googleFontsStylesheetUrl,
  parseAppAppearance,
} from "./app-appearance";

const ORIGIN = "https://app.example.com";

describe("parseAppAppearance", () => {
  it("returns null when omitted or null", () => {
    expect(parseAppAppearance(undefined, ORIGIN)).toBeNull();
    expect(parseAppAppearance(null, ORIGIN)).toBeNull();
  });

  it("normalizes a complete valid appearance config", () => {
    expect(
      parseAppAppearance(
        {
          style: "clean",
          radius: "lg",
          color_scheme: "dark",
          background_style: "mesh",
          fonts: {
            display: " Space Grotesk ",
            sans: "Inter",
            mono: "IBM Plex Mono",
          },
          light: {
            background: "#F8FAFC",
            card: "#FFFFFF",
            primary: "#2563EB",
            accent: "#E2E8F0",
            border: "#CBD5E1",
          },
          dark: {
            background: "#09090B",
            card: "#18181B",
            primary: "#38BDF8",
          },
          icon_url: "https://APP.example.com/icon.png",
          background_image_url: "https://APP.example.com/bg.webp",
        },
        ORIGIN,
      ),
    ).toEqual({
      style: "clean",
      radius: "lg",
      colorScheme: "dark",
      backgroundStyle: "mesh",
      fonts: {
        display: "Space Grotesk",
        sans: "Inter",
        mono: "IBM Plex Mono",
      },
      light: {
        background: "#f8fafc",
        card: "#ffffff",
        primary: "#2563eb",
        accent: "#e2e8f0",
        border: "#cbd5e1",
      },
      dark: {
        background: "#09090b",
        card: "#18181b",
        primary: "#38bdf8",
      },
      iconUrl: "https://app.example.com/icon.png",
      backgroundImageUrl: "https://app.example.com/bg.webp",
    });
  });

  it("rejects non-hex colors, CSS injection, and non-allowlisted fonts without leaking rejected values", () => {
    const secret = "super-secret-value-xyz";
    const badInputs: unknown[] = [
      { style: secret },
      { radius: secret },
      { color_scheme: secret },
      { background_style: secret },
      { light: { primary: `url(https://${secret}.example)` } },
      { light: { background: "#fff" } },
      { dark: { card: "rgb(0,0,0)" } },
      { fonts: { sans: "Redacted Script" } },
      { fonts: { display: `Inter; } body { display: none } /* ${secret} */` } },
      { fonts: { mono: "Comic Sans MS" } },
      { icon_url: `https://${secret}.other.example/icon.png` },
      { icon_url: "javascript:alert(1)" },
      { icon_url: "data:image/svg+xml,<svg/>" },
      { background_image_url: `https://user:${secret}@app.example.com/bg.png` },
    ];

    for (const input of badInputs) {
      let err: unknown;
      try {
        parseAppAppearance(input, ORIGIN);
      } catch (e) {
        err = e;
      }
      expect(err).toBeInstanceOf(AppAppearanceError);
      expect((err as Error).message).not.toContain(secret);
    }
  });

  it("allows loopback http asset URLs only for a matching loopback http app origin", () => {
    const local = "http://localhost:8787";
    expect(
      parseAppAppearance({ icon_url: `${local}/logo.png` }, local)?.iconUrl,
    ).toBe(`${local}/logo.png`);
    expect(() =>
      parseAppAppearance({ icon_url: "http://localhost:9999/logo.png" }, local),
    ).toThrow(AppAppearanceError);
    expect(() =>
      parseAppAppearance({ icon_url: "http://app.example.com/logo.png" }, ORIGIN),
    ).toThrow(AppAppearanceError);
  });
});

describe("googleFontsStylesheetUrl", () => {
  it("returns null when only default Bouncer fonts or no fonts are configured", () => {
    expect(googleFontsStylesheetUrl({})).toBeNull();
    expect(
      googleFontsStylesheetUrl({
        display: "Archivo Black",
        sans: "Outfit",
        mono: "JetBrains Mono",
      }),
    ).toBeNull();
  });

  it("builds a deterministic deduplicated Google Fonts CSS2 URL for allowlisted fonts", () => {
    expect(
      googleFontsStylesheetUrl({
        display: "Space Grotesk",
        sans: "Space Grotesk",
        mono: "IBM Plex Mono",
      }),
    ).toBe(
      `https://fonts.googleapis.com/css2?family=${ALLOWED_SANS_FONTS["Space Grotesk"]}&family=${ALLOWED_MONO_FONTS["IBM Plex Mono"]}&display=swap`,
    );
  });
});

describe("WCAG contrast & computeThemeCssVars", () => {
  it("guarantees >= 4.5:1 contrast for foreground and muted foreground on any hex color", () => {
    const samples = [
      "#000000",
      "#ffffff",
      "#777777",
      "#767676",
      "#808080",
      "#ffff00",
      "#2563eb",
      "#dc2626",
      "#10b981",
      "#f59e0b",
      "#0f172a",
      "#f8fafc",
    ];
    for (const bg of samples) {
      const fg = contrastingForeground(bg);
      const muted = contrastingMutedForeground(bg);
      expect(contrastRatio(bg, fg), `fg on ${bg}`).toBeGreaterThanOrEqual(4.5);
      expect(contrastRatio(bg, muted), `muted on ${bg}`).toBeGreaterThanOrEqual(4.5);
    }
  });

  it("never overrides security-critical tokens (destructive, scan QR)", () => {
    const appearance = parseAppAppearance(
      {
        light: { background: "#000000", card: "#111111", primary: "#facc15" },
        fonts: { sans: "Inter" },
      },
      ORIGIN,
    )!;
    const vars = computeThemeCssVars(appearance, "light");
    expect(vars["--destructive"]).toBeUndefined();
    expect(vars["--destructive-foreground"]).toBeUndefined();
    expect(vars["--scan-ink"]).toBeUndefined();
    expect(vars["--scan-paper"]).toBeUndefined();
    expect(vars["--foreground"]).toBe("#ffffff");
    expect(vars["--primary-foreground"]).toBe("#0d0d0d");
    expect(vars["--font-sans"]).toContain('"Inter"');
  });
});
