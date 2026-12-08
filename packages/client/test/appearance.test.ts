import { describe, expect, it } from "vitest";
import { BouncerError } from "../src/index.js";
import { policyFromConfig } from "../src/policy.js";

const ORIGIN = "https://myapp.example.com";

describe("appearance policy config", () => {
  it("serializes non-default appearance fields normalized for bouncer.json", () => {
    const policy = policyFromConfig(
      {
        origin: ORIGIN,
        appearance: {
          style: "clean",
          radius: "lg",
          colorScheme: "dark",
          backgroundStyle: "gradient",
          fonts: { display: "Space Grotesk", sans: "Inter", mono: "Fira Code" },
          light: { primary: "#2563EB", background: "#F8FAFC" },
          dark: { card: "#18181B" },
          iconUrl: "https://MYAPP.example.com/icon.png",
          backgroundImageUrl: "https://MYAPP.example.com/bg.webp",
        },
      },
      ORIGIN,
    );

    expect(policy.appearance).toEqual({
      style: "clean",
      radius: "lg",
      color_scheme: "dark",
      background_style: "gradient",
      fonts: { display: "Space Grotesk", sans: "Inter", mono: "Fira Code" },
      light: { primary: "#2563eb", background: "#f8fafc" },
      dark: { card: "#18181b" },
      icon_url: "https://myapp.example.com/icon.png",
      background_image_url: "https://myapp.example.com/bg.webp",
    });
  });

  it("omits appearance when all fields are defaults", () => {
    const policy = policyFromConfig(
      {
        origin: ORIGIN,
        appearance: {
          style: "brutal",
          radius: "md",
          colorScheme: "auto",
          backgroundStyle: "solid",
        },
      },
      ORIGIN,
    );
    expect(policy.appearance).toBeUndefined();
  });

  it("rejects invalid colors, unallowlisted fonts, and off-origin asset URLs", () => {
    const invalidConfigs = [
      { appearance: { light: { primary: "blue" } } },
      { appearance: { fonts: { sans: "Redacted" } } },
      { appearance: { iconUrl: "https://other.example/icon.png" } },
      { appearance: { backgroundImageUrl: "javascript:alert(1)" } },
    ];
    for (const cfg of invalidConfigs) {
      expect(() => policyFromConfig({ origin: ORIGIN, ...cfg }, ORIGIN)).toThrow(BouncerError);
    }
  });
});
