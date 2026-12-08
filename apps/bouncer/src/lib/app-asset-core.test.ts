import { describe, expect, it } from "vitest";
import {
  APP_ICON_MAX_BYTES,
  detectSafeRasterMime,
  fetchSafeAppAsset,
} from "./app-asset-core";

const PNG_BYTES = new Uint8Array([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a, 0x00]);
const JPEG_BYTES = new Uint8Array([0xff, 0xd8, 0xff, 0xe0, 0x00]);
const WEBP_BYTES = new Uint8Array([
  0x52, 0x49, 0x46, 0x46, 0x24, 0x00, 0x00, 0x00, 0x57, 0x45, 0x42, 0x50,
]);
const SVG_BYTES = new TextEncoder().encode('<svg xmlns="http://www.w3.org/2000/svg"><script>alert(1)</script></svg>');
const GIF_BYTES = new TextEncoder().encode("GIF89a......");

describe("detectSafeRasterMime", () => {
  it("recognizes PNG, JPEG, and WebP magic bytes", () => {
    expect(detectSafeRasterMime(PNG_BYTES)).toBe("image/png");
    expect(detectSafeRasterMime(JPEG_BYTES)).toBe("image/jpeg");
    expect(detectSafeRasterMime(WEBP_BYTES)).toBe("image/webp");
  });

  it("rejects SVG, GIF, HTML, and truncated buffers", () => {
    expect(detectSafeRasterMime(SVG_BYTES)).toBeNull();
    expect(detectSafeRasterMime(GIF_BYTES)).toBeNull();
    expect(detectSafeRasterMime(new TextEncoder().encode("<html>hi</html>"))).toBeNull();
    expect(detectSafeRasterMime(new Uint8Array([0x89, 0x50]))).toBeNull();
  });
});

describe("fetchSafeAppAsset", () => {
  const origin = "https://app.example.com";

  it("fetches a valid same-origin PNG and uses magic-byte MIME", async () => {
    const fetchImpl: typeof fetch = async (_input, init) => {
      expect(init?.redirect).toBe("manual");
      return new Response(PNG_BYTES, {
        status: 200,
        headers: { "Content-Type": "application/octet-stream" },
      });
    };
    const res = await fetchSafeAppAsset(`${origin}/icon.png`, origin, {
      fetchImpl,
      allowLoopbackHttp: false,
      maxBytes: APP_ICON_MAX_BYTES,
    });
    expect(res).toEqual({ ok: true, bytes: PNG_BYTES, contentType: "image/png" });
  });

  it("rejects SVG even when upstream claims Content-Type: image/png", async () => {
    const fetchImpl: typeof fetch = async () =>
      new Response(SVG_BYTES, {
        status: 200,
        headers: { "Content-Type": "image/png" },
      });
    const res = await fetchSafeAppAsset(`${origin}/icon.png`, origin, {
      fetchImpl,
      allowLoopbackHttp: false,
      maxBytes: APP_ICON_MAX_BYTES,
    });
    expect(res.ok).toBe(false);
  });

  it("rejects redirects, cross-origin URLs, private SSRF hosts, and oversized files", async () => {
    const redirectFetch: typeof fetch = async () =>
      new Response(null, { status: 302, headers: { Location: "http://169.254.169.254/" } });
    expect(
      (
        await fetchSafeAppAsset(`${origin}/icon.png`, origin, {
          fetchImpl: redirectFetch,
          allowLoopbackHttp: false,
          maxBytes: APP_ICON_MAX_BYTES,
        })
      ).ok,
    ).toBe(false);

    expect(
      (
        await fetchSafeAppAsset("https://evil.example/icon.png", origin, {
          fetchImpl: redirectFetch,
          allowLoopbackHttp: false,
          maxBytes: APP_ICON_MAX_BYTES,
        })
      ).ok,
    ).toBe(false);

    expect(
      (
        await fetchSafeAppAsset("https://127.0.0.1/icon.png", "https://127.0.0.1", {
          fetchImpl: redirectFetch,
          allowLoopbackHttp: false,
          maxBytes: APP_ICON_MAX_BYTES,
        })
      ).ok,
    ).toBe(false);

    const bigBytes = new Uint8Array(1024);
    bigBytes.set(PNG_BYTES, 0);
    const bigFetch: typeof fetch = async () => new Response(bigBytes, { status: 200 });
    expect(
      (
        await fetchSafeAppAsset(`${origin}/icon.png`, origin, {
          fetchImpl: bigFetch,
          allowLoopbackHttp: false,
          maxBytes: 128,
        })
      ).ok,
    ).toBe(false);
  });
});
