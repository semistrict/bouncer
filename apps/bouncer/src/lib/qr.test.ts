import jsQR from "jsqr";
import { describe, expect, it } from "vitest";
import { buildScanUrl } from "./login-transfer-core";
import { QR_QUIET_ZONE, encodeQrModules, qrModulesToPath } from "./qr";

const SCALE = 6;

/** Fills the cells an SVG path from qrModulesToPath covers, i.e. what the browser draws. */
function pathToModules(path: string, size: number): boolean[][] {
  const grid = Array.from({ length: size }, () => new Array<boolean>(size).fill(false));
  for (const [, x, y, w] of path.matchAll(/M(\d+) (\d+)h(\d+)v1h-\d+z/g)) {
    for (let i = 0; i < Number(w); i++) grid[Number(y)][Number(x) + i] = true;
  }
  return grid;
}

function rasterize(modules: boolean[][]): { rgba: Uint8ClampedArray; side: number } {
  const side = modules.length * SCALE;
  const rgba = new Uint8ClampedArray(side * side * 4);
  for (let py = 0; py < side; py++) {
    for (let px = 0; px < side; px++) {
      const v = modules[Math.floor(py / SCALE)][Math.floor(px / SCALE)] ? 0 : 255;
      rgba.set([v, v, v, 255], (py * side + px) * 4);
    }
  }
  return { rgba, side };
}

describe("scan sign-in QR code", () => {
  const url = buildScanUrl("https://bouncer.semistrict.com", "AbCdEfGhIjKlMnOpQrSt_-");

  it("draws exactly the encoded modules", () => {
    const modules = encodeQrModules(url);
    expect(pathToModules(qrModulesToPath(modules), modules.length)).toEqual(modules);
  });

  it("keeps the quiet zone the QR spec requires", () => {
    const modules = encodeQrModules(url);
    const border = [
      ...modules.slice(0, QR_QUIET_ZONE).flat(),
      ...modules.slice(-QR_QUIET_ZONE).flat(),
      ...modules.flatMap((row) => [...row.slice(0, QR_QUIET_ZONE), ...row.slice(-QR_QUIET_ZONE)]),
    ];
    expect(border.every((dark) => !dark)).toBe(true);
  });

  it("decodes back to the scan URL with an independent QR reader", () => {
    const modules = encodeQrModules(url);
    const { rgba, side } = rasterize(pathToModules(qrModulesToPath(modules), modules.length));
    expect(jsQR(rgba, side, side)?.data).toBe(url);
  });
});
