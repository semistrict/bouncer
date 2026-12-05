import { describe, expect, it } from "vitest";
import {
  BEACON_DOT_RADIUS,
  BEACON_RADIUS,
  OUTER_RING_INNER,
  OUTER_RING_OUTER,
  VisualTransferAssembler,
  bytesToHex,
  computeFrameDots,
  decodeVisualFrameBytes,
  decodeVisualFrameFromRGBA,
  encodeVisualFrames,
  hexToBytes,
} from "./visual-code";

function parseHexColor(hex: string): [number, number, number] {
  const n = Number.parseInt(hex.slice(1), 16);
  return [(n >> 16) & 255, (n >> 8) & 255, n & 255];
}

/**
 * Software RGBA rasterizer matching renderVisualFrameToCanvas, with optional
 * simulated camera impairments: background color, offset, scale, tilt,
 * extra phone rotation, glare/contrast compression, blur, and noise.
 */
function renderSimulatedCameraFrame(opts: {
  width: number;
  height: number;
  frameBytes: Uint8Array;
  frameIndex: number;
  bg?: [number, number, number];
  scale?: number;
  offsetX?: number;
  offsetY?: number;
  aspectTiltX?: number;
  extraRotationDeg?: number;
  contrast?: number;
  brightness?: number;
  noise?: number;
  blur?: boolean;
}): Uint8ClampedArray {
  const {
    width,
    height,
    frameBytes,
    frameIndex,
    bg = [24, 24, 27], // dark-mode screen surround
    scale = 0.4,
    offsetX = 0,
    offsetY = 0,
    aspectTiltX = 1.0,
    extraRotationDeg = 0,
    contrast = 1.0,
    brightness = 0,
    noise = 0,
    blur = false,
  } = opts;

  const rgba = new Uint8ClampedArray(width * height * 4);
  const cx = width / 2 + offsetX;
  const cy = height / 2 + offsetY;
  const R = Math.min(width, height) * scale;
  const rx = R * aspectTiltX;
  const ry = R;
  const rotationRad =
    -Math.PI / 2 + ((frameIndex * 18 + extraRotationDeg) * Math.PI) / 180;
  const dots = computeFrameDots(frameBytes, rotationRad);
  const bx = Math.cos(rotationRad) * BEACON_RADIUS;
  const by = Math.sin(rotationRad) * BEACON_RADIUS;

  let seed = 1337 + frameIndex * 97;
  const nextRand = () => {
    seed = (seed * 1664525 + 1013904223) >>> 0;
    return seed / 0xffffffff - 0.5;
  };

  for (let y = 0; y < height; y++) {
    for (let x = 0; x < width; x++) {
      const nx = (x - cx) / rx;
      const ny = (y - cy) / ry;
      const d = Math.hypot(nx, ny);

      let col: [number, number, number] = bg;
      if (d <= 1.1) {
        col = [255, 255, 255];
        if (d >= OUTER_RING_INNER && d <= OUTER_RING_OUTER) {
          col = [13, 13, 13];
        } else if (d <= 0.13 && d >= 0.06) {
          col = [13, 13, 13];
        } else if (Math.hypot(nx - bx, ny - by) <= BEACON_DOT_RADIUS) {
          col = [13, 13, 13];
        } else {
          for (const dot of dots) {
            if (Math.hypot(nx - dot.x, ny - dot.y) <= dot.radius) {
              col = dot.active ? parseHexColor(dot.activeColor) : [232, 238, 249];
              break;
            }
          }
        }
      }

      const p = (y * width + x) * 4;
      for (let c = 0; c < 3; c++) {
        const nVal = noise > 0 ? nextRand() * 2 * noise : 0;
        const v = (col[c] - 128) * contrast + 128 + brightness + nVal;
        rgba[p + c] = Math.max(0, Math.min(255, Math.round(v)));
      }
      rgba[p + 3] = 255;
    }
  }

  if (!blur) return rgba;

  // 3x3 box blur simulating slight camera defocus
  const blurred = new Uint8ClampedArray(rgba.length);
  for (let y = 0; y < height; y++) {
    for (let x = 0; x < width; x++) {
      let r = 0;
      let g = 0;
      let b = 0;
      let cnt = 0;
      for (let dy = -1; dy <= 1; dy++) {
        const yy = y + dy;
        if (yy < 0 || yy >= height) continue;
        for (let dx = -1; dx <= 1; dx++) {
          const xx = x + dx;
          if (xx < 0 || xx >= width) continue;
          const idx = (yy * width + xx) * 4;
          r += rgba[idx];
          g += rgba[idx + 1];
          b += rgba[idx + 2];
          cnt++;
        }
      }
      const p = (y * width + x) * 4;
      blurred[p] = Math.round(r / cnt);
      blurred[p + 1] = Math.round(g / cnt);
      blurred[p + 2] = Math.round(b / cnt);
      blurred[p + 3] = 255;
    }
  }
  return blurred;
}

describe("visual transfer code encoder & camera decoder", () => {
  it("encodes 12-byte tokens into 4 CRC-16 protected frames and rejects bit flips", () => {
    const tokenHex = "0123456789abcdef42a9c0fe";
    const frames = encodeVisualFrames(hexToBytes(tokenHex));
    expect(frames).toHaveLength(4);

    const assembler = new VisualTransferAssembler();
    // Feed in scrambled order: 2, 0, 3, 1
    for (const idx of [2, 0, 3, 1]) {
      const dec = decodeVisualFrameBytes(frames[idx]);
      expect(dec).not.toBeNull();
      expect(dec!.frameIndex).toBe(idx);
      const prog = assembler.push(dec!);
      if (idx === 1) {
        expect(prog.complete).toBe(true);
        expect(prog.tokenHex).toBe(tokenHex);
      } else {
        expect(prog.complete).toBe(false);
      }
    }

    // Flipping any single bit in a frame must fail CRC-16
    const corrupted = new Uint8Array(frames[0]);
    corrupted[3] ^= 0x04;
    expect(decodeVisualFrameBytes(corrupted)).toBeNull();
  });

  it("decodes rendered RGBA frames across arbitrary phone rotations and dark-mode surround", () => {
    const tokenHex = "deadbeefcafebabe00112233";
    const frames = encodeVisualFrames(hexToBytes(tokenHex));
    const rotations = [0, 37, 113, 248];
    const assembler = new VisualTransferAssembler();

    for (let i = 0; i < 4; i++) {
      const rgba = renderSimulatedCameraFrame({
        width: 320,
        height: 240,
        frameBytes: frames[i],
        frameIndex: i,
        extraRotationDeg: rotations[i],
      });
      const decoded = decodeVisualFrameFromRGBA(rgba, 320, 240);
      expect(decoded, `failed on frame ${i} at ${rotations[i]}deg`).not.toBeNull();
      expect(decoded!.frameIndex).toBe(i);
      assembler.push(decoded!);
    }

    const final = assembler.getProgress();
    expect(final.complete).toBe(true);
    expect(final.tokenHex).toBe(tokenHex);
  });

  it("handles perspective tilt, off-center framing, glare/low-contrast, blur, and sensor noise", () => {
    const tokenBytes = new Uint8Array([0, 0, 0, 0, 255, 255, 17, 34, 51, 68, 85, 102]);
    const tokenHex = bytesToHex(tokenBytes);
    const frames = encodeVisualFrames(tokenBytes);
    const assembler = new VisualTransferAssembler();

    for (let i = 0; i < 4; i++) {
      const rgba = renderSimulatedCameraFrame({
        width: 360,
        height: 360,
        frameBytes: frames[i],
        frameIndex: i,
        scale: 0.34,
        offsetX: 16,
        offsetY: -14,
        aspectTiltX: 0.84,
        extraRotationDeg: 142,
        contrast: 0.58,
        brightness: 25,
        noise: 14,
        blur: true,
      });
      const decoded = decodeVisualFrameFromRGBA(rgba, 360, 360);
      expect(decoded, `failed degraded camera frame ${i}`).not.toBeNull();
      expect(decoded!.frameIndex).toBe(i);
      assembler.push(decoded!);
    }

    expect(assembler.getProgress().tokenHex).toBe(tokenHex);
  });

  it("resets cleanly if a new transfer session starts mid-scan", () => {
    const tokenA = "111111111111111111111111";
    const tokenB = "99887766554433221100aabb";
    const framesA = encodeVisualFrames(hexToBytes(tokenA));
    const framesB = encodeVisualFrames(hexToBytes(tokenB));

    const assembler = new VisualTransferAssembler();
    assembler.push(decodeVisualFrameBytes(framesA[0])!);
    assembler.push(decodeVisualFrameBytes(framesA[1])!);
    expect(assembler.getProgress().collectedCount).toBe(2);

    // Switch to session B mid-way
    for (let i = 0; i < 4; i++) {
      assembler.push(decodeVisualFrameBytes(framesB[i])!);
    }
    expect(assembler.getProgress().complete).toBe(true);
    expect(assembler.getProgress().tokenHex).toBe(tokenB);
  });
});
