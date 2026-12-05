/**
 * Bouncer Visual Transfer Code — Apple-inspired animated concentric dot-cloud
 * encoder, renderer, and real-time camera decoder (zero external dependencies).
 *
 * Protocol v1:
 *  - Encodes a 12-byte (96-bit) cryptographically random transfer token across
 *    4 visual frames (3 payload bytes per frame).
 *  - Each frame packs 7 bytes (56 bits) onto 3 concentric orbital rings:
 *      Byte 0: (0xA << 4) | (frameIndex << 2) | (totalFrames - 1)
 *      Byte 1: 8-bit sessionTag (identical across all 4 frames)
 *      Bytes 2..4: 3 bytes of transfer token
 *      Bytes 5..6: CRC-16-CCITT (poly 0x1021, init 0xFFFF) over Bytes 0..4
 *  - Bytes 1..6 are XOR-whitened before rendering for balanced dot density.
 *  - Geometry (normalized to unit radius R = 1.0 inside white plate 1.08):
 *      Outer calibration ring: r = 0.90..0.99
 *      Center donut bullseye:  r = 0.06..0.13
 *      Orientation beacon:     r = 0.25 at angle theta0 (rotates per frame)
 *      Ring 1 (14 dots):       r = 0.43, dot radius 0.056
 *      Ring 2 (20 dots):       r = 0.61, dot radius 0.052
 *      Ring 3 (22 dots):       r = 0.78, dot radius 0.050
 */

export const VISUAL_TOKEN_BYTES = 12;
export const VISUAL_TOTAL_FRAMES = 4;
export const VISUAL_FRAME_BITS = 56;
export const VISUAL_FRAME_INTERVAL_MS = 340;

const MAGIC_NIBBLE = 0xa;
const WHITENING_MASK = [0xa5, 0x3c, 0x96, 0x5a, 0xc3, 0x69] as const;

export interface RingSpec {
  radius: number;
  count: number;
  dotRadius: number;
  phaseOffset: number;
  activeColor: string;
}

export const DATA_RINGS: readonly RingSpec[] = [
  { radius: 0.43, count: 14, dotRadius: 0.056, phaseOffset: 0, activeColor: "#0d0d0d" },
  { radius: 0.61, count: 20, dotRadius: 0.052, phaseOffset: 0.5, activeColor: "#1d4ed8" },
  { radius: 0.78, count: 22, dotRadius: 0.05, phaseOffset: 0, activeColor: "#0d0d0d" },
] as const;

export const OUTER_RING_INNER = 0.9;
export const OUTER_RING_OUTER = 0.99;
export const BEACON_RADIUS = 0.25;
export const BEACON_DOT_RADIUS = 0.068;

export function crc16Ccitt(bytes: Uint8Array, length = bytes.length): number {
  let crc = 0xffff;
  for (let i = 0; i < length; i++) {
    crc ^= bytes[i] << 8;
    for (let b = 0; b < 8; b++) {
      if (crc & 0x8000) {
        crc = ((crc << 1) ^ 0x1021) & 0xffff;
      } else {
        crc = (crc << 1) & 0xffff;
      }
    }
  }
  return crc;
}

export function hexToBytes(hex: string): Uint8Array {
  const clean = hex.trim().toLowerCase();
  if (clean.length % 2 !== 0 || !/^[0-9a-f]+$/.test(clean)) {
    throw new Error("Invalid hex string");
  }
  const out = new Uint8Array(clean.length / 2);
  for (let i = 0; i < out.length; i++) {
    out[i] = Number.parseInt(clean.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

export function bytesToHex(bytes: Uint8Array): string {
  let out = "";
  for (let i = 0; i < bytes.length; i++) {
    out += bytes[i].toString(16).padStart(2, "0");
  }
  return out;
}

export function computeSessionTag(tokenBytes: Uint8Array): number {
  if (tokenBytes.length !== VISUAL_TOKEN_BYTES) {
    throw new Error(`Expected ${VISUAL_TOKEN_BYTES}-byte transfer token`);
  }
  return (tokenBytes[0] ^ tokenBytes[3] ^ tokenBytes[6] ^ tokenBytes[9] ^ 0x5a) & 0xff;
}

/**
 * Encodes a 12-byte token into 4 whitened 7-byte (56-bit) visual frames.
 */
export function encodeVisualFrames(tokenBytes: Uint8Array): Uint8Array[] {
  if (tokenBytes.length !== VISUAL_TOKEN_BYTES) {
    throw new Error(`Expected ${VISUAL_TOKEN_BYTES}-byte transfer token`);
  }
  const sessionTag = computeSessionTag(tokenBytes);
  const frames: Uint8Array[] = [];

  for (let idx = 0; idx < VISUAL_TOTAL_FRAMES; idx++) {
    const raw = new Uint8Array(7);
    raw[0] = (MAGIC_NIBBLE << 4) | ((idx & 0x3) << 2) | (VISUAL_TOTAL_FRAMES - 1);
    raw[1] = sessionTag;
    raw[2] = tokenBytes[idx * 3];
    raw[3] = tokenBytes[idx * 3 + 1];
    raw[4] = tokenBytes[idx * 3 + 2];
    const crc = crc16Ccitt(raw, 5);
    raw[5] = (crc >> 8) & 0xff;
    raw[6] = crc & 0xff;

    // Apply whitening mask to bytes 1..6 for balanced visual dot density
    const whitened = new Uint8Array(7);
    whitened[0] = raw[0];
    for (let i = 1; i < 7; i++) {
      whitened[i] = raw[i] ^ WHITENING_MASK[i - 1];
    }
    frames.push(whitened);
  }
  return frames;
}

export function bytesToBits(bytes: Uint8Array): number[] {
  const bits: number[] = [];
  for (let i = 0; i < bytes.length; i++) {
    for (let b = 7; b >= 0; b--) {
      bits.push((bytes[i] >> b) & 1);
    }
  }
  return bits;
}

export function bitsToBytes(bits: number[]): Uint8Array {
  const out = new Uint8Array(Math.ceil(bits.length / 8));
  for (let i = 0; i < bits.length; i++) {
    if (bits[i]) {
      out[i >> 3] |= 1 << (7 - (i & 7));
    }
  }
  return out;
}

export interface DecodedVisualFrame {
  frameIndex: number;
  totalFrames: number;
  sessionTag: number;
  payload: Uint8Array; // 3 bytes
}

export function decodeVisualFrameBytes(whitened: Uint8Array): DecodedVisualFrame | null {
  if (whitened.length !== 7) return null;
  const header = whitened[0];
  if ((header >> 4) !== MAGIC_NIBBLE) return null;
  const frameIndex = (header >> 2) & 0x3;
  const totalFrames = (header & 0x3) + 1;
  if (totalFrames !== VISUAL_TOTAL_FRAMES || frameIndex >= totalFrames) return null;

  const raw = new Uint8Array(7);
  raw[0] = header;
  for (let i = 1; i < 7; i++) {
    raw[i] = whitened[i] ^ WHITENING_MASK[i - 1];
  }

  const expectedCrc = crc16Ccitt(raw, 5);
  const actualCrc = (raw[5] << 8) | raw[6];
  if (expectedCrc !== actualCrc) return null;

  return {
    frameIndex,
    totalFrames,
    sessionTag: raw[1],
    payload: raw.slice(2, 5),
  };
}

export interface DotGeometry {
  bitIndex: number;
  x: number; // normalized to unit radius
  y: number;
  radius: number;
  active: boolean;
  activeColor: string;
}

export function computeFrameDots(frameBytes: Uint8Array, rotationRad: number): DotGeometry[] {
  const bits = bytesToBits(frameBytes);
  const dots: DotGeometry[] = [];
  let bitIndex = 0;

  for (const ring of DATA_RINGS) {
    for (let i = 0; i < ring.count; i++) {
      const angle = rotationRad + ((i + ring.phaseOffset) / ring.count) * Math.PI * 2;
      dots.push({
        bitIndex,
        x: Math.cos(angle) * ring.radius,
        y: Math.sin(angle) * ring.radius,
        radius: ring.dotRadius,
        active: bits[bitIndex] === 1,
        activeColor: ring.activeColor,
      });
      bitIndex++;
    }
  }
  return dots;
}

/**
 * Renders one visual transfer frame onto a Canvas 2D context.
 * Always draws on a crisp high-contrast white circular plate so cameras read
 * reliably even when the surrounding page is in dark mode.
 */
export function renderVisualFrameToCanvas(
  ctx: CanvasRenderingContext2D,
  size: number,
  frameBytes: Uint8Array,
  frameIndex: number,
): void {
  const cx = size / 2;
  const cy = size / 2;
  const R = size * 0.43;
  // Subtle Apple-style orbital advance per frame (tracks automatically via beacon)
  const rotationRad = -Math.PI / 2 + frameIndex * ((18 * Math.PI) / 180);

  ctx.clearRect(0, 0, size, size);

  // Clean high-contrast white circular plate
  ctx.fillStyle = "#ffffff";
  ctx.beginPath();
  ctx.arc(cx, cy, R * 1.1, 0, Math.PI * 2);
  ctx.fill();

  // Outer solid finder ring (r = 0.90..0.99)
  const ringMid = R * ((OUTER_RING_INNER + OUTER_RING_OUTER) / 2);
  const ringThick = R * (OUTER_RING_OUTER - OUTER_RING_INNER);
  ctx.strokeStyle = "#0d0d0d";
  ctx.lineWidth = ringThick;
  ctx.beginPath();
  ctx.arc(cx, cy, ringMid, 0, Math.PI * 2);
  ctx.stroke();

  // Center donut bullseye
  ctx.fillStyle = "#0d0d0d";
  ctx.beginPath();
  ctx.arc(cx, cy, R * 0.13, 0, Math.PI * 2);
  ctx.fill();

  ctx.fillStyle = "#ffffff";
  ctx.beginPath();
  ctx.arc(cx, cy, R * 0.06, 0, Math.PI * 2);
  ctx.fill();

  // Single solid orientation beacon on Ring 0 (r = 0.25)
  const bx = cx + Math.cos(rotationRad) * R * BEACON_RADIUS;
  const by = cy + Math.sin(rotationRad) * R * BEACON_RADIUS;
  ctx.fillStyle = "#0d0d0d";
  ctx.beginPath();
  ctx.arc(bx, by, R * BEACON_DOT_RADIUS, 0, Math.PI * 2);
  ctx.fill();

  // 3 concentric orbital data rings (56 bits)
  const dots = computeFrameDots(frameBytes, rotationRad);
  for (const dot of dots) {
    ctx.fillStyle = dot.active ? dot.activeColor : "#e8eef9";
    ctx.beginPath();
    ctx.arc(cx + dot.x * R, cy + dot.y * R, dot.radius * R, 0, Math.PI * 2);
    ctx.fill();
  }
}

// --- Pure TypeScript Computer-Vision Camera Decoder ---

interface RingCandidate {
  cx: number;
  cy: number;
  rx: number;
  ry: number;
  score: number;
}

function samplePatchMean(
  gray: Uint8Array,
  w: number,
  h: number,
  x: number,
  y: number,
  patchRadius: number,
): number {
  const r = Math.max(1, Math.round(patchRadius));
  const x0 = Math.max(0, Math.round(x) - r);
  const x1 = Math.min(w - 1, Math.round(x) + r);
  const y0 = Math.max(0, Math.round(y) - r);
  const y1 = Math.min(h - 1, Math.round(y) + r);
  let sum = 0;
  let count = 0;
  for (let py = y0; py <= y1; py++) {
    const row = py * w;
    for (let px = x0; px <= x1; px++) {
      sum += gray[row + px];
      count++;
    }
  }
  return count > 0 ? sum / count : 255;
}

function findRingCandidates(gray: Uint8Array, w: number, h: number, threshold: number): RingCandidate[] {
  const n = w * h;
  const visited = new Uint8Array(n);
  const queue = new Int32Array(n);
  const candidates: RingCandidate[] = [];
  const minSpan = Math.max(36, Math.floor(Math.min(w, h) * 0.2));
  const maxSpan = Math.floor(Math.min(w, h) * 0.98);

  for (let idx = 0; idx < n; idx++) {
    if (visited[idx] || gray[idx] >= threshold) continue;

    let head = 0;
    let tail = 0;
    queue[tail++] = idx;
    visited[idx] = 1;

    let minX = w;
    let maxX = 0;
    let minY = h;
    let maxY = 0;
    let sumX = 0;
    let sumY = 0;
    let count = 0;

    while (head < tail) {
      const cur = queue[head++];
      const x = cur % w;
      const y = (cur - x) / w;
      if (x < minX) minX = x;
      if (x > maxX) maxX = x;
      if (y < minY) minY = y;
      if (y > maxY) maxY = y;
      sumX += x;
      sumY += y;
      count++;

      if (x > 0) {
        const left = cur - 1;
        if (!visited[left] && gray[left] < threshold) {
          visited[left] = 1;
          queue[tail++] = left;
        }
      }
      if (x + 1 < w) {
        const right = cur + 1;
        if (!visited[right] && gray[right] < threshold) {
          visited[right] = 1;
          queue[tail++] = right;
        }
      }
      if (y > 0) {
        const up = cur - w;
        if (!visited[up] && gray[up] < threshold) {
          visited[up] = 1;
          queue[tail++] = up;
        }
      }
      if (y + 1 < h) {
        const down = cur + w;
        if (!visited[down] && gray[down] < threshold) {
          visited[down] = 1;
          queue[tail++] = down;
        }
      }
    }

    const bw = maxX - minX + 1;
    const bh = maxY - minY + 1;
    if (bw < minSpan || bh < minSpan || bw > maxSpan || bh > maxSpan) continue;

    const aspect = bw / bh;
    if (aspect < 0.65 || aspect > 1.55) continue;

    const fill = count / (bw * bh);
    // An unbroken ring fills ~14-25% of its bounding box
    if (fill < 0.05 || fill > 0.45) continue;

    const boxCx = (minX + maxX) / 2;
    const boxCy = (minY + maxY) / 2;
    const centroidX = sumX / count;
    const centroidY = sumY / count;
    // A symmetric circle/ellipse has centroid very close to its bounding box center
    if (Math.abs(centroidX - boxCx) > bw * 0.08 || Math.abs(centroidY - boxCy) > bh * 0.08) {
      continue;
    }

    const rx = bw / (2 * OUTER_RING_OUTER);
    const ry = bh / (2 * OUTER_RING_OUTER);

    // Check that the center donut hole has bright interior at r=0.25 (median) and outer ring is dark
    const centerBright = samplePatchMean(gray, w, h, centroidX, centroidY, Math.max(1, rx * 0.03));
    const midDark = samplePatchMean(gray, w, h, centroidX + rx * 0.945, centroidY, 1);
    const score =
      bw * bh -
      Math.abs(bw - bh) * 40 +
      (centerBright > threshold ? 4000 : 0) +
      (midDark < threshold ? 2000 : 0);

    candidates.push({
      cx: (boxCx + centroidX) / 2,
      cy: (boxCy + centroidY) / 2,
      rx,
      ry,
      score,
    });
  }

  candidates.sort((a, b) => b.score - a.score);
  return candidates.slice(0, 4);
}

function tryDecodeCandidate(
  gray: Uint8Array,
  w: number,
  h: number,
  cand: RingCandidate,
): DecodedVisualFrame | null {
  const { cx, cy, rx, ry } = cand;
  const avgR = (rx + ry) / 2;
  const beaconPatch = Math.max(1, avgR * 0.028);

  // 1. Scan Ring 0 (r = 0.25) across 72 angles (every 5 deg) to locate the orientation beacon
  const samples72: number[] = new Array(72);
  let darkestIdx = 0;
  let darkestVal = 256;
  for (let i = 0; i < 72; i++) {
    const a = (i / 72) * Math.PI * 2;
    const v = samplePatchMean(
      gray,
      w,
      h,
      cx + Math.cos(a) * BEACON_RADIUS * rx,
      cy + Math.sin(a) * BEACON_RADIUS * ry,
      beaconPatch,
    );
    samples72[i] = v;
    if (v < darkestVal) {
      darkestVal = v;
      darkestIdx = i;
    }
  }

  // Estimate bright white background from Ring 0 excluding +/- 25 deg around the beacon
  const bgValues: number[] = [];
  for (let i = 0; i < 72; i++) {
    const dist = Math.min((i - darkestIdx + 72) % 72, (darkestIdx - i + 72) % 72);
    if (dist >= 6) bgValues.push(samples72[i]);
  }
  bgValues.sort((a, b) => a - b);
  const whiteRef = bgValues[Math.floor(bgValues.length * 0.65)] ?? 220;
  const darkRef = darkestVal;
  if (whiteRef - darkRef < 25) return null;

  // 2. Sub-degree refinement of orientation angle theta0
  const coarseAngle = (darkestIdx / 72) * Math.PI * 2;
  let bestAngle = coarseAngle;
  let bestVal = darkestVal;
  for (let step = -12; step <= 12; step++) {
    const a = coarseAngle + (step * 0.5 * Math.PI) / 180;
    const v = samplePatchMean(
      gray,
      w,
      h,
      cx + Math.cos(a) * BEACON_RADIUS * rx,
      cy + Math.sin(a) * BEACON_RADIUS * ry,
      beaconPatch,
    );
    if (v < bestVal) {
      bestVal = v;
      bestAngle = a;
    }
  }

  // 3. Sample the 56 orbital dot positions and verify CRC-16 with small angle & threshold tolerances
  const dotPatch = Math.max(1, avgR * 0.022);
  const angleNudges = [0, 0.02, -0.02, 0.04, -0.04];
  const thresholdRatios = [0.54, 0.46, 0.62, 0.38, 0.7];

  for (const nudge of angleNudges) {
    const theta0 = bestAngle + nudge;
    const dotLuma: number[] = new Array(VISUAL_FRAME_BITS);
    let bitIdx = 0;
    for (const ring of DATA_RINGS) {
      for (let i = 0; i < ring.count; i++) {
        const a = theta0 + ((i + ring.phaseOffset) / ring.count) * Math.PI * 2;
        dotLuma[bitIdx++] = samplePatchMean(
          gray,
          w,
          h,
          cx + Math.cos(a) * ring.radius * rx,
          cy + Math.sin(a) * ring.radius * ry,
          dotPatch,
        );
      }
    }

    for (const ratio of thresholdRatios) {
      const thresh = darkRef + (whiteRef - darkRef) * ratio;
      const bits = new Array<number>(VISUAL_FRAME_BITS);
      for (let i = 0; i < VISUAL_FRAME_BITS; i++) {
        bits[i] = dotLuma[i] < thresh ? 1 : 0;
      }
      const decoded = decodeVisualFrameBytes(bitsToBytes(bits));
      if (decoded) {
        return decoded;
      }
    }
  }

  return null;
}

/**
 * Decodes a single visual transfer frame from raw RGBA image pixels (e.g. from
 * an HTMLCanvasElement or camera video frame). Handles arbitrary rotation,
 * scale, elliptical tilt, and lighting changes.
 */
export function decodeVisualFrameFromRGBA(
  rgba: Uint8ClampedArray | Uint8Array,
  width: number,
  height: number,
): DecodedVisualFrame | null {
  if (width < 48 || height < 48) return null;

  // Crop center square and downsample to <= 240x240 grayscale for ~1-2ms mobile speed
  const side = Math.min(width, height);
  const offsetX = Math.floor((width - side) / 2);
  const offsetY = Math.floor((height - side) / 2);
  const target = Math.min(240, side);
  const gray = new Uint8Array(target * target);

  let sum = 0;
  let minLuma = 255;
  let maxLuma = 0;
  for (let y = 0; y < target; y++) {
    const sy = offsetY + Math.floor((y * side) / target);
    const srcRow = sy * width;
    const dstRow = y * target;
    for (let x = 0; x < target; x++) {
      const sx = offsetX + Math.floor((x * side) / target);
      const p = (srcRow + sx) * 4;
      const luma = (77 * rgba[p] + 150 * rgba[p + 1] + 29 * rgba[p + 2]) >> 8;
      gray[dstRow + x] = luma;
      sum += luma;
      if (luma < minLuma) minLuma = luma;
      if (luma > maxLuma) maxLuma = luma;
    }
  }

  if (maxLuma - minLuma < 30) return null;
  const mean = sum / gray.length;

  // Try a small set of adaptive binarization thresholds for outer ring detection
  const thresholds = [
    Math.round((minLuma + maxLuma) * 0.5),
    Math.round(mean * 0.78),
    Math.round(minLuma + (maxLuma - minLuma) * 0.38),
    Math.round(minLuma + (maxLuma - minLuma) * 0.62),
  ];

  for (const t of thresholds) {
    const candidates = findRingCandidates(gray, target, target, t);
    for (const cand of candidates) {
      const decoded = tryDecodeCandidate(gray, target, target, cand);
      if (decoded) return decoded;
    }
  }

  return null;
}

export interface AssemblerProgress {
  sessionTag: number | null;
  receivedFrames: boolean[];
  collectedCount: number;
  totalFrames: number;
  complete: boolean;
  tokenHex: string | null;
}

/**
 * Stateful multi-frame collector that reassembles the 4 visual frames into the
 * original 12-byte (24-hex-char) transfer token, in any arrival order.
 */
export class VisualTransferAssembler {
  private sessionTag: number | null = null;
  private chunks: Array<Uint8Array | null> = new Array(VISUAL_TOTAL_FRAMES).fill(null);

  reset(): void {
    this.sessionTag = null;
    this.chunks = new Array(VISUAL_TOTAL_FRAMES).fill(null);
  }

  push(frame: DecodedVisualFrame): AssemblerProgress {
    if (this.sessionTag !== null && this.sessionTag !== frame.sessionTag) {
      // New visual session started — reset collector cleanly
      this.reset();
    }
    this.sessionTag = frame.sessionTag;
    this.chunks[frame.frameIndex] = frame.payload;
    return this.getProgress();
  }

  getProgress(): AssemblerProgress {
    const receivedFrames = this.chunks.map((c) => c !== null);
    const collectedCount = receivedFrames.filter(Boolean).length;
    const complete = collectedCount === VISUAL_TOTAL_FRAMES;

    let tokenHex: string | null = null;
    if (complete) {
      const full = new Uint8Array(VISUAL_TOKEN_BYTES);
      for (let i = 0; i < VISUAL_TOTAL_FRAMES; i++) {
        full.set(this.chunks[i]!, i * 3);
      }
      // Double-check sessionTag consistency across the full assembled token
      if (computeSessionTag(full) === this.sessionTag) {
        tokenHex = bytesToHex(full);
      } else {
        this.reset();
        return this.getProgress();
      }
    }

    return {
      sessionTag: this.sessionTag,
      receivedFrames,
      collectedCount,
      totalFrames: VISUAL_TOTAL_FRAMES,
      complete: tokenHex !== null,
      tokenHex,
    };
  }
}
