import { sha256Base64Url, timingSafeEqual } from "./crypto";
import { getClientIp } from "./rate-limit-core";

const IPV4_RE = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/;

function parseIpv4(input: string): string | null {
  const match = IPV4_RE.exec(input);
  if (!match) return null;
  const octets = match.slice(1).map((part) => Number(part));
  if (octets.some((n) => !Number.isInteger(n) || n < 0 || n > 255)) {
    return null;
  }
  return octets.join(".");
}

function parseIpv6Groups(input: string): number[] | null {
  if (!input.includes(":")) return null;
  const lower = input.toLowerCase();

  // Handle trailing embedded IPv4 (e.g. ::ffff:203.0.113.5)
  let working = lower;
  const lastColon = working.lastIndexOf(":");
  const tail = working.slice(lastColon + 1);
  if (tail.includes(".")) {
    const v4 = parseIpv4(tail);
    if (!v4) return null;
    const [a, b, c, d] = v4.split(".").map(Number);
    const hi = ((a << 8) | b).toString(16);
    const lo = ((c << 8) | d).toString(16);
    working = `${working.slice(0, lastColon + 1)}${hi}:${lo}`;
  }

  const doubleParts = working.split("::");
  if (doubleParts.length > 2) return null;

  const parseSide = (side: string): number[] | null => {
    if (!side) return [];
    const parts = side.split(":");
    const nums: number[] = [];
    for (const part of parts) {
      if (!/^[0-9a-f]{1,4}$/.test(part)) return null;
      nums.push(parseInt(part, 16));
    }
    return nums;
  };

  if (doubleParts.length === 1) {
    const groups = parseSide(doubleParts[0]);
    return groups && groups.length === 8 ? groups : null;
  }

  const left = parseSide(doubleParts[0]);
  const right = parseSide(doubleParts[1]);
  if (!left || !right) return null;
  const missing = 8 - (left.length + right.length);
  if (missing < 1) return null;
  return [...left, ...Array<number>(missing).fill(0), ...right];
}

/**
 * Strictly parses and normalizes a client IPv4 or IPv6 address (returning `null` for any
 * non-IP string). Used for authenticated app-forwarded `Bouncer-Client-IP` headers so malformed
 * values cannot spoof arbitrary rate-limit keys.
 */
export function parseStrictClientIp(rawIp: string | null | undefined): string | null {
  if (!rawIp) return null;
  let cleaned = rawIp.trim();
  if (!cleaned || cleaned.toLowerCase() === "unknown") return null;

  if (cleaned.startsWith("[") && cleaned.endsWith("]")) {
    cleaned = cleaned.slice(1, -1);
  }
  const zoneIdx = cleaned.indexOf("%");
  if (zoneIdx !== -1) {
    cleaned = cleaned.slice(0, zoneIdx);
  }

  const ipv4 = parseIpv4(cleaned);
  if (ipv4) return ipv4;

  const groups = parseIpv6Groups(cleaned);
  if (!groups) return null;

  const isIpv4Mapped =
    groups[0] === 0 &&
    groups[1] === 0 &&
    groups[2] === 0 &&
    groups[3] === 0 &&
    groups[4] === 0 &&
    groups[5] === 0xffff;
  if (isIpv4Mapped) {
    const a = (groups[6] >> 8) & 0xff;
    const b = groups[6] & 0xff;
    const c = (groups[7] >> 8) & 0xff;
    const d = groups[7] & 0xff;
    return `${a}.${b}.${c}.${d}`;
  }

  if ((groups[0] & 0xe000) === 0x2000) {
    return `${groups
      .slice(0, 4)
      .map((g) => g.toString(16))
      .join(":")}::/64`;
  }

  return groups.map((g) => g.toString(16)).join(":");
}

/**
 * Canonicalizes a client IP address for binding short-lived sign-in codes and polling tokens:
 * - IPv4 (including IPv4-mapped IPv6 `::ffff:a.b.c.d`) binds to the exact IPv4 address.
 * - Global unicast IPv6 (`2000::/3`) binds to its `/64` prefix so RFC 8981 privacy address
 *   rotation on the same device/network does not break sign-in, while any other network is denied.
 * - Non-global IPv6 (loopback `::1`, ULA, link-local) binds to the exact full address.
 */
export function normalizeIpForBinding(rawIp: string | null | undefined): string | null {
  if (!rawIp) return null;
  let cleaned = rawIp.trim();
  if (!cleaned || cleaned.toLowerCase() === "unknown") return null;

  const strict = parseStrictClientIp(cleaned);
  if (strict) return strict;

  // Fallback for any unexpected proxy format: normalize case/length
  if (cleaned.startsWith("[") && cleaned.endsWith("]")) {
    cleaned = cleaned.slice(1, -1);
  }
  const zoneIdx = cleaned.indexOf("%");
  if (zoneIdx !== -1) {
    cleaned = cleaned.slice(0, zoneIdx);
  }
  return cleaned.toLowerCase().slice(0, 128);
}

/**
 * Hashes the request's normalized client IP binding so raw IP addresses are never persisted
 * in Durable Object SQLite tables.
 */
export async function computeIpBindingHash(
  request?: Request,
  ipOverride?: string | null,
): Promise<string> {
  const normalized = normalizeIpForBinding(ipOverride ?? getClientIp(request)) ?? "unknown";
  return sha256Base64Url(`ip-bind:v1:${normalized}`);
}

/**
 * Checks whether `requestIpHash` matches a stored `createdIpHash`.
 * Rows created before IP binding rolled out have `storedIpHash === null` and are permitted
 * until they expire naturally.
 */
export function matchesIpBindingHash(
  storedIpHash: string | null | undefined,
  requestIpHash: string,
): boolean {
  if (!storedIpHash) return true;
  return timingSafeEqual(storedIpHash, requestIpHash);
}
