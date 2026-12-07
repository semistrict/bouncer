import { describe, expect, it } from "vitest";
import { computeIpBindingHash, matchesIpBindingHash, normalizeIpForBinding } from "./ip-binding";

describe("ip-binding", () => {
  it("normalizes IPv4 and unwraps IPv4-mapped IPv6 addresses to exact IPv4", () => {
    expect(normalizeIpForBinding("203.0.113.5")).toBe("203.0.113.5");
    expect(normalizeIpForBinding("  198.51.100.42 ")).toBe("198.51.100.42");
    expect(normalizeIpForBinding("::ffff:203.0.113.5")).toBe("203.0.113.5");
    expect(normalizeIpForBinding("::FFFF:cb00:7105")).toBe("203.0.113.5");
  });

  it("normalizes global unicast IPv6 to its /64 prefix while keeping loopback and ULA exact", () => {
    expect(normalizeIpForBinding("2001:0db8:1234:5678:aaaa:bbbb:cccc:dddd")).toBe(
      "2001:db8:1234:5678::/64",
    );
    expect(normalizeIpForBinding("2001:db8:1234:5678::1")).toBe("2001:db8:1234:5678::/64");
    expect(normalizeIpForBinding("2001:db8:1234:9999::1")).toBe("2001:db8:1234:9999::/64");
    expect(normalizeIpForBinding("::1")).toBe("0:0:0:0:0:0:0:1");
    expect(normalizeIpForBinding("[::1]")).toBe("0:0:0:0:0:0:0:1");
    expect(normalizeIpForBinding("fe80::1%en0")).toBe("fe80:0:0:0:0:0:0:1");
    expect(normalizeIpForBinding("unknown")).toBeNull();
    expect(normalizeIpForBinding("")).toBeNull();
  });

  it("hashes normalized IP bindings consistently and rejects different IPs", async () => {
    const reqV4A = new Request("https://bouncer.semistrict.com/login", {
      headers: { "cf-connecting-ip": "203.0.113.5" },
    });
    const reqV4Mapped = new Request("https://bouncer.semistrict.com/login", {
      headers: { "cf-connecting-ip": "::ffff:203.0.113.5" },
    });
    const reqV4Other = new Request("https://bouncer.semistrict.com/login", {
      headers: { "cf-connecting-ip": "203.0.113.6" },
    });
    const reqV6A = new Request("https://bouncer.semistrict.com/login", {
      headers: { "cf-connecting-ip": "2606:4700:10:20::1" },
    });
    const reqV6SameSlash64 = new Request("https://bouncer.semistrict.com/login", {
      headers: { "cf-connecting-ip": "2606:4700:10:20:abcd:ef01:2345:6789" },
    });
    const reqV6OtherSlash64 = new Request("https://bouncer.semistrict.com/login", {
      headers: { "cf-connecting-ip": "2606:4700:10:21::1" },
    });

    const [hA, hMapped, hOther, h6A, h6Same, h6Other] = await Promise.all([
      computeIpBindingHash(reqV4A),
      computeIpBindingHash(reqV4Mapped),
      computeIpBindingHash(reqV4Other),
      computeIpBindingHash(reqV6A),
      computeIpBindingHash(reqV6SameSlash64),
      computeIpBindingHash(reqV6OtherSlash64),
    ]);

    expect(matchesIpBindingHash(hA, hMapped)).toBe(true);
    expect(matchesIpBindingHash(hA, hOther)).toBe(false);
    expect(matchesIpBindingHash(h6A, h6Same)).toBe(true);
    expect(matchesIpBindingHash(h6A, h6Other)).toBe(false);
    // Legacy rows without stored IP hash remain valid during rollout
    expect(matchesIpBindingHash(null, hOther)).toBe(true);
  });
});
