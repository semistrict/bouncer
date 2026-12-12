import { describe, expect, it } from "vitest";
import { randomToken } from "./crypto";
import {
  LOGIN_TRANSFER_TOKEN_BYTES,
  buildScanUrl,
  decideClaim,
  formatConfirmCode,
  isLoginTransferToken,
  parseScanHash,
  parseScanUrlToken,
} from "./login-transfer-core";

const NOW = 1_000_000;
const LIVE = NOW + 1;
const DEAD = NOW;

describe("scan URL", () => {
  it("round-trips a freshly generated token through the URL fragment", () => {
    const token = randomToken(LOGIN_TRANSFER_TOKEN_BYTES);
    const url = new URL(buildScanUrl("https://bouncer.semistrict.com", token));
    expect(url.pathname).toBe("/scan");
    expect(url.search).toBe("");
    expect(parseScanHash(url.hash)).toBe(token);
  });

  it("rejects a malformed or missing token", () => {
    expect(parseScanHash("")).toBeNull();
    expect(parseScanHash("#t=short")).toBeNull();
    expect(parseScanHash("#t=AbCdEfGhIjKlMnOpQrSt_+")).toBeNull();
    expect(isLoginTransferToken("AbCdEfGhIjKlMnOpQrSt_-")).toBe(true);
  });

  it("extracts a token only from a matching-origin /scan URL", () => {
    const token = randomToken(LOGIN_TRANSFER_TOKEN_BYTES);
    const origin = "https://bouncer.semistrict.com";
    expect(parseScanUrlToken(buildScanUrl(origin, token), origin)).toBe(token);
    expect(parseScanUrlToken(`  ${buildScanUrl(origin, token)}  `, origin)).toBe(token);
    expect(parseScanUrlToken(buildScanUrl("https://evil.example", token), origin)).toBeNull();
    expect(parseScanUrlToken(`${origin}/login#t=${token}`, origin)).toBeNull();
    expect(parseScanUrlToken("not-a-url", origin)).toBeNull();
  });
});

describe("decideClaim", () => {
  it("claims a live token of a pending transfer", () => {
    expect(
      decideClaim({
        now: NOW,
        claimedBySameToken: null,
        token: { expiresAt: LIVE },
        transfer: { status: "pending", expiresAt: LIVE },
      }),
    ).toBe("claimed");
  });

  it("rejects an unknown token", () => {
    expect(
      decideClaim({ now: NOW, claimedBySameToken: null, token: null, transfer: null }),
    ).toBe("not_found");
  });

  it("rejects a token past its lifetime even though the transfer is still waiting", () => {
    expect(
      decideClaim({
        now: NOW,
        claimedBySameToken: null,
        token: { expiresAt: DEAD },
        transfer: { status: "pending", expiresAt: LIVE },
      }),
    ).toBe("expired");
  });

  it("rejects a live token of an expired transfer", () => {
    expect(
      decideClaim({
        now: NOW,
        claimedBySameToken: null,
        token: { expiresAt: LIVE },
        transfer: { status: "pending", expiresAt: DEAD },
      }),
    ).toBe("expired");
  });

  it("rejects an older token of a transfer another scan already claimed", () => {
    expect(
      decideClaim({
        now: NOW,
        claimedBySameToken: null,
        token: { expiresAt: LIVE },
        transfer: { status: "scanned", expiresAt: LIVE },
      }),
    ).toBe("used");
  });

  it("lets the claiming phone reload while the transfer awaits its decision", () => {
    expect(
      decideClaim({
        now: NOW,
        claimedBySameToken: { status: "scanned", expiresAt: LIVE },
        token: null,
        transfer: null,
      }),
    ).toBe("claimed");
  });

  it("rejects the claiming token once the transfer was decided or expired", () => {
    expect(
      decideClaim({
        now: NOW,
        claimedBySameToken: { status: "approved", expiresAt: LIVE },
        token: null,
        transfer: null,
      }),
    ).toBe("used");
    expect(
      decideClaim({
        now: NOW,
        claimedBySameToken: { status: "scanned", expiresAt: DEAD },
        token: null,
        transfer: null,
      }),
    ).toBe("expired");
  });

  it("never lets a push transfer QR token be claimed twice", () => {
    expect(
      decideClaim({
        now: NOW,
        claimedBySameToken: { direction: "push", status: "scanned", expiresAt: LIVE },
        token: null,
        transfer: null,
      }),
    ).toBe("used");
  });
});

describe("formatConfirmCode", () => {
  it("formats 4 digits with a dash for easy visual comparison", () => {
    expect(formatConfirmCode("4892")).toBe("48-92");
    expect(formatConfirmCode("00-07")).toBe("00-07");
    expect(formatConfirmCode("12")).toBe("12");
  });
});
