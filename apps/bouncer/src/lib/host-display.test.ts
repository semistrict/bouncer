import { describe, expect, it } from "vitest";
import { isBarePublicSuffix, parseHostDisplay } from "./host-display";

describe("parseHostDisplay (Public Suffix List)", () => {
  it("preserves full hostname and URL for standard subdomains", () => {
    const info = parseHostDisplay("https://d7.semistrict.com/api/auth/callback");
    expect(info.fullHostname).toBe("d7.semistrict.com");
    expect(info.fullUrl).toBe("https://d7.semistrict.com/api/auth/callback");
    expect(info.protocol).toBe("https://");
    expect(info.subdomainPrefix).toBe("d7.");
    expect(info.registrableDomain).toBe("semistrict.com");
    expect(info.publicSuffix).toBe("com");
    expect(info.isPrivatePublicSuffix).toBe(false);
    expect(info.pathAndQuery).toBe("/api/auth/callback");
  });

  it("recognizes multi-label ICANN public suffixes like co.uk", () => {
    const info = parseHostDisplay("https://app.acme.co.uk/auth/cb");
    expect(info.fullHostname).toBe("app.acme.co.uk");
    expect(info.subdomainPrefix).toBe("app.");
    expect(info.registrableDomain).toBe("acme.co.uk");
    expect(info.publicSuffix).toBe("co.uk");
    expect(info.isPrivatePublicSuffix).toBe(false);
  });

  it("recognizes PRIVATE Public Suffix List shared hosts (herokuapp.com, github.io, vercel.app)", () => {
    const heroku = parseHostDisplay("https://my-app.herokuapp.com/oauth/callback");
    expect(heroku.fullHostname).toBe("my-app.herokuapp.com");
    expect(heroku.subdomainPrefix).toBe("");
    expect(heroku.registrableDomain).toBe("my-app.herokuapp.com");
    expect(heroku.publicSuffix).toBe("herokuapp.com");
    expect(heroku.isPrivatePublicSuffix).toBe(true);

    const herokuSub = parseHostDisplay("https://staging.my-app.herokuapp.com/cb");
    expect(herokuSub.fullHostname).toBe("staging.my-app.herokuapp.com");
    expect(herokuSub.subdomainPrefix).toBe("staging.");
    expect(herokuSub.registrableDomain).toBe("my-app.herokuapp.com");
    expect(herokuSub.publicSuffix).toBe("herokuapp.com");
    expect(herokuSub.isPrivatePublicSuffix).toBe(true);

    const ghPages = parseHostDisplay("https://alice.github.io/demo");
    expect(ghPages.registrableDomain).toBe("alice.github.io");
    expect(ghPages.publicSuffix).toBe("github.io");
    expect(ghPages.isPrivatePublicSuffix).toBe(true);
  });

  it("handles localhost and loopback IP addresses with ports", () => {
    const info = parseHostDisplay("http://127.0.0.1:4321/callback");
    expect(info.fullHostname).toBe("127.0.0.1:4321");
    expect(info.fullUrl).toBe("http://127.0.0.1:4321/callback");
    expect(info.registrableDomain).toBe("127.0.0.1");
    expect(info.port).toBe(":4321");
    expect(info.pathAndQuery).toBe("/callback");
    expect(info.isPrivatePublicSuffix).toBe(false);
  });

  it("detects bare public suffixes without blocking normal or .test domains", () => {
    expect(isBarePublicSuffix("com")).toBe(true);
    expect(isBarePublicSuffix("co.uk")).toBe(true);
    expect(isBarePublicSuffix("herokuapp.com")).toBe(true);
    expect(isBarePublicSuffix("github.io")).toBe(true);

    expect(isBarePublicSuffix("my-app.herokuapp.com")).toBe(false);
    expect(isBarePublicSuffix("semistrict.com")).toBe(false);
    expect(isBarePublicSuffix("acme.co.uk")).toBe(false);
    expect(isBarePublicSuffix("partner.test")).toBe(false);
  });
});
