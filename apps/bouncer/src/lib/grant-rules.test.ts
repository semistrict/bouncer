import { describe, expect, it } from "vitest";
import {
  grantManifestRequirement,
  mayIssueIdToken,
  parseActSubHeader,
  resolveRequestedOrg,
} from "./grant-rules";

describe("grant rules", () => {
  it("lets only a CIMD client's own-origin grant go without a bouncer.json", () => {
    const cimd = "https://tool.example.com/oauth/client.json";
    expect(grantManifestRequirement(cimd, "https://tool.example.com", null)).toBe("optional");
    expect(grantManifestRequirement(cimd, "https://tool.example.com", "https://tool.example.com/mcp")).toBe(
      "required",
    );
    expect(grantManifestRequirement(cimd, "https://app.example.com", null)).toBe("required");
    expect(grantManifestRequirement("https://app.example.com", "https://app.example.com", null)).toBe("required");
    expect(grantManifestRequirement("cli_123", "https://app.example.com", null)).toBe("required");
  });

  it("issues an ID token only for claims from the client's own tenant", () => {
    expect(mayIssueIdToken("https://app.example.com", null)).toBe(true);
    expect(mayIssueIdToken("https://app.example.com", "https://app.example.com/mcp")).toBe(true);
    // Another origin's resource: its tenant's claims must not reach this client's ID token.
    expect(mayIssueIdToken("https://app.example.com", "https://other.example.com/mcp")).toBe(false);
    // A registered client has no origin of its own: never an ID token for a resource.
    expect(mayIssueIdToken(null, "https://app.example.com/mcp")).toBe(false);
    expect(mayIssueIdToken(null, null)).toBe(true);
  });

  it("keeps an org-bound client in its organization", () => {
    expect(resolveRequestedOrg(null, "org_pinned_1234")).toBe("org_pinned_1234");
    expect(resolveRequestedOrg("org_pinned_1234", "org_pinned_1234")).toBe("org_pinned_1234");
    expect(() => resolveRequestedOrg("org_other_5678", "org_pinned_1234")).toThrow(
      "This client is bound to organization org_pinned_1234 and cannot act in another one",
    );
    expect(resolveRequestedOrg(" org_any_9999 ", null)).toBe("org_any_9999");
    expect(resolveRequestedOrg("", null)).toBeNull();
  });

  it("treats only an absent Bouncer-Act-Sub as the app itself", () => {
    expect(parseActSubHeader(null)).toEqual({ as: "app" });
    expect(parseActSubHeader("")).toEqual({ as: "invalid" });
    expect(parseActSubHeader("   ")).toEqual({ as: "invalid" });
    expect(parseActSubHeader(" usr_abc ")).toEqual({ as: "user", sub: "usr_abc" });
  });
});
