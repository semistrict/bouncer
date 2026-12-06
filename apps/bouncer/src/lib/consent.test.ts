import { describe, expect, it } from "vitest";
import { ConsentChangedError, consentedName } from "./consent";

describe("consentedName", () => {
  it("shares nothing when the policy does not request names, whatever the form sent", () => {
    expect(consentedName(false, {})).toBeNull();
    expect(consentedName(false, { requested_name: true, first_name: "Ada", last_name: "Lovelace" })).toBeNull();
  });

  it("shares the names the page asked for, as submitted", () => {
    expect(
      consentedName(true, { requested_name: true, first_name: "  Ada ", last_name: "King  Lovelace" }),
    ).toEqual({ firstName: "Ada", lastName: "King Lovelace" });
  });

  it("refuses when the policy requests names the page never asked for", () => {
    const form = { first_name: "Ada", last_name: "Lovelace" };
    expect(() => consentedName(true, form)).toThrow(ConsentChangedError);
    expect(() => consentedName(true, form)).toThrow(
      "This app now asks for your first and last name. Reload the page to review the request and confirm again.",
    );
  });

  it("never falls back to stored names: an asked-for name must be submitted", () => {
    expect(() => consentedName(true, { requested_name: true, last_name: "Lovelace" })).toThrow(
      "First name is required",
    );
  });
});
