import { describe, expect, it } from "vitest";
import {
  calculateAgeYears,
  meetsMinAge,
  normalizePersonNamePart,
  validateDateOfBirth,
  validateMinAge,
} from "./age";

describe("age & DOB helpers", () => {
  const fixedNow = new Date(Date.UTC(2026, 11, 3)); // 2026-12-03

  it("calculates exact age across birthday boundaries and leap years", () => {
    expect(calculateAgeYears("2008-12-03", fixedNow)).toBe(18);
    expect(calculateAgeYears("2008-12-04", fixedNow)).toBe(17);
    expect(calculateAgeYears("2000-02-29", new Date(Date.UTC(2026, 1, 28)))).toBe(25);
    expect(calculateAgeYears("2000-02-29", new Date(Date.UTC(2026, 2, 1)))).toBe(26);
  });

  it("evaluates meetsMinAge cleanly", () => {
    expect(meetsMinAge("2008-12-03", 18, fixedNow)).toBe(true);
    expect(meetsMinAge("2008-12-04", 18, fixedNow)).toBe(false);
    expect(meetsMinAge(null, 18, fixedNow)).toBe(false);
    expect(meetsMinAge(null, null, fixedNow)).toBe(true);
  });

  it("validates DOB format, real calendar dates, and future/unrealistic dates", () => {
    expect(validateDateOfBirth("1995-05-20", fixedNow)).toBe("1995-05-20");
    expect(() => validateDateOfBirth("1995/05/20", fixedNow)).toThrow();
    expect(() => validateDateOfBirth("2020-02-30", fixedNow)).toThrow();
    expect(() => validateDateOfBirth("2026-12-04", fixedNow)).toThrow();
    expect(() => validateDateOfBirth("1800-01-01", fixedNow)).toThrow();
  });

  it("validates min_age bounds", () => {
    expect(validateMinAge(undefined)).toBeNull();
    expect(validateMinAge(null)).toBeNull();
    expect(validateMinAge(13)).toBe(13);
    expect(validateMinAge(18)).toBe(18);
    expect(validateMinAge(21)).toBe(21);
    expect(() => validateMinAge(0)).toThrow();
    expect(() => validateMinAge(121)).toThrow();
    expect(() => validateMinAge(18.5)).toThrow();
    expect(() => validateMinAge("18")).toThrow();
  });

  it("normalizes person name parts", () => {
    expect(normalizePersonNamePart("  Ada   Mary ", "First name")).toBe("Ada Mary");
    expect(() => normalizePersonNamePart("   ", "First name")).toThrow();
    expect(() => normalizePersonNamePart("a".repeat(81), "Last name")).toThrow();
  });
});
