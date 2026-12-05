const DOB_RE = /^(\d{4})-(\d{2})-(\d{2})$/;

export const MIN_AGE_LOWER_BOUND = 1;
export const MIN_AGE_UPPER_BOUND = 120;
const MAX_PLAUSIBLE_AGE_YEARS = 130;

/**
 * Validates an app's requested `min_age` threshold.
 * Accepts `null` / `undefined` (no age restriction) or an integer between 1 and 120.
 */
export function validateMinAge(value: unknown): number | null {
  if (value === undefined || value === null || value === "") {
    return null;
  }
  if (typeof value !== "number" || !Number.isInteger(value)) {
    throw new Error("min_age must be an integer between 1 and 120");
  }
  if (value < MIN_AGE_LOWER_BOUND || value > MIN_AGE_UPPER_BOUND) {
    throw new Error(`min_age must be between ${MIN_AGE_LOWER_BOUND} and ${MIN_AGE_UPPER_BOUND}`);
  }
  return value;
}

/**
 * Validates and normalizes a date of birth string (`YYYY-MM-DD`).
 * Rejects invalid calendar dates (e.g. `2020-02-30`), future dates, or ages over 130 years.
 */
export function validateDateOfBirth(raw: string, now: Date = new Date()): string {
  const clean = raw.trim();
  const match = DOB_RE.exec(clean);
  if (!match) {
    throw new Error("Date of birth must be in YYYY-MM-DD format");
  }
  const year = Number.parseInt(match[1], 10);
  const month = Number.parseInt(match[2], 10);
  const day = Number.parseInt(match[3], 10);

  if (month < 1 || month > 12 || day < 1 || day > 31) {
    throw new Error("Please enter a valid date of birth");
  }

  // Verify calendar validity (e.g. Feb 30 rolls over in Date.UTC)
  const check = new Date(Date.UTC(year, month - 1, day));
  if (
    check.getUTCFullYear() !== year ||
    check.getUTCMonth() !== month - 1 ||
    check.getUTCDate() !== day
  ) {
    throw new Error("Please enter a valid calendar date of birth");
  }

  const todayYear = now.getUTCFullYear();
  const todayMonth = now.getUTCMonth() + 1;
  const todayDay = now.getUTCDate();

  if (
    year > todayYear ||
    (year === todayYear && (month > todayMonth || (month === todayMonth && day > todayDay)))
  ) {
    throw new Error("Date of birth cannot be in the future");
  }

  const age = calculateAgeYears(clean, now);
  if (age > MAX_PLAUSIBLE_AGE_YEARS) {
    throw new Error("Please enter a valid date of birth");
  }

  return clean;
}

/**
 * Computes exact completed years of age from a `YYYY-MM-DD` date of birth in UTC.
 * For leap-day birthdays (Feb 29), a user turns a year older on Mar 1 in non-leap years.
 */
export function calculateAgeYears(dob: string, now: Date = new Date()): number {
  const match = DOB_RE.exec(dob.trim());
  if (!match) return -1;
  const birthYear = Number.parseInt(match[1], 10);
  const birthMonth = Number.parseInt(match[2], 10);
  const birthDay = Number.parseInt(match[3], 10);

  const todayYear = now.getUTCFullYear();
  const todayMonth = now.getUTCMonth() + 1;
  const todayDay = now.getUTCDate();

  let age = todayYear - birthYear;
  if (todayMonth < birthMonth || (todayMonth === birthMonth && todayDay < birthDay)) {
    age -= 1;
  }
  return age;
}

export function meetsMinAge(
  dob: string | null | undefined,
  minAge: number | null | undefined,
  now: Date = new Date(),
): boolean {
  if (!minAge || minAge <= 0) return true;
  if (!dob) return false;
  return calculateAgeYears(dob, now) >= minAge;
}

export function normalizePersonNamePart(raw: string, label: string): string {
  const clean = raw.trim().replace(/\s+/g, " ");
  if (!clean) {
    throw new Error(`${label} is required`);
  }
  if (clean.length > 80) {
    throw new Error(`${label} must be 80 characters or fewer`);
  }
  return clean;
}
