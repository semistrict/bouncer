import { normalizePersonNamePart } from "./age";

/**
 * Binding a consent decision to what the consent page actually showed. The policy is reloaded at
 * approval and may have changed since the page rendered (a new bouncer.json), so the page submits
 * the disclosures it asked for, and approval never releases more than that. Pure: unit-tested.
 */

/** The disclosure fields a consent form submits. */
export interface ConsentForm {
  /** The page asked the user to share their first and last name (and showed the fields). */
  requested_name?: boolean;
  first_name?: string;
  last_name?: string;
}

/** The policy asks for more than the page the user approved showed. */
export class ConsentChangedError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "ConsentChangedError";
  }
}

/**
 * The names the user agreed to share, or null when the policy does not request names. When it
 * does, the page must have asked: names are taken from the form only, never filled in from the
 * stored profile.
 */
export function consentedName(
  policyRequestsName: boolean,
  form: ConsentForm,
): { firstName: string; lastName: string } | null {
  if (!policyRequestsName) return null;
  if (form.requested_name !== true) {
    throw new ConsentChangedError(
      "This app now asks for your first and last name. Reload the page to review the request and confirm again.",
    );
  }
  return {
    firstName: normalizePersonNamePart(form.first_name ?? "", "First name"),
    lastName: normalizePersonNamePart(form.last_name ?? "", "Last name"),
  };
}
