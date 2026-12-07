/**
 * The rules of admin impersonation (docs/impersonation-design.md), free of storage: who may act,
 * as whom, and for how long. lib/impersonation.ts gathers the facts and applies them at start,
 * code exchange, refresh, userinfo and introspection.
 */

/** An impersonation lasts at most this long from its start, and never extends (protocol constant). */
export const IMPERSONATION_TTL_MS = 60 * 60 * 1000;

/** ID and access tokens of an impersonated grant live this long, capped at the impersonation's end. */
export const IMPERSONATION_TOKEN_TTL_SEC = 600;

/** The actor's direct email proof at Bouncer must be at most this old to start one. */
export const IMPERSONATION_FRESH_AUTH_MS = 10 * 60 * 1000;

/**
 * How a Bouncer session was created. Only a direct email proof in this browser counts as fresh
 * authentication for an impersonation: `email_poll` hands a session to the browser that started a
 * sign-in on someone else's click, and `transfer` is approved by an already signed-in phone.
 */
export type SessionAuthMethod = "email_link" | "email_code" | "email_poll" | "transfer";

const DIRECT_EMAIL_PROOF: ReadonlySet<string> = new Set<SessionAuthMethod>(["email_link", "email_code"]);

/** `user`: act as another user of the app. `org`: enter an organization of the app as yourself. */
export type ImpersonationKind = "user" | "org";

/** Why an impersonation may not start, or must end. Also the audit log's end `reason`. */
export type ImpersonationRefusal =
  | "impersonation_disabled"
  | "insecure_origin"
  | "actor_not_admin"
  | "actor_not_allowed"
  | "actor_signed_out"
  | "target_is_actor"
  | "target_is_admin"
  | "target_not_signed_in"
  | "target_not_allowed"
  | "target_not_in_org"
  | "workspace_not_selectable"
  | "org_not_found"
  | "expired"
  | "revoked";

/** Why an impersonation ended (`impersonation.ended`'s `reason`). */
export type ImpersonationEndReason =
  | "stopped"
  | "ended_by_admin"
  | "replaced"
  | Exclude<ImpersonationRefusal, "insecure_origin" | "target_is_actor" | "expired">;

/** The facts every check needs, gathered by lib/impersonation.ts. */
export interface ImpersonationFacts {
  /** The app's policy has `impersonation_supported`. */
  impersonationSupported: boolean;
  /** The app runs on `https`, or on loopback `http`. */
  encryptedOrigin: boolean;
  actor: {
    userId: string;
    /** `isAppAdmin(policy, actor.email)`: the superadmin, or one of the policy's `admins`. */
    isAppAdmin: boolean;
    /** Meets the app's `min_age`: the actor is the person using the app. */
    meetsMinAge: boolean;
    /** The Bouncer session that confirms (at start) or started (afterwards) it is live. */
    sessionLive: boolean;
  };
  kind: ImpersonationKind;
  /** For `user`: the user acted as. */
  target?: {
    userId: string;
    isAppAdmin: boolean;
    /** Signed in to this app themselves (`subjects.signed_in_at`). */
    signedIn: boolean;
    /** Approved in the app (not waitlisted or denied) and meets its `min_age`. */
    allowed: boolean;
    /**
     * They could sign in without an organization themselves: the app has no `orgs`, or they have
     * no active org (a normal sign-in lands a member of orgs in one of them).
     */
    personalSelectable: boolean;
  };
  /** The org asked for (`user` with an org, or `org`), or null for a personal workspace. */
  org: {
    /** It exists in this app. */
    exists: boolean;
    /** For `user`: the target is an active member of it. */
    targetActiveMember: boolean;
  } | null;
}

/**
 * The first reason `facts` refuse an impersonation, or null when it may go ahead. The same rule
 * decides whether one may start and whether a live one must end.
 */
export function impersonationRefusal(facts: ImpersonationFacts): ImpersonationRefusal | null {
  if (!facts.impersonationSupported) return "impersonation_disabled";
  if (!facts.encryptedOrigin) return "insecure_origin";
  if (!facts.actor.isAppAdmin) return "actor_not_admin";
  if (!facts.actor.meetsMinAge) return "actor_not_allowed";
  if (!facts.actor.sessionLive) return "actor_signed_out";
  if (facts.kind === "org") {
    // Entering an organization as yourself needs one, and only that it exists.
    return facts.org?.exists ? null : "org_not_found";
  }
  const target = facts.target;
  if (!target) return "target_not_signed_in";
  if (target.userId === facts.actor.userId) return "target_is_actor";
  // Never an admin of the app: never the superadmin, never another policy admin.
  if (target.isAppAdmin) return "target_is_admin";
  if (!target.signedIn) return "target_not_signed_in";
  if (!target.allowed) return "target_not_allowed";
  if (facts.org) {
    if (!facts.org.exists) return "org_not_found";
    if (!facts.org.targetActiveMember) return "target_not_in_org";
  } else if (!target.personalSelectable) {
    return "workspace_not_selectable";
  }
  return null;
}

/** The scope every impersonation asks for and is granted: an ID token, and a family bounded by it. */
export const IMPERSONATION_SCOPE = "openid offline_access";

/**
 * Why an impersonation request (on `/impersonate`) is malformed, or null: it names no resource
 * (its only audience is the app), asks for exactly {@link IMPERSONATION_SCOPE}, and carries the
 * `state` and `nonce` that tie the callback to the flow that started it.
 */
export function impersonationRequestError(request: {
  scope: string;
  state?: string;
  nonce?: string;
  resource?: string;
}): { code: string; message: string } | null {
  if (request.resource?.trim()) {
    return { code: "invalid_target", message: "An impersonation takes no resource: its only audience is the app." };
  }
  const scopes = new Set(request.scope.split(/\s+/).filter(Boolean));
  if (scopes.size !== 2 || !scopes.has("openid") || !scopes.has("offline_access")) {
    return { code: "invalid_scope", message: `An impersonation's scope is exactly "${IMPERSONATION_SCOPE}".` };
  }
  if (!request.state || !request.nonce) {
    return { code: "invalid_request", message: "An impersonation request needs a state and a nonce." };
  }
  return null;
}

/** Whether a Bouncer session is a direct email proof, made at most {@link IMPERSONATION_FRESH_AUTH_MS} ago. */
export function isFreshEmailProof(
  session: { authMethod: string | null; createdAt: number },
  now: number,
): boolean {
  return (
    session.authMethod !== null &&
    DIRECT_EMAIL_PROOF.has(session.authMethod) &&
    now - session.createdAt <= IMPERSONATION_FRESH_AUTH_MS &&
    session.createdAt <= now
  );
}

/** Whether an app origin carries cookies encrypted: `https`, or `http` on loopback (development). */
export function isEncryptedAppOrigin(origin: string): boolean {
  try {
    const url = new URL(origin);
    if (url.protocol === "https:") return true;
    return (
      url.protocol === "http:" &&
      (url.hostname === "localhost" || url.hostname === "127.0.0.1" || url.hostname === "[::1]")
    );
  } catch {
    return false;
  }
}

/** When an impersonated token issued at `iatSec` expires: 10 minutes, never past the impersonation's end. */
export function impersonatedTokenExp(iatSec: number, expiresAtMs: number): number {
  return Math.min(iatSec + IMPERSONATION_TOKEN_TTL_SEC, Math.floor(expiresAtMs / 1000));
}

/** Messages shown to the admin on Bouncer's page (never to the impersonated user). */
export const IMPERSONATION_REFUSAL_MESSAGES: Record<ImpersonationRefusal, string> = {
  impersonation_disabled: "This app does not allow impersonation (impersonation_supported is off in its policy).",
  insecure_origin: "Impersonation needs an app on https (or loopback http for development).",
  actor_not_admin: "Only an admin of this app, or Bouncer's administrator, can impersonate its users.",
  actor_not_allowed: "You do not meet this app's minimum age yourself.",
  actor_signed_out: "Your Bouncer session ended. Sign in again.",
  target_is_actor: "That is you. To enter an organization as yourself, choose it without a user.",
  target_is_admin: "Admins of an app cannot be impersonated.",
  target_not_signed_in: "That user has not signed in to this app themselves.",
  target_not_allowed: "That user is not allowed in this app (waitlisted, denied, or under its minimum age).",
  target_not_in_org: "That user is not an active member of that organization.",
  workspace_not_selectable:
    "That user belongs to organizations, so they never use the app without one: choose one of their organizations.",
  org_not_found: "That organization does not exist in this app.",
  expired: "This impersonation has ended.",
  revoked: "This impersonation has ended.",
};
