/**
 * The avatar picker on the consent screen (docs/avatars-design.md, "User choice"): the avatars a
 * user may choose from in the app they are signing in to, and saving their pick on approval.
 *
 * Previews are read-only (`getAppPairwiseSub` reserves nothing); only an approved sign-in saves.
 */
import type { AvatarSpec, AvatarStyle } from "@bouncer/client/avatar";
import type { AppRecord } from "@/do";
import type { AppPolicy } from "./app-policy";
import { UNBOUND_CLIENTS_ORIGIN, appDisplayName, getAppPairwiseSub } from "./apps";
import {
  type AvatarChoice,
  avatarSpecFor,
  effectiveAvatarChoice,
  isAvatarVariant,
} from "./avatar";
import { getMembershipStub } from "./db";
import { getSigningKey } from "./issuer-keys";
import { isTemporaryUserId } from "./temporary-account-core";

/** One avatar the user can pick: what to save, and what to draw. */
export interface AvatarOption {
  style: AvatarStyle;
  variant: number;
  spec: AvatarSpec;
}

export interface AvatarPicker {
  /** The app whose avatar this is: the app signed in to, by the name Bouncer shows for it. */
  appName: string;
  /** The avatar the app gets now (their pick, or the app's default). */
  current: AvatarOption;
  /** Alternatives: this page's variants, cycling through the app's styles. */
  options: AvatarOption[];
  page: number;
}

export const AVATAR_PICKER_PAGE_SIZE = 8;
/** Pages never run past the variant range. */
export const MAX_AVATAR_PICKER_PAGE = Math.floor(2 ** 31 / AVATAR_PICKER_PAGE_SIZE) - 2;

/**
 * Whether users pick their avatar in `app`. Not in the placeholder app every dynamic client without
 * a resource signs in to: those clients are unrelated, so one's pick must not carry over to another.
 */
export function offersAvatarChoice(app: Pick<AppRecord, "clientId">): boolean {
  return app.clientId !== UNBOUND_CLIENTS_ORIGIN;
}

/**
 * The picker for `user` in `app` (the app signed in to: an RFC 8707 resource's), with their saved
 * pick there. Null for a temporary account, which never consents, and where users pick none
 * ({@link offersAvatarChoice}).
 */
export async function avatarPicker(params: {
  app: Pick<AppRecord, "id" | "clientId" | "origin" | "name">;
  policy: AppPolicy;
  user: { id: string };
  choice: AvatarChoice;
  page: number;
}): Promise<AvatarPicker | null> {
  if (isTemporaryUserId(params.user.id) || !offersAvatarChoice(params.app)) return null;
  const config = params.policy.avatar;
  const page = Math.min(Math.max(0, Math.floor(params.page)), MAX_AVATAR_PICKER_PAGE);
  const { pairwiseSecret } = await getSigningKey();
  const sub = await getAppPairwiseSub(params.app, params.user.id, pairwiseSecret);
  const option = async (style: AvatarStyle, variant: number): Promise<AvatarOption> => ({
    style,
    variant,
    spec: await avatarSpecFor({ config, subject: sub, style, variant, pairwiseSecret }),
  });

  const chosen = effectiveAvatarChoice(config, params.choice);
  const candidates: Array<{ style: AvatarStyle; variant: number }> = [];
  for (let i = 0; i < AVATAR_PICKER_PAGE_SIZE; i++) {
    const n = page * AVATAR_PICKER_PAGE_SIZE + i;
    const candidate = { style: config.styles[n % config.styles.length], variant: n + 1 };
    if (candidate.style !== chosen.style || candidate.variant !== chosen.variant) {
      candidates.push(candidate);
    }
  }
  const [current, ...options] = await Promise.all([
    option(chosen.style, chosen.variant),
    ...candidates.map((c) => option(c.style, c.variant)),
  ]);
  return { appName: appDisplayName(params.app, params.policy), current, options, page };
}

export class AvatarChoiceError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "AvatarChoiceError";
  }
}

/**
 * Saves the avatar `user` picked on the consent screen of `app`, once their sign-in is approved
 * (their app membership exists). Rejects a style the app does not offer or a variant out of range.
 */
export async function saveAvatarChoice(params: {
  app: Pick<AppRecord, "id" | "clientId">;
  policy: AppPolicy;
  user: { id: string; email: string };
  style: string;
  variant: number;
}): Promise<void> {
  if (!offersAvatarChoice(params.app)) throw new AvatarChoiceError("This app does not offer avatar choices");
  const style = params.policy.avatar.styles.find((s) => s === params.style);
  if (!style) throw new AvatarChoiceError("This app does not offer that avatar style");
  if (!isAvatarVariant(params.variant)) throw new AvatarChoiceError("Invalid avatar choice");
  const saved = await getMembershipStub(params.app.id, params.user.email).setAvatarChoice({
    userId: params.user.id,
    style,
    variant: params.variant,
  });
  if (!saved) throw new AvatarChoiceError("Your avatar could not be saved; please sign in again");
}
