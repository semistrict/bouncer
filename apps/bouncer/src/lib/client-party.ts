import type { AppRecord } from "@/do";
import { tryLoadAppManifest } from "./app-manifest";
import type { AppPolicy } from "./app-policy";
import { appDisplayName, getAppForClient, getAppPolicyOrDefault, isPrivateApp } from "./apps";
import { getAppStub, getRegistryStub } from "./db";
import { isAppClientId } from "./oidc";
import { isUnencryptedOrigin, privateClientFingerprint } from "./private-app-core";

/**
 * How Bouncer's pages present a party to a sign-in (the client asking, or the app signed in to),
 * so a private app is never shown as its claimed name alone.
 */
export interface PartyDisplay {
  /** The name to show: a private app's carries "(unverified app at <origin>)". */
  name: string;
  /** The name it gives itself, unlabelled (shown only next to the unverified warning). */
  claimedName: string;
  /** Where it runs, when known. */
  origin: string | null;
  /** Bouncer could not verify that it runs at `origin` (a private app, or a client of one). */
  unverified: boolean;
  /** A private app's short `client_id` fingerprint, telling apart two on one host with one name. */
  fingerprint: string | null;
  /** Its origin is plain `http://` off loopback. */
  unencrypted: boolean;
}

/** The display of an app under its policy. */
export function appParty(app: AppRecord, policy: AppPolicy): PartyDisplay {
  const unverified = isPrivateApp(app);
  return {
    name: appDisplayName(app, policy),
    claimedName: policy.name ?? app.name,
    origin: app.origin,
    unverified,
    fingerprint: unverified ? privateClientFingerprint(app.clientId) : null,
    unencrypted: isUnencryptedOrigin(app.origin),
  };
}

/**
 * The display of the client a grant was requested by (e.g. a device code's `client_id`): an app
 * (public or private) as itself, a registered client by its name, attributed to its parent app.
 */
export async function requestingClientParty(clientId: string): Promise<PartyDisplay> {
  if (isAppClientId(clientId)) {
    const manifest = await tryLoadAppManifest(clientId);
    if (manifest) {
      return appParty(await getAppForClient(manifest), manifest.policy);
    }
    return unknownParty(clientId);
  }
  const registered = await getRegistryStub().getOAuthClient(clientId);
  const parent = registered?.appId ? await getAppStub(registered.appId).getConfig() : null;
  if (!registered || !parent) return unknownParty(clientId);
  const parentParty = appParty(parent, await getAppPolicyOrDefault(parent));
  return {
    ...parentParty,
    name: parentParty.unverified
      ? `${registered.clientName} (client of ${parentParty.name})`
      : registered.clientName,
    claimedName: registered.clientName,
  };
}

function unknownParty(clientId: string): PartyDisplay {
  return {
    name: clientId,
    claimedName: clientId,
    origin: null,
    unverified: true,
    fingerprint: null,
    unencrypted: false,
  };
}
