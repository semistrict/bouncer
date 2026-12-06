import { loadAppDisplayName } from "./apps";
import { requestingClientParty } from "./client-party";
import { sha256Base64Url } from "./crypto";
import { getAppStub, getOrgStub, getRegistryStub } from "./db";
import { normalizeUserCode, resolveOidcClient } from "./oidc";

/**
 * The app a magic-link email or a QR sign-in names, derived on the server from the page the
 * sign-in continues (`returnTo`, already sanitized to a path on Bouncer, the same one the user is
 * sent to): an authorization request, a device code or an invitation. Never taken from the
 * browser, so a private app is always labeled unverified. Null (plain "Bouncer") for anything
 * else, or a request that no longer resolves.
 */
export async function signInAppName(returnTo: string): Promise<string | null> {
  const url = new URL(returnTo, "https://bouncer.invalid");
  try {
    switch (url.pathname) {
      case "/authorize": {
        const q = url.searchParams;
        const client = await resolveOidcClient(
          q.get("client_id") ?? "",
          q.get("redirect_uri") ?? "",
          q.get("resource"),
        );
        return client.displayName;
      }
      case "/device": {
        const code = url.searchParams.get("code");
        const row = code ? await getRegistryStub().getDeviceCodeByUserCode(normalizeUserCode(code)) : null;
        return row ? (await requestingClientParty(row.clientId)).name : null;
      }
      case "/invite": {
        const token = url.searchParams.get("token");
        const idx = token
          ? await getRegistryStub().lookupInvitationByTokenHash(await sha256Base64Url(token.trim()))
          : null;
        if (!idx) return null;
        const [org, app] = await Promise.all([
          getOrgStub(idx.orgId).getConfig(),
          getAppStub(idx.appId).getConfig(),
        ]);
        return org && app ? `${org.name} on ${await loadAppDisplayName(app)}` : null;
      }
      default:
        return null;
    }
  } catch {
    // A request that no longer resolves names no app.
    return null;
  }
}
