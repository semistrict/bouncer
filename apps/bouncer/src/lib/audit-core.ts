export const GLOBAL_ONLY_APP_FILTER = "__global__";
export const MAX_SHARD_AUDIT_LOGS = 50_000;
export const HOT_AUDIT_RETENTION_MONTHS = 12;

// A browser login and a subsequent sign-in to an app are separate events. Only
// initial user grants count for apps, even when an existing browser session is used.
export const browserSignInMethods: Record<string, string> = {
  "auth.login_magic_link": "Email link",
  "auth.login_magic_code": "Email code",
  "auth.login_magic_poll": "Email confirmation",
  "auth.login_scan": "QR scan",
};

export const appSignInMethods: Record<string, string> = {
  authorization_code: "Authorization code",
  device_code: "Device code",
};
