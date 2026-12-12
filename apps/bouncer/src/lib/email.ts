import { randomId } from "./crypto";
import { getEnv, getRegistryStub, isDevMode } from "./db";

function escapeHtml(str: string): string {
  return str
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

async function deliverEmail(params: {
  to: string;
  subject: string;
  text: string;
  html: string;
  devMeta?: Record<string, unknown>;
}): Promise<void> {
  const env = getEnv();
  const fromEmail = env.EMAIL_FROM || "bouncer@mail.semistrict.com";
  const fromName = env.EMAIL_FROM_NAME || "Bouncer";

  if (isDevMode()) {
    await getRegistryStub().insertDevOutbox({
      id: randomId("mail_", 8),
      toEmail: params.to.toLowerCase(),
      fromEmail,
      subject: params.subject,
      textBody: params.text,
      htmlBody: params.html,
      metaJson: params.devMeta ? JSON.stringify(params.devMeta) : null,
      createdAt: Date.now(),
    });
  }

  try {
    await env.EMAIL.send({
      from: { email: fromEmail, name: fromName },
      to: params.to,
      subject: params.subject,
      text: params.text,
      html: params.html,
    });
  } catch (err) {
    if (!isDevMode()) {
      throw err;
    }
    console.warn("[bouncer dev] local send_email simulation skipped:", err);
  }
}

export async function sendMagicLinkEmail(params: {
  to: string;
  magicLink: string;
  code: string;
  appName?: string | null;
  rememberMe: boolean;
}): Promise<void> {
  const target = params.appName ? `${params.appName} via Bouncer` : "Bouncer";
  const safeTarget = escapeHtml(target);
  const safeLink = escapeHtml(params.magicLink);
  const safeCode = escapeHtml(params.code);

  const subject = `${params.code} is your ${target} verification code`;

  const text = [
    `Your verification code to sign in to ${target}:`,
    "",
    params.code,
    "",
    "This one-time verification code expires in 15 minutes and is locked to your current network.",
    "",
    "Or click this link to sign in directly:",
    params.magicLink,
    "",
    params.rememberMe
      ? "Remember me on this computer: enabled (30-day session)."
      : "Remember me on this computer: disabled (session ends when browser closes).",
    "",
    "If you didn't request this verification code, you can safely ignore this email.",
  ].join("\n");

  const html = `<!doctype html>
<html>
  <head>
    <meta charset="utf-8" />
    <meta name="viewport" content="width=device-width,initial-scale=1" />
  </head>
  <body style="margin:0;padding:32px 16px;background:#fffdf5;font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,sans-serif;color:#0d0d0d;">
    <table role="presentation" width="100%" cellspacing="0" cellpadding="0" style="max-width:460px;margin:0 auto;background:#ffffff;border:2px solid #0d0d0d;border-radius:8px;box-shadow:5px 5px 0 #0d0d0d;">
      <tr>
        <td style="padding:28px;">
          <div style="display:inline-block;padding:3px 10px;background:#facc15;border:2px solid #0d0d0d;border-radius:4px;font-family:ui-monospace,SFMono-Regular,Menlo,monospace;font-size:11px;font-weight:700;letter-spacing:0.06em;text-transform:uppercase;color:#0d0d0d;margin-bottom:14px;">BOUNCER</div>
          <h1 style="margin:0 0 12px 0;font-size:21px;line-height:1.25;font-weight:800;color:#0d0d0d;">Your verification code</h1>
          <p style="margin:0 0 14px 0;font-size:14px;line-height:1.55;color:#3f3f46;">
            Enter this one-time verification code to sign in to <strong>${safeTarget}</strong>:
          </p>
          <div style="display:inline-block;padding:12px 18px;background:#fffdf5;border:2px solid #0d0d0d;border-radius:6px;font-family:ui-monospace,SFMono-Regular,Menlo,monospace;font-size:26px;font-weight:800;letter-spacing:0.2em;color:#0d0d0d;">${safeCode}</div>
          <p style="margin:12px 0 0 0;font-size:12px;line-height:1.5;color:#52525b;">
            This code expires in 15 minutes and is locked to your current network.
          </p>
          <div style="margin-top:22px;padding-top:20px;border-top:2px solid #0d0d0d;">
            <p style="margin:0 0 12px 0;font-size:13px;line-height:1.5;color:#3f3f46;">
              Or sign in directly with this link:
            </p>
            <a href="${safeLink}" style="display:inline-block;padding:12px 22px;background:#2563eb;color:#ffffff;text-decoration:none;font-size:14px;font-weight:700;border:2px solid #0d0d0d;border-radius:6px;box-shadow:3px 3px 0 #0d0d0d;">
              Sign in now
            </a>
          </div>
          <p style="margin:22px 0 0 0;font-size:12px;line-height:1.5;color:#71717a;">
            If you didn&apos;t request this verification code, you can safely ignore this email.
          </p>
        </td>
      </tr>
    </table>
  </body>
</html>`;

  await deliverEmail({
    to: params.to,
    subject,
    text,
    html,
    devMeta: {
      type: "magic_link",
      magicLink: params.magicLink,
      code: params.code,
      appName: params.appName ?? null,
      rememberMe: params.rememberMe,
    },
  });
}

export async function sendWaitlistApprovedEmail(params: {
  to: string;
  appName: string;
  appUrl?: string | null;
  bouncerUrl: string;
}): Promise<void> {
  const safeAppName = escapeHtml(params.appName);
  const destination = params.appUrl || params.bouncerUrl;
  const safeDest = escapeHtml(destination);

  const subject = `You're approved for ${params.appName}`;
  const text = [
    `Good news — you've been approved for ${params.appName}!`,
    "",
    `You can sign in now at: ${destination}`,
    "",
    "— Bouncer",
  ].join("\n");

  const html = `<!doctype html>
<html>
  <head><meta charset="utf-8" /></head>
  <body style="margin:0;padding:32px 16px;background:#fffdf5;font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,sans-serif;color:#0d0d0d;">
    <table role="presentation" width="100%" cellspacing="0" cellpadding="0" style="max-width:460px;margin:0 auto;background:#ffffff;border:2px solid #0d0d0d;border-radius:8px;box-shadow:5px 5px 0 #0d0d0d;">
      <tr>
        <td style="padding:28px;">
          <div style="display:inline-block;padding:3px 10px;background:#86efac;border:2px solid #0d0d0d;border-radius:4px;font-family:ui-monospace,SFMono-Regular,Menlo,monospace;font-size:11px;font-weight:700;letter-spacing:0.06em;text-transform:uppercase;color:#0d0d0d;margin-bottom:14px;">APPROVED</div>
          <h1 style="margin:0 0 12px 0;font-size:21px;line-height:1.25;font-weight:800;color:#0d0d0d;">Access approved for ${safeAppName}</h1>
          <p style="margin:0 0 22px 0;font-size:14px;line-height:1.55;color:#3f3f46;">
            An admin approved your access to <strong>${safeAppName}</strong>. You can sign in now with your email.
          </p>
          <a href="${safeDest}" style="display:inline-block;padding:12px 22px;background:#2563eb;color:#ffffff;text-decoration:none;font-size:14px;font-weight:700;border:2px solid #0d0d0d;border-radius:6px;box-shadow:3px 3px 0 #0d0d0d;">
            Continue to ${safeAppName}
          </a>
        </td>
      </tr>
    </table>
  </body>
</html>`;

  await deliverEmail({
    to: params.to,
    subject,
    text,
    html,
    devMeta: {
      type: "waitlist_approved",
      appName: params.appName,
      appUrl: destination,
    },
  });
}

export async function sendOrgInvitationEmail(params: {
  to: string;
  orgName: string;
  appName: string;
  roleSlugs: string[];
  acceptUrl: string;
}): Promise<void> {
  const safeOrg = escapeHtml(params.orgName);
  const safeApp = escapeHtml(params.appName);
  const safeUrl = escapeHtml(params.acceptUrl);
  const rolesText = params.roleSlugs.join(", ");

  const subject = `You're invited to join ${params.orgName} on ${params.appName}`;
  const text = [
    `You've been invited to join ${params.orgName} on ${params.appName} (role: ${rolesText}).`,
    "",
    `Accept your invitation:`,
    params.acceptUrl,
    "",
    "If you weren't expecting this invitation, you can ignore this email.",
  ].join("\n");

  const html = `<!doctype html>
<html>
  <head><meta charset="utf-8" /></head>
  <body style="margin:0;padding:32px 16px;background:#fffdf5;font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,sans-serif;color:#0d0d0d;">
    <table role="presentation" width="100%" cellspacing="0" cellpadding="0" style="max-width:460px;margin:0 auto;background:#ffffff;border:2px solid #0d0d0d;border-radius:8px;box-shadow:5px 5px 0 #0d0d0d;">
      <tr>
        <td style="padding:28px;">
          <div style="display:inline-block;padding:3px 10px;background:#facc15;border:2px solid #0d0d0d;border-radius:4px;font-family:ui-monospace,SFMono-Regular,Menlo,monospace;font-size:11px;font-weight:700;letter-spacing:0.06em;text-transform:uppercase;color:#0d0d0d;margin-bottom:14px;">INVITATION</div>
          <h1 style="margin:0 0 12px 0;font-size:21px;line-height:1.25;font-weight:800;color:#0d0d0d;">Join ${safeOrg}</h1>
          <p style="margin:0 0 22px 0;font-size:14px;line-height:1.55;color:#3f3f46;">
            You&apos;ve been invited to join <strong>${safeOrg}</strong> on <strong>${safeApp}</strong> with role <code style="font-family:ui-monospace,SFMono-Regular,Menlo,monospace;font-weight:700;">${escapeHtml(rolesText)}</code>.
          </p>
          <a href="${safeUrl}" style="display:inline-block;padding:12px 22px;background:#2563eb;color:#ffffff;text-decoration:none;font-size:14px;font-weight:700;border:2px solid #0d0d0d;border-radius:6px;box-shadow:3px 3px 0 #0d0d0d;">
            Accept invitation
          </a>
        </td>
      </tr>
    </table>
  </body>
</html>`;

  await deliverEmail({
    to: params.to,
    subject,
    text,
    html,
    devMeta: {
      type: "org_invitation",
      orgName: params.orgName,
      appName: params.appName,
      roleSlugs: params.roleSlugs,
      acceptUrl: params.acceptUrl,
    },
  });
}
