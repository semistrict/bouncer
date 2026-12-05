import { spawn } from "node:child_process";
import { mkdir, readFile, rm, writeFile } from "node:fs/promises";
import { createServer } from "node:http";
import { homedir } from "node:os";
import { dirname, join } from "node:path";
import { BouncerClient } from "@bouncer/client";

const TOKEN_FILE = join(homedir(), ".config", "bouncer-cli-example", "session.json");

interface SavedSession {
  sub: string;
  role: string;
  accessToken: string;
  refreshToken?: string;
  expiresAt: number;
}

async function loadSession(): Promise<SavedSession | null> {
  try {
    return JSON.parse(await readFile(TOKEN_FILE, "utf8")) as SavedSession;
  } catch {
    return null;
  }
}

async function saveSession(session: SavedSession): Promise<void> {
  await mkdir(dirname(TOKEN_FILE), { recursive: true });
  await writeFile(TOKEN_FILE, JSON.stringify(session, null, 2), { mode: 0o600 });
}

function openBrowser(url: string): void {
  const cmd =
    process.platform === "darwin"
      ? "open"
      : process.platform === "win32"
        ? "cmd"
        : "xdg-open";
  const args = process.platform === "win32" ? ["/c", "start", "", url] : [url];
  const child = spawn(cmd, args, { stdio: "ignore", detached: true });
  child.unref();
}

async function loginLoopback(bouncer: BouncerClient): Promise<SavedSession> {
  const server = createServer();
  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
  const addr = server.address();
  if (!addr || typeof addr === "string") {
    server.close();
    throw new Error("Failed to bind ephemeral loopback port");
  }

  const redirectUri = `http://127.0.0.1:${addr.port}/callback`;
  const { url, state, codeVerifier } = await bouncer.createAuthorizationUrl({ redirectUri });

  console.log("Opening browser to sign in...");
  console.log(`If it does not open automatically, visit:\n  ${url}\n`);
  openBrowser(url);

  const code = await new Promise<string>((resolve, reject) => {
    server.on("request", (req, res) => {
      const parsed = new URL(req.url || "/", redirectUri);
      if (parsed.pathname !== "/callback") {
        res.writeHead(404).end("Not found");
        return;
      }
      const err = parsed.searchParams.get("error");
      if (err) {
        res.writeHead(400, { "Content-Type": "text/plain" }).end(`Sign-in failed: ${err}`);
        server.close();
        reject(new Error(parsed.searchParams.get("error_description") || err));
        return;
      }
      if (parsed.searchParams.get("state") !== state) {
        res.writeHead(400, { "Content-Type": "text/plain" }).end("State mismatch");
        server.close();
        reject(new Error("State mismatch"));
        return;
      }
      const authCode = parsed.searchParams.get("code");
      if (!authCode) {
        res.writeHead(400, { "Content-Type": "text/plain" }).end("Missing authorization code");
        server.close();
        reject(new Error("Missing authorization code"));
        return;
      }
      res
        .writeHead(200, { "Content-Type": "text/html; charset=utf-8" })
        .end("<h1>Signed in</h1><p>You can close this tab and return to your terminal.</p>");
      server.close();
      resolve(authCode);
    });
  });

  // PKCE only (no client assertion: a CLI cannot hold the app's key); verifies the ML-DSA-65 ID token.
  const auth = await bouncer.exchangeCode({ code, codeVerifier, redirectUri });
  return {
    sub: auth.user.sub,
    role: auth.user.role,
    accessToken: auth.accessToken,
    refreshToken: auth.refreshToken,
    expiresAt: Date.now() + auth.expiresIn * 1000,
  };
}

async function loginDevice(bouncer: BouncerClient): Promise<SavedSession> {
  const device = await bouncer.startDeviceLogin();
  console.log(`\nVisit:  ${device.verification_uri}`);
  console.log(`Code:   ${device.user_code}\n`);
  console.log(`Or open directly: ${device.verification_uri_complete}\n`);
  console.log("Waiting for approval...");

  const auth = await bouncer.pollDeviceLogin({
    deviceCode: device.device_code,
    intervalSec: device.interval,
  });

  return {
    sub: auth.user.sub,
    role: auth.user.role,
    accessToken: auth.accessToken,
    refreshToken: auth.refreshToken,
    expiresAt: Date.now() + auth.expiresIn * 1000,
  };
}

async function main() {
  const args = new Set(process.argv.slice(2));
  const useDevice = args.has("--device");
  const doLogout = args.has("--logout");
  const doRefresh = args.has("--refresh");

  // A native client of its parent web app: client_id is the app's https origin, and the app's
  // /.well-known/bouncer.json policy must allow it (`nativeClients: true` in its BouncerClient).
  // The policy (waitlist, admins, roles, ...) lives there, not in the CLI.
  const bouncer = new BouncerClient({
    origin: process.env.BOUNCER_APP_ORIGIN ?? "https://cli-example.semistrict.com",
    offlineAccess: true,
  });

  if (doLogout) {
    const saved = await loadSession();
    if (saved?.refreshToken) {
      await bouncer.revokeToken(saved.refreshToken).catch(() => {});
    }
    await rm(TOKEN_FILE, { force: true });
    console.log("Signed out.");
    return;
  }

  if (doRefresh) {
    const saved = await loadSession();
    if (!saved?.refreshToken) {
      console.error("No saved refresh token. Run without --refresh to sign in.");
      process.exit(1);
    }
    const next = await bouncer.refresh({ refreshToken: saved.refreshToken });
    await saveSession({
      sub: next.user.sub,
      role: next.user.role,
      accessToken: next.accessToken,
      refreshToken: next.refreshToken,
      expiresAt: Date.now() + next.expiresIn * 1000,
    });
    console.log(`Refreshed session for ${next.user.sub} (role=${next.user.role})`);
    return;
  }

  const session = useDevice ? await loginDevice(bouncer) : await loginLoopback(bouncer);
  await saveSession(session);
  console.log(`Signed in as ${session.sub} (role=${session.role})`);
  console.log(`Credentials saved to ${TOKEN_FILE}`);
}

main().catch((err) => {
  console.error(err instanceof Error ? err.message : String(err));
  process.exit(1);
});
