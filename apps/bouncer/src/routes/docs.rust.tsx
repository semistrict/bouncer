import { createFileRoute } from "@tanstack/react-router";
import { CodeCard } from "@/components/DocsContent";

export const Route = createFileRoute("/docs/rust")({
  component: DocsRustPage,
});

const RUST_SNIPPET = `use bouncer_client::{BouncerClient, BouncerOptions};

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let client = BouncerClient::new(BouncerOptions {
        origin: "http://127.0.0.1".into(),
        waitlist: true,
        admins: vec!["alice@example.com".into()],
        offline_access: true,
        ..Default::default()
    })?;

    // Desktop CLI loopback flow (binds 127.0.0.1:0, verifies ML-DSA-65 + config_id):
    let auth = client.login_cli(|url| {
        println!("Open in browser: {url}");
    }).await?;
    println!("Signed in: sub={} role={}", auth.user.sub, auth.user.role);

    // Or headless/SSH Device Code Flow:
    // let auth = client.login_device(|d| {
    //     println!("Visit {} and enter code {}", d.verification_uri, d.user_code);
    // }).await?;

    // Rotate refresh token when needed:
    if let Some(rt) = auth.refresh_token.as_deref() {
        let refreshed = client.refresh(rt).await?;
        println!("Refreshed sub: {}", refreshed.user.sub);

        // Sign out (revokes tokens and builds browser /oauth/logout URL):
        let logout_url = client.logout(bouncer_client::LogoutOptions {
            refresh_token: refreshed.refresh_token,
            id_token_hint: Some(refreshed.id_token),
            post_logout_redirect_uri: Some("https://myapp.com/".into()),
            ..Default::default()
        }).await?;
        println!("Logout URL: {logout_url}");
    }
    Ok(())
}`;

function DocsRustPage() {
  return (
    <div className="space-y-6">
      <div className="space-y-2">
        <h1 className="font-display text-3xl tracking-tight">Rust Client</h1>
        <p className="text-sm text-muted-foreground leading-relaxed">
          Located in <code className="font-mono font-semibold text-foreground">packages/client-rust</code>{" "}
          (<code className="font-mono">bouncer-client</code>). Verifies Post-Quantum ML-DSA-65 JWKS signatures with{" "}
          <code className="font-mono">fips204</code> and enforces cryptographic policy commitments.
        </p>
      </div>

      <CodeCard
        title="Rust CLI & Refresh Token example"
        description="Includes authorization_url(), exchange_code(), login_cli(), login_device(), refresh(), revoke(), logout_url(), logout(), and, for resource servers, verify_access_token() (opaque tokens via introspect(), at+jwt offline)."
        code={RUST_SNIPPET}
      />
    </div>
  );
}
