//! A native CLI signing in as a public client of an https app origin.
//!
//! The app at `ORIGIN` must publish `/.well-known/bouncer.json` with `native_clients: true`
//! in its policy. The CLI holds no key: it signs in with PKCE over a loopback redirect, or with
//! `--device` through the device flow.
//!
//! ```sh
//! cargo run --example cli -- [--device] [https://app.example.com]
//! ```

use bouncer_client::{BouncerClient, BouncerOptions};

const DEFAULT_ORIGIN: &str = "https://cli-rust.semistrict.com";

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let use_device = args.iter().any(|a| a == "--device");
    let origin = args
        .iter()
        .find(|a| !a.starts_with("--"))
        .map_or(DEFAULT_ORIGIN, String::as_str);

    let client = BouncerClient::new(BouncerOptions {
        origin: origin.into(),
        offline_access: true,
        ..Default::default()
    })?;

    let auth = if use_device {
        client
            .login_device(|d| {
                println!(
                    "Visit {} and enter code: {}",
                    d.verification_uri, d.user_code
                );
                println!("Or open: {}", d.verification_uri_complete);
            })
            .await?
    } else {
        client
            .login_cli(|url| println!("Open in browser: {url}"))
            .await?
    };

    println!(
        "Signed in to {origin}: sub={} role={} has_refresh={}",
        auth.user.sub,
        auth.user.role,
        auth.refresh_token.is_some()
    );
    Ok(())
}
