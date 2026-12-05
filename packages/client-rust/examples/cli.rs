use bouncer_client::{BouncerClient, BouncerOptions};

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let use_device = std::env::args().any(|a| a == "--device");
    let origin = if use_device {
        "https://cli-rust.semistrict.com"
    } else {
        "http://127.0.0.1"
    };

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
            .login_cli(|url| {
                println!("Open in browser: {url}");
            })
            .await?
    };

    println!(
        "Signed in: sub={} role={} has_refresh={}",
        auth.user.sub,
        auth.user.role,
        auth.refresh_token.is_some()
    );
    Ok(())
}
