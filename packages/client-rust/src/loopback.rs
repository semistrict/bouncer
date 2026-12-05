//! RFC 8252 loopback browser sign-in for native clients.

use crate::client::BouncerClient;
use crate::error::BouncerError;
use crate::types::{AuthResult, AuthUrlOptions, ExchangeCodeOptions};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::{TcpListener, TcpStream};
use url::Url;

const SIGNED_IN_HTML: &str =
    "<h1>Signed in</h1><p>You can close this tab and return to your terminal.</p>";

async fn respond(stream: &mut TcpStream, status: &str, content_type: &str, body: &str) {
    let response = format!(
        "HTTP/1.1 {status}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    // The browser may already have gone away; the sign-in result does not depend on it.
    let _ = stream.write_all(response.as_bytes()).await;
}

impl BouncerClient {
    /// Runs loopback browser login on an ephemeral `127.0.0.1` port: `on_url` receives the URL to
    /// open, and the redirect to `http://127.0.0.1:<port>/callback` completes the sign-in.
    pub async fn login_cli<F>(&self, on_url: F) -> Result<AuthResult, BouncerError>
    where
        F: FnOnce(&str),
    {
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let port = listener.local_addr()?.port();
        let redirect_uri = format!("http://127.0.0.1:{port}/callback");
        let auth = self.authorization_url(AuthUrlOptions {
            redirect_uri: Some(redirect_uri.clone()),
            ..Default::default()
        })?;
        on_url(&auth.url);

        loop {
            let (mut stream, _) = listener.accept().await?;
            let mut buf = vec![0u8; 8192];
            let n = stream.read(&mut buf).await?;
            if n == 0 {
                continue;
            }
            let request = String::from_utf8_lossy(&buf[..n]);
            let target = request
                .lines()
                .next()
                .and_then(|line| line.split_whitespace().nth(1))
                .unwrap_or("/");
            let url = Url::parse(&format!("http://127.0.0.1:{port}{target}"))?;
            if url.path() != "/callback" {
                respond(&mut stream, "404 Not Found", "text/plain", "Not Found").await;
                continue;
            }

            let param = |name: &str| {
                url.query_pairs()
                    .find(|(k, _)| k == name)
                    .map(|(_, v)| v.into_owned())
            };
            if let Some(error) = param("error") {
                respond(
                    &mut stream,
                    "400 Bad Request",
                    "text/plain",
                    &format!("Sign-in failed: {error}"),
                )
                .await;
                return Err(BouncerError::Api {
                    code: error,
                    description: param("error_description").unwrap_or_default(),
                    status: Some(400),
                });
            }
            if param("state").as_deref() != Some(auth.state.as_str()) {
                respond(
                    &mut stream,
                    "400 Bad Request",
                    "text/plain",
                    "State mismatch",
                )
                .await;
                return Err(BouncerError::api("state_mismatch", "OAuth state mismatch"));
            }
            let Some(code) = param("code") else {
                respond(&mut stream, "400 Bad Request", "text/plain", "Missing code").await;
                return Err(BouncerError::api(
                    "missing_code",
                    "Missing authorization code",
                ));
            };
            respond(
                &mut stream,
                "200 OK",
                "text/html; charset=utf-8",
                SIGNED_IN_HTML,
            )
            .await;
            return self
                .exchange_code(
                    &code,
                    &auth.code_verifier,
                    ExchangeCodeOptions {
                        redirect_uri: Some(redirect_uri),
                        max_age: None,
                    },
                )
                .await;
        }
    }
}
