mod support;

use bouncer_client::{
    BouncerClient, BouncerOptions, ExchangeCodeOptions, OriginKey, OriginKeyConfig,
};
use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;
use support::{
    APP_KID, APP_SEED, BouncerKeys, MockServer, ORIGIN, Response, now, verify_assertion,
};

const REDIRECT_URI: &str = "https://app.example.com/callback";

/// A mock Bouncer that serves its JWKS and answers every token request with tokens for `usr_1`.
async fn bouncer() -> MockServer {
    let keys = Arc::new(BouncerKeys::new());
    let issuer = Arc::new(std::sync::OnceLock::<String>::new());
    let issuer_in_handler = issuer.clone();
    let server = MockServer::start(move |req| match req.path.as_str() {
        "/.well-known/jwks.json" => Response::json(200, keys.jwks("kem_1")),
        "/oauth/token" => Response::json(
            200,
            serde_json::json!({
                "access_token": "at_1",
                "token_type": "Bearer",
                "expires_in": 3600,
                "scope": "openid offline_access",
                "id_token": keys.id_token(issuer_in_handler.get().unwrap(), "usr_1"),
                "refresh_token": "rt_2",
            }),
        ),
        other => panic!("unexpected request to {other}"),
    })
    .await;
    issuer.set(server.url.clone()).unwrap();
    server
}

fn client(server: &MockServer, origin_key: Option<OriginKeyConfig>) -> BouncerClient {
    BouncerClient::new(BouncerOptions {
        origin: ORIGIN.into(),
        redirect_uri: Some(REDIRECT_URI.into()),
        issuer: Some(server.url.clone()),
        origin_key,
        ..Default::default()
    })
    .unwrap()
}

fn app_key() -> OriginKeyConfig {
    OriginKeyConfig {
        seed: APP_SEED.into(),
        kid: Some(APP_KID.into()),
    }
}

fn string_map(pairs: &[(&str, &str)]) -> BTreeMap<String, String> {
    pairs
        .iter()
        .map(|(k, v)| (k.to_string(), v.to_string()))
        .collect()
}

/// Removes and checks the client assertion of a web app's token request.
fn take_assertion(form: &mut BTreeMap<String, String>, server: &MockServer) {
    assert_eq!(
        form.remove("client_assertion_type").as_deref(),
        Some("urn:ietf:params:oauth:client-assertion-type:jwt-bearer")
    );
    let assertion = form.remove("client_assertion").expect("client_assertion");
    let key = OriginKey::derive(&app_key()).unwrap();
    let (header, claims) = verify_assertion(&assertion, &key.well_known_key().public_key);
    assert_eq!(
        header,
        serde_json::json!({ "alg": "ML-DSA-65", "typ": "JWT", "kid": APP_KID })
    );
    assert_eq!(claims["iss"], ORIGIN);
    assert_eq!(claims["sub"], ORIGIN);
    assert_eq!(claims["aud"], format!("{}/oauth/token", server.url));
    let iat = claims["iat"].as_i64().unwrap();
    assert!((now() - 5..=now()).contains(&iat));
    assert_eq!(claims["exp"].as_i64().unwrap(), iat + 60);
}

#[tokio::test]
async fn web_app_code_exchange_and_refresh_send_a_client_assertion() {
    let server = bouncer().await;
    let client = client(&server, Some(app_key()));

    let auth = client
        .exchange_code("code_1", "verifier_1", ExchangeCodeOptions::default())
        .await
        .unwrap();
    assert_eq!(auth.user.sub, "usr_1");
    assert_eq!(auth.user.role, "member");
    assert_eq!(auth.user.roles, vec!["member".to_string()]);
    assert!(!auth.user.is_admin);
    assert_eq!(auth.refresh_token.as_deref(), Some("rt_2"));

    client.refresh_in_org("rt_1", Some("org_1")).await.unwrap();

    let token_requests = server.requests_to("/oauth/token");
    assert_eq!(token_requests.len(), 2);

    let mut exchange = token_requests[0].form();
    take_assertion(&mut exchange, &server);
    assert_eq!(
        exchange,
        string_map(&[
            ("grant_type", "authorization_code"),
            ("code", "code_1"),
            ("redirect_uri", REDIRECT_URI),
            ("client_id", ORIGIN),
            ("code_verifier", "verifier_1"),
        ])
    );

    let mut refresh = token_requests[1].form();
    take_assertion(&mut refresh, &server);
    assert_eq!(
        refresh,
        string_map(&[
            ("grant_type", "refresh_token"),
            ("refresh_token", "rt_1"),
            ("client_id", ORIGIN),
            ("organization_id", "org_1"),
        ])
    );
}

#[tokio::test]
async fn native_client_token_requests_use_pkce_only() {
    let server = bouncer().await;
    let client = client(&server, None);
    assert!(client.is_native());

    client
        .exchange_code(
            "code_1",
            "verifier_1",
            ExchangeCodeOptions {
                redirect_uri: Some("http://127.0.0.1:7777/callback".into()),
                max_age: None,
            },
        )
        .await
        .unwrap();
    client.refresh("rt_1").await.unwrap();
    client
        .poll_device_login("dev_1", Duration::from_millis(1))
        .await
        .unwrap();

    let forms: Vec<_> = server
        .requests_to("/oauth/token")
        .iter()
        .map(|r| r.form())
        .collect();
    assert_eq!(
        forms,
        vec![
            string_map(&[
                ("grant_type", "authorization_code"),
                ("code", "code_1"),
                ("redirect_uri", "http://127.0.0.1:7777/callback"),
                ("client_id", ORIGIN),
                ("code_verifier", "verifier_1"),
            ]),
            string_map(&[
                ("grant_type", "refresh_token"),
                ("refresh_token", "rt_1"),
                ("client_id", ORIGIN),
            ]),
            string_map(&[
                ("grant_type", "urn:ietf:params:oauth:grant-type:device_code"),
                ("device_code", "dev_1"),
                ("client_id", ORIGIN),
            ]),
        ]
    );
}

#[tokio::test]
async fn token_errors_carry_the_oauth_error() {
    let server = MockServer::start(|_| {
        Response::json(
            400,
            serde_json::json!({ "error": "invalid_client", "error_description": "bad assertion" }),
        )
    })
    .await;
    let err = client(&server, Some(app_key()))
        .exchange_code("code_1", "verifier_1", ExchangeCodeOptions::default())
        .await
        .unwrap_err();
    assert_eq!(err.code(), Some("invalid_client"));
    assert_eq!(err.status(), Some(400));
    assert_eq!(err.to_string(), "bouncer (invalid_client): bad assertion");
}
