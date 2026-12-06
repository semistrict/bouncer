mod support;

use bouncer_client::{
    AccessTokenFormat, AppPolicy, BouncerClient, BouncerOptions, OriginKeyConfig,
    VerifyAccessTokenOptions,
};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use support::{APP_KID, APP_SEED, MockServer, ORIGIN, Response, now};

const OPAQUE: &str = "bat_q2VQ8vY0m6dJrFj3s9zN1xKpLwT4uHcB7eGiOaRyS5k";

fn resource() -> String {
    format!("{ORIGIN}/mcp")
}

fn client(server: &MockServer, origin_key: bool) -> BouncerClient {
    BouncerClient::new(BouncerOptions {
        origin: ORIGIN.into(),
        issuer: Some(server.url.clone()),
        origin_key: origin_key.then(|| OriginKeyConfig {
            seed: APP_SEED.into(),
            kid: Some(APP_KID.into()),
        }),
        ..Default::default()
    })
    .unwrap()
}

fn active_body(issuer: &str, overrides: serde_json::Value) -> serde_json::Value {
    let mut body = serde_json::json!({
        "active": true, "token_type": "Bearer", "iss": issuer, "sub": "usr_1",
        "aud": resource(), "client_id": "dcr_1", "scope": "openid mcp:read",
        "iat": now(), "exp": now() + 3600, "actor_type": "user", "app_role": "member",
        "role": "admin", "roles": ["admin"], "permissions": ["mcp:read"], "org_id": "org_12345678",
    });
    for (k, v) in overrides.as_object().unwrap() {
        body[k] = v.clone();
    }
    body
}

/// A mock Bouncer issuing app tokens `bapp_1`, `bapp_2`, … and answering introspection with
/// `body(issuer)` for `OPAQUE` at `resource()` (inactive otherwise). `reject_first` answers the
/// first introspection 401.
async fn introspecting_server(
    body: impl Fn(&str) -> serde_json::Value + Send + Sync + 'static,
    reject_first: bool,
) -> MockServer {
    let issued = Arc::new(AtomicUsize::new(0));
    let introspections = Arc::new(AtomicUsize::new(0));
    let issuer = Arc::new(std::sync::OnceLock::<String>::new());
    let issuer_for_handler = issuer.clone();
    let server = MockServer::start(move |req| match req.path.as_str() {
        "/oauth/token" => {
            let n = issued.fetch_add(1, Ordering::SeqCst) + 1;
            Response::json(
                200,
                serde_json::json!({ "access_token": format!("bapp_{n}"), "token_type": "Bearer", "expires_in": 600 }),
            )
        }
        "/oauth/introspect" => {
            if reject_first && introspections.fetch_add(1, Ordering::SeqCst) == 0 {
                return Response::json(
                    401,
                    serde_json::json!({ "error": "invalid_client", "error_description": "app token rejected" }),
                );
            }
            let form = req.form();
            if form.get("token").map(String::as_str) == Some(OPAQUE)
                && form.get("resource") == Some(&resource())
            {
                Response::json(200, body(issuer_for_handler.get().unwrap()))
            } else {
                Response::json(200, serde_json::json!({ "active": false }))
            }
        }
        other => panic!("unexpected request to {other}"),
    })
    .await;
    issuer.set(server.url.clone()).unwrap();
    server
}

fn introspection_calls(server: &MockServer) -> Vec<(String, String)> {
    server
        .requests_to("/oauth/introspect")
        .iter()
        .map(|r| {
            (
                r.header("authorization").unwrap_or_default().to_string(),
                r.form().remove("resource").unwrap_or_default(),
            )
        })
        .collect()
}

#[tokio::test]
async fn opaque_tokens_are_introspected_with_the_app_token() {
    let server = introspecting_server(|iss| active_body(iss, serde_json::json!({})), false).await;
    let client = client(&server, true);
    let claims = client
        .verify_access_token(
            OPAQUE,
            &VerifyAccessTokenOptions {
                audience: vec![ORIGIN.into()],
                resource: Some(resource()),
                required_scopes: vec!["mcp:read".into()],
            },
        )
        .await
        .unwrap();
    assert_eq!(claims.sub, "usr_1");
    assert_eq!(claims.app_role.as_deref(), Some("member"));
    assert_eq!(claims.org_id.as_deref(), Some("org_12345678"));
    // One introspection per accepted audience, until one is active.
    assert_eq!(
        introspection_calls(&server),
        [
            ("Bearer bapp_1".to_string(), ORIGIN.to_string()),
            ("Bearer bapp_1".to_string(), resource()),
        ]
    );

    let err = client
        .verify_access_token(
            OPAQUE,
            &VerifyAccessTokenOptions {
                resource: Some(resource()),
                required_scopes: vec!["mcp:write".into()],
                ..Default::default()
            },
        )
        .await
        .unwrap_err();
    assert_eq!(err.code(), Some("insufficient_scope"));

    let err = client
        .verify_access_token(
            OPAQUE,
            &VerifyAccessTokenOptions {
                resource: Some(format!("{ORIGIN}/other")),
                ..Default::default()
            },
        )
        .await
        .unwrap_err();
    assert_eq!(err.code(), Some("invalid_token"));
    assert_eq!(err.status(), Some(401));

    assert!(
        client
            .introspect("bat_unknown", &resource())
            .await
            .unwrap()
            .is_none()
    );
}

#[tokio::test]
async fn introspection_retries_once_with_a_fresh_app_token() {
    let server = introspecting_server(|iss| active_body(iss, serde_json::json!({})), true).await;
    let client = client(&server, true);
    let options = VerifyAccessTokenOptions {
        resource: Some(resource()),
        ..Default::default()
    };
    client.verify_access_token(OPAQUE, &options).await.unwrap();
    assert_eq!(
        introspection_calls(&server),
        [
            ("Bearer bapp_1".to_string(), resource()),
            ("Bearer bapp_2".to_string(), resource()),
        ]
    );
}

#[tokio::test]
async fn introspected_claims_pass_the_jwt_claim_checks() {
    for (overrides, code) in [
        (
            serde_json::json!({"iss": "https://evil.test"}),
            "invalid_issuer",
        ),
        (
            serde_json::json!({"aud": "https://other.example/mcp"}),
            "invalid_audience",
        ),
        (serde_json::json!({"exp": 1000}), "token_expired"),
        (serde_json::json!({"sub": ""}), "invalid_token"),
    ] {
        let server =
            introspecting_server(move |iss| active_body(iss, overrides.clone()), false).await;
        let err = client(&server, true)
            .verify_access_token(
                OPAQUE,
                &VerifyAccessTokenOptions {
                    resource: Some(resource()),
                    ..Default::default()
                },
            )
            .await
            .unwrap_err();
        assert_eq!(err.code(), Some(code));
    }
}

#[tokio::test]
async fn opaque_tokens_need_the_origin_key() {
    let server = introspecting_server(|iss| active_body(iss, serde_json::json!({})), false).await;
    let err = client(&server, false)
        .verify_access_token(
            OPAQUE,
            &VerifyAccessTokenOptions {
                resource: Some(resource()),
                ..Default::default()
            },
        )
        .await
        .unwrap_err();
    assert_eq!(err.code(), Some("invalid_config"));
}

#[test]
fn access_token_format_is_sealed_only_when_it_opts_out() {
    let plaintext = |format| {
        AppPolicy {
            access_token_format: format,
            ..Default::default()
        }
        .to_plaintext()
        .unwrap()
    };
    assert_eq!(plaintext(AccessTokenFormat::Opaque), r#"{"v":1}"#);
    assert_eq!(
        plaintext(AccessTokenFormat::Jwt),
        r#"{"v":1,"access_token_format":"jwt"}"#
    );
}
