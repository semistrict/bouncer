mod support;

use bouncer_client::{
    BouncerClient, BouncerOptions, CreateOrgParams, OriginKey, OriginKeyConfig,
    WELL_KNOWN_RESPONSE_HEADERS,
};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use support::{
    APP_KID, APP_SEED, BouncerKeys, MockServer, ORIGIN, Response, open_policy, verify_assertion,
};

fn app_key() -> OriginKeyConfig {
    OriginKeyConfig {
        seed: APP_SEED.into(),
        kid: Some(APP_KID.into()),
    }
}

fn web_client(server: &MockServer) -> BouncerClient {
    BouncerClient::new(BouncerOptions {
        origin: ORIGIN.into(),
        issuer: Some(server.url.clone()),
        origin_key: Some(app_key()),
        ..Default::default()
    })
    .unwrap()
}

/// Token endpoint issuing `bapp_1`, `bapp_2`, … valid for `expires_in` seconds.
fn issue_app_token(counter: &AtomicUsize, expires_in: u64) -> Response {
    let n = counter.fetch_add(1, Ordering::SeqCst) + 1;
    Response::json(
        200,
        serde_json::json!({ "access_token": format!("bapp_{n}"), "token_type": "Bearer", "expires_in": expires_in }),
    )
}

fn empty_list() -> Response {
    Response::json(200, serde_json::json!({ "object": "list", "data": [] }))
}

#[tokio::test]
async fn app_token_is_requested_with_an_assertion_and_cached() {
    let issued = Arc::new(AtomicUsize::new(0));
    let counter = issued.clone();
    let server = MockServer::start(move |req| match req.path.as_str() {
        "/oauth/token" => issue_app_token(&counter, 600),
        other => panic!("unexpected request to {other}"),
    })
    .await;
    let client = web_client(&server);

    // Concurrent first callers share a single token request.
    let (a, b, c) = tokio::join!(client.app_token(), client.app_token(), client.app_token());
    assert_eq!(
        [a.unwrap(), b.unwrap(), c.unwrap()],
        ["bapp_1", "bapp_1", "bapp_1"]
    );
    assert_eq!(client.app_token().await.unwrap(), "bapp_1");
    assert_eq!(issued.load(Ordering::SeqCst), 1);

    let requests = server.requests_to("/oauth/token");
    assert_eq!(requests.len(), 1);
    let mut form = requests[0].form();
    let assertion = form.remove("client_assertion").unwrap();
    assert_eq!(
        form.into_iter().collect::<Vec<_>>(),
        vec![
            (
                "client_assertion_type".to_string(),
                "urn:ietf:params:oauth:client-assertion-type:jwt-bearer".to_string()
            ),
            ("client_id".to_string(), ORIGIN.to_string()),
            ("grant_type".to_string(), "client_credentials".to_string()),
        ]
    );
    let key = OriginKey::derive(&app_key()).unwrap();
    let (_, claims) = verify_assertion(&assertion, &key.well_known_key().public_key);
    assert_eq!(claims["aud"], format!("{}/oauth/token", server.url));
}

#[tokio::test]
async fn expired_app_token_is_replaced() {
    let issued = Arc::new(AtomicUsize::new(0));
    let counter = issued.clone();
    let server = MockServer::start(move |_| issue_app_token(&counter, 0)).await;
    let client = web_client(&server);
    assert_eq!(client.app_token().await.unwrap(), "bapp_1");
    assert_eq!(client.app_token().await.unwrap(), "bapp_2");
}

#[tokio::test]
async fn failed_app_token_request_is_not_cached() {
    let issued = Arc::new(AtomicUsize::new(0));
    let attempts = Arc::new(AtomicUsize::new(0));
    let (counter, tries) = (issued.clone(), attempts.clone());
    let server = MockServer::start(move |_| {
        if tries.fetch_add(1, Ordering::SeqCst) == 0 {
            Response::json(
                503,
                serde_json::json!({ "error": "temporarily_unavailable", "error_description": "try again" }),
            )
        } else {
            issue_app_token(&counter, 600)
        }
    })
    .await;
    let client = web_client(&server);

    let err = client.app_token().await.unwrap_err();
    assert_eq!(err.code(), Some("temporarily_unavailable"));
    assert_eq!(err.status(), Some(503));
    assert_eq!(client.app_token().await.unwrap(), "bapp_1");
    assert_eq!(attempts.load(Ordering::SeqCst), 2);
}

#[tokio::test]
async fn management_call_retries_once_with_a_fresh_token_on_401() {
    let issued = Arc::new(AtomicUsize::new(0));
    let counter = issued.clone();
    let server = MockServer::start(move |req| match req.path.as_str() {
        "/oauth/token" => issue_app_token(&counter, 600),
        "/api/v1/orgs" if req.header("authorization") == Some("Bearer bapp_1") => Response::json(
            401,
            serde_json::json!({ "error": "invalid_token", "error_description": "kid no longer published" }),
        ),
        "/api/v1/orgs" => empty_list(),
        other => panic!("unexpected request to {other}"),
    })
    .await;
    let client = web_client(&server);

    assert!(
        client
            .management(None)
            .list_orgs()
            .await
            .unwrap()
            .is_empty()
    );
    assert!(
        client
            .management(None)
            .list_orgs()
            .await
            .unwrap()
            .is_empty()
    );

    let auth: Vec<_> = server
        .requests_to("/api/v1/orgs")
        .iter()
        .map(|r| r.header("authorization").unwrap().to_string())
        .collect();
    assert_eq!(auth, ["Bearer bapp_1", "Bearer bapp_2", "Bearer bapp_2"]);
    assert_eq!(issued.load(Ordering::SeqCst), 2);
}

#[tokio::test]
async fn management_call_fails_after_a_second_401() {
    let issued = Arc::new(AtomicUsize::new(0));
    let counter = issued.clone();
    let server = MockServer::start(move |req| match req.path.as_str() {
        "/oauth/token" => issue_app_token(&counter, 600),
        _ => Response::json(
            401,
            serde_json::json!({ "error": "invalid_token", "error_description": "unknown app" }),
        ),
    })
    .await;
    let client = web_client(&server);

    let err = client.management(None).list_orgs().await.unwrap_err();
    assert_eq!(err.code(), Some("invalid_token"));
    assert_eq!(err.status(), Some(401));
    assert_eq!(server.requests_to("/api/v1/orgs").len(), 2);
    assert_eq!(issued.load(Ordering::SeqCst), 2);
}

#[tokio::test]
async fn management_calls_escape_ids_and_send_the_acting_user() {
    let issued = Arc::new(AtomicUsize::new(0));
    let counter = issued.clone();
    let org = serde_json::json!({
        "object": "organization", "id": "org/1", "name": "Acme", "slug": "acme", "membership": null,
    });
    let server = MockServer::start(move |req| match (req.method.as_str(), req.path.as_str()) {
        ("POST", "/oauth/token") => issue_app_token(&counter, 600),
        ("GET", "/api/v1/orgs/org%2F1%3Fx") | ("POST", "/api/v1/orgs") => {
            Response::json(200, org.clone())
        }
        ("DELETE", "/api/v1/orgs/org%2F1/members/mem%201") => {
            Response::json(200, serde_json::json!({ "deleted": true }))
        }
        (method, path) => panic!("unexpected request {method} {path}"),
    })
    .await;
    let client = web_client(&server);

    let fetched = client
        .management(Some("usr_pairwise_9"))
        .get_org("org/1?x")
        .await
        .unwrap();
    assert_eq!(fetched.organization.id, "org/1");
    assert!(fetched.membership.is_none());
    client
        .management(None)
        .create_org(&CreateOrgParams {
            name: "Acme".into(),
            admin_email: Some("owner@acme.com".into()),
            ..Default::default()
        })
        .await
        .unwrap();
    client
        .management(None)
        .remove_org_member("org/1", "mem 1")
        .await
        .unwrap();
    let err = client.management(None).get_org("..").await.unwrap_err();
    assert_eq!(err.code(), Some("invalid_request"));

    let api: Vec<_> = server
        .requests()
        .into_iter()
        .filter(|r| r.path.starts_with("/api/"))
        .collect();
    assert_eq!(api.len(), 3);
    assert_eq!(api[0].header("bouncer-act-sub"), Some("usr_pairwise_9"));
    assert_eq!(api[0].header("authorization"), Some("Bearer bapp_1"));
    assert_eq!(api[1].header("bouncer-act-sub"), None);
    assert_eq!(api[1].header("content-type"), Some("application/json"));
    assert_eq!(
        api[1].body,
        r#"{"name":"Acme","admin_email":"owner@acme.com"}"#
    );
    assert_eq!(api[2].method, "DELETE");
    assert_eq!(issued.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn well_known_document_reseals_only_when_the_encryption_key_changes() {
    let keys = Arc::new(BouncerKeys::new());
    let enc_kid = Arc::new(Mutex::new("kem_1".to_string()));
    let (jwks_keys, jwks_kid) = (keys.clone(), enc_kid.clone());
    let server = MockServer::start(move |req| match req.path.as_str() {
        "/.well-known/jwks.json" => Response::json(200, jwks_keys.jwks(&jwks_kid.lock().unwrap())),
        other => panic!("unexpected request to {other}"),
    })
    .await;
    let client = BouncerClient::new(BouncerOptions {
        origin: ORIGIN.into(),
        issuer: Some(server.url.clone()),
        origin_key: Some(app_key()),
        name: Some("Docs".into()),
        native_clients: true,
        jwks_cache_ttl: Duration::ZERO,
        ..Default::default()
    })
    .unwrap();

    let first = client.well_known_bouncer_json().await.unwrap();
    assert_eq!(first.origin, ORIGIN);
    assert_eq!(
        first.keys,
        vec![
            OriginKey::derive(&app_key())
                .unwrap()
                .well_known_key()
                .clone()
        ]
    );
    let sealed = first.policy.clone().unwrap();
    assert_eq!(sealed.kid, "kem_1");
    assert_eq!(
        open_policy(&sealed, ORIGIN, &keys.kem_dk).unwrap(),
        r#"{"v":1,"name":"Docs","native_clients":true}"#
    );
    let json = serde_json::to_value(&first).unwrap();
    assert_eq!(
        json.as_object().unwrap().keys().collect::<Vec<_>>(),
        ["keys", "origin", "policy"]
    );
    assert_eq!(json["keys"][0]["use"], "sig");

    assert_eq!(client.well_known_bouncer_json().await.unwrap(), first);

    *enc_kid.lock().unwrap() = "kem_2".into();
    let rotated = client
        .well_known_bouncer_json()
        .await
        .unwrap()
        .policy
        .unwrap();
    assert_eq!(rotated.kid, "kem_2");
    assert_ne!(rotated.ek, sealed.ek);
    assert_eq!(
        open_policy(&rotated, ORIGIN, &keys.kem_dk).unwrap(),
        r#"{"v":1,"name":"Docs","native_clients":true}"#
    );
    assert_eq!(server.requests_to("/.well-known/jwks.json").len(), 3);

    assert_eq!(
        WELL_KNOWN_RESPONSE_HEADERS,
        [
            ("Content-Type", "application/json"),
            ("Cache-Control", "public, max-age=300")
        ]
    );
}

#[tokio::test]
async fn native_clients_cannot_act_as_the_app() {
    let server = MockServer::start(|req| panic!("unexpected request to {}", req.path)).await;
    let client = BouncerClient::new(BouncerOptions {
        origin: ORIGIN.into(),
        issuer: Some(server.url.clone()),
        ..Default::default()
    })
    .unwrap();

    let errors = [
        client.well_known_bouncer_json().await.unwrap_err(),
        client.app_token().await.unwrap_err(),
        client.management(None).list_orgs().await.unwrap_err(),
    ];
    for err in errors {
        assert_eq!(err.code(), Some("invalid_config"));
    }
    assert!(server.requests().is_empty());
}

#[tokio::test]
async fn a_blank_act_sub_is_rejected_instead_of_acting_as_the_app() {
    let server =
        MockServer::start(|req| panic!("unexpected request {} {}", req.method, req.path)).await;
    let client = web_client(&server);

    for sub in ["", "   "] {
        let err = client.management(Some(sub)).list_orgs().await.unwrap_err();
        assert_eq!(err.code(), Some("invalid_request"));
        assert_eq!(
            err.to_string(),
            "bouncer (invalid_request): act_sub must be a non-empty pairwise sub"
        );
    }
    assert!(server.requests().is_empty());
}
