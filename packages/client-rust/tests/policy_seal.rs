mod support;

use bouncer_client::{AppPolicy, POLICY_SEAL_ALG, PolicyEncryptionKey, seal_policy};
use fips203::traits::SerDes as _;
use support::{b64, kem_key_pair, open_policy, seal_fixture, unb64};

#[test]
fn shared_fixture_opens_for_its_origin_only() {
    let fixture = seal_fixture();
    let (ek, dk) = kem_key_pair(&unb64(&fixture.bouncer_kem_seed));
    assert_eq!(b64(ek.into_bytes()), fixture.bouncer_kem_public_key);
    assert_eq!(fixture.envelope.kid, fixture.bouncer_kem_kid);

    let plaintext = open_policy(&fixture.envelope, &fixture.origin, &dk).unwrap();
    assert_eq!(plaintext, fixture.plaintext);
    assert_eq!(
        serde_json::from_str::<serde_json::Value>(&plaintext).unwrap(),
        fixture.policy
    );

    for other in [
        "https://evil.example.com",
        "https://app.example.com:443",
        "http://app.example.com",
    ] {
        assert_eq!(
            open_policy(&fixture.envelope, other, &dk),
            Err("does not decrypt for this origin".to_string()),
            "{other}"
        );
    }
}

#[test]
fn app_policy_serializes_to_the_fixture_plaintext() {
    let fixture = seal_fixture();
    let policy: AppPolicy = serde_json::from_value(fixture.policy.clone()).unwrap();
    assert_eq!(policy.to_plaintext().unwrap(), fixture.plaintext);
}

#[test]
fn seal_policy_round_trips_and_binds_the_origin() {
    let fixture = seal_fixture();
    let (_, dk) = kem_key_pair(&unb64(&fixture.bouncer_kem_seed));
    let key =
        PolicyEncryptionKey::from_base64url("kem_test", &fixture.bouncer_kem_public_key).unwrap();
    let policy: AppPolicy = serde_json::from_value(fixture.policy.clone()).unwrap();

    let sealed = seal_policy(&fixture.origin, &policy, &key).unwrap();
    assert_eq!(sealed.alg, POLICY_SEAL_ALG);
    assert_eq!(sealed.kid, "kem_test");
    assert_eq!(unb64(&sealed.ek).len(), 1088);
    assert_eq!(unb64(&sealed.iv).len(), 12);
    assert_eq!(unb64(&sealed.ct).len(), fixture.plaintext.len() + 16);
    assert_eq!(
        open_policy(&sealed, &fixture.origin, &dk).unwrap(),
        fixture.plaintext
    );
    assert_eq!(
        open_policy(&sealed, "https://other.example.com", &dk),
        Err("does not decrypt for this origin".to_string())
    );

    // Every seal uses a fresh encapsulation and IV.
    let again = seal_policy(&fixture.origin, &policy, &key).unwrap();
    assert_ne!(again.ek, sealed.ek);
    assert_ne!(again.iv, sealed.iv);
    assert_ne!(again.ct, sealed.ct);
    assert_eq!(
        open_policy(&again, &fixture.origin, &dk).unwrap(),
        fixture.plaintext
    );
}
