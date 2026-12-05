//! The document a web app serves at `https://<origin>/.well-known/bouncer.json`.

use crate::origin_key::WellKnownKey;
use crate::policy::SealedPolicy;
use serde::{Deserialize, Serialize};

/// Path the app serves [`WellKnownBouncerJson`] at.
pub const WELL_KNOWN_PATH: &str = "/.well-known/bouncer.json";

/// Response headers to serve `bouncer.json` with (plain 200, never a redirect). Bouncer caches
/// the document for `max-age`, clamped to 60–3600 seconds.
pub const WELL_KNOWN_RESPONSE_HEADERS: [(&str, &str); 2] = [
    ("Content-Type", "application/json"),
    ("Cache-Control", "public, max-age=300"),
];

/// `/.well-known/bouncer.json`: the app's identity, public keys and sealed policy.
/// Serialize it with `serde_json` and serve it with [`WELL_KNOWN_RESPONSE_HEADERS`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WellKnownBouncerJson {
    pub origin: String,
    pub keys: Vec<WellKnownKey>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub policy: Option<SealedPolicy>,
}
