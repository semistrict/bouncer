use thiserror::Error;

#[derive(Debug, Error)]
pub enum BouncerError {
    /// An error reported by Bouncer (OAuth `error`/`error_description`) or detected by this SDK.
    #[error("bouncer ({code}): {description}")]
    Api {
        code: String,
        description: String,
        status: Option<u16>,
    },
    #[error("http error: {0}")]
    Http(#[from] reqwest::Error),
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
    #[error("json error: {0}")]
    Json(#[from] serde_json::Error),
    #[error("url error: {0}")]
    Url(#[from] url::ParseError),
}

impl BouncerError {
    /// The OAuth / SDK error code of an [`BouncerError::Api`] error.
    pub fn code(&self) -> Option<&str> {
        match self {
            BouncerError::Api { code, .. } => Some(code.as_str()),
            _ => None,
        }
    }

    /// The HTTP status of an [`BouncerError::Api`] error returned by Bouncer.
    pub fn status(&self) -> Option<u16> {
        match self {
            BouncerError::Api { status, .. } => *status,
            _ => None,
        }
    }

    pub(crate) fn api(code: impl Into<String>, description: impl Into<String>) -> Self {
        Self::Api {
            code: code.into(),
            description: description.into(),
            status: None,
        }
    }

    pub(crate) fn invalid_config(description: impl Into<String>) -> Self {
        Self::api("invalid_config", description)
    }

    /// Builds the error for a non-2xx Bouncer response from its OAuth-style JSON body.
    pub(crate) fn from_response(status: u16, body: &str, fallback_code: &str) -> Self {
        #[derive(serde::Deserialize)]
        struct OAuthErrorBody {
            #[serde(default)]
            error: String,
            #[serde(default)]
            error_description: String,
        }
        let (code, description) = match serde_json::from_str::<OAuthErrorBody>(body) {
            Ok(parsed) if !parsed.error.is_empty() => (parsed.error, parsed.error_description),
            Ok(parsed) => (fallback_code.to_string(), parsed.error_description),
            Err(_) => (fallback_code.to_string(), body.to_string()),
        };
        Self::Api {
            code,
            description,
            status: Some(status),
        }
    }
}
