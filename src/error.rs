use crate::store::ApiError;

/// Crate-level error for scanners, intelligence lookups, and disclosure adapters.
#[derive(Debug, thiserror::Error)]
pub(crate) enum Error {
    #[error("{0}")]
    Invalid(String),
    #[error(transparent)]
    Io(#[from] std::io::Error),
    #[error(transparent)]
    Json(#[from] serde_json::Error),
    #[error(transparent)]
    Toml(#[from] toml::de::Error),
    #[error("network request failed: {0}")]
    Http(#[from] ureq::Error),
    #[error("{}", .0.1)]
    Store(#[from] ApiError),
}

pub(crate) fn invalid(message: impl Into<String>) -> Error {
    Error::Invalid(message.into())
}
