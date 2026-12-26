use proxyd_core::{CoreError, ProviderError};
use thiserror::Error;

/// Error type for startup, configuration, and serving.
#[derive(Debug, Error)]
pub enum AppError {
    /// Core validation error.
    #[error(transparent)]
    Core(#[from] CoreError),
    /// Provider error.
    #[error(transparent)]
    Provider(#[from] ProviderError),
    /// I/O error.
    #[error(transparent)]
    Io(#[from] std::io::Error),
    /// JSON error.
    #[error(transparent)]
    Json(#[from] serde_json::Error),
    /// Configuration or startup error.
    #[error("{0}")]
    Message(String),
}

/// Convenient result type.
pub type AppResult<T> = Result<T, AppError>;
