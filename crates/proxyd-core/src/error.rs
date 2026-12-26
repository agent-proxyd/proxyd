use thiserror::Error;

/// Validation and state errors from the provider-neutral core.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum CoreError {
    /// A scope name is missing or invalid.
    #[error("scope is required and must be a plain name")]
    InvalidScope,

    /// A secret path is missing or invalid.
    #[error("path must be a plain secret path")]
    InvalidPath,

    /// A secret path does not match the approved path.
    #[error("path does not match the approved request")]
    PathMismatch,

    /// A path is outside the allowed prefixes.
    #[error("path is not allowed for this agent")]
    PathNotAllowed,

    /// A claim list is too large.
    #[error("too many claims")]
    TooManyClaims,

    /// A claim value is invalid.
    #[error("claims must be short strings")]
    InvalidClaims,

    /// An allowed path prefix is malformed.
    #[error("allowed path {0:?} must be a plain prefix")]
    InvalidAllowedPath(String),

    /// An allowed path prefix names a denied root.
    #[error("allowed path {0:?} names a refused path root")]
    DeniedAllowedPath(String),

    /// A configuration or minion rule is invalid.
    #[error("{0}")]
    Validation(String),
}
