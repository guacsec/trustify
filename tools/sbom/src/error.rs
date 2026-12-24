//! Errors shared by the standalone tool's capture, inventory and composition code.

use std::{error, fmt, io, num, path, string};
use thiserror::Error;

/// A processing failure, retaining the original cause where available.
#[derive(Debug, Error)]
pub(crate) enum ToolError {
    #[error("{0}")]
    InvalidEvidence(String),
    #[error("{message}")]
    Context {
        message: String,
        #[source]
        source: Box<dyn error::Error + Send + Sync>,
    },
    #[error("I/O error: {0}")]
    Io(#[from] io::Error),
    #[error("invalid JSON: {0}")]
    Json(#[from] serde_json::Error),
    #[error("invalid Cargo lockfile: {0}")]
    Lock(#[from] toml::de::Error),
    #[error("invalid regular expression: {0}")]
    Regex(#[from] regex::Error),
    #[error("invalid number: {0}")]
    Number(#[from] num::ParseIntError),
    #[error("invalid UTF-8: {0}")]
    Utf8(#[from] string::FromUtf8Error),
    #[error("path outside the expected root: {0}")]
    Path(#[from] path::StripPrefixError),
    #[error("formatting error: {0}")]
    Format(#[from] fmt::Error),
}

/// A fallible native SBOM operation.
pub(crate) type Result<T> = std::result::Result<T, ToolError>;

/// Attach a diagnostic to missing data or an underlying parsing or I/O error.
pub(crate) trait Context<T>: Sized {
    fn with_context(self, message: impl FnOnce() -> String) -> Result<T>;

    fn context(self, message: &str) -> Result<T> {
        self.with_context(|| message.to_owned())
    }
}

impl<T> Context<T> for Option<T> {
    fn with_context(self, message: impl FnOnce() -> String) -> Result<T> {
        self.ok_or_else(|| ToolError::InvalidEvidence(message()))
    }
}

impl<T, E: error::Error + Send + Sync + 'static> Context<T> for std::result::Result<T, E> {
    fn with_context(self, message: impl FnOnce() -> String) -> Result<T> {
        self.map_err(|source| ToolError::Context {
            message: message(),
            source: Box::new(source),
        })
    }
}

macro_rules! bail {
    ($($message:tt)*) => {
        return Err($crate::error::ToolError::InvalidEvidence(format!($($message)*)))
    };
}
pub(crate) use bail;

macro_rules! ensure {
    ($condition:expr, $($message:tt)*) => {
        if !$condition {
            $crate::error::bail!($($message)*);
        }
    };
}
pub(crate) use ensure;
