//! Read and write encrypted ZIP TDFs in the Java and specification profiles.

mod kas;
mod tdf;

pub use kas::{KasAlgorithm, KasConfig};
pub use tdf::{
    AssertionConfig, AssertionKind, AssertionScope, AssertionState, AssertionStatement,
    AssertionVerification, TdfOptions, TdfProfile, create_tdf, create_tdf_with_assertions,
    create_tdf_with_options, create_tdf_with_profile, open_tdf, open_tdf_with_assertions,
    open_tdf_with_metadata,
};

use thiserror::Error;

#[derive(Debug, Error)]
pub enum Error {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("invalid TDF: {0}")]
    Invalid(&'static str),
    #[error("TDF limit exceeded: {0}")]
    Limit(&'static str),
    #[error("invalid KAS configuration: {0}")]
    Configuration(&'static str),
    #[error("KAS authentication failed")]
    Authentication,
    #[error("KAS denied access")]
    PermissionDenied,
    #[error("KAS request failed: {0}")]
    Kas(&'static str),
    #[error("cryptographic operation failed")]
    Crypto,
}

impl From<openssl::error::ErrorStack> for Error {
    fn from(_: openssl::error::ErrorStack) -> Self {
        Self::Crypto
    }
}

/// Returns the SDK version declared in the crate's Cargo manifest.
///
/// ```
/// println!("{}", opentdf_rust_sdk::version());
/// ```
#[must_use]
pub const fn version() -> &'static str {
    env!("CARGO_PKG_VERSION")
}

#[cfg(test)]
mod tests {
    #[test]
    fn version_is_available_at_compile_time() {
        const SDK_VERSION: &str = super::version();
        assert_eq!(SDK_VERSION, env!("CARGO_PKG_VERSION"));
    }
}
