//! Independent Rust SDK project for the Trusted Data Format.
//!
//! The initial release exposes package version metadata for local integration checks.
//! TDF container processing, encryption, key access, and policy are pending implementation.
//!
//! ```
//! println!("OpenTDF Rust SDK {}", opentdf_rust_sdk::version());
//! ```

/// Returns the SDK version declared in the crate's Cargo manifest.
#[must_use]
pub const fn version() -> &'static str {
    env!("CARGO_PKG_VERSION")
}

#[cfg(test)]
mod tests {
    use super::version;

    #[test]
    fn version_is_available_at_compile_time() {
        const SDK_VERSION: &str = version();
        assert_eq!(SDK_VERSION, env!("CARGO_PKG_VERSION"));
    }
}
