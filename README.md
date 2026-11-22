# OpenTDF Rust SDK

Rust library for the Trusted Data Format (TDF), a format for packaging
encrypted data with its access policy.

Reads and writes two ZIP profiles, with one RSA KAS, one policy attribute,
and payloads up to 64 MiB. Supply a bearer token for the configured KAS.
The input and output are files, and the destination must be new.

## Use it in a local crate

Install Rust 1.88 or newer and OpenSSL development headers. On macOS, Homebrew
provides OpenSSL and pkg-config. Run this from your crate:

```sh
cargo add --path /path/to/opentdf-rust-sdk
```

To try the example from this checkout:

```sh
cargo run --locked --manifest-path examples/embed/Cargo.toml
```

Use `KasConfig::new(kas_origin, access_token)` to configure the trusted KAS.
Call `create_tdf(input, output, &kas, attribute_fqn)` for the ZIP profile used
by OpenTDF Java 0.19.1. To write the profile that uses `manifest.json`,
`payload.tdf_spec_version`, and raw-byte policy binding, call
`create_tdf_with_profile(input, output, &kas, attribute_fqn, TdfProfile::Spec)`.
Use `open_tdf(input, output, &kas)` to detect the profile and decrypt.

## Work on the SDK

```sh
rustup component add rustfmt clippy
make check
```

`make check` checks formatting, runs Clippy and the unit, integration, and
doc tests, builds the library, and runs the example. Use `cargo test --locked`
to run just the tests. See the [testing guide](docs/testing.md) for fixtures and
planned conformance coverage.

## Build the crate package

Run `make package` from a clean checkout. Cargo verifies the package and puts
the `.crate` file in `target/package/`.

## License

[Apache 2.0](LICENSE) · [Attribution](NOTICE)
