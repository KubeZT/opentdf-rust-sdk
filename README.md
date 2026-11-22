# OpenTDF Rust SDK

Rust library for the Trusted Data Format (TDF), a format for packaging
encrypted data with its access policy.

## Use it in a local crate

With Rust 1.88 or newer, run this from your crate:

```sh
cargo add --path /path/to/opentdf-rust-sdk
```

To try the example from this checkout:

```sh
cargo run --locked --manifest-path examples/embed/Cargo.toml
```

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
