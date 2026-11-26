# OpenTDF Rust SDK

Rust library for the Trusted Data Format (TDF), a format for packaging
encrypted data with its access policy.

Reads and writes two ZIP profiles with a single RSA or P-256 KAS grant, policy
attributes, and optional encrypted metadata.
Supply a bearer token or configure OAuth client credentials for the KAS.
Use regular input files and keep them unchanged while the SDK reads them.
Payload I/O uses fixed 1 MiB buffers and ZIP64, with no application-level
total-byte cap. Segment sizes adapt to keep at most 32,768 data segments in
the 4 MiB manifest. Each segment obeys the AES-GCM data-length bound of
64 GiB minus 32 bytes. These constraints imply a finite writer capacity of
nearly 2 PiB, not buffers allocated for the payload. Completed output is
published only after authentication without replacing an existing destination.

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

For multiple attributes or encrypted UTF-8 metadata, call
`create_tdf_with_options(input, output, &kas, options)` with
`TdfOptions { attributes, metadata, profile }`.
`open_tdf_with_metadata(input, output, &kas)` also returns the metadata.

Pass `AssertionConfig` entries to `create_tdf_with_assertions` to sign
assertions. Omit the signing key to use the TDF's key with HS256, or pass
a private RSA PEM for RS256. Use `open_tdf_with_assertions` to require
assertion IDs and supply trusted RS256 public keys by ID.

Use `with_key_algorithm(KasAlgorithm::P256)` to choose P-256 wrapping
and rewrap sessions. Use `with_key_id(kid)?` to pin a wrapping key during
creation. `KasConfig::discover(platform, token)` reads the
configured platform's well-known document. It uses the advertised base
KAS, or the co-hosted KAS when no base key is configured.

For a transferable bundle key, use
`KasConfig::from_public_key(origin, key_id, public_pem)` to encrypt with an
explicit P-256 public key without contacting KAS. Register the matching private
key with the receiving KAS before decrypting. This configuration grants no
decryption access or publisher signing trust.

For OAuth, use `KasConfig::from_client_credentials(kas, issuer, id, secret)`
or `KasConfig::discover_with_client_credentials(platform, issuer, id, secret)`.
Platform discovery checks the configured issuer before using it. OIDC
discovery keeps token requests on that issuer's origin.

For a KAS that serves archives issued under another trusted origin, use
`KasConfig::new(kas_endpoint, access_token)?.with_manifest_origin(archive_origin)?`.
The service at `kas_endpoint` must hold the appropriate KAS key and enforce
the archive policy. New archives record `archive_origin`, and opening requires
that exact origin in the manifest. HTTP requests and bearer tokens go only to
`kas_endpoint`. The example driver uses `OTDF_KAS_URL` for the endpoint and
`OTDF_MANIFEST_KAS_URL` for the optional archive origin.

## Work on the SDK

```sh
rustup component add rustfmt clippy
make check
```

`make check` checks formatting, runs Clippy and the unit, integration, and
doc tests, builds the library, and runs the example. Use `cargo test --locked`
to run just the tests. See the [testing guide](docs/testing.md) and
[capability matrix](docs/capabilities.md).

## Build the crate package

Run `make package` from a clean checkout. Cargo verifies the package and puts
the `.crate` file in `target/package/`. See [paired releases](docs/release.md)
to build and verify both SDK packages together.

## License

[Apache 2.0](LICENSE) · [Attribution](NOTICE)
