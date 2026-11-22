.PHONY: check package

check:
	cargo fmt --all -- --check
	cargo fmt --manifest-path examples/embed/Cargo.toml -- --check
	cargo clippy --locked --all-targets -- -D warnings
	cargo test --locked
	cargo build --locked
	cargo run --locked --manifest-path examples/embed/Cargo.toml

package:
	cargo package --locked
