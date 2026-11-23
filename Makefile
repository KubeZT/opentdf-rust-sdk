.PHONY: check package

check:
	cargo fmt --all -- --check
	cargo fmt --manifest-path examples/embed/Cargo.toml -- --check
	cargo clippy --locked --all-targets -- -D warnings
	cargo test --locked
	cargo build --locked
	cargo run --locked --manifest-path examples/embed/Cargo.toml

.PHONY: test-conformance
test-conformance:
	cargo test --locked shared_zip_profile_conformance

package:
	cargo package --locked

PYTHON ?= python3
PYTHON_SDK ?= ../opentdf-python-sdk

.PHONY: test-e2e
test-e2e:
	PYTHON="$(PYTHON)" PYTHON_SDK="$(PYTHON_SDK)" cargo test --locked --test e2e -- --ignored --nocapture --test-threads=1

.PHONY: test-federation
test-federation:
	PYTHON="$(PYTHON)" PYTHON_SDK="$(PYTHON_SDK)" cargo test --locked --test e2e packaged_sdk_federation -- --ignored --nocapture

.PHONY: test-large
test-large:
	PYTHON="$(PYTHON)" PYTHON_SDK="$(PYTHON_SDK)" cargo test --locked --test e2e packaged_sdk_large_payloads -- --ignored --nocapture

.PHONY: release-packages
release-packages:
	"$(PYTHON)" tests/interop/release.py "$(PYTHON_SDK)"
