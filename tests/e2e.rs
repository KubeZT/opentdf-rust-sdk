use std::{env, path::Path, process::Command};

#[test]
#[ignore = "starts the local OpenTDF test stack"]
fn packaged_sdk_interoperability() {
    run_harness("matrix.py", true);
}

#[test]
#[ignore = "builds both SDK packages and starts a loopback crypto transport"]
fn packaged_sdk_local_wrapping_keys() {
    run_harness("local_key.py", false);
}

#[test]
#[ignore = "starts isolated OpenTDF sites"]
fn packaged_sdk_federation() {
    run_harness("federation.py", false);
}

#[test]
#[ignore = "starts OpenTDF and measures packaged SDK file I/O"]
fn packaged_sdk_large_payloads() {
    run_harness("large_payloads.py", true);
}

fn run_harness(script: &str, start_stack: bool) {
    let rust_sdk = Path::new(env!("CARGO_MANIFEST_DIR"));
    let harness = rust_sdk.join("tests/interop");
    let python = env::var_os("PYTHON").unwrap_or_else(|| "python3".into());
    let python_sdk = env::var_os("PYTHON_SDK")
        .map(std::path::PathBuf::from)
        .unwrap_or_else(|| rust_sdk.join("../opentdf-python-sdk"));
    let mut command = Command::new(&python);
    if start_stack {
        command
            .arg(harness.join("with_platform.py"))
            .arg("--")
            .arg(&python);
    }
    let status = command
        .arg("-B")
        .arg(harness.join(script))
        .arg(python_sdk)
        .status()
        .expect("start the OpenTDF integration harness");
    assert!(status.success(), "{script} exited with {status}");
}
