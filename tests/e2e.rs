use std::{env, path::Path, process::Command};

#[test]
#[ignore = "starts the local OpenTDF test stack"]
fn packaged_sdk_interoperability() {
    let rust_sdk = Path::new(env!("CARGO_MANIFEST_DIR"));
    let harness = rust_sdk.join("tests/interop");
    let python = env::var_os("PYTHON").unwrap_or_else(|| "python3".into());
    let python_sdk = env::var_os("PYTHON_SDK")
        .map(std::path::PathBuf::from)
        .unwrap_or_else(|| rust_sdk.join("../opentdf-python-sdk"));

    let status = Command::new(&python)
        .arg(harness.join("with_platform.py"))
        .arg("--")
        .arg(&python)
        .arg("-B")
        .arg(harness.join("matrix.py"))
        .arg(python_sdk)
        .status()
        .expect("start the OpenTDF integration harness");
    assert!(
        status.success(),
        "interoperability matrix exited with {status}"
    );
}
