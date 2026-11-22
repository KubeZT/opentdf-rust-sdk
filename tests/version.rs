use opentdf_rust_sdk::version;

#[test]
fn version_matches_shared_fixture() {
    let expected = include_str!("vectors/sdk-version.txt");
    assert_eq!(version(), expected.trim_end());
}
