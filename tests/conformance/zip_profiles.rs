use super::*;
use serde_json::Value;
use std::{collections::BTreeMap, fs};

#[derive(Deserialize)]
struct Corpus {
    key: String,
    kas_url: String,
    plaintext: String,
    encrypted_payload: String,
    manifests: BTreeMap<String, Value>,
    known_assertions: BTreeMap<String, Value>,
    assertion_public_keys: BTreeMap<String, String>,
    cases: Vec<Case>,
    foreign_inputs: BTreeMap<String, String>,
}

#[derive(Deserialize)]
struct Case {
    id: String,
    expect: Expectation,
    #[serde(default)]
    profiles: Vec<String>,
    #[serde(default)]
    archive: String,
    #[serde(default)]
    set: BTreeMap<String, Value>,
    #[serde(default)]
    remove: Vec<String>,
    #[serde(default)]
    assertions: Vec<String>,
    #[serde(default)]
    required_assertions: Vec<String>,
    #[serde(default)]
    assertion_keys: BTreeMap<String, String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "kebab-case")]
enum Expectation {
    Accept,
    RejectStructural,
    RejectAfterKey,
}

fn write_case(
    file: &Path,
    profile: &str,
    case: &Case,
    mut manifest: Value,
    mut payload: Vec<u8>,
    known_assertions: &BTreeMap<String, Value>,
) {
    if !case.assertions.is_empty() {
        manifest["assertions"] = Value::Array(
            case.assertions
                .iter()
                .map(|name| known_assertions[name].clone())
                .collect(),
        );
    }
    for (pointer, value) in &case.set {
        let (parent, field) = pointer.rsplit_once('/').unwrap();
        manifest.pointer_mut(parent).unwrap()[field] = value.clone();
    }
    for pointer in &case.remove {
        let (parent, field) = pointer.rsplit_once('/').unwrap();
        manifest
            .pointer_mut(parent)
            .unwrap()
            .as_object_mut()
            .unwrap()
            .remove(field)
            .unwrap();
    }
    let mut manifest_name = match profile {
        "java" => JAVA_MANIFEST,
        "spec" => SPEC_MANIFEST,
        _ => panic!("unknown profile {profile}"),
    };
    let mut manifest_bytes = serde_json::to_vec(&manifest).unwrap();
    let write_payload_name = if case.archive == "renamed" {
        manifest["payload"]["url"].as_str().unwrap()
    } else {
        PAYLOAD
    };

    let mut zip = ZipWriter::new(File::create(file).unwrap());
    let options = SimpleFileOptions::default().compression_method(CompressionMethod::Stored);
    match case.archive.as_str() {
        "short-payload" => {
            payload.pop().unwrap();
        }
        "last-ciphertext-tamper" => {
            let last_ciphertext_byte = payload.len() - TAG_SIZE - 1;
            payload[last_ciphertext_byte] ^= 1;
        }
        "invalid-json" => manifest_bytes = b"{invalid".to_vec(),
        "duplicate-json" => {
            drop(manifest_bytes.splice(1..1, b"\"assertions\":[],".iter().copied()));
        }
        "unknown-manifest" => manifest_name = "unknown.json",
        "comment" => zip.set_comment("fixture ZIP comment").unwrap(),
        ""
        | "renamed"
        | "extra-member"
        | "both-manifests"
        | "truncated-footer"
        | "local-name-mismatch" => (),
        action => panic!("unknown fixture operation {action}"),
    }
    zip.start_file(write_payload_name, options).unwrap();
    zip.write_all(&payload).unwrap();
    zip.start_file(manifest_name, options).unwrap();
    zip.write_all(&manifest_bytes).unwrap();
    if case.archive == "extra-member" {
        zip.start_file("extra.dat", options).unwrap();
    }
    if case.archive == "both-manifests" {
        let other = if profile == "spec" {
            JAVA_MANIFEST
        } else {
            SPEC_MANIFEST
        };
        zip.start_file(other, options).unwrap();
        zip.write_all(&manifest_bytes).unwrap();
    }
    zip.finish().unwrap();

    if matches!(
        case.archive.as_str(),
        "truncated-footer" | "local-name-mismatch"
    ) {
        let mut data = fs::read(file).unwrap();
        if case.archive == "truncated-footer" {
            data.pop().unwrap();
        } else {
            data[30] = b'x';
        }
        fs::write(file, data).unwrap();
    }
}

#[test]
fn shared_zip_profile_conformance() {
    let corpus: Corpus =
        serde_json::from_str(include_str!("../vectors/zip-profile-v1.json")).unwrap();
    let key: [u8; 32] = STANDARD.decode(corpus.key).unwrap().try_into().unwrap();
    let plaintext = STANDARD.decode(corpus.plaintext).unwrap();
    let payload = STANDARD.decode(corpus.encrypted_payload).unwrap();
    let workspace = tempfile::tempdir().unwrap();
    for case in &corpus.cases {
        for (profile, manifest) in &corpus.manifests {
            if !case.profiles.is_empty() && !case.profiles.contains(profile) {
                continue;
            }
            let name = format!("{profile}/{}", case.id);
            let directory = workspace.path().join(&name);
            fs::create_dir_all(&directory).unwrap();
            let input = directory.join("input.tdf");
            let output = directory.join("restored.bin");
            write_case(
                &input,
                profile,
                case,
                manifest.clone(),
                payload.clone(),
                &corpus.known_assertions,
            );
            let required_ids: Vec<_> = case
                .required_assertions
                .iter()
                .map(String::as_str)
                .collect();
            let rs256_keys: Vec<_> = case
                .assertion_keys
                .iter()
                .map(|(id, key)| (id.as_str(), corpus.assertion_public_keys[key].as_bytes()))
                .collect();
            let verification = AssertionVerification {
                required_ids: &required_ids,
                rs256_keys: &rs256_keys,
            };
            let mut called = false;
            let result =
                open_tdf_with_rewrap(&input, &output, &corpus.kas_url, verification, |_, _| {
                    called = true;
                    Ok(Zeroizing::new(key))
                });
            match case.expect {
                Expectation::Accept => {
                    assert!(result.is_ok() && called, "{name}: {result:?}");
                    assert_eq!(fs::read(output).unwrap(), plaintext, "{name}");
                }
                Expectation::RejectStructural | Expectation::RejectAfterKey => {
                    assert!(result.is_err(), "{name}: unexpectedly accepted");
                    assert_eq!(
                        called,
                        matches!(case.expect, Expectation::RejectAfterKey),
                        "{name}: {result:?}"
                    );
                    assert_eq!(
                        fs::read_dir(directory).unwrap().count(),
                        1,
                        "{name}: leaked output"
                    );
                }
            }
        }
    }
    for (name, content) in corpus.foreign_inputs {
        let directory = workspace.path().join(&name);
        fs::create_dir(&directory).unwrap();
        let input = directory.join("input.tdf");
        let output = directory.join("restored.bin");
        fs::write(&input, STANDARD.decode(content).unwrap()).unwrap();
        let result = open_tdf_with_rewrap(
            &input,
            &output,
            &corpus.kas_url,
            AssertionVerification::default(),
            |_, _| panic!("{name}: unexpectedly requested KAS access"),
        );
        assert!(result.is_err(), "{name}: unexpectedly accepted");
        assert_eq!(
            fs::read_dir(directory).unwrap().count(),
            1,
            "{name}: leaked output"
        );
    }
}
