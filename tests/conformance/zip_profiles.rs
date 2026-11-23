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
    #[serde(default)]
    zip64: bool,
    #[serde(default)]
    zip_patches: Vec<ZipPatch>,
    metadata: Option<String>,
}

#[derive(Deserialize)]
struct ZipPatch {
    record: String,
    offset: usize,
    bytes: Vec<u8>,
}

#[derive(Deserialize)]
#[serde(rename_all = "kebab-case")]
enum Expectation {
    Accept,
    RejectStructural,
    RejectAfterKey,
}

// Offsets are relative to the ZIP records in APPNOTE sections 4.3.7 and
// 4.3.12–4.3.16. Small fixtures exercise ZIP64 without allocating large files.
fn patch_zip(data: &mut Vec<u8>, case: &Case) {
    let mut footer = data.len() - 22;
    let cd_size = u32::from_le_bytes(data[footer + 12..footer + 16].try_into().unwrap());
    let cd_start = u32::from_le_bytes(data[footer + 16..footer + 20].try_into().unwrap());
    let central = cd_start as usize;
    let (lengths, _) = data[central + 28..central + 34].as_chunks::<2>();
    let variable_size: usize = lengths
        .iter()
        .map(|&field| usize::from(u16::from_le_bytes(field)))
        .sum();
    let central_last = central + 46 + variable_size;
    let local_last = u32::from_le_bytes(
        data[central_last + 42..central_last + 46]
            .try_into()
            .unwrap(),
    ) as usize;
    if case.zip64 {
        let zip32 = data.split_off(footer);
        data.extend_from_slice(b"PK\x06\x06");
        data.extend_from_slice(&44_u64.to_le_bytes());
        for version in [45_u16, 45] {
            data.extend_from_slice(&version.to_le_bytes());
        }
        data.extend_from_slice(&[0; 8]);
        for value in [2, 2, u64::from(cd_size), u64::from(cd_start)] {
            data.extend_from_slice(&value.to_le_bytes());
        }
        data.extend_from_slice(b"PK\x06\x07");
        data.extend_from_slice(&[0; 4]);
        data.extend_from_slice(&(footer as u64).to_le_bytes());
        data.extend_from_slice(&1_u32.to_le_bytes());
        footer = data.len();
        data.extend_from_slice(&zip32);
    }
    for patch in &case.zip_patches {
        let start = match patch.record.as_str() {
            "local" => 0,
            "local-last" => local_last,
            "central" => central,
            "central-last" => central_last,
            "footer" => footer,
            "zip64-record" if case.zip64 => footer - 76,
            "zip64-locator" if case.zip64 => footer - 20,
            other => panic!("unknown ZIP record {other}"),
        } + patch.offset;
        data[start..start + patch.bytes.len()].copy_from_slice(&patch.bytes);
    }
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

    if case.zip64
        || !case.zip_patches.is_empty()
        || matches!(
            case.archive.as_str(),
            "truncated-footer" | "local-name-mismatch"
        )
    {
        let mut data = fs::read(file).unwrap();
        if case.zip64 || !case.zip_patches.is_empty() {
            patch_zip(&mut data, case);
        }
        match case.archive.as_str() {
            "truncated-footer" => {
                data.pop().unwrap();
            }
            "local-name-mismatch" => data[30] = b'x',
            _ => (),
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
                    assert_eq!(result.unwrap(), case.metadata, "{name}");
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

#[test]
fn shared_zip_profile_conformance_truncated_prefixes() {
    let corpus: Corpus =
        serde_json::from_str(include_str!("../vectors/zip-profile-v1.json")).unwrap();
    let base = corpus
        .cases
        .iter()
        .find(|case| case.id == "BASE-KNOWN-ANSWER")
        .unwrap();
    let payload = STANDARD.decode(corpus.encrypted_payload).unwrap();
    let workspace = tempfile::tempdir().unwrap();
    let input = workspace.path().join("input.tdf");
    let output = workspace.path().join("restored.bin");
    for (profile, manifest) in corpus.manifests {
        write_case(
            &input,
            &profile,
            base,
            manifest,
            payload.clone(),
            &corpus.known_assertions,
        );
        let archive = fs::read(&input).unwrap();
        for length in 0..archive.len() {
            fs::write(&input, &archive[..length]).unwrap();
            let result = open_tdf_with_rewrap(
                &input,
                &output,
                &corpus.kas_url,
                AssertionVerification::default(),
                |_, _| panic!("{profile} at byte {length}: unexpectedly requested KAS access"),
            );
            assert!(result.is_err(), "{profile} at byte {length}: accepted");
            assert_eq!(
                fs::read_dir(workspace.path()).unwrap().count(),
                1,
                "{profile} at byte {length}: leaked output"
            );
        }
    }
}
