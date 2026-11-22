use crate::{Error, KasConfig, kas::wrap_key};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use openssl::{
    hash::MessageDigest,
    memcmp,
    pkey::PKey,
    rand::rand_bytes,
    sign::Signer,
    symm::{Cipher, decrypt_aead, encrypt_aead},
};
use serde::{Deserialize, Serialize};
use std::{
    fs::File,
    io::{Read, Seek, SeekFrom, Write},
    path::Path,
};
use tempfile::NamedTempFile;
use uuid::Uuid;
use zeroize::Zeroizing;
use zip::{CompressionMethod, ZipArchive, ZipWriter, write::SimpleFileOptions};

const MANIFEST: &str = "0.manifest.json";
const PAYLOAD: &str = "0.payload";
const PROFILE_VERSION: &str = "4.3.0";
const SEGMENT_SIZE: usize = 2 * 1024 * 1024;
const MAX_SEGMENT_SIZE: usize = 2 * SEGMENT_SIZE;
const MAX_PLAINTEXT: usize = 64 * 1024 * 1024;
const MAX_MANIFEST: usize = 4 * 1024 * 1024;
const MAX_SEGMENTS: usize = 1024;
const IV_SIZE: usize = 12;
const TAG_SIZE: usize = 16;
const OVERHEAD: usize = IV_SIZE + TAG_SIZE;
const MAX_PAYLOAD: usize = MAX_PLAINTEXT + MAX_SEGMENTS * OVERHEAD;
const MAX_ARCHIVE: u64 = (MAX_PAYLOAD + MAX_MANIFEST + 64 * 1024) as u64;

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Manifest {
    schema_version: String,
    encryption_information: EncryptionInformation,
    payload: Payload,
    assertions: [serde_json::Value; 0],
}

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct EncryptionInformation {
    r#type: String,
    key_access: [KeyAccess; 1],
    method: Method,
    integrity_information: IntegrityInformation,
    policy: String,
}

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct KeyAccess {
    r#type: String,
    url: String,
    protocol: String,
    wrapped_key: String,
    policy_binding: PolicyBinding,
    #[serde(default)]
    encrypted_metadata: String,
    kid: String,
    #[serde(default)]
    sid: String,
    schema_version: String,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct PolicyBinding {
    alg: String,
    hash: String,
}

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Method {
    algorithm: String,
    is_streamable: bool,
}

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct IntegrityInformation {
    root_signature: RootSignature,
    segment_hash_alg: String,
    segment_size_default: usize,
    encrypted_segment_size_default: usize,
    segments: Vec<Segment>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct RootSignature {
    alg: String,
    sig: String,
}

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Segment {
    hash: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    segment_size: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    encrypted_segment_size: Option<usize>,
}

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Payload {
    r#type: String,
    url: String,
    protocol: String,
    mime_type: String,
    is_encrypted: bool,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Policy {
    uuid: String,
    body: PolicyBody,
}

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct PolicyBody {
    data_attributes: [Attribute; 1],
    dissem: [String; 0],
}

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Attribute {
    attribute: String,
    #[serde(default)]
    is_default: bool,
}

/// Encrypts a file for one attribute and writes a Java-compatible ZIP TDF.
/// The destination must not exist. Supports plaintext up to 64 MiB.
pub fn create_tdf(
    input: impl AsRef<Path>,
    output: impl AsRef<Path>,
    kas: &KasConfig,
    attribute: &str,
) -> Result<(), Error> {
    let attribute = attribute.to_owned();
    if !valid_attribute(&attribute) {
        return Err(Error::Configuration(
            "expected an HTTPS attribute value FQN",
        ));
    }
    let mut input = File::open(input)?;
    if input.metadata()?.len() > MAX_PLAINTEXT as u64 {
        return Err(Error::Limit("plaintext size"));
    }
    let policy = Policy {
        uuid: Uuid::new_v4().to_string(),
        body: PolicyBody {
            data_attributes: [Attribute {
                attribute,
                is_default: false,
            }],
            dissem: [],
        },
    };
    let policy =
        STANDARD.encode(serde_json::to_vec(&policy).map_err(|_| Error::Invalid("policy"))?);
    let (kid, public_key) = kas.public_key()?;
    let mut dek = Zeroizing::new([0_u8; 32]);
    rand_bytes(dek.as_mut())?;
    let access = KeyAccess {
        r#type: "wrapped".into(),
        protocol: "kas".into(),
        url: kas.origin().into(),
        kid,
        sid: String::new(),
        schema_version: "1.0".into(),
        wrapped_key: wrap_key(&public_key, &dek)?,
        encrypted_metadata: String::new(),
        policy_binding: PolicyBinding {
            alg: "HS256".into(),
            hash: policy_hash(&dek, &policy)?,
        },
    };
    let output = output.as_ref();
    let mut temporary = temporary_output(output)?;
    write_archive(&mut input, temporary.as_file_mut(), &dek, policy, access)?;
    publish(temporary, output)
}

/// Decrypts one Java-compatible ZIP TDF through the configured KAS.
/// Only a fully authenticated plaintext is published. The destination must not exist.
pub fn open_tdf(
    input: impl AsRef<Path>,
    output: impl AsRef<Path>,
    kas: &KasConfig,
) -> Result<(), Error> {
    let mut archive = open_archive(File::open(input)?)?;
    let (manifest, expected_size) = read_manifest(&mut archive)?;
    let enc = manifest.encryption_information;
    let [access] = enc.key_access;
    if access.url != kas.origin() {
        return Err(Error::Invalid(
            "KAS origin does not match configured origin",
        ));
    }
    let payload = archive_entry(&mut archive, PAYLOAD, MAX_PAYLOAD)?;
    if payload.size() != expected_size as u64 {
        return Err(Error::Invalid("payload length mismatch"));
    }

    let dek = kas.rewrap(&enc.policy, &access)?;
    let expected = policy_hash(&dek, &enc.policy)?;
    if access.policy_binding.hash.len() != expected.len()
        || !memcmp::eq(access.policy_binding.hash.as_bytes(), expected.as_bytes())
    {
        return Err(Error::Invalid("policy binding mismatch"));
    }

    let output = output.as_ref();
    let mut temporary = temporary_output(output)?;
    decrypt_payload(
        payload,
        temporary.as_file_mut(),
        &dek,
        &enc.integrity_information,
    )?;
    publish(temporary, output)
}

fn write_archive(
    input: &mut impl Read,
    output: &mut File,
    dek: &[u8; 32],
    policy: String,
    access: KeyAccess,
) -> Result<(), Error> {
    let mut zip = ZipWriter::new(output);
    let options = SimpleFileOptions::default().compression_method(CompressionMethod::Stored);
    zip.start_file(PAYLOAD, options).map_err(zip_error)?;

    let mut plaintext = Zeroizing::new(vec![0; SEGMENT_SIZE]);
    let mut segments = Vec::new();
    let mut aggregate = Vec::new();
    let mut total = 0;
    loop {
        let mut segment_size = 0;
        while segment_size < plaintext.len() {
            match input.read(&mut plaintext[segment_size..]) {
                Ok(0) => break,
                Ok(n) => segment_size += n,
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(e) => return Err(e.into()),
            }
        }
        total += segment_size;
        if total > MAX_PLAINTEXT {
            return Err(Error::Limit("plaintext size"));
        }
        // Each envelope uses a fresh DEK. Match Java's per-key invocation sequence.
        let mut iv = [0; IV_SIZE];
        iv[4..].copy_from_slice(&(segments.len() as u64 + 1).to_be_bytes());
        let mut tag = [0; TAG_SIZE];
        let ciphertext = encrypt_aead(
            Cipher::aes_256_gcm(),
            dek,
            Some(&iv),
            &[],
            &plaintext[..segment_size],
            &mut tag,
        )?;
        zip.write_all(&iv)?;
        zip.write_all(&ciphertext)?;
        zip.write_all(&tag)?;
        aggregate.extend_from_slice(&tag);
        segments.push(Segment {
            hash: STANDARD.encode(tag),
            segment_size: Some(segment_size),
            encrypted_segment_size: Some(segment_size + OVERHEAD),
        });
        if segment_size < SEGMENT_SIZE {
            break;
        }
    }
    let manifest = Manifest {
        schema_version: PROFILE_VERSION.into(),
        encryption_information: EncryptionInformation {
            r#type: "split".into(),
            key_access: [access],
            method: Method {
                algorithm: "AES-256-GCM".into(),
                is_streamable: true,
            },
            integrity_information: IntegrityInformation {
                root_signature: RootSignature {
                    alg: "HS256".into(),
                    sig: STANDARD.encode(hmac(dek, &aggregate)?),
                },
                segment_hash_alg: "GMAC".into(),
                segment_size_default: SEGMENT_SIZE,
                encrypted_segment_size_default: SEGMENT_SIZE + OVERHEAD,
                segments,
            },
            policy,
        },
        payload: Payload {
            r#type: "reference".into(),
            url: PAYLOAD.into(),
            protocol: "zip".into(),
            mime_type: "application/octet-stream".into(),
            is_encrypted: true,
        },
        assertions: [],
    };
    zip.start_file(MANIFEST, options).map_err(zip_error)?;
    serde_json::to_writer(&mut zip, &manifest).map_err(|_| Error::Invalid("manifest write"))?;
    zip.finish().map_err(zip_error)?;
    Ok(())
}

fn open_archive(mut file: File) -> Result<ZipArchive<File>, Error> {
    let len = file.metadata()?.len();
    if len > MAX_ARCHIVE {
        return Err(Error::Limit("archive size"));
    }
    if len < 22 {
        return Err(Error::Invalid("truncated ZIP"));
    }
    // Bound the directory before parsing it, including Java's streamed ZIP64 form.
    let mut footer = [0_u8; 22];
    file.seek(SeekFrom::End(-22))?;
    file.read_exact(&mut footer)?;
    if footer[..8] != [0x50, 0x4b, 0x05, 0x06, 0, 0, 0, 0] || footer[20..] != [0, 0] {
        return Err(Error::Invalid(
            "expected a single-disk ZIP without comments",
        ));
    }
    let (size, offset, footer_size) = match footer[8..20] {
        [2, 0, 2, 0, ..] => (
            u64::from(u32::from_le_bytes(
                footer[12..16].try_into().expect("fixed footer"),
            )),
            u64::from(u32::from_le_bytes(
                footer[16..20].try_into().expect("fixed footer"),
            )),
            22,
        ),
        [255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255] if len >= 98 => {
            let mut zip64 = [0_u8; 76];
            file.seek(SeekFrom::End(-98))?;
            file.read_exact(&mut zip64)?;
            if zip64[..12] != [0x50, 0x4b, 0x06, 0x06, 44, 0, 0, 0, 0, 0, 0, 0]
                || zip64[16..40]
                    != [
                        0, 0, 0, 0, 0, 0, 0, 0, 2, 0, 0, 0, 0, 0, 0, 0, 2, 0, 0, 0, 0, 0, 0, 0,
                    ]
                || zip64[56..64] != [0x50, 0x4b, 0x06, 0x07, 0, 0, 0, 0]
                || zip64[64..72] != (len - 98).to_le_bytes()
                || zip64[72..] != [1, 0, 0, 0]
            {
                return Err(Error::Invalid("invalid ZIP64 directory"));
            }
            (
                u64::from_le_bytes(zip64[40..48].try_into().expect("fixed footer")),
                u64::from_le_bytes(zip64[48..56].try_into().expect("fixed footer")),
                98,
            )
        }
        _ => return Err(Error::Invalid("expected a two-entry ZIP")),
    };
    if size > 4096 || offset.checked_add(size) != Some(len - footer_size) {
        return Err(Error::Invalid("invalid ZIP directory"));
    }
    let archive = ZipArchive::new(file).map_err(zip_error)?;
    if archive.len() != 2 || archive.offset() != 0 {
        return Err(Error::Invalid("invalid ZIP members"));
    }
    Ok(archive)
}

fn archive_entry<'a>(
    archive: &'a mut ZipArchive<File>,
    name: &str,
    limit: usize,
) -> Result<zip::read::ZipFile<'a, File>, Error> {
    let entry = archive.by_name(name).map_err(zip_error)?;
    if !entry.is_file()
        || entry.encrypted()
        || entry.compression() != CompressionMethod::Stored
        || entry.name_raw() != name.as_bytes()
        || entry.compressed_size() != entry.size()
    {
        return Err(Error::Invalid("invalid ZIP member"));
    }
    if entry.size() > limit as u64 {
        return Err(Error::Limit("ZIP member size"));
    }
    Ok(entry)
}

fn read_manifest(archive: &mut ZipArchive<File>) -> Result<(Manifest, usize), Error> {
    let mut member = archive_entry(archive, MANIFEST, MAX_MANIFEST)?;
    let mut bytes = Vec::with_capacity(member.size() as usize);
    member.read_to_end(&mut bytes)?;
    let manifest: Manifest =
        serde_json::from_slice(&bytes).map_err(|_| Error::Invalid("manifest JSON"))?;
    let enc = &manifest.encryption_information;
    let access = &enc.key_access[0];
    let info = &enc.integrity_information;
    let payload = &manifest.payload;
    if manifest.schema_version != PROFILE_VERSION
        || payload.r#type != "reference"
        || payload.url != PAYLOAD
        || payload.protocol != "zip"
        || !payload.is_encrypted
        || enc.r#type != "split"
        || enc.method.algorithm != "AES-256-GCM"
        || !enc.method.is_streamable
        || info.segment_hash_alg != "GMAC"
        || info.root_signature.alg != "HS256"
        || access.r#type != "wrapped"
        || access.protocol != "kas"
        || access.schema_version != "1.0"
        || access.policy_binding.alg != "HS256"
        || !access.encrypted_metadata.is_empty()
        || !access.sid.is_empty()
        || access.kid.is_empty()
    {
        return Err(Error::Invalid("unsupported Java ZIP TDF profile"));
    }
    decode_fixed(&access.wrapped_key, 256)?;
    decode_fixed(&access.policy_binding.hash, 64)?;
    decode_fixed(&info.root_signature.sig, 32)?;
    let policy_bytes = STANDARD
        .decode(&enc.policy)
        .map_err(|_| Error::Invalid("policy encoding"))?;
    let policy: Policy =
        serde_json::from_slice(&policy_bytes).map_err(|_| Error::Invalid("policy JSON"))?;
    let attribute = &policy.body.data_attributes[0];
    if Uuid::parse_str(&policy.uuid).is_err()
        || attribute.is_default
        || !valid_attribute(&attribute.attribute)
    {
        return Err(Error::Invalid("policy must have one attribute"));
    }
    if info.segment_size_default == 0
        || info.segment_size_default > MAX_SEGMENT_SIZE
        || info.encrypted_segment_size_default != info.segment_size_default + OVERHEAD
        || info.segments.is_empty()
    {
        return Err(Error::Invalid("invalid segment defaults"));
    }
    if info.segments.len() > MAX_SEGMENTS {
        return Err(Error::Limit("segment count"));
    }
    let mut total = 0;
    for (index, segment) in info.segments.iter().enumerate() {
        let size = segment.segment_size.unwrap_or(info.segment_size_default);
        if size > info.segment_size_default
            || (index + 1 != info.segments.len() && size != info.segment_size_default)
            || segment
                .encrypted_segment_size
                .unwrap_or(info.encrypted_segment_size_default)
                != size + OVERHEAD
        {
            return Err(Error::Invalid("invalid segment size"));
        }
        decode_fixed(&segment.hash, TAG_SIZE)?;
        total += size;
        if total > MAX_PLAINTEXT {
            return Err(Error::Limit("plaintext size"));
        }
    }
    let expected_size = total + info.segments.len() * OVERHEAD;
    Ok((manifest, expected_size))
}

fn decrypt_payload(
    mut payload: impl Read,
    output: &mut impl Write,
    dek: &[u8; 32],
    info: &IntegrityInformation,
) -> Result<(), Error> {
    let tags = info
        .segments
        .iter()
        .map(|segment| decode_fixed(&segment.hash, TAG_SIZE))
        .collect::<Result<Vec<_>, _>>()?
        .concat();
    let sig = decode_fixed(&info.root_signature.sig, 32)?;
    if !memcmp::eq(&sig, &hmac(dek, &tags)?) {
        return Err(Error::Invalid("root signature mismatch"));
    }
    let mut segment_data = vec![0; info.encrypted_segment_size_default];
    for (segment, tag) in info.segments.iter().zip(tags.as_chunks::<TAG_SIZE>().0) {
        let size = segment
            .encrypted_segment_size
            .unwrap_or(info.encrypted_segment_size_default);
        let data = &mut segment_data[..size];
        payload.read_exact(data)?;
        let (iv, encrypted) = data.split_at(IV_SIZE);
        let (ciphertext, stored_tag) = encrypted.split_at(encrypted.len() - TAG_SIZE);
        if !memcmp::eq(tag, stored_tag) {
            return Err(Error::Invalid("segment hash mismatch"));
        }
        let plaintext = Zeroizing::new(
            decrypt_aead(Cipher::aes_256_gcm(), dek, Some(iv), &[], ciphertext, tag)
                .map_err(|_| Error::Invalid("segment authentication failed"))?,
        );
        output.write_all(&plaintext)?;
    }
    if payload.read(&mut [0])? != 0 {
        return Err(Error::Invalid("trailing payload bytes"));
    }
    Ok(())
}

fn valid_attribute(attribute: &str) -> bool {
    if attribute.len() > 2048 || attribute.contains('#') {
        return false;
    }
    let Ok(uri) = attribute.parse::<ureq::http::Uri>() else {
        return false;
    };
    uri.scheme_str() == Some("https")
        && uri
            .authority()
            .is_some_and(|authority| !authority.as_str().contains('@'))
        && uri.query().is_none()
        && matches!(
            uri.path().split('/').collect::<Vec<_>>().as_slice(),
            ["", "attr", name, "value", value] if !name.is_empty() && !value.is_empty()
        )
}

fn temporary_output(output: &Path) -> Result<NamedTempFile, Error> {
    let dir = output
        .parent()
        .filter(|dir| !dir.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    Ok(NamedTempFile::new_in(dir)?)
}

fn publish(output: NamedTempFile, destination: &Path) -> Result<(), Error> {
    output
        .persist_noclobber(destination)
        .map_err(|error| error.error)?;
    Ok(())
}

fn hmac(key: &[u8], data: &[u8]) -> Result<Vec<u8>, Error> {
    let key = PKey::hmac(key)?;
    let mut signer = Signer::new(MessageDigest::sha256(), &key)?;
    signer.update(data)?;
    Ok(signer.sign_to_vec()?)
}

fn policy_hash(key: &[u8; 32], policy: &str) -> Result<String, Error> {
    use std::fmt::Write as _;

    // The Java writer uses Base64 over the lower-case hexadecimal digest.
    let mut hex = String::with_capacity(64);
    for byte in hmac(key, policy.as_bytes())? {
        write!(hex, "{byte:02x}").expect("String writes cannot fail");
    }
    Ok(STANDARD.encode(hex))
}

fn decode_fixed(value: &str, size: usize) -> Result<Vec<u8>, Error> {
    let bytes = STANDARD
        .decode(value)
        .map_err(|_| Error::Invalid("invalid base64"))?;
    if bytes.len() != size {
        return Err(Error::Invalid("unexpected base64 decoded length"));
    }
    Ok(bytes)
}

fn zip_error(_: zip::result::ZipError) -> Error {
    Error::Invalid("ZIP structure")
}

#[cfg(test)]
mod tests {
    use super::*;

    const ATTRIBUTE: &str = "https://example.com/attr/scope/value/dev";
    const KAS: &str = "https://kas.example.com";
    const KEY: &[u8; 32] = &[7; 32];

    fn test_archive(plaintext: &[u8]) -> NamedTempFile {
        let mut archive = NamedTempFile::new().unwrap();
        let policy = STANDARD.encode(
            serde_json::to_vec(&Policy {
                uuid: "8d52d537-5b70-4032-ae52-6db928c01fd9".into(),
                body: PolicyBody {
                    data_attributes: [Attribute {
                        attribute: ATTRIBUTE.into(),
                        is_default: false,
                    }],
                    dissem: [],
                },
            })
            .unwrap(),
        );
        let access = KeyAccess {
            r#type: "wrapped".into(),
            url: KAS.into(),
            protocol: "kas".into(),
            wrapped_key: STANDARD.encode([0; 256]),
            policy_binding: PolicyBinding {
                alg: "HS256".into(),
                hash: policy_hash(KEY, &policy).unwrap(),
            },
            encrypted_metadata: String::new(),
            kid: "r1".into(),
            sid: String::new(),
            schema_version: "1.0".into(),
        };
        write_archive(&mut &*plaintext, archive.as_file_mut(), KEY, policy, access).unwrap();
        archive
    }

    fn assert_round_trip(plaintext: &[u8], segment_count: usize) {
        let fixture = test_archive(plaintext);
        let mut archive = open_archive(fixture.reopen().unwrap()).unwrap();
        let (manifest, expected_len) = read_manifest(&mut archive).unwrap();
        let integrity = manifest.encryption_information.integrity_information;
        assert_eq!(integrity.segments.len(), segment_count);
        assert_eq!(expected_len, plaintext.len() + segment_count * OVERHEAD);
        let member = archive_entry(&mut archive, PAYLOAD, MAX_PAYLOAD).unwrap();
        let mut opened = Vec::new();
        decrypt_payload(member, &mut opened, KEY, &integrity).unwrap();
        assert_eq!(opened, plaintext);
    }

    #[test]
    fn round_trips_empty_and_segment_boundary_payloads() {
        for (size, segments) in [
            (0, 1),
            (SEGMENT_SIZE - 1, 1),
            (SEGMENT_SIZE, 2),
            (SEGMENT_SIZE + 1, 2),
            (SEGMENT_SIZE * 2, 3),
        ] {
            assert_round_trip(&vec![42; size], segments);
        }
    }

    proptest::proptest! {
        #[test]
        fn single_segment_binary_round_trip(plaintext in proptest::collection::vec(proptest::prelude::any::<u8>(), 1..512)) {
            assert_round_trip(&plaintext, 1);
        }
    }

    #[test]
    fn rejects_wrong_key_and_ciphertext_tampering_before_output() {
        let fixture = test_archive(b"classified by policy");
        let mut archive = open_archive(fixture.reopen().unwrap()).unwrap();
        let (manifest, _) = read_manifest(&mut archive).unwrap();
        let integrity = manifest.encryption_information.integrity_information;
        let mut ciphertext = Vec::new();
        archive_entry(&mut archive, PAYLOAD, MAX_PAYLOAD)
            .unwrap()
            .read_to_end(&mut ciphertext)
            .unwrap();
        let mut output = Vec::new();
        assert!(matches!(
            decrypt_payload(&ciphertext[..], &mut output, &[8; 32], &integrity),
            Err(Error::Invalid("root signature mismatch"))
        ));
        ciphertext[IV_SIZE] ^= 1;
        assert!(matches!(
            decrypt_payload(&ciphertext[..], &mut output, KEY, &integrity),
            Err(Error::Invalid("segment authentication failed"))
        ));
        assert!(output.is_empty());
    }

    #[test]
    fn rejects_an_unconfigured_kas_before_contacting_it() {
        let archive = test_archive(b"payload");
        let directory = tempfile::tempdir().unwrap();
        let output = directory.path().join("opened");
        let kas = KasConfig::new("http://127.0.0.1:1", "unused-token").unwrap();
        assert!(matches!(
            open_tdf(archive.path(), &output, &kas),
            Err(Error::Invalid(
                "KAS origin does not match configured origin"
            ))
        ));
        assert!(!output.exists());
    }

    #[test]
    fn rejects_an_oversized_archive_before_contacting_kas() {
        let archive = NamedTempFile::new().unwrap();
        archive.as_file().set_len(MAX_ARCHIVE + 1).unwrap();
        let directory = tempfile::tempdir().unwrap();
        let output = directory.path().join("opened");
        let kas = KasConfig::new("http://127.0.0.1:1", "unused-token").unwrap();
        assert!(matches!(
            open_tdf(archive.path(), &output, &kas),
            Err(Error::Limit("archive size"))
        ));
        assert!(!output.exists());
    }

    #[test]
    fn rejects_a_truncated_zip_before_contacting_kas() {
        let mut archive = test_archive(b"payload");
        let len = archive.as_file().metadata().unwrap().len();
        archive.as_file_mut().set_len(len - 1).unwrap();
        let directory = tempfile::tempdir().unwrap();
        let output = directory.path().join("opened");
        let kas = KasConfig::new("http://127.0.0.1:1", "unused-token").unwrap();
        assert!(matches!(
            open_tdf(archive.path(), &output, &kas),
            Err(Error::Invalid(_))
        ));
        assert!(!output.exists());
    }
}
