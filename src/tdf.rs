use crate::{Error, KasConfig, kas::wrapped_key_length};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use openssl::{
    hash::MessageDigest,
    memcmp,
    pkey::PKey,
    rand::rand_bytes,
    sign::Signer,
    symm::{Cipher, Crypter, Mode, decrypt_aead, encrypt_aead},
};
use serde::{Deserialize, Serialize};
use std::{
    collections::HashSet,
    fs::{File, OpenOptions},
    io::{Read, Seek, SeekFrom, Write},
    path::Path,
};
use tempfile::NamedTempFile;
use uuid::Uuid;
use zeroize::Zeroizing;
use zip::{
    CompressionMethod, ZipArchive, ZipWriter,
    read::{ArchiveOffset, Config},
    write::SimpleFileOptions,
};

mod assertion;
pub use assertion::{
    AssertionConfig, AssertionKind, AssertionScope, AssertionState, AssertionStatement,
    AssertionVerification,
};

const JAVA_MANIFEST: &str = "0.manifest.json";
const SPEC_MANIFEST: &str = "manifest.json";
const PAYLOAD: &str = "0.payload";
const PROFILE_VERSION: &str = "4.3.0";
const MIB: usize = 1024 * 1024;
const SEGMENT_SIZE: usize = 2 * MIB;
const IO_CHUNK_SIZE: usize = MIB;
const MAX_SEGMENT_SIZE: usize = ((1_u64 << 36) - 32) as usize;
const MAX_DATA_SEGMENTS: usize = 32768;
const MAX_SEGMENTS: usize = MAX_DATA_SEGMENTS + 1;
const MAX_PLAINTEXT: u64 = MAX_SEGMENT_SIZE as u64 * MAX_DATA_SEGMENTS as u64;
const MAX_MANIFEST: u64 = 4 * MIB as u64;
const IV_SIZE: usize = 12;
const TAG_SIZE: usize = 16;
const OVERHEAD: usize = IV_SIZE + TAG_SIZE;
const MAX_PAYLOAD: u64 = MAX_SEGMENTS as u64 * (MAX_SEGMENT_SIZE + OVERHEAD) as u64;
const ZIP_OVERHEAD_LIMIT: u64 = 64 * 1024;
const MAX_ARCHIVE: u64 = MAX_PAYLOAD + MAX_MANIFEST + ZIP_OVERHEAD_LIMIT;
const ZIP32_LIMIT: u64 = u32::MAX as u64;

/// The format profile used to write a ZIP TDF.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TdfProfile {
    /// The legacy ZIP layout used by OpenTDF Java 0.19.1.
    Java,
    /// The specification's manifest naming, version placement, and policy binding.
    Spec,
}

impl TdfProfile {
    fn manifest_name(self) -> &'static str {
        match self {
            Self::Java => JAVA_MANIFEST,
            Self::Spec => SPEC_MANIFEST,
        }
    }
}

/// Policy, encrypted metadata, and ZIP profile for a new TDF.
#[derive(Clone, Copy)]
pub struct TdfOptions<'a> {
    /// One or more distinct HTTPS attribute value FQNs.
    pub attributes: &'a [&'a str],
    /// Optional UTF-8 text. Empty text is omitted.
    pub metadata: Option<&'a str>,
    /// The ZIP TDF profile to write.
    pub profile: TdfProfile,
}

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Manifest {
    #[serde(
        default,
        deserialize_with = "present_string",
        skip_serializing_if = "Option::is_none"
    )]
    schema_version: Option<String>,
    encryption_information: EncryptionInformation,
    payload: Payload,
    #[serde(default)]
    assertions: Vec<assertion::Assertion>,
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
    #[serde(
        default,
        deserialize_with = "present_string",
        skip_serializing_if = "Option::is_none"
    )]
    ephemeral_public_key: Option<String>,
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
struct EncryptedMetadata {
    ciphertext: String,
    iv: String,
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
    #[serde(default, skip_serializing_if = "String::is_empty")]
    iv: String,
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
    #[serde(default)]
    mime_type: String,
    is_encrypted: bool,
    #[serde(
        rename = "tdf_spec_version",
        default,
        deserialize_with = "present_string",
        skip_serializing_if = "Option::is_none"
    )]
    spec_version: Option<String>,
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
    data_attributes: Vec<Attribute>,
    dissem: [String; 0],
}

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Attribute {
    attribute: String,
    #[serde(default)]
    is_default: bool,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    display_name: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub_key: String,
    #[serde(rename = "kasURL", default, skip_serializing_if = "String::is_empty")]
    kas_url: String,
}

fn present_string<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> Result<Option<String>, D::Error> {
    String::deserialize(deserializer).map(Some)
}

/// Encrypts a file for one attribute and writes a Java-compatible ZIP TDF.
/// The input must be a regular file. The destination must not exist.
pub fn create_tdf(
    input: impl AsRef<Path>,
    output: impl AsRef<Path>,
    kas: &KasConfig,
    attribute: &str,
) -> Result<(), Error> {
    create_tdf_with_profile(input, output, kas, attribute, TdfProfile::Java)
}

/// Encrypts a file for one attribute and writes a ZIP TDF in the selected profile.
/// The input must be a regular file. The destination must not exist.
pub fn create_tdf_with_profile(
    input: impl AsRef<Path>,
    output: impl AsRef<Path>,
    kas: &KasConfig,
    attribute: &str,
    profile: TdfProfile,
) -> Result<(), Error> {
    create_tdf_with_options(
        input,
        output,
        kas,
        TdfOptions {
            attributes: &[attribute],
            metadata: None,
            profile,
        },
    )
}

/// Encrypts a regular file under one KAS grant with the given policy.
/// The destination must not exist.
pub fn create_tdf_with_options(
    input: impl AsRef<Path>,
    output: impl AsRef<Path>,
    kas: &KasConfig,
    options: TdfOptions<'_>,
) -> Result<(), Error> {
    create_tdf_with_assertions(input, output, kas, options, &[])
}

/// Encrypts a file and signs the supplied assertions over its payload integrity tags.
/// The destination must not exist.
pub fn create_tdf_with_assertions(
    input: impl AsRef<Path>,
    output: impl AsRef<Path>,
    kas: &KasConfig,
    options: TdfOptions<'_>,
    assertions: &[AssertionConfig<'_>],
) -> Result<(), Error> {
    let TdfOptions {
        attributes,
        metadata,
        profile,
    } = options;
    if !valid_attributes(attributes.iter().copied()) {
        return Err(Error::Configuration(
            "expected distinct HTTPS attribute value FQNs",
        ));
    }
    attributes
        .iter()
        .try_fold(MAX_MANIFEST, |remaining, attribute| {
            remaining.checked_sub(attribute.len() as u64)
        })
        .filter(|remaining| metadata.is_none_or(|text| text.len() as u64 <= *remaining))
        .ok_or(Error::Limit("manifest size"))?;
    let mut input = open_input(input.as_ref())?;
    let input_len = regular_input_len(&input)?;
    if input_len > MAX_PLAINTEXT {
        return Err(Error::Limit("plaintext size"));
    }
    let output = output.as_ref();
    ensure_new_output(output)?;
    let policy = Policy {
        uuid: Uuid::new_v4().to_string(),
        body: PolicyBody {
            data_attributes: attributes
                .iter()
                .map(|attribute| Attribute {
                    attribute: (*attribute).into(),
                    is_default: false,
                    display_name: String::new(),
                    pub_key: String::new(),
                    kas_url: String::new(),
                })
                .collect(),
            dissem: [],
        },
    };
    let policy =
        STANDARD.encode(serde_json::to_vec(&policy).map_err(|_| Error::Invalid("policy"))?);
    let mut dek = Zeroizing::new([0_u8; 32]);
    rand_bytes(dek.as_mut())?;
    let encrypted_metadata = encrypt_metadata(metadata, &dek)?;
    let budget = (MAX_MANIFEST as usize)
        .checked_sub(policy.len() + encrypted_metadata.len())
        .ok_or(Error::Limit("manifest size"))?;
    let assertions = assertion::prepare(assertions, budget)?;
    let wrapped = kas.wrap(&dek)?;
    let access = KeyAccess {
        r#type: if wrapped.ephemeral_public_key.is_some() {
            "ec-wrapped"
        } else {
            "wrapped"
        }
        .into(),
        protocol: "kas".into(),
        url: kas.manifest_origin().into(),
        kid: wrapped.kid,
        sid: String::new(),
        schema_version: "1.0".into(),
        wrapped_key: wrapped.ciphertext,
        ephemeral_public_key: wrapped.ephemeral_public_key,
        encrypted_metadata,
        policy_binding: PolicyBinding {
            alg: "HS256".into(),
            hash: policy_hash(profile, &dek, &policy)?,
        },
    };
    let mut temporary = temporary_output(output)?;
    write_archive(
        (&mut input, input_len),
        temporary.as_file_mut(),
        &dek,
        policy,
        access,
        profile,
        assertions,
    )?;
    publish(temporary, output)
}

/// Detects the ZIP TDF profile and decrypts through the configured KAS.
/// Only a fully authenticated plaintext is published. The destination must not exist.
pub fn open_tdf(
    input: impl AsRef<Path>,
    output: impl AsRef<Path>,
    kas: &KasConfig,
) -> Result<(), Error> {
    open_tdf_with_metadata(input, output, kas).map(|_| ())
}

/// Decrypts a ZIP TDF and returns its authenticated metadata, if present.
/// The plaintext is published only after successful authentication. The destination must not exist.
pub fn open_tdf_with_metadata(
    input: impl AsRef<Path>,
    output: impl AsRef<Path>,
    kas: &KasConfig,
) -> Result<Option<String>, Error> {
    open_tdf_with_assertions(input, output, kas, AssertionVerification::default())
}

/// Opens a TDF, verifies every assertion, and returns the metadata if present.
/// An RS256 assertion requires a caller-supplied key for its ID. Use `required_ids`
/// for assertions that must be present. Any failure leaves the destination unpublished.
pub fn open_tdf_with_assertions(
    input: impl AsRef<Path>,
    output: impl AsRef<Path>,
    kas: &KasConfig,
    verification: AssertionVerification<'_>,
) -> Result<Option<String>, Error> {
    open_tdf_with_rewrap(
        input.as_ref(),
        output.as_ref(),
        kas.manifest_origin(),
        verification,
        |policy, access| kas.rewrap(policy, access),
    )
}

fn open_tdf_with_rewrap(
    input: &Path,
    output: &Path,
    manifest_origin: &str,
    verification: AssertionVerification<'_>,
    rewrap: impl FnOnce(&str, &KeyAccess) -> Result<Zeroizing<[u8; 32]>, Error>,
) -> Result<Option<String>, Error> {
    let input = open_input(input)?;
    let archive_length = input.metadata()?.len();
    let mut archive = open_archive(input)?;
    let (profile, manifest, expected_size) = read_manifest(&mut archive)?;
    let enc = manifest.encryption_information;
    let [access] = enc.key_access;
    if access.url != manifest_origin {
        return Err(Error::Invalid(
            "KAS origin does not match configured origin",
        ));
    }
    let payload = archive_entry(&mut archive, &manifest.payload.url, MAX_PAYLOAD)?;
    if payload.size() != expected_size {
        return Err(Error::Invalid("payload length mismatch"));
    }
    ensure_new_output(output)?;

    let assertion_keys = assertion::check_requirements(&manifest.assertions, verification)?;
    let encrypted_metadata = decode_metadata(&access.encrypted_metadata)?;
    let dek = rewrap(&enc.policy, &access)?;
    let expected = policy_hash(profile, &dek, &enc.policy)?;
    if access.policy_binding.hash.len() != expected.len()
        || !memcmp::eq(access.policy_binding.hash.as_bytes(), expected.as_bytes())
    {
        return Err(Error::Invalid("policy binding mismatch"));
    }
    let tags = authenticate_payload_tags(&dek, &enc.integrity_information)?;
    assertion::verify(manifest.assertions, &assertion_keys, &dek, &tags)?;
    let metadata_iv = encrypted_metadata.as_deref().map(|data| &data[..IV_SIZE]);
    let metadata = encrypted_metadata
        .as_deref()
        .map(|encrypted| decrypt_metadata(encrypted, &dek))
        .transpose()?
        .filter(|text| !text.is_empty());

    let mut temporary = temporary_output(output)?;
    decrypt_payload(
        payload,
        temporary.as_file_mut(),
        &dek,
        &enc.integrity_information,
        metadata_iv,
        &tags,
    )?;
    if archive.into_inner().metadata()?.len() != archive_length {
        return Err(Error::Invalid("TDF size changed while reading"));
    }
    publish(temporary, output)?;
    Ok(metadata)
}

fn write_archive(
    (input, input_len): (&mut impl Read, u64),
    output: &mut File,
    dek: &[u8; 32],
    policy: String,
    access: KeyAccess,
    profile: TdfProfile,
    assertions: Vec<assertion::PendingAssertion>,
) -> Result<(), Error> {
    let mut zip = ZipWriter::new(output);
    let options = SimpleFileOptions::default().compression_method(CompressionMethod::Stored);
    let default_segment_size = writer_segment_size(input_len);
    let segment_count = writer_segment_count(input_len, default_segment_size, profile);
    let payload_len = input_len + segment_count * OVERHEAD as u64;
    // Reserve ZIP64 directory fields near the ZIP32 offset sentinel, including equality.
    if payload_len + MAX_MANIFEST + ZIP_OVERHEAD_LIMIT >= ZIP32_LIMIT {
        zip.set_raw_zip64_extensible_data_sector(Box::new([]));
    }
    zip.start_file(PAYLOAD, options.large_file(payload_len >= ZIP32_LIMIT))
        .map_err(zip_error)?;

    let mut plaintext = Zeroizing::new(vec![0; IO_CHUNK_SIZE]);
    let cipher = Cipher::aes_256_gcm();
    let mut ciphertext = vec![0; IO_CHUNK_SIZE + cipher.block_size()];
    let mut segments = Vec::new();
    let mut aggregate = Vec::new();
    let mut remaining = input_len;
    for index in 1..=segment_count {
        let segment_size = remaining.min(default_segment_size as u64) as usize;
        remaining -= segment_size as u64;
        // Each envelope uses a fresh DEK. Match Java's per-key invocation sequence.
        let mut iv = [0; IV_SIZE];
        iv[4..].copy_from_slice(&index.to_be_bytes());
        let mut tag = [0; TAG_SIZE];
        let mut encryptor = Crypter::new(cipher, Mode::Encrypt, dek, Some(&iv))?;
        zip.write_all(&iv)?;
        let mut unread = segment_size;
        while unread > 0 {
            let amount = unread.min(IO_CHUNK_SIZE);
            input.read_exact(&mut plaintext[..amount])?;
            let written = encryptor.update(&plaintext[..amount], &mut ciphertext)?;
            zip.write_all(&ciphertext[..written])?;
            unread -= amount;
        }
        let written = encryptor.finalize(&mut ciphertext)?;
        zip.write_all(&ciphertext[..written])?;
        encryptor.get_tag(&mut tag)?;
        zip.write_all(&tag)?;
        aggregate.extend_from_slice(&tag);
        segments.push(Segment {
            hash: STANDARD.encode(tag),
            segment_size: Some(segment_size),
            encrypted_segment_size: Some(segment_size + OVERHEAD),
        });
    }
    require_eof(input, "plaintext grew during encryption")?;
    let assertion_budget =
        (MAX_MANIFEST as usize).saturating_sub(policy.len() + access.encrypted_metadata.len());
    let assertions = assertion::sign(assertions, dek, &aggregate, assertion_budget)?;
    let manifest = Manifest {
        schema_version: (profile == TdfProfile::Java).then(|| PROFILE_VERSION.into()),
        encryption_information: EncryptionInformation {
            r#type: "split".into(),
            key_access: [access],
            method: Method {
                algorithm: "AES-256-GCM".into(),
                is_streamable: true,
                iv: String::new(),
            },
            integrity_information: IntegrityInformation {
                root_signature: RootSignature {
                    alg: "HS256".into(),
                    sig: STANDARD.encode(hmac(dek, &aggregate)?),
                },
                segment_hash_alg: "GMAC".into(),
                segment_size_default: default_segment_size,
                encrypted_segment_size_default: default_segment_size + OVERHEAD,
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
            spec_version: (profile == TdfProfile::Spec).then(|| PROFILE_VERSION.into()),
        },
        assertions,
    };
    let manifest = serde_json::to_vec(&manifest).map_err(|_| Error::Invalid("manifest write"))?;
    if manifest.len() as u64 > MAX_MANIFEST {
        return Err(Error::Limit("manifest size"));
    }
    zip.start_file(profile.manifest_name(), options)
        .map_err(zip_error)?;
    zip.write_all(&manifest)?;
    zip.finish().map_err(zip_error)?;
    Ok(())
}

fn writer_segment_size(input_len: u64) -> usize {
    let mebibytes = input_len.div_ceil(MAX_DATA_SEGMENTS as u64 * MIB as u64);
    SEGMENT_SIZE
        .max(mebibytes as usize * MIB)
        .min(MAX_SEGMENT_SIZE)
}

fn writer_segment_count(input_len: u64, segment_size: usize, profile: TdfProfile) -> u64 {
    match profile {
        TdfProfile::Java => input_len / segment_size as u64 + 1,
        TdfProfile::Spec => input_len.div_ceil(segment_size as u64).max(1),
    }
}

fn open_input(path: &Path) -> Result<File, Error> {
    let mut options = OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        // A FIFO substituted for a regular path must not block before fstat.
        options.custom_flags(libc::O_NONBLOCK);
    }
    Ok(options.open(path)?)
}

fn regular_input_len(file: &File) -> Result<u64, Error> {
    let metadata = file.metadata()?;
    if !metadata.is_file() {
        return Err(Error::Invalid("expected a regular input file"));
    }
    Ok(metadata.len())
}

fn open_archive(mut file: File) -> Result<ZipArchive<File>, Error> {
    let len = regular_input_len(&file)?;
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
    let counts = [
        u16::from_le_bytes([footer[8], footer[9]]),
        u16::from_le_bytes([footer[10], footer[11]]),
    ];
    if counts.iter().any(|count| !matches!(*count, 2 | u16::MAX)) {
        return Err(Error::Invalid("expected a two-entry ZIP"));
    }
    let size32 = u32::from_le_bytes(footer[12..16].try_into().expect("fixed footer"));
    let offset32 = u32::from_le_bytes(footer[16..20].try_into().expect("fixed footer"));
    let (size, offset, directory_end) = if counts == [2, 2]
        && size32 != u32::MAX
        && offset32 != u32::MAX
        && u64::from(size32) + u64::from(offset32) == len - 22
    {
        (u64::from(size32), u64::from(offset32), len - 22)
    } else {
        read_zip64_directory(&mut file, len, size32, offset32)?
    };
    if size > 4096 || offset.checked_add(size) != Some(directory_end) {
        return Err(Error::Invalid("invalid ZIP directory"));
    }
    let mut local_headers = file.try_clone()?;
    let config = Config {
        archive_offset: ArchiveOffset::Known(0),
    };
    let mut archive = ZipArchive::with_config(config, file).map_err(zip_error)?;
    if archive.len() != 2
        || archive.central_directory_start() != offset
        || archive.has_duplicate_names()
        || archive.has_overlapping_entries().map_err(zip_error)?
    {
        return Err(Error::Invalid("invalid ZIP members"));
    }
    for index in 0..archive.len() {
        let entry = archive.by_index_raw(index).map_err(zip_error)?;
        validate_local_header(&mut local_headers, &entry)?;
    }
    Ok(archive)
}

fn read_zip64_directory(
    file: &mut File,
    len: u64,
    size32: u32,
    offset32: u32,
) -> Result<(u64, u64, u64), Error> {
    let directory_end = len
        .checked_sub(98)
        .ok_or(Error::Invalid("truncated ZIP64 footer"))?;
    let mut zip64 = [0_u8; 76];
    file.seek(SeekFrom::Start(directory_end))?;
    file.read_exact(&mut zip64)?;
    // Both extensible data and multi-disk archives are outside this profile.
    let size = u64::from_le_bytes(zip64[40..48].try_into().expect("fixed footer"));
    let offset = u64::from_le_bytes(zip64[48..56].try_into().expect("fixed footer"));
    if zip64[..12] != [0x50, 0x4b, 0x06, 0x06, 44, 0, 0, 0, 0, 0, 0, 0]
        || zip64[16..24] != [0; 8]
        || zip64[24..32] != 2_u64.to_le_bytes()
        || zip64[32..40] != 2_u64.to_le_bytes()
        || zip64[56..64] != [0x50, 0x4b, 0x06, 0x07, 0, 0, 0, 0]
        || zip64[64..72] != directory_end.to_le_bytes()
        || zip64[72..] != [1, 0, 0, 0]
        || (size32 != u32::MAX && u64::from(size32) != size)
        || (offset32 != u32::MAX && u64::from(offset32) != offset)
    {
        return Err(Error::Invalid("invalid ZIP64 directory"));
    }
    Ok((size, offset, directory_end))
}

fn validate_local_header(
    file: &mut File,
    entry: &zip::read::ZipFile<'_, File>,
) -> Result<(), Error> {
    let mut header = [0_u8; 30];
    file.seek(SeekFrom::Start(entry.header_start()))?;
    file.read_exact(&mut header)?;
    let flags = u16::from_le_bytes([header[6], header[7]]);
    let name_len = usize::from(u16::from_le_bytes([header[26], header[27]]));
    // Java uses size sentinels in streamed local headers. The central directory
    // supplies bounded sizes, while the local method and name must match.
    if header[..4] != [0x50, 0x4b, 0x03, 0x04]
        || header[8..10] != [0, 0]
        || flags & 1 != 0
        || (flags & 8 != 0) != entry.flags().is_using_data_descriptor()
        || name_len != entry.name_raw().len()
    {
        return Err(Error::Invalid("inconsistent ZIP local header"));
    }
    let mut name = vec![0; name_len];
    file.read_exact(&mut name)?;
    if name != entry.name_raw() {
        return Err(Error::Invalid("inconsistent ZIP local header name"));
    }
    Ok(())
}

fn archive_entry<'a>(
    archive: &'a mut ZipArchive<File>,
    name: &str,
    limit: u64,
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
    if entry.size() > limit {
        return Err(Error::Limit("ZIP member size"));
    }
    Ok(entry)
}

fn read_manifest(archive: &mut ZipArchive<File>) -> Result<(TdfProfile, Manifest, u64), Error> {
    let profile = match (
        archive.index_for_name_raw(JAVA_MANIFEST.as_bytes()),
        archive.index_for_name_raw(SPEC_MANIFEST.as_bytes()),
    ) {
        (Some(_), None) => TdfProfile::Java,
        (None, Some(_)) => TdfProfile::Spec,
        _ => return Err(Error::Invalid("expected exactly one TDF manifest")),
    };
    let mut member = archive_entry(archive, profile.manifest_name(), MAX_MANIFEST)?;
    let mut bytes = Vec::with_capacity(member.size() as usize);
    member.read_to_end(&mut bytes)?;
    let manifest: Manifest =
        serde_json::from_slice(&bytes).map_err(|_| Error::Invalid("manifest JSON"))?;
    let enc = &manifest.encryption_information;
    let access = &enc.key_access[0];
    let info = &enc.integrity_information;
    let payload = &manifest.payload;
    let valid_layout = match profile {
        TdfProfile::Java => {
            manifest.schema_version.as_deref() == Some(PROFILE_VERSION)
                && payload.spec_version.is_none()
                && payload.url == PAYLOAD
        }
        TdfProfile::Spec => {
            manifest.schema_version.is_none()
                && payload.spec_version.as_deref() == Some(PROFILE_VERSION)
                && valid_payload_name(&payload.url)
        }
    };
    if !valid_layout
        || payload.r#type != "reference"
        || payload.protocol != "zip"
        || !payload.is_encrypted
        || enc.r#type != "split"
        || enc.method.algorithm != "AES-256-GCM"
        || !enc.method.is_streamable
        || !enc.method.iv.is_empty()
        || info.segment_hash_alg != "GMAC"
        || info.root_signature.alg != "HS256"
        || access.protocol != "kas"
        || access.schema_version != "1.0"
        || access.policy_binding.alg != "HS256"
        || !access.sid.is_empty()
        || access.kid.is_empty()
    {
        return Err(Error::Invalid("unsupported ZIP TDF profile"));
    }
    let key_length = wrapped_key_length(&access.r#type, access.ephemeral_public_key.as_deref())?;
    decode_fixed(&access.wrapped_key, key_length)?;
    let binding_size = match profile {
        TdfProfile::Java => 64,
        TdfProfile::Spec => 32,
    };
    let binding = decode_fixed(&access.policy_binding.hash, binding_size)?;
    if profile == TdfProfile::Java
        && !binding
            .iter()
            .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
    {
        return Err(Error::Invalid("invalid policy binding encoding"));
    }
    decode_fixed(&info.root_signature.sig, 32)?;
    let policy_bytes = STANDARD
        .decode(&enc.policy)
        .map_err(|_| Error::Invalid("policy encoding"))?;
    let policy: Policy =
        serde_json::from_slice(&policy_bytes).map_err(|_| Error::Invalid("policy JSON"))?;
    let attributes = &policy.body.data_attributes;
    if Uuid::parse_str(&policy.uuid).is_err()
        || !valid_attributes(
            attributes
                .iter()
                .map(|attribute| attribute.attribute.as_str()),
        )
        || attributes.iter().any(|attribute| {
            attribute.is_default
                || !attribute.display_name.is_empty()
                || !attribute.pub_key.is_empty()
                || !attribute.kas_url.is_empty()
        })
    {
        return Err(Error::Invalid("invalid policy attributes"));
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
    let mut total = 0_u64;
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
        total += size as u64;
    }
    let expected_size = total + info.segments.len() as u64 * OVERHEAD as u64;
    Ok((profile, manifest, expected_size))
}

fn encrypt_metadata(metadata: Option<&str>, dek: &[u8; 32]) -> Result<String, Error> {
    let Some(metadata) = metadata.filter(|text| !text.is_empty()) else {
        return Ok(String::new());
    };
    let mut iv = [0; IV_SIZE];
    rand_bytes(&mut iv)?;
    // Payload IVs start with four zero bytes.
    iv[0] |= 0x80;
    let mut tag = [0; TAG_SIZE];
    let encrypted = encrypt_aead(
        Cipher::aes_256_gcm(),
        dek,
        Some(&iv),
        &[],
        metadata.as_bytes(),
        &mut tag,
    )?;
    let mut ciphertext = Vec::with_capacity(encrypted.len() + OVERHEAD);
    ciphertext.extend_from_slice(&iv);
    ciphertext.extend_from_slice(&encrypted);
    ciphertext.extend_from_slice(&tag);
    let envelope = EncryptedMetadata {
        ciphertext: STANDARD.encode(ciphertext),
        iv: STANDARD.encode(iv),
    };
    let json = serde_json::to_vec(&envelope).map_err(|_| Error::Invalid("metadata JSON"))?;
    Ok(STANDARD.encode(json))
}

fn decode_metadata(value: &str) -> Result<Option<Vec<u8>>, Error> {
    if value.is_empty() {
        return Ok(None);
    }
    let json = STANDARD
        .decode(value)
        .map_err(|_| Error::Invalid("metadata encoding"))?;
    let envelope: EncryptedMetadata =
        serde_json::from_slice(&json).map_err(|_| Error::Invalid("metadata JSON"))?;
    let ciphertext = STANDARD
        .decode(envelope.ciphertext)
        .map_err(|_| Error::Invalid("metadata ciphertext"))?;
    let iv = decode_fixed(&envelope.iv, IV_SIZE)?;
    if ciphertext.len() < OVERHEAD || ciphertext[..IV_SIZE] != iv {
        return Err(Error::Invalid("invalid metadata IV or ciphertext length"));
    }
    Ok(Some(ciphertext))
}

fn decrypt_metadata(encrypted: &[u8], dek: &[u8; 32]) -> Result<String, Error> {
    let (iv, encrypted) = encrypted.split_at(IV_SIZE);
    let (ciphertext, tag) = encrypted.split_at(encrypted.len() - TAG_SIZE);
    let plaintext = Zeroizing::new(
        decrypt_aead(Cipher::aes_256_gcm(), dek, Some(iv), &[], ciphertext, tag)
            .map_err(|_| Error::Invalid("metadata authentication failed"))?,
    );
    std::str::from_utf8(&plaintext)
        .map(str::to_owned)
        .map_err(|_| Error::Invalid("metadata is not UTF-8"))
}

fn authenticate_payload_tags(
    dek: &[u8; 32],
    info: &IntegrityInformation,
) -> Result<Vec<u8>, Error> {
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
    Ok(tags)
}

fn decrypt_payload(
    mut payload: impl Read,
    output: &mut impl Write,
    dek: &[u8; 32],
    info: &IntegrityInformation,
    metadata_iv: Option<&[u8]>,
    tags: &[u8],
) -> Result<(), Error> {
    let cipher = Cipher::aes_256_gcm();
    let mut ciphertext = vec![0; IO_CHUNK_SIZE];
    let mut plaintext = Zeroizing::new(vec![0; IO_CHUNK_SIZE + cipher.block_size()]);
    for (segment, tag) in info.segments.iter().zip(tags.as_chunks::<TAG_SIZE>().0) {
        let size = segment
            .encrypted_segment_size
            .unwrap_or(info.encrypted_segment_size_default);
        let mut iv = [0; IV_SIZE];
        payload.read_exact(&mut iv)?;
        // Both fields use the same key, so a payload segment must never double as metadata.
        if metadata_iv == Some(iv.as_slice()) {
            return Err(Error::Invalid("metadata IV matches a payload IV"));
        }
        let mut decryptor = Crypter::new(cipher, Mode::Decrypt, dek, Some(&iv))?;
        decryptor.set_tag(tag)?;
        let mut unread = size - OVERHEAD;
        while unread > 0 {
            let amount = unread.min(IO_CHUNK_SIZE);
            payload.read_exact(&mut ciphertext[..amount])?;
            let written = decryptor.update(&ciphertext[..amount], &mut plaintext)?;
            output.write_all(&plaintext[..written])?;
            unread -= amount;
        }
        let mut stored_tag = [0; TAG_SIZE];
        payload.read_exact(&mut stored_tag)?;
        if !memcmp::eq(tag, &stored_tag) {
            return Err(Error::Invalid("segment hash mismatch"));
        }
        let written = decryptor
            .finalize(&mut plaintext)
            .map_err(|_| Error::Invalid("segment authentication failed"))?;
        output.write_all(&plaintext[..written])?;
    }
    require_eof(&mut payload, "trailing payload bytes")
}

fn require_eof(input: &mut impl Read, extra_bytes: &'static str) -> Result<(), Error> {
    match input.read_exact(&mut [0]) {
        Ok(()) => Err(Error::Invalid(extra_bytes)),
        Err(error) if error.kind() == std::io::ErrorKind::UnexpectedEof => Ok(()),
        Err(error) => Err(error.into()),
    }
}

fn valid_attributes<'a>(mut attributes: impl Iterator<Item = &'a str>) -> bool {
    let mut unique = HashSet::new();
    attributes.all(|attribute| valid_attribute(attribute) && unique.insert(attribute))
        && !unique.is_empty()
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

fn valid_payload_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 255
        && !name.starts_with('.')
        && !matches!(name, JAVA_MANIFEST | SPEC_MANIFEST)
        && name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"._-".contains(&byte))
}

fn temporary_output(output: &Path) -> Result<NamedTempFile, Error> {
    let dir = output
        .parent()
        .filter(|dir| !dir.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    Ok(NamedTempFile::new_in(dir)?)
}

fn ensure_new_output(output: &Path) -> Result<(), Error> {
    use std::io::ErrorKind;
    match std::fs::symlink_metadata(output) {
        Ok(_) => Err(std::io::Error::from(ErrorKind::AlreadyExists).into()),
        Err(error) if error.kind() == ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error.into()),
    }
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

fn hex_encode(digest: &[u8]) -> String {
    use std::fmt::Write as _;

    let mut hex = String::with_capacity(digest.len() * 2);
    for byte in digest {
        write!(hex, "{byte:02x}").expect("String writes cannot fail");
    }
    hex
}

fn policy_hash(profile: TdfProfile, key: &[u8; 32], policy: &str) -> Result<String, Error> {
    let digest = hmac(key, policy.as_bytes())?;
    if profile == TdfProfile::Spec {
        return Ok(STANDARD.encode(digest));
    }
    // The Java writer uses Base64 over the lower-case hexadecimal digest.
    Ok(STANDARD.encode(hex_encode(&digest)))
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
#[path = "../tests/conformance/zip_profiles.rs"]
mod conformance;

#[cfg(test)]
mod tests {
    use super::*;

    const ATTRIBUTE: &str = "https://example.com/attr/scope/value/dev";
    const SECOND_ATTRIBUTE: &str = "https://example.com/attr/environment/value/prod";
    const KAS: &str = "https://kas.example.com";
    const KEY: &[u8; 32] = &[7; 32];

    fn test_archive(plaintext: &[u8]) -> NamedTempFile {
        test_profile_archive(plaintext, TdfProfile::Java)
    }

    fn test_profile_archive(plaintext: &[u8], profile: TdfProfile) -> NamedTempFile {
        test_signed_archive(plaintext, profile, &[])
    }

    fn test_signed_archive(
        plaintext: &[u8],
        profile: TdfProfile,
        assertions: &[AssertionConfig<'_>],
    ) -> NamedTempFile {
        let mut archive = NamedTempFile::new().unwrap();
        write_test_archive(
            &mut &*plaintext,
            plaintext.len() as u64,
            archive.as_file_mut(),
            profile,
            assertions,
        )
        .unwrap();
        archive
    }

    fn write_test_archive(
        plaintext: &mut impl Read,
        input_len: u64,
        output: &mut File,
        profile: TdfProfile,
        assertions: &[AssertionConfig<'_>],
    ) -> Result<(), Error> {
        let policy = STANDARD.encode(
            serde_json::to_vec(&Policy {
                uuid: "8d52d537-5b70-4032-ae52-6db928c01fd9".into(),
                body: PolicyBody {
                    data_attributes: vec![Attribute {
                        attribute: ATTRIBUTE.into(),
                        is_default: false,
                        display_name: String::new(),
                        pub_key: String::new(),
                        kas_url: String::new(),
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
            ephemeral_public_key: None,
            policy_binding: PolicyBinding {
                alg: "HS256".into(),
                hash: policy_hash(profile, KEY, &policy).unwrap(),
            },
            encrypted_metadata: String::new(),
            kid: "r1".into(),
            sid: String::new(),
            schema_version: "1.0".into(),
        };
        write_archive(
            (plaintext, input_len),
            output,
            KEY,
            policy,
            access,
            profile,
            assertion::prepare(assertions, MAX_MANIFEST as usize)?,
        )
    }

    fn assert_round_trip(plaintext: &[u8], segment_count: usize, profile: TdfProfile) {
        let fixture = test_profile_archive(plaintext, profile);
        let mut archive = open_archive(fixture.reopen().unwrap()).unwrap();
        let (detected, manifest, expected_len) = read_manifest(&mut archive).unwrap();
        assert_eq!(detected, profile);
        let integrity = manifest.encryption_information.integrity_information;
        assert_eq!(integrity.segments.len(), segment_count);
        assert_eq!(
            expected_len,
            (plaintext.len() + segment_count * OVERHEAD) as u64
        );
        let member = archive_entry(&mut archive, PAYLOAD, MAX_PAYLOAD).unwrap();
        let mut opened = Vec::new();
        let tags = authenticate_payload_tags(KEY, &integrity).unwrap();
        decrypt_payload(member, &mut opened, KEY, &integrity, None, &tags).unwrap();
        assert_eq!(opened, plaintext);
    }

    fn test_assertion<'a>(id: &'a str, key: Option<&'a [u8]>) -> AssertionConfig<'a> {
        AssertionConfig {
            id,
            kind: AssertionKind::Other,
            scope: AssertionScope::Tdo,
            state: AssertionState::Unencrypted,
            statement: AssertionStatement {
                format: "string",
                schema: "urn:test:assertions:1",
                value: "Résumé \"signed\"\n雪",
            },
            signing_key_pem: key,
        }
    }

    #[test]
    fn verifies_both_assertion_algorithms_and_requires_caller_rsa_key() {
        let key = PKey::from_rsa(openssl::rsa::Rsa::generate(2048).unwrap()).unwrap();
        let private = key.private_key_to_pem_pkcs8().unwrap();
        let public = key.public_key_to_pem().unwrap();
        let wrong_key = openssl::rsa::Rsa::generate(2048)
            .unwrap()
            .public_key_to_pem()
            .unwrap();
        let configs = [
            test_assertion("bound", None),
            test_assertion("issuer", Some(&private)),
        ];
        for profile in [TdfProfile::Java, TdfProfile::Spec] {
            let fixture = test_signed_archive(b"payload", profile, &configs);
            let directory = tempfile::tempdir().unwrap();
            let output = directory.path().join("output.bin");
            let wrong_keys = [("issuer", wrong_key.as_slice())];
            let keys = [("issuer", public.as_slice())];
            let open = |keys| {
                open_tdf_with_rewrap(
                    fixture.path(),
                    &output,
                    KAS,
                    AssertionVerification {
                        required_ids: &["bound", "issuer"],
                        rs256_keys: keys,
                    },
                    |_, _| Ok(Zeroizing::new(*KEY)),
                )
            };
            assert!(matches!(
                open(&[]),
                Err(Error::Invalid(
                    "assertion algorithm does not match the configured key"
                ))
            ));
            assert!(matches!(
                open(&wrong_keys),
                Err(Error::Invalid("assertion signature verification failed"))
            ));
            assert_eq!(std::fs::read_dir(directory.path()).unwrap().count(), 0);
            assert!(open(&keys).is_ok());
            assert_eq!(std::fs::read(output).unwrap(), b"payload");
        }
    }

    #[test]
    fn rejects_missing_required_assertion_before_rewrap() {
        let fixture = test_archive(b"payload");
        let directory = tempfile::tempdir().unwrap();
        let output = directory.path().join("output.bin");
        let result = open_tdf_with_rewrap(
            fixture.path(),
            &output,
            KAS,
            AssertionVerification {
                required_ids: &["required"],
                ..Default::default()
            },
            |_, _| panic!("rewrap attempted before verifying assertion requirements"),
        );
        assert!(matches!(
            result,
            Err(Error::Invalid("required assertion is missing"))
        ));
        assert!(!output.exists());
    }

    #[test]
    fn rsa_pin_rejects_replacement_with_valid_hs256_assertion() {
        let fixture = test_signed_archive(
            b"payload",
            TdfProfile::Spec,
            &[test_assertion("issuer", None)],
        );
        let directory = tempfile::tempdir().unwrap();
        let output = directory.path().join("output.bin");
        let result = open_tdf_with_rewrap(
            fixture.path(),
            &output,
            KAS,
            AssertionVerification {
                required_ids: &["issuer"],
                rs256_keys: &[("issuer", b"unused public key")],
            },
            |_, _| Ok(Zeroizing::new(*KEY)),
        );
        assert!(matches!(
            result,
            Err(Error::Invalid(
                "assertion algorithm does not match the configured key"
            ))
        ));
        assert!(!output.exists());
    }

    #[test]
    fn round_trips_empty_and_segment_boundary_payloads() {
        for (size, java_segments, spec_segments) in [
            (0, 1, 1),
            (SEGMENT_SIZE - 1, 1, 1),
            (SEGMENT_SIZE, 2, 1),
            (SEGMENT_SIZE + 1, 2, 2),
            (SEGMENT_SIZE * 2, 3, 2),
        ] {
            let input = vec![42; size];
            assert_round_trip(&input, java_segments, TdfProfile::Java);
            assert_round_trip(&input, spec_segments, TdfProfile::Spec);
        }
    }

    #[test]
    fn payload_encryption_and_decryption_use_bounded_io() {
        struct Bounded<T>(T);
        impl<T: Read> Read for Bounded<T> {
            fn read(&mut self, buffer: &mut [u8]) -> std::io::Result<usize> {
                assert!(buffer.len() <= MIB, "payload read exceeds 1 MiB");
                self.0.read(buffer)
            }
        }
        impl<T: Write> Write for Bounded<T> {
            fn write(&mut self, buffer: &[u8]) -> std::io::Result<usize> {
                assert!(buffer.len() <= MIB + 16, "payload write exceeds 1 MiB");
                self.0.write(buffer)
            }
            fn flush(&mut self) -> std::io::Result<()> {
                self.0.flush()
            }
        }
        for profile in [TdfProfile::Java, TdfProfile::Spec] {
            let plaintext = vec![42; 3 * MIB + 17];
            let mut archive = NamedTempFile::new().unwrap();
            write_test_archive(
                &mut Bounded(plaintext.as_slice()),
                plaintext.len() as u64,
                archive.as_file_mut(),
                profile,
                &[],
            )
            .unwrap();
            let mut archive = open_archive(archive.reopen().unwrap()).unwrap();
            let (_, manifest, _) = read_manifest(&mut archive).unwrap();
            let info = &manifest.encryption_information.integrity_information;
            let tags = authenticate_payload_tags(KEY, info).unwrap();
            let payload = archive_entry(&mut archive, PAYLOAD, MAX_PAYLOAD).unwrap();
            let mut recovered = Vec::new();
            decrypt_payload(
                Bounded(payload),
                &mut Bounded(&mut recovered),
                KEY,
                info,
                None,
                &tags,
            )
            .unwrap();
            assert_eq!(recovered, plaintext);
        }
    }

    #[test]
    fn accepts_payloads_beyond_two_tib_before_kas_access() {
        let input = NamedTempFile::new().unwrap();
        input.as_file().set_len((2_u64 << 40) + 1).unwrap();
        let directory = tempfile::tempdir().unwrap();
        let output = directory.path().join("sealed");
        let kas = KasConfig::new("http://127.0.0.1:1", "unused-token").unwrap();
        assert!(matches!(
            create_tdf(input.path(), &output, &kas, ATTRIBUTE),
            Err(Error::Kas("transport error"))
        ));
        assert!(!output.exists());
    }

    #[test]
    fn changes_segment_width_at_every_adaptive_boundary() {
        for width in 2..=MAX_SEGMENT_SIZE / MIB {
            let segment_size = width * MIB;
            let boundary = segment_size as u64 * MAX_DATA_SEGMENTS as u64;
            for length in [boundary - 1, boundary] {
                assert_eq!(writer_segment_size(length), segment_size);
                assert_eq!(
                    writer_segment_count(length, segment_size, TdfProfile::Spec),
                    32768
                );
                assert_eq!(
                    writer_segment_count(length, segment_size, TdfProfile::Java),
                    if length == boundary { 32769 } else { 32768 },
                );
            }
            if boundary < MAX_PLAINTEXT {
                assert_eq!(
                    writer_segment_size(boundary + 1),
                    (segment_size + MIB).min(MAX_SEGMENT_SIZE)
                );
            }
        }
    }

    #[test]
    fn rejects_a_source_shorter_or_longer_than_its_declared_length() {
        let mut output = NamedTempFile::new().unwrap();
        let data = b"payload";
        assert!(matches!(
            write_test_archive(&mut data.as_slice(), 8, output.as_file_mut(), TdfProfile::Spec, &[]),
            Err(Error::Io(error)) if error.kind() == std::io::ErrorKind::UnexpectedEof
        ));
        assert!(matches!(
            write_test_archive(
                &mut data.as_slice(),
                6,
                output.as_file_mut(),
                TdfProfile::Java,
                &[]
            ),
            Err(Error::Invalid("plaintext grew during encryption"))
        ));
    }

    #[test]
    fn rejects_oversized_plaintext_before_contacting_kas() {
        let input = NamedTempFile::new().unwrap();
        input.as_file().set_len(MAX_PLAINTEXT + 1).unwrap();
        let directory = tempfile::tempdir().unwrap();
        let output = directory.path().join("sealed");
        let kas = KasConfig::new("http://127.0.0.1:1", "unused-token").unwrap();
        assert!(matches!(
            create_tdf(input.path(), &output, &kas, ATTRIBUTE),
            Err(Error::Limit("plaintext size"))
        ));
        assert!(!output.exists());
    }

    #[test]
    fn accepts_zip64_with_legacy_entry_counts_and_rejects_conflicting_sizes() {
        let mut fixture = NamedTempFile::new().unwrap();
        let mut zip = ZipWriter::new(fixture.as_file_mut());
        zip.set_raw_zip64_extensible_data_sector(Box::new([]));
        let options = SimpleFileOptions::default().compression_method(CompressionMethod::Stored);
        zip.start_file(PAYLOAD, options.large_file(true)).unwrap();
        zip.write_all(b"payload").unwrap();
        zip.start_file(SPEC_MANIFEST, options).unwrap();
        zip.write_all(b"{}").unwrap();
        zip.finish().unwrap();
        let mut archive = open_archive(fixture.reopen().unwrap()).unwrap();
        assert_eq!(
            archive_entry(&mut archive, PAYLOAD, MAX_PAYLOAD)
                .unwrap()
                .size(),
            7
        );

        let file = fixture.as_file_mut();
        file.seek(SeekFrom::End(-10)).unwrap();
        file.write_all(&0_u32.to_le_bytes()).unwrap();
        assert!(matches!(
            open_archive(fixture.reopen().unwrap()),
            Err(Error::Invalid("invalid ZIP64 directory"))
        ));
    }

    #[test]
    fn policy_binding_matches_known_digests() {
        assert_eq!(
            policy_hash(TdfProfile::Spec, KEY, "cG9saWN5").unwrap(),
            "ooUySnnKeSLaj+AGf5bRC/dxi3yu+nnlZ3aKj7LnCoU="
        );
        assert_eq!(
            policy_hash(TdfProfile::Java, KEY, "cG9saWN5").unwrap(),
            "YTI4NTMyNGE3OWNhNzkyMmRhOGZlMDA2N2Y5NmQxMGJmNzcxOGI3Y2FlZmE3OWU1Njc3NjhhOGZiMmU3MGE4NQ=="
        );
    }

    fn rewrite_spec_fixture(
        payload_name: &str,
        edit_manifest: impl FnOnce(&mut serde_json::Value, &mut [u8]),
    ) -> NamedTempFile {
        let source = test_profile_archive(b"payload", TdfProfile::Spec);
        let mut source = open_archive(source.reopen().unwrap()).unwrap();
        let mut manifest: serde_json::Value = serde_json::from_reader(
            archive_entry(&mut source, SPEC_MANIFEST, MAX_MANIFEST).unwrap(),
        )
        .unwrap();
        let mut payload = Vec::new();
        archive_entry(&mut source, PAYLOAD, MAX_PAYLOAD)
            .unwrap()
            .read_to_end(&mut payload)
            .unwrap();
        edit_manifest(&mut manifest, &mut payload);
        let mut output = NamedTempFile::new().unwrap();
        let mut zip = ZipWriter::new(output.as_file_mut());
        zip.start_file(payload_name, SimpleFileOptions::default())
            .unwrap();
        zip.write_all(&payload).unwrap();
        zip.start_file(SPEC_MANIFEST, SimpleFileOptions::default())
            .unwrap();
        serde_json::to_writer(&mut zip, &manifest).unwrap();
        zip.finish().unwrap();
        output
    }

    #[test]
    fn reads_the_spec_payload_reference() {
        let fixture = rewrite_spec_fixture("encrypted.bin", |manifest, _| {
            manifest["payload"]["url"] = "encrypted.bin".into();
        });
        let mut archive = open_archive(fixture.reopen().unwrap()).unwrap();
        let (profile, manifest, _) = read_manifest(&mut archive).unwrap();
        assert_eq!(profile, TdfProfile::Spec);
        let payload = archive_entry(&mut archive, &manifest.payload.url, MAX_PAYLOAD).unwrap();
        let mut opened = Vec::new();
        let info = &manifest.encryption_information.integrity_information;
        let tags = authenticate_payload_tags(KEY, info).unwrap();
        decrypt_payload(payload, &mut opened, KEY, info, None, &tags).unwrap();
        assert_eq!(opened, b"payload");
    }

    #[test]
    fn rejects_invalid_creation_attributes_before_opening_input() {
        let directory = tempfile::tempdir().unwrap();
        let input = directory.path().join("missing");
        let output = directory.path().join("output");
        let kas = KasConfig::new(KAS, "token").unwrap();
        for attributes in [
            &[][..],
            &[ATTRIBUTE, ATTRIBUTE],
            &[ATTRIBUTE, "http://example.com/attr/scope/value/dev"],
        ] {
            let options = TdfOptions {
                attributes,
                metadata: None,
                profile: TdfProfile::Spec,
            };
            assert!(matches!(
                create_tdf_with_options(&input, &output, &kas, options),
                Err(Error::Configuration(_))
            ));
        }
    }

    #[test]
    fn opens_multiple_policy_attributes_and_utf8_metadata() {
        let text = "release 東京 🦀";
        let metadata = encrypt_metadata(Some(text), KEY).unwrap();
        let ciphertext = decode_metadata(&metadata).unwrap().unwrap();
        assert_ne!(ciphertext[0] & 0x80, 0);
        let fixture = rewrite_spec_fixture(PAYLOAD, |manifest, _| {
            let enc = &mut manifest["encryptionInformation"];
            let bytes = STANDARD.decode(enc["policy"].as_str().unwrap()).unwrap();
            let mut policy: Policy = serde_json::from_slice(&bytes).unwrap();
            policy.body.data_attributes.push(Attribute {
                attribute: SECOND_ATTRIBUTE.into(),
                is_default: false,
                display_name: String::new(),
                pub_key: String::new(),
                kas_url: String::new(),
            });
            let policy = STANDARD.encode(serde_json::to_vec(&policy).unwrap());
            let access = &mut enc["keyAccess"][0];
            access["encryptedMetadata"] = metadata.into();
            access["policyBinding"]["hash"] =
                policy_hash(TdfProfile::Spec, KEY, &policy).unwrap().into();
            enc["policy"] = policy.into();
        });
        let directory = tempfile::tempdir().unwrap();
        let output = directory.path().join("output");
        let opened = open_tdf_with_rewrap(
            fixture.path(),
            &output,
            KAS,
            AssertionVerification::default(),
            |_, _| Ok(Zeroizing::new(*KEY)),
        )
        .unwrap();
        assert_eq!(opened.as_deref(), Some(text));
        assert_eq!(std::fs::read(output).unwrap(), b"payload");
    }

    #[test]
    fn rejects_empty_and_repeated_manifest_attributes_before_rewrap() {
        for empty in [true, false] {
            let fixture = rewrite_spec_fixture(PAYLOAD, |manifest, _| {
                let policy_field = &mut manifest["encryptionInformation"]["policy"];
                let bytes = STANDARD.decode(policy_field.as_str().unwrap()).unwrap();
                let mut policy: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
                let attributes = policy["body"]["dataAttributes"].as_array_mut().unwrap();
                if empty {
                    attributes.clear();
                } else {
                    attributes.push(attributes[0].clone());
                }
                *policy_field = STANDARD.encode(serde_json::to_vec(&policy).unwrap()).into();
            });
            let directory = tempfile::tempdir().unwrap();
            let output = directory.path().join("output");
            assert!(matches!(
                open_tdf_with_rewrap(
                    fixture.path(),
                    &output,
                    KAS,
                    AssertionVerification::default(),
                    |_, _| { panic!("rewrap attempted with invalid policy attributes") }
                ),
                Err(Error::Invalid("invalid policy attributes"))
            ));
            assert!(!output.exists());
        }
    }

    #[test]
    fn rejects_tampered_metadata_without_creating_output() {
        let field = encrypt_metadata(Some("protected"), KEY).unwrap();
        let json = STANDARD.decode(field).unwrap();
        let mut envelope: EncryptedMetadata = serde_json::from_slice(&json).unwrap();
        let mut ciphertext = STANDARD.decode(&envelope.ciphertext).unwrap();
        *ciphertext.last_mut().unwrap() ^= 1;
        envelope.ciphertext = STANDARD.encode(ciphertext);
        let fixture = rewrite_spec_fixture(PAYLOAD, |manifest, _| {
            manifest["encryptionInformation"]["keyAccess"][0]["encryptedMetadata"] = STANDARD
                .encode(serde_json::to_vec(&envelope).unwrap())
                .into();
        });
        let directory = tempfile::tempdir().unwrap();
        let output = directory.path().join("output");
        assert!(matches!(
            open_tdf_with_rewrap(
                fixture.path(),
                &output,
                KAS,
                AssertionVerification::default(),
                |_, _| Ok(Zeroizing::new(*KEY))
            ),
            Err(Error::Invalid("metadata authentication failed"))
        ));
        assert_eq!(std::fs::read_dir(directory.path()).unwrap().count(), 0);
    }

    #[test]
    fn rejects_metadata_using_a_payload_nonce() {
        let fixture = rewrite_spec_fixture(PAYLOAD, |manifest, payload| {
            let envelope = EncryptedMetadata {
                ciphertext: STANDARD.encode(&*payload),
                iv: STANDARD.encode(&payload[..IV_SIZE]),
            };
            manifest["encryptionInformation"]["keyAccess"][0]["encryptedMetadata"] = STANDARD
                .encode(serde_json::to_vec(&envelope).unwrap())
                .into();
        });
        let directory = tempfile::tempdir().unwrap();
        let output = directory.path().join("output");
        assert!(matches!(
            open_tdf_with_rewrap(
                fixture.path(),
                &output,
                KAS,
                AssertionVerification::default(),
                |_, _| Ok(Zeroizing::new(*KEY))
            ),
            Err(Error::Invalid("metadata IV matches a payload IV"))
        ));
        assert_eq!(std::fs::read_dir(directory.path()).unwrap().count(), 0);
    }

    #[test]
    fn rejects_inconsistent_metadata_iv() {
        let field = encrypt_metadata(Some("protected"), KEY).unwrap();
        let json = STANDARD.decode(field).unwrap();
        let mut envelope: EncryptedMetadata = serde_json::from_slice(&json).unwrap();
        envelope.iv = STANDARD.encode([0; IV_SIZE]);
        let encoded = STANDARD.encode(serde_json::to_vec(&envelope).unwrap());
        assert!(matches!(
            decode_metadata(&encoded),
            Err(Error::Invalid("invalid metadata IV or ciphertext length"))
        ));
    }

    #[test]
    fn omits_empty_metadata() {
        for metadata in [None, Some("")] {
            let field = encrypt_metadata(metadata, KEY).unwrap();
            assert_eq!(decode_metadata(&field).unwrap(), None);
        }
    }

    #[test]
    fn rejects_metadata_that_would_exceed_the_manifest_limit() {
        let directory = tempfile::tempdir().unwrap();
        let input = directory.path().join("input");
        let output = directory.path().join("output");
        std::fs::write(&input, b"payload").unwrap();
        let kas = KasConfig::new("http://127.0.0.1:1", "token").unwrap();
        let text = "x".repeat(3 * MIB);
        let options = TdfOptions {
            attributes: &[ATTRIBUTE],
            metadata: Some(&text),
            profile: TdfProfile::Spec,
        };
        assert!(matches!(
            create_tdf_with_options(input, &output, &kas, options),
            Err(Error::Limit("manifest size"))
        ));
        assert!(!output.exists());
    }

    #[test]
    fn manifest_total_supports_all_admitted_segments() {
        let segment_count = (MAX_PLAINTEXT / MAX_SEGMENT_SIZE as u64) as usize;
        for extra_byte in [false, true] {
            let fixture = rewrite_spec_fixture(PAYLOAD, |manifest, _| {
                let info = &mut manifest["encryptionInformation"]["integrityInformation"];
                let mut segment = info["segments"][0].clone();
                segment["segmentSize"] = MAX_SEGMENT_SIZE.into();
                segment["encryptedSegmentSize"] = (MAX_SEGMENT_SIZE + OVERHEAD).into();
                let mut segments = vec![segment.clone(); segment_count];
                if extra_byte {
                    segment["segmentSize"] = 1.into();
                    segment["encryptedSegmentSize"] = (1 + OVERHEAD).into();
                    segments.push(segment);
                }
                info["segments"] = segments.into();
                info["segmentSizeDefault"] = MAX_SEGMENT_SIZE.into();
                info["encryptedSegmentSizeDefault"] = (MAX_SEGMENT_SIZE + OVERHEAD).into();
            });
            let mut archive = open_archive(fixture.reopen().unwrap()).unwrap();
            let result = read_manifest(&mut archive);
            assert_eq!(
                result.unwrap().2,
                MAX_PLAINTEXT
                    + segment_count as u64 * OVERHEAD as u64
                    + if extra_byte { 1 + OVERHEAD as u64 } else { 0 }
            );
        }
    }

    #[test]
    fn refuses_a_preexisting_destination_and_a_destination_created_during_open() {
        let fixture = test_archive(b"payload");
        let workspace = tempfile::tempdir().unwrap();
        let output = workspace.path().join("output.bin");
        let existing = b"existing output";
        std::fs::write(&output, existing).unwrap();
        let result = open_tdf_with_rewrap(
            fixture.path(),
            &output,
            KAS,
            AssertionVerification::default(),
            |_, _| panic!("rewrap attempted with an existing destination"),
        );
        assert!(
            matches!(result, Err(Error::Io(error)) if error.kind() == std::io::ErrorKind::AlreadyExists)
        );
        std::fs::remove_file(&output).unwrap();
        let result = open_tdf_with_rewrap(
            fixture.path(),
            &output,
            KAS,
            AssertionVerification::default(),
            |_, _| {
                std::fs::write(&output, existing).unwrap();
                Ok(Zeroizing::new(*KEY))
            },
        );
        assert!(
            matches!(result, Err(Error::Io(error)) if error.kind() == std::io::ErrorKind::AlreadyExists)
        );
        assert_eq!(std::fs::read(&output).unwrap(), existing);
        assert_eq!(std::fs::read_dir(workspace.path()).unwrap().count(), 1);
    }

    #[test]
    fn rejects_an_archive_that_grows_during_rewrap() {
        for profile in [TdfProfile::Java, TdfProfile::Spec] {
            let fixture = test_profile_archive(b"payload", profile);
            let workspace = tempfile::tempdir().unwrap();
            let output = workspace.path().join("output.bin");
            let result = open_tdf_with_rewrap(
                fixture.path(),
                &output,
                KAS,
                AssertionVerification::default(),
                |_, _| {
                    let mut writer = OpenOptions::new()
                        .append(true)
                        .open(fixture.path())
                        .unwrap();
                    writer.write_all(b"extra").unwrap();
                    Ok(Zeroizing::new(*KEY))
                },
            );
            assert!(matches!(
                result,
                Err(Error::Invalid("TDF size changed while reading"))
            ));
            assert_eq!(std::fs::read_dir(workspace.path()).unwrap().count(), 0);
        }
    }

    #[test]
    fn rejects_a_spec_archive_with_a_legacy_version_field() {
        for legacy_version in [PROFILE_VERSION.into(), serde_json::Value::Null] {
            let fixture = rewrite_spec_fixture(PAYLOAD, |manifest, _| {
                manifest["schemaVersion"] = legacy_version;
            });
            let mut archive = open_archive(fixture.reopen().unwrap()).unwrap();
            assert!(matches!(
                read_manifest(&mut archive),
                Err(Error::Invalid(_))
            ));
        }
    }

    #[test]
    fn rejects_a_spec_archive_with_an_unsafe_payload_reference() {
        let fixture = rewrite_spec_fixture("../payload.bin", |manifest, _| {
            manifest["payload"]["url"] = "../payload.bin".into();
        });
        let mut archive = open_archive(fixture.reopen().unwrap()).unwrap();
        assert!(matches!(
            read_manifest(&mut archive),
            Err(Error::Invalid(_))
        ));
    }

    #[test]
    fn rejects_inconsistent_zip_header_names() {
        let mut fixture = test_archive(b"payload");
        let file = fixture.as_file_mut();
        // The first local header is for 0.payload. Change only its local name.
        file.seek(SeekFrom::Start(30)).unwrap();
        file.write_all(b"x").unwrap();
        assert!(matches!(
            open_archive(fixture.reopen().unwrap()),
            Err(Error::Invalid(_))
        ));
    }

    proptest::proptest! {
        #[test]
        fn plans_segments_for_any_supported_length(length in 0..=MAX_PLAINTEXT) {
            use proptest::prop_assert;

            let width = writer_segment_size(length);
            let spec_count = writer_segment_count(length, width, TdfProfile::Spec);
            let java_count = writer_segment_count(length, width, TdfProfile::Java);
            prop_assert!((SEGMENT_SIZE..=MAX_SEGMENT_SIZE).contains(&width));
            prop_assert!(width == MAX_SEGMENT_SIZE || width.is_multiple_of(MIB));
            prop_assert!(width == SEGMENT_SIZE || width == MAX_SEGMENT_SIZE || (width - MIB) as u64 * (MAX_DATA_SEGMENTS as u64) < length);
            prop_assert!((1..=MAX_DATA_SEGMENTS as u64).contains(&spec_count));
            prop_assert!((1..=MAX_SEGMENTS as u64).contains(&java_count));
            prop_assert!((spec_count - 1) * (width as u64) < length || length == 0);
            prop_assert!(length <= spec_count * width as u64);
            prop_assert!((java_count - 1) * width as u64 <= length);
            prop_assert!(length < java_count * width as u64);
        }

        #[test]
        fn single_segment_binary_round_trip(
            plaintext in proptest::collection::vec(proptest::prelude::any::<u8>(), 1..512),
            spec in proptest::prelude::any::<bool>(),
        ) {
            let profile = if spec { TdfProfile::Spec } else { TdfProfile::Java };
            assert_round_trip(&plaintext, 1, profile);
        }
    }

    #[test]
    fn rejects_wrong_key_and_never_publishes_tampered_plaintext() {
        let fixture = test_archive(b"classified by policy");
        let mut archive = open_archive(fixture.reopen().unwrap()).unwrap();
        let (_, manifest, _) = read_manifest(&mut archive).unwrap();
        let integrity = manifest.encryption_information.integrity_information;
        assert!(matches!(
            authenticate_payload_tags(&[8; 32], &integrity),
            Err(Error::Invalid("root signature mismatch"))
        ));
        let tampered = rewrite_spec_fixture(PAYLOAD, |_, payload| payload[IV_SIZE] ^= 1);
        let directory = tempfile::tempdir().unwrap();
        let output = directory.path().join("opened");
        assert!(matches!(
            open_tdf_with_rewrap(
                tampered.path(),
                &output,
                KAS,
                AssertionVerification::default(),
                |_, _| Ok(Zeroizing::new(*KEY)),
            ),
            Err(Error::Invalid("segment authentication failed"))
        ));
        assert!(!output.exists());
        assert_eq!(std::fs::read_dir(directory.path()).unwrap().count(), 0);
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
    fn trusted_route_requires_the_exact_archived_kas_origin() {
        let archive = test_archive(b"payload");
        let original = std::fs::read(archive.path()).unwrap();
        let directory = tempfile::tempdir().unwrap();
        let output = directory.path().join("opened");
        let endpoint = "http://127.0.0.1:1";
        let kas = KasConfig::new(endpoint, "unused-token")
            .unwrap()
            .with_manifest_origin("https://kas.example.com:443")
            .unwrap();
        assert!(matches!(
            open_tdf_with_rewrap(
                archive.path(),
                &output,
                kas.manifest_origin(),
                AssertionVerification::default(),
                |_, _| { panic!("rewrap attempted with an untrusted archive origin") }
            ),
            Err(Error::Invalid(
                "KAS origin does not match configured origin"
            ))
        ));
        assert!(!output.exists());
        let kas = kas.with_manifest_origin(KAS).unwrap();
        open_tdf_with_rewrap(
            archive.path(),
            &output,
            kas.manifest_origin(),
            AssertionVerification::default(),
            |_, access| {
                assert_eq!(access.url, KAS);
                Ok(Zeroizing::new(*KEY))
            },
        )
        .unwrap();
        assert_eq!(std::fs::read(&output).unwrap(), b"payload");
        assert_eq!(std::fs::read(archive.path()).unwrap(), original);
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
