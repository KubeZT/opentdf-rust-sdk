use super::{hex_encode, hmac};
use crate::Error;
use base64::{
    Engine as _,
    engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
};
use openssl::{
    hash::MessageDigest,
    memcmp,
    pkey::{Id, PKey, Private},
    rsa::Padding,
    sha::sha256,
    sign::{Signer, Verifier},
};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};

/// The assertion's purpose.
#[derive(Clone, Copy, Deserialize, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum AssertionKind {
    /// A handling instruction.
    Handling,
    /// A general statement.
    Other,
}

/// The part of the TDF addressed by the statement.
#[derive(Clone, Copy, Deserialize, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum AssertionScope {
    /// The entire trusted data object.
    Tdo,
    /// The TDF payload.
    Payload,
}

/// The state of the data to which the statement applies.
#[derive(Clone, Copy, Deserialize, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum AssertionState {
    /// The encrypted data.
    Encrypted,
    /// The unencrypted data.
    Unencrypted,
}

/// A string-valued assertion statement stored in the manifest.
#[derive(Clone, Copy)]
pub struct AssertionStatement<'a> {
    /// How the statement value is encoded.
    pub format: &'a str,
    /// Optional schema identifier. Use an empty string to omit it.
    pub schema: &'a str,
    /// The statement text.
    pub value: &'a str,
}

/// An assertion to sign and include in a TDF.
#[derive(Clone, Copy)]
pub struct AssertionConfig<'a> {
    /// A unique assertion ID in the manifest.
    pub id: &'a str,
    /// The purpose of the statement.
    pub kind: AssertionKind,
    /// The part of the TDF addressed by the statement.
    pub scope: AssertionScope,
    /// The data state addressed by the statement.
    pub state: AssertionState,
    /// The statement to sign.
    pub statement: AssertionStatement<'a>,
    /// RSA private key PEM for RS256. `None` signs with the TDF key using HS256.
    pub signing_key_pem: Option<&'a [u8]>,
}

/// Assertion verification requirements for opening a TDF.
#[derive(Clone, Copy, Default)]
pub struct AssertionVerification<'a> {
    /// Assertion IDs that must be present.
    pub required_ids: &'a [&'a str],
    /// Assertion IDs pinned to caller-supplied RSA public key PEMs.
    pub rs256_keys: &'a [(&'a str, &'a [u8])],
}

// These fields are declared in JCS property order. Binding is omitted while hashing.
#[derive(Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(super) struct Assertion {
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    applies_to_state: Option<AssertionState>,
    #[serde(skip_serializing_if = "Option::is_none")]
    binding: Option<Binding>,
    id: String,
    scope: AssertionScope,
    statement: Statement,
    #[serde(rename = "type")]
    kind: AssertionKind,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Statement {
    format: String,
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    schema: Option<String>,
    value: String,
}

fn present<'de, T: Deserialize<'de>, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> Result<Option<T>, D::Error> {
    T::deserialize(deserializer).map(Some)
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Binding {
    method: String,
    signature: String,
}

#[derive(Clone, Copy, Deserialize, PartialEq, Eq)]
enum Algorithm {
    #[serde(rename = "HS256")]
    Hs256,
    #[serde(rename = "RS256")]
    Rs256,
}

#[derive(Deserialize)]
enum TokenType {
    #[serde(rename = "JWT")]
    Jwt,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Header {
    alg: Algorithm,
    #[serde(rename = "typ", default, deserialize_with = "present")]
    _typ: Option<TokenType>,
}

#[derive(Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Claims {
    assertion_hash: String,
    assertion_sig: String,
}

pub(super) struct PendingAssertion {
    assertion: Assertion,
    signing_key: Option<PKey<Private>>,
}

pub(super) fn prepare(
    configs: &[AssertionConfig<'_>],
    mut budget: usize,
) -> Result<Vec<PendingAssertion>, Error> {
    let mut ids = HashSet::new();
    let mut assertions = Vec::new();
    for config in configs {
        let AssertionStatement {
            format,
            schema,
            value,
        } = config.statement;
        if config.id.is_empty() || format.is_empty() || value.is_empty() || !ids.insert(config.id) {
            return Err(Error::Invalid(
                "invalid assertion statement or duplicate ID",
            ));
        }
        for field in [config.id, format, schema, value] {
            budget = budget
                .checked_sub(field.len())
                .ok_or(Error::Limit("manifest size"))?;
        }
        let signing_key = config
            .signing_key_pem
            .map(|pem| {
                let key = PKey::private_key_from_pem_passphrase(pem, b"")
                    .map_err(|_| Error::Invalid("invalid assertion signing key"))?;
                if key.id() != Id::RSA || key.bits() < 2048 {
                    return Err(Error::Invalid(
                        "assertion signing key must be RSA with at least 2048 bits",
                    ));
                }
                Ok(key)
            })
            .transpose()?;
        assertions.push(PendingAssertion {
            assertion: Assertion {
                applies_to_state: Some(config.state),
                binding: None,
                id: config.id.into(),
                scope: config.scope,
                statement: Statement {
                    format: format.into(),
                    schema: (!schema.is_empty()).then(|| schema.into()),
                    value: value.into(),
                },
                kind: config.kind,
            },
            signing_key,
        });
    }
    Ok(assertions)
}

pub(super) fn sign(
    assertions: Vec<PendingAssertion>,
    dek: &[u8; 32],
    tags: &[u8],
    mut budget: usize,
) -> Result<Vec<Assertion>, Error> {
    let mut signed = Vec::new();
    for PendingAssertion {
        mut assertion,
        signing_key,
    } in assertions
    {
        let header = if signing_key.is_some() {
            br#"{"alg":"RS256"}"#
        } else {
            br#"{"alg":"HS256"}"#
        };
        let claims = serde_json::to_vec(&assertion.claims(tags)?)
            .map_err(|_| Error::Invalid("invalid assertion claims"))?;
        let signing_input = format!(
            "{}.{}",
            URL_SAFE_NO_PAD.encode(header),
            URL_SAFE_NO_PAD.encode(claims)
        );
        let signature = match signing_key {
            Some(key) => {
                let mut signer = Signer::new(MessageDigest::sha256(), &key)?;
                signer.set_rsa_padding(Padding::PKCS1)?;
                signer.update(signing_input.as_bytes())?;
                signer.sign_to_vec()?
            }
            None => hmac(dek, signing_input.as_bytes())?,
        };
        assertion.binding = Some(Binding {
            method: "jws".into(),
            signature: format!("{signing_input}.{}", URL_SAFE_NO_PAD.encode(signature)),
        });
        let size = serde_json::to_vec(&assertion)
            .map_err(|_| Error::Invalid("invalid assertion"))?
            .len();
        budget = budget
            .checked_sub(size)
            .ok_or(Error::Limit("manifest size"))?;
        signed.push(assertion);
    }
    Ok(signed)
}

pub(super) fn check_requirements<'a>(
    assertions: &[Assertion],
    verification: AssertionVerification<'a>,
) -> Result<HashMap<&'a str, &'a [u8]>, Error> {
    let mut ids = HashSet::new();
    for assertion in assertions {
        if assertion.id.is_empty()
            || assertion.statement.format.is_empty()
            || assertion.statement.value.is_empty()
            || !ids.insert(assertion.id.as_str())
        {
            return Err(Error::Invalid(
                "invalid assertion statement or duplicate ID",
            ));
        }
        let binding = assertion
            .binding
            .as_ref()
            .ok_or(Error::Invalid("missing assertion binding"))?;
        if !matches!(binding.method.as_str(), "jws" | "JWS") || binding.signature.is_empty() {
            return Err(Error::Invalid("invalid assertion binding"));
        }
    }
    if verification.required_ids.iter().any(|id| !ids.contains(id)) {
        return Err(Error::Invalid("required assertion is missing"));
    }

    let mut keys = HashMap::new();
    for &(id, key) in verification.rs256_keys {
        if id.is_empty() || keys.insert(id, key).is_some() {
            return Err(Error::Invalid("invalid assertion verification key ID"));
        }
    }
    Ok(keys)
}

pub(super) fn verify(
    assertions: Vec<Assertion>,
    keys: &HashMap<&str, &[u8]>,
    dek: &[u8; 32],
    tags: &[u8],
) -> Result<(), Error> {
    for mut assertion in assertions {
        let binding = assertion
            .binding
            .take()
            .ok_or(Error::Invalid("missing assertion binding"))?;
        let (input, signature) = binding
            .signature
            .rsplit_once('.')
            .ok_or(Error::Invalid("invalid assertion JWS"))?;
        let (header, claims) = input
            .split_once('.')
            .ok_or(Error::Invalid("invalid assertion JWS"))?;
        let header: Header = decode_json(header)?;
        let signature = URL_SAFE_NO_PAD
            .decode(signature)
            .map_err(|_| Error::Invalid("invalid assertion signature encoding"))?;
        let verified = match (header.alg, keys.get(assertion.id.as_str())) {
            (Algorithm::Hs256, None) => {
                let expected = hmac(dek, input.as_bytes())?;
                signature.len() == expected.len() && memcmp::eq(&signature, &expected)
            }
            (Algorithm::Rs256, Some(pem)) => {
                let key = PKey::public_key_from_pem(pem)
                    .map_err(|_| Error::Invalid("invalid assertion verification key"))?;
                if key.id() != Id::RSA || key.bits() < 2048 {
                    return Err(Error::Invalid(
                        "assertion verification key must be RSA with at least 2048 bits",
                    ));
                }
                let mut verifier = Verifier::new(MessageDigest::sha256(), &key)?;
                verifier.set_rsa_padding(Padding::PKCS1)?;
                verifier.update(input.as_bytes())?;
                verifier.verify(&signature)?
            }
            _ => {
                return Err(Error::Invalid(
                    "assertion algorithm does not match the configured key",
                ));
            }
        };
        if !verified {
            return Err(Error::Invalid("assertion signature verification failed"));
        }
        if decode_json::<Claims>(claims)? != assertion.claims(tags)? {
            return Err(Error::Invalid(
                "assertion statement or TDF binding mismatch",
            ));
        }
    }
    Ok(())
}

fn decode_json<T: serde::de::DeserializeOwned>(value: &str) -> Result<T, Error> {
    let data = URL_SAFE_NO_PAD
        .decode(value)
        .map_err(|_| Error::Invalid("invalid assertion JWS encoding"))?;
    serde_json::from_slice(&data).map_err(|_| Error::Invalid("invalid assertion JWS JSON"))
}

impl Assertion {
    fn claims(&self, tags: &[u8]) -> Result<Claims, Error> {
        let canonical =
            serde_json::to_vec(self).map_err(|_| Error::Invalid("invalid assertion"))?;
        let digest = sha256(&canonical);
        let mut bound = Vec::with_capacity(tags.len() + digest.len());
        bound.extend_from_slice(tags);
        bound.extend_from_slice(&digest);
        Ok(Claims {
            assertion_hash: hex_encode(&digest),
            assertion_sig: STANDARD.encode(bound),
        })
    }
}
