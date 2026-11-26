use opentdf_rust_sdk::{
    AssertionConfig, AssertionKind, AssertionScope, AssertionState, AssertionStatement,
    AssertionVerification, KasAlgorithm, KasConfig, TdfOptions, TdfProfile, create_tdf,
    create_tdf_with_assertions, create_tdf_with_options, create_tdf_with_profile, open_tdf,
    open_tdf_with_assertions, open_tdf_with_metadata, version,
};
use std::{env, error::Error, fs};

fn main() -> Result<(), Box<dyn Error>> {
    let arguments: Vec<_> = env::args().collect();
    if matches!(arguments.as_slice(), [_, command] if command == "version") {
        println!("{}", version());
        return Ok(());
    }
    let [_, command, input, output, extra @ ..] = arguments.as_slice() else {
        return Err(
            "usage: tdf_driver COMMAND INPUT OUTPUT [METADATA_FILE [ATTRIBUTE ...]]".into(),
        );
    };
    let kas = kas_config()?;
    let kas = match env::var("OTDF_MANIFEST_KAS_URL") {
        Ok(origin) if !origin.is_empty() => kas.with_manifest_origin(&origin)?,
        Ok(_) | Err(env::VarError::NotPresent) => kas,
        Err(error) => return Err(error.into()),
    };
    let kas = if command.ends_with("-p256") {
        kas.with_key_algorithm(KasAlgorithm::P256)
    } else {
        kas
    };
    let kas = if command.starts_with("create") {
        let variable = if command.ends_with("-p256") {
            "OTDF_TEST_KAS_EC_KEY_ID"
        } else {
            "OTDF_KAS_KEY_ID"
        };
        match env::var(variable) {
            Ok(key_id) => kas.with_key_id(&key_id)?,
            Err(env::VarError::NotPresent) => kas,
            Err(error) => return Err(error.into()),
        }
    } else {
        kas
    };
    match (command.as_str(), extra) {
        ("create" | "create-p256", []) => {
            create_tdf(input, output, &kas, &env::var("OTDF_ATTRIBUTE")?)?
        }
        ("create-spec" | "create-spec-p256", []) => create_tdf_with_profile(
            input,
            output,
            &kas,
            &env::var("OTDF_ATTRIBUTE")?,
            TdfProfile::Spec,
        )?,
        ("open" | "open-p256", []) => open_tdf(input, output, &kas)?,
        ("create-features" | "create-spec-features", [metadata, attributes @ ..]) => {
            let metadata = fs::read_to_string(metadata)?;
            let attributes: Vec<_> = attributes.iter().map(String::as_str).collect();
            create_tdf_with_options(
                input,
                output,
                &kas,
                TdfOptions {
                    attributes: &attributes,
                    metadata: Some(&metadata),
                    profile: if command == "create-spec-features" {
                        TdfProfile::Spec
                    } else {
                        TdfProfile::Java
                    },
                },
            )?;
        }
        ("open-features", [expected]) => {
            let expected = fs::read_to_string(expected)?;
            if open_tdf_with_metadata(input, output, &kas)?.as_deref() != Some(expected.as_str()) {
                return Err("recovered metadata differs from expected metadata".into());
            }
        }
        (
            "create-assertions"
            | "create-spec-assertions"
            | "create-composed-p256"
            | "create-spec-composed-p256",
            [private, settings @ ..],
        ) => {
            let private = fs::read(private)?;
            let (metadata, attributes) = match (command.ends_with("composed-p256"), settings) {
                (false, []) => (None, vec![env::var("OTDF_ATTRIBUTE")?]),
                (true, [metadata, attributes @ ..]) if !attributes.is_empty() => {
                    (Some(fs::read_to_string(metadata)?), attributes.to_vec())
                }
                _ => return Err("invalid signing, metadata or attribute arguments".into()),
            };
            let attributes: Vec<_> = attributes.iter().map(String::as_str).collect();
            let statement = |value| AssertionStatement {
                format: "text/plain",
                schema: "urn:opentdf:test:assertion",
                value,
            };
            create_tdf_with_assertions(
                input,
                output,
                &kas,
                TdfOptions {
                    attributes: &attributes,
                    metadata: metadata.as_deref(),
                    profile: if command.starts_with("create-spec-") {
                        TdfProfile::Spec
                    } else {
                        TdfProfile::Java
                    },
                },
                &[
                    AssertionConfig {
                        id: "tdf-binding",
                        kind: AssertionKind::Handling,
                        scope: AssertionScope::Payload,
                        state: AssertionState::Unencrypted,
                        statement: statement("tdf assertion"),
                        signing_key_pem: None,
                    },
                    AssertionConfig {
                        id: "publisher",
                        kind: AssertionKind::Other,
                        scope: AssertionScope::Payload,
                        state: AssertionState::Unencrypted,
                        statement: statement("publisher assertion"),
                        signing_key_pem: Some(&private),
                    },
                ],
            )?;
        }
        ("open-assertions", [public]) | ("open-composed-p256", [public, _]) => {
            let public = fs::read(public)?;
            let metadata = open_tdf_with_assertions(
                input,
                output,
                &kas,
                AssertionVerification {
                    required_ids: &["tdf-binding", "publisher"],
                    rs256_keys: &[("publisher", &public)],
                },
            )?;
            if let [_, expected] = extra
                && metadata.as_deref() != Some(fs::read_to_string(expected)?.as_str())
            {
                return Err("recovered metadata differs from expected metadata".into());
            }
        }
        _ => return Err("invalid command or arguments".into()),
    }
    Ok(())
}

fn kas_config() -> Result<KasConfig, Box<dyn Error>> {
    let mode = env::var("OTDF_TEST_AUTH_MODE").unwrap_or_default();
    let kas = match mode.as_str() {
        "public-key" => KasConfig::from_public_key(
            &env::var("OTDF_KAS_URL")?,
            &env::var("OTDF_TEST_KAS_EC_KEY_ID")?,
            &fs::read_to_string(env::var("OTDF_KAS_PUBLIC_KEY_FILE")?)?,
        )?,
        "" | "bearer" => {
            KasConfig::new(&env::var("OTDF_KAS_URL")?, env::var("OTDF_ACCESS_TOKEN")?)?
        }
        "discover" => KasConfig::discover(
            &env::var("OTDF_PLATFORM_URL")?,
            env::var("OTDF_ACCESS_TOKEN")?,
        )?,
        "client-credentials" | "discover-client-credentials" => {
            let issuer = env::var("OTDF_TEST_ISSUER")?;
            let client_id = env::var("OTDF_CLIENT_ID")?;
            let client_secret = env::var("OTDF_CLIENT_SECRET")?;
            if mode == "client-credentials" {
                KasConfig::from_client_credentials(
                    &env::var("OTDF_KAS_URL")?,
                    &issuer,
                    &client_id,
                    &client_secret,
                )?
            } else {
                KasConfig::discover_with_client_credentials(
                    &env::var("OTDF_PLATFORM_URL")?,
                    &issuer,
                    &client_id,
                    &client_secret,
                )?
            }
        }
        _ => return Err("invalid test authentication mode".into()),
    };
    Ok(kas)
}
