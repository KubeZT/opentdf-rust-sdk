use opentdf_rust_sdk::{
    AssertionConfig, AssertionKind, AssertionScope, AssertionState, AssertionStatement,
    AssertionVerification, KasConfig, TdfOptions, TdfProfile, create_tdf,
    create_tdf_with_assertions, create_tdf_with_options, create_tdf_with_profile, open_tdf,
    open_tdf_with_assertions, open_tdf_with_metadata,
};
use std::{env, error::Error, fs};

fn main() -> Result<(), Box<dyn Error>> {
    let arguments: Vec<_> = env::args().collect();
    let [_, command, input, output, extra @ ..] = arguments.as_slice() else {
        return Err(
            "usage: tdf_driver COMMAND INPUT OUTPUT [METADATA_FILE [ATTRIBUTE ...]]".into(),
        );
    };
    let kas = KasConfig::new(&env::var("OTDF_KAS_URL")?, env::var("OTDF_ACCESS_TOKEN")?)?;
    let kas = match env::var("OTDF_MANIFEST_KAS_URL") {
        Ok(origin) if !origin.is_empty() => kas.with_manifest_origin(&origin)?,
        Ok(_) | Err(env::VarError::NotPresent) => kas,
        Err(error) => return Err(error.into()),
    };
    match (command.as_str(), extra) {
        ("create", []) => create_tdf(input, output, &kas, &env::var("OTDF_ATTRIBUTE")?)?,
        ("create-spec", []) => create_tdf_with_profile(
            input,
            output,
            &kas,
            &env::var("OTDF_ATTRIBUTE")?,
            TdfProfile::Spec,
        )?,
        ("open", []) => open_tdf(input, output, &kas)?,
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
        ("create-assertions" | "create-spec-assertions", [private]) => {
            let private = fs::read(private)?;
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
                    attributes: &[&env::var("OTDF_ATTRIBUTE")?],
                    metadata: None,
                    profile: if command == "create-spec-assertions" {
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
        ("open-assertions", [public]) => {
            let public = fs::read(public)?;
            open_tdf_with_assertions(
                input,
                output,
                &kas,
                AssertionVerification {
                    required_ids: &["tdf-binding", "publisher"],
                    rs256_keys: &[("publisher", &public)],
                },
            )?;
        }
        _ => return Err("invalid command or arguments".into()),
    }
    Ok(())
}
