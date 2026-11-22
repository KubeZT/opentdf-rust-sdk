use opentdf_rust_sdk::{
    KasConfig, TdfOptions, TdfProfile, create_tdf, create_tdf_with_options,
    create_tdf_with_profile, open_tdf, open_tdf_with_metadata,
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
        _ => return Err("invalid command or arguments".into()),
    }
    Ok(())
}
