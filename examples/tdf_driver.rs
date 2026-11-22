use opentdf_rust_sdk::{KasConfig, TdfProfile, create_tdf, create_tdf_with_profile, open_tdf};
use std::{env, error::Error};

fn main() -> Result<(), Box<dyn Error>> {
    let arguments: Vec<_> = env::args().collect();
    let [_, command, input, output] = arguments.as_slice() else {
        return Err("usage: tdf_driver create|create-spec|open INPUT OUTPUT".into());
    };
    let kas = KasConfig::new(&env::var("OTDF_KAS_URL")?, env::var("OTDF_ACCESS_TOKEN")?)?;
    match command.as_str() {
        "create" => create_tdf(input, output, &kas, &env::var("OTDF_ATTRIBUTE")?)?,
        "create-spec" => create_tdf_with_profile(
            input,
            output,
            &kas,
            &env::var("OTDF_ATTRIBUTE")?,
            TdfProfile::Spec,
        )?,
        "open" => open_tdf(input, output, &kas)?,
        _ => return Err("expected create, create-spec, or open".into()),
    }
    Ok(())
}
