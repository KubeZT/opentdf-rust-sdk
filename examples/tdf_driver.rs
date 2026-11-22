use opentdf_rust_sdk::{KasConfig, create_tdf, open_tdf};
use std::{env, error::Error};

fn main() -> Result<(), Box<dyn Error>> {
    let arguments: Vec<_> = env::args().collect();
    let [_, command, input, output] = arguments.as_slice() else {
        return Err("usage: tdf_driver create|open INPUT OUTPUT".into());
    };
    let kas = KasConfig::new(&env::var("OTDF_KAS_URL")?, env::var("OTDF_ACCESS_TOKEN")?)?;
    match command.as_str() {
        "create" => create_tdf(input, output, &kas, &env::var("OTDF_ATTRIBUTE")?)?,
        "open" => open_tdf(input, output, &kas)?,
        _ => return Err("expected create or open".into()),
    }
    Ok(())
}
