//! Verifies an app and prints its signers in the format of `apk.json`. `lib.wrapApk` keeps them beside the repacked APK, which
//! has no signing block.
//!
//! Usage: signers <apk>[,<split apk>...]
use std::error::Error;
use std::fs::File;
use tizenforge_apk_wrapper::{App, Installed, Limits};

fn main() -> Result<(), Box<dyn Error>> {
    let Some(apks) = std::env::args().nth(1) else { return Err("usage: signers <apk>[,<split apk>...]".into()) };
    let files = apks.split(',').map(File::open).collect::<Result<_, _>>()?;
    let app = App::open(files, &Limits::default())?;
    let info = app.info();
    let installed = Installed { package: info.package.clone(), version_code: info.version_code, signers: info.signers.clone() };
    println!("{}", installed.to_json());
    Ok(())
}
