//! The installer of the desktop build, with the checks of the installer on the TV:
//! `install <folder> <op> <target> [<sha256>]`. The operation `install` takes the APKs of one app and their hashes, one in each
//! line, and `remove` takes an application ID, which is the package name. Each installed app has a folder with `base.apk`, its splits and `apk.json`. The
//! file `refuse` in the folder answers the question of the installer with no. The output is one line `<phase>\t<percent>` for each step, and the last line is `done` or
//! `failed\t<code>\t<detail>`.
use sha2::{Digest, Sha256};
use std::fs::{self, File};
use std::io::BufWriter;
use std::path::Path;
use std::time::Duration;
use tizenforge_apk_wrapper::{App, Device, Error, Installed, Limits, Refusal, decide};

struct Failure(&'static str, String);

impl From<std::io::Error> for Failure {
    fn from(e: std::io::Error) -> Self {
        Failure("unavailable", e.to_string())
    }
}

impl From<Error> for Failure {
    fn from(e: Error) -> Self {
        let code = match &e {
            Error::Io(_) | Error::Key(_) => "unavailable",
            Error::Damaged(_) => "damaged",
            Error::Limit(_) => "too-large",
            Error::Signature(_) => "signature",
            Error::Unsupported(_) => "unsupported",
        };
        Failure(code, e.to_string())
    }
}

impl From<Refusal> for Failure {
    fn from(refusal: Refusal) -> Self {
        let code = match refusal {
            Refusal::OtherSigner | Refusal::OtherPackage => "other-signer",
            Refusal::Downgrade { .. } => "downgrade",
            Refusal::Abi | Refusal::MinSdk { .. } | Refusal::Watch => "incompatible",
        };
        Failure(code, refusal.to_string())
    }
}

fn step(phase: &str, percent: u32) {
    println!("{phase}\t{percent}");
    std::thread::sleep(Duration::from_millis(150));
}

fn confirm(folder: &Path) -> Result<(), Failure> {
    step("confirming", 0);
    if folder.join("refuse").exists() {
        return Err(Failure("cancelled", "the user refused".into()));
    }
    Ok(())
}

fn install(folder: &Path, apks: &str, sha256: &str) -> Result<(), Failure> {
    step("verifying", 0);
    let mut files = Vec::new();
    for (apk, sha256) in apks.lines().zip(sha256.lines()) {
        let digest: String = Sha256::digest(&fs::read(apk)?).iter().map(|byte| format!("{byte:02x}")).collect();
        if digest != sha256 {
            return Err(Failure("changed", "the file has another SHA-256".into()));
        }
        files.push(File::open(apk)?);
    }
    let verified = App::open(files, &Limits::default())?;
    let info = verified.info();
    let app = folder.join(&info.package);
    let installed = fs::read_to_string(app.join("apk.json")).ok().and_then(|text| Installed::from_json(&text));
    decide(info, installed.as_ref(), &Device { sdk: 31, abis: &["armeabi-v7a", "x86_64"] })?;
    confirm(folder)?;
    step("building", 50);
    let new = folder.join(format!(".{}", info.package));
    let _ = fs::remove_dir_all(&new);
    fs::create_dir_all(&new)?;
    for part in verified.parts() {
        part.repack(BufWriter::new(File::create(new.join(part.file_name("base")))?))?;
    }
    let record = Installed { package: info.package.clone(), version_code: info.version_code, signers: info.signers.clone() };
    fs::write(new.join("apk.json"), record.to_json())?;
    step("installing", 50);
    let _ = fs::remove_dir_all(&app);
    fs::rename(&new, &app)?;
    Ok(())
}

fn remove(folder: &Path, id: &str) -> Result<(), Failure> {
    let app = folder.join(id);
    if id.contains('/') || id.starts_with('.') || !app.join("apk.json").exists() {
        return Err(Failure("not-installed", format!("{id} is not installed")));
    }
    confirm(folder)?;
    step("removing", 0);
    fs::remove_dir_all(app)?;
    Ok(())
}

fn main() {
    let arguments: Vec<String> = std::env::args().skip(1).collect();
    let result = match &arguments.iter().map(String::as_str).collect::<Vec<_>>()[..] {
        [folder, "install", apks, sha256] => install(Path::new(folder), apks, sha256),
        [folder, "remove", id] => remove(Path::new(folder), id),
        _ => Err(Failure("invalid", "unknown operation".into())),
    };
    match result {
        Ok(()) => println!("done"),
        Err(Failure(code, detail)) => println!("failed\t{code}\t{detail}"),
    }
}
