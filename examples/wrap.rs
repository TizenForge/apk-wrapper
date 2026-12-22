//! Verifies an app and, with more arguments, writes its signed wrapper with the PKCS #8 keys and DER certificates in a folder.
//!
//! Usage: wrap <apk>[,<split apk>...] [<output> <TizenForge.Loader.dll> <libtfloader.so> <atl root> <key folder> [<ART option>...]]
use std::error::Error;
use std::fs::File;
use std::path::Path;
use std::time::Instant;
use tizenforge_apk_wrapper::{App, Device, Icon, Keys, Limits, Options, RsaKey, Runtime, build, decide};

fn key(folder: &Path, role: &str) -> Result<RsaKey, Box<dyn Error>> {
    let read = |end: &str| std::fs::read(folder.join(format!("{role}{end}")));
    Ok(RsaKey::from_pkcs8(&read(".key")?, vec![read(".0.der")?, read(".1.der")?])?)
}

fn main() -> Result<(), Box<dyn Error>> {
    let arguments: Vec<String> = std::env::args().skip(1).collect();
    let start = Instant::now();
    let files = arguments[0].split(',').map(File::open).collect::<Result<_, _>>()?;
    let app = App::open(files, &Limits::default())?;
    let verified = start.elapsed();
    let info = app.info();
    println!("package={} version={} {} label={}", info.package, info.version_code, info.version_name, info.label);
    println!("sdk={}..{} abis={:?} scheme={:?}", info.min_sdk, info.target_sdk, info.abis, info.signers.scheme);
    println!("signers={} lineage={}", info.signers.certificates.len(), info.signers.lineage.len());
    println!("decision={:?} verify={} ms", decide(info, None, &Device::TV), verified.as_millis());
    if let [_, output, host_dll, elf_loader, atl_root, keys, art_options @ ..] = &arguments[..] {
        let keys = Path::new(keys);
        let (author, distributor) = (key(keys, "author")?, key(keys, "distributor")?);
        let runtime = Runtime { host_dll: Path::new(host_dll), elf_loader: Path::new(elf_loader), atl_root };
        let options = Options { runtime, icon: Icon::FromApk, art_options: art_options.to_vec() };
        let start = Instant::now();
        let built = build(&app, &options, &Keys { author: &author, distributor: &distributor }, File::create(output)?)?;
        println!("{built:?} build={} ms", start.elapsed().as_millis());
    }
    Ok(())
}
