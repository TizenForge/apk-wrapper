use crate::error::{Error, Result};
use crate::key::Keys;
use crate::repack::{Header, end_record, offset32};
use crate::rules::Installed;
use crate::sign::{AUTHOR_FILE, DISTRIBUTOR_FILE, FileDigest, Role, signature};
use crate::verified::{ApkInfo, App, Part};
use crate::zip::{DEFLATED, Entry, Limits, Zip};
use flate2::write::DeflateEncoder;
use flate2::{Compression, Crc};
use serde_json::json;
use sha2::{Digest, Sha512};
use std::collections::HashSet;
use std::fs::File;
use std::io::{self, BufWriter, Read, Seek, SeekFrom, Write};
use std::path::Path;

const MAX_PACKAGE_ID: usize = 127;
const ABI_FOLDER: &str = "lib/armeabi-v7a/";
/// The key of the Android package name in the metadata of the app
pub const PACKAGE_METADATA: &str = "http://tizenforge.github.io/metadata/apk.package";
/// Other apps can read this folder, as Android lets them read the APK of each app.
const SHARED_FOLDER: &str = "shared/res/app";
/// The file in the package folder with the text for [`Installed::from_json`]
pub const INSTALLED_FILE: &str = "shared/res/app/apk.json";
const HOST_LIBRARY: &str = "libatl_host.so";
const PRIVILEGES: [&str; 8] =
    ["alarm.set", "appmanager.launch", "externalstorage", "internet", "network.get", "notification", "packagemanager.info", "recorder"];
/// No ATL package has this stamp, so the host looks for odex files that the TV compiled.
const NO_ODEX: &str = "none";

/// The Tizen package ID of the wrapper is the Android package name. Android allows 223 characters, and Tizen allows 127.
pub fn package_id(package: &str) -> Result<String> {
    if package.len() > MAX_PACKAGE_ID {
        return Err(Error::Unsupported(format!("the package name has more than {MAX_PACKAGE_ID} characters")));
    }
    Ok(package.to_owned())
}

/// The parts of a wrapper that do not come from the APK.
#[derive(Debug, Clone, Copy)]
pub struct Runtime<'a> {
    /// `TizenForge.Loader.dll` of loader
    pub host_dll: &'a Path,
    /// `libtfloader.so` of loader
    pub elf_loader: &'a Path,
    /// The `shared/res` folder of the ATL package on the TV
    pub atl_root: &'a str,
}

#[derive(Debug, Clone)]
pub enum Icon {
    FromApk,
    Png(Vec<u8>),
    None,
}

#[derive(Debug, Clone)]
pub struct Options<'a> {
    pub runtime: Runtime<'a>,
    pub icon: Icon,
    /// More options for ART
    pub art_options: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Built {
    pub package_id: String,
    pub version: String,
    pub label: String,
    pub size: u64,
}

enum Source<'a> {
    Data(Vec<u8>),
    File(&'a Path),
    Library(&'a Zip, &'a Entry),
    Apk(&'a Part),
}

/// Writes the signed package to `output` in one pass. After an error, the output is not complete.
pub fn build<W: Write + Seek>(app: &App, options: &Options, keys: &Keys, output: W) -> Result<Built> {
    let (icon, square_icon) = match &options.icon {
        Icon::FromApk => (app.icon()?, app.square_icon()?),
        Icon::Png(data) => (Some(data.clone()), None),
        Icon::None => (None, None),
    };
    let info = app.info();
    let package_id = package_id(&info.package)?;
    // Tizen limits the parts of a version to 8, 8 and 16 bits, which are the 32 bits of the version code.
    let code = u32::try_from(info.version_code).map_err(|_| Error::Unsupported("the version code has more than 32 bits".into()))?;
    let version = format!("{}.{}.{}", code >> 24, code >> 16 & 0xff, code & 0xffff);
    let atl_root = options.runtime.atl_root;
    let session = json!({
        "apk": format!("../../{SHARED_FOLDER}/{package_id}.apk"),
        "app_lib": "lib",
        "atl_dir": format!("{atl_root}/atl"),
        "art_root": format!("{atl_root}/art"),
        "odex_stamp": NO_ODEX,
        "options": options.art_options,
    });
    let installed = Installed { package: info.package.clone(), version_code: info.version_code, signers: info.signers.clone() };
    let manifest = manifest(info, &package_id, &version, icon.is_some(), atl_root);
    let mut files = vec![
        ("bin/TizenForge.Loader.dll".to_owned(), Source::File(options.runtime.host_dll)),
        ("bin/libtfloader.so".to_owned(), Source::File(options.runtime.elf_loader)),
        (INSTALLED_FILE.to_owned(), Source::Data(installed.to_json().into_bytes())),
        ("res/app/session.json".to_owned(), Source::Data(session.to_string().into_bytes())),
        ("tizen-manifest.xml".to_owned(), Source::Data(manifest.into_bytes())),
    ];
    files.extend(icon.map(|data| (format!("shared/res/{package_id}.png"), Source::Data(data))));
    files.extend(square_icon.map(|data| (format!("shared/res/{package_id}-icon.png"), Source::Data(data))));
    let mut libraries = HashSet::new();
    for part in app.parts() {
        files.push((format!("{SHARED_FOLDER}/{}", part.file_name(&package_id)), Source::Apk(part)));
        for entry in &part.zip.entries {
            // Android reads only the files directly in the folder of the ABI.
            let name = entry.name.strip_prefix(ABI_FOLDER).filter(|name| !name.is_empty() && !name.contains('/'));
            if let Some(name) = name.filter(|name| libraries.insert(*name)) {
                files.push((format!("res/app/lib/{name}"), Source::Library(&part.zip, entry)));
            }
        }
    }
    files.sort_by(|a, b| a.0.cmp(&b.0));

    let mut package = Package::new(output);
    for (name, source) in files {
        package.add(name, |output| match source {
            Source::Data(data) => Ok(output.write_all(&data)?),
            Source::File(path) => copy(File::open(path)?, output),
            Source::Library(zip, entry) => copy(zip.content(entry), output),
            Source::Apk(part) => part.repack(output),
        })?;
    }
    let size = package.sign(keys)?;
    Ok(Built { package_id, version, label: info.label.clone(), size })
}

/// Signs a finished `.tpk` or `.wgt` with other keys, and drops its old signatures. After an error, the output is not complete.
pub fn sign_package<W: Write + Seek>(package: File, limits: &Limits, keys: &Keys, output: W) -> Result<u64> {
    let zip = Zip::open(package, limits)?;
    let mut entries: Vec<_> = zip.entries.iter().filter(|entry| !entry.is_folder() && !is_signature(&entry.name)).collect();
    entries.sort_by(|a, b| a.name.cmp(&b.name));
    let mut package = Package::new(output);
    for entry in entries {
        package.add(entry.name.clone(), |output| copy(zip.content(entry), output))?;
    }
    package.sign(keys)
}

fn is_signature(name: &str) -> bool {
    let number = name.strip_prefix("signature").and_then(|rest| rest.strip_suffix(".xml"));
    name == AUTHOR_FILE || number.is_some_and(|number| !number.is_empty() && number.bytes().all(|byte| byte.is_ascii_digit()))
}

fn copy(mut input: impl Read, output: &mut dyn Write) -> Result<()> {
    io::copy(&mut input, output)?;
    Ok(())
}

struct Package<W: Write + Seek> {
    output: BufWriter<W>,
    directory: Vec<u8>,
    files: Vec<FileDigest>,
}

struct FileWriter<'a, W: Write> {
    encoder: DeflateEncoder<&'a mut W>,
    digest: Sha512,
    crc: Crc,
    size: u64,
}

impl<W: Write> Write for FileWriter<'_, W> {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        let count = self.encoder.write(data)?;
        self.digest.update(&data[..count]);
        self.crc.update(&data[..count]);
        self.size += count as u64;
        Ok(count)
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl<W: Write + Seek> Package<W> {
    fn new(output: W) -> Self {
        Package { output: BufWriter::with_capacity(256 << 10, output), directory: Vec::new(), files: Vec::new() }
    }

    fn add(&mut self, name: String, content: impl FnOnce(&mut dyn Write) -> Result<()>) -> Result<()> {
        const FIRST_DATE: u16 = 1 << 5 | 1;
        const MADE_BY_UNIX: u16 = 3 << 8 | 20;
        const FILE_MODE: u32 = 0o100644 << 16;
        let offset = self.output.stream_position()?;
        let mut header = Header { name: &name, flags: 0, method: DEFLATED, time: 0, date: FIRST_DATE, crc: 0, packed: 0, size: 0 };
        let local = header.local(0);
        self.output.write_all(&local)?;
        let (digest, crc, size) = {
            let encoder = DeflateEncoder::new(&mut self.output, Compression::fast());
            let mut writer = FileWriter { encoder, digest: Sha512::new(), crc: Crc::new(), size: 0 };
            content(&mut writer)?;
            writer.encoder.finish()?;
            (writer.digest, writer.crc, writer.size)
        };
        let end = self.output.stream_position()?;
        (header.crc, header.packed, header.size) = (crc.sum(), offset32(end - offset - local.len() as u64)?, offset32(size)?);
        self.output.seek(SeekFrom::Start(offset))?;
        self.output.write_all(&header.local(0))?;
        self.output.seek(SeekFrom::Start(end))?;
        self.directory.extend(header.central(MADE_BY_UNIX, FILE_MODE, offset32(offset)?));
        self.files.push(FileDigest { name, digest: digest.finalize().to_vec() });
        Ok(())
    }

    /// Adds the two signature files and the end of the archive. Returns the size of the package.
    fn sign(mut self, keys: &Keys) -> Result<u64> {
        let author = signature(&self.files, Role::Author, keys.author)?;
        self.add(AUTHOR_FILE.to_owned(), |output| Ok(output.write_all(author.as_bytes())?))?;
        let (author, others) = self.files.split_last().unwrap();
        let distributor = signature(std::iter::once(author).chain(others), Role::Distributor, keys.distributor)?;
        self.add(DISTRIBUTOR_FILE.to_owned(), |output| Ok(output.write_all(distributor.as_bytes())?))?;
        self.finish()
    }

    fn finish(mut self) -> Result<u64> {
        let offset = self.output.stream_position()?;
        let end = end_record(self.files.len(), self.directory.len(), offset)?;
        self.output.write_all(&self.directory)?;
        self.output.write_all(&end)?;
        self.output.flush()?;
        Ok(offset + (self.directory.len() + end.len()) as u64)
    }
}

/// The manifest that `nix/manifest.nix` of loader makes for `nix/tv/wrap.nix` of ATL.
fn manifest(info: &ApkInfo, package_id: &str, version: &str, icon: bool, atl_root: &str) -> String {
    let xml = |text: &str| text.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;").replace('"', "&quot;");
    let icon = if icon { format!("        <icon>{package_id}.png</icon>\n") } else { String::new() };
    let privileges: String =
        PRIVILEGES.iter().map(|name| format!("        <privilege>http://tizen.org/privilege/{name}</privilege>\n")).collect();
    format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<manifest xmlns="http://tizen.org/ns/packages" api-version="4" package="{package_id}" version="{version}">
    <profile name="tv-samsung"/>
    <ui-application appid="{package_id}" exec="TizenForge.Loader.dll" type="dotnet" multiple="false"
                    taskmanage="true" nodisplay="false" splash-screen-display="true" launch_mode="single">
        <label>{label}</label>
{icon}        <metadata key="tizenforge.loader.library" value="{library}"/>
        <metadata key="http://samsung.com/tv/metadata/use.network" value="false"/>
        <metadata key="{PACKAGE_METADATA}" value="{package}"/>
    </ui-application>
    <privileges>
{privileges}    </privileges>
</manifest>
"#,
        label = xml(&info.label),
        package = info.package,
        library = xml(&format!("{atl_root}/{HOST_LIBRARY}")),
    )
}
