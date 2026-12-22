use crate::arsc::Table;
use crate::axml::{self, Attribute, Element, Value};
use crate::error::{Error, Result, bad_signature, damaged};
use crate::repack::repack;
use crate::rules::{Scheme, Signers};
use crate::scheme::SigningBlock;
use crate::zip::{Limits, Zip};
use crate::{jar, parallel, webp};
use std::collections::BTreeSet;
use std::fs::File;
use std::io::{self, Write};

const MAX_MANIFEST: u32 = 8 << 20;
const MAX_RESOURCES: u32 = 64 << 20;
const MAX_ICON: u32 = 8 << 20;
const MAX_LABEL: usize = 100;
/// Android 12 refuses an app for API level 30 or higher that has only the scheme v1.
const FIRST_TARGET_WITHOUT_V1: u32 = 30;
const NEEDS_V2: &str = "an app for API level 30 or higher needs the scheme v2 or v3";
/// Android gives this number to the code name of an unreleased version.
const UNRELEASED: u32 = 10000;

const LABEL: u32 = 0x0101_0001;
const ICON: u32 = 0x0101_0002;
const BANNER: u32 = 0x0101_03f2;
const MIN_SDK: u32 = 0x0101_020c;
const VERSION_CODE: u32 = 0x0101_021b;
const VERSION_NAME: u32 = 0x0101_021c;
const TARGET_SDK: u32 = 0x0101_0270;
const VERSION_CODE_MAJOR: u32 = 0x0101_0576;
const SPLIT_REQUIRED: u32 = 0x0101_0591;
const NAME: u32 = 0x0101_0003;
const REQUIRED: u32 = 0x0101_028e;
const WATCH: &str = "android.hardware.type.watch";
const LEANBACK_LAUNCHER: &str = "android.intent.category.LEANBACK_LAUNCHER";
/// Android 8 and 9 added the permissions that let an app ask the user to install and to remove other apps.
const OREO: u32 = 26;
const PIE: u32 = 28;

/// An app with valid signatures: the base APK and its splits. It keeps the files open and reads them again, so the files must
/// not change.
pub struct App {
    info: ApkInfo,
    icon: Value,
    banner: Value,
    /// The base APK is the first part.
    parts: Vec<Part>,
}

/// One APK of an [`App`]
pub struct Part {
    pub(crate) zip: Zip,
    split: Option<String>,
}

#[derive(Debug, Clone)]
pub struct ApkInfo {
    pub package: String,
    pub version_code: u64,
    pub version_name: String,
    pub label: String,
    pub min_sdk: u32,
    pub target_sdk: u32,
    /// The ABIs of the native code. Empty for an app without native code.
    pub abis: Vec<String>,
    /// The app needs a watch, so it does not start on a TV.
    pub watch: bool,
    pub requests: Requests,
    pub signers: Signers,
}

/// The changes of other apps that an app can ask the user for. Android 12 gives these rights so.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Requests {
    pub install: bool,
    pub remove: bool,
}

impl Requests {
    /// Reads the manifest of the base APK of an installed app. The installation verified the signature before.
    pub fn read(file: File, limits: &Limits) -> Result<Requests> {
        Ok(Manifest::read(&Zip::open(file, limits)?)?.requests())
    }
}

impl App {
    /// Verifies each APK with the newest signature scheme that it has, as Android 12 does, and the checksum of each file. Then it
    /// applies the rules of Android for an app with splits. The order of the files has no meaning.
    pub fn open(files: Vec<File>, limits: &Limits) -> Result<App> {
        let (mut base, mut splits) = (None, Vec::new());
        for file in files {
            let zip = Zip::open(file, limits)?;
            let manifest = Manifest::read(&zip)?;
            let signers = signers(&zip, manifest.target_sdk)?;
            if manifest.split.is_some() {
                splits.push((zip, manifest, signers));
            } else if base.replace((zip, manifest, signers)).is_some() {
                return damaged("the app has two base APKs");
            }
        }
        let Some((zip, manifest, signers)) = base else {
            return Err(Error::Unsupported("it is only a part of an app".into()));
        };
        if manifest.split_required && splits.is_empty() {
            return Err(Error::Unsupported("the other parts of the app are absent".into()));
        }
        splits.sort_by(|(_, a, _), (_, b, _)| a.split.cmp(&b.split));
        if splits.windows(2).any(|pair| pair[0].1.split == pair[1].1.split) {
            return damaged("two parts of the app have the same name");
        }
        for (_, split, split_signers) in &splits {
            if split.package != manifest.package || split.version_code != manifest.version_code {
                return damaged("a part belongs to another app or version");
            }
            if split_signers.certificates != signers.certificates {
                return Err(Error::Unsupported("a part of the app has another signer".into()));
            }
            // A split does not always have the target API level.
            if split_signers.scheme == Scheme::V1 && manifest.target_sdk >= FIRST_TARGET_WITHOUT_V1 {
                return bad_signature(NEEDS_V2);
            }
        }
        let resources = resources(&zip)?;
        let label = label(&manifest.label, Table::parse(&resources).as_ref()).unwrap_or_else(|| manifest.package.clone());
        let parts = std::iter::once(Part { zip, split: None });
        let parts: Vec<_> = parts.chain(splits.into_iter().map(|(zip, manifest, _)| Part { zip, split: manifest.split })).collect();
        let abis: BTreeSet<_> = parts
            .iter()
            .flat_map(|part| &part.zip.entries)
            .filter_map(|entry| entry.name.strip_prefix("lib/")?.split_once('/').filter(|(_, file)| file.ends_with(".so")))
            .map(|(abi, _)| abi.to_owned())
            .collect();
        let requests = manifest.requests();
        let info = ApkInfo {
            package: manifest.package,
            version_code: manifest.version_code,
            version_name: manifest.version_name,
            label,
            min_sdk: manifest.min_sdk,
            target_sdk: manifest.target_sdk,
            abis: abis.into_iter().collect(),
            watch: manifest.watch,
            requests,
            signers,
        };
        Ok(App { info, icon: manifest.icon, banner: manifest.banner, parts })
    }

    pub fn info(&self) -> &ApkInfo {
        &self.info
    }

    pub fn parts(&self) -> &[Part] {
        &self.parts
    }

    /// The TV banner with the highest density as a PNG file, else the app icon. It converts WebP. None when both are only XML.
    pub fn icon(&self) -> Result<Option<Vec<u8>>> {
        match self.image(&self.banner)? {
            Some(banner) => Ok(Some(banner)),
            None => self.image(&self.icon),
        }
    }

    /// The app icon as a PNG file when `icon` gives the banner, so that a launcher can show either. Else None.
    pub fn square_icon(&self) -> Result<Option<Vec<u8>>> {
        match self.image(&self.banner)? {
            Some(_) => self.image(&self.icon),
            None => Ok(None),
        }
    }

    fn image(&self, value: &Value) -> Result<Option<Vec<u8>>> {
        let mut icons = Vec::new();
        for part in &self.parts {
            icons.extend(self::icons(value, Table::parse(&resources(&part.zip)?).as_ref()));
        }
        icons.sort_by_key(|(density, _)| std::cmp::Reverse(*density));
        for (_, name) in &icons {
            let Some((zip, entry)) = self.parts.iter().find_map(|part| Some((&part.zip, part.zip.find(name)?))) else { continue };
            let data = zip.read(entry, MAX_ICON)?;
            if data.starts_with(b"\x89PNG\r\n\x1a\n") {
                return Ok(Some(data));
            }
            if let Some(png) = webp::to_png(&data) {
                return Ok(Some(png));
            }
        }
        Ok(None)
    }
}

impl Part {
    /// The name of the file in the folder of the installed app. `base` is the name of the base APK without its end.
    pub fn file_name(&self, base: &str) -> String {
        match &self.split {
            Some(split) => format!("split_{split}.apk"),
            None => format!("{base}.apk"),
        }
    }

    /// Writes the APK as the package has it: without native libraries and without the signing block.
    pub fn repack(&self, output: impl Write) -> Result<()> {
        repack(&self.zip, output)
    }
}

fn signers(zip: &Zip, target_sdk: u32) -> Result<Signers> {
    match SigningBlock::read(zip)?.map(|block| block.verify(zip)).transpose()?.flatten() {
        Some(signers) => {
            check_files(zip)?;
            Ok(signers)
        }
        None if target_sdk >= FIRST_TARGET_WITHOUT_V1 => bad_signature(NEEDS_V2),
        None => jar::verify(zip),
    }
}

fn resources(zip: &Zip) -> Result<Vec<u8>> {
    zip.find("resources.arsc").map_or(Ok(Vec::new()), |entry| zip.read(entry, MAX_RESOURCES))
}

fn check_files(zip: &Zip) -> Result<()> {
    parallel::each(zip.entries.len(), |index| {
        io::copy(&mut zip.content(&zip.entries[index]), &mut io::sink())?;
        Ok(())
    })
}

#[derive(Debug)]
struct Manifest {
    package: String,
    split: Option<String>,
    split_required: bool,
    version_code: u64,
    version_name: String,
    min_sdk: u32,
    target_sdk: u32,
    label: Value,
    icon: Value,
    banner: Value,
    watch: bool,
    permissions: BTreeSet<String>,
}

fn find(element: &Element, id: u32) -> Option<&Value> {
    element.attributes.iter().find(|attribute| attribute.id == id).map(|attribute| &attribute.value)
}

fn number(element: &Element, id: u32) -> Result<Option<u32>> {
    match find(element, id) {
        None => Ok(None),
        Some(Value::Number(number)) => Ok(Some(*number)),
        Some(_) => damaged("a number in the manifest has another type"),
    }
}

fn sdk(element: &Element, id: u32) -> Result<Option<u32>> {
    match find(element, id) {
        Some(Value::Text(text)) => Ok(Some(text.parse().unwrap_or(UNRELEASED))),
        _ => number(element, id),
    }
}

/// The banner of the first activity that the TV launcher lists, else of the first activity with a banner. Many TV apps
/// give the banner only to that activity.
fn activity_banner(xml: &[u8]) -> Value {
    let (mut current, mut launcher, mut first) = (None, None, None);
    axml::visit(
        xml,
        4,
        |depth, name| depth == 2 || (depth == 4 && name == "category"),
        |element| {
            if element.depth == 2 {
                let activity = matches!(element.name.as_str(), "activity" | "activity-alias");
                current = find(&element, BANNER).filter(|_| activity).cloned();
                first = first.take().or_else(|| current.clone());
            } else if launcher.is_none() && matches!(find(&element, NAME), Some(Value::Text(name)) if name == LEANBACK_LAUNCHER) {
                launcher = current.clone();
            }
            true
        },
    );
    launcher.or(first).unwrap_or(Value::Other)
}

fn valid_package(name: &str) -> bool {
    let part =
        |part: &str| part.starts_with(|c: char| c.is_ascii_alphabetic()) && part.chars().all(|c| c.is_ascii_alphanumeric() || c == '_');
    name.len() <= 223 && name.contains('.') && name.split('.').all(part)
}

fn valid_split(name: &str) -> bool {
    (1..=200).contains(&name.len()) && name.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '.'))
}

impl Manifest {
    fn read(zip: &Zip) -> Result<Manifest> {
        let Some(entry) = zip.find("AndroidManifest.xml") else { return damaged("it has no AndroidManifest.xml") };
        let xml = zip.read(entry, MAX_MANIFEST)?;
        match axml::elements(&xml, &["manifest", "uses-sdk", "uses-feature", "uses-permission", "uses-permission-sdk-23", "application"]) {
            Some(elements) => {
                let mut manifest = Self::from_elements(&elements)?;
                if matches!(manifest.banner, Value::Other) {
                    manifest.banner = activity_banner(&xml);
                }
                Ok(manifest)
            }
            None => damaged("AndroidManifest.xml is not valid"),
        }
    }

    fn from_elements(elements: &[Element]) -> Result<Manifest> {
        let Some(root) = elements.first().filter(|element| element.name == "manifest") else {
            return damaged("AndroidManifest.xml has no manifest");
        };
        let plain = |name: &str| {
            root.attributes.iter().find(|attribute: &&Attribute| attribute.id == 0 && attribute.name == name).map(|a| &a.value)
        };
        let package = match plain("package") {
            Some(Value::Text(name)) if valid_package(name) => name.clone(),
            _ => return damaged("the package name is not valid"),
        };
        let split = match plain("split") {
            None => None,
            Some(Value::Text(name)) if valid_split(name) => Some(name.clone()),
            Some(_) => return damaged("the split name is not valid"),
        };
        if number(root, VERSION_CODE_MAJOR)?.unwrap_or(0) != 0 {
            return Err(Error::Unsupported("the version code has more than 32 bits".into()));
        }
        let (mut min_sdk, mut target_sdk) = (1, None);
        for element in elements.iter().filter(|element| element.depth == 1 && element.name == "uses-sdk") {
            min_sdk = min_sdk.max(sdk(element, MIN_SDK)?.unwrap_or(1));
            target_sdk = sdk(element, TARGET_SDK)?.or(target_sdk);
        }
        // A feature is required when android:required is missing.
        let watch = elements.iter().filter(|element| element.depth == 1 && element.name == "uses-feature").any(|element| {
            matches!(find(element, NAME), Some(Value::Text(name)) if name == WATCH)
                && !matches!(find(element, REQUIRED), Some(Value::Number(0)))
        });
        let permissions = elements
            .iter()
            .filter(|element| element.depth == 1 && element.name.starts_with("uses-permission"))
            .filter_map(|element| match find(element, NAME) {
                Some(Value::Text(name)) => Some(name.clone()),
                _ => None,
            })
            .collect();
        let app = elements.iter().find(|element| element.depth == 1 && element.name == "application");
        if app.is_none() && split.is_none() {
            return damaged("the manifest has no application");
        }
        let value = |id| app.and_then(|app| find(app, id)).cloned().unwrap_or(Value::Other);
        Ok(Manifest {
            package,
            split,
            split_required: matches!(find(root, SPLIT_REQUIRED), Some(Value::Number(value)) if *value != 0),
            version_code: number(root, VERSION_CODE)?.unwrap_or(0).into(),
            version_name: match find(root, VERSION_NAME) {
                Some(Value::Text(text)) => text.clone(),
                _ => String::new(),
            },
            min_sdk,
            target_sdk: target_sdk.unwrap_or(min_sdk),
            label: value(LABEL),
            icon: value(ICON),
            banner: value(BANNER),
            watch,
            permissions,
        })
    }

    /// An app for an older version of Android needs no permission.
    fn requests(&self) -> Requests {
        let has = |sdk: u32, names: [&str; 2]| self.target_sdk < sdk || names.iter().any(|name| self.permissions.contains(*name));
        Requests {
            install: has(OREO, ["android.permission.REQUEST_INSTALL_PACKAGES", "android.permission.INSTALL_PACKAGES"]),
            remove: has(PIE, ["android.permission.REQUEST_DELETE_PACKAGES", "android.permission.DELETE_PACKAGES"]),
        }
    }
}

fn label(value: &Value, table: Option<&Table>) -> Option<String> {
    let text = match value {
        Value::Text(text) => text.clone(),
        Value::Reference(id) => {
            let mut values = table?.values(*id);
            values.sort_by_key(|(config, _)| !config.any_language);
            values.into_iter().find_map(|(_, value)| if let Value::Text(text) = value { Some(text) } else { None })?
        }
        _ => return None,
    };
    let text: String = text.chars().map(|c| if c.is_control() || matches!(c, '\u{fffe}' | '\u{ffff}') { ' ' } else { c }).collect();
    let text: String = text.trim().chars().take(MAX_LABEL).collect();
    (!text.is_empty()).then_some(text)
}

/// The files of the icon with their densities.
fn icons(value: &Value, table: Option<&Table>) -> Vec<(u16, String)> {
    const ANY_DENSITY: u16 = 0xfffe;
    let values = match (value, table) {
        (Value::Text(name), _) => return vec![(0, name.clone())],
        (Value::Reference(id), Some(table)) => table.values(*id),
        _ => return Vec::new(),
    };
    let density = |density| if density >= ANY_DENSITY { 0 } else { density };
    values
        .into_iter()
        .filter_map(|(config, value)| if let Value::Text(name) = value { Some((density(config.density), name)) } else { None })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::Path;

    /// The CRC protects the parsers in a test with a whole APK, so this test damages their input directly.
    #[test]
    fn parsers_survive_damage() {
        let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/v1.apk");
        let zip = Zip::open(File::open(path).unwrap(), &Limits::default()).unwrap();
        let read = |name| zip.read(zip.find(name).unwrap(), MAX_RESOURCES).unwrap();
        let (xml, resources) = (read("AndroidManifest.xml"), read("resources.arsc"));
        let parse = |xml: &[u8], resources: &[u8]| {
            let manifest =
                axml::elements(xml, &["manifest", "uses-sdk", "uses-feature", "application"]).map(|all| Manifest::from_elements(&all));
            let table = Table::parse(resources);
            for id in [0x7f01_0000, 0x7f02_0000] {
                label(&Value::Reference(id), table.as_ref());
                icons(&Value::Reference(id), table.as_ref());
            }
            manifest.is_some_and(|manifest| manifest.is_ok())
        };
        assert!(parse(&xml, &resources));
        let damaged = |data: &[u8], at: usize, value: u32| {
            let mut data = data.to_vec();
            let end = data.len().min(at + 4);
            data[at..end].copy_from_slice(&value.to_le_bytes()[..end - at]);
            data
        };
        for value in [0, 1, 0x7fff_ffff, 0x8000_0000, 0xffff_fffc, u32::MAX] {
            for at in 0..xml.len() {
                parse(&damaged(&xml, at, value), &[]);
                parse(&xml[..at], &[]);
            }
            for at in 0..resources.len() {
                parse(&[], &damaged(&resources, at, value));
                parse(&[], &resources[..at]);
            }
        }
    }

    #[test]
    fn a_required_watch_feature_marks_a_watch_app() {
        let attribute = |id, name: &str, value| Attribute { id, name: name.into(), value };
        let element = |depth, name: &str, attributes| Element { depth, name: name.into(), attributes };
        let watch = |required: Option<u32>| {
            let mut feature = vec![attribute(NAME, "name", Value::Text(WATCH.into()))];
            feature.extend(required.map(|value| attribute(REQUIRED, "required", Value::Number(value))));
            let elements = [
                element(0, "manifest", vec![attribute(0, "package", Value::Text("org.example.app".into()))]),
                element(1, "uses-feature", feature),
                element(1, "application", Vec::new()),
            ];
            Manifest::from_elements(&elements).unwrap().watch
        };
        assert!(watch(None));
        assert!(watch(Some(1)));
        assert!(!watch(Some(0)));
    }

    #[test]
    fn a_store_asks_for_the_right_to_install() {
        let attribute = |id, name: &str, value| Attribute { id, name: name.into(), value };
        let element = |depth, name: &str, attributes| Element { depth, name: name.into(), attributes };
        let requests = |target: u32, permissions: &[(&str, &str)]| {
            let mut elements = vec![
                element(0, "manifest", vec![attribute(0, "package", Value::Text("org.example.store".into()))]),
                element(1, "uses-sdk", vec![attribute(TARGET_SDK, "targetSdkVersion", Value::Number(target))]),
            ];
            elements.extend(
                permissions.iter().map(|(kind, name)| element(1, kind, vec![attribute(NAME, "name", Value::Text((*name).into()))])),
            );
            elements.push(element(1, "application", Vec::new()));
            Manifest::from_elements(&elements).unwrap().requests()
        };
        let install = ("uses-permission", "android.permission.REQUEST_INSTALL_PACKAGES");
        let remove = ("uses-permission-sdk-23", "android.permission.REQUEST_DELETE_PACKAGES");
        assert_eq!(requests(31, &[]), Requests::default());
        assert_eq!(requests(31, &[install]), Requests { install: true, remove: false });
        assert_eq!(requests(31, &[install, remove]), Requests { install: true, remove: true });
        assert_eq!(requests(27, &[]), Requests { install: false, remove: true });
        assert_eq!(requests(25, &[]), Requests { install: true, remove: true });
    }
}
