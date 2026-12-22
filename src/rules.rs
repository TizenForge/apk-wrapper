//! The rules of Android for an install, without I/O.
use crate::bytes::{base64, from_base64};
use crate::verified::ApkInfo;
use serde_json::{Value, json};
use std::fmt;

const INSTALLED_DATA: u32 = 1;
const ROLLBACK: u32 = 8;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Scheme {
    V1,
    V2,
    V3,
}

/// A certificate of a v3 key rotation with its capability flags.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LineageEntry {
    /// DER
    pub certificate: Vec<u8>,
    pub flags: u32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Signers {
    pub scheme: Scheme,
    /// The DER certificate of each signer.
    pub certificates: Vec<Vec<u8>>,
    /// The certificates of the key rotation from the oldest to the present one. Empty without a rotation.
    pub lineage: Vec<LineageEntry>,
}

impl Signers {
    /// The rule `SigningDetails.checkCapability` of Android: the signer of `other` is a signer here, or an older
    /// certificate that still has the capability.
    fn accepts(&self, other: &Signers, capability: u32) -> bool {
        if let ([own], [other]) = (&self.certificates[..], &other.certificates[..]) {
            let older = self.lineage.split_last().map_or(&[][..], |(_, older)| older);
            return own == other || older.iter().any(|entry| entry.certificate == *other && entry.flags & capability != 0);
        }
        let sorted = |signers: &Signers| {
            let mut all = signers.certificates.clone();
            all.sort();
            all.dedup();
            all
        };
        !self.certificates.is_empty() && sorted(self) == sorted(other)
    }
}

/// The app in an installed wrapper. The wrapper has it as [`crate::INSTALLED_FILE`]:
///
/// ```json
/// {
///   "package": "org.example.app",
///   "version_code": 42,
///   "signers": {
///     "scheme": 3,
///     "certificates": ["<base64 DER of each present signer>"],
///     "lineage": [{ "certificate": "<base64 DER>", "flags": 23 }]
///   }
/// }
/// ```
///
/// `lineage` has the certificates of a v3 key rotation from the oldest to the present one, and it is empty without a rotation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Installed {
    pub package: String,
    pub version_code: u64,
    pub signers: Signers,
}

impl Installed {
    pub fn to_json(&self) -> String {
        let scheme = match self.signers.scheme {
            Scheme::V1 => 1,
            Scheme::V2 => 2,
            Scheme::V3 => 3,
        };
        let lineage = self.signers.lineage.iter();
        json!({
            "package": self.package,
            "version_code": self.version_code,
            "signers": {
                "scheme": scheme,
                "certificates": self.signers.certificates.iter().map(|der| base64(der)).collect::<Vec<_>>(),
                "lineage": lineage.map(|e| json!({ "certificate": base64(&e.certificate), "flags": e.flags })).collect::<Vec<_>>(),
            },
        })
        .to_string()
    }

    pub fn from_json(text: &str) -> Option<Installed> {
        let value: Value = serde_json::from_str(text).ok()?;
        let certificate = |value: &Value| from_base64(value.as_str()?);
        let signers = &value["signers"];
        let certificates: Vec<_> = signers["certificates"].as_array()?.iter().map(certificate).collect::<Option<_>>()?;
        if certificates.is_empty() {
            return None;
        }
        Some(Installed {
            package: value["package"].as_str()?.to_owned(),
            version_code: value["version_code"].as_u64()?,
            signers: Signers {
                scheme: match signers["scheme"].as_u64()? {
                    1 => Scheme::V1,
                    2 => Scheme::V2,
                    3 => Scheme::V3,
                    _ => return None,
                },
                certificates,
                lineage: signers["lineage"]
                    .as_array()?
                    .iter()
                    .map(|entry| {
                        Some(LineageEntry {
                            certificate: certificate(&entry["certificate"])?,
                            flags: entry["flags"].as_u64()?.try_into().ok()?,
                        })
                    })
                    .collect::<Option<_>>()?,
            },
        })
    }
}

#[derive(Debug, Clone, Copy)]
pub struct Device<'a> {
    pub sdk: u32,
    pub abis: &'a [&'a str],
}

impl Device<'static> {
    pub const TV: Device<'static> = Device { sdk: 31, abis: &["armeabi-v7a"] };
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Action {
    Install,
    Update,
    /// The installed version has the same version code.
    Reinstall,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Refusal {
    OtherPackage,
    OtherSigner,
    Downgrade { installed: u64 },
    Abi,
    MinSdk { needed: u32 },
    Watch,
}

impl fmt::Display for Refusal {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        match self {
            Refusal::OtherPackage => f.write_str("the installed app has another package name"),
            Refusal::OtherSigner => f.write_str("the installed app has another signer"),
            Refusal::Downgrade { installed } => write!(f, "the installed app has the newer version code {installed}"),
            Refusal::Abi => f.write_str("the app has no native code for this device"),
            Refusal::MinSdk { needed } => write!(f, "the app needs API level {needed}"),
            Refusal::Watch => f.write_str("the app is for a watch"),
        }
    }
}

impl std::error::Error for Refusal {}

pub fn decide(apk: &ApkInfo, installed: Option<&Installed>, device: &Device) -> Result<Action, Refusal> {
    if apk.min_sdk > device.sdk {
        return Err(Refusal::MinSdk { needed: apk.min_sdk });
    }
    if apk.watch {
        return Err(Refusal::Watch);
    }
    if !apk.abis.is_empty() && !apk.abis.iter().any(|abi| device.abis.contains(&abi.as_str())) {
        return Err(Refusal::Abi);
    }
    let Some(installed) = installed else { return Ok(Action::Install) };
    if installed.package != apk.package {
        return Err(Refusal::OtherPackage);
    }
    if !apk.signers.accepts(&installed.signers, INSTALLED_DATA) && !installed.signers.accepts(&apk.signers, ROLLBACK) {
        return Err(Refusal::OtherSigner);
    }
    match apk.version_code.cmp(&installed.version_code) {
        std::cmp::Ordering::Less => Err(Refusal::Downgrade { installed: installed.version_code }),
        std::cmp::Ordering::Equal => Ok(Action::Reinstall),
        std::cmp::Ordering::Greater => Ok(Action::Update),
    }
}
