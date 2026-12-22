//! Makes a signed Tizen package from the APKs of an app: it verifies them as Android 12 does, applies the install rules of
//! Android and writes the same package as `nix/tv/wrap.nix` of ATL. The APKs are untrusted input, and no function here calls the TV.

mod arsc;
mod axml;
mod bytes;
mod crypto;
mod error;
mod jar;
mod key;
mod pack;
mod parallel;
mod repack;
mod rules;
mod scheme;
mod sign;
mod verified;
mod webp;
mod zip;

pub use error::{Error, KeyError};
pub use key::{Keys, PackageKey, RsaKey};
pub use pack::{Built, INSTALLED_FILE, Icon, Options, PACKAGE_METADATA, Runtime, build, package_id, sign_package};
pub use rules::{Action, Device, Installed, LineageEntry, Refusal, Scheme, Signers, decide};
pub use verified::{ApkInfo, App, Part, Requests};
pub use zip::Limits;
