use std::fmt;
use std::io;

#[derive(Debug)]
pub enum Error {
    Io(io::Error),
    /// The archive or a file in it does not follow its format.
    Damaged(String),
    /// The APK is larger than a limit.
    Limit(&'static str),
    /// The signature is absent or wrong.
    Signature(String),
    /// The APK uses something that this crate or ATL does not have.
    Unsupported(String),
    Key(KeyError),
}

/// The key did not sign, or its data is wrong. It has no detail, so that no part of a key gets into a log.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KeyError;

pub type Result<T> = std::result::Result<T, Error>;

pub fn damaged<T>(text: impl Into<String>) -> Result<T> {
    Err(Error::Damaged(text.into()))
}

pub fn bad_signature<T>(text: impl Into<String>) -> Result<T> {
    Err(Error::Signature(text.into()))
}

impl fmt::Display for KeyError {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        f.write_str("the signing key is not usable")
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        match self {
            Error::Io(e) => write!(f, "{e}"),
            Error::Damaged(text) => write!(f, "the APK is damaged: {text}"),
            Error::Limit(what) => write!(f, "the APK is too large: {what}"),
            Error::Signature(text) => write!(f, "the signature of the APK is not valid: {text}"),
            Error::Unsupported(text) => write!(f, "the APK is not supported: {text}"),
            Error::Key(e) => write!(f, "{e}"),
        }
    }
}

impl std::error::Error for KeyError {}
impl std::error::Error for Error {}

impl From<KeyError> for Error {
    fn from(e: KeyError) -> Self {
        Error::Key(e)
    }
}

impl From<io::Error> for Error {
    fn from(e: io::Error) -> Self {
        // The readers of an entry report a damaged entry through io::Read.
        match e.get_ref().and_then(|inner| inner.downcast_ref::<DamagedEntry>()) {
            Some(DamagedEntry(text)) => Error::Damaged(text.clone()),
            None => Error::Io(e),
        }
    }
}

#[derive(Debug)]
pub struct DamagedEntry(pub String);

impl fmt::Display for DamagedEntry {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for DamagedEntry {}
