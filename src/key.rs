use crate::crypto::Certificate;
use crate::error::KeyError;
use rsa::pkcs8::{DecodePrivateKey, EncodePublicKey};
use sha2::Sha512;
use std::fmt;

/// A key that signs a package, with its certificates.
pub trait PackageKey {
    /// The DER certificates, with the certificate of the key first. The signature contains the first two.
    fn certificates(&self) -> &[Vec<u8>];
    /// The RSA signature (PKCS #1 v1.5) of the SHA-512 of `message`.
    fn sign_sha512(&self, message: &[u8]) -> Result<Vec<u8>, KeyError>;
}

#[derive(Clone, Copy)]
pub struct Keys<'a> {
    pub author: &'a dyn PackageKey,
    pub distributor: &'a dyn PackageKey,
}

/// An RSA key in memory.
pub struct RsaKey {
    key: rsa::PrivateKey,
    certificates: Vec<Vec<u8>>,
}

impl RsaKey {
    /// `key` is PKCS #8 in DER. The first certificate must be the certificate of the key.
    pub fn from_pkcs8(key: &[u8], certificates: Vec<Vec<u8>>) -> Result<RsaKey, KeyError> {
        let key = rsa::PrivateKey::from_pkcs8_der(key).map_err(|_| KeyError)?;
        let public = key.to_public_key().to_public_key_der().map_err(|_| KeyError)?;
        let certificate = certificates.first().and_then(|der| Certificate::parse(der)).ok_or(KeyError)?;
        if certificate.key != public.as_bytes() {
            return Err(KeyError);
        }
        Ok(RsaKey { key, certificates })
    }
}

impl PackageKey for RsaKey {
    fn certificates(&self) -> &[Vec<u8>] {
        &self.certificates
    }

    fn sign_sha512(&self, message: &[u8]) -> Result<Vec<u8>, KeyError> {
        self.key.pkcs1v15_sign::<Sha512>(message).map_err(|_| KeyError)
    }
}

impl fmt::Debug for RsaKey {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        f.write_str("RsaKey")
    }
}
