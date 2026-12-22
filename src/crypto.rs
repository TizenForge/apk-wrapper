use crate::error::{Result, bad_signature};
use md5::Md5;
use rsa::BoxedUint;
use rsa::signature::hazmat::PrehashVerifier;
use sha1::Sha1;
use sha2::{Digest, Sha256, Sha384, Sha512};

const SEQUENCE: u8 = 0x30;
pub const SET: u8 = 0x31;
pub const OCTETS: u8 = 0x04;
pub const OID: u8 = 0x06;
const INTEGER: u8 = 0x02;
const BITS: u8 = 0x03;

const RSA: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 1, 1, 1];
const EC: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 2, 1];
const P256: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 3, 1, 7];
const P384: &[u8] = &[0x2b, 0x81, 0x04, 0, 34];
const P521: &[u8] = &[0x2b, 0x81, 0x04, 0, 35];

/// Reads DER elements from a slice.
#[derive(Clone, Copy)]
pub struct Der<'a>(pub &'a [u8]);

pub struct Element<'a> {
    pub tag: u8,
    pub content: &'a [u8],
    /// The element with its tag and length.
    pub whole: &'a [u8],
}

impl<'a> Der<'a> {
    pub fn next(&mut self) -> Option<Element<'a>> {
        let data = self.0;
        let (tag, first) = (*data.first()?, *data.get(1)?);
        let (start, length) = match first {
            0..=0x7f => (2, usize::from(first)),
            0x81..=0x84 => {
                let count = usize::from(first & 0x7f);
                let bytes = data.get(2..2 + count)?;
                (2 + count, bytes.iter().try_fold(0usize, |length, byte| length.checked_mul(256)?.checked_add(usize::from(*byte)))?)
            }
            _ => return None,
        };
        let end = start.checked_add(length)?;
        let content = data.get(start..end)?;
        self.0 = &data[end..];
        Some(Element { tag, content, whole: &data[..end] })
    }

    pub fn expect(&mut self, tag: u8) -> Option<&'a [u8]> {
        let element = self.next()?;
        (element.tag == tag).then_some(element.content)
    }

    pub fn sequence(&mut self) -> Option<Der<'a>> {
        self.expect(SEQUENCE).map(Der)
    }

    pub fn peek_tag(&self) -> Option<u8> {
        self.0.first().copied()
    }
}

/// The parts of an X.509 certificate that name its key.
pub struct Certificate<'a> {
    pub serial: &'a [u8],
    pub issuer: &'a [u8],
    pub key: &'a [u8],
}

impl<'a> Certificate<'a> {
    pub fn parse(der: &'a [u8]) -> Option<Self> {
        let mut outer = Der(der);
        let mut body = outer.sequence()?.sequence()?;
        if !outer.0.is_empty() {
            return None;
        }
        if body.peek_tag() == Some(0xa0) {
            body.next()?;
        }
        let serial = body.expect(INTEGER)?;
        body.sequence()?;
        let issuer = body.next()?.whole;
        body.sequence()?;
        body.next()?;
        Some(Certificate { serial, issuer, key: body.next()?.whole })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Hash {
    /// Only the block of an old JAR signature can use it.
    Md5,
    Sha1,
    Sha256,
    Sha384,
    Sha512,
}

impl Hash {
    pub fn of(self, parts: &[&[u8]]) -> Vec<u8> {
        fn digest<D: Digest>(parts: &[&[u8]]) -> Vec<u8> {
            let mut hash = D::new();
            parts.iter().for_each(|part| hash.update(part));
            hash.finalize().to_vec()
        }
        match self {
            Hash::Md5 => digest::<Md5>(parts),
            Hash::Sha1 => digest::<Sha1>(parts),
            Hash::Sha256 => digest::<Sha256>(parts),
            Hash::Sha384 => digest::<Sha384>(parts),
            Hash::Sha512 => digest::<Sha512>(parts),
        }
    }

    pub fn from_oid(oid: &[u8]) -> Option<Hash> {
        match oid {
            [0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 2, 5] => Some(Hash::Md5),
            [0x2b, 14, 3, 2, 26] => Some(Hash::Sha1),
            [0x60, 0x86, 0x48, 1, 0x65, 3, 4, 2, 1] => Some(Hash::Sha256),
            [0x60, 0x86, 0x48, 1, 0x65, 3, 4, 2, 2] => Some(Hash::Sha384),
            [0x60, 0x86, 0x48, 1, 0x65, 3, 4, 2, 3] => Some(Hash::Sha512),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Padding {
    Pkcs1,
    Pss,
    Ecdsa,
}

pub enum PublicKey {
    Rsa(Box<rsa::PublicKey>),
    P256(p256::ecdsa::VerifyingKey),
    P384(p384::ecdsa::VerifyingKey),
    P521(p521::ecdsa::VerifyingKey),
}

impl PublicKey {
    /// Reads the SubjectPublicKeyInfo of a certificate.
    pub fn parse(spki: &[u8]) -> Result<PublicKey> {
        match Self::parse_spki(spki) {
            Some(key) => Ok(key),
            None => bad_signature("the key of the certificate is not supported"),
        }
    }

    fn parse_spki(spki: &[u8]) -> Option<PublicKey> {
        let mut spki = Der(spki).sequence()?;
        let mut algorithm = spki.sequence()?;
        let [0, key @ ..] = spki.expect(BITS)? else { return None };
        match algorithm.expect(OID)? {
            RSA => {
                let mut numbers = Der(key).sequence()?;
                let mut number = || {
                    let bytes = numbers.expect(INTEGER)?;
                    (bytes.len() <= 2049).then(|| BoxedUint::from_be_slice_vartime(bytes))
                };
                let (n, e) = (number()?, number()?);
                rsa::PublicKey::new_with_size_limits(n, e, 1024..=16384).ok().map(|key| PublicKey::Rsa(Box::new(key)))
            }
            EC => match algorithm.expect(OID)? {
                P256 => p256::ecdsa::VerifyingKey::from_sec1_bytes(key).ok().map(PublicKey::P256),
                P384 => p384::ecdsa::VerifyingKey::from_sec1_bytes(key).ok().map(PublicKey::P384),
                P521 => p521::ecdsa::VerifyingKey::from_sec1_bytes(key).ok().map(PublicKey::P521),
                _ => None,
            },
            _ => None,
        }
    }

    pub fn verify(&self, hash: Hash, padding: Padding, message: &[u8], signature: &[u8]) -> bool {
        let digest = hash.of(&[message]);
        match (self, padding) {
            (PublicKey::Rsa(key), Padding::Pkcs1) => match hash {
                Hash::Md5 => key.pkcs1v15_verify_prehash::<Md5>(&digest, signature),
                Hash::Sha1 => key.pkcs1v15_verify_prehash::<Sha1>(&digest, signature),
                Hash::Sha256 => key.pkcs1v15_verify_prehash::<Sha256>(&digest, signature),
                Hash::Sha384 => key.pkcs1v15_verify_prehash::<Sha384>(&digest, signature),
                Hash::Sha512 => key.pkcs1v15_verify_prehash::<Sha512>(&digest, signature),
            }
            .is_ok(),
            (PublicKey::Rsa(key), Padding::Pss) => match hash {
                Hash::Sha256 => key.pss_verify_prehash::<Sha256>(&digest, signature).is_ok(),
                Hash::Sha512 => key.pss_verify_prehash::<Sha512>(&digest, signature).is_ok(),
                _ => false,
            },
            (PublicKey::P256(key), Padding::Ecdsa) => {
                p256::ecdsa::Signature::from_der(signature).is_ok_and(|s| key.verify_prehash(&digest, &s).is_ok())
            }
            (PublicKey::P384(key), Padding::Ecdsa) => {
                p384::ecdsa::Signature::from_der(signature).is_ok_and(|s| key.verify_prehash(&digest, &s).is_ok())
            }
            (PublicKey::P521(key), Padding::Ecdsa) => {
                p521::ecdsa::Signature::from_der(signature).is_ok_and(|s| key.verify_prehash(&digest, &s).is_ok())
            }
            _ => false,
        }
    }
}
