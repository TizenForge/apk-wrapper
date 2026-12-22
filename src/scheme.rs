//! The APK Signature Schemes v2 and v3, as Android 12 (API level 31) verifies them.
use crate::bytes::{Cursor, u64_at};
use crate::crypto::{Certificate, Hash, Padding, PublicKey};
use crate::error::{Error, Result, bad_signature, damaged};
use crate::parallel;
use crate::rules::{LineageEntry, Scheme, Signers};
use crate::zip::Zip;
use std::os::unix::fs::FileExt;
use std::sync::Mutex;

const SDK: u32 = 31;
const V2: u32 = 0x7109871a;
const V3: u32 = 0xf05368c0;
const STRIPPING_PROTECTION: u32 = 0xbeeff00d;
const PROOF_OF_ROTATION: u32 = 0x3ba06f8c;
const MAX_BLOCK: u64 = 16 << 20;
const MAX_SIGNERS: usize = 10;
const MAX_LINEAGE: usize = 64;
const CHUNK: u64 = 1 << 20;

pub struct SigningBlock {
    start: u64,
    data: Vec<u8>,
}

impl SigningBlock {
    pub fn read(zip: &Zip) -> Result<Option<SigningBlock>> {
        if zip.directory < 32 {
            return Ok(None);
        }
        let mut footer = [0; 24];
        zip.file.read_exact_at(&mut footer, zip.directory - 24)?;
        if &footer[8..] != b"APK Sig Block 42" {
            return Ok(None);
        }
        let size = u64_at(&footer, 0).unwrap();
        if size > MAX_BLOCK {
            return Err(Error::Limit("the signing block"));
        }
        if size < 24 || size + 8 > zip.directory {
            return damaged("the size of the signing block is wrong");
        }
        let start = zip.directory - size - 8;
        let mut data = vec![0; size as usize - 16];
        zip.file.read_exact_at(&mut data, start)?;
        if u64_at(&data, 0) != Some(size) {
            return damaged("the signing block has two sizes");
        }
        data.drain(..8);
        Ok(Some(SigningBlock { start, data }))
    }

    fn find(&self, wanted: u32) -> Result<Option<Cursor<'_>>> {
        let mut pairs = Cursor(&self.data);
        let mut found = None;
        while !pairs.is_empty() {
            let length = usize::try_from(pairs.u64()?).unwrap_or(usize::MAX);
            let mut pair = Cursor(pairs.take(length)?);
            if pair.u32()? == wanted && found.replace(pair).is_some() {
                return damaged("the signing block has a scheme two times");
            }
        }
        Ok(found)
    }

    /// Verifies the scheme v3, or v2 if v3 is absent. None tells that the block has neither.
    pub fn verify(&self, zip: &Zip) -> Result<Option<Signers>> {
        if let Some(block) = self.find(V3)? {
            return self.verify_v3(zip, block).map(Some);
        }
        match self.find(V2)? {
            Some(block) => self.verify_v2(zip, block).map(Some),
            None => Ok(None),
        }
    }

    fn verify_v2(&self, zip: &Zip, mut block: Cursor) -> Result<Signers> {
        let mut signers = block.block()?;
        let mut certificates = Vec::new();
        let mut digests = Vec::new();
        while !signers.is_empty() {
            let mut signer = signers.block()?;
            let signed = signer.block()?;
            let body = verify_signer(signed, signer.block()?, signer.block()?)?;
            let mut attributes = body.rest;
            let mut attributes = attributes.block()?;
            while !attributes.is_empty() {
                let mut attribute = attributes.block()?;
                if attribute.u32()? == STRIPPING_PROTECTION && attribute.u32()? == 3 {
                    return bad_signature("the signature of scheme v3 was removed");
                }
            }
            certificates.push(body.certificate);
            digests.push(body.digest);
            if certificates.len() > MAX_SIGNERS {
                return Err(Error::Limit("the number of signers"));
            }
        }
        if certificates.is_empty() {
            return bad_signature("there is no signer");
        }
        self.check_content(zip, &digests)?;
        Ok(Signers { scheme: Scheme::V2, certificates, lineage: Vec::new() })
    }

    fn verify_v3(&self, zip: &Zip, mut block: Cursor) -> Result<Signers> {
        let mut signers = block.block()?;
        let mut result = None;
        while !signers.is_empty() {
            let mut signer = signers.block()?;
            let signed = signer.block()?;
            let (min, max) = (signer.u32()?, signer.u32()?);
            let (signatures, key) = (signer.block()?, signer.block()?);
            if !(min..=max).contains(&SDK) {
                continue;
            }
            let mut body = verify_signer(signed, signatures, key)?;
            if (body.rest.u32()?, body.rest.u32()?) != (min, max) {
                return bad_signature("the signed Android versions are different");
            }
            let mut attributes = body.rest.block()?;
            let mut lineage = Vec::new();
            while !attributes.is_empty() {
                let mut attribute = attributes.block()?;
                if attribute.u32()? == PROOF_OF_ROTATION {
                    lineage = verify_lineage(attribute)?;
                    if lineage.last().is_none_or(|last: &LineageEntry| last.certificate != body.certificate) {
                        return bad_signature("the key rotation does not end at the signer");
                    }
                }
            }
            if result.replace((body.certificate, body.digest, lineage)).is_some() {
                return bad_signature("more than one signer is for this Android version");
            }
        }
        let Some((certificate, digest, lineage)) = result else {
            return bad_signature("no signer is for this Android version");
        };
        self.check_content(zip, &[digest])?;
        Ok(Signers { scheme: Scheme::V3, certificates: vec![certificate], lineage })
    }

    fn check_content(&self, zip: &Zip, digests: &[(Hash, Vec<u8>)]) -> Result<()> {
        for hash in [Hash::Sha256, Hash::Sha512] {
            let mut wanted = digests.iter().filter(|(kind, _)| *kind == hash).peekable();
            if wanted.peek().is_some() {
                let digest = self.content_digest(zip, hash)?;
                if wanted.any(|(_, wanted)| *wanted != digest) {
                    return bad_signature("the content of the APK was changed");
                }
            }
        }
        Ok(())
    }

    fn content_digest(&self, zip: &Zip, hash: Hash) -> Result<Vec<u8>> {
        // The end record counts as if the signing block were absent.
        let mut end_record = zip.end_record.clone();
        end_record[16..20].copy_from_slice(&(self.start as u32).to_le_bytes());
        let mut chunks = Vec::new();
        for (start, end) in [(0, self.start), (zip.directory, zip.end)] {
            chunks.extend((start..end).step_by(CHUNK as usize).map(|at| (at, (end - at).min(CHUNK) as usize)));
        }
        let chunk_digest = |data: &[u8]| hash.of(&[&[0xa5], &(data.len() as u32).to_le_bytes(), data]);
        let digests = Mutex::new(vec![Vec::new(); chunks.len()]);
        parallel::each(chunks.len(), |index| {
            let (at, length) = chunks[index];
            let mut data = vec![0; length];
            zip.file.read_exact_at(&mut data, at)?;
            let digest = chunk_digest(&data);
            digests.lock().unwrap()[index] = digest;
            Ok(())
        })?;
        let mut digests = digests.into_inner().unwrap();
        digests.push(chunk_digest(&end_record));
        Ok(hash.of(&[&[0x5a], &(digests.len() as u32).to_le_bytes(), &digests.concat()]))
    }
}

struct SignedBody<'a> {
    certificate: Vec<u8>,
    digest: (Hash, Vec<u8>),
    /// The signed data after the certificates.
    rest: Cursor<'a>,
}

fn algorithm(id: u32) -> Option<(Hash, Padding)> {
    match id {
        0x0101 => Some((Hash::Sha256, Padding::Pss)),
        0x0102 => Some((Hash::Sha512, Padding::Pss)),
        0x0103 => Some((Hash::Sha256, Padding::Pkcs1)),
        0x0104 => Some((Hash::Sha512, Padding::Pkcs1)),
        0x0201 => Some((Hash::Sha256, Padding::Ecdsa)),
        0x0202 => Some((Hash::Sha512, Padding::Ecdsa)),
        _ => None,
    }
}

fn verify_signer<'a>(signed: Cursor<'a>, mut signatures: Cursor, key: Cursor) -> Result<SignedBody<'a>> {
    let mut ids = Vec::new();
    let mut best: Option<(u32, Hash, Padding, &[u8])> = None;
    while !signatures.is_empty() {
        let mut signature = signatures.block()?;
        let (id, bytes) = (signature.u32()?, signature.block()?.0);
        ids.push(id);
        if let Some((hash, padding)) = algorithm(id)
            && best.is_none_or(|(_, other, ..)| other == Hash::Sha256 && hash == Hash::Sha512)
        {
            best = Some((id, hash, padding, bytes));
        }
    }
    let Some((id, hash, padding, signature)) = best else {
        return Err(Error::Unsupported("no signature has a supported algorithm".into()));
    };
    if !PublicKey::parse(key.0)?.verify(hash, padding, signed.0, signature) {
        return bad_signature("the signature does not match the key");
    }
    let mut rest = signed;
    let mut digests = rest.block()?;
    let mut digest_ids = Vec::new();
    let mut digest = None;
    while !digests.is_empty() {
        let mut item = digests.block()?;
        let digest_id = item.u32()?;
        digest_ids.push(digest_id);
        if digest_id == id {
            digest = Some(item.block()?.0.to_vec());
        }
    }
    let mut certificates = rest.block()?;
    let certificate = certificates.block()?.0;
    if Certificate::parse(certificate).is_none_or(|parsed| parsed.key != key.0) {
        return bad_signature("the certificate has another key");
    }
    match digest {
        Some(digest) if digest_ids == ids => Ok(SignedBody { certificate: certificate.to_vec(), digest: (hash, digest), rest }),
        _ => bad_signature("the algorithms of the digests and the signatures are different"),
    }
}

/// Each certificate signs the next one, from the oldest to the newest.
fn verify_lineage(mut proof: Cursor) -> Result<Vec<LineageEntry>> {
    if proof.u32()? != 1 {
        return Err(Error::Unsupported("the key rotation has an unknown version".into()));
    }
    let mut lineage: Vec<LineageEntry> = Vec::new();
    let mut last_algorithm = 0;
    while !proof.is_empty() {
        let mut level = proof.block()?;
        let signed = level.block()?;
        let (flags, next_algorithm) = (level.u32()?, level.u32()?);
        let signature = level.block()?;
        let mut body = signed;
        let certificate = body.block()?.0.to_vec();
        let signed_algorithm = body.u32()?;
        if let Some(last) = lineage.last() {
            let Some((hash, padding)) = algorithm(last_algorithm) else {
                return Err(Error::Unsupported("the key rotation has an unknown algorithm".into()));
            };
            let key = Certificate::parse(&last.certificate).map(|parsed| PublicKey::parse(parsed.key)).transpose()?;
            if signed_algorithm != last_algorithm || !key.is_some_and(|key| key.verify(hash, padding, signed.0, signature.0)) {
                return bad_signature("the key rotation is not valid");
            }
        }
        if lineage.iter().any(|entry| entry.certificate == certificate) {
            return bad_signature("the key rotation has a certificate two times");
        }
        if lineage.len() == MAX_LINEAGE {
            return Err(Error::Limit("the key rotation"));
        }
        lineage.push(LineageEntry { certificate, flags });
        last_algorithm = next_algorithm;
    }
    Ok(lineage)
}
