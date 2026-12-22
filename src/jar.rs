//! The JAR signature (scheme v1), as Android 12 verifies it for an APK without the schemes v2 and v3.
use crate::bytes::base64;
use crate::crypto::{Certificate, Der, Hash, OCTETS, OID, Padding, PublicKey, SET};
use crate::error::{Error, Result, bad_signature, damaged};
use crate::parallel;
use crate::rules::{Scheme, Signers};
use crate::zip::{Entry, Zip};
use md5::Md5;
use sha1::Sha1;
use sha2::{Digest, Sha256, Sha384, Sha512};
use std::collections::{HashMap, HashSet};
use std::io::Read;

const MANIFEST: &str = "META-INF/MANIFEST.MF";
const MAX_FILE: u32 = 32 << 20;
const MAX_SIGNERS: usize = 10;
const HASHES: [(Hash, &[&str]); 4] =
    [(Hash::Sha512, &["sha-512"]), (Hash::Sha384, &["sha-384"]), (Hash::Sha256, &["sha-256"]), (Hash::Sha1, &["sha1", "sha-1"])];

struct Section<'a> {
    attributes: HashMap<String, String>,
    raw: &'a [u8],
}

impl Section<'_> {
    /// The strongest digest with this end of its name, for example `-digest`.
    fn digest(&self, end: &str) -> Option<(Hash, &str)> {
        HASHES
            .iter()
            .find_map(|(hash, names)| names.iter().find_map(|name| Some((*hash, self.attributes.get(&format!("{name}{end}"))?.as_str()))))
    }
}

struct Manifest<'a> {
    main: Section<'a>,
    files: HashMap<String, Section<'a>>,
}

fn sections(data: &[u8]) -> Result<Vec<Section<'_>>> {
    let mut result = Vec::new();
    let (mut start, mut at) = (0, 0);
    let mut lines: Vec<Vec<u8>> = Vec::new();
    while at < data.len() {
        let length = data[at..].iter().position(|byte| *byte == b'\n').map_or(data.len() - at, |end| end + 1);
        let line = &data[at..at + length];
        let line = line.strip_suffix(b"\n").unwrap_or(line);
        let line = line.strip_suffix(b"\r").unwrap_or(line);
        at += length;
        match (line.first(), lines.last_mut()) {
            (Some(b' '), Some(last)) => last.extend_from_slice(&line[1..]),
            (Some(_), _) => lines.push(line.to_vec()),
            (None, _) => {}
        }
        if line.is_empty() || at == data.len() {
            if !lines.is_empty() {
                result.push(Section { attributes: attributes(&lines)?, raw: &data[start..at] });
                lines.clear();
            }
            start = at;
        }
    }
    Ok(result)
}

fn attributes(lines: &[Vec<u8>]) -> Result<HashMap<String, String>> {
    let mut result = HashMap::new();
    for line in lines {
        let pair = std::str::from_utf8(line).ok().and_then(|line| line.split_once(": "));
        let Some((name, value)) = pair else { return damaged("a line of the JAR signature is wrong") };
        if result.insert(name.to_ascii_lowercase(), value.to_owned()).is_some() {
            return damaged("the JAR signature has an attribute two times");
        }
    }
    Ok(result)
}

fn parse(data: &[u8]) -> Result<Manifest<'_>> {
    let mut all = sections(data)?.into_iter();
    let Some(main) = all.next() else { return damaged("a file of the JAR signature is empty") };
    let mut files = HashMap::new();
    for section in all {
        let Some(name) = section.attributes.get("name").cloned() else { return damaged("a part of the JAR signature has no name") };
        if files.insert(name, section).is_some() {
            return damaged("the JAR signature has a file two times");
        }
    }
    Ok(Manifest { main, files })
}

struct Signer {
    certificate: Vec<u8>,
    files: HashSet<String>,
}

pub fn verify(zip: &Zip) -> Result<Signers> {
    let Some(entry) = zip.find(MANIFEST) else { return bad_signature("the APK is not signed") };
    let manifest_data = zip.read(entry, MAX_FILE)?;
    let manifest = parse(&manifest_data)?;
    let mut signers = Vec::new();
    let files =
        zip.entries.iter().filter_map(|entry| Some((entry, entry.name.strip_suffix(".SF").filter(|base| is_signature_folder(base))?)));
    for (index, (entry, base)) in files.enumerate() {
        if index == MAX_SIGNERS {
            return Err(Error::Limit("the number of signers"));
        }
        let block = ["RSA", "EC", "DSA"].iter().find_map(|end| zip.find(&format!("{base}.{end}")));
        if let Some(block) = block {
            signers.push(verify_signer(zip, entry, block, &manifest_data, &manifest)?);
        }
    }
    if signers.is_empty() {
        return bad_signature("the APK is not signed");
    }
    let files: Vec<&Entry> = zip.entries.iter().filter(|e| !e.is_folder() && !e.name.starts_with("META-INF/")).collect();
    parallel::each(files.len(), |index| {
        let entry = files[index];
        if signers.iter().any(|signer| !signer.files.contains(&entry.name)) {
            return bad_signature(format!("not all signers signed {:?}", entry.name));
        }
        let Some((hash, wanted)) = manifest.files.get(&entry.name).and_then(|section| section.digest("-digest")) else {
            return bad_signature(format!("{:?} has no digest", entry.name));
        };
        if content_digest(zip, entry, hash)? != wanted {
            return bad_signature(format!("{:?} was changed", entry.name));
        }
        Ok(())
    })?;
    Ok(Signers { scheme: Scheme::V1, certificates: signers.into_iter().map(|signer| signer.certificate).collect(), lineage: Vec::new() })
}

fn is_signature_folder(base: &str) -> bool {
    base.strip_prefix("META-INF/").is_some_and(|name| !name.is_empty() && !name.contains('/'))
}

fn content_digest(zip: &Zip, entry: &Entry, hash: Hash) -> Result<String> {
    fn run<D: Digest>(mut content: impl Read) -> Result<String> {
        let mut hash = D::new();
        let mut buffer = vec![0; 64 << 10];
        loop {
            match content.read(&mut buffer)? {
                0 => return Ok(base64(&hash.finalize())),
                count => hash.update(&buffer[..count]),
            }
        }
    }
    let content = zip.content(entry);
    match hash {
        Hash::Md5 => run::<Md5>(content),
        Hash::Sha1 => run::<Sha1>(content),
        Hash::Sha256 => run::<Sha256>(content),
        Hash::Sha384 => run::<Sha384>(content),
        Hash::Sha512 => run::<Sha512>(content),
    }
}

fn verify_signer(zip: &Zip, file: &Entry, block: &Entry, manifest_data: &[u8], manifest: &Manifest) -> Result<Signer> {
    let data = zip.read(file, MAX_FILE)?;
    let certificate = verify_pkcs7(&zip.read(block, MAX_FILE)?, &data)?;
    let signed = parse(&data)?;
    if let Some(schemes) = signed.main.attributes.get("x-android-apk-signed")
        && schemes.split(',').any(|scheme| matches!(scheme.trim(), "2" | "3"))
    {
        return bad_signature("the signature of scheme v2 or v3 was removed");
    }
    let whole = signed.main.digest("-digest-manifest").is_some_and(|(hash, wanted)| base64(&hash.of(&[manifest_data])) == wanted);
    if !whole {
        for (name, section) in &signed.files {
            let same = section
                .digest("-digest")
                .zip(manifest.files.get(name))
                .is_some_and(|((hash, wanted), listed)| base64(&hash.of(&[listed.raw])) == wanted);
            if !same {
                return bad_signature(format!("the digest of {name:?} was changed"));
            }
        }
    }
    Ok(Signer { certificate, files: signed.files.into_keys().collect() })
}

/// Verifies a PKCS #7 block over `message` and gives the certificate of its signer.
fn verify_pkcs7(block: &[u8], message: &[u8]) -> Result<Vec<u8>> {
    let Some(signature) = parse_pkcs7(block) else { return damaged("the block of the JAR signature is wrong") };
    let Some(hash) = Hash::from_oid(signature.hash) else {
        return Err(Error::Unsupported("the JAR signature has an old digest algorithm".into()));
    };
    let Some(certificate) = signature.certificate else { return bad_signature("the JAR signature has no certificate") };
    let key = PublicKey::parse(certificate.1.key)?;
    let padding = if matches!(key, PublicKey::Rsa(_)) { Padding::Pkcs1 } else { Padding::Ecdsa };
    let valid = match signature.attributes {
        Some(attributes) => {
            message_digest(attributes).is_some_and(|digest| digest == hash.of(&[message])) && {
                // The signature is over the attributes as a SET, but the block has them with the tag [0].
                let mut signed = attributes.to_vec();
                signed[0] = SET;
                key.verify(hash, padding, &signed, signature.bytes)
            }
        }
        None => key.verify(hash, padding, message, signature.bytes),
    };
    if valid { Ok(certificate.0.to_vec()) } else { bad_signature("the JAR signature does not match the key") }
}

struct Pkcs7<'a> {
    certificate: Option<(&'a [u8], Certificate<'a>)>,
    hash: &'a [u8],
    attributes: Option<&'a [u8]>,
    bytes: &'a [u8],
}

fn parse_pkcs7(block: &[u8]) -> Option<Pkcs7<'_>> {
    const SIGNED_DATA: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 1, 7, 2];
    let mut info = Der(block).sequence()?;
    if info.expect(OID)? != SIGNED_DATA {
        return None;
    }
    let mut data = Der(info.expect(0xa0)?).sequence()?;
    data.next()?;
    data.expect(SET)?;
    data.sequence()?;
    let mut certificates = Der(data.expect(0xa0)?);
    if data.peek_tag() == Some(0xa1) {
        data.next()?;
    }
    let mut signers = Der(data.expect(SET)?);
    let mut signer = signers.sequence()?;
    if !signers.0.is_empty() {
        return None;
    }
    signer.next()?;
    let mut name = signer.sequence()?;
    let (issuer, serial) = (name.next()?.whole, name.next()?.content);
    let hash = signer.sequence()?.expect(OID)?;
    let attributes = if signer.peek_tag() == Some(0xa0) { Some(signer.next()?.whole) } else { None };
    signer.sequence()?;
    let bytes = signer.expect(OCTETS)?;
    let mut certificate = None;
    while let Some(element) = certificates.next() {
        certificate = certificate.or_else(|| {
            Certificate::parse(element.whole).filter(|c| c.issuer == issuer && c.serial == serial).map(|parsed| (element.whole, parsed))
        });
    }
    Some(Pkcs7 { certificate, hash, attributes, bytes })
}

fn message_digest(attributes: &[u8]) -> Option<&[u8]> {
    const MESSAGE_DIGEST: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 1, 9, 4];
    let mut attributes = Der(Der(attributes).next()?.content);
    while let Some(mut attribute) = attributes.sequence() {
        if attribute.expect(OID)? == MESSAGE_DIGEST {
            return Der(attribute.expect(SET)?).expect(OCTETS);
        }
    }
    None
}
