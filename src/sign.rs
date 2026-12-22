//! The signature files of a Tizen package, with the same bytes as `nix/sign/tizen_sign.py` of loader.
use crate::bytes::base64;
use crate::error::KeyError;
use crate::key::PackageKey;
use sha2::{Digest, Sha512};
use std::fmt::Write;

pub const AUTHOR_FILE: &str = "author-signature.xml";
pub const DISTRIBUTOR_FILE: &str = "signature1.xml";

pub enum Role {
    Author,
    Distributor,
}

/// The name of a file in the package and the SHA-512 of its content.
pub struct FileDigest {
    pub name: String,
    pub digest: Vec<u8>,
}

fn properties(id: &str, role: &str, namespace: &str) -> String {
    format!(
        "<Object{namespace} Id=\"prop\"><SignatureProperties xmlns:dsp=\"http://www.w3.org/2009/xmldsig-properties\">\
         <SignatureProperty Id=\"profile\" Target=\"#{id}\">\
         <dsp:Profile URI=\"http://www.w3.org/ns/widgets-digsig#profile\"></dsp:Profile></SignatureProperty>\
         <SignatureProperty Id=\"role\" Target=\"#{id}\">\
         <dsp:Role URI=\"http://www.w3.org/ns/widgets-digsig#{role}\"></dsp:Role></SignatureProperty>\
         <SignatureProperty Id=\"identifier\" Target=\"#{id}\"><dsp:Identifier></dsp:Identifier></SignatureProperty>\
         </SignatureProperties></Object>"
    )
}

fn uri(name: &str) -> String {
    let mut result = String::new();
    for byte in name.bytes() {
        if byte.is_ascii_alphanumeric() || b"/@._-+~".contains(&byte) {
            result.push(byte as char);
        } else {
            let _ = write!(result, "%{byte:02X}");
        }
    }
    result
}

fn reference(uri: &str, transforms: &str, digest: &[u8]) -> String {
    format!(
        "<Reference URI=\"{uri}\">{transforms}<DigestMethod Algorithm=\"http://www.w3.org/2001/04/xmlenc#sha512\"></DigestMethod>\
         <DigestValue>{}</DigestValue></Reference>",
        base64(digest)
    )
}

pub fn signature<'a>(
    files: impl IntoIterator<Item = &'a FileDigest>,
    role: Role,
    key: &dyn PackageKey,
) -> std::result::Result<String, KeyError> {
    const NAMESPACE: &str = " xmlns=\"http://www.w3.org/2000/09/xmldsig#\"";
    let (id, role) = match role {
        Role::Author => ("AuthorSignature", "role-author"),
        Role::Distributor => ("DistributorSignature", "role-distributor"),
    };
    let mut info = format!(
        "<SignedInfo{NAMESPACE}>\
         <CanonicalizationMethod Algorithm=\"http://www.w3.org/2001/10/xml-exc-c14n#\"></CanonicalizationMethod>\
         <SignatureMethod Algorithm=\"http://www.w3.org/2001/04/xmldsig-more#rsa-sha512\"></SignatureMethod>"
    );
    for file in files {
        info += &reference(&uri(&file.name), "", &file.digest);
    }
    let transforms = "<Transforms><Transform Algorithm=\"http://www.w3.org/2006/12/xml-c14n11\"></Transform></Transforms>";
    info += &reference("#prop", transforms, &Sha512::digest(properties(id, role, NAMESPACE)));
    info += "</SignedInfo>";
    let value = base64(&key.sign_sha512(info.as_bytes())?);
    if key.certificates().is_empty() {
        return Err(KeyError);
    }
    let mut certificates = String::new();
    for certificate in key.certificates().iter().take(2) {
        certificates += "<X509Certificate>\n";
        for line in base64(certificate).as_bytes().chunks(64) {
            certificates += std::str::from_utf8(line).unwrap();
            certificates.push('\n');
        }
        certificates += "</X509Certificate>";
    }
    Ok(format!(
        "<Signature Id=\"{id}\"{NAMESPACE}>{info}<SignatureValue>{value}</SignatureValue>\
         <KeyInfo><X509Data>{certificates}</X509Data></KeyInfo>{}</Signature>",
        properties(id, role, "")
    ))
}
