//! Writes the APK as `nix/tools/repack-apk.py` does: without native libraries, and with the dex files and resources.arsc
//! stored and aligned to 4 bytes, so that ART maps them from the file.
use crate::error::{Error, Result};
use crate::zip::{DEFLATED, Entry, FLAG_UTF8, STORED, Zip};
use std::io::{self, Write};

const ALIGN: u64 = 4;

/// The fields that a local header and a central record share.
pub struct Header<'a> {
    pub name: &'a str,
    pub flags: u16,
    pub method: u16,
    pub time: u16,
    pub date: u16,
    pub crc: u32,
    pub packed: u32,
    pub size: u32,
}

impl Header<'_> {
    fn common(&self, extra: usize) -> Vec<u8> {
        let mut data = Vec::with_capacity(26);
        for field in [20, self.flags, self.method, self.time, self.date] {
            data.extend_from_slice(&field.to_le_bytes());
        }
        for field in [self.crc, self.packed, self.size] {
            data.extend_from_slice(&field.to_le_bytes());
        }
        data.extend_from_slice(&(self.name.len() as u16).to_le_bytes());
        data.extend_from_slice(&(extra as u16).to_le_bytes());
        data
    }

    pub fn local(&self, padding: usize) -> Vec<u8> {
        [b"PK\x03\x04", &self.common(padding)[..], self.name.as_bytes(), &vec![0; padding]].concat()
    }

    pub fn central(&self, made_by: u16, attributes: u32, offset: u32) -> Vec<u8> {
        let mut data = [b"PK\x01\x02", &made_by.to_le_bytes()[..], &self.common(0)[..]].concat();
        data.extend_from_slice(&[0; 6]);
        data.extend_from_slice(&attributes.to_le_bytes());
        data.extend_from_slice(&offset.to_le_bytes());
        data.extend_from_slice(self.name.as_bytes());
        data
    }
}

pub fn end_record(count: usize, length: usize, offset: u64) -> Result<Vec<u8>> {
    let too_large = || Error::Limit("the package");
    let count = u16::try_from(count).map_err(|_| too_large())?.to_le_bytes();
    let length = u32::try_from(length).map_err(|_| too_large())?.to_le_bytes();
    let offset = offset32(offset)?.to_le_bytes();
    Ok([b"PK\x05\x06\0\0\0\0", &count[..], &count, &length, &offset, &[0, 0]].concat())
}

pub fn offset32(offset: u64) -> Result<u32> {
    u32::try_from(offset).map_err(|_| Error::Limit("the package"))
}

/// Dalvik maps `classes.dex`, `classes2.dex` and so on, and the resources.
fn is_mapped(name: &str) -> bool {
    let number = name.strip_prefix("classes").and_then(|rest| rest.strip_suffix(".dex"));
    name == "resources.arsc" || number.is_some_and(|number| number.bytes().all(|c| c.is_ascii_digit()))
}

struct Counted<W> {
    inner: W,
    count: u64,
}

impl<W: Write> Write for Counted<W> {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        let count = self.inner.write(data)?;
        self.count += count as u64;
        Ok(count)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.inner.flush()
    }
}

pub fn repack(zip: &Zip, output: impl Write) -> Result<()> {
    let mut output = Counted { inner: output, count: 0 };
    let mut directory = Vec::new();
    let mut count = 0;
    for entry in zip.entries.iter().filter(|entry| !entry.name.starts_with("lib/")) {
        let offset = output.count;
        let unpack = is_mapped(&entry.name);
        let header = header(entry, unpack);
        let padding = if unpack { (offset + 30 + entry.name.len() as u64).wrapping_neg() % ALIGN } else { 0 };
        output.write_all(&header.local(padding as usize))?;
        if unpack {
            io::copy(&mut zip.content(entry), &mut output)?;
        } else {
            io::copy(&mut zip.raw(entry), &mut output)?;
        }
        directory.extend(header.central(entry.made_by, entry.attributes, offset32(offset)?));
        count += 1;
    }
    let offset = output.count;
    output.write_all(&directory)?;
    output.write_all(&end_record(count, directory.len(), offset)?)?;
    Ok(())
}

fn header(entry: &Entry, unpack: bool) -> Header<'_> {
    Header {
        name: &entry.name,
        flags: entry.flags & FLAG_UTF8,
        method: if unpack || entry.method == STORED { STORED } else { DEFLATED },
        time: entry.time,
        date: entry.date,
        crc: entry.crc,
        packed: if unpack { entry.size } else { entry.packed },
        size: entry.size,
    }
}
