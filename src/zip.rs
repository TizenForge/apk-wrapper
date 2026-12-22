use crate::bytes::{u16_at, u32_at};
use crate::error::{DamagedEntry, Error, Result, damaged};
use flate2::Crc;
use flate2::read::DeflateDecoder;
use std::collections::HashSet;
use std::fs::File;
use std::io::{self, Read};
use std::os::unix::fs::FileExt;

pub const STORED: u16 = 0;
pub const DEFLATED: u16 = 8;
pub const FLAG_DESCRIPTOR: u16 = 1 << 3;
pub const FLAG_UTF8: u16 = 1 << 11;
const FLAG_ENCRYPTED: u16 = 1;

/// The largest sizes that `Apk` accepts. All sizes are in bytes.
#[derive(Debug, Clone)]
pub struct Limits {
    pub apk_size: u64,
    pub entries: usize,
    /// The unpacked size of one entry.
    pub entry_size: u64,
    /// The unpacked size of all entries together.
    pub unpacked_size: u64,
}

impl Default for Limits {
    fn default() -> Self {
        Limits { apk_size: 512 << 20, entries: 65535, entry_size: 512 << 20, unpacked_size: 1 << 30 }
    }
}

#[derive(Debug, Clone)]
pub struct Entry {
    pub name: String,
    pub made_by: u16,
    pub flags: u16,
    pub method: u16,
    pub time: u16,
    pub date: u16,
    pub crc: u32,
    pub packed: u32,
    pub size: u32,
    pub attributes: u32,
    header: u32,
    data: u64,
}

impl Entry {
    pub fn is_folder(&self) -> bool {
        self.name.ends_with('/')
    }
}

pub struct Zip {
    pub file: File,
    pub entries: Vec<Entry>,
    /// The offset of the central directory.
    pub directory: u64,
    /// The offset of the end record.
    pub end: u64,
    pub end_record: Vec<u8>,
}

fn safe_name(name: &str) -> bool {
    let path = name.strip_suffix('/').unwrap_or(name);
    !path.is_empty()
        && !path.starts_with('/')
        && !path.contains(|c: char| c.is_control() || c == '\\')
        && path.split('/').all(|part| !matches!(part, "." | ".."))
}

impl Zip {
    pub fn open(file: File, limits: &Limits) -> Result<Zip> {
        let size = file.metadata()?.len();
        if size > limits.apk_size || size > u64::from(u32::MAX) {
            return Err(Error::Limit("the file"));
        }
        let (end, end_record) = find_end(&file, size)?;
        let field16 = |at| u16_at(&end_record, at).unwrap();
        let field32 = |at| u32_at(&end_record, at).unwrap();
        let (count, length, directory) = (field16(10), u64::from(field32(12)), u64::from(field32(16)));
        if field16(4) != 0 || field16(6) != 0 || field16(8) != count {
            return damaged("the archive has more than one part");
        }
        if directory + length != end {
            return damaged("the central directory does not end at the end record");
        }
        if usize::from(count) > limits.entries {
            return Err(Error::Limit("the number of files"));
        }
        let mut records = vec![0; length as usize];
        file.read_exact_at(&mut records, directory)?;
        let mut entries = Vec::with_capacity(count.into());
        let mut names = HashSet::new();
        let mut at = 0;
        let mut unpacked = 0;
        for _ in 0..count {
            let Some(entry) = central_record(&records, &mut at) else { return damaged("the central directory is not complete") };
            let entry = entry?;
            if !names.insert(entry.name.clone()) {
                return damaged(format!("two files have the name {:?}", entry.name));
            }
            unpacked += u64::from(entry.size);
            if u64::from(entry.size) > limits.entry_size {
                return Err(Error::Limit("the size of one unpacked file"));
            }
            if unpacked > limits.unpacked_size {
                return Err(Error::Limit("the size of all unpacked files"));
            }
            entries.push(entry);
        }
        if at != records.len() {
            return damaged("the central directory has more data than files");
        }
        for entry in &mut entries {
            entry.data = local_header(&file, entry, directory)?;
        }
        let mut spans: Vec<_> = entries.iter().map(|e| (u64::from(e.header), e.data + u64::from(e.packed))).collect();
        spans.sort_unstable();
        if spans.windows(2).any(|pair| pair[0].1 > pair[1].0) {
            return damaged("two files use the same data");
        }
        Ok(Zip { file, entries, directory, end, end_record })
    }

    pub fn find(&self, name: &str) -> Option<&Entry> {
        self.entries.iter().find(|entry| entry.name == name)
    }

    /// The packed bytes of an entry.
    pub fn raw(&self, entry: &Entry) -> Section<'_> {
        Section { file: &self.file, at: entry.data, end: entry.data + u64::from(entry.packed) }
    }

    /// The content of an entry. The reader gives an error if the size or the checksum is wrong.
    pub fn content(&self, entry: &Entry) -> Content<'_> {
        let source = match entry.method {
            STORED => Source::Stored(self.raw(entry)),
            _ => Source::Deflated(DeflateDecoder::new(self.raw(entry))),
        };
        Content { source, crc: Crc::new(), wanted: entry.crc, left: entry.size.into(), name: entry.name.clone() }
    }

    pub fn read(&self, entry: &Entry, limit: u32) -> Result<Vec<u8>> {
        if entry.size > limit {
            return Err(Error::Limit("a file that describes the app"));
        }
        let mut data = Vec::new();
        self.content(entry).read_to_end(&mut data)?;
        Ok(data)
    }
}

fn find_end(file: &File, size: u64) -> Result<(u64, Vec<u8>)> {
    let length = size.min(22 + 65535);
    let mut tail = vec![0; length as usize];
    file.read_exact_at(&mut tail, size - length)?;
    for at in (0..(tail.len() + 1).saturating_sub(22)).rev() {
        let comment = tail.len() - at - 22;
        if tail[at..].starts_with(b"PK\x05\x06") && u16_at(&tail, at + 20).map(usize::from) == Some(comment) {
            return Ok((size - length + at as u64, tail.split_off(at)));
        }
    }
    damaged("it is not a ZIP archive")
}

fn central_record(records: &[u8], at: &mut usize) -> Option<Result<Entry>> {
    let record = records.get(*at..)?;
    if !record.starts_with(b"PK\x01\x02") {
        return None;
    }
    let [name, extra, comment] = [28, 30, 32].map(|field| u16_at(record, field).map(usize::from));
    let (name, rest) = (name?, extra? + comment?);
    let bytes = record.get(46..46 + name)?;
    record.get(..46 + name + rest)?;
    *at += 46 + name + rest;
    let name = match std::str::from_utf8(bytes) {
        Ok(name) if safe_name(name) => name.to_owned(),
        _ => return Some(damaged(format!("the file name {:?} is not safe", String::from_utf8_lossy(bytes)))),
    };
    let entry = Entry {
        made_by: u16_at(record, 4)?,
        flags: u16_at(record, 8)?,
        method: u16_at(record, 10)?,
        time: u16_at(record, 12)?,
        date: u16_at(record, 14)?,
        crc: u32_at(record, 16)?,
        packed: u32_at(record, 20)?,
        size: u32_at(record, 24)?,
        attributes: u32_at(record, 38)?,
        header: u32_at(record, 42)?,
        data: 0,
        name,
    };
    Some(if entry.flags & FLAG_ENCRYPTED != 0 {
        Err(Error::Unsupported(format!("{:?} is encrypted", entry.name)))
    } else if entry.method != STORED && entry.method != DEFLATED {
        Err(Error::Unsupported(format!("{:?} has the compression method {}", entry.name, entry.method)))
    } else if (entry.method == STORED && entry.packed != entry.size) || (entry.is_folder() && entry.size != 0) {
        damaged(format!("the size of {:?} is wrong", entry.name))
    } else {
        Ok(entry)
    })
}

/// Compares the local header with the central directory and gives the offset of the data.
fn local_header(file: &File, entry: &Entry, directory: u64) -> Result<u64> {
    let wrong = || Error::Damaged(format!("the two headers of {:?} are different", entry.name));
    let start = u64::from(entry.header);
    let mut header = vec![0; 30 + entry.name.len()];
    if start + header.len() as u64 > directory {
        return Err(wrong());
    }
    file.read_exact_at(&mut header, start)?;
    let field16 = |at| u16_at(&header, at).unwrap();
    let field32 = |at| u32_at(&header, at).unwrap();
    let same = header.starts_with(b"PK\x03\x04")
        && field16(8) == entry.method
        && usize::from(field16(26)) == entry.name.len()
        && &header[30..] == entry.name.as_bytes()
        && (field16(6) & FLAG_DESCRIPTOR != 0 || (field32(14), field32(18), field32(22)) == (entry.crc, entry.packed, entry.size));
    let data = start + header.len() as u64 + u64::from(field16(28));
    if !same || data + u64::from(entry.packed) > directory {
        return Err(wrong());
    }
    Ok(data)
}

/// A part of the file, which reads without a shared position.
pub struct Section<'a> {
    pub file: &'a File,
    pub at: u64,
    pub end: u64,
}

impl Read for Section<'_> {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        let length = (self.end - self.at).min(buffer.len() as u64) as usize;
        if length == 0 {
            return Ok(0);
        }
        let count = self.file.read_at(&mut buffer[..length], self.at)?;
        if count == 0 {
            return Err(io::ErrorKind::UnexpectedEof.into());
        }
        self.at += count as u64;
        Ok(count)
    }
}

enum Source<'a> {
    Stored(Section<'a>),
    Deflated(DeflateDecoder<Section<'a>>),
}

pub struct Content<'a> {
    source: Source<'a>,
    crc: Crc,
    wanted: u32,
    left: u64,
    name: String,
}

impl Content<'_> {
    fn wrong(&self) -> io::Error {
        io::Error::new(io::ErrorKind::InvalidData, DamagedEntry(format!("the content of {:?} is wrong", self.name)))
    }
}

impl Read for Content<'_> {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        if buffer.is_empty() {
            return Ok(0);
        }
        let count = match &mut self.source {
            Source::Stored(section) => section.read(buffer)?,
            Source::Deflated(decoder) => match decoder.read(buffer) {
                Err(e) if matches!(e.kind(), io::ErrorKind::InvalidInput | io::ErrorKind::InvalidData | io::ErrorKind::UnexpectedEof) => {
                    return Err(self.wrong());
                }
                other => other?,
            },
        };
        self.crc.update(&buffer[..count]);
        if count as u64 > self.left || (count == 0 && (self.left != 0 || self.crc.sum() != self.wanted)) {
            return Err(self.wrong());
        }
        self.left -= count as u64;
        Ok(count)
    }
}
