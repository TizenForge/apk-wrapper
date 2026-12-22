//! The lookup of a resource in resources.arsc.
use crate::axml::{Chunk, Chunks, STRING_POOL, Strings, Value, read_chunk, value};
use crate::bytes::{u16_at, u32_at};

const TABLE: u16 = 0x0002;
const PACKAGE: u16 = 0x0200;
const TYPE: u16 = 0x0201;
const SDK: u16 = 31;
const MAX_REFERENCES: usize = 8;
const MAX_VALUES: usize = 512;

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Config {
    pub any_language: bool,
    pub density: u16,
    sdk: u16,
}

pub struct Table<'a> {
    strings: Strings<'a>,
    packages: Vec<Chunk<'a>>,
}

impl<'a> Table<'a> {
    pub fn parse(data: &'a [u8]) -> Option<Self> {
        let root = read_chunk(data)?;
        if root.kind != TABLE {
            return None;
        }
        let (mut strings, mut packages) = (None, Vec::new());
        for chunk in Chunks(&root.data[root.header..]) {
            let chunk = chunk?;
            match chunk.kind {
                STRING_POOL if strings.is_none() => strings = Some(Strings::parse(chunk)?),
                PACKAGE => packages.push(chunk),
                _ => {}
            }
        }
        Some(Table { strings: strings?, packages })
    }

    /// All values of a resource for this Android version, after the references.
    pub fn values(&self, id: u32) -> Vec<(Config, Value)> {
        let mut result = Vec::new();
        let mut ids = vec![id];
        for _ in 0..MAX_REFERENCES {
            for (config, value) in std::mem::take(&mut ids).into_iter().flat_map(|id| self.direct_values(id)) {
                match value {
                    Value::Reference(next) if !ids.contains(&next) => ids.push(next),
                    Value::Reference(_) => {}
                    value if result.len() < MAX_VALUES => result.push((config, value)),
                    _ => {}
                }
            }
        }
        result
    }

    fn direct_values(&self, id: u32) -> Vec<(Config, Value)> {
        let packages = self.packages.iter().filter(|package| u32_at(package.data, 8) == Some(id >> 24));
        let chunks = packages.flat_map(|package| Chunks(&package.data[package.header..])).flatten();
        let types = chunks.filter(|chunk| chunk.kind == TYPE && chunk.data.get(8) == Some(&((id >> 16) as u8)));
        types.filter_map(|chunk| self.type_value(chunk, id as u16)).filter(|(config, _)| config.sdk <= SDK).take(MAX_VALUES).collect()
    }

    fn type_value(&self, chunk: Chunk, index: u16) -> Option<(Config, Value)> {
        const SPARSE: u8 = 1;
        const SHORT_OFFSETS: u8 = 2;
        let data = chunk.data;
        let (flags, count, start) = (*data.get(9)?, u32_at(data, 12)? as usize, u32_at(data, 16)? as usize);
        let config = data.get(20..chunk.header)?;
        let config = Config { any_language: u16_at(config, 8)? == 0, density: u16_at(config, 14)?, sdk: u16_at(config, 24).unwrap_or(0) };
        let offsets = &data[chunk.header..];
        let index = usize::from(index);
        let offset = if flags & SPARSE != 0 {
            let found = offsets.as_chunks::<4>().0.iter().take(count).find(|item| u16_at(&item[..], 0) == Some(index as u16))?;
            usize::from(u16_at(found, 2)?) * 4
        } else if index >= count {
            return None;
        } else if flags & SHORT_OFFSETS != 0 {
            match u16_at(offsets, index * 2)? {
                u16::MAX => return None,
                offset => usize::from(offset) * 4,
            }
        } else {
            match u32_at(offsets, index * 4)? {
                u32::MAX => return None,
                offset => offset as usize,
            }
        };
        let entry = data.get(start.checked_add(offset)?..)?;
        let (size, flags) = (usize::from(u16_at(entry, 0)?), u16_at(entry, 2)?);
        if flags & 8 != 0 {
            // A compact entry has the type in its flags and the number in place of the key.
            let number = u32_at(entry, 4)?;
            let mut inline = [8, 0, 0, (flags >> 8) as u8, 0, 0, 0, 0];
            inline[4..].copy_from_slice(&number.to_le_bytes());
            return Some((config, value(&inline, &self.strings)?));
        }
        if flags & 1 != 0 {
            return None;
        }
        Some((config, value(entry.get(size..)?.get(..8)?, &self.strings)?))
    }
}
