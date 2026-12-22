//! The binary XML of AndroidManifest.xml, and the string pool that it shares with resources.arsc.
use crate::bytes::{u16_at, u32_at};

pub const STRING_POOL: u16 = 0x0001;
const XML: u16 = 0x0003;
const START_ELEMENT: u16 = 0x0102;
const END_ELEMENT: u16 = 0x0103;
const RESOURCE_MAP: u16 = 0x0180;
/// Many elements can name the same string, so these limits bound the memory.
const MAX_STRING: usize = 32 << 10;
const MAX_ATTRIBUTES: usize = 256;
/// An app has one element for each permission and feature, and these elements have few attributes.
const MAX_ALL_ATTRIBUTES: usize = 16 * MAX_ATTRIBUTES;
const MAX_ELEMENTS: usize = 1024;

#[derive(Clone, Copy)]
pub struct Chunk<'a> {
    pub kind: u16,
    pub header: usize,
    pub data: &'a [u8],
}

/// The chunks in a slice. A wrong size ends the list with an error.
pub struct Chunks<'a>(pub &'a [u8]);

impl<'a> Iterator for Chunks<'a> {
    type Item = Option<Chunk<'a>>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.0.is_empty() {
            return None;
        }
        let chunk = read_chunk(self.0);
        self.0 = chunk.map_or(&[], |chunk| &self.0[chunk.data.len()..]);
        Some(chunk)
    }
}

pub fn read_chunk(data: &[u8]) -> Option<Chunk<'_>> {
    let (kind, header, size) = (u16_at(data, 0)?, usize::from(u16_at(data, 2)?), u32_at(data, 4)? as usize);
    if header < 8 || size < header {
        return None;
    }
    Some(Chunk { kind, header, data: data.get(..size)? })
}

#[derive(Clone, Copy)]
pub struct Strings<'a> {
    data: &'a [u8],
    header: usize,
    count: usize,
    start: usize,
    utf8: bool,
}

impl<'a> Strings<'a> {
    pub fn parse(chunk: Chunk<'a>) -> Option<Self> {
        let field = |at| u32_at(chunk.data, at);
        Some(Strings {
            data: chunk.data,
            header: chunk.header,
            count: field(8)? as usize,
            utf8: field(16)? & 0x100 != 0,
            start: field(20)? as usize,
        })
    }

    pub fn get(&self, index: u32) -> Option<String> {
        let index = index as usize;
        if index >= self.count {
            return None;
        }
        let offset = u32_at(self.data, self.header.checked_add(index.checked_mul(4)?)?)? as usize;
        let text = self.data.get(self.start.checked_add(offset)?..)?;
        if self.utf8 {
            let (_, text) = short_length(text)?;
            let (length, text) = short_length(text)?;
            if length > MAX_STRING {
                return None;
            }
            Some(String::from_utf8_lossy(text.get(..length)?).into_owned())
        } else {
            let first = usize::from(u16_at(text, 0)?);
            let (length, start): (usize, usize) =
                if first & 0x8000 != 0 { ((first & 0x7fff) << 16 | usize::from(u16_at(text, 2)?), 4) } else { (first, 2) };
            if length > MAX_STRING {
                return None;
            }
            let units = text.get(start..start.checked_add(length.checked_mul(2)?)?)?;
            let units: Vec<u16> = units.as_chunks().0.iter().map(|unit| u16::from_le_bytes(*unit)).collect();
            Some(String::from_utf16_lossy(&units))
        }
    }
}

fn short_length(text: &[u8]) -> Option<(usize, &[u8])> {
    let first = usize::from(*text.first()?);
    if first & 0x80 != 0 { Some(((first & 0x7f) << 8 | usize::from(*text.get(1)?), &text[2..])) } else { Some((first, &text[1..])) }
}

#[derive(Debug, Clone, PartialEq)]
pub enum Value {
    Reference(u32),
    Text(String),
    Number(u32),
    Other,
}

/// Reads a `Res_value`.
pub fn value(data: &[u8], strings: &Strings) -> Option<Value> {
    let number = u32_at(data, 4)?;
    Some(match data[3] {
        0x01 => Value::Reference(number),
        0x03 => Value::Text(strings.get(number)?),
        0x10..=0x12 => Value::Number(number),
        _ => Value::Other,
    })
}

pub struct Attribute {
    /// The resource number of an attribute of Android, or 0.
    pub id: u32,
    pub name: String,
    pub value: Value,
}

pub struct Element {
    pub depth: usize,
    pub name: String,
    pub attributes: Vec<Attribute>,
}

/// The start of each element at the top and one level below it that has one of the names, in the order of the file.
pub fn elements(data: &[u8], names: &[&str]) -> Option<Vec<Element>> {
    let mut result = Vec::new();
    let mut all_attributes = 0;
    visit(
        data,
        1,
        |_, name| names.contains(&name),
        |element| {
            all_attributes += element.attributes.len();
            result.push(element);
            result.len() <= MAX_ELEMENTS && all_attributes <= MAX_ALL_ATTRIBUTES
        },
    )?;
    Some(result)
}

/// Gives `found` the start of each element up to `max_depth` that `wanted` accepts, in the order of the file. None when the
/// file is not valid or when `found` returns false.
pub fn visit(data: &[u8], max_depth: usize, wanted: impl Fn(usize, &str) -> bool, mut found: impl FnMut(Element) -> bool) -> Option<()> {
    let root = read_chunk(data)?;
    if root.kind != XML {
        return None;
    }
    let mut strings = None;
    let mut ids: &[u8] = &[];
    let mut depth = 0;
    for chunk in Chunks(&root.data[root.header..]) {
        let chunk = chunk?;
        match chunk.kind {
            STRING_POOL if strings.is_none() => strings = Some(Strings::parse(chunk)?),
            RESOURCE_MAP => ids = &chunk.data[chunk.header..],
            START_ELEMENT => {
                if depth <= max_depth {
                    let (body, strings) = (&chunk.data[chunk.header..], strings.as_ref()?);
                    let name = strings.get(u32_at(body, 4)?)?;
                    if wanted(depth, &name) && !found(element(body, name, depth, strings, ids)?) {
                        return None;
                    }
                }
                depth += 1;
            }
            END_ELEMENT => depth = depth.checked_sub(1)?,
            _ => {}
        }
    }
    Some(())
}

fn element(body: &[u8], name: String, depth: usize, strings: &Strings, ids: &[u8]) -> Option<Element> {
    let [start, size, count] = [8, 10, 12].map(|at| u16_at(body, at).map(usize::from));
    let (start, size, count) = (start?, size?, count?);
    if size < 20 || count > MAX_ATTRIBUTES {
        return None;
    }
    let attributes = (0..count).map(|index| {
        let data = body.get(start + index * size..)?.get(..size)?;
        let name = u32_at(data, 4)?;
        let id = u32_at(ids, (name as usize).checked_mul(4)?).unwrap_or(0);
        Some(Attribute { id, name: strings.get(name)?, value: value(&data[12..], strings)? })
    });
    Some(Element { depth, name, attributes: attributes.collect::<Option<_>>()? })
}
