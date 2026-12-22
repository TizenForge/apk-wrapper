//! The launcher of the TV shows only PNG icons, but many apps have WebP icons.
use flate2::write::ZlibEncoder;
use flate2::{Compression, Crc};
use image_webp::WebPDecoder;
use std::io::{Cursor, Write};

const MAX_SIDE: u32 = 2048;
const MEMORY: usize = 32 << 20;

/// None if the data is not a valid WebP image or is too large.
pub fn to_png(data: &[u8]) -> Option<Vec<u8>> {
    let mut decoder = WebPDecoder::new(Cursor::new(data)).ok()?;
    let (width, height) = decoder.dimensions();
    if width > MAX_SIDE || height > MAX_SIDE {
        return None;
    }
    decoder.set_memory_limit(MEMORY);
    let (color_type, channels) = if decoder.has_alpha() { (6, 4) } else { (2, 3) };
    let mut pixels = vec![0; decoder.output_buffer_size()?];
    decoder.read_image(&mut pixels).ok()?;
    let mut rows = ZlibEncoder::new(Vec::new(), Compression::default());
    for row in pixels.chunks(width as usize * channels) {
        rows.write_all(&[0]).ok()?;
        rows.write_all(row).ok()?;
    }
    let header = [&width.to_be_bytes()[..], &height.to_be_bytes(), &[8, color_type, 0, 0, 0]].concat();
    let mut png = b"\x89PNG\r\n\x1a\n".to_vec();
    for (kind, data) in [(b"IHDR", header), (b"IDAT", rows.finish().ok()?), (b"IEND", Vec::new())] {
        let mut crc = Crc::new();
        crc.update(kind);
        crc.update(&data);
        for part in [&(data.len() as u32).to_be_bytes()[..], kind, &data, &crc.sum().to_be_bytes()] {
            png.extend_from_slice(part);
        }
    }
    Some(png)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Read;

    #[test]
    fn converts_and_survives_damage() {
        let folder = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/");
        for name in ["lossy.webp", "lossless.webp"] {
            let data = std::fs::read(format!("{folder}{name}")).unwrap();
            let png = to_png(&data).unwrap();
            assert_eq!(png[16..26], [0, 0, 0, 24, 0, 0, 0, 16, 8, 6], "{name}");
            if name == "lossless.webp" {
                let mut rows = Vec::new();
                flate2::read::ZlibDecoder::new(&png[41..]).read_to_end(&mut rows).unwrap();
                let pixel = |x: u8, y: u8| [x * 10, y * 15, (u32::from(x) * u32::from(y)) as u8, 255 - x * 8];
                let wanted: Vec<u8> = (0..16).flat_map(|y| std::iter::once(0).chain((0..24).flat_map(move |x| pixel(x, y)))).collect();
                assert_eq!(rows, wanted);
            }
            for at in 0..data.len() {
                to_png(&data[..at]);
                for change in [0x01, 0x80, 0xff] {
                    let mut changed = data.clone();
                    changed[at] ^= change;
                    to_png(&changed);
                }
            }
        }
    }
}
