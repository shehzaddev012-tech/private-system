//! Compact camera frame codec for slow links: each frame is downscaled to fit a maximum size
//! (default 640x360) and JPEG-compressed. [`FrameEncoder`] can adapt the JPEG quality to a target
//! bit rate, e.g. 640x360 at 15 fps in roughly 0.5-2 Mbit/s.
//!
//! Wire format of one encoded frame (all integers big-endian):
//! `b"HC" | version u8 (=1) | flags u8 (=0) | width u16 | height u16 | timestamp_ms u32 | JPEG...`

use std::fmt;
use std::time::Duration;

use jpeg_encoder::{ColorType, Encoder};
use zune_jpeg::{
    zune_core::{colorspace::ColorSpace, options::DecoderOptions},
    JpegDecoder,
};

use crate::frame::{bgra_len, fit_bgra, Frame};

const MAGIC: &[u8; 2] = b"HC";
const VERSION: u8 = 1;
const HEADER_LEN: usize = 12;
/// Largest frame the decoder accepts (guards against hostile headers).
pub const MAX_DIMENSION: u32 = 1920;

/// Error from [`decode`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CodecError(String);

impl fmt::Display for CodecError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "camera frame codec: {}", self.0)
    }
}

impl std::error::Error for CodecError {}

/// Encodes camera frames for the network.
#[derive(Clone, Debug)]
pub struct FrameEncoder {
    max_width: u32,
    max_height: u32,
    quality: u8,
    /// Bytes per frame to aim for; `None` keeps the quality fixed.
    target_bytes: Option<usize>,
    scratch: Vec<u8>,
}

impl Default for FrameEncoder {
    fn default() -> Self {
        Self::new(640, 360, 60)
    }
}

impl FrameEncoder {
    /// Frames larger than `max_width` x `max_height` are downscaled (aspect kept); `quality` is
    /// the JPEG quality 1..=100.
    pub fn new(max_width: u32, max_height: u32, quality: u8) -> Self {
        Self {
            max_width: max_width.clamp(16, MAX_DIMENSION),
            max_height: max_height.clamp(16, MAX_DIMENSION),
            quality: quality.clamp(1, 100),
            target_bytes: None,
            scratch: Vec::new(),
        }
    }

    /// Adapts the quality (between 20 and 85) so that frames average about
    /// `bits_per_second / fps` bits. Pass `0` to switch adaptation off.
    pub fn set_target_bitrate(&mut self, bits_per_second: u32, fps: u32) {
        self.target_bytes = (bits_per_second > 0 && fps > 0)
            .then(|| (bits_per_second / 8 / fps).max(1000) as usize);
    }

    pub fn set_quality(&mut self, quality: u8) {
        self.quality = quality.clamp(1, 100);
    }

    pub fn quality(&self) -> u8 {
        self.quality
    }

    /// Size a `width` x `height` frame is scaled to before encoding (even, aspect kept).
    pub fn output_size(&self, width: u32, height: u32) -> (u32, u32) {
        if width <= self.max_width && height <= self.max_height {
            return (width.max(2) & !1, height.max(2) & !1);
        }
        let scale = f64::min(
            self.max_width as f64 / width as f64,
            self.max_height as f64 / height as f64,
        );
        let w = ((width as f64 * scale) as u32).max(2) & !1;
        let h = ((height as f64 * scale) as u32).max(2) & !1;
        (w, h)
    }

    /// Encodes one frame into the wire format.
    pub fn encode(&mut self, frame: &Frame) -> Vec<u8> {
        let (w, h) = self.output_size(frame.width, frame.height);
        let pixels: &[u8] = if (w, h) == (frame.width, frame.height) {
            &frame.data
        } else {
            self.scratch.resize(bgra_len(w, h), 0);
            fit_bgra(
                &frame.data,
                frame.width,
                frame.height,
                &mut self.scratch,
                w,
                h,
            );
            &self.scratch
        };
        let mut out = Vec::with_capacity(self.target_bytes.unwrap_or(32 * 1024) + HEADER_LEN);
        out.extend_from_slice(MAGIC);
        out.extend_from_slice(&[VERSION, 0]);
        out.extend_from_slice(&(w as u16).to_be_bytes());
        out.extend_from_slice(&(h as u16).to_be_bytes());
        out.extend_from_slice(&(frame.timestamp.as_millis() as u32).to_be_bytes());
        // Writing to a Vec cannot fail and the dimensions are within u16 range.
        let encoded = Encoder::new(&mut out, self.quality).encode(
            pixels,
            w as u16,
            h as u16,
            ColorType::Bgra,
        );
        debug_assert!(encoded.is_ok());
        if let Some(target) = self.target_bytes {
            let size = out.len();
            if size > target + target / 5 && self.quality > 20 {
                self.quality = self.quality.saturating_sub(5).max(20);
            } else if size < target - target / 5 && self.quality < 85 {
                self.quality = (self.quality + 5).min(85);
            }
        }
        out
    }
}

/// Decodes a frame produced by [`FrameEncoder::encode`].
pub fn decode(data: &[u8]) -> Result<Frame, CodecError> {
    if data.len() <= HEADER_LEN || &data[..2] != MAGIC {
        return Err(CodecError("not a camera frame".into()));
    }
    if data[2] != VERSION {
        return Err(CodecError(format!("unsupported version {}", data[2])));
    }
    let width = u16::from_be_bytes([data[4], data[5]]) as u32;
    let height = u16::from_be_bytes([data[6], data[7]]) as u32;
    let timestamp = u32::from_be_bytes([data[8], data[9], data[10], data[11]]);
    if width == 0 || height == 0 || width > MAX_DIMENSION || height > MAX_DIMENSION {
        return Err(CodecError(format!("bad size {width}x{height}")));
    }
    let options = DecoderOptions::default()
        .set_max_width(width as usize)
        .set_max_height(height as usize)
        .jpeg_set_out_colorspace(ColorSpace::BGRA);
    let pixels = JpegDecoder::new_with_options(&data[HEADER_LEN..], options)
        .decode()
        .map_err(|e| CodecError(format!("bad JPEG: {e:?}")))?;
    Frame::new(
        width,
        height,
        pixels,
        Duration::from_millis(timestamp as u64),
    )
    .ok_or_else(|| CodecError("JPEG size does not match header".into()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::frame::{matches_test_pattern, test_pattern};

    fn frame(w: u32, h: u32) -> Frame {
        Frame::new(w, h, test_pattern(w, h), Duration::from_millis(1234)).unwrap()
    }

    #[test]
    fn roundtrip_keeps_pattern_and_timestamp() {
        let mut enc = FrameEncoder::default();
        let bytes = enc.encode(&frame(640, 360));
        let out = decode(&bytes).unwrap();
        assert_eq!((out.width, out.height), (640, 360));
        assert_eq!(out.timestamp, Duration::from_millis(1234));
        assert!(matches_test_pattern(&out.data, 640, 360, 24));
    }

    #[test]
    fn downscales_large_frames() {
        let mut enc = FrameEncoder::new(640, 360, 50);
        let out = decode(&enc.encode(&frame(1280, 720))).unwrap();
        assert_eq!((out.width, out.height), (640, 360));
        let out = decode(&enc.encode(&frame(640, 480))).unwrap();
        assert_eq!((out.width, out.height), (480, 360));
    }

    #[test]
    fn adaptive_quality_moves_towards_target() {
        let mut enc = FrameEncoder::new(640, 360, 85);
        enc.set_target_bitrate(500_000, 15); // ~4 KB per frame
                                             // Noise compresses badly, so quality has to drop to approach the target.
        let mut seed = 0x1234_5678u32;
        let noise = (0..bgra_len(640, 360))
            .map(|_| {
                seed = seed.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
                (seed >> 24) as u8
            })
            .collect();
        let f = Frame::new(640, 360, noise, Duration::ZERO).unwrap();
        let first = enc.encode(&f).len();
        for _ in 0..20 {
            enc.encode(&f);
        }
        assert!(enc.quality() < 85);
        assert!(enc.encode(&f).len() <= first);
    }

    #[test]
    fn rejects_garbage() {
        assert!(decode(b"").is_err());
        assert!(decode(b"HC\x01\x00\x00\x10\x00\x10\x00\x00\x00\x00garbage").is_err());
        assert!(decode(b"XX\x01\x00\x00\x10\x00\x10\x00\x00\x00\x00garbage").is_err());
        assert!(decode(b"HC\x01\x00\xff\xff\x00\x10\x00\x00\x00\x00garbage").is_err());
    }
}
