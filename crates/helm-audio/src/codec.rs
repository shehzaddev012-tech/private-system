//! Opus encoder/decoder wrappers fixed to 48 kHz mono, 20 ms frames.

use anyhow::{Context, Result};
use opus::{Application, Bitrate, Channels};

use crate::dsp::{FRAME, RATE};
use crate::packet;

/// What the encoder is tuned for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Content {
    /// Mixed content (meeting audio incl. music / screen-share sound).
    General,
    /// Speech from a microphone.
    Voice,
}

/// Encoder settings.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EncoderConfig {
    /// Target bitrate in bit/s (6_000..=256_000). Constrained VBR is used.
    pub bitrate: i32,
    /// Encoder complexity 0..=10.
    pub complexity: i32,
    /// Tuning.
    pub content: Content,
}

/// Encodes 20 ms mono frames into ready-to-send packets.
pub struct FrameEncoder {
    enc: opus::Encoder,
    seq: u32,
    first: bool,
    scratch: Vec<u8>,
}

impl FrameEncoder {
    /// Creates an encoder.
    pub fn new(cfg: EncoderConfig) -> Result<Self> {
        let app = match cfg.content {
            Content::General => Application::Audio,
            Content::Voice => Application::Voip,
        };
        let mut enc = opus::Encoder::new(RATE, Channels::Mono, app).context("opus encoder")?;
        enc.set_bitrate(Bitrate::Bits(cfg.bitrate.clamp(6_000, 256_000)))
            .context("opus bitrate")?;
        enc.set_complexity(cfg.complexity.clamp(0, 10))
            .context("opus complexity")?;
        enc.set_vbr(true).context("opus vbr")?;
        // Constrained VBR keeps the instantaneous rate close to the target, which matters
        // on a slow link.
        enc.set_vbr_constraint(true).context("opus cvbr")?;
        enc.set_inband_fec(false).context("opus fec")?;
        enc.set_dtx(false).context("opus dtx")?;
        Ok(Self {
            enc,
            seq: 0,
            first: true,
            scratch: vec![0; packet::MAX_PAYLOAD],
        })
    }

    /// Encodes one frame of exactly [`FRAME`] samples into a packet.
    pub fn encode(&mut self, frame: &[f32]) -> Result<Vec<u8>> {
        self.encode_with_flags(frame, 0)
    }

    /// Like [`Self::encode`], adding header flags (e.g. [`packet::FLAG_PAUSE`]).
    pub fn encode_with_flags(&mut self, frame: &[f32], extra_flags: u8) -> Result<Vec<u8>> {
        debug_assert_eq!(frame.len(), FRAME);
        let n = self
            .enc
            .encode_float(frame, &mut self.scratch)
            .context("opus encode")?;
        let start = if self.first { packet::FLAG_START } else { 0 };
        let flags = start | extra_flags;
        self.first = false;
        let pkt = packet::encode(self.seq, flags, &self.scratch[..n]);
        self.seq = self.seq.wrapping_add(1);
        Ok(pkt)
    }
}

/// Opus decoder producing 48 kHz mono float frames. Does not allocate after construction.
pub struct FrameDecoder {
    dec: opus::Decoder,
}

impl FrameDecoder {
    /// Creates a decoder.
    pub fn new() -> Result<Self> {
        Ok(Self {
            dec: opus::Decoder::new(RATE, Channels::Mono).context("opus decoder")?,
        })
    }

    /// Decodes one payload into `out` (should be [`FRAME`] long). Returns samples written;
    /// on a corrupt payload the frame is concealed instead.
    pub fn decode(&mut self, payload: &[u8], out: &mut [f32]) -> usize {
        match self.dec.decode_float(payload, out, false) {
            Ok(n) if n > 0 => n,
            _ => self.conceal(out),
        }
    }

    /// Packet-loss concealment for `out.len()` samples (must be a multiple of 2.5 ms,
    /// i.e. 120 samples). Returns samples written.
    pub fn conceal(&mut self, out: &mut [f32]) -> usize {
        match self.dec.decode_float(&[], out, false) {
            Ok(n) => n,
            Err(_) => {
                out.fill(0.0);
                out.len()
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dsp::analysis::*;

    fn tone(freq: f32, amp: f32, start: usize, n: usize) -> Vec<f32> {
        (start..start + n)
            .map(|i| amp * (2.0 * std::f32::consts::PI * freq * i as f32 / RATE as f32).sin())
            .collect()
    }

    fn roundtrip(cfg: EncoderConfig, freq: f32) -> (f32, f32, usize) {
        let mut enc = FrameEncoder::new(cfg).unwrap();
        let mut dec = FrameDecoder::new().unwrap();
        let mut decoded = Vec::new();
        let mut bytes = 0;
        for k in 0..100 {
            let frame = tone(freq, 0.5, k * FRAME, FRAME);
            let pkt = enc.encode(&frame).unwrap();
            bytes += pkt.len();
            let p = packet::decode(&pkt).unwrap();
            assert_eq!(p.seq, k as u32);
            assert_eq!(p.is_start(), k == 0);
            let mut out = [0.0f32; FRAME];
            assert_eq!(dec.decode(p.payload, &mut out), FRAME);
            decoded.extend_from_slice(&out);
        }
        let steady = &decoded[FRAME * 10..];
        let f = estimate_frequency(steady, RATE as f32).unwrap();
        let amp = tone_amplitude(steady, RATE as f32, freq);
        (f, amp, bytes)
    }

    #[test]
    fn opus_roundtrip_keeps_tone() {
        for (content, bitrate) in [(Content::General, 32_000), (Content::Voice, 24_000)] {
            let cfg = EncoderConfig {
                bitrate,
                complexity: 10,
                content,
            };
            for freq in [440.0f32, 1000.0, 3000.0] {
                let (f, amp, bytes) = roundtrip(cfg, freq);
                let kbps = bytes as f32 * 8.0 / 2.0 / 1000.0;
                eprintln!(
                    "{content:?} {bitrate}: {freq} Hz -> {f:.2} Hz, amp {amp:.3}, {kbps:.1} kbit/s incl. header"
                );
                assert!((f - freq).abs() < 1.0, "freq {f}");
                let db = 20.0 * (amp / 0.5).log10();
                assert!(db.abs() < 1.0, "level error {db} dB");
                assert!(kbps < bitrate as f32 / 1000.0 * 1.3 + 3.0, "rate {kbps}");
            }
        }
    }

    #[test]
    fn conceal_produces_continuation() {
        let cfg = EncoderConfig {
            bitrate: 32_000,
            complexity: 10,
            content: Content::General,
        };
        let mut enc = FrameEncoder::new(cfg).unwrap();
        let mut dec = FrameDecoder::new().unwrap();
        let mut out = [0.0f32; FRAME];
        for k in 0..20 {
            let pkt = enc.encode(&tone(1000.0, 0.5, k * FRAME, FRAME)).unwrap();
            dec.decode(packet::decode(&pkt).unwrap().payload, &mut out);
        }
        let mut plc = [0.0f32; FRAME];
        assert_eq!(dec.conceal(&mut plc), FRAME);
        let first = tone_amplitude(&plc[..240], RATE as f32, 1000.0);
        let whole = tone_amplitude(&plc, RATE as f32, 1000.0);
        let edge = (plc[0] - out[FRAME - 1]).abs();
        eprintln!("PLC: 1 kHz amplitude first 5 ms {first:.3}, whole frame {whole:.3}, edge step {edge:.3}");
        // Concealment continues the signal without a jump at the frame boundary.
        assert!(first > 0.1, "{first}");
        assert!(edge < 0.1, "{edge}");
        let mut short = [0.0f32; 240];
        assert_eq!(dec.conceal(&mut short), 240);
    }
}
