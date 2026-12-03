//! Signal helpers: channel downmix and a streaming, real-time-safe sinc resampler.

use anyhow::{Context, Result};
use rubato::audioadapter_buffers::direct::InterleavedSlice;
use rubato::{
    Adjustable, Async, FixedAsync, Resampler, SincInterpolationParameters, SincInterpolationType,
    WindowFunction,
};

/// Opus / internal processing rate.
pub const RATE: u32 = 48_000;
/// Samples in one 20 ms frame at [`RATE`].
pub const FRAME: usize = 960;
/// Samples in one 10 ms block at [`RATE`] (audio-processing block size).
pub const BLOCK_10MS: usize = 480;

/// Downmixes interleaved frames to mono, writing one value per frame into `out` through
/// `conv`. Stereo is averaged; for 5.1/7.1 the LFE channel (index 3) is skipped and the
/// rest averaged. `out.len()` must be `data.len() / channels`.
pub fn downmix<T: Copy>(data: &[T], channels: usize, out: &mut [f32], conv: impl Fn(T) -> f32) {
    let channels = channels.max(1);
    if channels == 1 {
        for (o, s) in out.iter_mut().zip(data) {
            *o = conv(*s);
        }
        return;
    }
    let lfe = if channels >= 6 { Some(3) } else { None };
    let used = channels - usize::from(lfe.is_some());
    let norm = 1.0 / used as f32;
    for (o, frame) in out.iter_mut().zip(data.chunks_exact(channels)) {
        let mut acc = 0.0f32;
        for (i, s) in frame.iter().enumerate() {
            if Some(i) != lfe {
                acc += conv(*s);
            }
        }
        *o = acc * norm;
    }
}

/// Streaming mono resampler built on rubato's asynchronous sinc resampler
/// (128 taps, Blackman-Harris window, cubic interpolation of a 256x oversampled table:
/// alias rejection well above 100 dB, ~1.3 ms group delay).
///
/// Input of any length is accepted; output is produced whenever a full input chunk is
/// available. After construction no call allocates, so it may run in an audio callback.
pub struct StreamResampler {
    inner: Option<Async<f32>>,
    chunk: usize,
    pending: Vec<f32>,
    out: Vec<f32>,
}

impl StreamResampler {
    /// Creates a resampler from `in_rate` to `out_rate`, consuming input in chunks of
    /// `chunk` samples. With `adjustable == false` and equal rates it is a passthrough.
    /// Adjustable resamplers accept relative ratio changes of up to +-5 %.
    pub fn new(in_rate: u32, out_rate: u32, chunk: usize, adjustable: bool) -> Result<Self> {
        let inner = if in_rate == out_rate && !adjustable {
            None
        } else {
            let params = SincInterpolationParameters::new(128, WindowFunction::BlackmanHarris2)
                .oversampling_factor(256)
                .interpolation(SincInterpolationType::Cubic);
            Some(
                Async::<f32>::new_sinc(
                    f64::from(out_rate) / f64::from(in_rate),
                    1.05,
                    &params,
                    chunk,
                    1,
                    FixedAsync::Input,
                )
                .context("creating resampler")?,
            )
        };
        let out_len = inner
            .as_ref()
            .map(|r| r.output_frames_max())
            .unwrap_or(chunk);
        Ok(Self {
            inner,
            chunk,
            pending: Vec::with_capacity(chunk),
            out: vec![0.0; out_len],
        })
    }

    /// True when no resampling happens at all.
    pub fn is_passthrough(&self) -> bool {
        self.inner.is_none()
    }

    /// Sets the speed relative to the nominal ratio (`> 1.0` produces more output,
    /// `< 1.0` less). Ignored by passthrough resamplers. Changes are ramped over one chunk.
    pub fn set_relative_ratio(&mut self, rel: f64) {
        if let Some(r) = self.inner.as_mut() {
            let _ = r.set_resample_ratio_relative(rel.clamp(0.96, 1.04), true);
        }
    }

    /// Samples buffered inside (not yet emitted), in input samples.
    pub fn pending(&self) -> usize {
        self.pending.len()
    }

    /// Feeds input; `sink` receives each block of output as it becomes available.
    pub fn process(&mut self, mut input: &[f32], mut sink: impl FnMut(&[f32])) {
        let Some(rs) = self.inner.as_mut() else {
            if !input.is_empty() {
                sink(input);
            }
            return;
        };
        while !input.is_empty() {
            let take = (self.chunk - self.pending.len()).min(input.len());
            self.pending.extend_from_slice(&input[..take]);
            input = &input[take..];
            if self.pending.len() < self.chunk {
                break;
            }
            let out_cap = self.out.len();
            let produced = match (
                InterleavedSlice::new(&self.pending[..], 1, self.chunk),
                InterleavedSlice::new_mut(&mut self.out[..], 1, out_cap),
            ) {
                (Ok(inp), Ok(mut outp)) => rs
                    .process_into_buffer(&inp, &mut outp, None)
                    .map(|(_, n)| n)
                    .unwrap_or(0),
                _ => 0,
            };
            self.pending.clear();
            if produced > 0 {
                sink(&self.out[..produced]);
            }
        }
    }
}

/// Signal analysis used by tests and diagnostics.
pub mod analysis {
    /// Root mean square of a signal.
    pub fn rms(x: &[f32]) -> f32 {
        if x.is_empty() {
            return 0.0;
        }
        (x.iter().map(|v| f64::from(*v) * f64::from(*v)).sum::<f64>() / x.len() as f64).sqrt()
            as f32
    }

    /// Amplitude of the `freq` component (Goertzel); a full-scale sine of that frequency
    /// gives ~1.0.
    pub fn tone_amplitude(x: &[f32], rate: f32, freq: f32) -> f32 {
        if x.is_empty() {
            return 0.0;
        }
        let w = 2.0 * std::f64::consts::PI * f64::from(freq) / f64::from(rate);
        let coeff = 2.0 * w.cos();
        let (mut s1, mut s2) = (0.0f64, 0.0f64);
        for v in x {
            let s = f64::from(*v) + coeff * s1 - s2;
            s2 = s1;
            s1 = s;
        }
        let power = s1 * s1 + s2 * s2 - coeff * s1 * s2;
        (2.0 * power.max(0.0).sqrt() / x.len() as f64) as f32
    }

    /// Frequency of a (dominant) pure tone from interpolated rising zero crossings.
    pub fn estimate_frequency(x: &[f32], rate: f32) -> Option<f32> {
        let mut first = None;
        let mut last = 0.0f64;
        let mut count = 0usize;
        for i in 1..x.len() {
            let (a, b) = (x[i - 1], x[i]);
            if a < 0.0 && b >= 0.0 {
                let t = (i - 1) as f64 + f64::from(-a) / f64::from(b - a);
                if first.is_none() {
                    first = Some(t);
                }
                last = t;
                count += 1;
            }
        }
        let first = first?;
        if count < 3 {
            return None;
        }
        Some(((count - 1) as f64 * f64::from(rate) / (last - first)) as f32)
    }

    /// Frequency of the strongest spectral peak in `lo..=hi` Hz (Hann-windowed
    /// Goertzel scan in `step` Hz increments). Robust against other sounds mixed in.
    pub fn peak_frequency(x: &[f32], rate: f32, lo: f32, hi: f32, step: f32) -> f32 {
        let n = x.len().max(1) as f32;
        let w: Vec<f32> = x
            .iter()
            .enumerate()
            .map(|(i, v)| v * (0.5 - 0.5 * (2.0 * std::f32::consts::PI * i as f32 / n).cos()))
            .collect();
        let mut best = (lo, -1.0f32);
        let mut f = lo;
        while f <= hi {
            let a = tone_amplitude(&w, rate, f);
            if a > best.1 {
                best = (f, a);
            }
            f += step;
        }
        best.0
    }

    /// Largest absolute difference between consecutive samples (click detector).
    pub fn max_step(x: &[f32]) -> f32 {
        x.windows(2)
            .map(|w| (w[1] - w[0]).abs())
            .fold(0.0, f32::max)
    }
}

#[cfg(test)]
mod tests {
    use super::analysis::*;
    use super::*;

    fn sine(rate: u32, freq: f32, amp: f32, n: usize) -> Vec<f32> {
        (0..n)
            .map(|i| amp * (2.0 * std::f32::consts::PI * freq * i as f32 / rate as f32).sin())
            .collect()
    }

    fn resample_all(rs: &mut StreamResampler, input: &[f32], piece: usize) -> Vec<f32> {
        let mut out = Vec::new();
        for c in input.chunks(piece) {
            rs.process(c, |o| out.extend_from_slice(o));
        }
        out
    }

    #[test]
    fn resample_44k1_to_48k_preserves_tone() {
        for freq in [1000.0f32, 3000.0, 15000.0] {
            let input = sine(44_100, freq, 0.5, 44_100 * 2);
            let mut rs = StreamResampler::new(44_100, 48_000, 441, false).unwrap();
            // Odd piece size to exercise the internal chunk accumulator.
            let out = resample_all(&mut rs, &input, 137);
            let expected = input.len() as f32 * 48_000.0 / 44_100.0;
            assert!(
                (out.len() as f32 - expected).abs() < 1000.0,
                "{} vs {}",
                out.len(),
                expected
            );
            let steady = &out[4800..out.len() - 4800];
            let f = estimate_frequency(steady, 48_000.0).unwrap();
            let amp = tone_amplitude(steady, 48_000.0, freq);
            eprintln!("44.1k->48k {freq} Hz: measured {f:.3} Hz, amplitude {amp:.4}");
            assert!((f - freq).abs() < freq * 0.0005, "freq {f}");
            assert!((amp - 0.5).abs() < 0.01, "amp {amp}");
            // Residual (anything that is not the tone) must be tiny.
            let resid = rms(steady) - amp / std::f32::consts::SQRT_2;
            assert!(resid.abs() < 0.003, "residual {resid}");
        }
    }

    #[test]
    fn resample_48k_to_44k1_and_passthrough() {
        let input = sine(48_000, 1000.0, 0.5, 48_000);
        let mut rs = StreamResampler::new(48_000, 44_100, 960, false).unwrap();
        let out = resample_all(&mut rs, &input, 960);
        let f = estimate_frequency(&out[4410..], 44_100.0).unwrap();
        assert!((f - 1000.0).abs() < 0.5, "{f}");

        let mut pt = StreamResampler::new(48_000, 48_000, 480, false).unwrap();
        assert!(pt.is_passthrough());
        let out = resample_all(&mut pt, &input, 333);
        assert_eq!(out, input);
    }

    #[test]
    fn adjustable_ratio_changes_output_amount() {
        let input = sine(48_000, 440.0, 0.5, 48_000 * 2);
        let mut rs = StreamResampler::new(48_000, 48_000, 960, true).unwrap();
        rs.set_relative_ratio(0.99);
        let out = resample_all(&mut rs, &input, 960);
        let ratio = out.len() as f32 / input.len() as f32;
        assert!((ratio - 0.99).abs() < 0.002, "{ratio}");
        assert!(max_step(&out) < 0.06);
    }

    #[test]
    fn downmix_stereo_and_surround() {
        let st = [1.0f32, 0.0, 0.5, 0.5];
        let mut out = [0.0; 2];
        downmix(&st, 2, &mut out, |s| s);
        assert_eq!(out, [0.5, 0.5]);
        // 5.1 frame: LFE (index 3) ignored.
        let s51 = [1.0f32, 1.0, 1.0, 100.0, 1.0, 1.0];
        let mut o = [0.0; 1];
        downmix(&s51, 6, &mut o, |s| s);
        assert!((o[0] - 1.0).abs() < 1e-6);
        let i16s = [i16::MAX, i16::MAX];
        let mut o = [0.0; 1];
        downmix(&i16s, 2, &mut o, |s| f32::from(s) / 32768.0);
        assert!((o[0] - 1.0).abs() < 1e-3);
    }
}
