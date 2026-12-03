//! Microphone processing: WebRTC AEC3 echo cancellation, noise suppression, high-pass
//! filter and optional automatic gain control, via `sonora` (a pure-Rust port of the
//! WebRTC audio processing module).
//!
//! Echo cancellation needs the far-end signal, i.e. what the local [`crate::Player`] sends
//! to the speakers. [`echo_link`] creates the two ends: give [`EchoRender`] to the player
//! and [`EchoCapture`] to the [`crate::MicCapture`].

use std::sync::atomic::{AtomicU32, Ordering::Relaxed};
use std::sync::Arc;

use anyhow::Result;
use ringbuf::traits::{Consumer, Observer, Split};
use ringbuf::{HeapCons, HeapProd, HeapRb};
use sonora::config::{
    AdaptiveDigital, EchoCanceller, GainController2, HighPassFilter, NoiseSuppression,
    NoiseSuppressionLevel,
};
use sonora::{AudioProcessing, Config, StreamConfig};

use crate::dsp::{StreamResampler, BLOCK_10MS, RATE};

const REF_CAPACITY: usize = 1 << 18;

/// Far-end tap, owned by the player (written from its audio callback).
pub struct EchoRender {
    pub(crate) prod: HeapProd<f32>,
    pub(crate) rate: Arc<AtomicU32>,
}

/// Far-end reader, owned by the microphone capture.
pub struct EchoCapture {
    cons: HeapCons<f32>,
    rate: Arc<AtomicU32>,
}

/// Creates a connected far-end tap pair for echo cancellation.
pub fn echo_link() -> (EchoRender, EchoCapture) {
    let (prod, cons) = HeapRb::<f32>::new(REF_CAPACITY).split();
    let rate = Arc::new(AtomicU32::new(0));
    (
        EchoRender {
            prod,
            rate: rate.clone(),
        },
        EchoCapture { cons, rate },
    )
}

/// Noise-suppression strength.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NoiseSuppressionMode {
    /// Off.
    Off,
    /// ~6 dB.
    Low,
    /// ~12 dB (default).
    Moderate,
    /// ~18 dB.
    High,
}

/// Microphone processing settings.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VoiceProcessing {
    /// Cancel the echo of the local player (needs an [`EchoCapture`]). Default true.
    pub echo_cancellation: bool,
    /// Noise suppression. Default `Moderate`.
    pub noise_suppression: NoiseSuppressionMode,
    /// Adaptive digital gain (AGC2). Default false: meeting apps apply their own AGC.
    pub auto_gain: bool,
    /// Hint for the render-to-capture delay in ms (AEC3 estimates the real delay itself).
    pub stream_delay_ms: i32,
}

impl Default for VoiceProcessing {
    fn default() -> Self {
        Self {
            echo_cancellation: true,
            noise_suppression: NoiseSuppressionMode::Moderate,
            auto_gain: false,
            stream_delay_ms: 60,
        }
    }
}

/// Runs the processing on 10 ms, 48 kHz mono blocks.
pub(crate) struct VoiceProcessor {
    apm: AudioProcessing,
    echo: Option<EchoCapture>,
    ref_rs: Option<StreamResampler>,
    ref_rate: u32,
    pop_buf: Vec<f32>,
    ref_48k: Vec<f32>,
    out: Vec<f32>,
    delay_ms: i32,
}

impl VoiceProcessor {
    pub(crate) fn new(cfg: VoiceProcessing, echo: Option<EchoCapture>) -> Self {
        let echo = if cfg.echo_cancellation { echo } else { None };
        let ns_level = match cfg.noise_suppression {
            NoiseSuppressionMode::Off => None,
            NoiseSuppressionMode::Low => Some(NoiseSuppressionLevel::Low),
            NoiseSuppressionMode::Moderate => Some(NoiseSuppressionLevel::Moderate),
            NoiseSuppressionMode::High => Some(NoiseSuppressionLevel::High),
        };
        let config = Config {
            high_pass_filter: Some(HighPassFilter::default()),
            echo_canceller: echo.as_ref().map(|_| EchoCanceller::default()),
            noise_suppression: ns_level.map(|level| NoiseSuppression {
                level,
                ..Default::default()
            }),
            gain_controller2: cfg.auto_gain.then(|| GainController2 {
                adaptive_digital: Some(AdaptiveDigital::default()),
                ..Default::default()
            }),
            ..Default::default()
        };
        let sc = StreamConfig::new(RATE, 1);
        let apm = AudioProcessing::builder()
            .config(config)
            .capture_config(sc)
            .render_config(sc)
            .build();
        Self {
            apm,
            echo,
            ref_rs: None,
            ref_rate: 0,
            pop_buf: vec![0.0; 8192],
            ref_48k: Vec::with_capacity(RATE as usize),
            out: vec![0.0; BLOCK_10MS],
            delay_ms: cfg.stream_delay_ms,
        }
    }

    /// True if echo cancellation is active.
    pub(crate) fn aec_active(&self) -> bool {
        self.echo.is_some()
    }

    /// Feeds pending far-end audio to the canceller.
    fn pump_reference(&mut self) -> Result<()> {
        let Some(echo) = self.echo.as_mut() else {
            return Ok(());
        };
        let rate = echo.rate.load(Relaxed);
        if rate == 0 {
            // Player not started yet; discard anything stale.
            echo.cons.clear();
            return Ok(());
        }
        if rate != self.ref_rate || self.ref_rs.is_none() {
            self.ref_rs = Some(StreamResampler::new(
                rate,
                RATE,
                (rate as usize / 100).max(1),
                false,
            )?);
            self.ref_rate = rate;
            self.ref_48k.clear();
        }
        let (Some(rs), ref_48k) = (self.ref_rs.as_mut(), &mut self.ref_48k) else {
            return Ok(());
        };
        while echo.cons.occupied_len() > 0 {
            let n = echo.cons.pop_slice(&mut self.pop_buf);
            rs.process(&self.pop_buf[..n], |o| ref_48k.extend_from_slice(o));
        }
        // If the capture side stalled, keep only the most recent 300 ms.
        let max = RATE as usize * 3 / 10;
        if self.ref_48k.len() > max {
            let cut = (self.ref_48k.len() - max) / BLOCK_10MS * BLOCK_10MS;
            self.ref_48k.drain(..cut);
        }
        let mut consumed = 0;
        while self.ref_48k.len() - consumed >= BLOCK_10MS {
            let src = &self.ref_48k[consumed..consumed + BLOCK_10MS];
            let mut dst = [0.0f32; BLOCK_10MS];
            let _ = self.apm.process_render_f32(&[src], &mut [&mut dst[..]]);
            consumed += BLOCK_10MS;
        }
        self.ref_48k.drain(..consumed);
        Ok(())
    }

    /// Processes one 10 ms block in place.
    pub(crate) fn process(&mut self, block: &mut [f32]) -> Result<()> {
        debug_assert_eq!(block.len(), BLOCK_10MS);
        self.pump_reference()?;
        if self.echo.is_some() {
            let _ = self.apm.set_stream_delay_ms(self.delay_ms);
        }
        let res = self
            .apm
            .process_capture_f32(&[&block[..]], &mut [&mut self.out[..]]);
        if res.is_ok() {
            block.copy_from_slice(&self.out);
        }
        Ok(())
    }

    /// Test hook: feeds a far-end block directly (48 kHz).
    #[cfg(test)]
    fn render_direct(&mut self, block: &[f32]) {
        let mut dst = [0.0f32; BLOCK_10MS];
        let _ = self.apm.process_render_f32(&[block], &mut [&mut dst[..]]);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dsp::analysis::*;
    use ringbuf::traits::Producer;

    /// Speech-like far-end: noise shaped by a slowly varying envelope.
    fn far_end(n: usize, seed: &mut u32) -> Vec<f32> {
        let mut lp = 0.0f32;
        (0..n)
            .map(|i| {
                *seed = seed.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
                let white = (*seed >> 8) as f32 / (1u32 << 24) as f32 * 2.0 - 1.0;
                lp = 0.7 * lp + 0.3 * white;
                let t = i as f32 / 48_000.0;
                let env = 0.5 + 0.5 * (2.0 * std::f32::consts::PI * 3.0 * t).sin().abs();
                0.3 * env * lp
            })
            .collect()
    }

    /// Room: 40 ms delay, a few reflections, -6 dB.
    fn room(x: &[f32]) -> Vec<f32> {
        let taps = [(1920usize, 0.5f32), (2100, 0.2), (2500, -0.1), (3300, 0.05)];
        (0..x.len())
            .map(|i| {
                taps.iter()
                    .filter(|(d, _)| i >= *d)
                    .map(|(d, g)| g * x[i - d])
                    .sum()
            })
            .collect()
    }

    #[test]
    fn aec_removes_echo_and_keeps_near_end() {
        let secs = 8;
        let n = 48_000 * secs;
        let mut seed = 1;
        let far = far_end(n, &mut seed);
        let echo = room(&far);
        let (_r, c) = echo_link();
        let mut vp = VoiceProcessor::new(
            VoiceProcessing {
                noise_suppression: NoiseSuppressionMode::Off,
                ..Default::default()
            },
            Some(c),
        );
        assert!(vp.aec_active());
        let mut out = Vec::with_capacity(n);
        // Last 2 s: near-end talker (440 Hz tone) on top of the echo (double talk).
        let near_start = 48_000 * (secs - 2);
        for k in 0..n / BLOCK_10MS {
            let r = k * BLOCK_10MS..(k + 1) * BLOCK_10MS;
            vp.render_direct(&far[r.clone()]);
            let mut blk: Vec<f32> = echo[r.clone()].to_vec();
            if r.start >= near_start {
                for (j, s) in blk.iter_mut().enumerate() {
                    let t = (r.start + j) as f32 / 48_000.0;
                    *s += 0.2 * (2.0 * std::f32::consts::PI * 440.0 * t).sin();
                }
            }
            let _ = vp.apm.set_stream_delay_ms(0);
            let res = vp
                .apm
                .process_capture_f32(&[&blk[..]], &mut [&mut vp.out[..]]);
            assert!(res.is_ok());
            out.extend_from_slice(&vp.out);
        }
        // Echo-only segment after convergence (seconds 3..6).
        let seg = 48_000 * 3..near_start;
        let erle = 20.0 * (rms(&echo[seg.clone()]) / rms(&out[seg.clone()]).max(1e-9)).log10();
        eprintln!("AEC3 ERLE (echo only, after 3 s): {erle:.1} dB");
        assert!(erle > 20.0, "ERLE {erle}");
        // Double talk: near-end tone survives.
        let dt = &out[near_start + 24_000..];
        let a = tone_amplitude(dt, 48_000.0, 440.0);
        eprintln!("near-end 440 Hz during double talk: {a:.3} (sent 0.200)");
        assert!(a > 0.1, "near end suppressed: {a}");
    }

    #[test]
    fn reference_path_through_link() {
        // Far end delivered via the ring at 44.1 kHz; just verify it is consumed and
        // processing keeps running.
        let (mut r, c) = echo_link();
        r.rate.store(44_100, Relaxed);
        let mut vp = VoiceProcessor::new(VoiceProcessing::default(), Some(c));
        let mut seed = 7;
        let far = far_end(4410, &mut seed);
        r.prod.push_slice(&far);
        let mut blk = vec![0.01f32; BLOCK_10MS];
        vp.process(&mut blk).unwrap();
        assert_eq!(r.prod.occupied_len(), 0);
        assert!(vp.ref_48k.len() < BLOCK_10MS);
    }
}
